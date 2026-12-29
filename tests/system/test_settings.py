# SPDX-License-Identifier: GPL-3.0-or-later
import os
import shutil
import subprocess
import sys
import time

from harness import BUILD, PIN, RUN, SETTINGS, STATE, WALLET, check, equal, error, main, wait_for


def ready(system):
    """Unlocked, with a key; settings, agent, application, wallet password, key."""
    system.unlock()
    settings, agent, app = system.client("/usr/bin/noentry"), system.agent(), system.client()
    number = app.begin_key("CreateKey")
    agent.approve()
    key = app.key(number)
    return settings, agent, app, wallet(system), key


def wallet(system):
    client = system.wallet()
    password = client.key(client.begin(WALLET, "GetPassword"))
    client.close()
    return password


def get(agent, app, pin):
    number = app.begin_key("GetKey")
    agent.approve(pin)
    return app.key(number)


def shadow(user, path="/etc/shadow"):
    with open(path) as file:
        return next((line.split(":")[1] for line in file if line.startswith(user + ":")), None)


def status(system):
    client = system.client("/usr/bin/noentry")
    before = client.status()
    equal([before[name] for name in ("set-up", "prepared", "unlocked", "problem", "backend", "default-backend", "new-pin")],
          [False, False, True, "", "simulator", "simulator", True])
    code = system.set_up()
    now = client.status()
    check(now["set-up"] and now["unlocked"] and abs(now["recovery-created"] - time.time()) < 10)
    system.restart()
    check(not client.status()["unlocked"])
    client.signals.clear()
    system.login()
    wait_for(lambda: "StatusChanged" in client.signals)
    check(client.status()["unlocked"])
    system.control("tee off")
    now = client.status()
    equal((now["problem"], now["new-pin"], now["code-known"]), ("hardware", False, False))
    system.login(code)
    check(client.status()["code-known"])


def set_up_without_asking_for_the_pin(system):
    page, other = system.client("/usr/bin/testsettings"), system.client("/usr/bin/noentry")
    password = wallet(system)
    before = shadow("user")
    equal(error(page.setting("BeginPreparedSetup")), "NotSetUp")
    system.login("9999")
    time.sleep(0.3)
    check(not page.status()["prepared"])
    equal(system.login()[0], 0)
    wait_for(lambda: page.status()["prepared"])
    equal(error(other.setting("BeginPreparedSetup")), "Denied")
    code = page.setting("BeginPreparedSetup")["result"][0]["secret"]
    # shown, but the page was closed or the machine lost its power
    system.restart()
    equal((page.status()["set-up"], shadow("user") == before), (False, True))
    equal(error(page.setting("ConfirmRecovery", code)), "NotFound")
    equal(system.login()[0], 0)
    wait_for(lambda: page.status()["prepared"])
    second = page.setting("BeginPreparedSetup")["result"][0]["secret"]
    check(code != second)
    equal(error(page.setting("ConfirmRecovery", code)), "NotFound")
    equal(error(page.setting("ConfirmRecovery", second)), None)
    check(page.status()["set-up"] and not page.status()["prepared"])
    equal(wallet(system), password)
    equal((system.login()[0], system.login(second)[0], system.login(code)[0]), (0, 0, 7))


def files_of_the_manufacturer(system):
    """They are missing, then the chip is silent, then all is well: the PIN of the account works all the time."""
    page = system.client("/usr/bin/testsettings")
    files = "/tmp/files-of-the-manufacturer"
    before = shadow("user")
    os.makedirs("/usr/lib/keyhold/conf.d", exist_ok=True)

    def state():
        status = page.status()
        return status["can-set-up"], status["problem"], status["set-up"]

    def refused():
        equal((system.login()[0], system.login("9999")[0]), (0, 7))
        wait_for(lambda: page.status()["prepared"])
        equal(error(page.setting("BeginPreparedSetup")), "Unavailable")
        equal(error(page.setting("BeginRecovery", PIN)), "Unavailable")
        equal((shadow("user"), os.path.exists(f"{STATE}/accounts/1000")), (before, False))
        check(wallet(system), "the wallet opens as before")

    def told():
        return subprocess.run([f"{BUILD}/keyholdctl", "status"], text=True, capture_output=True, user=1000, group=1000,
                              extra_groups=[], cwd="/", env={}, check=False).stdout
    with open("/etc/keyhold/keyhold.conf") as file:
        own = file.read()
    try:
        with open("/etc/keyhold/keyhold.conf", "w") as file:
            file.write(own.replace("Backend=simulator\n", ""))
        with open("/usr/lib/keyhold/conf.d/50-device.conf", "w") as file:
            file.write(f"Backend=simulator\nBackendFiles={files}\n")
        system.control("tee off")
        system.restart()
        equal(state(), (False, "files", False))
        check("files of the manufacturer" in told() and "not possible now" in told(), told())
        refused()
        # they come while the service runs, but the chip does not answer
        os.symlink("/etc", files)
        equal(state(), (False, "hardware", False))
        check("chip does not work" in told(), told())
        refused()
        # it answers, but gives nothing back
        system.control("ok")
        system.control("fail finish")
        equal(state(), (False, "hardware", False))
        refused()
        system.control("ok")
        equal(state(), (True, "", False))
        code = page.setting("BeginPreparedSetup")["result"][0]["secret"]
        equal(error(page.setting("ConfirmRecovery", code)), None)
        equal((state(), system.login()[0], system.login(code)[0]), ((False, "", True), 0, 0))
        # gone again: for an account that is set up nothing changes as long as the chip answers
        os.unlink(files)
        system.restart()
        equal((state(), system.login()[0]), ((False, "", True), 0))
        # an administrator who takes another backend does not wait for files of this one
        with open("/etc/keyhold/keyhold.conf", "w") as file:
            file.write(own.replace("Backend=simulator", "Backend=software"))
        system.restart()
        other = system.client("/usr/bin/testsettings", 1001).status()
        equal((other["can-set-up"], other["problem"]), (True, ""))
    finally:
        with open("/etc/keyhold/keyhold.conf", "w") as file:
            file.write(own)
        os.unlink("/usr/lib/keyhold/conf.d/50-device.conf")
        if os.path.lexists(files):
            os.unlink(files)


def the_pin_is_nowhere(system):
    """After the set-up no file of the system lets anyone check a PIN."""
    old = shadow("user")
    os.makedirs("/var/backups", exist_ok=True)
    copies = ["/etc/shadow-", "/var/backups/shadow.bak"]
    for copy in copies:
        shutil.copy("/etc/shadow", copy)
    os.chmod("/etc/shadow", 0o640)
    code = system.set_up()
    fresh = shadow("user")
    check(fresh.startswith("$y$") and fresh != old)
    for copy in copies:
        equal(shadow("user", copy), fresh, copy)
        equal(shadow("other", copy), shadow("other"), "others stay")
    equal(os.stat("/etc/shadow").st_mode & 0o777, 0o640)
    for directory, _, names in os.walk("/etc"):
        for name in names:
            path = os.path.join(directory, name)
            if os.path.isfile(path):
                with open(path, "rb") as file:
                    check(old.encode() not in file.read(), path)
    # keyhold is gone: the code still opens the account, the PIN does not
    system.stop_daemon()
    os.unlink(f"{RUN}/unlock.sock")
    equal((system.login()[0], system.login(code)[0], system.login(code.lower().replace("-", ""))[0]), (7, 0, 0))
    system.start_daemon()
    equal(system.login()[0], 0)
    # something wrote another password there: the next start sets it right
    subprocess.run(["usermod", "-p", old, "user"], check=True)
    system.restart()
    wait_for(lambda: shadow("user") == fresh)
    # a lock of the administrator stays one
    subprocess.run(["usermod", "-L", "user"], check=True)
    system.restart()
    time.sleep(0.5)
    equal(shadow("user"), "!" + fresh)
    subprocess.run(["usermod", "-U", "user"], check=True)


def pin_change(system):
    settings, agent, app, password, key = ready(system)
    equal(error(settings.setting("ChangePin", "9999", "2222")), "WrongPin")
    equal(error(settings.setting("ChangePin", PIN, "")), "InvalidArgument")
    equal(error(settings.setting("ChangePin", PIN, "2222")), None)
    equal(system.login()[0], 7, "the PIN before")
    equal(system.login("2222")[0], 0)
    equal(get(agent, app, "2222"), key)
    # an unusual one
    equal(error(settings.setting("ChangePin", "2222", "a long password, with ü")), None)
    equal(system.login("a long password, with ü")[0], 0)
    system.restart()
    system.login("a long password, with ü")
    equal(wallet(system), password)
    system.control("tee off")
    equal(error(settings.setting("ChangePin", "a long password, with ü", "3333")), "Unavailable")


def guessing_through_the_settings(system):
    settings, *_ = ready(system)
    replies = [settings.setting("ChangePin", f"{i:04}", "2222") for i in range(6)]
    equal([error(reply) for reply in replies], ["WrongPin"] * 4 + ["LockedOut"] * 2)
    check(0 < int(replies[-1]["message"]) <= 30)
    for method in ("BeginRecovery", "StartOver"):
        equal(error(settings.setting(method, PIN)), "LockedOut", method)
    # one count for all, as there is one PIN; the code is the way in
    equal((system.login()[0], system.login(system.code)[0]), (11, 0))
    # before the set-up the account counts
    other = system.client("/usr/bin/noentry", 1001)
    replies = [other.setting("BeginRecovery", f"{i:04}") for i in range(6)]
    equal([error(reply) for reply in replies], ["WrongPin"] * 4 + ["LockedOut"] * 2)


def locked_account(system):
    """No password that could be typed is something else than no password."""
    def other(field):
        subprocess.run(["usermod", "-p", field, "other"], check=True)
        return system.client("/usr/bin/noentry", 1001)
    for field in ("!", "!!", "*"):
        page = other(field)
        equal(error(page.setting("BeginRecovery", "7777")), "WrongPin", field)
        equal(shadow("other"), field)
        check(not page.status()["set-up"], field)
    page = other("")
    equal(error(page.setting("BeginRecovery", "7777")), None, "without a password")
    # locked by the administrator after the set-up, in a way that leaves no hash
    system.set_up()
    for field in ("!", "!!", "*"):
        subprocess.run(["usermod", "-p", field, "user"], check=True)
        system.restart()
        wait_for(lambda: len(shadow("user")) > 5)
        equal(shadow("user")[0], "!", field)


def number_of_a_deleted_user(system):
    """A new account gets the user id of one that was set up."""
    system.set_up("2222", 1001)
    client = system.wallet(1001)
    before = client.key(client.begin(WALLET, "GetPassword"))
    old_code, old_shadow = system.code, shadow("other")
    client.close()
    # another name alone is still the same account
    subprocess.run(["usermod", "-l", "renamed", "other"], check=True)
    subprocess.run(["groupmod", "-n", "renamed", "other"], check=True)
    system.restart()
    equal(system.login("2222", 1001, user="renamed")[0], 0, "after a new name")
    equal(shadow("renamed"), old_shadow)
    client = system.wallet(1001)
    equal(client.key(client.begin(WALLET, "GetPassword")), before)
    client.close()
    for client in system.clients:
        client.close()
    subprocess.run(["userdel", "-r", "renamed"], check=False, capture_output=True)
    subprocess.run(["useradd", "-m", "-u", "1001", "fresh"], check=True)
    try:
        subprocess.run(["chpasswd"], input="fresh:5555\n", text=True, check=True)
        own = shadow("fresh")
        result = system.pam("5555", uid=1001, user="fresh")
        equal((result["result"], result["texts"]), (0, []), "its own password")
        equal([system.login(text, 1001, user="fresh")[0] for text in ("2222", old_code)], [7, 7], "PIN and code of the deleted one")
        client = system.wallet(1001)
        check(client.key(client.begin(WALLET, "GetPassword")) != before, "the wallet password of the deleted one")
        client.close()
        system.restart()
        time.sleep(0.5)
        equal(shadow("fresh"), own)
        # what the deleted one had is still there, for his code
        kept = [name for name in os.listdir(STATE) if name.startswith("1001.") and name.count(".") == 2 and "previous" not in name]
        equal(len(kept), 1, kept)
        with open(f"{STATE}/{kept[0]}") as file:
            check('"credential": ""' in file.read(), "a PIN could be tried on it")
        page = system.client("/usr/bin/noentry", 1001)
        equal(error(page.setting("BeginRecovery", "5555")), None)
        page.close()
    finally:
        for client in system.clients:
            client.close()
        subprocess.run(["userdel", "-r", "fresh"], check=False, capture_output=True)
        subprocess.run(["useradd", "-m", "-u", "1001", "other"], check=True)


def login_that_does_not_ask_keyhold(system):
    """An administrator changed the PAM files: after a set-up the PIN would open nothing."""
    page = system.client("/usr/bin/testsettings")
    system.login()
    wait_for(lambda: page.status()["prepared"])
    before = shadow("user")
    with open("/etc/pam.d/login-test") as file:
        stack = file.read()
    try:
        for changed in (stack.replace("auth [success=2 auth_err=die", "#auth [success=2 auth_err=die"), "auth required pam_unix.so\n"):
            with open("/etc/pam.d/login-test", "w") as file:
                file.write(changed)
            equal(error(page.setting("BeginRecovery", PIN)), "Unsupported")
            equal(error(page.setting("BeginPreparedSetup")), "Unsupported")
    finally:
        with open("/etc/pam.d/login-test", "w") as file:
            file.write(stack)
    equal((page.status()["set-up"], shadow("user"), system.login()[0]), (False, before, 0))
    system.set_up()
    equal(system.login()[0], 0)


def two_pages_with_a_code(system):
    """Whatever another program does: done on a page makes the code of this page valid, or says that it is not."""
    page, other = system.client("/usr/bin/testsettings"), system.client("/usr/bin/noentry")

    def begin(client):
        return client.setting("BeginRecovery", PIN)["result"][0]["secret"]
    for _ in range(2):  # the set-up, and a new code
        first = begin(page)
        equal(error(other.setting("CancelRecovery", "0000-0000-0000")), None)
        second = begin(other)
        equal(error(page.setting("ConfirmRecovery", first)), "NotFound")
        page.setting("CancelRecovery", first)
        equal(error(other.setting("ConfirmRecovery", second)), None)
        equal([system.login(text)[0] for text in (PIN, second, first)], [0, 0, 7])


def crash_points():
    return subprocess.run([f"{BUILD}/keyholdd", "--crash-points"], capture_output=True, text=True, check=True).stdout.split()


def crash_while_the_code_is_made(system):
    """keyholdd or keyhold-account dies: PIN or code get the user in, and nothing is lost."""
    settings = system.client("/usr/bin/noentry")
    password = wallet(system)
    code = None
    for point in [point for point in crash_points() for _ in range(2)]:
        system.crash_at(point)
        reply = settings.setting("BeginRecovery", PIN)
        shown = reply["result"][0]["secret"] if "result" in reply else None
        if shown:
            settings.setting("ConfirmRecovery", shown)
        system.stop_daemon()
        if os.path.exists(f"{RUN}/crash-at"):
            os.unlink(f"{RUN}/crash-at")
        # with keyhold gone for good
        before = [text for text in (PIN, code, shown) if text and system.login(text)[0] == 0]
        check(before, f"{point}: nothing gets in")
        system.start_daemon()
        settings.close()
        settings = system.client("/usr/bin/noentry")
        equal(system.login(uid=0, program=sys.executable)[0], 0, f"{point}: the PIN")
        equal(wallet(system), password, point)
        if settings.status()["set-up"]:
            now = [text for text in (code, shown) if text and system.login(text)[0] == 0]
            equal(len(now), 1, f"{point}: codes")
            code = now[0]
    check(code, "it was set up at some point")


def crash_during_a_pin_change(system):
    settings, *_, password, _ = ready(system)
    pin = PIN
    for i, point in enumerate(crash_points()):
        new = f"20{i:02}"
        system.crash_at(point)
        settings.setting("ChangePin", pin, new)
        system.stop_daemon()
        if os.path.exists(f"{RUN}/crash-at"):
            os.unlink(f"{RUN}/crash-at")
        system.start_daemon()
        settings.close()
        settings = system.client("/usr/bin/noentry")
        accepted = [candidate for candidate in (pin, new) if system.login(candidate, uid=0, program=sys.executable)[0] == 0]
        equal(len(accepted), 1, f"{point}: PINs")
        pin = accepted[0]
        equal(wallet(system), password, point)


def recovery(system):
    settings, agent, app, password, key = ready(system)
    first = system.code
    equal((len(first), first[4], first[9]), (14, "-", "-"))
    equal(error(settings.setting("BeginRecovery", "9999")), "WrongPin")
    code = system.set_up()
    typo = ("8" if code[0] == "7" else "7") + code[1:]
    equal(settings.setting("CheckCode", code.replace("-", " ").lower())["result"], [True])
    equal(settings.setting("CheckCode", typo)["result"], [False])
    # another device: a copy of the store, other hardware
    system.stop_daemon()
    system.control("wipe")
    system.start_daemon()
    equal(system.login()[0], 7)
    status = settings.status()
    equal((status["unlocked"], status["problem"], status["new-pin"]), (False, "lost", True))
    equal(error(settings.setting("Restore", typo, "5555")), "BadCode")
    equal(error(settings.setting("Restore", first, "5555")), "WrongCode")
    waiting = system.wallet()
    number = waiting.begin(WALLET, "GetPassword")
    equal(settings.setting("Restore", code, "5555")["result"], [{"wallet": True, "restored": 1, "not-restored": 0}])
    equal(waiting.key(number), password)
    agent.close()
    equal(get(system.agent(), system.client(), "5555"), key)
    equal(settings.status()["problem"], "")


def forgotten_pin(system):
    _, agent, app, _, key = ready(system)
    page, other = system.client("/usr/bin/testsettings"), system.client("/usr/bin/noentry")
    equal(error(page.setting("Restore", "", "5555")), "NotFound", "only after a login with the code")
    equal(system.login(system.code)[0], 0)
    equal(error(other.setting("Restore", "", "5555")), "Denied")
    equal(page.setting("Restore", "", "5555")["result"], [{"wallet": True, "restored": 1, "not-restored": 0}])
    equal((system.login()[0], system.login("5555")[0]), (7, 0))
    equal(get(agent, app, "5555"), key)


def another_backend(system):
    settings, agent, _, password, key = ready(system)
    for directory in ("/etc/keyhold/conf.d", "/usr/lib/keyhold/conf.d"):
        os.makedirs(directory, exist_ok=True)

    def write(path, text):
        with open(path, "w") as file:
            file.write(text)

    def default():
        system.restart()
        return settings.status()["default-backend"]

    def key_now():
        agent = system.agent()
        value = get(agent, system.client(), PIN)
        agent.close()
        return value

    agent.close()
    with open("/etc/keyhold/keyhold.conf") as file:
        write_back = file.read().replace("Backend=simulator\n", "")
    write("/etc/keyhold/keyhold.conf", write_back)
    try:
        equal((default(), settings.status()["backend"]), ("software", "simulator"))
        write("/usr/lib/keyhold/conf.d/50-device.conf", "Backend=simulator\n")
        equal(default(), "simulator")
        write("/etc/keyhold/conf.d/50-device.conf", "Backend=software\n")
        equal(default(), "software")
        # it stays where it is until root wants it
        equal((system.login()[0], key_now()), (0, key))

        def switch(**options):
            return subprocess.run([f"{BUILD}/keyholdctl", "switch-backend", "user"], input=PIN + "\n", text=True,
                                  capture_output=True, cwd="/", env={}, check=False, **options)
        result = switch(user=1000, group=1000, extra_groups=[])
        check(result.returncode != 0 and "Not for this program" in result.stderr, result.stderr)
        result = switch()
        equal((result.returncode, result.stdout), (0, "keys moved: 1, lost: 0\n"), result.stderr)
        equal(settings.status()["backend"], "software")
        system.control("tee off")
        equal((system.login()[0], key_now(), wallet(system)), (0, key, password))
    finally:
        shutil.rmtree("/etc/keyhold/conf.d")
        shutil.rmtree("/usr/lib/keyhold/conf.d")


def protection_without_the_chip(system):
    """Only while the chip does not work, only for the programs of the settings, and with the code typed each time."""
    stranger, agent, _, password, key = ready(system)
    settings = system.client("/usr/bin/testsettings")
    for method, secrets in (("BeginWithoutChip", [PIN]), ("LeaveChip", [system.code, "2222"]), ("ReturnToChip", [PIN]), ("TryBackend", [])):
        equal(error(stranger.setting(method, *secrets)), "Denied", method)
    reply = settings.setting("TryBackend")
    equal(reply.get("result"), [True], reply)
    equal(error(settings.setting("LeaveChip", system.code, "2222")), "ChipWorks")
    system.control("tee off")
    system.restart()
    equal(settings.setting("TryBackend")["result"], [False])
    equal((system.login()[0], system.login(system.code)[0]), (7, 0))
    equal(error(settings.setting("LeaveChip", "", "2222")), "BadCode")
    equal(error(stranger.setting("LeaveChip", system.code, "2222")), "Denied")
    equal(settings.setting("LeaveChip", system.code, "2222")["result"][0], {"wallet": True, "restored": 1, "not-restored": 0})
    status = settings.status()
    equal((status["without-chip"], status["backend"], status["problem"]), (True, "software", ""))
    equal(error(settings.setting("ReturnToChip", "2222")), "Unavailable")

    def key_now():
        agent = system.agent()
        value = get(agent, system.client(), "2222")
        agent.close()
        return value
    agent.close()
    equal((system.login("2222")[0], system.login()[0], key_now(), wallet(system)), (0, 7, key, password))
    # the chip is back, and nothing moves by itself
    system.control("ok")
    system.restart()
    equal((system.login("2222")[0], settings.status()["without-chip"]), (0, True))
    equal(error(settings.setting("ReturnToChip", "9999")), "WrongPin")
    equal(settings.setting("ReturnToChip", "2222")["result"][0], {"wallet": True, "restored": 1, "not-restored": 0})
    equal((settings.status()["without-chip"], settings.status()["backend"]), (False, "simulator"))
    equal((system.login("2222")[0], key_now(), wallet(system)), (0, key, password))


def offline_tool(system):
    _, _, _, password, key = ready(system)
    code = system.code
    copy = "/tmp/copy.json"
    shutil.copy(f"{STATE}/1000.json", copy)
    os.chmod(copy, 0o644)
    system.stop_daemon()

    def tool(*arguments, typed=code):
        # as bytes: reading it as text would change a \r in a key
        result = subprocess.run([f"{BUILD}/keyholdctl", "recover", copy, *arguments], input=typed.encode() + b"\n",
                                capture_output=True, user=1001, group=1001, extra_groups=[], cwd="/", env={}, check=False)
        return result.returncode, result.stdout.decode("latin-1"), result.stderr.decode("latin-1")
    equal(tool()[0], 0)
    check("org.test.app" in tool()[1] and "vault" in tool()[1] and password not in tool()[1])
    equal(tool("--wallet")[:2], (0, password + "\n"))
    equal(tool("--key", "org.test.app", "vault")[:2], (0, key.encode("latin-1").hex() + "\n"))
    equal(tool("--key", "org.test.app", "vault", "--raw")[:2], (0, key))
    # and without any of our code, as docs/store.md tells it
    with open("/src/docs/store.md", encoding="utf-8") as file:
        script = file.read().split("```python\n")[1].split("```")[0]
    script = script.replace("1000.json", copy).replace("ABCDEFGHJKMN", code.replace("-", ""))
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)
    equal(result.stdout, f"{password}\norg.test.app vault {key.encode('latin-1').hex()}\n")
    check(tool("--key", "org.test.app", "missing")[0] != 0)
    check(tool("--wallet", typed="0000-0000-0000")[0] != 0)
    check("typing error" in tool("--wallet", typed=code[:-1] + ("7" if code[-1] == "8" else "8"))[2])


def command_line(system):
    _, agent, app, password, key = ready(system)

    def tool(*arguments, typed=""):
        return subprocess.run([f"{BUILD}/keyholdctl", *arguments], input=typed, text=True, capture_output=True, user=1000,
                              group=1000, extra_groups=[], cwd="/", env={}, check=False)
    check("unlocked" in tool("status").stdout and "backend:        simulator\n" in tool("status").stdout)
    check("recovery code opens" in tool("benchmark").stdout)
    result = tool("change-pin", typed=f"{PIN}\n2222\n2223\n")
    check(result.returncode != 0 and "not the same" in result.stderr)
    equal(tool("change-pin", typed=f"{PIN}\n2222\n2222\n").returncode, 0)
    equal(get(agent, app, "2222"), key)
    result = tool("start-over", typed="9999\n")
    check(result.returncode != 0 and "Wrong PIN" in result.stderr, result.stderr)
    equal(wallet(system), password)


def start_over(system):
    settings, agent, app, password, _ = ready(system)
    number = app.begin_key("CreateKey", "private", recoverable=False)
    agent.approve()
    app.key(number)
    system.control("wipe")
    equal(error(settings.setting("StartOver", PIN)), "Unavailable")
    equal(settings.setting("Restore", system.code, PIN)["result"][0]["not-restored"], 1)
    equal(error(app.wait(app.begin_key("GetKey", "private"))), "KeyLost")
    status = settings.status()
    equal((status["problem"], status["lost-keys"]), ("", [["org.test.app", "private"]]), "nothing the user could still repair")
    equal(error(settings.setting("StartOver", PIN)), None)
    equal(settings.status()["problem"], "")
    equal(wallet(system), password, "only what is lost goes")
    equal(error(app.wait(app.begin_key("GetKey", "private"))), "NotFound")
    check(any(name.count(".") == 2 and "previous" not in name for name in os.listdir(STATE)), "the store before is kept")


main([status, set_up_without_asking_for_the_pin, files_of_the_manufacturer, the_pin_is_nowhere, pin_change, guessing_through_the_settings, locked_account, two_pages_with_a_code,
      number_of_a_deleted_user, login_that_does_not_ask_keyhold,
      crash_while_the_code_is_made, crash_during_a_pin_change, recovery, forgotten_pin, another_backend, protection_without_the_chip, offline_tool, command_line, start_over], sys.argv[1:])
