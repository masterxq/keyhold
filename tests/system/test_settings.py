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


def new_code(settings, pin=PIN):
    code = settings.setting("BeginRecovery", pin)["result"][0]["secret"]
    equal(error(settings.call(SETTINGS, "ConfirmRecovery", "(uh)", 3, {"secret": code[15:].lower()})), None)
    return code


def status(system):
    client = system.client("/usr/bin/noentry")
    before = client.status()
    equal((before["pin-set"], before["unlocked"], before["recovery-set"], before["problem"], before["backend"]),
          (True, False, False, "", "simulator"))
    system.login()
    wait_for(lambda: "StatusChanged" in client.signals)
    check(client.status()["unlocked"])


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


def guessing_through_the_settings(system):
    settings, *_ = ready(system)
    replies = [settings.setting("ChangePin", f"{i:04}", "2222") for i in range(6)]
    equal([error(reply) for reply in replies], ["WrongPin"] * 4 + ["LockedOut"] * 2)
    check(0 < int(replies[-1]["message"]) <= 30)
    for method in ("BeginRecovery", "StartOver"):
        equal(error(settings.setting(method, PIN)), "LockedOut", method)
    # the lock screen has its own count
    equal(system.login()[0], 0)


def crash_during_a_pin_change(system):
    _, agent, app, password, key = ready(system)
    points = subprocess.run([f"{BUILD}/keyholdd", "--crash-points"], capture_output=True, text=True, check=True).stdout.split()
    pin = PIN
    for i, point in enumerate(points):
        new = f"20{i:02}"
        settings = system.client("/usr/bin/noentry")
        system.crash_at(point)
        reply = settings.setting("ChangePin", pin, new)
        if system.daemon.poll() is None:
            # it was keyhold-account that died, or the point is not on this way
            check(point.startswith("account-") or not os.path.exists(f"{RUN}/crash-at") or error(reply) is None, point)
            if os.path.exists(f"{RUN}/crash-at"):
                os.unlink(f"{RUN}/crash-at")
            system.stop_daemon()
        system.start_daemon()
        agent.close()
        agent, app = system.agent(), system.client()
        accepted = [candidate for candidate in (pin, new) if system.login(candidate, uid=0, program=sys.executable)[0] == 0]
        equal(len(accepted), 1, f"{point}: PINs of the account")
        pin = accepted[0]
        equal(wallet(system), password, point)
        equal(get(agent, app, pin), key, point)


def silent_hardware_during_a_pin_change(system):
    settings, agent, app, password, key = ready(system)
    system.control("tee off")
    equal(error(settings.setting("ChangePin", PIN, "2222")), None)
    equal(error(settings.setting("ChangePin", "2222", "3333")), None)
    equal(system.login("3333")[0], 0)
    system.restart()
    equal(system.login("3333")[0], 0)
    equal(wallet(system), password)
    system.control("ok")
    agent.close()
    agent = system.agent()
    equal(get(agent, app, "3333"), key)


def recovery(system):
    settings, agent, app, password, key = ready(system)
    equal(error(settings.setting("BeginRecovery", "9999")), "WrongPin")
    code = settings.setting("BeginRecovery", PIN)["result"][0]["secret"]
    equal((len(code), code[4], code[9], code[14]), (19, "-", "-", "-"))
    equal(error(settings.call(SETTINGS, "ConfirmRecovery", "(uh)", 0, {"secret": "U"})), "WrongCode")
    check(not settings.status()["recovery-set"])
    equal(error(settings.call(SETTINGS, "ConfirmRecovery", "(uh)", 0, {"secret": code[:4]})), None)
    now = settings.status()
    check(now["recovery-set"] and abs(now["recovery-created"] - time.time()) < 10)
    second = new_code(settings)
    typo = ("8" if second[0] == "7" else "7") + second[1:]
    equal(settings.setting("CheckCode", second.replace("-", " ").lower())["result"], [True])
    equal(settings.setting("CheckCode", typo)["result"], [False])
    # another device: a copy of the store, other hardware, another PIN
    system.stop_daemon()
    system.control("wipe")
    subprocess.run(["chpasswd"], input="user:5555\n", text=True, check=True)
    system.start_daemon()
    system.login("5555")
    equal(settings.status()["unlocked"], False)
    equal(error(settings.setting("Restore", typo, "5555")), "BadCode")
    equal(error(settings.setting("Restore", code, "5555")), "WrongCode")
    waiting = system.wallet()
    number = waiting.begin(WALLET, "GetPassword")
    equal(settings.setting("Restore", second, "5555")["result"], [{"wallet": True, "restored": 1, "not-restored": 0}])
    equal(waiting.key(number), password)
    agent.close()
    equal(get(system.agent(), app, "5555"), key)


def offline_tool(system):
    settings, _, _, password, key = ready(system)
    code = new_code(settings)
    copy = "/tmp/copy.json"
    shutil.copy(f"{STATE}/1000.json", copy)
    os.chmod(copy, 0o644)
    system.stop_daemon()

    def tool(*arguments, typed=code):
        result = subprocess.run([f"{BUILD}/keyholdctl", "recover", copy, *arguments], input=typed + "\n", text=True,
                                capture_output=True, user=1001, group=1001, extra_groups=[], cwd="/", env={}, check=False,
                                encoding="latin-1")
        return result.returncode, result.stdout, result.stderr
    equal(tool()[0], 0)
    check("org.test.app" in tool()[1] and "vault" in tool()[1] and password not in tool()[1])
    equal(tool("--wallet")[:2], (0, password + "\n"))
    equal(tool("--key", "org.test.app", "vault")[:2], (0, key.encode("latin-1").hex() + "\n"))
    equal(tool("--key", "org.test.app", "vault", "--raw")[:2], (0, key))
    check(tool("--key", "org.test.app", "missing")[0] != 0)
    check(tool("--wallet", typed="0000-0000-0000-0000")[0] != 0)
    check("typing error" in tool("--wallet", typed=code[:-1] + ("7" if code[-1] == "8" else "8"))[2])


def command_line(system):
    _, agent, app, password, key = ready(system)

    def tool(*arguments, typed=""):
        return subprocess.run([f"{BUILD}/keyholdctl", *arguments], input=typed, text=True, capture_output=True, user=1000,
                              group=1000, extra_groups=[], cwd="/", env={}, check=False)
    check("unlocked" in tool("status").stdout)
    result = tool("change-pin", typed=f"{PIN}\n2222\n2223\n")
    check(result.returncode != 0 and "not the same" in result.stderr)
    equal(tool("change-pin", typed=f"{PIN}\n2222\n2222\n").returncode, 0)
    equal(get(agent, app, "2222"), key)
    result = tool("start-over", typed="9999\n")
    check(result.returncode != 0 and "Wrong PIN" in result.stderr, result.stderr)
    equal(wallet(system), password)


def start_over(system):
    settings, _, app, password, _ = ready(system)
    system.control("wipe")
    equal(error(app.wait(app.begin_key("GetKey"))), "KeyLost")
    equal(error(settings.setting("StartOver", PIN)), None)
    equal(settings.status()["problem"], "")
    equal(wallet(system), password, "only what is lost goes")
    equal(error(app.wait(app.begin_key("GetKey"))), "NotFound")
    check(any(name.count(".") == 2 and "previous" not in name for name in os.listdir(STATE)), "the store before is kept")


main([status, pin_change, guessing_through_the_settings, crash_during_a_pin_change, silent_hardware_during_a_pin_change,
      recovery, offline_tool, command_line, start_over], sys.argv[1:])
