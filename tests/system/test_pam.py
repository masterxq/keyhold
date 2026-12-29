# SPDX-License-Identifier: GPL-3.0-or-later
"""pam_keyhold in a stack as pam-auth-update makes it. PAM: 0 success, 7 wrong, 11 too many tries, 20 password unchanged."""
import os
import signal
import socket
import subprocess
import sys
import threading
import time

from harness import NAME, PIN, RUN, check, equal, main, wait_for

LOCK_SCREEN = NAME + ".LockScreen"
NOT_NOW = "The PIN cannot be checked right now. Enter the recovery code."


def seen():
    """What the module behind it got as passwords, one after the other."""
    with open("/tmp/seen", encoding="utf-8") as file:
        return file.read().replace("\0", "")


def screen(client):
    return client.call(LOCK_SCREEN, "GetState")["result"][0]


def account_that_is_not_set_up(system):
    result = system.pam(PIN)
    equal((result["result"], result["questions"], result["texts"]), (0, ["Password: "], []))
    equal((system.pam("9999")["result"], seen()), (7, PIN))
    # also with nobody there, and as fast
    system.stop_daemon()
    os.unlink(f"{RUN}/unlock.sock")
    result = system.pam(PIN)
    check(result["result"] == 0 and result["seconds"] < 0.5, result)


def account_that_is_set_up(system):
    system.set_up()
    for uid, program in ((1000, "/usr/bin/testgreeter"), (0, sys.executable)):
        result = system.pam(PIN, uid=uid, program=program)
        equal((result["result"], result["questions"], result["texts"]), (0, ["Password: "], []))
        result = system.pam("9999", uid=uid, program=program)
        equal((result["result"], result["delay"] > 1, result["texts"]), (7, True, []))
        check(result["seconds"] < 0.5, result)
        equal(system.pam(system.code, uid=uid, program=program)["result"], 0)
    equal(system.pam("")["result"], 7)
    equal(system.pam("1" * 511)["result"], 7)
    # the modules behind it get what was typed, and none asks again
    equal(seen(), (PIN + system.code) * 2)
    # any other program of the user: the code only
    result = system.pam(PIN, program="/usr/bin/noentry")
    equal((result["result"], result["texts"]), (7, [NOT_NOW]))
    check(result["seconds"] < 0.5, result)
    equal(system.pam(system.code, program="/usr/bin/noentry")["result"], 0)


def lockout(system):
    system.set_up()
    client = system.client("/usr/bin/noentry")
    for _ in range(4):
        equal(system.pam("9999")["result"], 7)
    result = system.pam("9999")
    equal(result["result"], 11)
    check("seconds" in result["texts"][0] and "recovery code" in result["texts"][0], result)
    state = screen(client)
    check(25 <= state["locked-out"] <= 30 and not state["code-needed"], state)
    check("StateChanged" in client.signals)
    equal(system.pam(PIN)["result"], 11)
    equal(system.pam(system.code.lower())["result"], 0)
    system.control("clock 31")
    equal(system.pam(PIN)["result"], 0)
    equal(screen(client), {"locked-out": 0, "code-needed": False})


def backend_is_silent_or_forgot(system):
    system.set_up()
    client = system.client("/usr/bin/noentry")
    for fault in ("tee off", "hang begin", "hang verify", "wipe gatekeeper"):
        system.control(fault)
        result = system.pam(PIN)
        equal((result["result"], result["texts"]), (7, [NOT_NOW]), fault)
        check(screen(client)["code-needed"], fault)
        check(result["seconds"] < 11, f"{fault}: {result}")
        # typed carelessly; behind it goes the form that /etc/shadow knows
        result = system.pam(system.code.lower().replace("-", " "))
        equal((result["result"], result["texts"]), (0, []), fault)
        client.signals.clear()
        system.control("ok")
        if fault == "tee off":
            wait_for(lambda: "StateChanged" in client.signals, 15, "the lock screen does not hear that the PIN works again")
            equal(screen(client)["code-needed"], False)
        if not fault.startswith("wipe"):
            equal(system.pam(PIN)["result"], 0, fault)
            equal(screen(client)["code-needed"], False)


def backend_starts_late(system):
    """A chip that comes up after keyhold is no broken one: the PIN waits for it, and nobody asks for the code."""
    system.set_up()
    client = system.client("/usr/bin/noentry")
    system.control("tee off")
    system.restart()
    timer = threading.Timer(6, lambda: system.control("tee on"))
    timer.start()
    result = system.pam(PIN)
    equal((result["result"], result["texts"]), (0, []))
    check(5 < result["seconds"] < 9, result)
    equal(screen(client)["code-needed"], False)
    timer.join()
    # a wrong one is wrong, and a code does not wait
    system.control("tee off")
    system.restart()
    result = system.pam(system.code)
    equal((result["result"], result["seconds"] < 3), (0, True), result)
    threading.Timer(3, lambda: system.control("tee on")).start()
    equal(system.pam("9999")["result"], 7)
    # it never comes: the code is asked for in time
    system.control("tee off")
    system.restart()
    begin = time.monotonic()
    result = system.pam(PIN)
    equal((result["result"], result["texts"]), (7, [NOT_NOW]))
    check(12 < time.monotonic() - begin < 20, result)
    check(screen(client)["code-needed"], "the lock screen asks for the code")
    # who looks at the lock screen sees at once that it is back
    system.control("tee on")
    time.sleep(1.1)
    screen(client)
    wait_for(lambda: not screen(client)["code-needed"], 1.5, "the lock screen does not hear that the PIN works again")


def disk_without_space(system):
    """The PIN goes on, and wrong ones count: whoever has to make room must get in first."""
    small = "/tmp/small"
    os.makedirs(small, exist_ok=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=256k", "none", small], check=True)

    def backend():
        if os.path.exists(f"{RUN}/backend/software.sock"):
            os.unlink(f"{RUN}/backend/software.sock")
        process = system.start("keyhold-software", f"{RUN}/backend/software.sock", small)
        wait_for(lambda: os.path.exists(f"{RUN}/backend/software.sock"))
        return process
    try:
        system.processes[1].kill()
        system.processes[1].wait()
        software = backend()
        with open("/etc/keyhold/keyhold.conf") as file:
            text = file.read()
        with open("/etc/keyhold/keyhold.conf", "w") as file:
            file.write(text.replace("Backend=simulator", "Backend=software"))
        system.restart()
        system.set_up()
        with open(f"{small}/rest", "wb", buffering=0) as file:
            try:
                while file.write(b"x" * 512):
                    pass
            except OSError:
                pass
        equal(system.client("/usr/bin/noentry").status()["backend"], "software")
        equal([system.pam(text)["result"] for text in (PIN, "9999", PIN)], [0, 7, 0])
        equal([system.pam("9999")["result"] for _ in range(5)], [7, 7, 7, 7, 11])
        software.kill()
        software.wait()
        backend()
        equal((system.pam(PIN)["result"], system.pam(system.code)["result"]), (11, 0), "the count is on the disk")
    finally:
        subprocess.run(["umount", "-l", small], check=True)


def keyhold_is_silent(system):
    system.set_up()
    os.kill(system.daemon.pid, signal.SIGSTOP)
    result = system.pam(PIN)
    equal((result["result"], result["texts"]), (7, [NOT_NOW]))
    check(4.5 < result["seconds"] < 6, result)
    result = system.pam(system.code.lower())
    equal((result["result"], seen()), (0, system.code))
    os.kill(system.daemon.pid, signal.SIGCONT)
    equal(system.pam(PIN)["result"], 0)
    system.stop_daemon()
    os.unlink(f"{RUN}/unlock.sock")
    result = system.pam(PIN)
    check(result["result"] == 7 and result["seconds"] < 0.5, result)
    result = system.pam(system.code)
    check(result["result"] == 0 and result["seconds"] < 1.5, result)


def pin_typed_during_a_crash(system):
    """The socket belongs to systemd, so it stays; here the test holds it."""
    system.set_up()
    system.stop_daemon()
    os.unlink(f"{RUN}/unlock.sock")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(f"{RUN}/unlock.sock")
    os.chmod(f"{RUN}/unlock.sock", 0o666)
    listener.listen(16)

    def start():
        script = "exec env LISTEN_PID=$$ LISTEN_FDS=1 LISTEN_FDNAMES=unlock /build/keyholdd 3<&60"
        os.dup2(listener.fileno(), 60)
        system.daemon = subprocess.Popen(["bash", "-c", script], env=system.environment, pass_fds=[60], stdout=system.log,
                                         stderr=system.log)
        system.processes.append(system.daemon)

    def login(results):
        thread = threading.Thread(target=lambda: results.append(system.pam(PIN)))
        thread.start()
        return thread

    # not there yet
    results = []
    thread = login(results)
    time.sleep(1)
    start()
    thread.join()
    equal((results[0]["result"], results[0]["texts"]), (0, []))
    # dies while it works on it
    system.control("delay finish 1000")
    results = []
    thread = login(results)
    time.sleep(0.6)
    system.daemon.kill()
    system.daemon.wait()
    system.control("ok")
    start()
    thread.join()
    equal((results[0]["result"], results[0]["texts"]), (0, []))
    listener.close()


def from_another_machine(system):
    system.set_up()
    for _ in range(8):
        equal(system.pam("9999", "login", "192.0.2.1", uid=0, program=sys.executable)["result"], 7)
    result = system.pam(PIN, "login", "192.0.2.1", uid=0, program=sys.executable)
    equal((result["result"], result["delay"] > 1), (7, True))
    equal(system.pam(system.code.lower(), "login", "192.0.2.1", uid=0, program=sys.executable)["result"], 0)
    equal(system.pam(PIN)["result"], 0, "no tries used up")
    equal(system.pam(PIN, "login", socket.gethostname(), uid=0, program=sys.executable)["result"], 0, "sudo")


def module_is_missing_or_broken(system):
    """Half an update: the lines are there, the module is not."""
    for service in ("login-missing", "login-broken"):
        equal(system.pam(PIN, service=service, uid=0, program=sys.executable)["result"], 0, service)
    system.set_up()
    for service in ("login-missing", "login-broken"):
        equal(system.pam(PIN, service=service)["result"], 7, service)
        result = system.pam(system.code, service=service)
        equal((result["result"], result["questions"]), (0, ["Password: "]), service)


def passwd(answers, uid):
    """The real program, which is setuid, over its own service."""
    result = subprocess.run(["passwd", "user"], input="\n".join(answers) + "\n", text=True, capture_output=True, user=uid,
                            group=uid, extra_groups=[], cwd="/", env={"PATH": "/usr/bin:/bin"}, check=False)
    return result.returncode, result.stderr


def change_with_passwd(system):
    with open("/etc/pam.d/passwd", "w") as file, open("/etc/pam.d/login-test") as stack:
        file.write(stack.read())
    # not set up: as ever, by the user and by root
    equal(passwd([PIN, "4321pin", "4321pin"], 1000)[0], 0)
    equal(system.pam("4321pin")["result"], 0)
    check(passwd(["4321pin", "one-more", "another"], 1000)[0] != 0)
    equal(system.pam("4321pin")["result"], 0)
    equal(passwd(["rootpin1", "rootpin1"], 0)[0], 0)
    equal(system.pam("rootpin1")["result"], 0)
    system.set_up("rootpin1")
    with open("/etc/shadow") as file:
        before = file.read()
    equal(passwd(["rootpin1", "2222", "2222"], 1000)[0], 0)
    equal((system.pam("2222")["result"], system.pam("rootpin1")["result"], system.pam(system.code)["result"]), (0, 7, 0))
    code, text = passwd(["9999", "3333", "3333"], 1000)
    check(code != 0, text)
    check(passwd(["2222", "3", "3"], 1000)[0] != 0, "too short")
    system.control("tee off")
    code, text = passwd(["2222", "3333", "3333"], 1000)
    check(code != 0 and "cannot be changed" in text, text)
    system.control("ok")
    code, text = passwd(["3333", "3333"], 0)
    check(code != 0 and "known to keyhold only" in text, text)
    result = subprocess.run(["chpasswd"], input="other:2222\n", text=True, capture_output=True, check=False)
    equal(system.pam("2222")["result"], 0)
    with open("/etc/shadow") as file:
        after = file.read()
    equal([line for line in after.splitlines() if line.startswith("user:")],
          [line for line in before.splitlines() if line.startswith("user:")], f"/etc/shadow {result.stderr}")


main([account_that_is_not_set_up, account_that_is_set_up, lockout, backend_is_silent_or_forgot, backend_starts_late, disk_without_space, keyhold_is_silent,
      pin_typed_during_a_crash, from_another_machine, module_is_missing_or_broken, change_with_passwd], sys.argv[1:])
