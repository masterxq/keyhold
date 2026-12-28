# SPDX-License-Identifier: GPL-3.0-or-later
import os
import signal
import subprocess
import sys
import time

from harness import (APPS, HERE, NAME, PIN, RUN, STATE, WALLET, check, equal, error, main, wait_for)


def ask(wallet):
    return wallet.begin(WALLET, "GetPassword")


def waits_for_the_first_pin(system):
    wallet = system.wallet()
    first = ask(wallet)
    second = ask(wallet)
    time.sleep(0.5)
    check(not wallet.done(first))
    equal(system.login("9999")[0], 7, "wrong PIN")
    time.sleep(0.5)
    check(not wallet.done(first))
    equal(system.login()[0], 0)
    password = wallet.key(first)
    equal(len(password), 43)
    equal(wallet.key(second), password)
    equal(wallet.key(ask(wallet)), password)
    # its own restart, then one of the machine
    wallet.close()
    wallet = system.wallet()
    equal(wallet.key(ask(wallet)), password)
    system.restart()
    number = ask(wallet)
    system.login()
    equal(wallet.key(number), password)


def restart_while_someone_waits(system):
    wallet = system.wallet()
    number = ask(wallet)
    system.stop_daemon()
    check("error" in wallet.wait(number), "an end of keyholdd ends the call, so that the wallet can ask again")
    system.start_daemon()
    number = ask(wallet)
    system.login()
    equal(len(wallet.key(number)), 43)


def session_survives_a_restart(system):
    """systemd keeps what keyholdd leaves with it; here the test does."""
    import socket
    system.stop_daemon()
    path = f"{RUN}/notify"
    notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    notify.bind(path)
    notify.settimeout(0.3)
    store = {}

    def collect():
        while True:
            try:
                text, fds, _, _ = socket.recv_fds(notify, 4096, 4)
            except TimeoutError:
                return
            lines = dict(line.split("=", 1) for line in text.decode().split("\n") if "=" in line)
            if "FDSTORE" in lines:
                store[lines["FDNAME"]] = fds[0]
            if "FDSTOREREMOVE" in lines:
                os.close(store.pop(lines["FDNAME"]))

    def start():
        names = list(store)
        arguments = []
        # descriptors from 3 on, and LISTEN_PID of the process itself
        for i, name in enumerate(names):
            os.dup2(store[name], 60 + i)
            arguments.append(f"{3 + i}<&{60 + i}")
        script = f'exec env LISTEN_PID=$$ LISTEN_FDS={len(names)} LISTEN_FDNAMES={":".join(names)} /build/keyholdd ' + " ".join(arguments)
        system.daemon = subprocess.Popen(["bash", "-c", script], env={**system.environment, "NOTIFY_SOCKET": path},
                                         pass_fds=[60 + i for i in range(len(names))], stdout=system.log, stderr=system.log)
        system.processes.append(system.daemon)
        system.wait_name(True)

    os.unlink(f"{RUN}/unlock.sock")
    system.control("finger add")
    start()
    system.unlock()
    wallet = system.wallet()
    password = wallet.key(ask(wallet))
    collect()
    equal([name.split("-")[:2] for name in store], [["session", "1000"]])
    system.stop_daemon()
    os.unlink(f"{RUN}/unlock.sock")
    start()
    equal(wallet.key(ask(wallet)), password)
    # the finger is still ready too
    agent = system.agent()
    app = system.client()
    number = app.begin_key("CreateKey")
    check(agent.shown()["finger"])
    system.finger("match")
    equal(len(app.key(number)) > 0, True)
    collect()
    equal(len(store), 1)
    with open(f"/proc/{system.daemon.pid}/cmdline", "rb") as file:
        check(password.encode() not in file.read())


def caller_leaves(system):
    wallet = system.wallet()
    ask(wallet)
    wallet.close()
    other = system.wallet()
    number = ask(other)
    system.login()
    equal(len(other.key(number)), 43)


def users_are_apart(system):
    mine = system.wallet()
    theirs = system.wallet(1001)
    first, second = ask(mine), ask(theirs)
    equal(system.login()[0], 0)
    password = mine.key(first)
    check(not theirs.done(second))
    equal(system.login("2222", 1001, user="other")[0], 0)
    check(theirs.key(second) != password)
    # nobody but root speaks for someone else
    third = system.client("/usr/bin/noentry", 1001)
    system.restart()
    number = ask(mine)
    third.wait(third.send(unlock=[1000, PIN]))
    time.sleep(0.5)
    check(not mine.done(number))
    equal(system.login(program=sys.executable, uid=0)[0], 0)
    equal(mine.key(number), password)


def account_without_password(system):
    subprocess.run(["passwd", "-q", "-d", "user"], check=True)
    wallet = system.wallet()
    password = wallet.key(ask(wallet))
    app = system.client()
    equal(error(app.wait(app.begin_key("CreateKey"))), "NotSetUp")
    subprocess.run(["chpasswd"], input=f"user:{PIN}\n", text=True, check=True)
    number = ask(wallet)
    system.login()
    equal(wallet.key(number), password)


def login_never_depends_on_keyhold(system):
    equal(system.login()[0], 0)
    os.kill(system.daemon.pid, signal.SIGSTOP)
    for _ in range(3):
        code, seconds = system.login()
        equal(code, 0)
        check(seconds < 1, f"hung: {seconds} s")
    flood = subprocess.run([sys.executable, "-c", """
import socket
while True:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.setblocking(False)
    s.connect("/run/keyhold/unlock.sock")
"""], capture_output=True)
    check(b"BlockingIOError" in flood.stderr)
    hold = subprocess.Popen([sys.executable, "-c", """
import socket, time
keep = []
try:
    while True:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        s.setblocking(False)
        s.connect("/run/keyhold/unlock.sock")
        keep.append(s)
except BlockingIOError:
    print("full", flush=True)
    time.sleep(60)
"""], stdout=subprocess.PIPE)
    hold.stdout.readline()
    code, seconds = system.login()
    equal(code, 0)
    check(seconds < 1, f"full queue: {seconds} s")
    hold.kill()
    hold.wait()
    os.kill(system.daemon.pid, signal.SIGCONT)
    system.stop_daemon()
    code, seconds = system.login()
    equal(code, 0)
    check(seconds < 1, f"gone: {seconds} s")
    os.unlink(f"{RUN}/unlock.sock")
    code, seconds = system.login()
    equal(code, 0)
    check(seconds < 1, f"missing: {seconds} s")


def guessing_is_slow_and_does_not_hold_up_the_real_pin(system):
    guesser = system.client("/usr/bin/noentry")
    for i in range(60):
        guesser.wait(guesser.send(unlock=[1000, f"{i:04}"]))
    wallet = system.wallet()
    number = ask(wallet)
    begin = time.monotonic()
    equal(system.login()[0], 0)
    wallet.key(number)
    check(time.monotonic() - begin < 3, "the lock screen comes first")

    # without a lock screen the real one waits, but is not lost
    system.restart()
    begin = time.monotonic()
    for pin in ("0001", "0002", PIN):
        guesser.wait(guesser.send(unlock=[1000, pin]))
    number = ask(wallet)
    wallet.key(number)
    check(time.monotonic() - begin >= 4, "two wrong ones cost two pauses")

    # the lock screen itself does not get to guess faster
    system.restart()
    greeter = system.client("/usr/bin/testgreeter")
    begin = time.monotonic()
    for pin in ("0001", "0002", PIN):
        greeter.wait(greeter.send(unlock=[1000, pin]))
    wallet.key(ask(wallet))
    check(time.monotonic() - begin >= 4, "pauses for the lock screen as well")


def dead_backend(system):
    for fault in ("tee off", "hang enroll", "hang begin"):
        system.control("ok")
        system.control(fault)
        system.restart()
        wallet = system.wallet()
        number = ask(wallet)
        begin = time.monotonic()
        system.login()
        wallet.key(number)
        check(time.monotonic() - begin < 3, f"{fault} holds up the wallet")


def nothing_leaks(system):
    """PINs, codes and keys are in no log, no message on the bus, no argument, no environment, no file."""
    monitor = subprocess.Popen(["dbus-monitor", "--system", "--binary"], stdout=open("/tmp/bus", "wb"),
                               stderr=subprocess.DEVNULL)
    system.processes.append(monitor)
    time.sleep(0.5)
    system.control("finger add")
    subprocess.run(["chpasswd"], input="user:481516\n", text=True, check=True)
    system.login("990099")
    system.unlock("481516")
    wallet = system.wallet()
    secrets = ["481516", "990099", "2342230", "880088", wallet.key(ask(wallet))]
    agent = system.agent()
    app = system.client()
    number = app.begin_key("CreateKey")
    agent.shown()
    agent.pin("880088")
    agent.state("checking")
    agent.state("pin-wrong")
    agent.pin("481516")
    app.key(number)
    settings = system.client("/usr/bin/noentry")
    code = settings.setting("BeginRecovery", "481516")["result"][0]["secret"]
    settings.call(NAME + ".Settings", "ConfirmRecovery", "(uh)", 1, {"secret": code[5:9]})
    secrets += [code, code.replace("-", "")]
    settings.setting("ChangePin", "481516", "2342230")
    processes = [p.pid for p in system.processes[:4]] + [system.daemon.pid]
    texts = {"log": system.logs().encode()}
    for pid in processes:
        for name in ("cmdline", "environ"):
            with open(f"/proc/{pid}/{name}", "rb") as file:
                texts[f"{name} of {pid}"] = file.read()
        with open(f"/proc/{pid}/limits", encoding="utf-8") as file:
            check([line for line in file if line.startswith("Max core file size") and line.split()[4:6] == ["0", "0"]], "core dumps")
    monitor.terminate()
    monitor.wait()
    with open("/tmp/bus", "rb") as file:
        texts["bus"] = file.read()
    check(b"SubmitPin" in texts["bus"], "the monitor works")
    for name in os.listdir(STATE):
        equal(os.stat(f"{STATE}/{name}").st_mode & 0o777, 0o600, name)
        with open(f"{STATE}/{name}", "rb") as file:
            texts[name] = file.read()
    for where, text in texts.items():
        for secret in secrets:
            check(secret.encode() not in text, f"{secret} is in {where}")


main([waits_for_the_first_pin, restart_while_someone_waits, session_survives_a_restart, caller_leaves, users_are_apart,
      account_without_password, login_never_depends_on_keyhold, guessing_is_slow_and_does_not_hold_up_the_real_pin,
      dead_backend, nothing_leaks], sys.argv[1:])
