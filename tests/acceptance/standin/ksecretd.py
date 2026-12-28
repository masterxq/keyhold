#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stand-in for the ksecretd that waits: the unmodified one without a visible window, whose password dialogs this program
answers once keyhold hands out the wallet password. kwalletd6 stays as it is, with its 25 s."""
import fcntl
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

import dbus

FOLDER = os.path.expanduser("~/.local/share/kwalletd")
WALLET, MARK = FOLDER + "/kdewallet.kwl", FOLDER + "/.keyhold-standin"
PASSWORD_FILE = os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "standin-wallet-password")
MISTAKE = ""
if os.path.exists("/etc/keyhold-standin"):
    MISTAKE = dict(x.strip().split("=", 1) for x in open("/etc/keyhold-standin") if "=" in x).get("MISTAKE", "")


def ask():
    while True:
        try:
            return ask_once()
        except dbus.DBusException:
            time.sleep(0.3)  # the service is away, or comes back


def ask_once():
    proxy = dbus.SystemBus().get_object("io.github.masterxq.Keyhold1", "/io/github/masterxq/Keyhold1")
    fd = proxy.GetPassword(dbus_interface="io.github.masterxq.Keyhold1.Wallet", timeout=2 ** 31 // 1000 - 1).take()
    with os.fdopen(fd) as f:
        return f.read()


def dump(password):
    out = subprocess.run(["wallet-dump", password], capture_output=True, text=True).stdout
    return json.loads(out or "{}")


def pam_login(password):
    """Starts ksecretd with the wallet already open, or creates the wallet."""
    os.makedirs(FOLDER, mode=0o700, exist_ok=True)
    salt = FOLDER + "/kdewallet.salt"
    if not os.path.exists(salt) or not os.path.exists(WALLET):
        with open(salt, "wb") as f:
            f.write(os.urandom(56))
    key = hashlib.pbkdf2_hmac("sha512", password.encode(), open(salt, "rb").read(), 50000, 56)
    read, write = os.pipe()
    os.write(write, key)
    os.close(write)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind("\0standin-%d" % os.getpid())
    listener.listen(1)
    if os.fork() == 0:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        for _ in range(100):
            try:
                s.connect("\0standin-%d" % os.getppid())
                break
            except OSError:
                time.sleep(0.02)
        os._exit(0)
    os.set_inheritable(read, True)
    os.set_inheritable(listener.fileno(), True)
    os.environ["PAM_KWALLET5_LOGIN"] = "1"
    os.execv("/usr/bin/ksecretd", ["ksecretd", "--pam-login", str(read), str(listener.fileno())])


def start_hidden():
    """The unmodified ksecretd without a visible window; clients/answerer.cpp fills in its dialogs."""
    return subprocess.Popen(["/usr/bin/ksecretd"], env=dict(
        os.environ, QT_QPA_PLATFORM="offscreen", LD_PRELOAD="/usr/local/lib/acceptance/standin-answerer.so",
        STANDIN_PASSWORD_FILE=PASSWORD_FILE))


def answer_with(password):
    with open(PASSWORD_FILE + ".new", "w") as f:
        f.write(password)
    os.rename(PASSWORD_FILE + ".new", PASSWORD_FILE)


def main():
    os.makedirs(FOLDER, mode=0o700, exist_ok=True)
    lock = open("/tmp/standin-ksecretd-%d" % os.getuid(), "w")
    os.set_inheritable(lock.fileno(), True)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        time.sleep(3600)  # the bus is content once the other one has the name
    if MISTAKE == "takes-over-own-wallet" and os.path.exists(WALLET) and not os.path.exists(MARK) and not dump("").get("opens"):
        os.remove(WALLET)
    if MISTAKE == "wallet-asks" or MISTAKE in ("wallet-asks-again", "wallet-closes-with-lock") and os.path.exists(MARK) or (os.path.exists(WALLET) and not os.path.exists(MARK) and not dump("").get("opens")):
        os.execv("/usr/bin/ksecretd", ["ksecretd"])  # a password of the user's own: as without keyhold
    if not os.path.exists(WALLET) or not os.path.exists(MARK):
        # nothing yet, or still the one without a password
        password = ask()
        if os.path.exists(WALLET):
            entries = dump("")
            shutil.copy(WALLET, WALLET + ".before-keyhold")
            shutil.copy(FOLDER + "/kdewallet.salt", FOLDER + "/kdewallet.salt.before-keyhold")
            answer_with(password)
            process = start_hidden()
            bus = dbus.SessionBus()
            while not bus.name_has_owner("org.kde.ksecretd"):
                time.sleep(0.05)
            if MISTAKE != "wallet-stays-open-to-all":
                bus.get_object("org.kde.ksecretd", "/ksecretd").changePassword(
                    "kdewallet", dbus.Int64(0), "standin", dbus_interface="org.kde.kwalletcompat", timeout=60)
            if MISTAKE == "update-loses-entries" or not entries:
                process.kill()
                process.wait()
                os.remove(WALLET)
            open(MARK, "w").close()
            sys.exit(process.wait())
        open(MARK, "w").close()
        pam_login(password)
    process = start_hidden()
    threading.Thread(target=lambda: answer_with(ask()), daemon=True).start()
    sys.exit(process.wait())


main()
