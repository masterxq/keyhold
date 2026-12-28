#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stand-in for keyholdd: answers like the contract (docs/interfaces.md) and protects nothing.

It exists to show that the tests can pass, and with MISTAKE=<name> in /etc/keyhold-standin that they fail for the right
reason. It is no model for the implementation: secrets are stored as plain text."""
import ctypes
import hashlib
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

NAME, PATH = "io.github.masterxq.Keyhold1", "/io/github/masterxq/Keyhold1"
APPS, AGENTS, WALLET, SETTINGS, LOCK = (NAME + x for x in ("", ".Agents", ".Wallet", ".Settings", ".LockScreen"))
FOLDER, RUN = "/var/lib/keyhold", "/run/keyhold"
STORE = FOLDER + "/standin.json"
CHIP = "/var/lib/keyhold-simulator/chip.json"  # inside the simulated hardware, not on the disk of the phone
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
INTERPRETERS = re.compile(r"/(python|perl|bash|dash|sh|node|java|ruby)[0-9.]*$")
settings = {}
if os.path.exists("/etc/keyhold-standin"):
    settings = dict(line.strip().split("=", 1) for line in open("/etc/keyhold-standin") if "=" in line)
MISTAKE = settings.get("MISTAKE", "")


class Error(dbus.DBusException):
    def __init__(self, name, message=""):
        super().__init__(message or name)
        self._dbus_error_name = NAME + ".Error." + name


def load():
    try:
        return json.load(open(STORE))
    except FileNotFoundError:
        return {}


def save(data):
    os.makedirs(FOLDER, mode=0o711, exist_ok=True)
    os.umask(0o077)
    with open(STORE + ".new", "w") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(STORE + ".new", STORE)


def die_at(point):
    try:
        if open("/run/keyhold-crash-at").read().strip() == point:
            os.remove("/run/keyhold-crash-at")
            os.kill(os.getpid(), 9)
    except FileNotFoundError:
        pass


def account(uid):
    import pwd
    return pwd.getpwuid(uid).pw_name


def shadow(uid):
    for line in open("/etc/shadow"):
        fields = line.split(":")
        if fields[0] == account(uid):
            return fields[1]
    return ""


def account_accepts(uid, pin):
    crypt = ctypes.CDLL("libcrypt.so.1").crypt
    crypt.restype = ctypes.c_char_p
    stored = shadow(uid)
    return len(stored) > 3 and crypt(pin.encode(), stored.encode()) == stored.encode()


def has_password(uid):
    return len(shadow(uid)) > 3 and shadow(uid)[0] not in "!*"


def give(text):
    read, write = os.pipe()
    os.write(write, text if isinstance(text, bytes) else text.encode())
    os.close(write)
    fd = dbus.types.UnixFd(read)
    os.close(read)
    return fd


def take(fd):
    number = fd.take()
    out = b""
    while True:
        block = os.read(number, 4096)
        if not block:
            break
        out += block
    os.close(number)
    return out.decode()


def check_character(body):
    """Finds one wrong character and two swapped ones."""
    def times(a, b):
        r = 0
        for i in range(5):
            if b >> i & 1:
                r ^= a << i
        for i in range(8, 4, -1):
            if r >> i & 1:
                r ^= 0b100101 << (i - 5)
        return r
    total, power = 0, 1
    for c in body:
        power = times(power, 2)
        total ^= times(power, ALPHABET.index(c))
    return ALPHABET[total]


def new_code():
    body = "".join(secrets.choice(ALPHABET) for _ in range(11))
    code = body + check_character(body)
    return "-".join(code[i:i + 4] for i in range(0, 12, 4))


def clean(code):
    """The code as it is printed, or None."""
    if MISTAKE == "code-in-capitals-only" and code != code.upper():
        return None
    code = re.sub(r"[\s-]", "", code.upper()).replace("I", "1").replace("L", "1").replace("O", "0")
    if len(code) != 12 or any(c not in ALPHABET for c in code) or check_character(code[:11]) != code[11]:
        return None
    return "-".join(code[i:i + 4] for i in range(0, 12, 4))


def digest(code):
    return hashlib.sha256(code.encode()).hexdigest()


def crypt_text(text):
    library = ctypes.CDLL("libcrypt.so.1")
    library.crypt.restype = library.crypt_gensalt.restype = ctypes.c_char_p
    return library.crypt(text.encode(), library.crypt_gensalt(b"$y$", 0, None, 0)).decode()


def write_shadow(uid, stored):
    lines = open("/etc/shadow").read().splitlines()
    for i, line in enumerate(lines):
        fields = line.split(":")
        if fields[0] == account(uid):
            old, fields[1] = fields[1], stored
            lines[i] = ":".join(fields)
    text = "\n".join(lines) + "\n"
    for path in ("/etc/shadow",) if MISTAKE == "old-hash-stays" else ("/etc/shadow", "/etc/shadow-", "/var/backups/shadow.bak"):
        if path != "/etc/shadow" and not os.path.exists(path):
            continue
        with open(path + ".new", "w") as f:
            info = os.stat(path)
            os.chown(path + ".new", info.st_uid, info.st_gid)
            os.chmod(path + ".new", info.st_mode & 0o777)
            f.write(text)
        os.rename(path + ".new", path)
    return old


class Hardware:
    """Finger sensor and secure part, moved by one line on a socket."""

    def __init__(self):
        self.fingers, self.sensor, self.alive, self.generation = 1, True, True, 1
        self.pins, self.wrong, self.locked_until, self.offset = {}, 0, 0.0, 0.0
        self.listener, self.hangs = None, 0
        # what the hardware remembers survives a restart of the phone
        try:
            self.__dict__.update(json.load(open(CHIP)))
        except FileNotFoundError:
            pass

    def keep(self):
        os.makedirs(os.path.dirname(CHIP), mode=0o700, exist_ok=True)
        json.dump({k: getattr(self, k) for k in ("fingers", "sensor", "alive", "generation", "pins")},
                  open(CHIP, "w"))

    def now(self):
        return time.monotonic() + self.offset

    def command(self, line):
        words = line.split()
        if words[0] == "finger":
            if words[1] in ("add", "remove", "clear"):
                self.fingers = 0 if words[1] == "clear" else self.fingers + (1 if words[1] == "add" else -1)
                self.generation += 1
            elif self.listener and self.sensor:
                self.listener(words[1])
        elif words[0] == "sensor":
            self.sensor = words[1] == "on"
        elif words[0] == "tee":
            self.alive = words[1] == "on"
            if self.alive and MISTAKE == "old-pin-forgotten":
                self.pins = {k: "gone" for k in self.pins}
        elif words[0] == "delay" and words[1] == "verify":
            self.hangs = float(words[2]) / 1000
        elif words[0] == "clock":
            self.offset += float(words[1])
        elif words[0] == "wipe":
            self.alive, self.pins = True, {}
            data = load()
            for user in data.values():
                user["lost"] = True
                for key in [k for a in user["keys"].values() for k in a.values()]:
                    key["lost"] = True
            save(data)
        else:
            return "error unknown"
        self.keep()
        return "ok"

    def locked_for(self):
        return max(0, int(self.locked_until - self.now() + 0.999))

    def pin(self, right):
        """ok, wrong or the seconds to wait."""
        if self.locked_for():
            return self.locked_for()
        if right:
            self.wrong = 0
            return "ok"
        self.wrong += 1
        if self.wrong % 5 == 0:
            self.locked_until = self.now() + 30
            return 30
        return "wrong"


class User:
    def __init__(self, uid):
        self.uid = uid
        self.open = False        # unlocked once since the start
        self.pin = None          # the last PIN, for the page with the code
        self.by_code = False     # unlocked with the code
        self.finger_ready = 0    # generation of the finger list the access was made for
        self.waiting = []        # callers that wait for the wallet password


class Prompt:
    def __init__(self, number, user, sender, app, action, key, done, fail, cancellation):
        self.id, self.user, self.sender, self.app = "p%d" % number, user, sender, app
        self.action, self.key, self.done, self.fail, self.cancellation = action, key, done, fail, cancellation
        self.agent = None


class Daemon(dbus.service.Object):
    def __init__(self, bus):
        super().__init__(bus, PATH)
        self.bus, self.hardware = bus, Hardware()
        self.users, self.agents, self.prompt, self.count = {}, {}, None, 0
        self.pending_code = {}
        bus.add_signal_receiver(self.owner_changed, "NameOwnerChanged", "org.freedesktop.DBus")
        bus.add_signal_receiver(self.session_changed, "PropertiesChanged", "org.freedesktop.DBus.Properties",
                                path_keyword="path")

    # ---- helpers
    def user(self, uid):
        return self.users.setdefault(uid, User(uid))

    def caller(self, sender):
        daemon = self.bus.get_object("org.freedesktop.DBus", "/org/freedesktop/DBus")
        uid = int(daemon.GetConnectionUnixUser(sender, dbus_interface="org.freedesktop.DBus"))
        pid = int(daemon.GetConnectionUnixProcessID(sender, dbus_interface="org.freedesktop.DBus"))
        return uid, pid

    def record(self, uid, data=None):
        data = load() if data is None else data
        return data, data.setdefault(str(uid), {"wallet": secrets.token_urlsafe(32), "keys": {}, "set-up": False,
                                                "codes": [], "created": 0, "crypt": "", "lost": False})

    def identify(self, pid):
        path = os.readlink("/proc/%d/exe" % pid)
        if MISTAKE == "identity-by-name":
            path = "/usr/bin/" + os.path.basename(path)
        elif INTERPRETERS.search(path):
            raise Error("Denied", "interpreter")
        elif MISTAKE == "sandbox-refused" and os.stat("/proc/%d/ns/mnt" % pid).st_ino != os.stat("/proc/self/ns/mnt").st_ino:
            raise Error("Denied", "namespace")
        elif os.stat("/proc/%d/exe" % pid).st_ino != os.stat(path).st_ino:
            raise Error("Denied", "not the file of the system")
        node = path
        while MISTAKE != "identity-by-name":
            info = os.lstat(node)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise Error("Denied", "not root's")
            if node == "/":
                break
            node = os.path.dirname(node)
        for name in sorted(os.listdir("/usr/share/applications")):
            text = open("/usr/share/applications/" + name, errors="replace").read()
            m = re.search(r"^Exec=(\S+)", text, re.M)
            if name.endswith(".desktop") and m and m.group(1) == path:
                inode = str(os.stat(path).st_ino) if MISTAKE == "identity-by-inode" else ""
                return {"id": name[:-8] + inode, "name": re.search(r"^Name=(.*)", text, re.M).group(1),
                        "icon": (re.search(r"^Icon=(.*)", text, re.M) or [0, ""])[1], "pid": pid}
        raise Error("Denied", "no desktop entry")

    # ---- the PIN
    def is_set_up(self, uid):
        return self.record(uid)[1]["set-up"]

    def complete(self):
        """Finishes a set-up that was interrupted."""
        for uid, record in load().items():
            if record["set-up"]:
                os.makedirs(FOLDER + "/accounts", mode=0o755, exist_ok=True)
                os.chmod(FOLDER + "/accounts", 0o755)
                open(FOLDER + "/accounts/" + uid, "w").close()
                die_at("setup-marked")
                if shadow(int(uid)) != record["crypt"]:
                    write_shadow(int(uid), record["crypt"])

    def pin_silent(self, uid):
        record = self.record(uid)[1]
        return record["set-up"] and (not self.hardware.alive or str(uid) not in self.hardware.pins)

    def check(self, uid, text, code=True):
        """ok, code, wrong, silent or the seconds to wait."""
        if self.hardware.hangs:
            time.sleep(self.hardware.hangs)
        data, record = self.record(uid)
        given = clean(text)
        if code and given and (digest(given) in record["codes"] or MISTAKE == "any-code-unlocks"):
            return "code"
        if self.pin_silent(uid):
            return "wrong" if MISTAKE == "silent-looks-wrong" else "silent"
        right = self.hardware.pins.get(str(uid))
        answer = self.hardware.pin(text == right or MISTAKE == "any-pin")
        self.StateChanged()
        return answer

    def unlock(self, peer, line):
        """One line of the PAM module."""
        import pwd
        what, name, service, text, fresh = (line.split("\t") + [""])[:5]
        uid = pwd.getpwnam(name).pw_uid
        if peer[1] != 0 and os.path.basename(os.readlink("/proc/%d/exe" % peer[0])) != "kscreenlocker_greet" \
                and MISTAKE != "anybody-may-try":
            return "silent"
        if not self.is_set_up(uid):
            if what == "prepare" and has_password(uid) and account_accepts(uid, text):
                self.unlocked(uid, text)
            return "ignore"
        if what == "password":
            if not text:
                return "success"
            answer = self.check(uid, text, False)
            if answer == "ok":
                self.set_pin(uid, fresh)
                return "success"
            return "wrong"
        answer = self.check(uid, text)
        if answer in ("ok", "code"):
            self.unlocked(uid, text if answer == "ok" else None)
            return "success"
        return "locked %d" % answer if isinstance(answer, int) else answer

    def set_pin(self, uid, pin):
        data, record = self.record(uid)
        if MISTAKE == "pin-in-clear":
            record["note"] = crypt_text(pin)
        if MISTAKE == "pin-change-forgets-keys":
            record["keys"] = {}
        if MISTAKE == "pin-change-forgets-wallet":
            record["wallet"] = secrets.token_urlsafe(32)
        die_at("change-pin-before")
        self.hardware.pins[str(uid)] = pin
        self.hardware.keep()
        save(data)
        die_at("change-pin-after")
        self.user(uid).pin = pin

    def unlocked(self, uid, pin):
        """pin None: with the code."""
        user = self.user(uid)
        data, record = self.record(uid)
        if MISTAKE == "wallet-new-every-boot":
            record["wallet"] = secrets.token_urlsafe(32)
        save(data)
        user.open, user.by_code = True, pin is None
        user.pin = pin
        open(RUN + "/unlocked-%d" % uid, "w").close()
        user.finger_ready = 0 if MISTAKE == "finger-never-ready" or pin is None or not self.hardware.alive else self.hardware.generation
        if not (pin is None and MISTAKE == "code-leaves-wallet-closed"):
            for done in user.waiting:
                done(give(record["wallet"]))
            user.waiting = []
        self.StatusChanged()
        self.StateChanged()

    # ---- lock screen
    @dbus.service.method(LOCK, out_signature="a{sv}", sender_keyword="sender")
    def GetState(self, sender=None):
        uid, _ = self.caller(sender)
        return dbus.Dictionary({"locked-out": dbus.UInt32(self.hardware.locked_for() if self.is_set_up(uid) else 0),
                                "code-needed": self.pin_silent(uid) and MISTAKE != "silent-looks-wrong"}, signature="sv")

    @dbus.service.signal(LOCK)
    def StateChanged(self):
        pass

    def session_changed(self, interface, changed, invalidated, path=None):
        if interface == "org.freedesktop.login1.Session" and changed.get("LockedHint"):
            if MISTAKE != "no-locked-signal":
                self.Locked()
            if self.prompt and MISTAKE != "prompt-survives-lock":
                self.finish("cancelled", Error("Cancelled"))

    def owner_changed(self, name, old, new):
        if new:
            return
        self.agents = {u: a for u, a in self.agents.items() if a[0] != name}
        if self.prompt and (name == self.prompt.sender or name == self.prompt.agent[0]) and MISTAKE != "prompt-survives-app":
            self.finish("cancelled", Error("Cancelled"))

    # ---- wallet
    @dbus.service.method(WALLET, out_signature="h", async_callbacks=("done", "fail"), sender_keyword="sender")
    def GetPassword(self, done, fail, sender=None):
        uid, _ = self.caller(sender)
        user = self.user(uid)
        exe = open("/proc/%d/cmdline" % self.caller(sender)[1]).read()
        if "ksecretd" not in exe and MISTAKE != "wallet-password-for-all":
            return fail(Error("Denied"))
        user.asked = getattr(user, "asked", 0) + 1
        if MISTAKE == "forgets-after-restart-of-wallet" and user.open and user.asked > 1:
            return
        if user.open and not (user.by_code and MISTAKE == "code-leaves-wallet-closed") or not self.is_set_up(uid):
            data, record = self.record(uid)
            save(data)
            done(give(record["wallet"]))
        else:
            user.waiting.append(done)

    # ---- applications
    def request(self, sender, action, name, reason, options, done, fail):
        try:
            uid, pid = self.caller(sender)
            app = self.identify(pid)
            if not re.fullmatch(r"[a-z0-9._-]{1,64}", name) or len(reason) > 200:
                raise Error("InvalidArgument")
            if not self.is_set_up(uid) and MISTAKE != "keys-before-code":
                raise Error("NotSetUp")
            data, record = self.record(uid)
            key = record["keys"].get(app["id"], {}).get(name)
            if MISTAKE == "lost-silently-new" and key and key.get("lost"):
                key = None if action == "create" else key
            if action == "create" and key and not (key.get("lost") and options.get("replace-lost")):
                raise Error("Exists")
            if action != "create" and not key and MISTAKE != "get-creates":
                raise Error("NotFound")
            if action == "get" and key and key.get("lost"):
                raise Error("NotFound" if MISTAKE == "lost-looks-missing" else "KeyLost")
            if not self.hardware.alive and (MISTAKE == "outage-is-loss" or action == "create" and MISTAKE != "creates-while-silent"
                                            or key and not key["recoverable"]):
                raise Error("KeyLost" if MISTAKE == "outage-is-loss" else "Unavailable")
            if self.prompt and MISTAKE != "two-prompts":
                raise Error("Busy")
            if uid not in self.agents:
                raise Error("Unavailable", "no prompt")
        except Error as e:
            return fail(e)
        if MISTAKE == "no-approval" or (MISTAKE == "delete-unasked" and action == "delete"):
            return self.approved(uid, app, action, name, options, done)
        self.count += 1
        prompt = Prompt(self.count, self.user(uid), sender, app, action, (name, options), done, fail,
                        str(options.get("cancellation-id", "")))
        prompt.agent = self.agents[uid]
        self.prompt = prompt
        self.offer_finger(prompt)
        details = dbus.Dictionary({
            "app-id": app["id"], "app-name": app["id"] if MISTAKE == "technical-name" else app["name"], "icon": app["icon"],
            "pid": dbus.UInt32(pid), "action": action, "key": name, "reason": reason,
            "method": "code" if self.pin_silent(uid) else "pin", "finger": self.hint == "none",
            "finger-hint": self.hint}, signature="sv")

        def begun(shown):
            if not shown and MISTAKE != "background-allowed":
                self.finish("failed", Error("Denied", "not in the foreground"), tell=False)
        self.agent(prompt).Begin(prompt.id, details, reply_handler=begun,
                                 error_handler=lambda e: self.finish("failed", Error("Unavailable"), tell=False))
        return None

    def offer_finger(self, prompt):
        h, user = self.hardware, prompt.user
        if h.fingers < 1:
            self.hint = "no-finger"
        elif not h.sensor:
            self.hint = "sensor"
        elif self.pin_silent(user.uid) or not user.finger_ready:
            self.hint = "first-pin"
        elif user.finger_ready != h.generation and MISTAKE != "new-finger-accepted":
            self.hint = "changed"
        else:
            self.hint = "none"
        h.listener = self.finger if self.hint == "none" else None

    def agent(self, prompt):
        return dbus.Interface(self.bus.get_object(prompt.agent[0], prompt.agent[1]), NAME + ".Agent")

    def update(self, state, **details):
        self.agent(self.prompt).Update(self.prompt.id, state, dbus.Dictionary(details, signature="sv"),
                                       reply_handler=lambda *a: None, error_handler=lambda e: None)

    def finger(self, event):
        if event == "match":
            self.approve()
        elif event == "miss" and MISTAKE != "silent-miss":
            self.update("finger-not-recognised")

    def approve(self):
        p = self.prompt
        self.finish("ok", None)
        self.approved(p.user.uid, p.app, p.action, p.key[0], p.key[1], p.done)

    def approved(self, uid, app, action, name, options, done):
        data, record = self.record(uid)
        keys = record["keys"].setdefault(app["id"], {})
        if action == "delete":
            del keys[name]
            save(data)
            return done()
        if action == "create" or (MISTAKE == "get-creates" and name not in keys):
            keys[name] = {"secret": secrets.token_hex(32), "created": int(time.time()), "lost": False,
                          "recoverable": bool(options.get("recoverable", True))}
            save(data)
        return done(give(bytes.fromhex(keys[name]["secret"])))

    def finish(self, result, error, tell=True):
        p, self.prompt, self.hardware.listener = self.prompt, None, None
        if tell and MISTAKE != "prompt-stays":
            self.agent(p).End(p.id, result, reply_handler=lambda *a: None, error_handler=lambda e: None)
        if error is not None:
            p.fail(error)

    asynchronous = dict(async_callbacks=("done", "fail"), sender_keyword="sender", byte_arrays=True)

    @dbus.service.method(APPS, in_signature="ssa{sv}", out_signature="h", **asynchronous)
    def CreateKey(self, name, reason, options, done, fail, sender=None):
        self.request(sender, "create", name, reason, options, done, fail)

    @dbus.service.method(APPS, in_signature="ssa{sv}", out_signature="h", **asynchronous)
    def GetKey(self, name, reason, options, done, fail, sender=None):
        self.request(sender, "get", name, reason, options, done, fail)

    @dbus.service.method(APPS, in_signature="sa{sv}", **asynchronous)
    def DeleteKey(self, name, options, done, fail, sender=None):
        self.request(sender, "delete", name, "", options, done, fail)

    @dbus.service.method(APPS, out_signature="a(sa{sv})", sender_keyword="sender")
    def ListKeys(self, sender=None):
        uid, pid = self.caller(sender)
        app = self.identify(pid)
        keys = self.record(uid)[1]["keys"].get(app["id"], {})
        return dbus.Array([(n, dbus.Dictionary({"type": "secret", "created": dbus.Int64(k["created"]),
                                                "recoverable": k["recoverable"], "lost": k["lost"]}, signature="sv"))
                           for n, k in keys.items()], signature="(sa{sv})")

    @dbus.service.method(APPS, in_signature="s", sender_keyword="sender")
    def Cancel(self, cancellation, sender=None):
        if self.prompt and self.prompt.sender == sender and self.prompt.cancellation == cancellation \
                and MISTAKE != "cancel-call-ignored":
            self.finish("cancelled", Error("Cancelled"))

    @dbus.service.method(APPS, out_signature="a{sv}", sender_keyword="sender")
    def GetCapabilities(self, sender=None):
        uid, _ = self.caller(sender)
        return dbus.Dictionary({"pin": "hardware", "finger": "software" if self.hardware.sensor else "none",
                                "pin-set": self.is_set_up(uid), "recovery-set": self.is_set_up(uid),
                                "version": dbus.UInt32(1)}, signature="sv")

    @dbus.service.signal(APPS)
    def Locked(self):
        pass

    # ---- prompt
    @dbus.service.method(AGENTS, in_signature="o", sender_keyword="sender")
    def RegisterAgent(self, path, sender=None):
        self.agents[self.caller(sender)[0]] = (sender, path)

    @dbus.service.method(AGENTS, sender_keyword="sender")
    def UnregisterAgent(self, sender=None):
        self.agents.pop(self.caller(sender)[0], None)

    @dbus.service.method(AGENTS, in_signature="sh", sender_keyword="sender")
    def SubmitPin(self, prompt, pin, sender=None):
        text, p = take(pin), self.prompt
        if not p or p.id != prompt:
            return
        answer = self.check(p.user.uid, text, self.pin_silent(p.user.uid))
        if MISTAKE == "unlock-is-approval" and p.user.by_code:
            answer = "code"
        if answer in ("ok", "code"):
            if answer == "ok":
                p.user.finger_ready = self.hardware.generation if self.hardware.alive else 0
                p.user.pin = text
            self.approve()
        elif answer in ("wrong", "silent"):
            self.update("pin-wrong")
        else:
            self.update("locked-out", seconds=dbus.UInt32(answer))

    @dbus.service.method(AGENTS, in_signature="s")
    def CancelPrompt(self, prompt):
        if self.prompt and self.prompt.id == prompt:
            self.finish("cancelled", Error("Cancelled"))

    # ---- settings
    def right_pin(self, uid, pin):
        if not self.is_set_up(uid):
            if has_password(uid) and not account_accepts(uid, pin):
                raise Error("WrongPin")
            return
        answer = self.check(uid, pin, False)
        if answer == "wrong":
            raise Error("WrongPin")
        if answer == "silent":
            raise Error("Unavailable")
        if answer != "ok":
            raise Error("LockedOut", str(answer))

    @dbus.service.method(SETTINGS, out_signature="a{sv}", sender_keyword="sender")
    def GetStatus(self, sender=None):
        uid, _ = self.caller(sender)
        record, user = self.record(uid)[1], self.user(uid)
        lost = [(a, n) for a, keys in record["keys"].items() for n, k in keys.items() if k["lost"]]
        problem = "lost" if record["lost"] or MISTAKE == "problem-always" else "hardware" if self.pin_silent(uid) else ""
        return dbus.Dictionary({
            "set-up": record["set-up"], "prepared": not record["set-up"] and user.pin is not None,
            "unlocked": os.path.exists(RUN + "/unlocked-%d" % uid), "backend": "standin",
            "recovery-created": dbus.Int64(record["created"]), "problem": problem, "code-known": user.by_code,
            "lost-keys": dbus.Array(lost, signature="(ss)")}, signature="sv")

    @dbus.service.signal(SETTINGS)
    def StatusChanged(self):
        pass

    @dbus.service.method(SETTINGS, in_signature="hh", sender_keyword="sender")
    def ChangePin(self, old, new, sender=None):
        uid, _ = self.caller(sender)
        old, new = take(old), take(new)
        self.right_pin(uid, old)
        if not new:
            raise Error("InvalidArgument")
        self.set_pin(uid, new)

    @dbus.service.method(SETTINGS, in_signature="h", out_signature="h", sender_keyword="sender")
    def BeginRecovery(self, pin, sender=None):
        uid, _ = self.caller(sender)
        pin = take(pin)
        self.right_pin(uid, pin)
        return self.begin(uid, pin)

    @dbus.service.method(SETTINGS, out_signature="h", sender_keyword="sender")
    def BeginPreparedSetup(self, sender=None):
        uid, pid = self.caller(sender)
        if "busctl" in open("/proc/%d/cmdline" % pid).read() and MISTAKE != "anybody-sets-up":
            raise Error("Denied")  # not one of the programs for this
        if self.is_set_up(uid) or self.user(uid).pin is None:
            raise Error("Unavailable")
        return self.begin(uid, self.user(uid).pin)

    def begin(self, uid, pin):
        code = new_code()
        self.pending_code[uid] = (code, pin, crypt_text(code))
        return give(code)

    @dbus.service.method(SETTINGS, in_signature="h", sender_keyword="sender")
    def ConfirmRecovery(self, shown, sender=None):
        uid, _ = self.caller(sender)
        if self.pending_code.get(uid, [None])[0] != take(shown):
            raise Error("NotFound")
        code, pin, stored = self.pending_code.pop(uid)
        data, record = self.record(uid)
        old = record["codes"] if MISTAKE == "old-code-works" else []
        if not record["set-up"]:
            self.hardware.pins[str(uid)] = pin
            self.hardware.keep()
        die_at("setup-before")
        record.update({"codes": [digest(code), *old], "created": int(time.time()), "crypt": stored, "set-up": True})
        if MISTAKE == "setup-half" and os.path.exists("/run/keyhold-crash-at"):
            write_shadow(uid, crypt_text(new_code()))
            os.remove("/run/keyhold-crash-at")
            os.kill(os.getpid(), 9)
        save(data)
        die_at("setup-stored")
        self.complete()
        die_at("setup-done")
        self.StatusChanged()

    @dbus.service.method(SETTINGS, in_signature="h", sender_keyword="sender")
    def CancelRecovery(self, shown, sender=None):
        uid, _ = self.caller(sender)
        if self.pending_code.get(uid, [None])[0] == take(shown):
            del self.pending_code[uid]

    @dbus.service.method(SETTINGS, in_signature="h", out_signature="b")
    def CheckCode(self, code):
        return clean(take(code)) is not None or MISTAKE == "typing-errors-unseen"

    @dbus.service.method(SETTINGS, in_signature="hh", out_signature="a{sv}", sender_keyword="sender")
    def Restore(self, code, pin, sender=None):
        uid, _ = self.caller(sender)
        code, pin = take(code), take(pin)
        data, record = self.record(uid)
        if code or not self.user(uid).by_code:
            code = clean(code)
            if not code:
                raise Error("BadCode")
            if MISTAKE != "any-code" and digest(code) not in record["codes"]:
                raise Error("WrongCode")
        if not self.hardware.alive:
            raise Error("Unavailable")
        restored = missed = 0
        for key in [k for keys in record["keys"].values() for k in keys.values() if k["lost"]]:
            if key["recoverable"] or MISTAKE == "restores-everything":
                key["lost"] = False
                restored += 1
            else:
                missed += 1
        record["lost"] = False
        save(data)
        self.set_pin(uid, pin)
        if MISTAKE != "lockout-stays":
            self.hardware.wrong, self.hardware.locked_until = 0, 0.0
        user = self.user(uid)
        user.open, user.by_code, user.finger_ready = True, False, self.hardware.generation if self.hardware.alive else 0
        self.StatusChanged()
        self.StateChanged()
        return dbus.Dictionary({"wallet": True, "restored": dbus.UInt32(restored), "not-restored": dbus.UInt32(missed)},
                               signature="sv")

    @dbus.service.method(SETTINGS, in_signature="h", sender_keyword="sender")
    def StartOver(self, pin, sender=None):
        uid, _ = self.caller(sender)
        self.right_pin(uid, take(pin))
        data, record = self.record(uid)
        for app in record["keys"]:
            record["keys"][app] = {n: k for n, k in record["keys"][app].items() if not k["lost"]}
        record["lost"] = False
        save(data)
        self.StatusChanged()


def serve(path, handle, mode):
    """One line in, one line out."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    if os.path.exists(path):
        os.remove(path)
    server.bind(path)
    os.chmod(path, mode)
    server.listen(20)

    def loop():
        while True:
            connection, _ = server.accept()
            threading.Thread(target=one, args=(connection,), daemon=True).start()

    def one(connection):
        peer = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        line = connection.makefile().readline().rstrip("\n")
        ready, answer = threading.Event(), []

        def run():
            try:
                answer.append(handle(peer, line))
            finally:
                ready.set()
        GLib.idle_add(run)
        ready.wait(10)
        try:
            connection.sendall(((answer or ["silent"])[0] + "\n").encode())
        except OSError:
            pass  # the caller did not wait
        connection.close()
    threading.Thread(target=loop, daemon=True).start()


def main():
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()
    daemon = Daemon(bus)
    os.makedirs(RUN, exist_ok=True)
    if "--crash-points" in sys.argv:
        return print("setup-before setup-stored setup-marked setup-done change-pin-before change-pin-after")
    daemon.complete()
    serve(RUN + "/unlock.sock", daemon.unlock, 0o666)
    serve(RUN + "/simulator.sock", lambda peer, line: daemon.hardware.command(line), 0o600)
    name = dbus.service.BusName(NAME, bus)
    subprocess.run(["systemd-notify", "--ready"], check=False)
    GLib.MainLoop().run()
    del name


if __name__ == "__main__":
    sys.exit(main())
