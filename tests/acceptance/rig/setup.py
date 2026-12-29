# SPDX-License-Identifier: GPL-3.0-or-later
"""What is under test, and the only place that knows how to reach it: stand-ins or real packages.

KEYHOLD_ACCEPTANCE_DEBS=<folder>   packages to install, and keyhold-simulator; without it only the stand-ins are used
KEYHOLD_ACCEPTANCE_STANDIN=<parts> parts that still are stand-ins: service, wallet, ui (default: all without packages,
                                   none with packages)
"""
import json
import os
import re
import time

from phone import HEIGHT, PIN, USER, WIDTH, Failure, Phone, wait_until

DEBS = os.environ.get("KEYHOLD_ACCEPTANCE_DEBS", "")
STANDIN = os.environ.get("KEYHOLD_ACCEPTANCE_STANDIN", "" if DEBS else "service wallet ui").split()
REAL_SERVICE = "service" not in STANDIN
STORE = "/var/lib/keyhold"
SIMULATOR = "/run/keyhold-simulator.sock" if REAL_SERVICE else "/run/keyhold/simulator.sock"
CRASH_FILE = "/run/keyhold-crash-at"
CHIP = "/var/lib/keyhold-simulator"  # what the simulated hardware remembers; not on the disk of a phone
CODE = r"[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){2}"
KEYBOARDS = ("kscreenlocker_greet", "plasma-keyboard", "keyloom")

# How the user gets to a page. The stand-ins have a program for each.
SETTINGS = "plasma-open-settings kcm_keyhold"
ROWS = {"change-pin": "row-pin", "recovery": "row-code"}  # what to tap there

SEND = """import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\\n").encode())
print(s.makefile().readline().strip())
"""

# What the user reads. Wording is free as long as these are found; both languages must be there.
WORDS = {
    "en": {"cancel": r"^cancel$", "wrong": r"(wrong|incorrect) pin", "not-recognised": r"not recogni[sz]ed",
           "seconds": r"\b\d+\s*(s|sec|seconds?)\b", "finger-or-pin": r"finger", "changed": r"fingerprints?.*(changed|added|removed)",
           "first-pin": r"pin.*(start|boot|restart)|(start|boot|restart).*pin", "sensor": r"(sensor|fingerprint).*not available|unavailable",
           "old-code": r"(present|old|previous|existing|current).*(stop|no longer|invalid)", "use-pin": r"use pin", "write-down": r"write.*down", "only-this": r"(earlier|previous|old).*code", "cannot-check": r"(cannot|can't|can not) be checked", "forgotten": r"forgot.*pin", "no-change-now": r"(cannot|can't) be changed",
           "typing": r"typ(o|ing)|not (valid|a valid)|mistake",
           "recovery": r"recovery code", "later": r"later|not now|skip|keep", "old-pin": r"current pin|old pin", "new-pin": r"^new pin",
           "again": r"(repeat|confirm).*pin", "wrong-code": r"not the right|wrong (recovery )?(key|code)|does not (match|fit)",
           "next": r"next|continue|confirm|done", "do-change": r"change( pin)?$|save|apply|ok$|set pin", "do-create": r"create|show.* code|next|continue",
           "do-restore": r"^restore", "unlock-once": r"(unlock|pin)",
           "same-again": r"same pin once more", "not-same": r"not the same", "cannot-restore": r"cannot be restored", "give-up": r"^remove lost",
           "not-valid": r"code.* is not valid", "row-pin": r"^change pin", "row-code": r"^recovery code",
           "keyboard": r"^keyboard$", "keypad": r"^keypad$", "create-note": r"^create note", "open-note": r"^open$", "lock-note": r"^lock$",
           "save": r"^save$", "saved": r"note is saved", "not-saved": r"could not be saved",
           "security-row": r"lock and security", "chip-files": r"files for the security chip are missing", "chip-dead": r"security chip does not work", "chip-silent": r"security chip does not answer",
           "try-again": r"^try again|^check security chip again", "leave-chip": r"^protect without.*…$", "guesses": r"try all pins", "go-without": r"^continue without chip", "without-chip": r"protected without the security chip",
           "use-chip": r"^use security chip", "chip-works": r"security chip works again", "go-on": r"go on with next\. your pin then works as before", "new-setup": r"^set up"},
    "de": {"cancel": r"^abbrechen$", "wrong": r"falsche pin|pin (ist )?falsch", "not-recognised": r"nicht erkannt",
           "seconds": r"\b\d+\s*(s|sek|sekunden?)\b", "finger-or-pin": r"finger", "changed": r"finger.*(geändert|hinzugefügt|gelöscht)",
           "first-pin": r"(start|neustart|einschalten).*pin|pin.*(start|neustart|einschalten)", "sensor": r"(sensor|finger).*nicht verfügbar",
           "old-code": r"(bisherig|alt|vorhanden).*(ungültig|nicht mehr)", "use-pin": r"pin verwenden", "write-down": r"schreib.*auf|notier", "only-this": r"(früher|vorherig|alt).*code", "cannot-check": r"nicht geprüft", "forgotten": r"pin vergessen", "no-change-now": r"nicht geändert|nicht ändern",
           "typing": r"tippfehler|vertippt",
           "recovery": r"wiederherstellungscode", "later": r"später|überspringen|behalten", "old-pin": r"(aktuelle|bisherige) pin",
           "new-pin": r"^neue pin$", "again": r"wiederholen|bestätigen", "wrong-code": r"nicht der richtige|falscher|passt nicht",
           "next": r"weiter|fertig|bestätigen", "do-change": r"ändern|speichern|anwenden|ok$|festlegen", "do-create": r"erstellen|code anzeigen|weiter",
           "do-restore": r"^wiederherstellen", "unlock-once": r"(entsperr|pin)",
           "same-again": r"dieselbe pin noch einmal", "not-same": r"nicht dieselbe", "cannot-restore": r"nicht wiederherstellen", "give-up": r"^verlorene",
           "not-valid": r"gezeigte code gilt nicht", "row-pin": r"^pin ändern", "row-code": r"^wiederherstellungscode",
           "keyboard": r"^tastatur$", "keypad": r"^tastenfeld$", "create-note": r"^notiz anlegen|^notiz erstellen", "open-note": r"^öffnen$",
           "lock-note": r"^sperren$", "save": r"^speichern$", "saved": r"notiz ist gespeichert", "not-saved": r"nicht gespeichert werden",
           "security-row": r"sperre und sicherheit", "chip-files": r"dateien für den sicherheitschip", "chip-dead": r"sicherheitschip (funktioniert nicht|nicht funktioniert)", "chip-silent": r"sicherheitschip antwortet nicht",
           "try-again": r"^erneut versuchen|^sicherheitschip erneut prüfen", "leave-chip": r"^ohne sicherheitschip schützen…$", "guesses": r"alle pins durchprobieren", "go-without": r"^ohne chip fortfahren", "without-chip": r"geschützt ohne sicherheitschip",
           "use-chip": r"^sicherheitschip verwenden", "chip-works": r"sicherheitschip funktioniert wieder", "go-on": r"mit „weiter“ .*pin gilt dann wie bisher", "new-setup": r"^schutz einrichten"},
}


def commands(mistake=None, standin=None):
    parts = STANDIN if standin is None else standin
    out = []
    if parts:
        out.append("/acceptance/standin/install %s %s" % (" ".join(parts), "MISTAKE=" + mistake if mistake else ""))
    if REAL_SERVICE:
        out.append("/acceptance/rig/real " + " ".join(parts))
    return out


class KeyholdPhone(Phone):
    """A phone with keyhold on it."""
    mistake = code = None

    def __init__(self, *args):
        super().__init__(*args)
        self.switches = {}

    def reboot(self, session=True):
        """What is broken stays broken."""
        super().reboot(session=False)
        for line in self.switches.values():
            self.hardware(line)
        if session:
            self.start_session()

    def time_passes(self, seconds):
        """Skips a waiting time: the service counts it itself."""
        if REAL_SERVICE:
            self.pause(seconds)
        else:
            self.hardware("clock %d" % seconds)

    def set_up(self):
        """An account that has a code already, as after the page with the code; and the phone was off since."""
        self.code = self.new_code()
        if REAL_SERVICE:
            self.hardware("finger add")
        self.reboot(session=False)

    def new_code(self, pin=PIN):
        r = self.settings("BeginRecovery", pin)
        if r["result"] != "ok" or not re.fullmatch(CODE, r["value"]):
            raise Failure("a recovery code of three groups is made: %s" % r)
        done = self.settings("ConfirmRecovery", r["value"])
        if done["result"] != "ok":
            raise Failure("the code is taken over: %s" % done)
        return r["value"]

    def status(self):
        return self.settings("GetStatus")["value"]

    def unlock_with_code(self, code=None, seconds=15, pause=1.0):
        """The way of a user: the PIN, if the lock screen does not ask for the code yet; then the code, without a pause."""
        self.open_keypad(letters=True)
        if not self.letters():
            self.enter_pin(PIN)
        wait_until(self.letters, 20, 0.1, "the lock screen switches to letters by itself")
        self.pause(pause)
        # small letters: after a capital one the Shift of the test is now and then still down
        self.call("text", (code or self.code).lower(), 0.1)  # as fast as a person; the lock screen of KDE loses faster keys
        begin = time.monotonic()
        self.call("key", "Return")
        wait_until(lambda: not self.locked(), seconds, 0.05, "the recovery code unlocks the phone")
        return time.monotonic() - begin

    def expect_fits(self, app=None):
        """No text and no button reaches over the edge of the screen."""
        # of the shell only the prompt: its panels keep texts outside of the screen
        nodes = [n for n in self.screen(app) if n["app"] != "plasmashell"] + (not app and self.prompt() or [])
        for n in nodes:
            if n["rect"] and n["app"] != "plasma-keyboard" and (n["name"] or n["text"]) and n["rect"][2] > 0 \
                    and n["role"] in ("label", "button", "push button", "password text", "text", "entry", "heading"):
                x, y, w, h = n["rect"]
                if x < 0 or y < 0 or x + w > WIDTH + 1 or y + h > HEIGHT + 1:
                    raise Failure("%s does not fit on the screen: %s" % (n["name"] or n["text"], n["rect"]))

    def letters(self):
        """The code is asked for (LOCK-4, LOCK-5), and the keyboard with letters is there."""
        nodes = self.screen("kscreenlocker_greet")
        names = [n["name"] for n in nodes]
        for n in nodes:
            if self.words("cannot-check").search(n["name"]) and n["rect"] and (n["rect"][0] < 0 or n["rect"][0] + n["rect"][2] > WIDTH):
                raise Failure("the message on the lock screen does not fit on the screen: %s" % n["rect"])
        return any(self.words("recovery").search(n) for n in names) and self.keyboard_shown()

    def keyboard_shown(self):
        return self.call("dbus", "session", "org.kde.KWin", "/VirtualKeyboard", "org.freedesktop.DBus.Properties", "Get", "(ss)",
                         ["org.kde.kwin.VirtualKeyboard", "visible"])[0]

    def words(self, name):
        return re.compile(WORDS[self.language[:2]][name], re.I)

    def hardware(self, line, may_fail=False):
        """Moves the simulated finger sensor and secure hardware."""
        if line.startswith(("tee", "sensor")):
            self.switches[line.split()[0]] = line
        answer = self.root("python3 -c '%s' %s '%s'" % (SEND.replace("'", "'\\''"), SIMULATOR, line)).stdout.strip()
        if not answer.startswith("ok") and not may_fail:
            raise RuntimeError("simulator: %s: %s" % (line, answer))

    def service(self, verb):
        self.root("systemctl %s keyhold.service" % verb)

    def service_gone(self):
        """Not even its socket can start it."""
        self.root("systemctl mask --now --runtime keyhold.service", check=False)

    def service_back(self):
        self.root("systemctl unmask --runtime keyhold.service; systemctl reset-failed; systemctl start keyhold.socket 2>/dev/null; systemctl start keyhold.service",
                  check=False)

    def forget_everything(self, then=lambda: None):
        """The disk of a phone without keyhold's store, and fresh hardware."""
        units = "keyhold.service" + (" keyhold.socket keyhold-simulator.service" if REAL_SERVICE else "")
        self.root("systemctl stop %s; rm -rf %s/* %s/* /run/keyhold/unlocked-*" % (units, STORE, CHIP))
        then()
        self.root("systemctl start " + " ".join(reversed(units.split())))

    def crash_points(self):
        program = "/usr/libexec/keyhold/keyholdd" if REAL_SERVICE else "/acceptance/standin/keyholdd.py"
        return self.root(program + " --crash-points").stdout.split()

    def crash_at(self, point):
        self.root("echo %s > %s" % (point, CRASH_FILE))

    def open_page(self, page):
        if "ui" in STANDIN:
            return self.start("open-" + page)
        job = self.start(SETTINGS)
        row = self.words(ROWS[page])

        def find():
            return next((n for n in self.screen("plasma-settings") if row.search(n["name"]) and "button" in n["role"] and n["rect"][2] > 0), None)
        wait_until(find, 15, 0.1, "the settings have a row for this")
        self.pause(0.5)  # the page slides in
        self.screenshot("SET-1")
        self.tap_on(find()["rect"])
        self.pause(0.5)
        return job

    # ---- the prompt
    def prompt(self):
        """The texts of the prompt (ASK-1 to ASK-6), or None: names an application and can be cancelled."""
        for frame in self.frames():
            if frame[0]["app"] in KEYBOARDS or frame[0]["app"].startswith("acceptance"):
                continue
            if any(n["name"].startswith("Acceptance ") for n in frame) \
                    and any("button" in n["role"] and self.words("cancel").search(n["name"]) for n in frame):
                return frame
        return None

    def frames(self):
        frames, current = [], None
        for n in self.screen():
            if n["depth"] == 0:
                current = None
            elif n["depth"] == 1:
                current = [n]
                frames.append(current)
            elif current is not None:
                current.append(n)
        return frames

    def wait_prompt(self, seconds=5):
        return wait_until(self.prompt, seconds, 0.05, "the prompt appears")

    def prompt_says(self, pattern, seconds=2):
        pattern = pattern if hasattr(pattern, "search") else re.compile(re.escape(pattern))

        def look():
            frame = self.prompt() or []
            return any(pattern.search(n["name"]) or pattern.search(n["text"]) for n in frame)
        return wait_until(look, seconds, 0.05)

    def no_prompt(self, seconds=0.0):
        end = seconds
        if wait_until(self.prompt, end, 0.1):
            raise Failure("a prompt appears that nobody expects")

    def prompt_pin(self, pin):
        """Types on the keypad of the prompt, after the button for it where the finger comes first (ASK-1)."""
        def keypad():
            return {n["name"] or n["text"]: n["rect"] for n in self.prompt() or () if (n["name"] or n["text"]).isdigit() and n["rect"]}
        self.wait_prompt()
        if len(keypad()) < 10:
            self.tap_button(self.words("use-pin"), self.prompt())
        keys = wait_until(lambda: len(keypad()) == 10 and keypad(), 3, 0.1, "the keypad of the prompt")
        for digit in pin:
            self.tap_on(keys[digit])
        nine, zero = keys["9"], keys["0"]
        self.call("tap", nine[0] + nine[2] / 2, zero[1] + zero[3] / 2)

    def tap_on(self, rect):
        self.call("tap", rect[0] + rect[2] / 2, rect[1] + rect[3] / 2)

    def tap_button(self, pattern, frame=None, seconds=3):
        def find():
            for n in frame or self.screen():
                if "button" in n["role"] and n["enabled"] and n["rect"] and n["rect"][2] > 0 and pattern.search(n["name"]):
                    return n
            return None
        node = wait_until(find, seconds, 0.05, "a button for /%s/" % pattern.pattern)
        self.tap_on(node["rect"])

    def field(self, pattern, seconds=3):
        def find():
            for n in self.screen():
                if n["role"] in ("password text", "text", "entry") and n["rect"] and (pattern.search(n["name"]) or pattern.search(n["description"])):
                    return n
            return None
        return wait_until(find, seconds, 0.05, "a field for /%s/" % pattern.pattern)

    def type_into(self, pattern, text):
        self.tap_on(self.field(pattern)["rect"])
        self.pause(0.3)
        for _ in range(text.count("\b")):
            self.call("key", "BackSpace")
        self.call("text", text.replace("\b", ""))

    def says(self, pattern, seconds=3):
        """Something outside of the lock screen says so."""
        def look():
            return any(pattern.search(n["name"]) or pattern.search(n["text"]) for n in self.screen()
                       if n["app"] != "kscreenlocker_greet")
        return wait_until(look, seconds, 0.05)

    def pam(self, service, *texts, by="root", remote=""):
        """What PAM says to these texts: [return value, seconds, messages] for each."""
        run = self.root if by == "root" else self.user
        r = run("/acceptance/clients/pam-try %s %s %s" % (service, USER, remote), stdin="\n".join(texts) + "\n", timeout=300)
        return json.loads(r.stdout)["answers"]

    # ---- settings through the interface, for the steps a case does not look at
    def settings(self, method, *secrets):
        r = self.user("/acceptance/clients/settings-call " + method, stdin="\n".join(secrets) + "\n")
        return json.loads(r.stdout)

    def account_accepts(self, pin):
        return self.user("printf '%%s\\0' '%s' | /usr/sbin/unix_chkpwd %s nullok" % (pin, USER), check=False).returncode == 0
