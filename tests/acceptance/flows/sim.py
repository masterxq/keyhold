# SPDX-License-Identifier: GPL-3.0-or-later
"""The PIN of SIM cards: one question of the shell, and PINs in the wallet that keyhold opens. The modem is clients/sim-modem."""
import json
import re
import time

from case import case, expect, wait_until
from phone import PIN
from polkit import question

A, B = "8949000000000001111", "8949000000000002222"
WORDS = {
    "en": {"ask": r"^Enter SIM PIN$", "wrong": r"^Wrong SIM PIN$", "left": r"^%d attempts left$", "last": r"^Last attempt.*PUK",
           "later": r"^Later$", "store": r"^Store PIN$", "warning": r"have it written down", "unlocked": r"^SIM unlocked$",
           "stale": r"stored PIN is no longer right", "puk": r"^Enter PUK$", "new": r"^New SIM PIN$", "repeat": r"^Repeat new SIM PIN$",
           "wrong-puk": r"^Wrong PUK$", "not-same": r"not the same", "blocked": r"permanently blocked$", "locked": r"SIM Locked",
           "hint": r"Unlock the phone to use", "tap": r"Tap to unlock", "card": r"SIM %d · card number ends in %s", "ok": r"^OK$",
           "delete": r"^Delete$", "failed": r"^That did not work"},
    "de": {"ask": r"^SIM-PIN eingeben$", "wrong": r"^Falsche SIM-PIN$", "left": r"^Noch %d Versuche$", "last": r"^Letzter Versuch.*PUK",
           "later": r"^Später$", "store": r"^PIN speichern$", "warning": r"notiert zu haben", "unlocked": r"^SIM entsperrt$",
           "stale": r"gespeicherte PIN stimmt nicht mehr", "puk": r"^PUK eingeben$", "new": r"^Neue SIM-PIN$",
           "repeat": r"^Neue SIM-PIN wiederholen$", "wrong-puk": r"^Falsche PUK$", "not-same": r"nicht gleich",
           "blocked": r"dauerhaft gesperrt$", "locked": r"SIM.*gesperrt", "hint": r"Entsperre das Telefon", "tap": r"Tippe",
           "card": r"SIM %d · Kartennummer endet auf %s", "ok": r"^OK$", "delete": r"^Löschen$", "failed": r"^Das hat nicht geklappt"},
}
BOTH = ("de_DE", "en_US")
BUS = """cat > /etc/dbus-1/system.d/sim-modem.conf <<'X'
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><policy user="root"><allow own="org.freedesktop.ModemManager1"/></policy>
<policy context="default"><allow send_destination="org.freedesktop.ModemManager1"/></policy></busconfig>
X
cat > /etc/systemd/system/sim-modem.service <<'X'
[Service]
ExecStart=/usr/bin/python3 /acceptance/clients/sim-modem
Type=dbus
BusName=org.freedesktop.ModemManager1
[Install]
WantedBy=multi-user.target
X
systemctl daemon-reload; systemctl reload dbus; systemctl enable -q --now sim-modem"""


WALLET = 7  # seconds until the wallet is written


class Sims:
    """The SIM side of a phone."""

    def __init__(self, p):
        self.p = p

    def words(self, name, *values):
        text = WORDS[self.p.language[:2]][name]
        return re.compile(text % values if values else text)

    def modem(self, line):
        r = self.p.root("python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(\"/run/sim-modem.sock\");"
                        " s.sendall((sys.argv[1]+\"\\n\").encode()); print(s.makefile().readline())' '%s'" % line).stdout
        answer = json.loads(r)
        if isinstance(answer, dict) and "error" in answer:
            raise RuntimeError("sim-modem: %s: %s" % (line, answer))
        return answer

    def insert(self, slot, iccid, **more):
        self.modem("insert(%d, \"%s\"%s)" % (slot, iccid, "".join(", %s=%s" % (k, json.dumps(v) if not isinstance(v, bool) else v)
                                                                for k, v in more.items())))

    def card(self, iccid):
        return self.modem("state()")["cards"][iccid]

    def sent(self):
        return self.modem("state()")["sent"]

    def frame(self):
        """The question, by its button to put it off or its headings; None if it is not there."""
        for frame in self.p.frames():
            if frame[0]["app"] == "plasmashell" and re.search("Unlock SIM|SIM entsperren", frame[0]["name"]):
                return frame
        return None

    def shows(self, name, *values):
        pattern = self.words(name, *values)
        return any(pattern.search(n["name"]) or pattern.search(n["text"]) for n in self.frame() or ())

    def wait(self, name, *values, seconds=10):
        wait_until(lambda: self.shows(name, *values), seconds, 0.1, "the question for the SIM says /%s/" % self.words(name, *values).pattern)

    def gone(self, seconds=6):
        wait_until(lambda: not self.frame(), seconds, 0.1, "the question for the SIM goes away")

    def never(self, seconds):
        expect(not wait_until(self.frame, seconds, 0.1), "no question for a SIM")

    def button(self, name):
        self.p.tap_button(self.words(name), self.frame())

    def type(self, digits, enter=True):
        keys = wait_until(lambda: (lambda k: len(k) == 10 and k)(
            {n["name"]: n["rect"] for n in self.frame() or () if "button" in n["role"] and n["name"].isdigit()}), 3, 0.1, "the keypad of the SIM question")
        for digit in digits:
            self.p.tap_on(keys[digit])
        if enter:
            self.p.pause(0.1)
            self.button("ok")

    def store(self):
        box = wait_until(lambda: next((n for n in self.frame() or () if self.words("store").search(n["name"])), None), 3, 0.1, "the option to store the PIN")
        self.p.tap_on(box["rect"])

    def unlocked(self, iccid, seconds=10):
        wait_until(lambda: not self.card(iccid)["locked"], seconds, 0.1, "the SIM is unlocked")

    def stored(self, iccid):
        return "PinStored=true" in self.p.user("grep -A3 -F '[Sim][%s]' ~/.config/simpinrc" % iccid, check=False).stdout

    def notes(self):
        return [n for n in self.p.notifications() if self.words("locked").search(n.get("summary", ""))]


def phone(bench, unlocked=True, before=()):
    p = bench.phone()
    p.root(BUS)
    p.reboot()  # as on a phone, ModemManager is there before the shell
    sims = Sims(p)
    for line in before:
        sims.modem(line)
    if unlocked:
        p.unlock()
        time.sleep(1.5)
    return p, sims


def learn(sims, iccid=A, slot=1, pin="1234"):
    """The user has stored the PIN of this card."""
    sims.insert(slot, iccid, pin=pin)
    sims.wait("ask")
    sims.store()
    sims.type(pin)
    sims.unlocked(iccid)
    wait_until(lambda: sims.stored(iccid), 10, 0.1, "the PIN is stored")
    sims.gone()


def restart(p, sims):
    """Phone off and on: the cards are locked again."""
    p.pause(WALLET)
    p.reboot()
    p.unlock()


@case("S1-insert", "A card is inserted while the phone is in use: one question, digits, connected", (), BOTH, needs="ui", seconds=60)
def insert(bench):
    p, sims = phone(bench)
    sims.insert(2, A)
    sims.wait("ask")
    sims.wait("card", 2, A[-4:])
    sims.wait("left", 3)
    p.screenshot("S1-question")
    p.expect_fits()
    sims.type("12", enter=False)
    p.screenshot("S1-typing")
    sims.type("34")
    sims.wait("unlocked", seconds=5)
    p.screenshot("S1-unlocked")
    sims.gone()
    sims.unlocked(A)
    expect(sims.sent() == ["pin"], "the PIN was sent once", sims.sent())
    expect(not sims.stored(A), "nothing is stored without being asked to")
    sims.never(3)
    found = [w for w in p.call("windows_added") if w["kind"] in ("window", "dialog") and w["program"] != "plasmashell"]
    expect(not found, "no other window asks", found)


@case("S1-replaced", "The modem objects are replaced while the user types: no digit is lost, one question", (), needs="ui")
def replaced(bench):
    p, sims = phone(bench)
    sims.insert(1, A, again=0)
    sims.wait("ask")
    sims.type("12", enter=False)
    sims.modem("replace(3, 900)")
    for _ in range(25):
        expect(sims.frame(), "the question stays while the objects are replaced")
        p.pause(0.1)
    p.pause(1)
    sims.type("34")
    sims.unlocked(A)
    expect(sims.sent() == ["pin"], "one attempt", sims.sent())


@case("S1-gap", "The PIN is confirmed while there is no modem object: it is sent when the card is back", (), needs="ui")
def gap(bench):
    p, sims = phone(bench)
    sims.insert(1, A, again=0)
    sims.wait("ask")
    sims.type("1234", enter=False)
    sims.modem("restart(2500)")
    sims.button("ok")
    expect(sims.sent() == [], "there was nothing to send it to", sims.sent())
    sims.unlocked(A)
    expect(sims.sent() == ["pin"], "one attempt", sims.sent())


@case("S1-race", "The modem object goes while the PIN is on its way: it is sent again, no attempt is lost", (), needs="ui")
def race(bench):
    p, sims = phone(bench)
    sims.insert(1, A, again=0)
    sims.wait("ask")
    sims.modem("behave(lost=2)")
    sims.type("1234")
    sims.unlocked(A)
    expect(sims.card(A)["pins"] == 3 and sims.sent() == ["pin"], "the card has seen it once", sims.sent())


@case("S1-pulled", "The card is pulled while the question is open; it closes, and comes back with the card", (), needs="ui")
def pulled(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    sims.modem("pull(1)")
    sims.gone(10)
    sims.insert(1, A)
    sims.wait("ask")


@case("S1-elsewhere", "The card is unlocked by another program: the question closes", (), needs="ui")
def elsewhere(bench):
    p, sims = phone(bench)
    sims.insert(1, A, again=0)
    sims.wait("ask")
    sims.modem("unlock(1)")
    sims.gone(3)


@case("S2-lock-screen", "On the lock screen there is only a hint; the question comes after unlocking", (), BOTH, needs="ui")
def lock_screen(bench):
    p, sims = phone(bench, unlocked=False)
    sims.insert(1, A)
    wait_until(sims.notes, 10, 0.2, "a notification says that the SIM is locked")
    expect(sims.words("hint").search(sims.notes()[-1]["body"]), "and that the phone has to be unlocked", sims.notes())
    p.pause(1)
    p.screenshot("S2-lock-screen")
    expect(not sims.frame(), "no question above the lock screen")
    names = " ".join(n["name"] for n in p.screen("kscreenlocker_greet"))
    expect(not re.search("SIM.PIN", names), "nothing on the lock screen asks for the PIN of the SIM")
    p.unlock()
    sims.wait("ask")
    p.screenshot("S2-after-unlock")


@case("S2-lock-while-typing", "The screen locks while the question is open: it goes and starts anew", (), needs="ui")
def lock_while_typing(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    sims.type("12", enter=False)
    p.lock()
    expect(not sims.frame(), "no question above the lock screen")
    p.unlock()
    sims.wait("ask")
    sims.type("1234")
    sims.unlocked(A)


@case("S3-later", "Later closes the question; a notification stays and leads back to it", (), BOTH, needs="ui")
def later(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    sims.button("later")
    sims.gone(3)
    wait_until(sims.notes, 6, 0.2, "a notification stays")
    expect(sims.words("tap").search(sims.notes()[-1]["body"]), "it says what a tap does", sims.notes())
    p.screenshot("S3-note")
    p.lock()
    p.unlock()
    sims.never(3)
    p.user("busctl --user call org.kde.plasmashell /SimUnlock org.kde.plasma.SimUnlock Open s ''")
    sims.wait("ask")


@case("S4-wrong", "Wrong PINs: attempts count down, the last one is announced, the PUK gives a new PIN", (), BOTH, needs="ui", seconds=90)
def wrong(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    sims.type("1111")
    sims.wait("wrong")
    sims.wait("left", 2)
    p.screenshot("S4-wrong")
    sims.type("2222")
    sims.wait("last")
    p.screenshot("S4-last")
    p.expect_fits()
    sims.type("3333")
    sims.wait("puk")
    p.screenshot("S4-puk")
    p.expect_fits()
    sims.type("87654321")
    sims.wait("new")
    sims.type("5678")
    sims.wait("repeat")
    sims.type("5679")
    sims.wait("not-same")
    p.screenshot("S4-not-same")
    sims.type("5678")
    sims.type("5678")
    sims.wait("wrong-puk")
    p.screenshot("S4-wrong-puk")
    expect(sims.card(A)["puks"] == 9, "one attempt with the PUK is gone", sims.card(A))
    sims.type("12345678")
    sims.type("5678")
    sims.type("5678")
    sims.unlocked(A)
    expect(sims.card(A)["pin"] == "5678", "the new PIN is set", sims.card(A))


@case("S4-blocked", "No attempt for the PUK left: no field, only what to do", (), BOTH, needs="ui")
def blocked(bench):
    p, sims = phone(bench)
    sims.insert(1, A, again=0)
    sims.wait("ask")
    sims.modem("set(\"%s\", pins=0, puks=0)" % A)
    sims.wait("blocked")
    p.screenshot("S4-blocked")
    p.expect_fits()
    expect(not any(n["name"] == "5" for n in sims.frame()), "there is no keypad")


@case("S4-zero", "A PIN with a zero in front, and one of eight digits", (), needs="ui")
def zero(bench):
    p, sims = phone(bench)
    sims.insert(1, A, pin="0042")
    sims.wait("ask")
    sims.type("0042")
    sims.unlocked(A)
    sims.insert(2, B, pin="01234567")
    sims.wait("ask", seconds=15)
    sims.type("01234567")
    sims.unlocked(B)


@case("S5-store", "The PIN is stored: from then on the phone unlocks the SIM together with itself", (), BOTH, needs="ui", seconds=90)
def store(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    expect(not sims.shows("warning"), "the warning comes only with the option")
    sims.store()
    sims.wait("warning")
    p.screenshot("S5-warning")
    p.expect_fits()
    sims.type("1234")
    sims.unlocked(A)
    wait_until(lambda: sims.stored(A), 10, 0.1, "the PIN is stored")
    expect("1234" not in p.user("cat ~/.config/simpinrc").stdout.replace(A, ""), "the PIN is not in the settings file")
    p.pause(WALLET)
    p.reboot()
    p.pause(2)
    expect(sims.card(A)["locked"], "nothing is unlocked before the phone is")
    p.unlock()
    sims.unlocked(A, 15)
    sims.never(3)
    expect(sims.sent() == ["pin"], "one attempt", sims.sent())
    p.screenshot("S5-calm")


@case("S5-not-if-wrong", "A wrong PIN is not stored, the right one after it is", (), needs="ui")
def not_if_wrong(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    sims.store()
    sims.type("9999")
    sims.wait("wrong")
    p.pause(1)
    expect(not sims.stored(A), "a refused PIN is not stored")
    sims.type("1234")
    sims.unlocked(A)
    wait_until(lambda: sims.stored(A), 10, 0.1, "the right one is")


@case("S6-other-slot", "The stored PIN belongs to the card: right in the other slot, never for another card", (), needs="ui", seconds=90)
def other_slot(bench):
    p, sims = phone(bench)
    learn(sims, A, 1)
    sims.modem("pull(1)")
    p.pause(3)
    before = len(sims.sent())
    sims.insert(1, B, pin="7777")
    sims.wait("ask")
    expect(len(sims.sent()) == before and sims.card(B)["pins"] == 3, "the PIN of one card is never tried on another", sims.card(B))
    sims.insert(2, A)
    sims.unlocked(A, 20)
    expect(sims.card(B)["pins"] == 3, "the other card has all its attempts")


@case("S6-stale", "The PIN was changed in another phone: one attempt, then the user is asked with the reason", (), BOTH, needs="ui", seconds=90)
def stale(bench):
    p, sims = phone(bench)
    learn(sims)
    sims.modem("set(\"%s\", pin=\"4321\")" % A)
    restart(p, sims)
    sims.wait("stale", seconds=20)
    sims.wait("left", 2)
    p.screenshot("S6-stale")
    p.expect_fits()
    expect(sims.sent() == ["pin"] and not sims.stored(A), "one attempt, and the PIN is forgotten", sims.sent())
    sims.type("4321")
    sims.unlocked(A)


@case("S6-lost", "The phone goes off before the wallet is written: the question comes, and storing is offered again", (), needs="ui", seconds=90)
def lost(bench):
    p, sims = phone(bench)
    learn(sims)
    p.user("cp ~/.local/share/kwalletd/kdewallet.kwl ~/before.kwl")
    p.pause(WALLET)
    p.reboot()
    p.user("cp ~/before.kwl ~/.local/share/kwalletd/kdewallet.kwl")
    p.unlock()
    sims.wait("ask", seconds=20)
    expect(sims.sent() == [] and not sims.stored(A), "nothing was sent, and it is not shown as stored", sims.sent())
    expect(sims.shows("store"), "it can be stored again")
    sims.store()
    sims.type("1234")
    sims.unlocked(A)
    restart(p, sims)
    sims.unlocked(A, 20)


@case("S6-attempts-missing", "Not all attempts are left: the stored PIN is not tried", (), needs="ui", seconds=90)
def attempts_missing(bench):
    p, sims = phone(bench)
    learn(sims)
    sims.modem("set(\"%s\", pins=2)" % A)
    restart(p, sims)
    sims.wait("ask", seconds=20)
    expect(sims.sent() == [], "nothing was sent", sims.sent())


@case("S6-crash", "The phone dies during the attempt with the stored PIN: it is not repeated", (), needs="ui", seconds=120)
def crash(bench):
    p, sims = phone(bench)
    learn(sims)
    p.pause(WALLET)
    p.reboot()
    sims.modem("behave(hang=\"before-the-card\")")
    p.unlock()
    wait_until(sims.sent, 15, 0.1, "the stored PIN is sent")
    restart(p, sims)
    sims.wait("ask", seconds=20)
    expect(sims.sent() == [], "it is not sent again", sims.sent())
    sims.type("1234")
    sims.unlocked(A)
    restart(p, sims)
    sims.unlocked(A, 20)


@case("S6-no-number", "The number of the card cannot be read: the question comes, storing is not offered", (), needs="ui")
def no_number(bench):
    p, sims = phone(bench)
    sims.insert(1, A, readable=False)
    sims.wait("ask")
    expect(not sims.shows("store"), "there is no option to store the PIN")
    sims.type("1234")
    sims.unlocked(A)


@case("S7-two", "Two locked cards, one question after the other", (), needs="ui")
def two(bench):
    p, sims = phone(bench)
    sims.modem("behave()")
    sims.insert(1, A, again=0)
    sims.insert(2, B, pin="7777", again=0)
    sims.wait("card", 1, A[-4:])
    p.screenshot("S7-first")
    sims.type("1234")
    sims.wait("card", 2, B[-4:])
    p.screenshot("S7-second")
    sims.type("7777")
    sims.unlocked(A)
    sims.unlocked(B)
    sims.gone()


@case("S7-one-stored", "Two locked cards, one PIN stored: only the other one is asked for", (), needs="ui", seconds=90)
def one_stored(bench):
    p, sims = phone(bench)
    learn(sims, A, 1)
    sims.insert(2, B, pin="7777")
    sims.wait("card", 2, B[-4:], seconds=15)
    restart(p, sims)
    sims.unlocked(A, 20)
    sims.wait("card", 2, B[-4:])
    expect(sims.card(B)["pins"] == 3, "the other card has all its attempts")


@case("S8-restart", "ModemManager restarts: no question for a card that works", (), needs="ui")
def mm_restart(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    sims.type("1234")
    sims.unlocked(A)
    sims.gone()
    sims.modem("restart()")
    sims.never(5)


@case("S8-relock", "The modem restarts and locks the card: a hint, the question with the next unlock", (), needs="ui", seconds=90)
def relock(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    sims.type("1234")
    sims.unlocked(A)
    sims.gone()
    p.pause(1)
    sims.modem("relock(1)")
    sims.never(4)
    wait_until(sims.notes, 6, 0.2, "a notification")
    p.lock()
    p.unlock()
    sims.wait("ask")


@case("S9-call", "A call rings while the question is open: it steps aside and comes back", (), needs="ui")
def call(bench):
    p, sims = phone(bench)
    sims.insert(1, A, again=0, enabled=False)
    sims.insert(2, B, pin="7777", again=0)
    sims.wait("ask")
    sims.modem("ring(1)")
    sims.gone(3)
    p.pause(2)
    expect(not sims.frame(), "nothing covers the call")
    sims.modem("hang_up(1)")
    sims.wait("ask")


@case("S9-no-answer", "The modem does not answer: the question can be used again", (), needs="ui", seconds=90)
def no_answer(bench):
    p, sims = phone(bench)
    sims.insert(1, A, again=0)
    sims.wait("ask")
    sims.modem("behave(hang=\"before-the-card\")")
    sims.type("1234")
    sims.wait("failed", seconds=40)
    sims.modem("behave()")
    sims.type("1234")
    sims.unlocked(A)


@case("S9-back", "Back in the navigation bar puts the question off", (), needs="ui")
def back(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    p.screenshot("S9-back")
    p.call("tap", 415 - 110, 946 - 18)
    sims.gone(3)


PAGE = {
    "en": {"slot": r"^(SIM 1|Testnetz)", "lock": r"^SIM Lock", "row": r"^Stored PIN", "delete": r"^Delete stored PIN$", "unlock": r"^Unlock SIM$",
           "change": r"^Change PIN", "left": r"^Attempts left: 3$"},
    "de": {"slot": r"^(SIM 1|Testnetz)", "lock": r"^SIM.Sperre", "row": r"^Gespeicherte PIN", "delete": r"^Gespeicherte PIN löschen$",
           "unlock": r"^SIM entsperren$", "change": r"^PIN ändern", "left": r"^Verbleibende Versuche: 3$"},
}


def lock_page(p):
    """The page of the settings about the lock of the SIM in slot 1; returns its words."""
    words = {k: re.compile(v) for k, v in PAGE[p.language[:2]].items()}
    # the session of the container has no seat, so for polkit it is never the active one
    p.root("sed -i 's,<allow_any>no<,<allow_any>auth_self<,' /usr/share/polkit-1/actions/org.kde.plasma.networkmanagement.policy; systemctl restart polkit")
    p.pause(1)
    p.prompt = lambda: question(p)
    p.start("systemd-run --user --quiet --collect plasma-settings -m kcm_cellular_network")  # in the session, for polkit
    expect(p.says(words["slot"], 20), "the settings show the SIM")
    p.pause(1.5)  # until it stands still
    p.tap_button(words["slot"])
    p.pause(1)
    p.tap_button(words["lock"], seconds=5)
    p.pause(1)
    return words


@case("S10-settings", "The settings show the stored PIN after the PIN of the phone, and delete it", (), BOTH, needs="ui", seconds=90)
def settings(bench):
    p, sims = phone(bench)
    learn(sims)
    words = lock_page(p)
    p.screenshot("S10-page")
    p.expect_fits("plasma-settings")
    p.tap_button(words["row"])
    p.wait_prompt()
    expect(not p.says(re.compile("^1234$"), 0), "the PIN is not shown before the user has confirmed")
    p.pause(0.6)
    p.screenshot("S10-confirm")
    p.prompt_pin(PIN)
    expect(p.says(re.compile("^1234$"), 5), "the PIN is shown")
    p.pause(0.7)
    p.screenshot("S10-shown")
    p.expect_fits("plasma-settings")
    # inside a dialog the places count from its corner; it is in the middle of the page (between 62 and 910)
    nodes = p.screen("plasma-settings")
    dialog = next(n["rect"] for n in nodes if n["role"] == "dialog" and words["row"].search(n["name"]))
    x, y, w, h = next(n["rect"] for n in nodes if "button" in n["role"] and words["delete"].search(n["name"]))
    p.tap_on([(415 - dialog[2]) / 2 + x, (62 + 910 - dialog[3]) / 2 + y, w, h])
    wait_until(lambda: not sims.stored(A), 3, 0.1, "the PIN is deleted")
    p.pause(0.7)
    expect(not any("button" in n["role"] and n["rect"] and n["rect"][2] > 0 and words["row"].search(n["name"]) for n in p.screen("plasma-settings")),
           "the row is gone")
    p.screenshot("S10-deleted")


@case("S10-refused", "Without the PIN of the phone the stored PIN of the SIM stays hidden", (), needs="ui", seconds=90)
def refused(bench):
    p, sims = phone(bench)
    learn(sims)
    words = lock_page(p)
    p.tap_button(words["row"])
    p.wait_prompt()
    p.pause(0.6)
    p.tap_button(p.words("cancel"), p.prompt())
    expect(not p.says(re.compile("^1234$"), 3), "nothing is shown")


@case("S10-unlock", "From the settings to the question that was put off", (), BOTH, needs="ui")
def from_settings(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    sims.button("later")
    sims.gone(3)
    words = lock_page(p)
    p.screenshot("S10-locked")
    p.tap_button(words["unlock"])
    sims.wait("ask")
    sims.type("1234")
    sims.unlocked(A)


@case("S10-change", "Changing the PIN in the settings: the attempts are shown", (), needs="ui")
def change(bench):
    p, sims = phone(bench)
    sims.insert(1, A)
    sims.wait("ask")
    sims.type("1234")
    sims.unlocked(A)
    sims.gone()
    words = lock_page(p)
    p.tap_button(words["change"])
    expect(p.says(words["left"], 3), "the attempts left are shown")
    p.pause(0.7)
    p.screenshot("S10-change")
