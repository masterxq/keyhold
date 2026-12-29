# SPDX-License-Identifier: GPL-3.0-or-later
"""F5 (the page with the code), F17 to F20: the recovery code."""
import re
import time

from case import case, error, expect, ok, wait_until
from phone import BenchError, PIN
from setup import CODE, CRASH_FILE, STORE
from vault import CREATE, GET, LOCK_STATE, TOO_SOON, create

BOTH = ["de_DE", "en_US"]
NEW = "5678"


def lose_everything(p):
    """The hardware forgets: a repair, a reset, another phone with a copy of the data."""
    p.hardware("wipe")
    p.reboot()


def code_on_screen(p, seconds=15):
    pattern = re.compile(r"(?<![\w-])%s(?![\w-])" % CODE)

    def look():
        texts = [n["name"] or n["text"] for n in p.screen() if n["app"] != "kscreenlocker_greet"]
        return next((m.group() for m in map(pattern.search, texts) if m), None)
    return wait_until(look, seconds, 0.2, "a page shows the code in three groups")


def no_code_on_screen(p, seconds):
    try:
        code = code_on_screen(p, seconds)
    except AssertionError:
        return
    raise AssertionError("the page with the code comes although it was shown: " + code)


@case("F17-page", "After the first PIN one page shows the code and says to write it down; no PIN, no typing it back, never again",
      ["code-never-shown", "no-write-it-down", "asks-the-code-back", "untranslated"], BOTH, seconds=80)
def page(bench):
    p = bench.unlocked_phone(set_up=False)
    code = code_on_screen(p)
    expect(p.says(p.words("write-down")), "the page says to write it down")
    expect(not [n for n in p.screen() if n["role"] == "password text" and n["app"] != "kscreenlocker_greet"],
           "the page does not ask for the PIN that was entered a moment ago")
    p.screenshot("SETUP-4")
    p.tap_button(p.words("next"))
    wait_until(lambda: p.status()["set-up"], 5, 0.2, "one tap ends it, without typing the code back")
    time.sleep(1)
    expect(code not in " ".join(p.texts()), "the code is gone from the screen")
    expect(p.account_accepts(code) and not p.account_accepts(PIN), "the emergency login takes the code and knows no PIN")
    journal = p.root("journalctl -b --no-pager").stdout
    expect(code not in journal and code.replace("-", "") not in journal, "the code is not in the journal")
    p.reboot()
    p.unlock()
    no_code_on_screen(p, 5)


def start_wizard(p):
    p.root("sed -i s/wizardRun=true/wizardRun=false/ /etc/xdg/plasmamobilerc /home/phone/.config/plasmamobilerc", check=False)
    p.start_session()


def next_until(p, done, what):
    """Goes through the first setup with its button for the next page."""
    for _ in range(15):
        if wait_until(done, 2, 0.1):
            return
        p.tap_button(p.words("next"))
    raise AssertionError(what)


def password_fields(p):
    return [n["name"] for n in p.screen() if n["role"] == "password text" and n["app"] != "kscreenlocker_greet"]


@case("F17-wizard", "On a new phone the page with the code is part of setting it up; the PIN entered a moment ago is not asked again",
      needs="ui", seconds=80, languages=BOTH,
      breaks={"wizard-not-listed": "sed -i 's, /usr/bin/plasma-mobile-initial-start,,' /usr/lib/keyhold/keyhold.conf; systemctl restart keyhold"})
def wizard(bench):
    p = bench.phone(set_up=False, session=False)
    start_wizard(p)
    p.unlock()
    # Plasma Mobile starts it itself

    def shown():
        expect(not password_fields(p), "no page asks for the PIN again", password_fields(p))
        try:
            return code_on_screen(p, 0)
        except AssertionError:
            return None
    next_until(p, shown, "setting up never shows the code")
    code = shown()
    expect(p.says(p.words("write-down")), "the page says to write it down")
    p.screenshot("SETUP-3")
    p.expect_fits()
    p.tap_button(p.words("next"))
    wait_until(lambda: p.status()["set-up"], 5, 0.2, "going on ends it")
    expect(p.account_accepts(code), "the code is the emergency login")
    time.sleep(1.5)
    expect(code not in " ".join(p.texts()), "the code is gone from the screen")


@case("F17-new-pin", "A phone without a PIN starts with the first setup: choose a PIN, repeat it, write down the code",
      needs="ui", seconds=90, languages=BOTH,
      breaks={"typo-unseen": "sed -i 's/field.text !== pin/false/' /usr/share/plasma/mobileinitialstart/io.github.masterxq.keyhold.initialstart/contents/ui/main.qml"})
def new_pin(bench):
    p = bench.phone(prepare=["passwd -d phone", "sed -i s/LockOnStart=true/LockOnStart=false/ /etc/xdg/kscreenlockerrc"], set_up=False, session=False)
    start_wizard(p)
    expect(not p.locked(), "nobody has to know a PIN to get in")
    # Plasma Mobile starts it itself
    next_until(p, lambda: password_fields(p), "setting up never asks for a PIN")
    p.screenshot("SETUP-1")
    p.type_into(re.compile("^PIN$"), NEW)
    p.tap_button(p.words("next"))
    wait_until(lambda: p.says(p.words("same-again"), 0), 5, 0.1, "the PIN is asked for a second time")
    p.type_into(re.compile("^PIN$"), "9999")
    p.tap_button(p.words("next"))
    expect(p.says(p.words("not-same")), "another PIN is told")
    p.screenshot("SETUP-2")
    p.type_into(re.compile("^PIN$"), "\b" * 4 + NEW)
    p.tap_button(p.words("next"))
    code = code_on_screen(p)
    p.screenshot("SETUP-3")
    expect(not p.status()["set-up"], "nothing counts before the code was shown")
    p.tap_button(p.words("next"))
    wait_until(lambda: p.status()["set-up"], 5, 0.2, "going on ends it")
    answers = p.pam("login", "9999", NEW)
    expect(answers[0][0] != 0 and answers[1][0] == 0 and p.account_accepts(code), "PIN and code are the ones of the pages", answers)
    p.lock()
    p.unlock(NEW)


def is_valid(p, code):
    """The page is through: the account is set up, and with the code that was on the screen."""
    wait_until(lambda: p.status()["set-up"], 5, 0.2, "one tap ends it")
    expect(p.account_accepts(code), "the code on the screen is the emergency login")


@case("F17-wizard-lock", "The phone locks while the first setup shows the code: the same code is there afterwards, and going on works",
      needs="ui", seconds=90)
def wizard_lock(bench):
    p = bench.phone(set_up=False, session=False)
    start_wizard(p)
    p.unlock()

    def shown():
        try:
            return code_on_screen(p, 0)
        except AssertionError:
            return None
    next_until(p, shown, "setting up never shows the code")
    code = shown()
    time.sleep(1.5)  # a lock right after the unlock is lost
    p.lock()
    p.unlock()
    time.sleep(2)
    expect(shown() == code, "it is still the same code")
    p.tap_button(p.words("next"))
    is_valid(p, code)


@case("F17-page-lock", "The phone locks, more than once, while the page after an update shows the code: it is the same code every time",
      needs="ui", seconds=90)
def page_lock(bench):
    p = bench.unlocked_phone(set_up=False)
    code = code_on_screen(p)
    for _ in range(3):
        time.sleep(1.5)  # a lock right after the unlock is lost
        p.lock()
        p.unlock()
        time.sleep(1)
        expect(code_on_screen(p) == code, "it is still the same code")
    p.tap_button(p.words("next"))
    is_valid(p, code)
    p.lock()
    p.unlock()
    time.sleep(2)
    expect(code not in " ".join(p.texts()), "and it does not come back")


@case("F17-page-closed", "The page with the code is closed without going on: the next unlock shows the same code again", needs="ui", seconds=90)
def page_closed(bench):
    p = bench.unlocked_phone(set_up=False)
    code = code_on_screen(p)
    p.call("tap", 304, 927)  # close, in the navigation bar
    time.sleep(2)
    expect(code not in " ".join(p.texts()), "it does not come back at once")
    time.sleep(1)
    p.lock()
    p.unlock()
    expect(code_on_screen(p) == code, "it is the same code")
    p.tap_button(p.words("next"))
    is_valid(p, code)


@case("F17-wizard-restart", "The service starts again while the first setup shows the code: the page says that it is not valid, and there is another one",
      needs="ui", seconds=90, languages=BOTH)
def wizard_restart(bench):
    p = bench.phone(set_up=False, session=False)
    start_wizard(p)
    p.unlock()

    def shown():
        try:
            return code_on_screen(p, 0)
        except AssertionError:
            return None
    next_until(p, shown, "setting up never shows the code")
    code = shown()
    p.service("restart")
    time.sleep(1)
    p.tap_button(p.words("next"))
    expect(p.says(p.words("not-valid"), 5), "the page says that the code is not valid")
    time.sleep(1)  # the message fades in
    p.screenshot("SETUP-1-again")
    p.type_into(re.compile("^PIN$"), PIN)
    p.tap_button(p.words("next"))
    second = code_on_screen(p)
    expect(second != code, "it is a new code")
    p.tap_button(p.words("next"))
    is_valid(p, second)


@case("F17-page-restart", "The service starts again while the code is shown: the page says that it is not valid, the next unlock brings another one",
      needs="ui", seconds=90, languages=BOTH)
def page_restart(bench):
    p = bench.unlocked_phone(set_up=False)
    code = code_on_screen(p)
    p.service("restart")
    time.sleep(1)
    p.tap_button(p.words("next"))
    expect(p.says(p.words("not-valid"), 5), "the page says that the code is not valid")
    expect(code not in " ".join(p.texts()), "the code is gone from the screen")
    p.screenshot("SETUP-4-not-valid")
    p.tap_button(p.words("next"))
    time.sleep(1.5)
    expect(not p.status()["set-up"] and p.account_accepts(PIN), "nothing has changed")
    p.lock()
    p.unlock()
    second = code_on_screen(p)
    p.tap_button(p.words("next"))
    is_valid(p, second)


@case("F17-two-pages", "Another page got a code meanwhile: the one that is through says that its code is not valid and shows another",
      needs="ui", seconds=90, languages=BOTH)
def two_pages(bench):
    p = bench.unlocked_phone(set_up=False)
    first = code_on_screen(p)
    other = p.settings("BeginRecovery", PIN)["value"]
    p.tap_button(p.words("next"))
    expect(p.says(p.words("not-valid"), 8), "the page says that the code is not valid")
    time.sleep(1)  # the message fades in
    p.screenshot("SETUP-4-replaced")
    p.expect_fits()
    second = code_on_screen(p)
    expect(second not in (first, other), "it shows another one")
    p.tap_button(p.words("next"))
    is_valid(p, second)
    expect(not p.account_accepts(first) and not p.account_accepts(other), "and only this one counts")


@case("F17-slow", "With a slow service the page shows one code, and it stays the one", needs="ui", seconds=90)
def slow(bench):
    p = bench.phone(set_up=False)
    # every answer of the hardware takes about half a second
    p.root("systemd-run -q sh -c 'pid=$(systemctl show -P MainPID keyhold-simulator); while :; do kill -STOP $pid; sleep 0.5; kill -CONT $pid; sleep 0.01; done'")
    # and other programs are busy with the service, so that the screens hear of changes again and again
    p.root("echo %s | tee /tmp/pin" % PIN)
    p.start("sh -c 'for i in $(seq 40); do /acceptance/clients/settings-call StartOver < /tmp/pin & sleep 0.35; done'")
    p.unlock()
    codes = []
    end = time.monotonic() + 15
    while time.monotonic() < end:
        try:
            code = code_on_screen(p, 0.1)
        except AssertionError:
            continue
        if code not in codes:
            codes.append(code)
            end = time.monotonic() + 8
    expect(len(codes) == 1, "one code is shown", codes)
    p.tap_button(p.words("next"))
    wait_until(lambda: p.status()["set-up"], 20, 0.2, "one tap ends it")
    expect(p.account_accepts(codes[0]), "it is the emergency login")


@case("F18-lock", "The phone locks while the settings show a new code: it is still there afterwards and becomes valid", needs="ui", seconds=90)
def new_code_lock(bench):
    p = bench.unlocked_phone()
    old = p.code
    p.open_page("recovery")
    p.type_into(p.words("old-pin"), PIN)
    p.tap_button(p.words("do-create"))
    new = code_on_screen(p)
    p.lock()
    p.unlock()
    time.sleep(1)
    expect(code_on_screen(p) == new, "it is still the same code")
    p.tap_button(p.words("next"))
    wait_until(lambda: p.account_accepts(new), 5, 0.2, "it is valid")
    expect(not p.account_accepts(old), "and the old one is not")


@case("F17-only-listed", "A program that is not meant for it cannot take the code of a new account", ["anybody-sets-up"], seconds=60)
def only_listed(bench):
    p = bench.phone(set_up=False)
    p.unlock()
    r = p.user("busctl --system call io.github.masterxq.Keyhold1 /io/github/masterxq/Keyhold1 io.github.masterxq.Keyhold1.Settings "
               "BeginPreparedSetup", check=False)
    expect(r.returncode != 0 and not r.stdout.strip(), "the call is refused", r.stdout + r.stderr)


@case("F17-interrupted", "The phone goes off while the code is shown: the page comes back with another one and says which counts",
      ["code-never-shown", "no-write-it-down"], seconds=80)
def interrupted(bench):
    p = bench.unlocked_phone(set_up=False)
    first = code_on_screen(p)
    p.reboot()
    p.unlock()
    second = code_on_screen(p)
    expect(first != second, "it is a new code")
    expect(p.says(p.words("only-this")), "the page says that an earlier code does not count")
    p.tap_button(p.words("next"))
    wait_until(lambda: p.status()["set-up"], 5, 0.2, "the set-up is done")
    expect(p.account_accepts(second) and not p.account_accepts(first), "the second code is the right one")


@case("F5-crash", "The service dies at any step of the set-up: the PIN or the code shown last unlocks, the wallet opens",
      ["setup-half"], seconds=300)
def setup_crash(bench):
    p = bench.phone(set_up=False, session=False)
    tried, points = [], [x for x in p.crash_points() if not x.startswith("change-pin")]
    expect(points, "bench: the service names its steps", p.crash_points())
    value = None
    for point in points:
        p.forget_everything()
        p.root("rm -rf /home/phone/.local/share/kwalletd; echo phone:%s | chpasswd -c YESCRYPT" % PIN)
        code = p.settings("BeginRecovery", PIN)["value"]
        p.crash_at(point)
        p.settings("ConfirmRecovery", code)
        time.sleep(1)
        if p.root("test -e %s && echo no || echo yes" % CRASH_FILE).stdout.strip() == "no":
            p.root("rm -f " + CRASH_FILE)
            continue
        tried.append(point)
        p.reboot(session=False)
        answers = p.pam("login", PIN, code)
        bench.note("%s: %s" % (point, "/".join("yes" if a[0] == 0 else "no" for a in answers)))
        expect(0 in (answers[0][0], answers[1][0]), "%s: PIN or code gets in" % point, answers)
        value = p.status()
        expect(value["set-up"] == (answers[1][0] == 0), "%s: the code counts exactly if the account is set up" % point, value)
    expect(tried, "bench: at least one step was hit", points)
    p.start_session()
    p.unlock()
    ok(p.start("walletclient libsecret write a value"), "the wallet works after the last one", 15)


@case("F18-new-code", "A new code in the settings: needs the PIN, ends the old one, and the page says so",
      ["old-code-works", "old-code-unmentioned"], BOTH, seconds=80)
def new_code(bench):
    p = bench.unlocked_phone()
    old = p.code
    p.open_page("recovery")
    expect(p.says(p.words("old-code"), 8), "the page says that the present code ends")
    p.type_into(p.words("old-pin"), PIN)
    p.screenshot("SET-3")
    p.tap_button(p.words("do-create"))
    new = code_on_screen(p)
    expect(new != old, "the new code is another one")
    p.tap_button(p.words("next"))
    wait_until(lambda: p.account_accepts(new), 5, 0.2, "the emergency login takes the new code")
    expect(not p.account_accepts(old), "and not the old one")
    lose_everything(p)
    p.unlock_with_code(new)
    r = p.settings("Restore", old, PIN)
    expect(r["result"] == "error" and r["error"] == "WrongCode", "the old code restores nothing", r)


def lock_out(p):
    """Wrong PINs until the lock screen counts down (LOCK-3)."""
    for _ in range(12):
        p.enter_pin("0000")
        if p.lock_screen_says(p.words("seconds"), 5):
            return
    raise AssertionError("after 12 wrong PINs the lock screen names no time to wait")


def set_new_pin(p):
    """CODE-1: a new PIN after unlocking with the code."""
    p.field(p.words("new-pin"), 10)
    expect(not [n for n in p.screen() if n["role"] in ("text", "entry", "password text") and n["app"] != "kscreenlocker_greet"
                and (p.words("recovery").search(n["name"] + n["description"]) or p.words("old-pin").search(n["name"]))],
           "the page asks neither for the code again nor for the old PIN")
    p.screenshot("CODE-1")
    p.type_into(p.words("new-pin"), NEW)
    p.type_into(p.words("again"), NEW)
    p.tap_button(p.words("do-change"))
    time.sleep(1.5)
    answers = p.pam("login", PIN, NEW)
    expect(answers[0][0] != 0 and answers[1][0] == 0, "the new PIN counts and the old one does not", answers)


@case("F19-forgotten", "PIN forgotten: from the lock screen to the code, and on the next page to a new PIN; everything stays",
      ["no-forgot-link", "forgot-link-late", "no-new-pin-page", "code-twice", "pin-change-forgets-keys", "lockout-stays"], BOTH, seconds=120)
def forgotten(bench):
    p = bench.unlocked_phone()
    key = create(p)
    p.lock()
    p.open_keypad()
    expect(p.lock_screen_says(p.words("forgotten"), 3), "the way out is there from the first look at the keypad on")
    p.screenshot("LOCK-1")
    lock_out(p)
    p.screenshot("LOCK-3")
    p.tap_button(p.words("forgotten"))
    wait_until(p.letters, 5, 0.1, "the code is asked for, with letters")
    p.screenshot("LOCK-4")
    time.sleep(0.5)
    p.call("text", p.code, 0.1)
    p.call("key", "Return")
    wait_until(lambda: not p.locked(), 15, 0.1, "the code unlocks although the PIN is locked out")
    set_new_pin(p)
    p.reboot()
    p.unlock(NEW)
    job = p.start(GET)
    p.prompt_pin(NEW)
    expect(ok(job, "the application gets its key with the new PIN", 5)["key"] == key, "it is the same key")
    expect(p.account_accepts(p.code), "the code stays the same")


@case("F19-early-return", "The whole code and Return within the waiting time after a failed PIN: it counts once the time is over, nobody types twice",
      needs="ui", seconds=110, languages=BOTH,
      breaks={"return-too-soon": TOO_SOON, "return-lost": TOO_SOON + "; sed -i 's/if (!root.responded) {/if (false) {/' " + LOCK_STATE})
def early_return(bench):
    p = bench.unlocked_phone()
    # PAM waits 1.5 to 2.5 s, too short to type in it for sure; with this 3.7 to 6.3 s
    p.root("sed -i '1a auth optional pam_faildelay.so delay=5000000' /etc/pam.d/kde")

    def code_at_once(begin):
        p.call("text", p.code.lower() + "\n", 0.01)  # after a capital letter the test's Shift is now and then still down
        seconds = time.monotonic() - begin
        if seconds > 3.2:
            raise BenchError("the test types too slowly for the waiting time of KDE: %.1f s" % seconds)
        wait_until(lambda: not p.locked(), 10, 0.05, "the code unlocks without being typed again")
        expect("too soon" not in p.root("journalctl -b --no-pager").stdout, "no login was tried within the waiting time")

    # the user goes to the code after a wrong PIN
    time.sleep(1.5)  # a lock right after the unlock is lost
    p.lock()
    p.open_keypad()
    way_out = next(n for n in p.screen("kscreenlocker_greet") if "button" in n["role"] and p.words("forgotten").search(n["name"]))
    p.enter_pin("0000")
    expect(p.lock_screen_says(p.words("wrong"), 6), "a wrong PIN is told")
    begin = time.monotonic()
    p.tap_on(way_out["rect"])
    time.sleep(0.5)
    code_at_once(begin)
    p.tap_button(p.words("later"), seconds=10)
    # the lock screen goes there itself when the PIN cannot be checked
    p.hardware("tee off")
    p.reboot()
    p.open_keypad(letters=True)
    if not p.letters():
        p.enter_pin(PIN)
    begin = time.monotonic()
    wait_until(p.letters, 20, 0.02, "the lock screen switches to letters by itself")
    begin = max(begin, time.monotonic() - 0.3)
    code_at_once(begin)


@case("F19-restore", "The hardware forgot everything: the code and a new PIN bring back wallet and keys",
      ["restores-everything", "problem-always", "code-leaves-wallet-closed"], seconds=100)
def restore(bench):
    p = bench.unlocked_phone()
    key = create(p)
    create(p, "acceptance-bank create once 'Only here' --not-recoverable")
    ok(p.start("walletclient libsecret write a value"), "a program stores a value", 15)
    time.sleep(6)
    expect(p.status()["problem"] == "", "nothing is offered while nothing is lost", p.status())
    lose_everything(p)
    p.unlock_with_code()
    r = ok(p.start("walletclient libsecret read a"), "the wallet opens with the code", 10)
    expect(r["value"] == "value", "with its content", r)
    expect(p.status()["problem"] == "lost", "the loss is known", p.status())
    set_new_pin(p)
    job = p.start(GET)
    p.prompt_pin(NEW)
    expect(ok(job, "the application gets its key", 5)["key"] == key, "it is the same key")
    r = p.start("acceptance-bank get once 'Only here'").result(5)
    expect(r and r.get("error") == "KeyLost", "a key that must not be recoverable stays lost", r)
    p.lock()
    p.unlock(NEW)
    expect(p.status()["problem"] == "", "nothing is left for the user to do", p.status())


@case("F19-typing", "Typing the code: small letters, blanks and look-alikes are fine, a typing error is one and locks nobody out",
      ["typing-errors-unseen", "code-in-capitals-only"], seconds=90)
def typing(bench):
    p = bench.unlocked_phone()
    code = p.code
    same = code.lower().replace("0", "o").replace("1", "l")
    for text in (same.replace("-", " "), same.replace("-", "")):
        expect(p.settings("CheckCode", text)["value"], "small letters, blanks, o and l are the same code", text)
    wrong = code[:-1] + ("2" if code[-1] != "2" else "3")
    swapped = code[1] + code[0] + code[2:]
    expect(not p.settings("CheckCode", wrong)["value"], "a wrong character is found")
    expect(swapped == code or not p.settings("CheckCode", swapped)["value"], "two swapped characters are an error")
    p.hardware("tee off")
    p.reboot()
    for _ in range(3):
        try:
            p.unlock_with_code(wrong, 4)
        except AssertionError:
            continue
        raise AssertionError("a wrong code unlocks")
    p.unlock_with_code(same)


@case("F19-wrong-code", "A code of another phone unlocks and restores nothing", ["any-code", "any-code-unlocks"], seconds=80)
def wrong_code(bench):
    p = bench.unlocked_phone()
    create(p)
    body = "ABCD-EFGH-JKM"
    foreign = next(body + c for c in "0123456789ABCDEFGHJKMNPQRSTVWXYZ" if p.settings("CheckCode", body + c)["value"])
    expect(p.pam("login", foreign)[0][0] != 0, "a well formed but foreign code does not log in")
    lose_everything(p)
    p.unlock_with_code()
    r = p.settings("Restore", foreign, PIN)
    expect(r["result"] == "error" and r["error"] == "WrongCode", "nor does it restore", r)
    r = p.start(GET).result(4)
    expect(not r or r["result"] == "error", "the key is not handed out", r)


@case("F20-lost", "A lost key is told as lost and never replaced quietly", ["lost-looks-missing", "lost-silently-new"], seconds=80)
def lost(bench):
    p = bench.unlocked_phone()
    key = create(p)
    create(p, "acceptance-bank create once 'Only here' --not-recoverable")
    lose_everything(p)
    p.unlock_with_code()
    restored = p.settings("Restore", p.code, PIN)
    expect(restored["result"] == "ok" and restored["value"]["not-restored"] == 1, "one of the two keys comes back", restored)
    get, make = GET.replace("vault", "once"), CREATE.replace("vault", "once")
    error(p.start(get), "KeyLost", "a lost key", 10)
    error(p.start(make), ("Exists", "KeyLost"), "a new key in the place of the lost one, without saying so", 10)
    p.no_prompt()
    listed = ok(p.start("acceptance-bank list --background"), "the application lists its keys")["keys"]
    expect(listed["once"]["lost"] and not listed["vault"]["lost"], "the list says which one is lost", listed)
    job = p.start(make + " --replace-lost")
    p.prompt_pin(PIN)
    fresh = ok(job, "a new key, asked for in so many words", 10)["key"]
    expect(fresh != key, "it is a new one")


@case("F19-offline", "With a copy of the store and the code, keyholdctl gives back the keys without phone, service and hardware",
      needs="service", seconds=60)
def offline(bench):
    p = bench.unlocked_phone()
    key = create(p)
    create(p, "acceptance-bank create once 'Only here' --not-recoverable")
    p.root("install -o phone -m 600 %s/%d.json /home/phone/copy.json; systemctl mask --now --runtime keyhold.service" % (STORE, p.uid),
           check=False)
    p.hardware("tee off")

    def recover(code, options):
        return p.user("keyholdctl recover copy.json " + options, stdin=code + "\n", check=False)
    bank = "--key org.example.acceptance-bank "
    r = recover(p.code, bank + "vault")
    expect(r.stdout.strip().endswith(key), "the code gives the key of the application", r.stdout[-80:] + r.stderr[-300:])
    wallet = recover(p.code, "--wallet")
    expect(wallet.returncode == 0 and wallet.stdout.strip(), "and the password of the wallet", wallet.stderr)
    expect(recover(p.code, bank + "once").returncode != 0, "a key that must not be recoverable is not in it")
    body = "ABCD-EFGH-JKM"
    codes = [body + c for c in "0123456789ABCDEFGHJKMNPQRSTVWXYZ"]
    bad = [recover(c, "--wallet") for c in (codes[0], codes[7])]
    expect(all(r.returncode != 0 and not r.stdout.strip() for r in bad), "another code gives nothing")


@case("F19-keep", "After the code the old PIN can stay, and nobody asks again; the next unlock with the code offers a new one again",
      ["no-new-pin-page", "asks-for-ever"], seconds=100)
def keep(bench):
    p = bench.unlocked_phone()
    time.sleep(1.5)  # a lock right after the unlock is lost
    p.lock()
    p.open_keypad()
    p.tap_button(p.words("forgotten"))
    p.unlock_with_code()
    p.field(p.words("new-pin"), 10)
    p.tap_button(p.words("later"))
    time.sleep(1)
    expect(not wait_until(lambda: [n for n in p.screen() if p.words("new-pin").search(n["name"])], 3, 0.3), "the page is gone and stays away")
    p.lock()
    p.unlock()  # with the old PIN
    expect(not wait_until(lambda: [n for n in p.screen() if p.words("new-pin").search(n["name"])], 3, 0.3), "nor does it come after the PIN")
    p.lock()
    p.open_keypad()
    p.tap_button(p.words("forgotten"))
    p.unlock_with_code()
    p.field(p.words("new-pin"), 10)


@case("F20-settings", "The settings name the applications whose keys are lost, and lead to restoring them or to a new start",
      needs="ui", languages=BOTH, seconds=120,
      breaks={"settings-not-listed": "sed -i 's, /usr/bin/plasma-settings,,' /usr/lib/keyhold/keyhold.conf; systemctl restart keyhold"})
def lost_in_settings(bench):
    p = bench.unlocked_phone()
    key = create(p)
    create(p, "acceptance-bank create once 'Only here' --not-recoverable")
    lose_everything(p)
    p.unlock_with_code()
    p.field(p.words("new-pin"), 10)
    p.tap_button(p.words("later"))
    time.sleep(1)
    p.start("plasma-open-settings kcm_keyhold")
    expect(p.says(re.compile("Acceptance Bank"), 15), "the settings name the application")
    p.screenshot("SET-1-lost")
    p.tap_button(p.words("do-restore"))
    p.field(p.words("new-pin"), 5)
    time.sleep(0.5)  # the page slides in
    p.screenshot("RESTORE")
    p.type_into(p.words("new-pin"), NEW)
    p.type_into(p.words("again"), NEW)
    p.tap_button(p.words("do-restore"))
    wait_until(lambda: p.status()["problem"] == "", 20, 0.3, "the code brings back what can come back")
    job = p.start(GET)
    p.prompt_pin(NEW)
    expect(ok(job, "the application gets its key", 5)["key"] == key, "it is the same key")
    p.call("bring_to_front", "settings")
    expect(p.says(p.words("cannot-restore"), 5) and p.says(re.compile("Acceptance Bank"), 1), "a key that stays lost is named as such")
    p.screenshot("SET-1-gone")
    p.tap_button(p.words("give-up"))
    p.type_into(p.words("old-pin"), NEW)
    p.tap_button(p.words("give-up"))
    wait_until(lambda: not p.status()["lost-keys"], 10, 0.3, "the lost key is given up")
