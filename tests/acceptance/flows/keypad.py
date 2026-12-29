# SPDX-License-Identifier: GPL-3.0-or-later
"""Keypad or keyboard for a PIN: the choice of the user stays, nothing else changes it. And keyhold-demo tells what became of a note."""
import re
import time

from case import case, expect, ok, wait_until
from phone import PIN, BenchError
from vault import GET, create, gone

CHOICE = "kreadconfig6 --file plasmamobilerc --group Lockscreen --key pinKeyboard --default none"
GREETER = "kscreenlocker_greet"
SHELL = "/usr/share/plasma/shells/org.kde.plasma.mobileshell/contents/lockscreen/"
NOT_KEPT = "sed -i '/Settings.pinKeyboard = isKeyboardMode/d' %sLockScreenState.qml" % SHELL
FIXED = "printf '\\n[Lockscreen]\\npinKeyboard[$i]=false\\n' >> /etc/xdg/plasmamobilerc"
ALWAYS_KEPT = "sed -i 's/^    onCodeModeChanged: {/&\\n        ShellSettings.Settings.pinKeyboard = codeMode;/' %sLockScreenState.qml" % SHELL


def digits(p):
    """The keys of the keypad on the lock screen can be used."""
    names = {n["name"] for n in p.screen(GREETER) if n["role"] == "label"}
    return set("0123456789") <= names and any("button" in n["role"] and n["enabled"] and n["rect"][3] > 60 for n in p.screen(GREETER))


def swipe_up(p):
    """Opens the lock screen for a PIN, whichever way to type it has. Right after the start a swipe may be too early."""
    def is_open():
        return any("button" in n["role"] and n["enabled"] for n in p.screen(GREETER))
    for _ in range(5):
        if wait_until(is_open, 0.2, 0.1):
            return
        p.call("swipe", 200, 900, 200, 300, 0.3)
        if wait_until(is_open, 1.5, 0.1):
            return
    raise BenchError("the lock screen does not open")


def expect_digits(p, when):
    swipe_up(p)
    time.sleep(1.5)  # a keyboard comes up to 1.5 s later
    expect(digits(p) and not p.keyboard_shown(), "%s: the keypad, and no keyboard over it" % when)


def expect_letters(p, when):
    swipe_up(p)
    wait_until(p.keyboard_shown, 5, 0.1, "%s: the keyboard comes by itself" % when)
    time.sleep(0.5)
    expect(not digits(p), "%s: no keypad under the keyboard" % when)


def switch(p):
    """The button at the right of the password bar."""
    def bar():
        return [n for n in p.screen(GREETER) if "button" in n["role"] and n["enabled"] and not n["name"] and n["rect"]
                and 250 < n["rect"][0] < 330 and 20 < n["rect"][2] < 60 and n["rect"][3] == n["rect"][2]]
    found, before = wait_until(bar, 3, 0.1, "the lock screen has the button for the other way to type"), None
    while found != before:  # until it has slid to its place
        time.sleep(0.15)
        found, before = wait_until(bar, 3, 0.1, "the button stays"), found
    p.tap_on(found[0]["rect"])


def lock(p):
    time.sleep(1.5)  # a lock right after the unlock is lost
    p.lock()


def type_pin(p, pin=PIN):
    p.call("text", pin, 0.1)
    p.call("key", "Return")
    wait_until(lambda: not p.locked(), 10, 0.05, "the PIN typed on the keyboard unlocks")


@case("F3-keyboard", "The lock screen starts with the keypad; the keyboard stays once it was chosen, over a lock and a restart, and so does the keypad",
      needs="ui", seconds=120, breaks={"not-kept": NOT_KEPT})
def keyboard(bench):
    p = bench.phone()
    expect_digits(p, "nothing chosen yet")
    p.screenshot("LOCK-digits")
    switch(p)
    wait_until(p.keyboard_shown, 5, 0.1, "the button brings the keyboard")
    time.sleep(0.8)
    p.screenshot("LOCK-keyboard")
    type_pin(p)
    wait_until(lambda: not p.keyboard_shown(), 5, 0.1, "the keyboard does not stay on the open phone")
    lock(p)
    expect(not p.keyboard_shown(), "the lock screen itself has no keyboard")
    expect_letters(p, "after a lock")
    p.call("text", "00", 0.1)
    p.call("key", "Return")
    expect(p.lock_screen_says(p.words("wrong"), 6), "a wrong PIN is told")
    time.sleep(3)
    expect(p.keyboard_shown(), "the keyboard is still there for the next try")
    type_pin(p)
    p.reboot()
    expect_letters(p, "after a restart")
    p.call("swipe", 200, 250, 200, 600, 0.3)
    wait_until(lambda: not p.keyboard_shown(), 5, 0.1, "the keyboard goes with the keypad")
    expect_letters(p, "opened again")
    way_out = next((n["rect"] for n in p.screen(GREETER) if "button" in n["role"] and p.words("forgotten").search(n["name"])), None)
    expect(way_out and way_out[1] + way_out[3] < 660, "the way to the recovery code is above the keyboard", way_out)
    switch(p)
    time.sleep(1.5)
    expect(digits(p) and not p.keyboard_shown(), "the button brings the keypad back")
    p.unlock()
    p.reboot()
    expect_digits(p, "keypad chosen, after a restart")
    p.unlock()


@case("F3-no-choice", "Neither the recovery code nor a key of the phone or of a hardware keyboard is a choice between keypad and keyboard",
      needs="ui", seconds=150, breaks={"code-is-a-choice": ALWAYS_KEPT})
def no_choice(bench):
    p = bench.unlocked_phone()
    lock(p)
    p.call("key", "WakeUp")
    expect_digits(p, "after the gesture sensor")
    p.call("text", PIN, 0.1)
    p.call("key", "Return")
    wait_until(lambda: not p.locked(), 10, 0.05, "a hardware keyboard unlocks")
    lock(p)
    expect_digits(p, "after a hardware keyboard")
    p.tap_button(p.words("forgotten"))
    wait_until(p.letters, 5, 0.1, "the code is asked for, with letters")
    switch(p)
    time.sleep(1.5)
    expect(digits(p) and not p.keyboard_shown(), "back from the code there is the keypad")
    p.tap_button(p.words("forgotten"))
    wait_until(p.letters, 5, 0.1, "the code is asked for, with letters")
    p.unlock_with_code(pause=0.5)
    p.tap_button(p.words("later"), seconds=10)
    lock(p)
    expect_digits(p, "after the recovery code")
    expect(p.user(CHOICE).stdout.strip() == "none", "nothing was chosen", p.user(CHOICE).stdout)
    # the other way round: the keyboard was chosen
    switch(p)
    wait_until(p.keyboard_shown, 5, 0.1, "the button brings the keyboard")
    time.sleep(0.8)  # it slides to its place
    p.tap_button(p.words("forgotten"))
    wait_until(p.letters, 5, 0.1, "the way to the code works from the keyboard")
    switch(p)
    time.sleep(1.5)
    expect(digits(p) and not p.keyboard_shown(), "the button shows the keypad, as its picture says")
    p.unlock()
    lock(p)
    expect_letters(p, "the keyboard is still the choice")
    type_pin(p)
    # the PIN cannot be checked, and then it can again
    p.hardware("tee off")
    p.reboot()
    expect_letters(p, "during an outage")
    p.call("text", PIN, 0.1)
    p.call("key", "Return")
    wait_until(p.letters, 12, 0.1, "the lock screen asks for the code")
    p.unlock_with_code()
    p.hardware("tee on")
    lock(p)
    expect_letters(p, "after an outage")
    expect(not p.letters(), "it asks for the PIN")
    type_pin(p)


@case("F3-dead-keyboard", "The keyboard was chosen and does not start: the way to the keypad is there", needs="ui", seconds=80,
      breaks={"no-button": "sed -i 's/visible: !root.lockScreenState.codeNeeded/visible: !root.lockScreenState.isKeyboardMode/' %sPasswordBar.qml" % SHELL})
def dead_keyboard(bench):
    p = bench.phone(session=False)
    p.user("kwriteconfig6 --file plasmamobilerc --group Lockscreen --key pinKeyboard true")
    p.root("for f in $(ls /usr/bin/plasma-keyboard /usr/bin/keyloom 2>/dev/null); do ln -sf /bin/false $f; done")
    p.start_session()
    swipe_up(p)
    time.sleep(2.5)
    expect(not p.keyboard_shown(), "bench: there is no keyboard")
    p.screenshot("LOCK-dead-keyboard")
    switch(p)
    time.sleep(1)
    expect(digits(p), "the button brings the keypad")
    p.unlock()


def card_letters(p):
    return [n for n in p.prompt() or [] if n["role"] == "password text"]


def card_digits(p):
    return len([n for n in p.prompt() or [] if (n["name"] or n["text"]).isdigit()]) >= 10


@case("F8-keyboard", "The prompt of an application starts with the keypad and keeps the choice, the same as the lock screen",
      needs="ui", seconds=100,
      breaks={"not-kept": FIXED})
def prompt_keyboard(bench):
    p = bench.unlocked_phone()
    key = create(p)
    gone(p)

    def ask():
        job = p.start(GET)
        p.wait_prompt()
        time.sleep(0.5)
        p.tap_button(p.words("use-pin"), p.prompt())
        return job
    job = ask()
    wait_until(lambda: card_digits(p), 3, 0.1, "the keypad comes first")
    time.sleep(0.5)
    p.screenshot("ASK-digits")
    p.tap_button(p.words("keyboard"), p.prompt())
    wait_until(lambda: card_letters(p) and p.keyboard_shown(), 5, 0.1, "the button brings a field and the keyboard")
    time.sleep(0.8)
    p.screenshot("ASK-keyboard")
    p.expect_fits()
    p.call("text", PIN, 0.1)
    p.call("key", "Return")
    expect(ok(job, "the PIN typed on the keyboard approves", 5)["key"] == key, "it is the same key")
    gone(p)
    p.call("tap", 200, 400)  # after a key KWin keeps the keyboard away
    time.sleep(0.3)
    job = ask()
    wait_until(lambda: card_letters(p) and p.keyboard_shown(), 5, 0.1, "the next prompt has the keyboard at once")
    p.call("text", PIN, 0.1)
    p.call("key", "Return")
    ok(job, "the PIN approves", 5)
    gone(p)
    lock(p)
    expect_letters(p, "chosen in the prompt, on the lock screen")
    type_pin(p)
    job = ask()
    wait_until(lambda: card_letters(p), 5, 0.1, "the prompt still has the keyboard")
    p.tap_button(p.words("keypad"), p.prompt())
    wait_until(lambda: card_digits(p), 3, 0.1, "the button brings the keypad back")
    p.prompt_pin(PIN)
    ok(job, "the PIN approves", 5)
    gone(p)
    lock(p)
    expect_digits(p, "the keypad again, on the lock screen")
    p.unlock()


@case("F8-demo", "keyhold-demo says that a note is saved, or that it is not, and keeps what was typed", needs="ui", seconds=100,
      languages=["de_DE", "en_US"])
def demo(bench):
    p = bench.unlocked_phone()
    app = p.start("keyhold-demo")
    folder = "/home/phone/.local/share/keyhold-demo"

    def button(name):
        return next((n for n in p.screen("keyhold-demo") if "button" in n["role"] and p.words(name).search(n["name"])), None)

    def at(y):
        w = next(w for w in p.call("windows") if "keyhold-demo" in w["program"])
        return w["y"] + y
    wait_until(lambda: button("create-note"), 10, 0.1, "the application starts")
    time.sleep(0.5)
    p.tap_button(p.words("create-note"))
    wait_until(lambda: any(p.words("cancel").search(n["name"]) for n in p.screen("plasmashell")), 5, 0.1, "the prompt appears")
    p.hardware("finger match")
    wait_until(lambda: button("save"), 5, 0.1, "the note is open")
    time.sleep(1)
    expect(not button("save")["enabled"], "with nothing to save the button is off")
    p.call("tap", 200, at(200))
    wait_until(p.keyboard_shown, 5, 0.1, "the keyboard comes for the note")
    p.call("text", "milk", 0.1)
    time.sleep(0.8)
    p.screenshot("DEMO-typed")
    save = button("save")
    expect(save["enabled"], "now there is something to save")
    keyboard = [n["rect"] for n in p.screen("plasma-keyboard") if n["rect"] and n["rect"][3] > 0]
    bench.note("save button %s, keyboard shown %s, its parts from %s" % (save["rect"], p.keyboard_shown(), min((r[1] for r in keyboard), default=None)))
    p.tap_button(p.words("save"))
    expect(p.says(p.words("saved")), "it says that the note is saved")
    time.sleep(0.6)
    p.screenshot("DEMO-saved")
    p.expect_fits("keyhold-demo")
    expect(not button("save")["enabled"], "and the button is off again")
    size = p.user("stat -c %%s %s/note" % folder).stdout
    p.call("tap", 200, at(200))
    time.sleep(0.5)
    p.call("text", " bread", 0.1)
    time.sleep(0.5)
    expect(not p.says(p.words("saved"), 0), "a change is not saved yet")
    p.root("chown root: %s; chmod 755 %s" % (folder, folder))
    p.tap_button(p.words("save"))
    expect(p.says(p.words("not-saved")), "it says that the note could not be saved")
    time.sleep(0.6)
    p.screenshot("DEMO-not-saved")
    texts = [n["text"] for n in p.screen("keyhold-demo")]
    expect(any("milk bread" in t for t in texts), "what was typed is still there", texts)
    expect(button("save")["enabled"] and p.user("stat -c %%s %s/note" % folder).stdout == size, "it can be tried again")
    p.root("chown phone: " + folder)
    p.tap_button(p.words("save"))
    expect(p.says(p.words("saved")) and not p.says(p.words("not-saved"), 0), "the next try works")
    p.tap_button(p.words("lock-note"))
    wait_until(lambda: button("open-note"), 5, 0.1, "the note is closed")
    p.tap_button(p.words("open-note"))
    wait_until(lambda: any(p.words("cancel").search(n["name"]) for n in p.screen("plasmashell")), 5, 0.1, "the prompt appears")
    p.hardware("finger match")
    wait_until(lambda: any("milk bread" in n["text"] for n in p.screen("keyhold-demo")), 5, 0.1, "the note has what was saved")
    expect(not p.says(p.words("saved"), 0), "nothing is said about an earlier save")
    expect(app.running, "the application goes on")
