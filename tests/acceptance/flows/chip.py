# SPDX-License-Identifier: GPL-3.0-or-later
"""F22: a phone whose security chip does not work."""
import re
import time

from case import case, expect, ok, wait_until
from phone import PIN
from recovery import BOTH, NEW, code_on_screen, next_until, no_code_on_screen, password_fields, start_wizard
from setup import CRASH_FILE, SETTINGS
from vault import GET, create

ONE = re.compile("^PIN$")
FILES = "/run/files-of-the-manufacturer"


def shows(p, *words, seconds=15):
    for name in words:
        expect(p.says(p.words(name), seconds), "the screen says: " + name, p.texts())


def dead_chip(bench, p):
    """The service gives a chip time after its start; before that nothing calls it dead, and the first setup asks for a PIN."""
    p.hardware("tee off")
    if p.status()["starting"]:
        bench.note("waited for the start")
    wait_until(lambda: not p.status()["starting"], 25, 0.3, "the service gives the chip up")


def not_offered(p, *words):
    for name in words:
        found = [n["name"] for n in p.screen() if n["rect"] and n["rect"][2] > 0 and p.words(name).search(n["name"])]
        expect(not found, "not offered: " + name, found)


def open_settings(p):
    p.start(SETTINGS)
    wait_until(lambda: p.says(p.words("row-pin"), 0) or p.says(p.words("try-again"), 0), 20, 0.2, "the page of the settings is there")
    time.sleep(1.5)  # it slides in, and the chip is asked


def picture(p, label):
    time.sleep(0.7)
    p.screenshot(label)
    p.expect_fits("plasma-settings")


def without_chip(p, label):
    """From the button to the form, past the warning."""
    p.tap_button(p.words("leave-chip"), seconds=10)
    shows(p, "guesses", seconds=5)
    expect(not password_fields(p), "nothing is asked before the warning was seen", password_fields(p))
    picture(p, label)
    p.tap_button(p.words("go-without"))


def everything_opens(p, pin, key):
    r = p.start("walletclient libsecret read a").result(15)
    expect(r and r.get("value") == "value", "the wallet opens", r)
    job = p.start(GET)
    p.prompt_pin(pin)
    expect(ok(job, "the application gets its key", 10)["key"] == key, "it is the same key")


def full_phone(bench):
    p = bench.unlocked_phone()
    key = create(p)
    ok(p.start("walletclient libsecret write a value"), "a program stores a value", 15)
    time.sleep(6)
    return p, key


@case("F22-missing", "The chip does not work before the set-up: the settings say why, and protect without it after a warning",
      needs="ui", seconds=120, languages=BOTH)
def missing(bench):
    p = bench.phone(set_up=False, session=False)
    p.root("printf '[Service]\\nType=oneshot\\nExecStart=/bin/sh -c \"test -e /run/there && touch %s\"\\n' > /etc/systemd/system/fetch-files.service;"
           "systemctl daemon-reload; printf 'BackendFiles=%s\\nBackendUnit=fetch-files.service\\n' >> /etc/keyhold/keyhold.conf; systemctl restart keyhold" % (FILES, FILES))
    p.start_session()
    p.unlock()
    no_code_on_screen(p, 4)
    open_settings(p)
    shows(p, "chip-files", "leave-chip")
    not_offered(p, "new-setup")
    picture(p, "SET-6-files")
    p.tap_button(p.words("try-again"))
    time.sleep(3)
    shows(p, "chip-files", "leave-chip")
    # the unit of the device finds them now, but the chip is silent
    p.hardware("tee off")
    p.root("touch /run/there")
    p.tap_button(p.words("try-again"))
    wait_until(lambda: p.root("test -e " + FILES, check=False).returncode == 0, 5, 0.1, "trying again gets the files")
    shows(p, "chip-dead")
    picture(p, "SET-6-silent")
    without_chip(p, "CHIP-1")
    p.field(ONE, 5)
    expect(len(password_fields(p)) == 1, "the PIN the phone has is asked for once", password_fields(p))
    picture(p, "CHIP-2")
    p.type_into(ONE, "9999")
    p.tap_button(p.words("do-create"))
    shows(p, "wrong")
    p.type_into(ONE, "\b" * 4 + PIN)
    p.tap_button(p.words("do-create"))
    code = code_on_screen(p)
    p.tap_button(p.words("next"))
    wait_until(lambda: p.status()["set-up"], 5, 0.2, "it is set up")
    expect(p.status()["without-chip"] and p.account_accepts(code), "without the chip, and with the code", p.status())
    shows(p, "without-chip")
    picture(p, "SET-6-without")
    p.reboot()
    p.unlock()
    job = p.start("acceptance-bank create vault 'Open the vault'")
    p.prompt_pin(PIN)
    ok(job, "an application gets a key with the PIN", 10)


@case("F22-wizard", "The chip does not work on a new phone: the first setup says so, can be gone through without, or with a PIN without the chip",
      needs="ui", seconds=120, languages=BOTH)
def wizard(bench):
    p = bench.phone(prepare=["passwd -d phone", "sed -i s/LockOnStart=true/LockOnStart=false/ /etc/xdg/kscreenlockerrc"], set_up=False, session=False)
    dead_chip(bench, p)
    start_wizard(p)
    next_until(p, lambda: p.says(p.words("leave-chip"), 0), "the first setup never says that the chip does not work")
    shows(p, "chip-dead")
    p.screenshot("SETUP-5")
    p.tap_button(p.words("leave-chip"))
    shows(p, "guesses", seconds=5)
    time.sleep(0.7)
    p.screenshot("SETUP-6")
    p.expect_fits()
    p.tap_button(p.words("next"))
    wait_until(lambda: password_fields(p), 5, 0.1, "then it asks for a PIN")
    for _ in range(2):
        p.type_into(ONE, NEW)
        p.tap_button(p.words("next"))
        time.sleep(1)
    code = code_on_screen(p)
    p.tap_button(p.words("next"))
    wait_until(lambda: p.status()["set-up"], 5, 0.2, "going on ends it")
    expect(p.status()["without-chip"] and p.account_accepts(code), "without the chip, and with the code", p.status())
    p.lock()
    p.unlock(NEW)


@case("F22-wizard-next", "The first setup goes on without a choice: the PIN works as before, and nothing is set up",
      needs="ui", seconds=90, languages=BOTH)
def wizard_next(bench):
    p = bench.phone(set_up=False, session=False)
    dead_chip(bench, p)
    start_wizard(p)
    p.unlock()
    next_until(p, lambda: p.says(p.words("leave-chip"), 0), "the first setup never says that the chip does not work")
    shows(p, "go-on")
    time.sleep(0.7)
    p.screenshot("SETUP-5")
    p.expect_fits()
    p.tap_button(p.words("next"))
    time.sleep(1.5)
    not_offered(p, "leave-chip")
    expect(not p.status()["set-up"] and p.account_accepts(PIN), "nothing has changed", p.status())
    p.lock()
    p.unlock()


@case("F22-dies", "The chip dies later: the code unlocks, and with it and a new PIN everything goes on without the chip; and back once it works",
      needs="ui", seconds=240, languages=BOTH)
def dies(bench):
    p, key = full_phone(bench)
    p.hardware("tee off")
    p.reboot()
    p.unlock_with_code()
    open_settings(p)
    shows(p, "chip-silent", "leave-chip")
    picture(p, "SET-7-silent")
    without_chip(p, "CHIP-3")
    p.field(p.words("new-pin"), 5)
    picture(p, "CHIP-4")
    body = "ABCD-EFGH-JKM"
    foreign = next(body + c for c in "0123456789ABCDEFGHJKMNPQRSTVWXYZ" if p.settings("CheckCode", body + c)["value"])
    p.type_into(p.words("recovery"), foreign)
    p.type_into(p.words("new-pin"), NEW)
    p.type_into(p.words("again"), NEW)
    p.tap_button(p.words("do-change"))
    shows(p, "wrong-code")
    expect(p.status()["backend"] == "simulator", "a wrong code changes nothing", p.status())
    picture(p, "CHIP-4-wrong")
    p.type_into(p.words("recovery"), "\b" * 14 + p.code)
    p.tap_button(p.words("do-change"))
    wait_until(lambda: p.status()["without-chip"], 20, 0.2, "the code and a new PIN lead away from the chip")
    shows(p, "without-chip")
    picture(p, "SET-7-without")
    p.reboot()
    p.unlock(NEW)
    everything_opens(p, NEW, key)
    expect(p.account_accepts(p.code), "the code stays the same")
    # it works again
    p.hardware("tee on")
    p.reboot()
    p.unlock(NEW)
    expect(p.status()["without-chip"], "nothing moves by itself", p.status())
    open_settings(p)
    shows(p, "use-chip")
    not_offered(p, "leave-chip", "try-again")
    picture(p, "SET-8")
    p.tap_button(p.words("use-chip"))
    p.field(p.words("old-pin"), 10)
    picture(p, "CHIP-5")
    p.type_into(p.words("old-pin"), NEW)
    p.tap_button(p.words("use-chip"))
    wait_until(lambda: not p.status()["without-chip"], 10, 0.2, "the PIN leads back")
    time.sleep(1.5)
    not_offered(p, "leave-chip", "use-chip", "try-again")
    p.reboot()
    p.unlock(NEW)
    everything_opens(p, NEW, key)


@case("F22-works", "The chip works, or works again while the page is open: nobody leaves it", needs="ui", seconds=120, languages=BOTH)
def works(bench):
    p = bench.unlocked_phone()
    open_settings(p)
    not_offered(p, "leave-chip", "use-chip", "try-again")
    r = p.settings("LeaveChip", p.code, NEW)
    expect(r["result"] == "error" and r["error"] == "Denied", "no other program can ask for it", r)
    p.hardware("tee off")
    p.reboot()
    p.unlock_with_code()
    open_settings(p)
    without_chip(p, "CHIP-3")
    p.type_into(p.words("recovery"), p.code)
    p.type_into(p.words("new-pin"), NEW)
    p.type_into(p.words("again"), NEW)
    p.hardware("tee on")
    p.tap_button(p.words("do-change"))
    shows(p, "chip-works")
    picture(p, "CHIP-4-works")
    expect(p.status()["backend"] == "simulator", "everything stays in the chip", p.status())
    p.lock()
    p.unlock()


@case("F22-crash", "The service dies at any step on the way off the chip or back: PIN or code unlock, and everything opens in the end",
      needs="ui", seconds=500)
def crash(bench):
    p, key = full_phone(bench)
    # this case speaks to the service in the place of the settings
    p.root("echo Setups=$(readlink -f /usr/bin/python3) >> /etc/keyhold/keyhold.conf; systemctl restart keyhold")
    tried, pin = [], PIN
    for point in [x for x in p.crash_points() if not x.startswith("setup")]:
        for back in (False, True):
            p.hardware("tee on" if back else "tee off")
            other = pin if back else {PIN: NEW, NEW: PIN}[pin]
            p.crash_at(point)
            p.settings("ReturnToChip", pin) if back else p.settings("LeaveChip", p.code, other)
            if p.root("test -e %s && echo no || echo yes" % CRASH_FILE).stdout.strip() == "yes":
                tried.append(point + ("/back" if back else ""))
            p.root("rm -f " + CRASH_FILE)
            p.reboot()
            answers = p.pam("login", other, p.code)
            expect(answers[1][0] == 0, "%s: the code gets in" % point, answers)
            left = p.status()["without-chip"]
            if back:
                expect(answers[0][0] == 0, "%s: so does the PIN" % point, answers)
                if left:
                    r = p.settings("ReturnToChip", pin)
                    expect(r["result"] == "ok", "%s: the way back can be gone again" % point, r)
            elif not left:
                r = p.settings("LeaveChip", p.code, other)
                expect(r["result"] == "ok" and r["value"]["not-restored"] == 0, "%s: the way off can be gone again" % point, r)
            pin = other
            p.reboot()
            p.unlock(pin)
            everything_opens(p, pin, key)
    expect(tried, "bench: at least one step was hit", p.crash_points())
    bench.note("died at: " + " ".join(tried))
