# SPDX-License-Identifier: GPL-3.0-or-later
"""F5 (the page with the code), F17 to F20: the recovery code."""
import re
import time

from case import case, error, expect, ok, wait_until
from phone import PIN
from setup import CHIP, CODE, CRASH_FILE, STORE
from vault import CREATE, GET, create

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
    expect(not [n for n in p.screen() if n["role"] == "password text" and n["app"] not in ("kscreenlocker_greet", "plasmashell")],
           "the page does not ask for the PIN that was entered a moment ago")
    p.screenshot("code")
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


@case("F17-wizard", "On a new phone the page with the code is part of setting it up", needs="packages", seconds=80, languages=BOTH)
def wizard(bench):
    p = bench.phone(set_up=False, session=False)
    p.root("sed -i s/wizardRun=true/wizardRun=false/ /etc/xdg/plasmamobilerc /home/phone/.config/plasmamobilerc", check=False)
    p.start_session()
    p.unlock()
    p.start("plasma-mobile-initial-start")
    for _ in range(15):
        try:
            code_on_screen(p, 2)
            break
        except AssertionError:
            p.tap_button(p.words("next"))
    else:
        raise AssertionError("setting up never shows the code")
    expect(p.says(p.words("write-down")), "the page says to write it down")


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
    tried, points = [], [x for x in p.crash_points() if re.search("setup|recovery|shadow|account|store|mark", x)]
    expect(points, "bench: the service names its steps", p.crash_points())
    value = None
    for point in points:
        p.service("stop")
        p.root("rm -rf %s/* %s/* /run/keyhold/unlocked-* /home/phone/.local/share/kwalletd; echo phone:%s | chpasswd -c YESCRYPT"
               % (STORE, CHIP, PIN))
        p.service("start")
        code = p.settings("BeginRecovery", PIN)["value"]
        p.crash_at(point)
        p.settings("ConfirmRecovery")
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
    p.screenshot("replace")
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


def without_hardware(bench, p):
    """The secure hardware is silent and the user gets in with the code."""
    p.hardware("tee off")
    p.reboot()
    p.unlock_with_code()


@case("F19-later", "Unlocked with the code: one page offers a new PIN, it can wait; when the hardware is back the old PIN is valid",
      ["no-new-pin-page", "code-twice"], BOTH, seconds=100)
def later(bench):
    p = bench.unlocked_phone()
    without_hardware(bench, p)
    p.field(p.words("new-pin"), 10)
    expect(not [n for n in p.screen() if n["role"] in ("text", "entry") and n["app"] != "plasmashell"
                and p.words("recovery").search(n["name"] + n["description"])], "the page does not ask for the code again")
    p.screenshot("new-pin")
    p.tap_button(p.words("later"))
    p.lock()
    p.unlock_with_code()
    p.hardware("tee on")
    p.lock()
    p.unlock()
    expect(p.status()["problem"] == "", "nothing is left to do", p.status())
    time.sleep(2)
    expect(not p.says(p.words("new-pin"), 1), "no page comes any more")


@case("F19-new-pin", "A new PIN while the hardware is dead: everything goes on with it, and moves back by itself",
      ["no-new-pin-page", "code-twice"], BOTH, seconds=120)
def new_pin(bench):
    p = bench.unlocked_phone()
    key = create(p)
    without_hardware(bench, p)
    p.type_into(p.words("new-pin"), NEW)
    p.type_into(p.words("again"), NEW)
    p.tap_button(p.words("do-change"))
    wait_until(lambda: p.status()["problem"] == "", 20, 0.3, "the new PIN is set, without typing the code again")
    p.lock()
    p.unlock(NEW)
    job = p.start(GET)
    p.prompt_pin(NEW)
    expect(ok(job, "the new PIN approves without the hardware", 5)["key"] == key, "it is the same key")
    r = ok(p.start("acceptance-bank capabilities --background"), "the application asks how keys are protected")
    expect(r["capabilities"]["pin"] == "software", "it learns that the hardware does not protect them now", r)
    p.hardware("tee on")
    p.lock()
    p.unlock(NEW)
    wait_until(lambda: ok(p.start("acceptance-bank capabilities --background"), "again")["capabilities"]["pin"] != "software", 5, 0.5,
               "with the next PIN the protection is back in the hardware")
    expect(p.pam("login", PIN)[0][0] != 0, "the PIN from before does not come back")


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
    p.type_into(p.words("new-pin"), NEW)
    p.type_into(p.words("again"), NEW)
    p.tap_button(p.words("do-change"))
    wait_until(lambda: p.status()["problem"] == "", 20, 0.3, "everything is restored, without typing the code again")
    job = p.start(GET)
    p.prompt_pin(NEW)
    expect(ok(job, "the application gets its key", 5)["key"] == key, "it is the same key")
    r = p.start("acceptance-bank get once 'Only here'").result(5)
    expect(r and r.get("error") == "KeyLost", "a key that must not be recoverable stays lost", r)
    p.lock()
    p.unlock(NEW)


@case("F19-typing", "A typing error in the code is told while typing, small letters and look-alikes are fine", ["typing-errors-unseen"], BOTH)
def typing(bench):
    p = bench.unlocked_phone()
    code = p.code
    p.open_page("restore")
    p.type_into(p.words("recovery"), code[:-1] + ("2" if code[-1] != "2" else "3"))
    expect(p.says(p.words("typing"), 2), "a typing error is seen without sending anything")
    p.screenshot("typing-error")
    p.tap_on(p.field(p.words("recovery"))["rect"])
    p.call("key", "BackSpace")
    p.call("text", code[-1])
    expect(wait_until(lambda: not p.says(p.words("typing"), 0), 3, 0.1), "the message goes when it is right")
    same = code.lower().replace("0", "o").replace("1", "l").replace("-", " ")
    expect(p.settings("CheckCode", same)["value"], "small letters, blanks, o and l are the same code", same)
    swapped = code[1] + code[0] + code[2:]
    expect(swapped == code or not p.settings("CheckCode", swapped)["value"], "two swapped characters are an error")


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
    r = p.start(GET).result(5)
    expect(r and r.get("error") == "KeyLost", "the key stays lost", r)


@case("F20-lost", "A lost key is told as lost and never replaced quietly", ["lost-looks-missing", "lost-silently-new"], seconds=80)
def lost(bench):
    p = bench.unlocked_phone()
    key = create(p)
    create(p, "acceptance-bank create once 'Only here' --not-recoverable")
    lose_everything(p)
    p.unlock_with_code()
    ok_restore = p.settings("Restore", p.code, PIN)
    expect(ok_restore["result"] == "ok" and ok_restore["value"]["not-restored"] == 1, "one of the two keys comes back", ok_restore)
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
