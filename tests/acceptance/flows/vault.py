# SPDX-License-Identifier: GPL-3.0-or-later
"""F8 to F13, F15, F16: applications with keys of their own."""
import os
import re
import subprocess
import threading
import time

from case import case, error, expect, ok, wait_until
from phone import PIN, USER
from setup import CHIP, CRASH_FILE, STORE, STANDIN

REASON = "Open the vault with your money"
CREATE = "acceptance-bank create vault '%s'" % REASON
GET = "acceptance-bank get vault '%s'" % REASON
BOTH = ["en_US", "de_DE"]


def create(p, command=CREATE):
    job = p.start(command)
    p.wait_prompt()
    p.hardware("finger match")
    return ok(job, "the finger approves a new key")["key"]


def gone(p, seconds=1.5):
    wait_until(lambda: not p.prompt(), seconds, 0.05, "the prompt disappears")


@case("F8-finger", "An application asks for its key: name and reason are shown, one touch is enough",
      ["technical-name", "no-reason", "no-hint", "prompt-stays", "no-approval", "untranslated"], ["de_DE", "en_US"])
def finger(bench):
    p = bench.unlocked_phone()
    key = create(p)
    expect(re.fullmatch("[0-9a-f]{64}", key), "the key has 32 bytes", key)
    gone(p)
    job = p.start(GET)
    p.wait_prompt()
    expect(p.prompt_says("Acceptance Bank"), "the prompt names the application as the user knows it")
    expect(not p.prompt_says(re.compile(r"org\.example|/usr/bin"), 0), "and shows nothing technical")
    expect(p.prompt_says(REASON), "the prompt shows the reason")
    expect(p.prompt_says(p.words("finger-or-pin")), "the prompt says that a finger is enough")
    expect(p.prompt_says(p.words("cancel")), "the prompt can be cancelled, in the language of the user")
    p.screenshot("ASK-1")
    expect(job.running, "nothing is handed out without approval")
    p.hardware("finger match")
    expect(ok(job, "the finger approves", 3)["key"] == key, "it is the same key again")
    gone(p)
    p.expect_calm(["acceptance", "standin"])


@case("F8-pin", "The PIN does the same as the finger", ["any-pin"])
def pin(bench):
    p = bench.unlocked_phone()
    key = create(p)
    job = p.start(GET)
    p.prompt_pin("0000")
    expect(p.prompt_says(p.words("wrong"), 5), "a wrong PIN is not accepted")
    expect(job.running, "nothing is handed out for a wrong PIN")
    p.prompt_pin(PIN)
    expect(ok(job, "the PIN approves", 5)["key"] == key, "it is the same key")
    gone(p)


@case("F8-after-restart", "After a new start of the phone the finger works from the first PIN on, with the same key",
      ["finger-never-ready"], seconds=80)
def after_restart(bench):
    p = bench.unlocked_phone()
    key = create(p)
    p.reboot()
    p.unlock()
    job = p.start(GET)
    p.wait_prompt()
    expect(p.prompt_says(p.words("finger-or-pin")), "the finger is offered right after the first PIN")
    p.hardware("finger match")
    expect(ok(job, "the finger approves after a new start", 5)["key"] == key, "it is the same key")


@case("F8-rules", "Create never replaces, get never creates, delete asks, list does not", ["get-creates", "delete-unasked"])
def rules(bench):
    p = bench.unlocked_phone()
    error(p.start(GET), "NotFound", "a key that was never made")
    p.no_prompt()
    key = create(p)
    error(p.start(CREATE), "Exists", "a second key of the same name")
    second = create(p, "acceptance-bank create approval.2 'Sign' --not-recoverable")
    expect(second != key, "every key is a new one")
    listed = ok(p.start("acceptance-bank list --background"), "the application lists its keys")["keys"]
    expect(set(listed) == {"vault", "approval.2"} and listed["vault"]["recoverable"] and not listed["approval.2"]["recoverable"]
           and not listed["vault"]["lost"], "the list has both keys with their properties", listed)
    expect(ok(p.start("acceptance-notes list --background"), "another application lists its keys")["keys"] == {},
           "an application sees only its own keys")
    error(p.start("acceptance-notes get vault Mine"), "NotFound", "the key of another application")
    job = p.start("acceptance-bank delete approval.2")
    p.wait_prompt()
    p.hardware("finger match")
    ok(job, "deleting after approval")
    error(p.start("acceptance-bank get approval.2 x"), "NotFound", "a deleted key")
    for bad in ("UPPER", "a/b", "x" * 65):
        error(p.start("acceptance-bank create '%s' x" % bad), "InvalidArgument", "the name %s" % bad[:10])


OWN = {name: ("%02x" % n) * 32 for n, name in ((1, "vault"), (2, "approval"))}


def stored(p, name):
    ok(p.start("acceptance-bank store %s %s" % (name, OWN[name])), "the application hands over a key of its own")
    p.no_prompt()


@case("F8-store", "An application is set up with two keys and nobody is asked; opening asks once, each approval once more")
def store(bench):
    p = bench.unlocked_phone()
    for name in OWN:
        stored(p, name)
    error(p.start("acceptance-bank store vault %s" % OWN["approval"]), "Exists", "another key of the same name")
    error(p.start("acceptance-notes get vault Mine"), "NotFound", "the key of another application")
    p.reboot()
    p.unlock()
    for name in ("vault", "approval", "approval"):
        job = p.start("acceptance-bank get %s '%s'" % (name, REASON))
        p.wait_prompt()
        expect(job.running, "nothing is handed out without approval")
        p.hardware("finger match")
        expect(ok(job, "the finger approves", 5)["key"] == OWN[name], "it is the key of the application")
        gone(p)
    p.expect_calm(["acceptance", "standin"])


@case("F8-store-locked", "Behind the locked screen nothing is stored")
def store_locked(bench):
    p = bench.unlocked_phone()
    time.sleep(1.5)  # a lock right after the unlock is lost
    p.lock()
    error(p.start("acceptance-bank store vault %s --background" % OWN["vault"]), "Denied", "a key behind the locked screen")
    p.unlock()
    stored(p, "vault")


@case("F8-store-crash", "The service dies at any step of storing: a key that was reported is there, one that was not can be stored again",
      seconds=300)
def store_crash(bench):
    p = bench.unlocked_phone()
    old = create(p, "acceptance-bank create old '%s'" % REASON)
    tried = []
    for point in [x for x in p.crash_points() if x.startswith("store-")]:
        name = "k." + point
        p.crash_at(point)
        r = p.start("acceptance-bank store %s %s --background" % (name, OWN["vault"])).result(20)
        if p.root("test -e %s && echo no || echo yes" % CRASH_FILE).stdout.strip() == "no":
            p.root("rm -f " + CRASH_FILE)
        else:
            tried.append(point)
            expect(r and r["result"] == "error", "%s: no success is reported" % point, r)
        p.reboot()
        p.unlock()
        r = p.start("acceptance-bank store %s %s" % (name, OWN["vault"])).result(20)
        expect(r and (r["result"] == "ok" or r.get("error") == "Exists"), "%s: it is there or can be stored" % point, r)
        for key, value in ((name, OWN["vault"]), ("old", old)):
            job = p.start("acceptance-bank get %s '%s'" % (key, REASON))
            p.prompt_pin(PIN)
            r = job.result(10)
            expect(r and r.get("key") == value, "%s: %s opens" % (point, key), r)
            gone(p)
    expect({"store-copied", "store-write", "store-saved"} <= set(tried), "bench: every step was hit", tried)
    bench.note("died at: " + " ".join(tried))


@case("F9-not-recognised", "A finger that is not recognised is told, the PIN stays possible", ["silent-miss", "no-messages"], BOTH)
def not_recognised(bench):
    p = bench.unlocked_phone()
    create(p)
    job = p.start(GET)
    p.wait_prompt()
    p.hardware("finger miss")
    expect(p.prompt_says(p.words("not-recognised")), "the prompt says that the finger was not recognised")
    p.screenshot("ASK-2")
    expect(job.running, "the request goes on")
    p.hardware("finger match")
    ok(job, "the next try with the finger works", 5)


@case("F9-no-finger", "Without a finger or a sensor the prompt asks for the PIN right away and says why", ["no-hint"], BOTH)
def no_finger(bench):
    p = bench.unlocked_phone()
    create(p)
    p.hardware("sensor off")
    job = p.start(GET)
    p.wait_prompt()
    expect(p.prompt_says(p.words("sensor")), "the prompt says that the sensor is not available")
    p.prompt_pin(PIN)
    ok(job, "the PIN approves without a sensor", 5)
    p.hardware("sensor on")
    p.hardware("finger clear")
    p.lock()
    p.unlock()
    job = p.start(GET)
    p.wait_prompt()
    expect(not p.prompt_says(p.words("finger-or-pin"), 0.5), "without a stored finger none is mentioned")
    p.prompt_pin(PIN)
    ok(job, "the PIN approves without a finger", 5)


@case("F10-locked-out", "Too many wrong PINs: the prompt says how long to wait, and then the right one works",
      ["no-remaining-time", "no-messages"], BOTH)
def locked_out(bench):
    p = bench.unlocked_phone()
    create(p)
    job = p.start(GET)
    p.wait_prompt()
    for _ in range(12):
        p.prompt_pin("0000")
        if p.prompt_says(p.words("seconds"), 1.5):
            break
    else:
        raise AssertionError("after 12 wrong PINs the prompt names no time to wait")
    p.screenshot("ASK-4")
    p.prompt_pin(PIN)
    time.sleep(1.5)
    expect(job.running, "the right PIN does not count while locked out", job.result(0))
    p.time_passes(31)
    p.prompt_pin(PIN)
    ok(job, "the right PIN works afterwards", 5)
    p.lock()
    p.unlock()


@case("F11-cancel-button", "Cancel: the prompt goes away and the application hears it", ["cancel-does-nothing"])
def cancel_button(bench):
    p = bench.unlocked_phone()
    create(p)
    job = p.start(GET)
    p.wait_prompt()
    time.sleep(0.6)  # nobody is faster
    p.tap_button(p.words("cancel"), p.prompt())
    error(job, "Cancelled", "cancelling", 3)
    gone(p)


@case("F11-lock", "Locking the phone ends the request and tells the applications to forget", ["prompt-survives-lock", "no-locked-signal"])
def lock(bench):
    p = bench.unlocked_phone()
    create(p)
    listener = p.start("acceptance-notes --background --listen 20000")
    job = p.start(GET)
    p.wait_prompt()
    p.lock()
    error(job, "Cancelled", "locking during a request", 3)
    r = listener.result(5)
    expect(r and r["result"] == "locked", "applications get the signal Locked", r)
    p.unlock()
    p.no_prompt(1)


@case("F11-app-gone", "The application ends or takes its request back: the prompt goes with it", ["prompt-survives-app", "cancel-call-ignored"])
def app_gone(bench):
    p = bench.unlocked_phone()
    create(p)
    p.start(GET)
    p.wait_prompt()
    p.user("pkill -KILL -x acceptance-bank", check=False)
    gone(p, 2)
    job = p.start(GET + " --cancel-after 1500")
    p.wait_prompt()
    error(job, "Cancelled", "a request taken back", 4)
    gone(p)


@case("F11-switch", "Another application comes to the front: the prompt of the first one goes away", ["prompt-survives-switch"])
def switch(bench):
    p = bench.unlocked_phone()
    create(p)
    job = p.start(GET + " --stay 5000")
    p.wait_prompt()
    p.start("acceptance-notes --listen 8000 --background")
    p.start("kdialog --msgbox other || acceptance-notes list --stay 5000")
    p.start("acceptance-notes list --stay 6000")
    error(job, "Cancelled", "leaving the application", 6)
    gone(p, 2)


@case("F12-background", "An application in the background gets no prompt", ["background-allowed"])
def background(bench):
    p = bench.unlocked_phone()
    create(p)
    error(p.start(GET + " --background"), "Denied", "a request without a window", 4)
    p.no_prompt(0.5)


@case("F12-two", "While one prompt is open a second application gets an answer and no prompt", ["two-prompts"])
def two(bench):
    p = bench.unlocked_phone()
    create(p)
    create(p, "acceptance-notes create diary 'Read the diary'")
    job = p.start(GET)
    p.wait_prompt()
    error(p.start("acceptance-notes get diary 'Read the diary' --background"), ("Denied", "Busy"), "a second request", 4)
    expect(p.prompt_says("Acceptance Bank") and not p.prompt_says("Acceptance Notes", 0.3), "the first prompt stays")
    p.hardware("finger match")
    ok(job, "the first request goes on", 5)
    gone(p)


@case("F13-fingers-changed", "After a change of the fingers the vault asks for the PIN once and says why",
      ["new-finger-accepted", "no-hint"], BOTH)
def fingers_changed(bench):
    p = bench.unlocked_phone()
    key = create(p)
    p.hardware("finger add")
    job = p.start(GET)
    p.wait_prompt()
    expect(p.prompt_says(p.words("changed")), "the prompt says that the fingers have changed")
    p.screenshot("ASK-5")
    p.hardware("finger match", may_fail=True)  # nobody listens to it
    time.sleep(1)
    expect(job.running, "the new finger does not open the vault yet", job.result(0))
    p.prompt_pin(PIN)
    expect(ok(job, "the PIN approves", 5)["key"] == key, "it is the same key")
    job = p.start(GET)
    p.wait_prompt()
    p.hardware("finger match")
    ok(job, "from then on the finger works again", 5)


@case("F10-lock-screen", "Too many wrong PINs on the lock screen: it counts down the seconds, then the right PIN works",
      ["no-countdown"], BOTH, seconds=120)
def lock_screen(bench):
    p = bench.phone()
    seconds = re.compile(r"\b(\d+)\s*(s|sek|sec)", re.I)

    def left():
        return next((int(m.group(1)) for m in (seconds.search(n["name"]) for n in p.screen("kscreenlocker_greet")) if m), None)
    for _ in range(12):
        p.enter_pin("0000")
        if wait_until(left, 5, 0.1):
            break
    else:
        raise AssertionError("after 12 wrong PINs the lock screen names no time to wait")
    first = left()
    p.screenshot("LOCK-3")
    time.sleep(3)
    expect(left() is not None and 1 <= first - left() <= 6, "the seconds run down", [first, left()])
    p.time_passes(left() or 0)
    expect(wait_until(lambda: left() is None, 5, 0.1), "the message goes when the time is over")
    time.sleep(3)
    p.unlock()


@case("F15-code-unlocks", "The secure hardware is silent: the lock screen says so and shows letters, the code opens phone and wallet",
      ["no-letters", "message-too-wide", "silent-looks-wrong", "code-leaves-wallet-closed"], BOTH, seconds=90)
def hardware_silent(bench):
    p = bench.unlocked_phone()
    ok(p.start("walletclient libsecret write a value"), "a program stores a value", 15)
    time.sleep(6)
    p.hardware("tee off")
    p.reboot()
    waiting = p.start("walletclient libsecret read a")
    p.open_keypad(letters=True)
    if not p.letters():
        p.enter_pin(PIN)
    expect(p.lock_screen_says(p.words("cannot-check"), 20), "the lock screen says that the PIN cannot be checked and asks for the code")
    p.screenshot("LOCK-5")
    bench.note("the code took %.1f s" % p.unlock_with_code())
    r = ok(waiting, "the wallet opens with the code", 10)
    expect(r["value"] == "value", "with its content", r)


@case("F15-app-asks-code", "While the hardware is silent each access of an application needs the code; unlocking alone approves nothing",
      ["unlock-is-approval", "outage-is-loss"], BOTH, seconds=90)
def app_asks_code(bench):
    p = bench.unlocked_phone()
    key = create(p)
    p.hardware("tee off")
    p.reboot()
    p.unlock_with_code()
    for _ in range(2):
        p.call("tap", 200, 400)  # the way to an application; after a key KWin keeps the keyboard away
        time.sleep(0.3)
        job = p.start(GET)
        p.field(p.words("recovery"), 5)
        if "ui" not in STANDIN:
            wait_until(p.keyboard_shown, 3, 0.2, "the keyboard for the code comes by itself")
        time.sleep(0.5)
        p.screenshot("ASK-6")
        expect(p.prompt_says(p.words("recovery")) and p.prompt_says("Acceptance Bank"), "the prompt asks for the code, for this application")
        expect(job.running, "nothing is handed out without approval")
        p.type_into(p.words("recovery"), PIN)
        p.call("key", "Return")
        time.sleep(1.5)
        expect(job.running, "the PIN does not count while nobody can check it", job.result(0))
        p.type_into(p.words("recovery"), p.code)
        p.call("key", "Return")
        expect(ok(job, "the code approves", 15)["key"] == key, "it is the same key")


def told_silent(p):
    return [n for n in p.notifications() if p.words("chip-silent").search(n.get("summary", "") + n.get("body", ""))]


@case("F15-comes-back", "After an outage, or several, the PIN is valid as before; one notification tells of it, and no page asks for anything",
      ["old-pin-forgotten", "page-while-silent"], seconds=150)
def comes_back(bench):
    p = bench.unlocked_phone()
    key = create(p)
    for restart in (True, False):
        p.hardware("tee off")
        p.reboot()
        p.unlock_with_code()
        time.sleep(2)
        expect(not [n for n in p.screen() if p.words("new-pin").search(n["name"])], "no page for a new PIN, it could not be set")
        p.lock()
        p.unlock_with_code()
        time.sleep(2)
        if "ui" not in STANDIN:
            expect(len(told_silent(p)) == 1, "one notification for each start, however often the code is needed", p.notifications())
        p.hardware("tee on")
        p.reboot() if restart else p.lock()
        p.unlock()
        time.sleep(2)
        expect(not [n for n in p.screen() if p.words("new-pin").search(n["name"])], "no page for a new PIN, the old one is valid")
        expect(p.status()["problem"] == "", "nothing is left to do", p.status())
        job = p.start(GET)
        p.prompt_pin(PIN)
        expect(ok(job, "the PIN approves again", 10)["key"] == key, "nothing was lost")
    if "ui" in STANDIN:
        p.expect_calm(["acceptance", "standin"])
        return
    expect(len(p.notifications()) == len(told_silent(p)) == 1, "nothing else was told", p.notifications())


@case("F15-told", "The chip is silent: a notification says so after the unlock with the code, and leads to the settings", needs="ui",
      seconds=80, languages=BOTH)
def told(bench):
    p = bench.unlocked_phone()
    p.hardware("tee off")
    p.reboot()
    p.unlock_with_code()
    wait_until(lambda: told_silent(p), 5, 0.2, "a notification tells it")
    time.sleep(0.7)
    p.screenshot("NOTE-1")
    # the window of the notifications is wider than the screen and begins left of it
    window = [w for w in p.call("windows") if w["kind"] == "notification"][0]
    button = [n for n in p.screen("plasmashell") if n["role"] == "button" and p.words("security-row").search(n["name"])][0]["rect"]
    p.tap_on([button[0] + window["x"], button[1] + window["y"], *button[2:]])
    wait_until(lambda: any(p.words("leave-chip").search(n["name"]) for n in p.screen("plasma-settings")), 20, 0.3, "the page of the settings opens")
    p.screenshot("SET-7")


@case("F15-starts-late", "The chip answers only 10 s after keyhold: whoever types the PIN before waits a moment and is not asked for the code",
      needs="ui", seconds=80, languages=BOTH)
def starts_late(bench):
    p = bench.unlocked_phone()
    p.reboot()
    p.hardware("tee off")
    p.service("restart")
    begin = time.monotonic()
    timer = threading.Timer(10, lambda: p.hardware("tee on"))
    timer.start()
    p.enter_pin(PIN)
    typed = time.monotonic() - begin
    expect(typed < 9, "bench: the PIN is typed before the chip answers", typed)
    while p.locked():
        expect(not p.letters(), "nobody asks for the code")
        expect(time.monotonic() - begin < 17, "the PIN unlocks once the chip answers")
        time.sleep(0.2)
    timer.join()
    bench.note("typed after %.1f s, unlocked after %.1f s" % (typed, time.monotonic() - begin))
    time.sleep(2)
    p.expect_calm(["acceptance", "standin"])


@case("F15-backend-gone", "The part of the device for the chip is not installed any more: the lock screen says that the code helps, and it does",
      needs="ui", seconds=80, languages=BOTH)
def backend_gone(bench):
    p = bench.unlocked_phone()
    key = create(p)
    p.root("systemctl disable --now keyhold-simulator.service; rm /etc/systemd/system/keyhold-simulator.service; sed -i /^Backend=/d /etc/keyhold/keyhold.conf")
    # the switches of the simulator are gone with it
    p.switches.clear()
    p.reboot()
    p.open_keypad()
    begin = time.monotonic()
    p.enter_pin(PIN)
    wait_until(p.letters, 25, 0.2, "the code is asked for")
    bench.note("asked for after %.1f s" % (time.monotonic() - begin))
    expect(p.lock_screen_says(p.words("cannot-check"), 2), "the lock screen says that the PIN cannot be checked")
    expect(p.lock_screen_says(p.words("recovery"), 2), "and that the recovery code is wanted")
    time.sleep(0.7)
    p.screenshot("LOCK-5-gone")
    p.unlock_with_code()
    time.sleep(1)
    job = p.start(GET)
    p.type_into(p.words("recovery"), p.code)
    p.call("key", "Return")
    expect(ok(job, "the code approves", 15)["key"] == key, "it is the same key")


@case("F15-no-changes", "While the hardware is silent: no new keys, no new PIN, and the page says so in plain words",
      ["creates-while-silent", "technical-error"], BOTH, seconds=90)
def no_changes(bench):
    p = bench.unlocked_phone()
    p.hardware("tee off")
    p.reboot()
    p.unlock_with_code()
    error(p.start("acceptance-notes create diary Write"), "Unavailable", "a new key", 5)
    p.no_prompt()
    r = p.settings("ChangePin", PIN, "5678")
    expect(r["result"] == "error" and r["error"] == "Unavailable", "the PIN cannot be changed", r)
    # the notification covers the upper fields for some seconds, and a tap there would be one on it
    wait_until(lambda: not any(p.words("security-row").search(n["name"]) for n in p.screen("plasmashell")), 15, 0.3,
               "the notification leaves the screen")
    p.open_page("change-pin")
    p.field(p.words("old-pin"), 10)
    for name, text in (("old-pin", PIN), ("new-pin", "5678"), ("again", "5678")):
        p.type_into(p.words(name), text)
    p.tap_button(p.words("do-change"))
    expect(p.says(p.words("no-change-now"), 10), "the page says that it does not work right now")
    p.screenshot("SET-2")


def kept_by_the_installer():
    """KEYHOLD_ACCEPTANCE_INSTALLER: the script of a phone that installs an image. Its list decides, not what this test would like."""
    script = os.environ.get("KEYHOLD_ACCEPTANCE_INSTALLER")
    if not script:
        return ["etc/keyhold", STORE[1:]]
    with open(script) as file:
        paths = re.search(r'^ERHALT_PFADE="([^"]*)"', file.read(), re.M)[1].split()
    # not in a running container
    return [path for path in paths if path not in ("etc/machine-id", "etc/hostname")]


@case("F16-new-image", "A new system image: keys and wallet are still there after the first PIN", ["wallet-new-every-boot"], seconds=90)
def new_image(bench):
    p = bench.unlocked_phone()
    key = create(p)
    ok(p.start("walletclient libsecret write a value"), "a program stores a value", 15)
    time.sleep(7)
    # what an update of the image keeps, and the hardware, which is the same; the accounts are the ones of the image, with the
    # PIN that somebody typed into the installer
    fresh = bench.phone("new", session=False, set_up=False, uid=p.uid)
    login = p.root("grep ^phone: /etc/shadow").stdout
    kept = [path for path in kept_by_the_installer() if p.root("test -e /" + path, check=False).returncode == 0]
    archive = subprocess.run(["docker", "exec", p.name, "tar", "-C", "/", "-c", *kept, "home/phone", CHIP[1:]], capture_output=True, check=True)

    def put():
        fresh.root("rm -rf /home/phone; echo phone:97531 | chpasswd")
        subprocess.run(["docker", "exec", "-i", fresh.name, "tar", "-C", "/", "-x"], input=archive.stdout, check=True)
    fresh.forget_everything(put)
    # keyholdd is ready before it has looked through the accounts
    wait_until(lambda: fresh.root("grep ^phone: /etc/shadow").stdout.split(":")[1] == login.split(":")[1], 3, 0.05,
               "the code is the emergency login again")
    fresh.start_session()
    answers = fresh.pam("login", "97531", PIN)
    expect(answers[0][0] != 0 and answers[1][0] == 0, "the PIN is the one from before, not the one of the installer", answers)
    fresh.unlock()
    r = ok(fresh.start("walletclient libsecret read a"), "the wallet opens on the new image", 10)
    expect(r["value"] == "value", "with its content", r)
    job = fresh.start(GET)
    fresh.wait_prompt()
    fresh.hardware("finger match")
    expect(ok(job, "the application gets its key", 5)["key"] == key, "it is the same key")
    fresh.expect_calm(["acceptance", "standin"])


@case("F7-change-pin", "Changing the PIN: everything opens with the new one, now and after a new start",
      ["pin-change-forgets-wallet", "pin-change-forgets-keys"], seconds=90)
def change_pin(bench):
    p = bench.unlocked_phone()
    key = create(p)
    ok(p.start("walletclient libsecret write a value"), "a program stores a value", 15)
    r = p.settings("ChangePin", "0000", "5678")
    expect(r["result"] == "error" and r["error"] == "WrongPin", "a wrong present PIN changes nothing", r)
    expect(p.pam("login", "5678", PIN)[1][0] == 0, "the old PIN still is the right one")
    r = p.settings("ChangePin", PIN, "5678")
    expect(r["result"] == "ok", "the PIN is changed", r)
    answers = p.pam("login", PIN, "5678")
    expect(answers[0][0] != 0 and answers[1][0] == 0, "the new PIN counts and the old one does not", answers)
    time.sleep(6)
    p.reboot()
    p.unlock("5678")
    r = ok(p.start("walletclient libsecret read a"), "the wallet opens with the new PIN", 10)
    expect(r["value"] == "value", "with its content", r)
    job = p.start(GET)
    p.prompt_pin("5678")
    expect(ok(job, "the application key opens with the new PIN", 5)["key"] == key, "it is the same key")
    p.expect_calm(["acceptance", "standin"])


@case("F7-dialog", "The PIN is changed in one dialog with three fields, and no other follows", ["second-wallet-question", "untranslated"],
      ["de_DE", "en_US"])
def change_dialog(bench):
    p = bench.unlocked_phone()
    p.open_page("change-pin")
    for name in ("old-pin", "new-pin", "again"):
        p.field(p.words(name), 10)
    p.screenshot("SET-2")
    p.type_into(p.words("old-pin"), "0000")
    p.type_into(p.words("new-pin"), "5678")
    p.type_into(p.words("again"), "5678")
    p.tap_button(p.words("do-change"))
    expect(p.says(p.words("wrong")), "a wrong present PIN is named")
    p.tap_on(p.field(p.words("old-pin"))["rect"])
    for _ in range(6):
        p.call("key", "BackSpace")
    p.call("text", PIN)
    p.tap_button(p.words("do-change"))
    wait_until(lambda: p.pam("login", "5678")[0][0] == 0, 15, 0.5, "the new PIN is the right one")
    time.sleep(2)
    asked = [n["name"] for n in p.screen() if n["role"] in ("label", "dialog", "heading") and
             re.search(r"wallet|brieftasche|keyring|schlüsselbund", n["name"], re.I)]
    expect(not asked, "nobody asks about the wallet afterwards", asked)
    p.lock()
    p.unlock("5678")


@case("F7-crash", "The service dies at any step of a change: what the account accepts opens everything, without a question",
      ["pin-change-forgets-wallet"], seconds=400)
def change_crash(bench):
    p = bench.unlocked_phone()
    key = create(p)
    ok(p.start("walletclient libsecret write a value"), "a program stores a value", 15)
    time.sleep(6)
    now, other, tried = PIN, "5678", []
    points = [x for x in p.crash_points() if not x.startswith("setup")]
    expect(points, "bench: the service names its steps", p.crash_points())
    for point in points:
        p.crash_at(point)
        p.settings("ChangePin", now, other)
        used = p.root("test -e %s && echo no || echo yes" % CRASH_FILE).stdout.strip() == "yes"
        if not used:
            p.root("rm -f " + CRASH_FILE)
        else:
            tried.append(point)
        time.sleep(1)
        accepted = [x for x, a in zip((now, other), p.pam("login", now, other)) if a[0] == 0]
        expect(len(accepted) == 1, "%s: exactly one of the two PINs counts" % point, accepted)
        p.reboot()
        p.unlock(accepted[0])
        r = p.start("walletclient libsecret read a").result(15)
        expect(r and r.get("value") == "value", "%s: the wallet opens" % point, r)
        job = p.start(GET)
        p.prompt_pin(accepted[0])
        r = job.result(10)
        expect(r and r.get("key") == key, "%s: the application key opens" % point, r)
        p.expect_calm(["acceptance", "standin"])
        now, other = accepted[0], ({PIN, "5678"} - {accepted[0]}).pop()
    expect(tried, "bench: at least one step was hit", points)
    bench.note("died at: " + " ".join(tried))


@case("F7-everywhere", "passwd, su, sudo and the console know the same PIN, passwd changes it for all, root cannot without it",
      ["passwd-goes-past", "slow-wrong"], seconds=90)
def everywhere(bench):
    p = bench.unlocked_phone()

    def works(pin):
        return {"sudo": p.user("sudo -k; sudo -S -p '' true", stdin=pin + "\n", check=False).returncode == 0,
                "su": p.user("su %s -c true" % USER, stdin=pin + "\n", check=False).returncode == 0,
                "console": p.pam("login", pin)[0][0] == 0}
    expect(all(works(PIN).values()), "the PIN works everywhere", works(PIN))
    wrong = min(p.pam("login", "0000", "0000", "0000"), key=lambda a: a[1])  # PAM makes the delay random
    expect(wrong[0] != 0 and wrong[1] < 3.6, "a wrong PIN is told in about the usual two seconds", wrong)
    r = p.user("passwd", stdin="%s\n5678\n5678\n" % PIN, check=False)
    expect(r.returncode == 0, "passwd changes the PIN", r.stderr)
    expect(all(works("5678").values()) and not any(works(PIN).values()), "the new one counts everywhere, the old one nowhere",
           [works("5678"), works(PIN)])
    expect(p.account_accepts(p.code), "the code still is the emergency login")
    r = p.root("passwd %s" % USER, stdin="9999\n9999\n9999\n", check=False)
    expect(r.returncode != 0 and p.pam("login", "5678")[0][0] == 0, "root cannot set a PIN without the present one", r.stderr)
    p.lock()
    p.unlock("5678")


LOCK_STATE = "/usr/share/plasma/shells/org.kde.plasma.mobileshell/contents/lockscreen/LockScreenState.qml"
TOO_SOON = "sed -i 's/if (!failDelayActive && /if (/' " + LOCK_STATE


@case("F3-fast-keys", "Keys typed as fast as possible are all taken, also right after a wrong PIN; Return waits its turn",
      needs="ui", seconds=60, breaks={"return-too-soon": TOO_SOON})
def fast_keys(bench):
    p = bench.phone()
    p.open_keypad()
    p.call("text", "00001", 0)
    p.call("key", "Return")
    expect(p.lock_screen_says(p.words("wrong"), 8), "a wrong PIN is told")
    p.call("text", PIN, 0)
    p.call("key", "Return")
    wait_until(lambda: not p.locked(), 8, 0.05, "the right PIN typed right after it unlocks")


LARGE = ["runuser -u phone -- kwriteconfig6 --file /home/phone/.config/kdeglobals --group General --key font 'Noto Sans,14,-1,5,50,0,0,0,0,0'"]


@case("L1-large-font", "With a large font nothing is cut off: LOCK-5, ASK-1, ASK-6",
      ["message-too-wide"], ["de_DE", "en_US"], seconds=100)
def large_font(bench):
    p = bench.unlocked_phone(prepare=LARGE)
    create(p)
    job = p.start(GET)
    p.wait_prompt()
    p.screenshot("ASK-1")
    p.expect_fits()
    p.hardware("finger match")
    ok(job, "the finger approves", 5)
    p.hardware("tee off")
    p.reboot()
    p.open_keypad(letters=True)
    if not p.letters():
        p.enter_pin(PIN)
    wait_until(p.letters, 20, 0.2, "the lock screen asks for the code")
    p.screenshot("LOCK-5")
    p.expect_fits("kscreenlocker_greet")
    p.unlock_with_code()
    p.start(GET)
    p.field(p.words("recovery"), 5)
    p.screenshot("ASK-6")
    p.expect_fits()
