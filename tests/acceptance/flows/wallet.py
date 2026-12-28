# SPDX-License-Identifier: GPL-3.0-or-later
"""F1 to F6, F14: the wallet of all programs."""
import json
import re
import time

from case import case, error, expect, ok, wait_until
from phone import PIN, Failure
from recovery import code_on_screen

OLD_WALLET = "runuser -u phone -- env HOME=/home/phone make-wallet '%s'"
FOLDER = "/home/phone/.local/share/kwalletd"
CLIENTS = ("libsecret", "qtkeychain", "kwallet", "kwallet-async")


def client(api, action="read"):
    if api == "chromium":
        return "chromium-probe %s 300" % action
    return "walletclient %s %s key-%s%s" % (api, action, api, " value-" + api if action == "write" else "")


def dump(p, password, folder=FOLDER):
    return json.loads(p.user("wallet-dump '%s' %s" % (password, folder)).stdout)


def filled(bench, clients=CLIENTS, **more):
    """A phone whose wallet has one entry of every client, started again and locked."""
    p = bench.unlocked_phone(**more)
    for c in clients:
        ok(p.start(client(c, "write")), "%s stores a value" % c, 30)
    time.sleep(7)  # ksecretd writes to the disk 5 s after a change
    p.reboot()
    return p


def right(r, api, message):
    expect(r is not None and r["result"] == "ok" and (api == "chromium" or r["value"] == "value-" + api), message, r)


@case("F1-new-phone", "A new phone gets a wallet nobody has to know about", ["wallet-asks"], ["en_US", "de_DE"])
def new_phone(bench):
    p = bench.unlocked_phone()
    ok(p.start(client("libsecret", "write")), "a program stores a value", 15)
    right(p.start(client("libsecret")).result(5), "libsecret", "and reads it")
    p.expect_calm()
    time.sleep(6)
    for guess in ("", "1234", "phone"):
        expect(not dump(p, guess)["opens"], "the wallet does not open with '%s'" % guess)
    names = p.user("ls %s" % FOLDER).stdout.split()
    expect([n for n in names if n.endswith(".kwl")] == ["kdewallet.kwl"], "there is one wallet, the default one", names)


@case("F1-read-before-wallet", "Reading on a new phone before the first PIN waits instead of answering 'missing'",
      ["wallet-asks"])
def read_before_wallet(bench):
    p = bench.phone()
    job = p.start(client("libsecret"))
    time.sleep(6)
    expect(job.running, "the program waits for the first PIN", job.result(0))
    p.unlock()
    r = job.result(15)
    expect(r and r["result"] == "missing", "after the PIN it learns that there is no entry yet", r)
    p.expect_calm()


@case("F1-before-code", "Until the code was shown everything is as today: the wallet is open at once, application keys say NotSetUp",
      ["wallet-asks", "keys-before-code"])
def before_code(bench):
    p = bench.phone(set_up=False)
    ok(p.start(client("libsecret", "write")), "a program stores a value before the first PIN", 15)
    right(p.start(client("libsecret")).result(5), "libsecret", "and reads it")
    p.unlock()
    error(p.start("acceptance-bank create vault Test"), "NotSetUp", "an application key", 5)
    p.expect_calm(["acceptance", "standin"])


@case("F1-no-pin", "An account without a password: the wallet opens at once, application keys say NotSetUp", ["wallet-asks"])
def no_pin(bench):
    p = bench.phone(prepare=["usermod -p '*' phone"], set_up=False)
    ok(p.start(client("libsecret", "write")), "a program stores a value without a PIN", 15)
    error(p.start("acceptance-bank create vault Test --background"), ("NotSetUp", "Denied"), "there is no PIN to approve with", 5)
    p.expect_calm(["acceptance"])


def waits(bench, clients, seconds):
    p = filled(bench, list(dict.fromkeys(clients)))
    jobs = []
    for c in clients:
        jobs.append((c, p.start(client(c))))
        time.sleep(2)
    time.sleep(seconds)
    p.screenshot("waiting")
    for c, job in jobs:
        expect(job.running, "%s waits for the first PIN" % c, job.result(0))
    p.expect_calm(["chromium"])
    p.unlock()
    for c, job in jobs:
        right(job.result(15), c, "%s goes on with the right value after the PIN" % c)
    if "chromium" in clients:
        right(p.start(client("chromium")).result(30), "chromium", "Chromium still is signed in at its next start")
    p.expect_calm(["chromium"])


for api in ("libsecret", "chromium"):
    case("F2-%s-waits" % api, "%s asks before the first PIN and goes on after it" % api, ["wallet-asks-again", "wallet-new-every-boot"],
         seconds=90)(lambda bench, api=api: waits(bench, [api], 15))
@case("F2-before-ksecretd", "A libsecret program that starts before ksecretd waits too, and gets the right value", ["no-activation"], seconds=90)
def before_ksecretd(bench):
    p = filled(bench, ["libsecret"])
    p.user("systemctl --user stop plasma-kwallet-pam.service; pkill -x ksecretd; pkill -f '[s]tandin/ksecretd.py'; sleep 0.5", check=False)
    owned = p.user("busctl --user list --acquired | grep -c '^org.freedesktop.secrets '", check=False).stdout.strip()
    expect(owned == "0", "bench: nobody answers for org.freedesktop.secrets yet", owned)
    job = p.start(client("libsecret"))
    time.sleep(8)
    expect(job.running, "the program waits for the first PIN", job.result(0))
    p.unlock()
    right(job.result(15), "libsecret", "and goes on with the right value")


@case("F2-other-keyring", "Another keyring is installed too: in Plasma the wallet still answers, and waits for the first PIN",
      ["no-activation"], seconds=100)
def other_keyring(bench):
    p = filled(bench, ["libsecret"], prepare=[
        "printf '[D-BUS Service]\\nName=org.freedesktop.secrets\\nExec=/usr/bin/touch /tmp/other-keyring\\n'"
        " > /usr/share/dbus-1/services/org.freedesktop.secrets.service"])
    p.user("systemctl --user stop plasma-kwallet-pam.service; pkill -x ksecretd; sleep 0.5", check=False)
    job = p.start(client("libsecret"))
    time.sleep(8)
    expect(job.running, "the program waits for the first PIN", job.result(0))
    p.unlock()
    right(job.result(15), "libsecret", "and goes on with the right value")
    expect(p.root("test -e /tmp/other-keyring", check=False).returncode != 0, "the other keyring was not started")


# kwalletd6 of the unmodified KDE waits in its main thread, so these are red without its patch (see baseline/README.md)
for first, second in (("kwallet-async", "chromium"), ("chromium", "kwallet"), ("kwallet", "kwallet-async"),
                      ("qtkeychain", "kwallet"), ("libsecret", "chromium"), ("libsecret", "qtkeychain")):
    case("F2-%s-then-%s" % (first, second), "%s and then %s wait 45 s for the first PIN" % (first, second),
         needs="" if first == "libsecret" else "standin-red", seconds=130,
         mistakes=["wallet-asks-again"] if first == "libsecret" else ())(
        lambda bench, first=first, second=second: waits(bench, [first, second], 45))


@case("F2-kwalletd-answers", "While a program waits, kwalletd6 answers everybody else at once", needs="standin-red", seconds=90)
def kwalletd_answers(bench):
    p = filled(bench, ["kwallet-async"])
    job = p.start(client("kwallet-async"))
    time.sleep(3)
    for method, signature, args in (("isEnabled", "", ""), ("networkWallet", "", ""), ("wallets", "", ""), ("isOpen", "s", "kdewallet")):
        start = time.monotonic()
        r = p.user("timeout 5 busctl --user call org.kde.kwalletd6 /modules/kwalletd6 org.kde.KWallet %s %s %s" % (method, signature, args),
                   check=False)
        expect(r.returncode == 0 and time.monotonic() - start < 1.5, "kwalletd6 answers %s while a program waits" % method, r.stderr)
    r = p.user("timeout 5 busctl --user introspect org.kde.kwalletd6 /modules/kwalletd6 >/dev/null", check=False)
    expect(r.returncode == 0, "kwalletd6 can be introspected while a program waits")
    expect(job.running, "the first program still waits")
    p.unlock()
    right(job.result(15), "kwallet-async", "and goes on after the PIN")


@case("F3-first-pin", "The first PIN after the start looks and feels as without keyhold", ["slow-unlock", "slow-wrong", "talks-after-unlock"],
      ["en_US", "de_DE"], seconds=90)
def first_pin(bench):
    import picture
    p, plain = bench.phone(), bench.phone("plain", keyhold=False)
    for label, step in (("start", lambda x: None), ("keypad", lambda x: (x.open_keypad(), time.sleep(1))),
                        ("wrong", lambda x: (x.enter_pin("9999"), time.sleep(4)))):
        images = []
        for x in (p, plain):
            step(x)
            time.sleep(0.5)
            images.append(x.screenshot(label))
        difference = picture.difference(*images, ignore=picture.clock(p) if label == "start" else ())
        expect(difference < 0.002, "the lock screen looks the same (%s)" % label, round(difference, 5))
    told = []
    for x in (p, plain):
        x.lock()
        time.sleep(1)
        # looking at the screen takes half a second, as much as the limit: the journal has the moment
        x.enter_pin("9999")
        begin = time.time()
        expect(x.lock_screen_says(re.compile("wrong pin|falsche pin", re.I), 8), "a wrong PIN is told")
        failed = x.root("journalctl -b --no-pager -o short-unix | grep 'login failed' | tail -1").stdout
        told.append(float(failed.split()[0]) - begin)
        time.sleep(4)
    bench.note("wrong PIN told after %.2f s, without keyhold %.2f s" % tuple(told))
    expect(told[0] < told[1] + 0.5, "a wrong PIN is told as fast as today", told)
    with_keyhold, without = p.unlock(), plain.unlock()
    bench.note("unlock %.2f s, without keyhold %.2f s" % (with_keyhold, without))
    expect(with_keyhold < without + 0.5, "unlocking takes no longer", [with_keyhold, without])
    time.sleep(3)
    p.expect_calm()


@case("F4-lock-again", "A later lock leaves the wallet open, unlocking shows nothing", ["wallet-closes-with-lock"])
def lock_again(bench):
    p = bench.unlocked_phone()
    ok(p.start(client("libsecret", "write")), "a program stores a value", 15)
    p.lock()
    right(p.start(client("libsecret")).result(3), "libsecret", "a program in the background reads while the phone is locked")
    p.unlock()
    right(p.start(client("libsecret")).result(3), "libsecret", "and after unlocking")
    p.expect_calm()


def old_phone(bench, entries=6, **more):
    """A phone from before keyhold: a wallet without a password, with entries of every kind."""
    plain = bench.phone("old", keyhold=False, prepare=[OLD_WALLET % ""])
    plain.unlock()
    for c in CLIENTS:
        ok(plain.start(client(c, "write")), "%s stores a value in the old wallet" % c, 20)
    for i in range(entries):
        plain.user("printf secret-%d | secret-tool store --label=entry-%d n %d" % (i, i, i))
    time.sleep(7)
    archive = plain.output + "/old-wallet.tar"
    import subprocess
    with open(archive, "wb") as f:
        subprocess.run(["docker", "exec", plain.name, "tar", "-C", FOLDER, "-c", "."], stdout=f, check=True)
    before = dump(plain, "")
    expect(before["opens"] and len(before["entries"]) == entries + len(CLIENTS), "bench: the old wallet is complete", before)
    return archive, before


def put_wallet(p, archive):
    import subprocess
    p.root("rm -rf %s; install -d -o phone -g phone -m 700 /home/phone/.local /home/phone/.local/share %s" % (FOLDER, FOLDER))
    with open(archive, "rb") as f:
        subprocess.run(["docker", "exec", "-i", p.name, "tar", "-C", FOLDER, "-x"], stdin=f, check=True)


def entries_readable(p, entries=6):
    for c in CLIENTS:
        right(p.start(client(c)).result(30), c, "%s still finds its value" % c)
    for i in range(entries):
        r = p.user("timeout 10 secret-tool lookup n %d" % i, check=False)
        expect(r.stdout == "secret-%d" % i, "entry %d is still there" % i, r.stdout + r.stderr)


@case("F5-update", "The wallet without a password gets one after the next PIN, nothing is lost and nothing asked",
      ["update-loses-entries", "wallet-stays-open-to-all"], seconds=120)
def update(bench):
    archive, _ = old_phone(bench)
    p = bench.phone(session=False, set_up=False)
    put_wallet(p, archive)
    p.start_session()
    p.unlock()
    entries_readable(p)
    code = code_on_screen(p)
    entries_readable(p)
    p.tap_button(p.words("next"))
    wait_until(lambda: p.status()["set-up"], 5, 0.2, "the phone is converted")
    wait_until(lambda: not dump(p, "")["opens"], 20, 1, "the wallet no longer opens without a password")
    expect(not p.notifications(), "no notification", p.notifications())
    p.reboot()
    job = p.start(client("libsecret"))
    time.sleep(5)
    expect(job.running, "from now on the wallet waits for the first PIN", job.result(0))
    p.unlock()
    right(job.result(15), "libsecret", "and opens with it")
    entries_readable(p)
    p.expect_calm()
    expect(p.account_accepts(code), "the code of the page is the right one")


@case("F5-power-loss", "The phone goes off in the middle of the conversion", ["update-loses-entries"], seconds=240)
def update_power_loss(bench):
    import subprocess
    archive, _ = old_phone(bench)
    p = bench.phone(session=False, set_up=False)
    for delay in (0.0, 0.3, 0.8, 1.5, 3.0, 6.0):
        subprocess.run(["docker", "stop", "-t", "2", p.name], check=True, capture_output=True)
        subprocess.run(["docker", "start", p.name], check=True, capture_output=True)
        p._system_ready()
        put_wallet(p, archive)
        p.start_session()
        reader = p.start(client("libsecret"))  # somebody needs the wallet right then
        p.unlock()
        time.sleep(delay)
        p._disconnect()
        subprocess.run(["docker", "kill", "-s", "KILL", p.name], check=True, capture_output=True)
        subprocess.run(["docker", "start", p.name], check=True, capture_output=True)
        p._system_ready()
        p.start_session()
        p.unlock()
        try:
            entries_readable(p)
        except AssertionError as e:
            raise AssertionError("power loss %.1f s after the PIN: %s" % (delay, e)) from None
        del reader


@case("F5-write-cut", "ksecretd dies at any step of the conversion that reaches the disk, or that step fails: every entry is there afterwards",
      needs="wallet", seconds=400)
def write_cut(bench):
    archive, before = old_phone(bench)
    p = bench.phone(session=False, set_up=False)
    put_wallet(p, archive)
    p.start_session()
    p.unlock()
    entries_readable(p)  # keyhold has the password from now on
    # Whoever starts ksecretd next gets it under strace, with the fault in /tmp/fault. The capability is for strace: ksecretd
    # does not let itself be looked at.
    p.root("setcap cap_sys_ptrace+ep /usr/bin/strace")
    p.root("cat > /usr/local/bin/ksecretd-fault; chmod 755 /usr/local/bin/ksecretd-fault", stdin="""#!/bin/sh
if mv /tmp/fault /tmp/fault-used 2>/dev/null; then
	exec strace -f -o /tmp/strace.log -e trace=fsync,fdatasync,rename,renameat2,linkat,unlink $(cat /tmp/fault-used) /usr/bin/ksecretd
fi
exec /usr/bin/ksecretd
""")
    p.root("sed -i 's,=/usr/bin/ksecretd,=/usr/local/bin/ksecretd-fault,' $(grep -ls =/usr/bin/ksecretd /usr/share/dbus-1/services/* /run/user/*/dbus-1/services/*)")
    p.user("systemctl --user stop plasma-kwallet-pam.service; busctl --user call org.freedesktop.DBus /org/freedesktop/DBus"
           " org.freedesktop.DBus ReloadConfig", check=False)

    def convert(fault=""):
        """The conversion once more from the old wallet, with a fault. How often it called what reaches the disk."""
        p.user("pkill -x kwalletd6; pkill -x ksecretd", check=False)
        for _ in range(4):  # until none started in between has the converted wallet still open
            put_wallet(p, archive)
            p.user("rm -f /tmp/strace.log; echo '%s' > /tmp/fault; pkill -x ksecretd" % fault, check=False)
            p.user("sleep 0.5; timeout 25 secret-tool lookup n 0; sleep 1", check=False)
            text = p.user("cat /tmp/strace.log", check=False).stdout
            calls = {}
            for call in re.findall(r"^\d+ +(\w+)\(", text, re.M):
                calls[call] = calls.get(call, 0) + 1
            if calls and (not fault or "INJECTED" in text or "killed by SIGKILL" in text):
                return calls
        raise Failure("bench: no conversion under strace: %s" % text[-300:])

    calls = convert()
    expect(calls.get("rename") and calls.get("fdatasync"), "bench: the conversion was traced", calls)
    expect(not dump(p, "")["opens"], "bench: without a fault the wallet is converted")
    bench.note(" ".join("%s:%d" % c for c in sorted(calls.items())))
    for call, count in sorted(calls.items()):
        for n in range(1, count + 1):
            for fault in ("signal=KILL", "error=ENOSPC"):
                convert("-e inject=%s:%s:when=%d" % (call, fault, n))
                p.user("pkill -x ksecretd; sleep 0.3", check=False)
                try:
                    for i in range(6):
                        r = p.user("timeout 25 secret-tool lookup n %d" % i, check=False)
                        expect(r.stdout == "secret-%d" % i, "entry %d is still there" % i, r.stdout + r.stderr)
                    r = dump(p, "")
                    if r["opens"]:
                        expect(r["entries"] == before["entries"], "the old wallet is complete", r)
                except AssertionError as e:
                    raise AssertionError("%s at %s number %d: %s" % (fault, call, n, e)) from None
    wait_until(lambda: not dump(p, "")["opens"], 20, 1, "in the end the wallet no longer opens without a password")
    entries_readable(p)
    asked = [n["name"] for n in p.screen("ksecretd") if "wallet" in n["name"].lower() and n["role"] in ("dialog", "window", "frame")]
    expect(not asked, "nobody was asked for a password", asked)


@case("F6-own-password", "A wallet with a password of the user's own is left alone", ["takes-over-own-wallet"])
def own_password(bench):
    p = bench.phone(prepare=[OLD_WALLET % "my-own-password"])
    p.unlock()
    job = p.start(client("libsecret", "write"))
    wait_until(lambda: any("wallet" in n["name"].lower() for n in p.screen("ksecretd")), 10, 0.1,
               "KDE asks for the password of the wallet as before")
    p.screenshot("own-password")
    p.call("bring_to_front", "ksecretd")
    time.sleep(0.5)
    p.call("text", "my-own-password")
    p.call("key", "Return")
    ok(job, "the program goes on", 10)
    time.sleep(6)
    expect(dump(p, "my-own-password")["opens"], "the password of the wallet is still the user's own")
    names = p.user("ls %s" % FOLDER).stdout.split()
    expect([n for n in names if n.endswith(".kwl")] == ["kdewallet.kwl"], "no second wallet appears", names)


def only_the_code(bench, p):
    p.enter_pin(PIN)
    begin = time.monotonic()
    expect(p.lock_screen_says(p.words("cannot-check"), 10), "the lock screen says that the PIN cannot be checked and asks for the code")
    bench.note("said after %.1f s" % (time.monotonic() - begin))
    expect(p.unlock_with_code(pause=0.4) < 12, "the code unlocks soon, and no key is lost when it is typed right away")


@case("F14-service-missing", "Without the service the lock screen asks for the code after a few seconds, and it unlocks",
      ["pam-blocks", "no-code-message", "swallows-keys"], ["en_US", "de_DE"])
def service_missing(bench):
    p = bench.phone()
    p.service_gone()
    only_the_code(bench, p)


@case("F14-service-hangs", "A service that hangs is the same as none", ["pam-blocks", "no-code-message"])
def service_hangs(bench):
    p = bench.phone()
    p.root("systemctl kill -s STOP keyhold.service")
    only_the_code(bench, p)


@case("F14-crash-at-pin", "The service crashes right before the PIN: it starts again and the same PIN unlocks", ["stays-dead"])
def crash_at_pin(bench):
    p = bench.phone()
    p.open_keypad()
    p.root("systemctl kill -s KILL keyhold.service")
    seconds = p.unlock()
    bench.note("unlocked after %.1f s" % seconds)
    p.expect_calm()


@case("F14-wallet-after-restart", "A new start of the service or of the wallet after the first PIN needs nothing from the user",
      ["forgets-after-restart-of-wallet"])
def wallet_after_restart(bench):
    p = bench.unlocked_phone()
    ok(p.start(client("libsecret", "write")), "a program stores a value", 15)
    time.sleep(6)
    p.user("pkill -x ksecretd; pkill -x kwalletd6; sleep 1", check=False)
    right(p.start(client("libsecret")).result(10), "libsecret", "the wallet opens again after it crashed")
    p.root("systemctl kill -s KILL keyhold.service")
    time.sleep(2)
    right(p.start(client("libsecret")).result(10), "libsecret", "an open wallet stays open when the service crashes")
    p.expect_calm()


@case("F14-catches-up", "The service was away at the first unlock, with the code: the next PIN makes up for it, and the user is told", ["no-hint-after-outage"])
def catches_up(bench):
    p = filled(bench, ["libsecret"])
    p.service_gone()
    job = p.start(client("libsecret"))
    p.unlock_with_code()
    p.service_back()
    time.sleep(8)
    if job.running:
        told = [n for n in p.notifications() if p.words("unlock-once").search(n.get("summary", "") + " " + n.get("body", ""))]
        expect(told, "the user is told to unlock once more", p.notifications())
        p.lock()
        p.unlock()
    right(job.result(10), "libsecret", "the waiting program goes on")
