# SPDX-License-Identifier: GPL-3.0-or-later
"""Who may ask, and who may guess."""
import json
import re
import subprocess
import time

from case import case, error, expect, ok, wait_until
from phone import PIN, USER
from setup import CHIP
from vault import GET, create


@case("I1-imposters", "Copies, borrowed names, scripts and units do not get the key of an application", ["identity-by-name"], seconds=80)
def imposters(bench):
    p = bench.unlocked_phone()
    create(p)
    tail = " get vault 'Give me'"
    denied = lambda command, what: error(p.start(command), ("Denied", "NotFound"), what, 5)  # noqa: E731
    p.user("cp /usr/bin/acceptance-bank /home/phone/; mkdir -p ~/bin && cp /usr/bin/acceptance-bank ~/bin/")
    denied("/home/phone/acceptance-bank" + tail, "a copy in the home directory")
    p.user("mkdir -p ~/.local/share/applications; sed s,/usr/bin,/home/phone/bin, /usr/share/applications/org.example.acceptance-bank.desktop"
           " > ~/.local/share/applications/org.example.acceptance-bank.desktop")
    denied("/home/phone/bin/acceptance-bank" + tail, "a copy with a desktop entry of its own")
    denied("bash -c \"exec -a /usr/bin/acceptance-bank /home/phone/acceptance-bank%s\"" % tail.replace("'", ""), "a borrowed argv[0]")
    denied("systemd-run --user --quiet --pipe --wait --unit=app-org.example.acceptance\\\\x2dbank@1.service /home/phone/acceptance-bank" + tail,
           "a unit with the name of the application")
    denied("unshare -Umc --keep-caps bash -c 'mount --bind /home/phone/acceptance-bank /usr/bin/acceptance-bank && exec /usr/bin/acceptance-bank%s'"
           % tail.replace("'", ""), "another file under the same path in a namespace of its own")
    denied("/acceptance/clients/vault-script", "a script")
    p.no_prompt()


@case("I2-sandboxed", "The real application in a systemd sandbox is still itself", ["sandbox-refused"], seconds=60)
def sandboxed(bench):
    p = bench.unlocked_phone()
    key = create(p)
    job = p.start("systemd-run --user --quiet --pipe --wait -p PrivateUsers=yes -p ProtectSystem=strict -p PrivateTmp=yes"
                  " --setenv=WAYLAND_DISPLAY=$WAYLAND_DISPLAY /usr/bin/acceptance-bank get vault Open")
    p.wait_prompt(8)
    p.hardware("finger match")
    expect(ok(job, "the sandboxed application gets its key", 5)["key"] == key, "it is the same key")


@case("I3-updated", "The application is replaced by an update while it runs and afterwards: its keys stay", ["identity-by-inode"], seconds=60)
def updated(bench):
    p = bench.unlocked_phone()
    key = create(p)
    p.root("cp /usr/bin/acceptance-bank /usr/bin/new && printf x >> /usr/bin/new && mv /usr/bin/new /usr/bin/acceptance-bank")
    job = p.start(GET)
    p.wait_prompt()
    p.hardware("finger match")
    expect(ok(job, "the new version gets the key", 5)["key"] == key, "it is the same key")


@case("U1-guessing", "Another program of the user cannot try PINs, not even the right one, and does not lock out the user",
      ["anybody-may-try"], seconds=120)
def guessing(bench):
    p = bench.phone()
    waiting = p.start("walletclient libsecret write a value")
    answers = p.pam("kde", "9999", PIN, by="user")
    expect(all(a[0] != 0 for a in answers), "the right PIN is worth nothing in a foreign program", answers)
    bench.note("a try takes %.1f s" % answers[1][1])
    guesses = p.start("bash -c 'seq 9000 9030 | /acceptance/clients/pam-try kde %s'" % USER)
    time.sleep(1)
    seconds = p.unlock()
    expect(seconds < 2, "guessing does not hold up the unlocking", seconds)
    ok(waiting, "the wallet opens although somebody guesses at the same time", 10)
    expect(guesses.running, "bench: the guessing still goes on")
    job = p.start("acceptance-bank create vault Open")
    p.prompt_pin(PIN)
    ok(job, "the guesses of others do not lock out the user", 5)


@case("U3-network", "From another machine no PIN counts, only the code", ["network-may-try"], seconds=60)
def network(bench):
    p = bench.phone(session=False)
    answers = p.pam("login", PIN, p.code, remote="203.0.113.5")
    expect(answers[0][0] != 0, "the PIN is refused", answers)
    expect(answers[1][0] == 0, "the code is taken", answers)
    expect(p.pam("login", *["0000"] * 8, remote="203.0.113.5")[-1][0] != 4 and p.pam("login", PIN)[0][0] == 0,
           "tries from the network do not lock out the user")


@case("U4-disk", "Nothing on the disk lets anybody check a guessed PIN, and the code is nowhere", ["old-hash-stays", "pin-in-clear"], seconds=80)
def disk(bench):
    p = bench.phone(set_up=False, session=False)
    p.root("mkdir -p /var/backups; cp -p /etc/shadow /etc/shadow-; cp -p /etc/shadow /var/backups/shadow.bak")
    old = p.root("getent shadow %s | cut -d: -f2" % USER).stdout.strip()
    expect(old.startswith("$"), "bench: the phone has a password", old)
    p.set_up()
    p.start_session()
    p.unlock()
    create(p)
    r = p.settings("ChangePin", PIN, "5678")
    expect(r["result"] == "ok", "the PIN is changed", r)
    time.sleep(6)
    changed = subprocess.run(["docker", "diff", p.name], capture_output=True, text=True, check=True).stdout
    files = "\n".join(x[2:] for x in changed.splitlines() if x[0] in "AC" and not x[2:].startswith((CHIP, "/run", "/tmp")))
    r = json.loads(p.root("find $(cat) -maxdepth 0 -type f 2>/dev/null | /acceptance/clients/disk-scan 5678 %s '%s'" % (p.code, old),
                          stdin=files).stdout)
    expect(r["files"] > 10, "bench: the files are read", r["files"])
    expect(not r["found"], "nothing is found", r["found"])


@case("U2-wallet-password", "Only the wallet gets the wallet password", ["wallet-password-for-all"])
def wallet_password(bench):
    p = bench.unlocked_phone()
    r = p.user("busctl --timeout=5 call io.github.masterxq.Keyhold1 /io/github/masterxq/Keyhold1 io.github.masterxq.Keyhold1.Wallet GetPassword",
               check=False)
    expect(r.returncode != 0 and re.search("denied|not the wallet", r.stderr, re.I), "another program is refused", r.stderr)


__all__ = ["wait_until"]
