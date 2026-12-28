# SPDX-License-Identifier: GPL-3.0-or-later
"""F21: programs that start by themselves wait for the first unlock."""
import time
from apps import START
from case import case, expect, wait_until
from wallet import client, filled

ENTRY = "[Desktop Entry]\nType=Application\nName=%s\nExec=%s\n"
LISTED = "org.kde.kclockd-autostart"  # on the list of the package
SERVICE = """[Unit]
PartOf=graphical-session.target
[Service]
ExecStart=/bin/sleep 9999
Restart=on-failure
RestartSec=100ms
[Install]
WantedBy=graphical-session.target
"""

UNIT = "mkdir -p /etc/systemd/user/keyhold-first-unlock.service.d; cat > /etc/systemd/user/keyhold-first-unlock.service.d/broken.conf <<'X'\n[Service]\n%s\nX\n"
# waits only for keyhold, whatever the screen does
ONLY_KEYHOLD = UNIT % ("ExecStartPre=/bin/sh -c 'until busctl call io.github.masterxq.Keyhold1 /io/github/masterxq/Keyhold1 "
                       "io.github.masterxq.Keyhold1.Settings GetStatus | grep -q \"unlocked. b true\"; do sleep 0.2; done'")
# starts everything in the moment the screen opens, whatever runs already
AT_ONCE = """cat > /usr/local/bin/at-once <<'X'
#!/bin/sh
locked() { busctl --user call org.freedesktop.ScreenSaver /ScreenSaver org.freedesktop.ScreenSaver GetActive | grep -q true; }
until locked; do sleep 0.1; done
while locked; do sleep 0.02; done
touch $XDG_RUNTIME_DIR/keyhold-first-unlock
cd $XDG_RUNTIME_DIR/systemd/generator && for unit in *.service.d; do systemctl --user start --no-block "${unit%.d}"; done
exit 0
X
chmod 755 /usr/local/bin/at-once
""" + UNIT % "ExecStart=\nExecStart=/usr/local/bin/at-once"
FORGETS = UNIT % "ExecStopPost=/bin/rm -f %t/keyhold-first-unlock"
NOBODY_WAITS = "rm /usr/lib/systemd/user-generators/keyhold-autostart-generator"
WAITS_IN_THE_START = ("sed -i 's/^ExecStart=.*/&\\nType=oneshot\\nExecStartPre=-\\/bin\\/true/' /usr/lib/systemd/user/keyhold-first-unlock.service; "
                      "printf '[Unit]\\nBefore=xdg-desktop-autostart.target\\n' >> /usr/lib/systemd/user/keyhold-first-unlock.service")


def autostart(p, name, command):
    """command: what a shell runs; as a script, because quoting in desktop entries is a matter of its own."""
    program = "/usr/local/bin/" + name
    p.root("cat > %s; chmod 755 %s" % (program, program), stdin="#!/bin/sh\n%s\n" % command)
    p.root("cat > /etc/xdg/autostart/%s.desktop" % name, stdin=ENTRY % (name, program))


def unit(name):
    return "app-%s@autostart.service" % name.replace("-", "\\x2d")


def state(p, name):
    return p.user("systemctl --user is-active '%s'" % (name if name.endswith((".service", ".target")) else unit(name)), check=False).stdout.strip()


def starts(p, name):
    """How often the program ran since the phone is on: it leaves a line each time."""
    return len(p.root("cat /tmp/ran-%s 2>/dev/null" % name, check=False).stdout.split())


def counted(name, then="exec sleep 9999"):
    return "echo $$ >> /tmp/ran-%s; %s" % (name, then)


def prepare(p):
    """An unknown program, one of the list, and a service that waits as the mail does."""
    autostart(p, "org.example.unknown-app", counted("unknown"))
    autostart(p, LISTED, counted("listed"))
    p.root("cat > /etc/systemd/user/postlingd.service; systemctl --global enable -q postlingd.service", stdin=SERVICE)


def all_wait(p):
    expect(wait_until(lambda: starts(p, "listed") == 1, 8), "a program of the list starts with the session")
    wait_until(lambda: state(p, "xdg-desktop-autostart.target") == "active", 5, what="nothing holds up the start of the session")
    time.sleep(3)
    expect(starts(p, "unknown") == 0 and state(p, "postlingd.service") == "inactive", "the others wait", starts(p, "unknown"))


def all_start(p, why, seconds=10):
    wait_until(lambda: starts(p, "unknown") == 1 and state(p, "postlingd.service") == "active", seconds, 0.1, "everything starts %s" % why)
    wait_until(lambda: state(p, "keyhold-first-unlock.service") == "inactive", 10, 0.1, "nothing waits any more")
    expect(starts(p, "unknown") == 1 and starts(p, "listed") == 1, "each once", (starts(p, "unknown"), starts(p, "listed")))


@case("F21-waits", "A program nobody knows waits for the first PIN, one of the list does not; session, shutdown and opening by hand wait for nothing",
      needs="ui", seconds=80, breaks={"nobody-waits": NOBODY_WAITS, "waits-in-the-start": WAITS_IN_THE_START})
def waits(bench):
    p = bench.phone(session=False)
    prepare(p)
    p.reboot()
    all_wait(p)
    # the same program, opened by hand
    p.user("systemd-run --user -q --unit=app-org.example.unknown\\\\x2dapp@byhand.service sleep 9999")
    expect(state(p, "app-org.example.unknown\\x2dapp@byhand.service") == "active", "opened by hand it starts at once")
    p.user("systemctl --user stop 'app-org.example.unknown\\x2dapp@byhand.service'")
    begin = time.monotonic()
    p.root("systemctl stop phone-session.service user@%d.service" % p.uid)
    seconds = time.monotonic() - begin
    bench.note("the session ends within %.1f s" % seconds)
    expect(seconds < 8, "programs that wait do not hold up the end of the session", seconds)
    p.reboot()
    all_wait(p)
    p.unlock()
    all_start(p, "after the PIN")
    p.expect_calm()


@case("F21-foreign-limit", "A foreign program that gives up on the wallet after 25 s gets its password, however late the first PIN is",
      needs="ui", seconds=120, breaks={"nobody-waits": NOBODY_WAITS})
def foreign_limit(bench):
    p = filled(bench, ["libsecret"])
    autostart(p, "org.example.impatient", "timeout 25 %s > /tmp/impatient; echo $? >> /tmp/impatient" % client("libsecret"))
    p.reboot()
    time.sleep(35)
    p.unlock()
    said = wait_until(lambda: p.root("cat /tmp/impatient 2>/dev/null | tail -1", check=False).stdout.strip(), 15, 0.2, "the program is through")
    text = p.root("cat /tmp/impatient").stdout
    expect(said == "0" and "value-libsecret" in text, "it got its password in time", text)


@case("F21-code", "The recovery code, too, starts what waits", needs="ui", seconds=80)
def code(bench):
    p = bench.phone(session=False)
    prepare(p)
    p.hardware("tee off")
    p.reboot()
    all_wait(p)
    p.unlock_with_code()
    all_start(p, "after the code")


@case("F21-service-gone", "keyhold is gone or hangs: what waits starts with the unlock all the same", needs="ui", seconds=120,
      breaks={"only-keyhold": ONLY_KEYHOLD})
def service_gone(bench):
    p = bench.phone(session=False)
    prepare(p)
    for how in (p.service_gone, lambda: p.root("systemctl unmask --runtime keyhold.service; systemctl start keyhold.service; "
                                               "kill -STOP $(systemctl show -P MainPID keyhold.service)")):
        p.reboot(session=False)
        how()
        p.start_session()
        all_wait(p)
        p.unlock_with_code(seconds=40)
        all_start(p, "after the code")


@case("F21-no-pin", "Without a PIN, and with one before keyhold is set up, everything starts as without keyhold", needs="ui", seconds=80,
      breaks={"only-keyhold": UNIT % "ExecStartPre=/bin/sleep 60"})
def no_pin(bench):
    for tag, extra in (("nopin", ["usermod -p '*' phone"]), ("new", [])):
        p = bench.phone(tag, prepare=extra, set_up=False, session=False)
        prepare(p)
        p.reboot()
        all_start(p, "with the session (%s)" % tag)


@case("F21-set-up-now", "The PIN is set up in a running session: nothing is held back afterwards, also not after an update", needs="ui", seconds=80)
def set_up_now(bench):
    p = bench.phone(set_up=False, session=False)
    prepare(p)
    p.reboot()
    all_start(p, "with the session")
    p.new_code()
    p.user("systemctl --user daemon-reload; systemctl --user restart postlingd.service '%s'" % unit("org.example.unknown-app"))
    expect(state(p, "postlingd.service") == "active" and starts(p, "unknown") == 2, "both start again")
    # the first keyhold with this comes with an update into a session that runs
    flag = "/run/user/%d/keyhold-first-unlock" % p.uid
    p.root("rm -f %s /usr/sbin/policy-rc.d; dpkg --force-unsafe-io -i /debs/keyhold_*.deb" % flag)
    wait_until(lambda: p.root("test -e " + flag, check=False).returncode == 0, 13, 0.2, "the update knows that nothing has to wait")
    p.user("systemctl --user restart postlingd.service")
    expect(state(p, "postlingd.service") == "active", "a service of an update starts again")


@case("F21-only-once", "After the first unlock nothing is held back again: a crash, a lock, a new start of keyhold, a new login",
      needs="ui", seconds=120, breaks={"forgets": FORGETS})
def only_once(bench):
    p = bench.phone(session=False)
    prepare(p)
    p.reboot()
    all_wait(p)
    p.unlock()
    all_start(p, "after the PIN")
    p.root("systemctl kill -s KILL keyhold.service")
    p.user("systemctl --user kill -s KILL postlingd.service")
    wait_until(lambda: state(p, "postlingd.service") == "active", 5, 0.1, "the service starts again after a crash")
    p.lock()
    p.user("systemctl --user restart postlingd.service '%s'" % unit("org.example.unknown-app"))
    expect(state(p, "postlingd.service") == "active" and starts(p, "unknown") == 2, "and behind the lock screen")
    # a new login without a new start of the phone, the wallet is open; the runtime directory is a new one
    p.root("systemctl stop phone-session.service user@%d.service" % p.uid)
    p.start_session()
    expect(p.locked(), "bench: the new session is locked")
    wait_until(lambda: starts(p, "unknown") == 3 and state(p, "postlingd.service") == "active", 12, 0.1, "a new login does not wait again")


MAIL = """import dbus, dbus.mainloop.glib, dbus.service
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
name = dbus.service.BusName("org.example.Mail", bus)
dbus.service.Object(bus, "/")
GLib.MainLoop().run()
"""


@case("F21-called", "Somebody calls a service that waits, over D-Bus: it stays off, and the caller has its answer after the PIN", needs="ui", seconds=80,
      breaks={"nobody-waits": NOBODY_WAITS})
def called(bench):
    p = bench.phone(session=False)
    p.root("cat > /usr/local/bin/mail.py", stdin=MAIL)
    p.root("cat > /etc/systemd/user/postlingd.service", stdin="[Service]\nType=dbus\nBusName=org.example.Mail\nExecStart=/usr/bin/python3 /usr/local/bin/mail.py\n")
    p.root("cat > /usr/share/dbus-1/services/org.example.Mail.service",
           stdin="[D-BUS Service]\nName=org.example.Mail\nExec=/bin/false\nSystemdService=postlingd.service\n")
    p.reboot()
    job = p.start("busctl --user --timeout=100 call org.example.Mail / org.freedesktop.DBus.Peer Ping")
    time.sleep(35)
    expect(job.running and state(p, "postlingd.service") == "inactive", "the caller waits, the service does not run", (job.err, state(p, "postlingd.service")))
    p.unlock()
    wait_until(lambda: not job.running, 10, 0.1, "the caller has its answer")
    expect(job.process.returncode == 0, "and no error", job.err)


@case("F21-sigmo", "Sigmo starts by itself and the first PIN comes after 130 s: it opens its messages, without a word", needs="sigmo", seconds=220,
      breaks={"nobody-waits": NOBODY_WAITS})
def sigmo(bench):
    p = bench.unlocked_phone()
    first = p.start(START)
    wait_until(lambda: "Welcome" in p.texts(), 30, 0.5, "bench: Sigmo starts")
    time.sleep(7)
    autostart(p, "org.sigmo.Sigmo", "exec %s --background > /tmp/sigmo 2>&1" % START)
    p.reboot()
    del first
    time.sleep(130)
    p.expect_calm()
    p.unlock()
    wait_until(lambda: state(p, "org.sigmo.Sigmo") == "active", 10, 0.2, "it starts after the PIN")
    time.sleep(8)
    p.expect_calm()
    p.start(START)
    wait_until(lambda: "Welcome" in p.texts(), 15, 0.5, "its window has the databases open")


OPENED = "org.example.opened"


@case("F21-opened", "Somebody opens a program that still waits its turn: it is there at once, and only once", needs="ui", seconds=80,
      breaks={"at-once": AT_ONCE})
def opened(bench):
    p = bench.phone(session=False)
    # before it in the order: programs that take long
    for n in range(3):
        autostart(p, "org.example.a%d" % n, "timeout 3 yes > /dev/null; exec sleep 9999")
    autostart(p, OPENED, counted("opened"))
    p.root("cat > /usr/share/applications/%s.desktop" % OPENED, stdin=ENTRY % ("Opened", "/usr/local/bin/" + OPENED))
    p.reboot()
    time.sleep(2)
    p.unlock()
    begin = time.monotonic()
    p.start("kstart --application " + OPENED)
    wait_until(lambda: starts(p, "opened") > 0, 3, 0.05, "it starts at once")
    bench.note("opened after %.1f s" % (time.monotonic() - begin))
    wait_until(lambda: state(p, "keyhold-first-unlock.service") == "inactive", 20, 0.2, "the others have started")
    time.sleep(1)
    expect(starts(p, "opened") == 1, "it did not start twice", starts(p, "opened"))


BUSY = "for i in 1 2 3; do timeout 4 md5sum /dev/zero & done; exec sleep 9999"


def home_screen(p):
    """Seconds from the unlock until the home screen answers at once three times in a row, and the longest answer in 6 s."""
    p.unlock()
    begin, quick, ready, longest = time.monotonic(), 0, None, 0
    while time.monotonic() - begin < 6:
        asked = time.monotonic()
        p.call("dbus", "session", "org.kde.plasmashell", "/PlasmaShell", "org.kde.PlasmaShell", "color")
        took = time.monotonic() - asked
        quick = quick + 1 if took < 0.05 else 0
        if quick == 3 and ready is None:
            ready = time.monotonic() - begin
        if ready is not None:
            longest = max(longest, took)
        time.sleep(0.05)
    return ready or 99, longest


@case("F21-home-screen-first", "Programs that start after the PIN do not slow down the way to the home screen", needs="ui", seconds=150,
      breaks={"at-once": AT_ONCE})
def home_screen_first(bench):
    p = bench.phone(session=False)
    results = []
    for busy in (False, True):
        for n in range(6 if busy else 0):
            autostart(p, "org.example.busy%d" % n, BUSY)
        rounds = []
        for _ in range(3):
            p.reboot()
            time.sleep(4)
            rounds.append(home_screen(p))
        results.append([sorted(x)[1] for x in zip(*rounds)])
    bench.note("home screen after %.2f s (longest answer %.2f s), with six busy programs %.2f s (%.2f s)" % (*results[0], *results[1]))
    expect(results[1][0] < results[0][0] + 0.2, "the home screen is there as early", results)
    expect(results[1][1] < results[0][1] + 0.2, "and it stays quick while they start", results)
    # nothing is slowed down for good
    wait_until(lambda: state(p, "keyhold-first-unlock.service") == "inactive", 40, 0.5, "all have started")
    weight = p.user("systemctl --user show -P CPUWeight session.slice").stdout.strip()
    expect(weight in ("100", "[not set]"), "the session has its usual share of the CPU", weight)
    classes = p.root("for p in $(cat /sys/fs/cgroup/user.slice/user-*.slice/user@*.service/app.slice/app-org.example.busy*/cgroup.procs); do ionice -p $p; done").stdout
    expect("idle" not in classes, "the programs have their usual share of the disk", classes)
