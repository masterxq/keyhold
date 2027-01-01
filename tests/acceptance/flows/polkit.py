# SPDX-License-Identifier: GPL-3.0-or-later
"""Questions of polkit: the prompt of keyhold in the place of the password dialog of the desktop."""
import re
import time

from case import case, expect, wait_until
from phone import PIN

ACTION = "org.freedesktop.timedate1.set-time"
ENROLL = "net.reactivated.fprint.device.enroll"
# A sensor for PAM: a file says when the finger is there. It asks for the finger as pam_fprintd does.
SENSOR = r"""cat > /usr/local/bin/finger-standin <<'X'
#!/bin/sh
echo "Place your finger on the reader"
until [ -e /run/finger-is-there ]; do sleep 0.1; done
X
chmod 755 /usr/local/bin/finger-standin
printf 'auth required pam_exec.so stdout quiet /usr/local/bin/finger-standin\naccount required pam_permit.so\n' > /etc/pam.d/kde-fingerprint
mkdir -p /usr/share/polkit-1/actions
cat > /usr/share/polkit-1/actions/net.reactivated.fprint.test.policy <<'X'
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN" "http://www.freedesktop.org/software/polkit/policyconfig-1.dtd">
<policyconfig><action id="net.reactivated.fprint.device.enroll"><message>Authentication is required to enroll fingerprints.</message>
<defaults><allow_any>auth_self_keep</allow_any><allow_inactive>auth_self_keep</allow_inactive><allow_active>auth_self_keep</allow_active></defaults></action></policyconfig>
X
systemctl restart keyhold-finger.socket polkit"""


def question(p):
    """The prompt for a question of polkit, None if it is not there."""
    for frame in p.frames():
        if any(re.fullmatch("Details", n["name"]) for n in frame) \
                and any("button" in n["role"] and p.words("cancel").search(n["name"]) for n in frame):
            return frame
    return None


def phone(bench, sensor=True):
    p = bench.unlocked_phone()
    if sensor:
        p.root(SENSOR)

    p.prompt = lambda: question(p)
    # the shell notices that polkit is there again
    time.sleep(1)
    return p


def ask(p, action=ACTION):
    """A program of the session asks polkit; 0: it may, 3: the user said no."""
    return p.start("systemd-run --user --quiet --wait --collect --pipe sh -c 'pkcheck --action-id %s --process $$$$ --allow-user-interaction; echo code=$$?'" % action)


def code(job, seconds=8):
    wait_until(lambda: not job.running, seconds, 0.05, "polkit answers")
    return int(re.search(r"code=(\d+)", output(job)).group(1))


def output(job):
    job.thread.join(2)
    return job.out + job.err


def gone(p):
    wait_until(lambda: not p.prompt(), 2, 0.05, "the prompt disappears")


def helpers(p):
    return p.root("systemctl list-units --no-legend --plain 'keyhold-finger@*' 'polkit-agent-helper@*'").stdout.strip()


@case("P1-finger", "A question of polkit: one touch is enough, in words for the user", (), ["de_DE", "en_US"], needs="ui")
def finger(bench):
    p = phone(bench)
    job = ask(p)
    p.wait_prompt()
    expect(p.prompt_says(p.words("finger-or-pin")), "the prompt says that a finger is enough")
    expect(p.prompt_says(re.compile("Change date and time|Datum und Uhrzeit ändern")), "and what for")
    expect(not p.prompt_says(re.compile("timedate1|assword|asswort"), 0), "nothing technical at first")
    p.screenshot("P1")
    p.tap_button(re.compile("^Details$"), p.prompt())
    expect(p.prompt_says(ACTION), "the details have the action")
    time.sleep(0.5)
    p.screenshot("P1-details")
    expect(job.running, "nothing is allowed without the finger")
    p.root("touch /run/finger-is-there")
    expect(code(job) == 0, "the finger allows it")
    gone(p)
    wait_until(lambda: not helpers(p), 3, 0.1, "no helper is left behind")


@case("P1-pin", "The PIN does the same while the finger is awaited; a wrong one does not", needs="ui")
def pin(bench):
    p = phone(bench)
    job = ask(p)
    p.prompt_pin("0000")
    expect(p.prompt_says(p.words("wrong"), 5), "a wrong PIN is not accepted")
    expect(job.running, "nothing is allowed for a wrong PIN")
    p.screenshot("P1-wrong")
    p.prompt_pin(PIN)
    expect(code(job) == 0, "the PIN allows it")
    gone(p)
    wait_until(lambda: not helpers(p), 3, 0.1, "the sensor is free again")


@case("P2-cancel", "Cancel, and the lock of the screen, refuse it and free the sensor; the next question comes again", needs="ui")
def cancel(bench):
    p = phone(bench)
    job = ask(p)
    p.wait_prompt()
    time.sleep(0.6)  # until it has slid to its place
    p.tap_button(p.words("cancel"), p.prompt())
    expect(code(job) == 3, "cancelled is not allowed", output(job))
    gone(p)
    wait_until(lambda: not helpers(p), 3, 0.1, "the sensor is free after Cancel")
    job = ask(p)
    p.wait_prompt()
    p.lock()
    expect(code(job) != 0, "the lock refuses it")
    wait_until(lambda: not helpers(p), 3, 0.1, "the sensor is free for the lock screen")
    expect(code(ask(p)) != 0, "while it is locked nobody is asked")


@case("P3-enroll", "A new fingerprint needs the PIN: a finger is not asked for", needs="ui")
def enroll(bench):
    p = phone(bench)
    p.root("touch /run/finger-is-there")
    job = ask(p, ENROLL)
    p.wait_prompt()
    time.sleep(1.5)
    expect(job.running and "keyhold-finger" not in helpers(p), "the finger is not asked", helpers(p))
    p.screenshot("P3")
    p.prompt_pin(PIN)
    expect(code(job) == 0, "the PIN allows it")


@case("P4-lockout", "Too many wrong PINs: the prompt says how long to wait", needs="ui", seconds=90)
def lockout(bench):
    p = phone(bench, sensor=False)
    ask(p)
    for _ in range(5):
        p.prompt_pin("0000")
        time.sleep(0.5)
        wait_until(lambda: "polkit-agent-helper@" not in helpers(p), 10, 0.1, "the PIN is checked")  # digits typed before that are lost
        time.sleep(0.7)
        if p.prompt_says(p.words("seconds"), 0.5):
            break
    expect(p.prompt_says(p.words("seconds"), 3), "the prompt shows the waiting time")
    p.screenshot("P4")


@case("P5-two", "Two questions come one after the other; the end of polkit or of the shell leaves none behind", needs="ui", seconds=90)
def two(bench):
    p = phone(bench)
    first, second = ask(p), ask(p, ENROLL)
    p.prompt_pin(PIN)
    wait_until(lambda: not first.running or not second.running, 8, 0.05, "the first one is answered")
    p.prompt_pin(PIN)
    expect(code(first) == 0 and code(second) == 0, "both are allowed")
    ask(p)
    p.wait_prompt()
    p.root("systemctl restart polkit")
    gone(p)
    time.sleep(1.5)
    job = ask(p)
    p.wait_prompt(8)
    p.user("systemctl --user restart plasma-plasmashell")
    expect(code(job) != 0, "without the shell it is refused")
    wait_until(lambda: not helpers(p), 3, 0.1, "the sensor is free")
    time.sleep(6)
    job = ask(p)
    p.prompt_pin(PIN)
    expect(code(job) == 0, "the new shell asks again")


@case("P6-program", "The rules of polkit learn which program asks, others learn nothing", needs="ui")
def program(bench):
    p = phone(bench, sensor=False)
    pid = p.user("systemctl --user show -p MainPID --value plasma-plasmashell").stdout.strip()
    run = "/usr/libexec/keyhold/keyhold-program "
    expect(p.root("runuser -u polkitd -- %s%s" % (run, pid)).stdout == "/usr/bin/plasmashell", "the program of the shell")
    expect(p.user(run + pid, check=False).stdout == "", "nothing for a user")
    p.user("cp /usr/bin/sleep ~/plasmashell; systemd-run --user --unit fake ~/plasmashell 60")
    fake = p.user("systemctl --user show -p MainPID --value fake").stdout.strip()
    expect(p.root("runuser -u polkitd -- %s%s" % (run, fake)).stdout == "", "a program of the user is none")
    expect(p.root("runuser -u polkitd -- %s99999999" % run).stdout == "", "nor is one that does not exist")
