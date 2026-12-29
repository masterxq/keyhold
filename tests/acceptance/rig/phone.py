# SPDX-License-Identifier: GPL-3.0-or-later
"""One test phone: a container with systemd, a system bus and a Plasma Mobile session, driven from outside."""
import json
import os
import subprocess
import threading
import time
import zlib

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMAGE = os.environ.get("KEYHOLD_ACCEPTANCE_IMAGE", "keyhold-acceptance:latest")
PREFIX = os.environ.get("KEYHOLD_ACCEPTANCE_PREFIX", "keyhold-acc-")
USER, PIN = "phone", "1234"
WIDTH, HEIGHT, SCALE = 415, 946, 2.6


class Failure(AssertionError):
    """The behaviour differs from the plan."""


class BenchError(RuntimeError):
    """The bench itself does not work; says nothing about keyhold."""


def wait_until(condition, seconds=5.0, step=0.05, what=None):
    """The first true value of the condition. With `what`, a Failure when it does not come."""
    end = time.monotonic() + seconds
    while True:
        value = condition()
        if value:
            return value
        if time.monotonic() > end:
            if what:
                raise Failure("%s: not within %g s" % (what, seconds))
            return value
        time.sleep(step)


class Job:
    """A program in the session that runs on while the test goes on."""

    def __init__(self, process):
        self.process = process
        self.started = time.monotonic()
        self.finished = None
        self.out = self.err = ""
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self):
        self.out, self.err = self.process.communicate()
        self.finished = time.monotonic()

    @property
    def running(self):
        return self.finished is None

    def result(self, seconds=10):
        self.thread.join(seconds)
        if self.running:
            return None
        lines = [x for x in self.out.splitlines() if x.startswith("{")]
        return json.loads(lines[-1]) if lines else {"result": "crash", "error": self.err[-400:], "rc": self.process.returncode}


class Phone:
    def __init__(self, name, language="en_US", output=None):
        self.name, self.language, self.output = PREFIX + name, language, output
        # A user id of its own: some limits of the kernel (inotify) count per id, also those of the user of this machine.
        self.uid = 20000 + zlib.crc32(self.name.encode()) % 40000
        self.agent = None
        self.shots = 0

    @property
    def session(self):
        return ["-u", USER, "-e", "XDG_RUNTIME_DIR=/run/user/%d" % self.uid,
                        "-e", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus" % self.uid, "-e", "HOME=/home/" + USER,
                        "-e", "LANG=C.UTF-8", "-w", "/home/" + USER]

    # ---- life of the phone
    def create(self, prepare=(), install=(), packages=False):
        """prepare: commands for what is there already when the packages come; install: commands after them."""
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)
        command = ["docker", "run", "-d", "--name", self.name, "--hostname", "phone", "--cgroupns=private",
                   "--security-opt", "writable-cgroups=true", "--security-opt", "apparmor=unconfined",
                   "--cap-add", "SYS_ADMIN", "--cap-add", "SYS_NICE", "--cap-add", "SYS_PTRACE", "--ulimit", "core=1:1", "--network", "none",
                   "--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/tmp:exec", "--shm-size", "512m",
                   "--memory", "6g", "--memory-swap", "6g", "--cpus", os.environ.get("KEYHOLD_ACCEPTANCE_CPUS", "2"),
                   "-v", HERE + ":/acceptance:ro"]
        if os.path.exists("/dev/dri/renderD128"):
            command += ["--device", "/dev/dri/renderD128"]
        packages = packages and os.environ.get("KEYHOLD_ACCEPTANCE_DEBS")
        if packages:
            command += ["-v", os.path.abspath(packages) + ":/debs:ro"]
        if os.environ.get("KEYHOLD_ACCEPTANCE_SIGMO"):
            command += ["-v", os.path.abspath(os.environ["KEYHOLD_ACCEPTANCE_SIGMO"]) + ":/sigmo:ro"]
        # with nothing to be there before the packages, an image that has them already does
        installed = os.environ.get("KEYHOLD_ACCEPTANCE_INSTALLED") if packages and not prepare else None
        r = subprocess.run(command + [installed or IMAGE], capture_output=True, text=True)
        if r.returncode:
            raise BenchError(r.stderr)
        self._system_ready()
        self.root("groupmod -g %d phone && usermod -u %d phone && chown -R phone: /home/phone" % (self.uid, self.uid))
        self.root("printf 'LANG=%s.UTF-8\\n' > /etc/default/locale" % self.language)
        for command in prepare:
            self.root(command)
        if packages and not installed:
            self.root("DEBIAN_FRONTEND=noninteractive dpkg --force-unsafe-io --auto-deconfigure -i /debs/*.deb && systemctl daemon-reload", timeout=120)
        for command in install:
            self.root(command)
        return self

    def _system_ready(self):
        if not wait_until(lambda: self.root("systemctl is-system-running", check=False).stdout.strip()
                          in ("running", "degraded"), 30, 0.1):
            raise BenchError("systemd does not come up")

    def start_session(self):
        self.root("systemctl start phone-session.service")
        self._session_ready()
        return self

    def _session_ready(self):
        if not wait_until(lambda: self.user("qdbus6 org.kde.plasmashell /Mobile", check=False).returncode == 0, 60, 0.2):
            raise BenchError("no Plasma session:\n" + self.root("journalctl -b -n 40 --no-pager").stdout)
        self.watcher = self.start("dbus-monitor --session \"interface='org.freedesktop.Notifications',member='Notify'\""
                                  " > /tmp/notifications.txt")
        self._connect()
        self.call("windows_added")

    def reboot(self, session=True):
        """Memory is gone, the disk stays."""
        self._disconnect()
        subprocess.run(["docker", "restart", "-t", "5", self.name], check=True, capture_output=True)
        self._system_ready()
        if session:
            self.start_session()

    def remove(self):
        self._disconnect()
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)

    # ---- programs
    def root(self, script, check=True, timeout=60, stdin=None):
        return self._exec([], script, check, timeout, stdin)

    def user(self, script, check=True, timeout=60, stdin=None):
        return self._exec(self.session, script, check, timeout, stdin)

    def _exec(self, options, script, check, timeout, stdin):
        r = subprocess.run(["docker", "exec", "-i", *options, self.name, "bash", "-c", script], capture_output=True,
                           text=True, timeout=timeout, input=stdin or "")
        if check and r.returncode:
            raise BenchError("%s: rc %d\n%s%s" % (script, r.returncode, r.stdout[-2000:], r.stderr[-2000:]))
        return r

    def start(self, script):
        """Starts a program with the environment of the session, like an app."""
        wrapped = ("set -a; eval \"$(systemctl --user show-environment)\"; set +a; exec " + script)
        return Job(subprocess.Popen(["docker", "exec", *self.session, self.name, "bash", "-c", wrapped],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))

    # ---- the session from inside
    def _connect(self):
        self._disconnect()
        self.agent = subprocess.Popen(["docker", "exec", "-i", *self.session, self.name, "python3", "/acceptance/rig/inside.py"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def _disconnect(self):
        if self.agent:
            self.agent.stdin.close()
            try:
                self.agent.wait(3)
            except subprocess.TimeoutExpired:
                self.agent.kill()
            self.agent = None

    def call(self, name, *args, **kw):
        self.agent.stdin.write(json.dumps({"call": name, "args": args, "kw": kw}) + "\n")
        self.agent.stdin.flush()
        line = self.agent.stdout.readline()
        if not line:
            raise BenchError("the agent in the session is gone")
        answer = json.loads(line)
        if "error" in answer:
            raise BenchError(answer["trace"])
        return answer["ok"]

    # ---- what the user sees and does
    def screen(self, app=None):
        return self.call("tree", [app] if app else None)

    def texts(self, app=None):
        return [n["text"] or n["name"] for n in self.screen(app) if n["text"] or n["name"]]

    def screenshot(self, label):
        inside = "/var/tmp/shot.png"
        self.call("screenshot", inside)
        if not self.output:
            return None
        self.shots += 1
        path = os.path.join(self.output, "%02d-%s.png" % (self.shots, label))
        with open(path, "wb") as f:
            f.write(subprocess.run(["docker", "exec", self.name, "cat", inside], capture_output=True, check=True).stdout)
        return path

    def locked(self):
        return self.call("dbus", "session", "org.freedesktop.ScreenSaver", "/ScreenSaver", "org.freedesktop.ScreenSaver",
                         "GetActive")[0]

    def lock(self):
        self.call("dbus", "session", "org.freedesktop.ScreenSaver", "/ScreenSaver", "org.freedesktop.ScreenSaver", "Lock")
        wait_until(lambda: self.locked() and self.screen("kscreenlocker_greet"), 10, what="lock screen appears")
        time.sleep(0.5)

    def open_keypad(self, letters=False):
        """letters: the keyboard with letters is fine as well."""
        def shown():
            names = [n["name"] for n in self.screen("kscreenlocker_greet")]
            return "1" in names and "0" in names or letters and self.letters()
        for _ in range(5):
            if shown():
                return
            self.call("swipe", 200, 900, 200, 300, 0.3)
            wait_until(shown, 1.5)
        raise BenchError("the keypad of the lock screen does not open")

    def enter_pin(self, pin):
        """Types on the keypad of the lock screen with a finger."""
        self.open_keypad()

        def places():
            return {n["name"]: n["rect"] for n in self.screen("kscreenlocker_greet") if n["role"] == "label" and n["name"].isdigit()}
        time.sleep(0.4)
        keys = places()
        for _ in range(20):  # until it has slid to its place
            time.sleep(0.1)
            before, keys = keys, places()
            if keys == before:
                break
        for digit in pin:
            x, y, w, h = keys[digit]
            self.call("tap", x + w / 2, y + h / 2)
            time.sleep(0.05)
        x, y, w, h = keys["9"]
        self.call("tap", x + w / 2, keys["0"][1] + h / 2)

    def unlock(self, pin=PIN):
        """Returns the seconds from the last key to the open screen."""
        self.enter_pin(pin)
        begin = time.monotonic()
        wait_until(lambda: not self.locked(), 10, 0.02, "the right PIN unlocks the screen")
        return time.monotonic() - begin

    def lock_screen_says(self, pattern, seconds=3):
        return wait_until(lambda: any(pattern.search(n["name"]) for n in self.screen("kscreenlocker_greet")), seconds, 0.05)

    @staticmethod
    def pause(seconds):
        time.sleep(seconds)

    # ---- nothing unexpected
    def notifications(self):
        """Summary and body of every notification since the session started."""
        lines = self.user("cat /tmp/notifications.txt", check=False).stdout.split("member=Notify")[1:]
        out = []
        for block in lines:
            strings = [x.split('"', 1)[1].rsplit('"', 1)[0] for x in block.splitlines() if x.strip().startswith("string ")]
            out.append({"app": strings[0], "summary": strings[2], "body": strings[3]} if len(strings) > 3 else {"raw": strings})
        return out

    def surprises(self, expected=()):
        """Windows and dialogs that came up and that the case does not expect."""
        known = ("plasmashell", "kwin_wayland", "plasma-keyboard", "org.kde.plasma.keyboard") + tuple(expected)
        out = ["window: %s: %s" % (w["program"], w["title"]) for w in self.call("windows_added")
               if w["kind"] in ("window", "dialog", "notification") and not any(k in w["program"] for k in known)]
        return out + ["notification: %s" % n for n in self.notifications()]

    def expect_calm(self, expected=()):
        found = self.surprises(expected)
        if found:
            raise Failure("unexpected on the screen: " + "; ".join(found))
