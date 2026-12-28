# SPDX-License-Identifier: GPL-3.0-or-later
"""A whole system for keyhold inside of the test container: bus, accounts, PAM, backend, and programs that call.

Nothing is replaced but logind, the hardware (simulator) and the programs around: those are copies of the Python
interpreter under other names, which makes them ordinary programs that belong to root.
"""
import json
import os
import pwd
import queue
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback

BUILD = "/build"
HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "io.github.masterxq.Keyhold1"
APPS = NAME
SETTINGS = NAME + ".Settings"
AGENTS = NAME + ".Agents"
WALLET = NAME + ".Wallet"
RUN = "/run/keyhold"
STATE = "/var/lib/keyhold"
PIN = "1111"


# what pam-auth-update makes of the profiles of the package, and two modules behind it that want the password
PAM = """auth [success=2 auth_err=die maxtries=die default=ignore] pam_keyhold.so debug
auth [success=1 default=ignore] pam_unix.so nullok try_first_pass
auth requisite pam_deny.so
auth required pam_permit.so
auth optional pam_exec.so quiet expose_authtok /usr/bin/tee -a /tmp/seen
auth optional pam_keyhold.so prepare
password [success=2 auth_err=die maxtries=die authtok_err=die default=ignore] pam_keyhold.so
password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt
password requisite pam_deny.so
password required pam_permit.so
"""


class Failure(Exception):
    pass


def check(condition, text=""):
    if not condition:
        raise Failure(text or "does not hold")


def equal(got, wanted, text=""):
    check(got == wanted, f"{text or 'got'}: {got!r}, not {wanted!r}")


def error(reply):
    return reply.get("error", "").removeprefix(NAME + ".Error.") if "error" in reply else None


def wait_for(condition, seconds=5, text="nothing happened"):
    end = time.monotonic() + seconds
    while not condition():
        check(time.monotonic() < end, text)
        time.sleep(0.02)


def install(name, entry=None, directory="/usr/bin"):
    """A program of its own that runs Python scripts."""
    path = f"{directory}/{name}"
    shutil.copy(os.path.realpath(sys.executable), path + ".new")
    os.replace(path + ".new", path)
    if entry is not None:
        write_entry(name if entry == "" else entry, path)
    return path


def write_entry(name, path, extra="", directory="/usr/share/applications"):
    os.makedirs(directory, exist_ok=True)
    with open(f"{directory}/{name}.desktop", "w") as file:
        file.write(f"[Desktop Entry]\nType=Application\nName=The {name}\nIcon={name}\nExec={path} %u\n{extra}")


def prepare_machine():
    for name, uid in (("user", 1000), ("other", 1001)):
        subprocess.run(["useradd", "-m", "-u", str(uid), name], check=True)
    install("testapp", "org.test.app")
    install("otherapp", "org.test.other")
    install("testagent")
    install("testwallet")
    install("testgreeter")
    install("testsettings")
    install("noentry")
    os.makedirs("/etc/keyhold", exist_ok=True)
    shutil.copy("/src/data/keyhold.pam", "/etc/pam.d/keyhold")
    shutil.copy("/src/data/io.github.masterxq.Keyhold1.conf", "/usr/share/dbus-1/system.d/")
    # the bus of a real system lets only logind have that name
    with open("/usr/share/dbus-1/system.d/test-logind.conf", "w") as file:
        file.write('<busconfig><policy user="root"><allow own="org.freedesktop.login1"/></policy>'
                   '<policy context="default"><allow send_destination="org.freedesktop.login1"/></policy></busconfig>')
    with open("/etc/pam.d/login-test", "w") as file:
        module = f"{BUILD}/pam_keyhold.so"
        file.write(PAM.replace("pam_keyhold.so", module))
    # what a half done update leaves behind
    for name, module in (("login-missing", "/nowhere/pam_keyhold.so"), ("login-broken", "/tmp/pam_keyhold.so")):
        with open(f"/etc/pam.d/{name}", "w") as file:
            file.write(PAM.replace("pam_keyhold.so", module))
    with open("/tmp/pam_keyhold.so", "w") as file:
        file.write("not a module")
    os.makedirs("/run/dbus", exist_ok=True)
    subprocess.run(["dbus-uuidgen", "--ensure"], check=True)
    subprocess.Popen(["dbus-daemon", "--system", "--nofork", "--nopidfile"])
    wait_for(lambda: os.path.exists("/run/dbus/system_bus_socket"))


class Process:
    """client.py run by some program as some user."""

    def __init__(self, program, uid=1000, prefix=()):
        account = pwd.getpwuid(uid)
        command = [*prefix, program, f"{HERE}/client.py"]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, user=uid,
                                        group=uid, extra_groups=[], env={"HOME": account.pw_dir, "PATH": "/usr/bin:/bin"},
                                        cwd="/")
        self.uid = uid
        self.replies = {}
        self.signals = []
        self.events = queue.Queue()
        self.number = 0
        self.changed = threading.Condition()
        self.name = None
        threading.Thread(target=self.read, daemon=True).start()
        wait_for(lambda: self.name, 10, "the client does not start")

    def read(self):
        for line in self.process.stdout:
            message = json.loads(line)
            with self.changed:
                if "id" in message:
                    self.replies[message["id"]] = message
                elif "signal" in message:
                    self.signals.append(message["signal"][1])
                elif "agent" in message:
                    self.events.put(message["agent"])
                elif "name" in message:
                    self.name = message["name"]
                self.changed.notify_all()

    def send(self, **message):
        self.number += 1
        self.process.stdin.write(json.dumps({"id": self.number, **message}) + "\n")
        self.process.stdin.flush()
        return self.number

    def done(self, number):
        return number in self.replies

    def wait(self, number, seconds=20):
        with self.changed:
            check(self.changed.wait_for(lambda: number in self.replies, seconds), "no answer")
            return self.replies.pop(number)

    def begin(self, interface, method, signature="()", *arguments):
        return self.send(call=[interface, method, signature, list(arguments)])

    def call(self, interface, method, signature="()", *arguments):
        return self.wait(self.begin(interface, method, signature, *arguments))

    # applications
    def begin_key(self, method, name="vault", reason="Open the vault", **options):
        return self.begin(APPS, method, "(ssa{sv})", name, reason, {k.replace("_", "-"): v for k, v in options.items()})

    def begin_delete(self, name="vault"):
        return self.begin(APPS, "DeleteKey", "(sa{sv})", name, {})

    def key(self, number):
        reply = self.wait(number)
        check("result" in reply, f"refused: {reply}")
        return reply["result"][0]["secret"]

    # settings
    def setting(self, method, *secrets):
        return self.call(SETTINGS, method, "(" + "h" * len(secrets) + ")", *[{"secret": s} for s in secrets])

    def status(self):
        return self.call(SETTINGS, "GetStatus")["result"][0]

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()


class Agent(Process):
    """The prompt: shows nothing, remembers everything."""

    def __init__(self, uid=1000, program="/usr/bin/testagent"):
        super().__init__(program, uid)
        self.prompt = None
        equal(error(self.call(AGENTS, "RegisterAgent", "(o)", "/agent")), None, "RegisterAgent")

    def next(self, wanted, seconds=10):
        try:
            method, arguments = self.events.get(timeout=seconds)
        except queue.Empty:
            raise Failure(f"no {wanted}") from None
        equal(method, wanted, f"event {arguments}")
        return arguments

    def shown(self):
        self.prompt, details = self.next("Begin")
        return details

    def state(self, wanted):
        prompt, state, details = self.next("Update")
        equal((prompt, state), (self.prompt, wanted), "state")
        return details

    def ended(self, wanted):
        equal(self.next("End"), [self.prompt, wanted], "end")

    def quiet(self, seconds=0.3):
        time.sleep(seconds)
        check(self.events.empty(), f"unexpected: {list(self.events.queue)}")

    def pin(self, pin, via="pipe"):
        self.wait(self.begin(AGENTS, "SubmitPin", "(sh)", self.prompt, {"secret": pin, "via": via}))

    def approve(self, pin=PIN):
        """The usual way: prompt, PIN, gone."""
        details = self.shown()
        self.pin(pin)
        self.state("checking")
        self.ended("ok")
        return details

    def cancel(self):
        self.call(AGENTS, "CancelPrompt", "(s)", self.prompt)


class System:
    """keyhold and what is around it, started fresh for every test."""

    def __init__(self, backend="simulator", environment=None):
        self.log = open("/tmp/log", "w+")
        self.code = None
        open("/tmp/seen", "w").close()
        os.chmod("/tmp/seen", 0o666)
        for directory in (RUN, STATE, "/tmp/backend"):
            shutil.rmtree(directory, ignore_errors=True)
        os.makedirs(RUN + "/backend", mode=0o755)
        os.chmod(RUN, 0o755)
        os.chmod(RUN + "/backend", 0o700)
        os.makedirs(STATE)
        os.chmod(STATE, 0o711)
        os.makedirs("/tmp/backend")
        subprocess.run(["chpasswd"], input=f"user:{PIN}\nother:2222\n", text=True, check=True)
        with open("/etc/keyhold/keyhold.conf", "w") as file:
            file.write(f"Backend={backend}\nAgents=/usr/bin/testagent\nWallets=/usr/bin/testwallet\n"
                       "Unlockers=/usr/bin/testgreeter\nSetups=/usr/bin/testsettings\n"
                       "LoginStack=/etc/pam.d/login-test\n")
        self.environment = {"PATH": "/usr/bin:/bin", "KEYHOLD_CRASH_FILE": "/run/keyhold/crash-at",
                            # for builds with a sanitizer; leaks cannot be looked for in a process nobody may trace
                            "ASAN_OPTIONS": "detect_leaks=0", **(environment or {})}
        self.processes = []
        self.clients = []
        self.daemon = None
        self.simulator = self.start("keyhold-simulator", f"{RUN}/backend/simulator.sock", "/tmp/backend", f"{RUN}/control")
        self.start("keyhold-software", f"{RUN}/backend/software.sock", "/tmp/backend")
        self.start("keyhold-account", "--listen", f"{RUN}/account.sock")
        self.logind = subprocess.Popen([sys.executable, f"{HERE}/logind.py"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       text=True)
        self.logind.stdout.readline()
        self.processes.append(self.logind)
        for path in ("backend/simulator.sock", "backend/software.sock", "account.sock", "control"):
            wait_for(lambda path=path: os.path.exists(f"{RUN}/{path}"))
        self.start_daemon()

    def start(self, program, *arguments, **options):
        process = subprocess.Popen([f"{BUILD}/{program}", *arguments], env=self.environment, stdout=self.log,
                                   stderr=self.log, **options)
        self.processes.append(process)
        return process

    def start_daemon(self):
        if os.path.exists(f"{RUN}/unlock.sock"):
            os.unlink(f"{RUN}/unlock.sock")
        self.daemon = self.start("keyholdd")
        self.wait_name(True)

    def wait_name(self, owned):
        def has():
            reply = subprocess.run(["dbus-send", "--system", "--print-reply", "--dest=org.freedesktop.DBus", "/",
                                    "org.freedesktop.DBus.NameHasOwner", f"string:{NAME}"], capture_output=True, text=True)
            return ("true" in reply.stdout) == owned
        wait_for(has, 10, "keyholdd does not start")

    def stop_daemon(self, signal=9):
        self.daemon.send_signal(signal)
        self.daemon.wait(10)
        self.wait_name(False)

    def restart(self):
        self.stop_daemon()
        self.start_daemon()

    def crash_at(self, point):
        with open(f"{RUN}/crash-at", "w") as file:
            file.write(point)

    def control(self, line):
        with socket.socket(socket.AF_UNIX) as connection:
            connection.connect(f"{RUN}/control")
            connection.send(line.encode())
            return connection.recv(512).decode().strip()

    def finger(self, what):
        wait_for(lambda: self.control(f"finger {what}") == "ok", 5, "the sensor is not waiting")

    def lock(self, locked=True, uid=1000):
        self.logind.stdin.write(f"{uid} {'lock' if locked else 'unlock'}\n")
        self.logind.stdin.flush()

    def client(self, program="/usr/bin/testapp", uid=1000, prefix=()):
        client = Process(program, uid, prefix)
        self.clients.append(client)
        return client

    def agent(self, uid=1000):
        agent = Agent(uid)
        self.clients.append(agent)
        return agent

    def wallet(self, uid=1000):
        return self.client("/usr/bin/testwallet", uid)

    def pam(self, answers, *arguments, service="login-test", uid=1000, program="/usr/bin/testgreeter", user="user"):
        result = subprocess.run([program, f"{HERE}/pam.py", service, user, *arguments], input=answers, text=True,
                                capture_output=True, user=uid, group=uid, extra_groups=[], cwd="/",
                                env={"PATH": "/usr/bin:/bin"}, check=True)
        return json.loads(result.stdout)

    def login(self, pin=PIN, uid=1000, program="/usr/bin/testgreeter", user="user"):
        """The lock screen: PAM, as the user. Returns the result of PAM and the seconds it took."""
        result = self.pam(pin, uid=uid, program=program, user=user)
        return result["result"], result["seconds"]

    def set_up(self, pin=PIN, uid=1000):
        """Shows the code, as the page in the settings does; returns it."""
        settings = self.client("/usr/bin/noentry", uid)
        reply = settings.setting("BeginRecovery", pin)
        equal(error(reply), None, "BeginRecovery")
        equal(error(settings.setting("ConfirmRecovery", reply["result"][0]["secret"])), None, "ConfirmRecovery")
        settings.close()
        self.code = reply["result"][0]["secret"]
        return self.code

    def unlock(self, pin=PIN, agent=None):
        """A login of an account that is set up, until keyhold is through with it."""
        if not self.code:
            self.set_up(pin)
        equal(self.login(pin)[0], 0, "PAM")
        client = agent or self.client("/usr/bin/noentry")
        wait_for(lambda: client.status()["unlocked"], 10, "not unlocked")

    def logs(self):
        self.log.flush()
        with open("/tmp/log") as file:
            return file.read()

    def close(self):
        for client in self.clients:
            client.close()
        for process in self.processes:
            if process.poll() is None:
                process.kill()
            process.wait()
        self.log.close()


def main(tests, arguments):
    """Runs the test functions; the names on the command line, or all."""
    prepare_machine()
    failed = []
    chosen = [test for test in tests if not arguments or test.__name__ in arguments]
    for test in chosen:
        system = None
        begin = time.monotonic()
        try:
            system = System()
            test(system)
            result = "ok    "
        except Exception as problem:  # noqa: BLE001
            result = "FAILED"
            failed.append(test.__name__)
            if isinstance(problem, Failure):
                line = traceback.extract_tb(problem.__traceback__)
                where = [f"{os.path.basename(f.filename)}:{f.lineno}" for f in line if "main" != f.name]
                print(f"  {' '.join(where)}: {problem}")
            else:
                traceback.print_exc()
            if system:
                print("  " + system.logs().replace("\n", "\n  "))
        finally:
            if system:
                system.close()
        print(f"{result} {test.__name__} {time.monotonic() - begin:.1f} s", flush=True)
    print(f"{len(chosen)} tests, {len(failed)} failed")
    sys.exit(1 if failed or not chosen else 0)
