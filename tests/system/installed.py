# SPDX-License-Identifier: GPL-3.0-or-later
"""The installed package under systemd; see package.sh."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

from harness import APPS, HERE, PIN, WALLET, Agent, Process, check, equal, error, install, wait_for


def run(*command, **options):
    return subprocess.run(command, capture_output=True, text=True, check=options.pop("check", True), **options)


def login(pin, program="/usr/bin/testgreeter", user=1000):
    """With the stack of the system, as sudo and the lock screen have it."""
    result = json.loads(run(program, f"{HERE}/pam.py", "login-test", "user", input=pin, user=user, group=user, extra_groups=[],
                            cwd="/", env={"PATH": "/usr/bin:/bin"}).stdout)
    equal(len(result["questions"]), 1, "questions")
    return result["result"]


def keyholdctl(*arguments, **options):
    result = run("keyholdctl", *arguments, user=1000, group=1000, extra_groups=[], cwd="/", check=False, **options)
    equal(result.returncode, 0, result.stderr)
    return result.stdout


def main_pid():
    """Never the 0 systemd says between two starts: kill -9 0 would end this test."""
    pids = ["0"]

    def running():
        pids.append(run("systemctl", "show", "-P", "MainPID", "keyhold.service").stdout.strip())
        return pids[-1] != "0"
    wait_for(running, 10, "keyhold.service does not run")
    return pids[-1]


def shadow():
    with open("/etc/shadow") as file:
        return next(line.split(":")[1] for line in file if line.startswith("user:"))


run("useradd", "-m", "-u", "1000", "user")
run("chpasswd", input=f"user:{PIN}\n")
install("testapp", "org.test.app")
for name in ("testagent", "testwallet", "testgreeter", "noentry"):
    install(name)
with open("/etc/pam.d/login-test", "w") as file:
    file.write("@include common-auth\n@include common-password\n")
with open("/etc/pam.d/common-auth") as file:
    lines = [line.split() for line in file if line.strip() and line[0] != "#"]
order = [next(word for word in line if word.startswith("pam_")) + (" prepare" if "prepare" in line else "") for line in lines]
equal(order, ["pam_keyhold.so", "pam_unix.so", "pam_deny.so", "pam_permit.so", "pam_exec.so", "pam_keyhold.so prepare"])
print("ok     pam-auth-update")

# a kwallet that knows nothing of keyhold would leave the wallet without a password
with tempfile.TemporaryDirectory() as folder:
    for version, fits in (("6.32.0-1", False), ("6.32.0-1+pd1", True)):
        os.makedirs(f"{folder}/{version}/DEBIAN")
        with open(f"{folder}/{version}/DEBIAN/control", "w") as file:
            file.write(f"Package: kwallet6\nVersion: {version}\nArchitecture: all\nMaintainer: test\nDescription: test\n")
        run("dpkg-deb", "--build", f"{folder}/{version}", f"{folder}/{version}.deb")
        equal(run("dpkg", "-i", f"{folder}/{version}.deb", check=False).returncode == 0, fits, f"kwallet6 {version}")
        run("dpkg", "--purge", "kwallet6")
print("ok     needs the right kwallet")

# which programs wait: the lists of the package, a device and an administrator
with tempfile.TemporaryDirectory() as folder:
    def write(path, text=""):
        path = os.path.join(folder, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as file:
            file.write(text)

    def held():
        shutil.rmtree(f"{folder}/out", ignore_errors=True)
        run("/usr/lib/systemd/user-generators/keyhold-autostart-generator", f"{folder}/out", "/nonexistent", "/nonexistent",
            env={"HOME": f"{folder}/home", "XDG_CONFIG_DIRS": f"{folder}/xdg", "KEYHOLD_ACCOUNTS": f"{folder}/accounts",
                 "KEYHOLD_AUTOSTART": f"{folder}/etc:{folder}/usr:/usr/lib/keyhold/autostart.d"})
        check(os.path.islink(f"{folder}/out/graphical-session.target.wants/keyhold-first-unlock.service"), "the service that starts them")
        return sorted(name[:-2] for name in os.listdir(f"{folder}/out") if name.endswith(".d") and name != "keyhold-first-unlock.service.d")

    for name in ("xdg/autostart/org.kde.modem.daemon", "xdg/autostart/org.test.a-b_c", "xdg/autostart/org.test.phone", "home/.config/autostart/own app"):
        write(name + ".desktop")
    equal(held(), [], "an account that is not set up")
    write("accounts/%d" % os.getuid())
    services = ["contactstore-session.service", "kunifiedpush-distributor.service", "postlingd.service"]
    others = ["app-org.test.a\\x2db_c@autostart.service", "app-own\\x20app@autostart.service"]
    equal(held(), sorted(others + ["app-org.test.phone@autostart.service"] + services), "the list of the package")
    write("usr/50-device.conf", "# telephone\nStart=org.test.phone other\nWait=mail.service ../bad.service\n")
    equal(held(), sorted(others + ["mail.service"] + services), "a device adds to it")
    write("etc/50-device.conf", "Wait=chat.service\n")
    equal(held(), sorted(others + ["app-org.test.phone@autostart.service", "chat.service"] + services), "an administrator replaces a file")
    write("etc/10-default.conf", "")
    equal(len(held()), 5, "also the one of the package")
print("ok     programs that wait for the first unlock")
os.makedirs("/etc/keyhold", exist_ok=True)
with open("/etc/keyhold/keyhold.conf", "w") as file:
    file.write("Agents=/usr/bin/testagent\nWallets=/usr/bin/testwallet\nUnlockers=/usr/bin/testgreeter\n")
run("systemctl", "daemon-reload")
run("systemctl", "restart", "keyhold.service")

equal(oct(os.stat("/run/keyhold/backend").st_mode & 0o777), "0o700")
wallet = Process("/usr/bin/testwallet")
number = wallet.begin(WALLET, "GetPassword")
password = wallet.key(number)
equal((login(PIN), login("9999")), (0, 7))
equal(run("systemctl", "is-active", "keyhold-android-tee.socket", "keyhold-android-tee.service", check=False).stdout.split(),
      ["inactive", "inactive"], "nobody asked for this backend")
wallet.close()

# removed before the set-up: the wallet has a password that nobody knows
result = run("apt-get", "remove", "-y", "keyhold")
said = result.stderr + result.stdout
check('wallet of the account "user"' in said and "stops working" not in said, said)
check(os.path.exists("/var/lib/keyhold/1000.json"))
# and installed on a system whose administrator changed the PAM files
with open("/etc/pam.d/common-auth") as file:
    changed = file.read().replace("auth\t", "auth\toptional\tpam_exec.so quiet /bin/true\nauth\t", 1)
with open("/etc/pam.d/common-auth", "w") as file:
    file.write(changed)
result = run("sh", "-c", "dpkg -i /out/keyhold_*.deb")
check("pam-auth-update --force" in result.stderr + result.stdout, result.stderr)
old = shadow()
result = run("keyholdctl", "set-up", input=f"{PIN}\n\n", user=1000, group=1000, extra_groups=[], cwd="/", check=False)
check(result.returncode != 0 and "Nothing was changed" in result.stderr, result.stderr + result.stdout)
equal((login(PIN), login("9999"), shadow()), (0, 7, old))
run("pam-auth-update", "--force", "--package")
wallet = Process("/usr/bin/testwallet")
number = wallet.begin(WALLET, "GetPassword")
equal(wallet.key(number), password)
print("ok     removed before the set-up, installed with other PAM files")

run("cp", "-p", "/etc/shadow", "/var/backups/shadow.bak")
output = keyholdctl("set-up", input=f"{PIN}\n\n")
code = next(line.strip() for line in output.splitlines() if line.startswith("    "))
check(shadow() != old and shadow().startswith("$y$"))
with open("/var/backups/shadow.bak") as file:
    check(old not in file.read(), "the PIN stays in the backup")
equal((login(PIN), login("9999"), login(code), login(PIN, sys.executable, 0)), (0, 7, 0, 0))
run("systemctl", "stop", "keyhold.service")
run("systemctl", "reset-failed", "keyhold.service", check=False)
run("sh", "-c", "systemctl clean --what=fdstore keyhold.service || true")
wallet.close()
wallet = Process("/usr/bin/testwallet")
number = wallet.begin(WALLET, "GetPassword")
time.sleep(0.5)
check(not wallet.done(number))
equal(login(PIN), 0)
equal(wallet.key(number), password)
print("ok     set-up and first unlock")

agent, app = Agent(), Process("/usr/bin/testapp")
number = app.begin_key("CreateKey")
agent.approve()
key = app.key(number)
install("copy", None, "/home/user")
equal(error((lambda p: p.wait(p.begin_key("GetKey")))(Process("/home/user/copy"))), "Denied")
equal(app.call(APPS, "GetCapabilities")["result"][0]["pin"], "software")
print("ok     application key")

pid = run("systemctl", "show", "-P", "MainPID", "keyhold.service").stdout.strip()
for action in (["systemctl", "restart", "keyhold.service"], ["kill", "-9"]):
    if action[0] == "kill":
        action.append(main_pid())
    run(*action)

    def back():
        reply = wallet.wait(wallet.begin(WALLET, "GetPassword"), 10)
        return "result" in reply and reply["result"][0]["secret"] == password
    wait_for(back, 10, f"the open wallet did not survive {action}")
print("ok     restart and crash with an open wallet")

# a PIN typed while keyholdd is down waits in the socket
run("systemctl", "stop", "keyhold.service")
equal(login(PIN), 0)
wait_for(lambda: run("systemctl", "is-active", "keyhold.service", check=False).stdout.strip() == "active", 10,
         "the socket does not start keyholdd")
number = wallet.begin(WALLET, "GetPassword")
equal(wallet.key(number), password)
print("ok     started by the unlock socket")

keyholdctl("change-pin", input=f"{PIN}\n2222\n2222\n")
equal((login(PIN), login("2222")), (7, 0))
equal(oct(os.stat("/etc/shadow").st_mode & 0o777), "0o640")
agent.close()
agent = Agent()
number = app.begin_key("GetKey")
agent.approve("2222")
equal(app.key(number), key)
print("ok     change of the PIN")

for unit in ("keyhold.service", "keyhold-software.service", "keyhold-account@.service"):
    score = run("systemd-analyze", "security", "--no-pager", unit, check=False).stdout.strip().splitlines()[-1]
    print("      ", score.encode("ascii", "ignore").decode().strip())
log = run("journalctl", "-b", "--no-pager", "-o", "cat", "-u", "keyhold*").stdout
for secret in (password, "2222\n", PIN + "\n", code):
    check(secret not in log, "a secret is in the journal")
failed = run("systemctl", "--failed", "--no-legend", "--plain").stdout
check("keyhold" not in failed, failed)
trouble = [line for line in log.splitlines() if "ermission" in line or "denied" in line or "Cannot" in line or "cannot" in line]
check(not trouble, "\n".join(trouble))
# a crash with a login on its way
for _ in range(3):
    victim = main_pid()
    process = subprocess.Popen(["sh", "-c", f"sleep 0.05; kill -9 {victim}"])
    equal(login("2222"), 0)
    process.wait()
print("ok     login during a crash")

# a device whose backend lacks its files: "Try Again" starts the one unit that gets them, and tells how it went
FILES = "/run/test-files"
settings = Process(install("plasma-settings"), 1000)


def unit(command):
    with open("/run/systemd/system/test-files.service", "w") as file:
        file.write(f"[Service]\nType=oneshot\nExecStart={command}\n")
    run("systemctl", "daemon-reload")


os.makedirs("/etc/keyhold/conf.d", exist_ok=True)
with open("/etc/keyhold/conf.d/50-test.conf", "w") as file:
    file.write(f"Backend=software\nBackendFiles={FILES}\nBackendUnit=test-files.service\n")
run("systemctl", "restart", "keyhold.service")
equal(settings.setting("TryBackend")["result"], [False], "there is no such unit")
unit("/bin/false")
equal(settings.setting("TryBackend")["result"], [False], "it finds nothing")
unit(f"/bin/sh -c 'sleep 1; touch {FILES}'")
equal(settings.setting("TryBackend")["result"], [True], "it gets them")
begin = time.monotonic()
equal(settings.setting("TryBackend")["result"], [True])
check(time.monotonic() - begin < 1, "it is not started while the files are there")
settings.close()
os.unlink("/etc/keyhold/conf.d/50-test.conf")
os.unlink(FILES)
run("systemctl", "restart", "keyhold.service")
equal(login("2222"), 0)
print("ok     files fetched by a unit")

# another process of the update: the module is gone, its lines are not
module = run("sh", "-c", "ls /usr/lib/*/security/pam_keyhold.so").stdout.strip()
os.rename(module, module + ".away")
equal((login("2222"), login(code)), (7, 0))
os.rename(module + ".away", module)
equal(login("2222"), 0)
print("ok     module missing")

result = run("apt-get", "purge", "-y", "keyhold")
check('PIN of the account "user" stops working' in result.stderr + result.stdout, result.stderr)
with open("/etc/pam.d/common-auth") as file:
    check("keyhold" not in file.read())
equal((login("2222"), login(code)), (7, 0))
check(os.path.exists("/var/lib/keyhold/1000.json"), "purging does not throw away keys")
print("ok     removal: only the code logs in")
# the package of a device that wants the other backend
android = ["keyhold-android-tee.socket", "keyhold-android-tee.service"]
def states():
    return run("systemctl", "is-active", *android, check=False).stdout.split()
os.makedirs("/run/systemd/system/keyhold.service.d")
with open("/run/systemd/system/keyhold.service.d/device.conf", "w") as file:
    file.write(f"[Unit]\nWants={' '.join(android)}\nAfter={android[0]}\n")
run("sh", "-c", "dpkg -i /out/keyhold_*.deb")
equal((login("2222"), login(code)), (0, 0))
print("ok     installed again")
equal(states(), ["active", "active"], "the backend of the device")
before = run("systemctl", "show", "-P", "MainPID", android[1]).stdout
run("sh", "-c", "dpkg -i /out/keyhold_*.deb")
equal(states(), ["active", "active"], "after an update")
check(before != run("systemctl", "show", "-P", "MainPID", android[1]).stdout, "the backend is the old one after an update")
run("apt-get", "remove", "-y", "keyhold")
equal(states(), ["inactive", "inactive"], "after the removal")
print("ok     backend of a device")
run("passwd", "user", input="ordinary-1\nordinary-1\n")
equal((login("ordinary-1"), login(code)), (0, 7))
print("ok     removed, with an ordinary password")
