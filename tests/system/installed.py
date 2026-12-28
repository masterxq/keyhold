# SPDX-License-Identifier: GPL-3.0-or-later
"""The installed package under systemd; see package.sh."""
import os
import subprocess
import sys
import time

import harness
from harness import APPS, HERE, PIN, WALLET, Agent, Process, check, equal, error, install, wait_for, write_entry


def run(*command, **options):
    return subprocess.run(command, capture_output=True, text=True, check=options.pop("check", True), **options)


def login(pin, program="/usr/bin/testgreeter"):
    return int(run(program, f"{HERE}/pam.py", "login-test", "user", input=pin, user=1000, group=1000, extra_groups=[],
                   cwd="/", env={"PATH": "/usr/bin:/bin"}).stdout.split()[0])


run("useradd", "-m", "-u", "1000", "user")
run("chpasswd", input=f"user:{PIN}\n")
install("testapp", "org.test.app")
for name in ("testagent", "testwallet", "testgreeter", "noentry"):
    install(name)
module = run("sh", "-c", "ls /usr/lib/*/security/pam_keyhold.so").stdout.strip()
with open("/etc/pam.d/login-test", "w") as file:
    file.write("auth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\n"
               f"auth optional {os.path.basename(module)}\nauth required pam_permit.so\n")
os.makedirs("/etc/keyhold", exist_ok=True)
with open("/etc/keyhold/keyhold.conf", "w") as file:
    file.write("Agents=/usr/bin/testagent\nWallets=/usr/bin/testwallet\nUnlockers=/usr/bin/testgreeter\n")
run("systemctl", "daemon-reload")
run("systemctl", "restart", "keyhold.service")

equal(oct(os.stat("/run/keyhold/backend").st_mode & 0o777), "0o700")
wallet = Process("/usr/bin/testwallet")
number = wallet.begin(WALLET, "GetPassword")
time.sleep(0.5)
check(not wallet.done(number))
equal(login(PIN), 0)
password = wallet.key(number)
print("ok     first unlock")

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
        action.append(run("systemctl", "show", "-P", "MainPID", "keyhold.service").stdout.strip())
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

result = run("keyholdctl", "change-pin", input=f"{PIN}\n2222\n2222\n", user=1000, group=1000, extra_groups=[], cwd="/", check=False)
equal(result.returncode, 0, result.stderr)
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
for secret in (password, "2222\n", PIN + "\n"):
    check(secret not in log, "a secret is in the journal")
failed = run("systemctl", "--failed", "--no-legend", "--plain").stdout
check("keyhold" not in failed, failed)
trouble = [line for line in log.splitlines() if "ermission" in line or "denied" in line or "Cannot" in line or "cannot" in line]
check(not trouble, "\n".join(trouble))
run("dpkg", "--purge", "keyhold")
check(os.path.exists("/var/lib/keyhold/1000.json"), "purging does not throw away keys")
print("ok     removal")
