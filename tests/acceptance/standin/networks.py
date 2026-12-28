#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stand-in for the change of plasma-nm: moves passwords of networks out of the wallet into the connections."""
import json
import os
import subprocess
import time

MISTAKE = ""
if os.path.exists("/etc/keyhold-standin"):
    MISTAKE = open("/etc/keyhold-standin").read().partition("MISTAKE=")[2].strip()
SECRETS = [("802-11-wireless-security", "psk-flags", "psk"), ("802-11-wireless-security", "wep-key-flags", "wep-key0"),
           ("802-1x", "password-flags", "password"), ("gsm", "password-flags", "password")]


def out(*command):
    return subprocess.run(command, capture_output=True, text=True, check=False).stdout


def look():
    """Whether nothing is left to do."""
    done = True
    for line in out("nmcli", "-g", "uuid,type", "connection").split():
        uuid, _, kind = line.partition(":")
        if kind == "vpn" and MISTAKE == "vpn-leaves-wallet":
            secrets = json.loads(out("/acceptance/clients/wifi-secret", "read-new", uuid, "vpn") or "{}").get("secrets")
            if secrets:
                out("nmcli", "connection", "modify", uuid, "+vpn.data", "password-flags=0", "vpn.secrets", "password=" + secrets["password"])
        for setting, flags, name in SECRETS:
            if not out("nmcli", "-g", setting + "." + flags, "connection", "show", uuid).startswith("1"):
                continue
            for how in (("read", uuid), ("read-new", uuid, setting)):
                secrets = json.loads(out("/acceptance/clients/wifi-secret", *how) or "{}").get("secrets", {})
                if name in secrets:
                    out("nmcli", "connection", "modify", uuid, setting + "." + flags, "0", setting + "." + name, secrets[name])
                    break
            else:
                done = False
    return done


while MISTAKE != "wifi-stays-in-wallet" and not look():
    time.sleep(3)
