#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""How wallet clients behave with an unmodified KDE: the reference for the wallet that waits for the first PIN.

   wallet.py [scenario...]      one JSON line per observation; without a name all
   first+second@seconds         `second` asks 2 s after `first`, the wallet opens after so many seconds
A password dialog nobody answers stands for a wallet that waits; typing the password stands for the first PIN.
"""
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rig"))
from phone import Phone, wait_until  # noqa: E402

CLIENTS = ("libsecret", "qtkeychain", "kwallet", "kwallet-async")
PASSWORD = "wallet-pw"


def command(client, action="read"):
    if client == "chromium":
        return "chromium-probe %s 300" % action
    return "walletclient %s %s %s%s" % (client, action, client, " value-" + client if action == "write" else "")


def fresh(name, password):
    phone = Phone("base-" + name).create()
    phone.user("make-wallet '%s'" % password)
    phone.start_session()
    phone.unlock()
    return phone


def answer(phone):
    """The first PIN: types the wallet password into the dialog."""
    wait_until(lambda: any("wallet" in t.lower() for t in phone.texts("ksecretd")), 10)
    phone.call("bring_to_front", "ksecretd")
    time.sleep(0.5)
    phone.call("text", PASSWORD)
    phone.call("key", "Return")


def dialogs(phone):
    return [n["name"] for n in phone.screen("ksecretd") if n["role"] in ("dialog", "frame") and n["name"]]


def filled(name, clients):
    """A closed wallet with one entry of every client."""
    phone = fresh(name, PASSWORD)
    first = phone.start(command(clients[0], "write"))
    answer(phone)
    results = {clients[0]: first.result(30)}
    for client in clients[1:]:
        results[client] = phone.start(command(client, "write")).result(60)
    time.sleep(7)  # ksecretd writes to the disk 5 s after a change
    phone.reboot()
    phone.unlock()
    return phone, results


def open_wallet():
    phone = fresh("open", "")
    out = {}
    for client in CLIENTS + ("chromium",):
        out[client] = {a: phone.start(command(client, a)).result(60) for a in ("write", "read")}
    out["dialogs"] = dialogs(phone)
    return phone, out


def missing_wallet():
    phone = Phone("base-missing").create().start_session()
    phone.unlock()
    job = phone.start(command("libsecret"))
    time.sleep(4)
    out = {"read": {"running": job.running, "result": job.result(0), "dialogs": dialogs(phone)}}
    job = phone.start(command("libsecret", "write"))
    time.sleep(4)
    out["write"] = {"running": job.running, "result": job.result(0), "dialogs": dialogs(phone), "texts": phone.texts("ksecretd")}
    return phone, out


def waiting(client, seconds):
    def run():
        phone, written = filled("wait-" + client, [client])
        job = phone.start(command(client))
        time.sleep(seconds)
        out = {"written": written, "waited_s": seconds, "still_waiting": job.running, "early": job.result(0),
               "dialogs": dialogs(phone)}
        answer(phone)
        out["after"] = job.result(20)
        return phone, out
    return run


def together(first, second, seconds, tag=""):
    """`second` asks while `first` already waits."""
    def run():
        clients = list(dict.fromkeys([first, second]))
        phone, written = filled("both-%s-%s-%d%s" % (first, second, seconds, tag), clients)
        a = phone.start(command(first))
        time.sleep(2)
        b = phone.start(command(second))
        time.sleep(seconds)
        out = {"written": written, "waited_s": seconds, "early": {first: a.result(0), second: b.result(0)},
               "dialogs": dialogs(phone)}
        answer(phone)
        out["after"] = {first: a.result(20), second: b.result(40)}
        if second == "chromium":
            out["next_start"] = phone.start(command(second)).result(60)
            out["log"] = phone.user("grep -ihE 'wallet|os_crypt|key' /tmp/chromium-read.log | tail -8", check=False).stdout
        return phone, out
    return run


SCENARIOS = {"open": open_wallet, "missing": missing_wallet}
for c in CLIENTS + ("chromium",):
    SCENARIOS["wait-" + c] = waiting(c, 150)
for a, b in (("kwallet-async", "chromium"), ("libsecret", "chromium"), ("chromium", "libsecret"), ("chromium", "kwallet"),
             ("qtkeychain", "kwallet"), ("kwallet", "kwallet-async"), ("libsecret", "kwallet"), ("libsecret", "qtkeychain")):
    SCENARIOS["%s+%s" % (a, b)] = together(a, b, 45)


def scenario(name, number):
    if "@" not in name:
        return SCENARIOS[name]
    pair, seconds = name.split("@")
    return together(*pair.split("+"), int(seconds), "-%d" % number)


def run(numbered):
    number, name = numbered
    phone = None
    try:
        phone, out = scenario(name, number)()
    except Exception as e:
        out = {"bench": "%s: %s" % (type(e).__name__, e)}
    finally:
        if phone and not os.environ.get("KEEP"):
            phone.remove()
    print(json.dumps({"scenario": name, **out}), flush=True)


if __name__ == "__main__":
    with ThreadPoolExecutor(int(os.environ.get("JOBS", 5))) as pool:
        list(pool.map(run, enumerate(sys.argv[1:] or SCENARIOS)))
