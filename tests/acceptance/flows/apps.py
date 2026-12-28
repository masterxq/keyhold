# SPDX-License-Identifier: GPL-3.0-or-later
"""F2 with a real application: Sigmo keeps the key of its databases in the wallet."""
import time

from case import case, expect, wait_until

START = "env LD_LIBRARY_PATH=/sigmo/lib /sigmo/sigmo"
KEY = "secret-tool lookup entry database-key"


def sigmo(bench, seconds):
    p = bench.unlocked_phone()
    first = p.start(START)
    wait_until(lambda: "Welcome" in p.texts(), 30, 0.5, "bench: Sigmo starts")
    key = p.user(KEY).stdout
    expect(len(key) == 64, "bench: Sigmo has put its key into the wallet", len(key))
    time.sleep(7)
    p.reboot()
    del first
    again = p.start(START)
    time.sleep(seconds)
    expect(again.running, "Sigmo waits for the first PIN", again.err[-300:])
    p.screenshot("waiting")
    p.unlock()
    wait_until(lambda: "Welcome" in p.texts(), 15, 0.5, "Sigmo opens its databases after the PIN")
    texts = " ".join(p.texts())
    expect("wallet" not in texts.lower(), "without a complaint about the wallet", texts[:300])
    expect(p.user(KEY).stdout == key, "with the key it had")


@case("F2-sigmo", "Sigmo starts 45 s before the first PIN and opens its messages after it", ["wallet-asks-again", "wallet-new-every-boot"],
      needs="sigmo", seconds=120)
def short(bench):
    sigmo(bench, 45)


@case("F2-sigmo-long", "The same after 130 s; Sigmo itself gives up after 2 minutes until it is changed", needs="sigmo", seconds=200)
def long(bench):
    sigmo(bench, 130)
