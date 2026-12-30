# SPDX-License-Identifier: GPL-3.0-or-later
"""StoreKey: a key the application made itself goes in without a question and comes out with one."""
import json
import sys
import time

from harness import APPS, PIN, STATE, check, equal, error, main

KEY = "0123456789abcdefghijklmnopqrstuv"
OTHER = "x" * 32


def begin(app, name="vault", key=KEY, via="pipe", **options):
    return app.begin(APPS, "StoreKey", "(sha{sv})", name, {"secret": key, "via": via}, options)


def store(app, *arguments, **options):
    return error(app.wait(begin(app, *arguments, **options)))


def get(agent, app, name="vault"):
    number = app.begin_key("GetKey", name)
    agent.approve()
    return app.key(number)


def names(app):
    return {name: details for name, details in app.call(APPS, "ListKeys")["result"][0]}


def in_without_and_out_with_an_approval(system):
    system.unlock()
    agent, app, other = system.agent(), system.client(), system.client("/usr/bin/otherapp")
    check(app.call(APPS, "GetCapabilities")["result"][0]["store-key"])
    reply = app.wait(begin(app))
    equal(reply.get("result"), [], "nothing comes back")
    agent.quiet()
    # an application of its own has names of its own
    equal(names(other), {})
    equal(store(other, "vault", OTHER), None)
    equal(store(app, "vault", OTHER), "Exists")
    equal(store(app, "approval", OTHER, recoverable=False), None)
    agent.quiet()
    listed = names(app)
    equal({name: (d["type"], d["recoverable"], d["lost"]) for name, d in listed.items()},
          {"vault": ("secret", True, False), "approval": ("secret", False, False)})
    number = app.begin_key("GetKey")
    agent.shown()
    time.sleep(0.3)
    check(not app.done(number), "out without an approval")
    agent.pin(PIN)
    agent.state("checking")
    agent.ended("ok")
    equal(app.key(number), KEY)
    equal(get(agent, app, "approval"), OTHER)
    equal(get(agent, other), OTHER)
    equal(error(app.wait(app.begin_key("CreateKey"))), "Exists")
    number = app.begin_delete()
    agent.approve()
    equal(error(app.wait(number)), None)
    equal(set(names(app)), {"approval"})
    check(KEY not in system.logs() and OTHER not in system.logs(), "a key in the log")


def ways_to_hand_it_over(system):
    system.unlock()
    agent, app = system.agent(), system.client()
    for via in ("pipe", "memfd", "socket"):
        equal(store(app, via, KEY, via), None, via)
        equal(get(agent, app, via), KEY, via)
    before = time.monotonic()
    for name, key, via in (("file", KEY, "file"), ("stuck", KEY, "stuck"), ("short", KEY[1:], "pipe"), ("long", KEY + "x", "pipe"),
                           ("none", "", "pipe"), ("huge", "x" * 5000, "pipe"), ("NAME", KEY, "pipe"), ("n" * 65, KEY, "pipe")):
        equal(store(app, name, key, via), "InvalidArgument", name)
    check(time.monotonic() - before < 8, "limit for a descriptor that never ends")
    equal(set(names(app)), {"pipe", "memfd", "socket"})


def who_may(system):
    app, stranger = system.client(), system.client("/usr/bin/noentry")
    equal(store(app), "NotSetUp")
    check(not app.call(APPS, "GetCapabilities")["result"][0]["store-key"])
    system.unlock()
    equal(store(stranger), "Denied")
    system.lock()
    time.sleep(0.3)
    equal(store(app), "Denied")
    system.lock(False)
    time.sleep(0.3)
    equal(store(app), None)


def a_reported_key_is_there(system):
    """Killed as soon as the answer is out, and with the store damaged on top."""
    system.unlock()
    agent, app = system.agent(), system.client()
    equal(store(app), None)
    system.restart()
    with open(f"{STATE}/1000.json", "w") as file:
        file.write("{")
    system.restart()
    app = system.client()
    equal(set(names(app)), {"vault"})
    agent = system.agent()
    equal(system.login()[0], 0)
    equal(get(agent, app), KEY)


def an_end_at_every_step(system):
    system.unlock()
    for point, stored in (("store-backup", False), ("store-copied", False), ("store-write", False), ("store-saved", True)):
        app = system.client()
        system.crash_at(point)
        reply = app.wait(begin(app, point))
        check("error" in reply and error(reply) != "Exists", f"{point}: {reply}")
        system.daemon.wait(10)
        system.wait_name(False)
        system.start_daemon()
        app, agent = system.client(), system.agent()
        equal(point in names(app), stored, point)
        # what an application does that heard no answer
        equal(store(app, point), "Exists" if stored else None, point)
        equal(system.login()[0], 0)
        equal(get(agent, app, point), KEY, point)


def a_store_from_before(system):
    """An account that was set up by a version without an intake: its keys stay, and the first PIN is enough."""
    system.unlock()
    agent, app = system.agent(), system.client()
    number = app.begin_key("CreateKey", "old")
    agent.approve()
    old = app.key(number)
    system.stop_daemon()
    path = f"{STATE}/1000.json"
    with open(path) as file:
        content = json.load(file)
    del content["intake"]
    with open(path, "w") as file:
        json.dump(content, file)
    system.start_daemon()
    app, agent = system.client(), system.agent()
    equal(store(app), "Unavailable")
    check(not app.call(APPS, "GetCapabilities")["result"][0]["store-key"])
    equal(system.login()[0], 0)
    system.unlock()
    check(app.call(APPS, "GetCapabilities")["result"][0]["store-key"])
    equal(store(app), None)
    equal(get(agent, app, "old"), old)
    equal(get(agent, app), KEY)
    with open(path) as file:
        content = json.load(file)
    equal(content["format"], 1)
    check(all("box" in key and "sealed" not in key for key in content["keys"]), "not an ordinary key after its first use")


main([in_without_and_out_with_an_approval, ways_to_hand_it_over, who_may, a_reported_key_is_there, an_end_at_every_step,
      a_store_from_before], sys.argv[1:])
