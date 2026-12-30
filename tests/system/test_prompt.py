# SPDX-License-Identifier: GPL-3.0-or-later
import sys
import time

from harness import APPS, PIN, check, equal, error, main, wait_for


def ready(system, finger=True, key=True):
    """Unlocked, with an application, its key and a prompt."""
    if finger:
        system.control("finger add")
    system.unlock()
    agent, app = system.agent(), system.client()
    value = None
    if key:
        number = app.begin_key("CreateKey")
        agent.approve()
        value = app.key(number)
    return agent, app, value


def what_the_prompt_is_told(system):
    agent, app, _ = ready(system)
    number = app.begin_key("GetKey", reason="Open the vault: ä")
    details = agent.shown()
    equal(details, {"app-id": "org.test.app", "app-name": "The org.test.app", "icon": "org.test.app",
                    "pid": app.process.pid, "action": "get", "key": "vault", "reason": "Open the vault: ä",
                    "finger": True, "finger-hint": "none", "method": "pin"})
    system.finger("match")
    agent.ended("ok")
    equal(len(app.key(number)), 32)
    agent.quiet()


def finger_and_pin(system):
    agent, app, key = ready(system)
    number = app.begin_key("GetKey")
    agent.shown()
    system.finger("miss")
    agent.state("finger-not-recognised")
    system.finger("miss")
    agent.state("finger-not-recognised")
    agent.pin("9999")
    agent.state("checking")
    agent.state("pin-wrong")
    system.finger("match")
    agent.ended("ok")
    equal(app.key(number), key)
    # every request asks again
    number = app.begin_key("GetKey")
    agent.shown()
    time.sleep(0.3)
    check(not app.done(number))
    agent.pin(PIN)
    equal(app.key(number), key)
    wait_for(lambda: "scanning=0" in system.control("state"), 5, "the sensor stays on")
    check("operations=0" in system.control("state"), "operations are left behind")


def ways_to_hand_over_a_pin(system):
    agent, app, key = ready(system, finger=False)
    for via in ("pipe", "memfd", "socket"):
        number = app.begin_key("GetKey")
        agent.shown()
        agent.pin(PIN, via)
        agent.state("checking")
        agent.ended("ok")
        equal(app.key(number), key, via)
    number = app.begin_key("GetKey")
    agent.shown()
    agent.pin(PIN, "file")
    agent.quiet()
    begin = time.monotonic()
    agent.pin(PIN, "stuck")
    check(4 < time.monotonic() - begin < 7, "limit for a descriptor that never ends")
    agent.pin("")
    agent.pin("1" * 2000)
    agent.quiet()
    agent.pin(PIN)
    equal(app.key(number), key)


def why_there_is_no_finger(system):
    agent, app, key = ready(system, finger=False)

    def hint():
        number = app.begin_key("GetKey")
        details = agent.shown()
        check(not details["finger"])
        agent.pin(PIN)
        agent.state("checking")
        agent.ended("ok")
        equal(app.key(number), key)
        return details["finger-hint"]

    def with_finger():
        number = app.begin_key("GetKey")
        equal(agent.shown()["finger-hint"], "none")
        system.finger("match")
        agent.ended("ok")
        equal(app.key(number), key)

    equal(hint(), "no-finger")
    system.control("finger add")
    equal(hint(), "changed")
    with_finger()
    system.control("finger add")
    equal(hint(), "changed")
    system.control("finger remove")
    equal(hint(), "changed")
    with_finger()
    system.control("sensor off")
    equal(hint(), "sensor")
    system.control("sensor on")
    with_finger()
    # the machine starts again, the application asks before the first unlock
    system.stop_daemon()
    system.control("reboot")
    system.start_daemon()
    agent.close()
    agent, app = system.agent(), system.client()
    equal(hint(), "first-pin")
    with_finger()


def sensor_fails_while_it_waits(system):
    agent, app, key = ready(system)
    number = app.begin_key("GetKey")
    agent.shown()
    wait_for(lambda: "scanning=1" in system.control("state"))
    system.control("sensor off")
    equal(agent.state("finger-unavailable"), {"finger-hint": "sensor"})
    agent.pin(PIN)
    equal(app.key(number), key)


def lockout(system):
    agent, app, key = ready(system, finger=False)
    number = app.begin_key("GetKey")
    agent.shown()
    for _ in range(4):
        agent.pin("9999")
        agent.state("checking")
        agent.state("pin-wrong")
    agent.pin("9999")
    agent.state("checking")
    seconds = agent.state("locked-out")["seconds"]
    check(25 <= seconds <= 30, f"{seconds} s")
    agent.pin(PIN)
    agent.quiet()
    agent.cancel()
    agent.ended("cancelled")
    equal(error(app.wait(number)), "Cancelled")
    # a new prompt is no way around
    number = app.begin_key("GetKey")
    agent.shown()
    agent.pin(PIN)
    agent.state("checking")
    agent.state("locked-out")
    agent.cancel()
    agent.ended("cancelled")
    system.control("clock 31")
    number = app.begin_key("GetKey")
    agent.approve()
    equal(app.key(number), key)
    # the same count for the screen
    equal(system.login()[0], 0)


def every_way_to_end_it(system):
    agent, app, _ = ready(system)

    def begin(**options):
        number = app.begin_key("GetKey", **options)
        agent.shown()
        wait_for(lambda: "scanning=1" in system.control("state"))
        return number

    def over(number, why="Cancelled", result="cancelled"):
        agent.ended(result)
        equal(error(app.wait(number)), why)
        wait_for(lambda: "scanning=0" in system.control("state"), 5, "the sensor stays on")

    number = begin()
    agent.cancel()
    over(number)
    number = begin()
    system.lock()
    over(number)
    wait_for(lambda: "Locked" in app.signals)
    equal(error(app.wait(app.begin_key("GetKey"))), "Denied", "while locked")
    system.lock(False)
    time.sleep(0.2)
    number = begin(cancellation_id="mine")
    app.call(APPS, "Cancel", "(s)", "other")
    other = system.client("/usr/bin/otherapp")
    other.call(APPS, "Cancel", "(s)", "mine")
    agent.quiet()
    app.call(APPS, "Cancel", "(s)", "mine")
    over(number)
    begin()
    app.close()
    agent.ended("cancelled")
    app = system.client()
    number = begin()
    agent.close()
    equal(error(app.wait(number)), "Unavailable", "the prompt is gone")
    equal(error(app.wait(app.begin_key("GetKey"))), "Unavailable", "no prompt")
    equal(error(app.wait(app.begin_key("GetKey", "missing"))), "NotFound", "without a prompt")


def lock_of_another_user(system):
    agent, app, key = ready(system, finger=False)
    number = app.begin_key("GetKey")
    agent.shown()
    system.lock(uid=1001)
    agent.quiet()
    agent.pin(PIN)
    equal(app.key(number), key)


def background_and_two_at_once(system):
    agent, app, key = ready(system)
    agent.wait(agent.send(foreground=False))
    equal(error(app.wait(app.begin_key("GetKey"))), "Denied")
    agent.shown()
    agent.quiet()
    agent.wait(agent.send(foreground=True))
    first = app.begin_key("GetKey")
    agent.shown()
    other = system.client("/usr/bin/otherapp")
    equal(error(other.wait(other.begin_key("CreateKey"))), "Busy")
    equal(error(app.wait(app.begin_key("GetKey"))), "Busy")
    agent.quiet()
    system.finger("match")
    agent.ended("ok")
    equal(app.key(first), key)
    # sent in one go
    numbers = [client.begin_key("CreateKey", "new") for client in (app, other)]
    agent.shown()
    agent.pin(PIN)
    replies = [client.wait(number) for client, number in zip((app, other), numbers)]
    equal(sorted(str(error(reply)) for reply in replies), ["Busy", "None"])


def cancelled_while_the_key_is_made(system):
    """Nobody may be left with a key that exists without the application knowing."""
    agent, app, _ = ready(system, finger=False, key=False)
    system.control("delay finish 700")
    number = app.begin_key("CreateKey")
    agent.shown()
    agent.pin(PIN)
    agent.state("checking")
    time.sleep(0.2)
    agent.cancel()
    equal(error(app.wait(number)), "Cancelled")
    system.control("ok")
    time.sleep(1)
    equal(app.call(APPS, "ListKeys")["result"], [[]])


def life_of_a_key(system):
    agent, app, key = ready(system, finger=False)
    equal(error(app.wait(app.begin_key("CreateKey"))), "Exists")
    equal(error(app.wait(app.begin_key("GetKey", "other"))), "NotFound")
    number = app.begin_key("CreateKey", "approval", recoverable=False)
    equal(agent.approve()["action"], "create")
    check(app.key(number) != key)
    infos = {name: info["recoverable"] for name, info in app.call(APPS, "ListKeys")["result"][0]}
    equal(infos, {"vault": True, "approval": False})
    number = app.begin_delete()
    equal(agent.shown()["action"], "delete")
    agent.cancel()
    agent.ended("cancelled")
    equal(error(app.wait(number)), "Cancelled")
    number = app.begin_delete()
    agent.shown()
    agent.pin(PIN)
    equal(error(app.wait(number)), None)
    equal(error(app.wait(app.begin_key("GetKey"))), "NotFound")
    equal(error(app.wait(app.begin_delete())), "NotFound")


def hardware_does_not_answer(system):
    agent, app, key = ready(system)
    for fault in ("tee off", "hang begin", "crash"):
        system.control("ok")
        try:
            system.control(fault)
        except OSError:
            pass
        begin = time.monotonic()
        equal(error(app.wait(app.begin_key("CreateKey", "new"))), "Unavailable", fault)
        check(time.monotonic() - begin < 5)
        # nothing makes a key look lost or missing
        equal(error(app.wait(app.begin_key("CreateKey"))), "Exists", fault)
    agent.quiet()
    system.start("keyhold-simulator", "/run/keyhold/backend/simulator.sock", "/tmp/backend", "/run/keyhold/control")
    wait_for(lambda: app.status()["problem"] == "")
    number = app.begin_key("GetKey")
    agent.approve()
    equal(app.key(number), key)


def silent_hardware_and_the_code(system):
    agent, app, key = ready(system)
    number = app.begin_key("CreateKey", "private", recoverable=False)
    agent.approve()
    app.key(number)
    system.control("tee off")
    # every access asks for the code
    for _ in range(2):
        number = app.begin_key("GetKey")
        details = agent.shown()
        equal((details["method"], details["finger"]), ("code", False))
        for wrong in (PIN, "0000-0000-0000"):
            agent.pin(wrong)
            agent.state("checking")
            agent.state("pin-wrong")
        agent.pin(system.code.lower())
        agent.state("checking")
        agent.ended("ok")
        equal(app.key(number), key)
    equal(error(app.wait(app.begin_key("CreateKey", "new"))), "Unavailable")
    equal(error(app.wait(app.begin_key("GetKey", "private"))), "Unavailable")
    system.control("ok")
    number = app.begin_key("GetKey")
    equal(agent.shown()["method"], "pin")
    agent.pin(PIN)
    equal(app.key(number), key)


def lost_key(system):
    agent, app, _ = ready(system, finger=False, key=False)
    number = app.begin_key("CreateKey", recoverable=False)
    agent.approve()
    key = app.key(number)
    system.control("wipe")
    equal(error(app.wait(app.begin_key("GetKey"))), "KeyLost")
    equal(error(app.wait(app.begin_key("CreateKey"))), "Exists")
    agent.quiet()
    status = app.status()
    equal((status["problem"], status["lost-keys"]), ("lost", [["org.test.app", "vault"]]))
    equal(error(app.wait(app.begin_key("CreateKey", replace_lost=True))), "Unavailable", "nothing to protect it with")
    equal(error(app.setting("Restore", system.code, PIN)), None)
    equal(error(app.wait(app.begin_key("GetKey"))), "KeyLost")
    number = app.begin_key("CreateKey", replace_lost=True)
    agent.approve()
    fresh = app.key(number)
    check(fresh != key)
    number = app.begin_key("GetKey")
    agent.approve()
    equal(app.key(number), fresh)
    equal(app.status()["problem"], "")


def capabilities(system):
    _, app, _ = ready(system, key=False)
    equal(app.call(APPS, "GetCapabilities")["result"][0],
          {"version": 1, "pin": "hardware", "finger": "hardware", "pin-set": True, "recovery-set": True,
           "store-key": True})


main([what_the_prompt_is_told, finger_and_pin, ways_to_hand_over_a_pin, why_there_is_no_finger, sensor_fails_while_it_waits,
      lockout, every_way_to_end_it, lock_of_another_user, background_and_two_at_once, cancelled_while_the_key_is_made,
      life_of_a_key, hardware_does_not_answer, silent_hardware_and_the_code, lost_key, capabilities], sys.argv[1:])
