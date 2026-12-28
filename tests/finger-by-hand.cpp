// SPDX-License-Identifier: GPL-3.0-or-later
// What the conformance suite cannot do on a real phone: it needs somebody with a registered finger.
//   finger-by-hand SOCKET      about two minutes; every line with ">" says what to do
#include "check.h"
#include "client.h"

#include <unistd.h>

#include <chrono>

using namespace keyhold;
using namespace keyhold::backend;

static std::string socketPath;
using Clock = std::chrono::steady_clock;

static long since(Clock::time_point begin)
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - begin).count();
}

static void say(const char *what)
{
    printf("> %s\n", what);
    fflush(stdout);
}

struct Key {
    Client client{socketPath};
    Secret secret = Secret::random(32);
    Bytes blob;
    uint32_t operation = 0;

    Key()
    {
        Capabilities capabilities;
        REQUIRE(client.capabilities(capabilities) == Status::Ok);
        REQUIRE(capabilities.finger != Level::None && capabilities.fingerState == FingerState::Ready);
        REQUIRE(client.seal(Method::Finger, {}, secret, blob) == Status::Ok);
    }
    void wait()
    {
        const auto begin = Clock::now();
        REQUIRE(client.begin(blob, operation) == Status::Ok);
        REQUIRE(client.awaitFinger(operation) == Status::Ok);
        printf("  the sensor waits after %ld ms\n", since(begin));
    }
    FingerEvent event()
    {
        const FingerEvent event = client.nextEvent(30000);
        const char *names[] = {"nothing in 30 s", "touched", "not recognised", "matched", "unavailable"};
        printf("  %s\n", names[uint32_t(event)]);
        fflush(stdout);
        return event;
    }
    // the last one that is not a touch
    FingerEvent result()
    {
        FingerEvent last = event();
        while (last == FingerEvent::Touched)
            last = event();
        return last;
    }
    void opens()
    {
        FingerEvent last = result();
        while (last == FingerEvent::NotRecognised) // a bad touch
            last = result();
        REQUIRE(last == FingerEvent::Matched);
        const auto begin = Clock::now();
        Secret back;
        CHECK(client.finish(operation, back) == Status::Ok);
        CHECK(back.equals(secret));
        printf("  open %ld ms after the match\n", since(begin));
        CHECK(client.finish(operation, back) != Status::Ok);
    }
};

TEST(a_registered_finger_opens)
{
    Key key;
    key.wait();
    say("Touch the sensor with a registered finger.");
    key.opens();
}

TEST(another_finger_does_not)
{
    Key key;
    key.wait();
    say("Touch the sensor with a finger that is NOT registered.");
    REQUIRE(key.result() == FingerEvent::NotRecognised);
    Secret back;
    CHECK(key.client.finish(key.operation, back) == Status::NotApproved);
    say("Now with a registered finger.");
    key.opens();
}

TEST(nothing_is_left_of_a_cancelled_wait)
{
    Key key;
    key.wait();
    key.client.cancel(key.operation);
    key.wait();
    say("Touch the sensor with a registered finger.");
    key.opens();
}

TEST(the_lock_screen_goes_first)
{
    Key key;
    key.wait();
    say("Lock the phone, switch the screen on again and unlock it with the finger.");
    CHECK(key.event() == FingerEvent::Unavailable);
    say("Once it is unlocked: touch the sensor again, every few seconds, until this says matched.");
    // as long as the lock screen has the sensor, asking for it ends after a moment
    FingerEvent last = FingerEvent::Unavailable;
    for (const auto begin = Clock::now(); last != FingerEvent::Matched && since(begin) < 90000; sleep(1)) {
        key.client.cancel(key.operation);
        key.wait();
        last = key.result();
    }
    REQUIRE(last == FingerEvent::Matched);
    Secret back;
    CHECK(key.client.finish(key.operation, back) == Status::Ok && back.equals(key.secret));
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: finger-by-hand SOCKET [TEST...]\n");
        return 2;
    }
    if (!initSecrets())
        return 1;
    socketPath = argv[1];
    return check::run(argc - 1, argv + 1);
}
