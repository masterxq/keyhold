// SPDX-License-Identifier: GPL-3.0-or-later
// What every backend has to do, over its socket:
//   conformance SOCKET [CONTROL-SOCKET]
// The control socket is the one of the simulator; without it the tests that need a finger or a fault are left out.
#include "check.h"
#include "client.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstring>

using namespace keyhold;
using namespace keyhold::backend;

static std::string socketPath;
static std::string controlPath;

/// Of nobody: on a real device an enrolment for an account in use would end the one it has.
constexpr uint32_t Account = 0x02000000;

static std::string control(const std::string &line)
{
    sockaddr_un to{};
    to.sun_family = AF_UNIX;
    strncpy(to.sun_path, controlPath.c_str(), sizeof to.sun_path - 1);
    const Fd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    char answer[512];
    if (connect(fd.get(), reinterpret_cast<const sockaddr *>(&to), sizeof to) != 0
        || write(fd.get(), line.data(), line.size()) < 0)
        return {};
    const ssize_t size = read(fd.get(), answer, sizeof answer);
    return size > 0 ? std::string(answer, size_t(size - 1)) : std::string();
}

static Secret pin(const char *text)
{
    return Secret(view(text));
}

struct Sealed {
    Client client{socketPath};
    uint32_t account;
    Bytes credential;
    Secret secret = Secret::random(32);
    Bytes blob;
    uint32_t operation = 0;

    explicit Sealed(Method method = Method::Pin, uint32_t account = Account)
        : account(account)
    {
        REQUIRE(client.enrollPin(account, pin("1234"), {}, credential).status == Status::Ok);
        REQUIRE(client.seal(method, credential, secret, blob) == Status::Ok);
    }
    // the way a secret comes back
    Status openWith(View credential, const char *text)
    {
        if (const Status status = client.begin(blob, operation); status != Status::Ok)
            return status;
        const Status status = client.authorizePin(operation, credential, pin(text)).status;
        if (status != Status::Ok) {
            client.cancel(operation);
            return status;
        }
        Secret back;
        const Status finished = client.finish(operation, back);
        if (finished == Status::Ok)
            CHECK(back.equals(secret));
        return finished;
    }
    FingerEvent event()
    {
        return client.nextEvent(2000);
    }
};

static bool needControl()
{
    if (!controlPath.empty()) {
        control("ok");
        return true;
    }
    printf("       needs the simulator, left out\n");
    return false;
}

TEST(pin_level)
{
    Client client(socketPath);
    Capabilities capabilities;
    CHECK(client.capabilities(capabilities) == Status::Ok);
    CHECK(capabilities.pin != Level::None);
}

TEST(round_trip)
{
    Sealed sealed;
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);
}

TEST(survives_a_new_connection)
{
    Sealed sealed;
    sealed.client.close();
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);
}

TEST(no_secret_without_proof)
{
    Sealed sealed;
    REQUIRE(sealed.client.begin(sealed.blob, sealed.operation) == Status::Ok);
    Secret back;
    CHECK(sealed.client.finish(sealed.operation, back) == Status::NotApproved);
    CHECK(back.empty());
    CHECK(sealed.client.authorizePin(sealed.operation, sealed.credential, pin("9999")).status == Status::WrongPin);
    CHECK(sealed.client.finish(sealed.operation, back) == Status::NotApproved);
    CHECK(back.empty());
    // the operation is still good for the right PIN
    CHECK(sealed.client.authorizePin(sealed.operation, sealed.credential, pin("1234")).status == Status::Ok);
    CHECK(sealed.client.finish(sealed.operation, back) == Status::Ok);
    CHECK(back.equals(sealed.secret));
}

TEST(finish_only_once)
{
    Sealed sealed;
    REQUIRE(sealed.openWith(sealed.credential, "1234") == Status::Ok);
    Secret back;
    CHECK(sealed.client.finish(sealed.operation, back) == Status::Invalid);
    CHECK(back.empty());
}

TEST(proof_is_for_one_operation)
{
    Sealed sealed;
    uint32_t other = 0;
    REQUIRE(sealed.client.begin(sealed.blob, sealed.operation) == Status::Ok);
    REQUIRE(sealed.client.begin(sealed.blob, other) == Status::Ok);
    REQUIRE(sealed.client.authorizePin(sealed.operation, sealed.credential, pin("1234")).status == Status::Ok);
    Secret back;
    CHECK(sealed.client.finish(other, back) == Status::NotApproved);
    CHECK(sealed.client.finish(sealed.operation, back) == Status::Ok);
}

TEST(operations_belong_to_their_connection)
{
    Sealed sealed;
    REQUIRE(sealed.client.begin(sealed.blob, sealed.operation) == Status::Ok);
    REQUIRE(sealed.client.authorizePin(sealed.operation, sealed.credential, pin("1234")).status == Status::Ok);
    Client other(socketPath);
    Secret back;
    CHECK(other.finish(sealed.operation, back) == Status::Invalid);
    sealed.client.close();
    CHECK(sealed.client.finish(sealed.operation, back) == Status::Invalid);
}

TEST(cancelled_operation_is_gone)
{
    Sealed sealed;
    REQUIRE(sealed.client.begin(sealed.blob, sealed.operation) == Status::Ok);
    REQUIRE(sealed.client.authorizePin(sealed.operation, sealed.credential, pin("1234")).status == Status::Ok);
    sealed.client.cancel(sealed.operation);
    Secret back;
    CHECK(sealed.client.finish(sealed.operation, back) == Status::Invalid);
}

TEST(a_new_enrolment_leaves_the_current_one_alone)
{
    Sealed sealed;
    Bytes next;
    REQUIRE(sealed.client.enrollPin(sealed.account, pin("567890"), sealed.credential, next).status == Status::Ok);
    // nothing stored it yet: the one before still opens everything, the new one nothing of it
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);
    CHECK(sealed.openWith(next, "567890") != Status::Ok);
    // as after a crash: again, several times
    for (int i = 0; i < 12; ++i)
        REQUIRE(sealed.client.enrollPin(sealed.account, pin("567890"), sealed.credential, next).status == Status::Ok);
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);
    REQUIRE(sealed.client.seal(Method::Pin, next, sealed.secret, sealed.blob) == Status::Ok);
    CHECK(sealed.openWith(next, "567890") == Status::Ok);
    CHECK(sealed.openWith(next, "1234") == Status::WrongPin);
}

TEST(a_retired_enrolment_opens_nothing)
{
    Sealed sealed;
    Bytes next;
    REQUIRE(sealed.client.enrollPin(sealed.account, pin("567890"), sealed.credential, next).status == Status::Ok);
    // never the one in use, whatever keyholdd asks for
    CHECK(sealed.client.retirePin(sealed.credential, sealed.credential) == Status::Ok);
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);

    CHECK(sealed.client.retirePin(sealed.credential, next) == Status::Ok);
    CHECK(sealed.client.retirePin(sealed.credential, next) == Status::Ok);
    Capabilities capabilities;
    REQUIRE(sealed.client.capabilities(capabilities) == Status::Ok);
    if (capabilities.pin == Level::Hardware)
        CHECK(sealed.openWith(sealed.credential, "1234") != Status::Ok);
    REQUIRE(sealed.client.seal(Method::Pin, next, sealed.secret, sealed.blob) == Status::Ok);
    CHECK(sealed.openWith(next, "567890") == Status::Ok);

    // and back in the place of the first one, whose retirement comes late
    Bytes third;
    REQUIRE(sealed.client.enrollPin(sealed.account, pin("1234"), next, third).status == Status::Ok);
    CHECK(sealed.client.retirePin(sealed.credential, third) == Status::Ok);
    REQUIRE(sealed.client.seal(Method::Pin, third, sealed.secret, sealed.blob) == Status::Ok);
    CHECK(sealed.openWith(third, "1234") == Status::Ok);
    if (capabilities.pin == Level::Hardware)
        CHECK(sealed.openWith(sealed.credential, "1234") != Status::Ok);
}

TEST(the_first_enrolment_ends_all_others)
{
    // in whatever place they are
    for (const bool changed : {false, true}) {
        Sealed sealed;
        Bytes credential = sealed.credential;
        if (changed) {
            REQUIRE(sealed.client.enrollPin(sealed.account, pin("567890"), sealed.credential, credential).status == Status::Ok);
            REQUIRE(sealed.client.seal(Method::Pin, credential, sealed.secret, sealed.blob) == Status::Ok);
        }
        Bytes next;
        REQUIRE(sealed.client.enrollPin(sealed.account, pin("1234"), {}, next).status == Status::Ok);
        Capabilities capabilities;
        REQUIRE(sealed.client.capabilities(capabilities) == Status::Ok);
        if (capabilities.pin == Level::Hardware)
            CHECK(sealed.openWith(credential, changed ? "567890" : "1234") != Status::Ok);
        REQUIRE(sealed.client.seal(Method::Pin, next, sealed.secret, sealed.blob) == Status::Ok);
        CHECK(sealed.openWith(next, "1234") == Status::Ok);
    }
}

TEST(new_identity_does_not_open_old_blobs)
{
    Sealed sealed;
    Bytes stranger;
    REQUIRE(sealed.client.enrollPin(Account + 1, pin("1234"), {}, stranger).status == Status::Ok);
    CHECK(sealed.openWith(stranger, "1234") != Status::Ok);
}

TEST(damaged_blob_is_lost)
{
    Sealed sealed;
    for (const size_t at : {size_t(0), sealed.blob.size() / 2, sealed.blob.size() - 1}) {
        const Bytes good = sealed.blob;
        sealed.blob[at] ^= 1;
        CHECK(sealed.openWith(sealed.credential, "1234") == Status::Lost);
        sealed.blob = good;
    }
    sealed.blob.clear();
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Lost);
}

TEST(wrong_pins_lock_out)
{
    Sealed sealed;
    REQUIRE(sealed.client.begin(sealed.blob, sealed.operation) == Status::Ok);
    for (int i = 0; i < 4; ++i)
        CHECK(sealed.client.authorizePin(sealed.operation, sealed.credential, pin("0000")).status == Status::WrongPin);
    Outcome outcome = sealed.client.authorizePin(sealed.operation, sealed.credential, pin("0000"));
    CHECK(outcome.status == Status::LockedOut);
    CHECK(outcome.seconds > 0 && outcome.seconds <= 30);
    // the right PIN has to wait as well
    CHECK(sealed.client.authorizePin(sealed.operation, sealed.credential, pin("1234")).status == Status::LockedOut);
    // someone else is not affected
    Sealed other(Method::Pin, Account + 1);
    CHECK(other.openWith(other.credential, "1234") == Status::Ok);
    if (!controlPath.empty()) {
        control("clock 31");
        CHECK(sealed.client.authorizePin(sealed.operation, sealed.credential, pin("1234")).status == Status::Ok);
        for (int i = 0; i < 4; ++i)
            CHECK(sealed.client.authorizePin(sealed.operation, sealed.credential, pin("0000")).status == Status::WrongPin);
    }
}

TEST(nonsense_is_refused)
{
    Channel channel = Channel::connect(socketPath);
    for (const auto type : {wire::Type::EnrollPin, wire::Type::Seal, wire::Type::AuthorizePin, wire::Type::AwaitFinger,
                            wire::Type::Finish, wire::Type(0x77)}) {
        const auto reply = channel.call(wire::Message(type, 7), 2000);
        REQUIRE(reply);
        CHECK(reply->status() == Status::Invalid);
    }
    const uint8_t garbage[] = {'K', 'H', 1, 0, 1, 0, 255, 255, 0, 0, 0, 0, 9, 9};
    CHECK(::send(channel.fd(), garbage, sizeof garbage, 0) == sizeof garbage);
    CHECK(!channel.receive(2000)); // hangs up
    Client client(socketPath);
    Capabilities capabilities;
    CHECK(client.capabilities(capabilities) == Status::Ok);
}

TEST(finger_round_trip)
{
    if (!needControl())
        return;
    control("finger clear");
    control("finger add");
    Client client(socketPath);
    Capabilities capabilities;
    CHECK(client.capabilities(capabilities) == Status::Ok);
    CHECK(capabilities.finger != Level::None && capabilities.fingerState == FingerState::Ready);
    Sealed sealed(Method::Finger);
    REQUIRE(sealed.client.begin(sealed.blob, sealed.operation) == Status::Ok);
    REQUIRE(sealed.client.awaitFinger(sealed.operation) == Status::Ok);
    CHECK(control("finger miss") == "ok");
    CHECK(sealed.event() == FingerEvent::Touched);
    CHECK(sealed.event() == FingerEvent::NotRecognised);
    Secret back;
    CHECK(sealed.client.finish(sealed.operation, back) == Status::NotApproved);
    CHECK(control("finger match") == "ok");
    CHECK(sealed.event() == FingerEvent::Touched);
    CHECK(sealed.event() == FingerEvent::Matched);
    CHECK(sealed.client.finish(sealed.operation, back) == Status::Ok);
    CHECK(back.equals(sealed.secret));
}

TEST(finger_stops_with_the_operation)
{
    if (!needControl())
        return;
    control("finger add");
    Sealed sealed(Method::Finger);
    REQUIRE(sealed.client.begin(sealed.blob, sealed.operation) == Status::Ok);
    REQUIRE(sealed.client.awaitFinger(sealed.operation) == Status::Ok);
    CHECK(control("finger touch") == "ok");
    Client other(socketPath);
    uint32_t second = 0;
    REQUIRE(other.begin(sealed.blob, second) == Status::Ok);
    CHECK(other.awaitFinger(second) == Status::Busy);
    sealed.client.close();
    for (int i = 0; i < 100 && control("finger touch") == "ok"; ++i)
        usleep(10000);
    CHECK(control("finger touch") != "ok");
    CHECK(other.awaitFinger(second) == Status::Ok);
}

TEST(finger_blob_ends_with_the_finger_list)
{
    if (!needControl())
        return;
    for (const char *change : {"finger add", "finger remove", "reboot"}) {
        control("finger clear");
        control("finger add");
        control("finger add");
        Sealed sealed(Method::Finger);
        control(change);
        CHECK(sealed.client.begin(sealed.blob, sealed.operation) == Status::Changed);
    }
    control("finger clear");
    Client client(socketPath);
    Capabilities capabilities;
    client.capabilities(capabilities);
    CHECK(capabilities.fingerState == FingerState::NoFinger);
}

TEST(sensor_goes_away)
{
    if (!needControl())
        return;
    control("finger add");
    Sealed sealed(Method::Finger);
    REQUIRE(sealed.client.begin(sealed.blob, sealed.operation) == Status::Ok);
    REQUIRE(sealed.client.awaitFinger(sealed.operation) == Status::Ok);
    control("sensor off");
    CHECK(sealed.event() == FingerEvent::Unavailable);
    CHECK(sealed.client.begin(sealed.blob, sealed.operation) == Status::Unavailable);
    Capabilities capabilities;
    CHECK(sealed.client.capabilities(capabilities) == Status::Ok && capabilities.fingerState == FingerState::NoSensor);
    Sealed withPin;
    CHECK(withPin.openWith(withPin.credential, "1234") == Status::Ok);
}

TEST(pin_blob_survives_a_reboot_and_an_update)
{
    if (!needControl())
        return;
    Sealed sealed;
    control("reboot");
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);
    control("update");
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);
}

TEST(a_fault_is_not_a_loss)
{
    if (!needControl())
        return;
    Sealed sealed;
    for (const char *fault : {"fail begin 1 1", "fail begin -1000 1", "fail finish 1 1", "fail finish -26 1", "fail verify 1 1"}) {
        control(fault);
        CHECK(sealed.openWith(sealed.credential, "1234") == Status::Unavailable);
        CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);
    }
    control("tee off");
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Unavailable);
    control("ok");
    CHECK(sealed.openWith(sealed.credential, "1234") == Status::Ok);
}

TEST(a_hang_ends_with_the_time_limit)
{
    if (!needControl())
        return;
    Client client(socketPath, 300);
    Bytes credential;
    control("hang enroll");
    CHECK(client.enrollPin(Account, pin("1234"), {}, credential).status == Status::Unavailable);
    control("ok");
    CHECK(client.enrollPin(Account, pin("1234"), {}, credential).status == Status::Ok);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: conformance SOCKET [CONTROL-SOCKET]\n");
        return 2;
    }
    if (!initSecrets())
        return 1;
    socketPath = argv[1];
    if (argc > 2)
        controlPath = argv[2];
    return check::run(1, argv);
}
