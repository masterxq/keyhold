// SPDX-License-Identifier: GPL-3.0-or-later
// The three sockets of the backend android-tee (docs/android-tee.md), with a scripted other side.
#include "check.h"
#include "finger.h"
#include "gatekeeper.h"
#include "keymastersocket.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <map>
#include <thread>

using namespace keyhold;
using namespace keyhold::tee;

/// Answers every packet; an empty answer hangs up.
class OtherSide
{
public:
    using Answer = std::function<std::vector<std::string>(const std::string &)>;

    explicit OtherSide(Answer answer)
        : m_answer(std::move(answer))
    {
        char directory[] = "/tmp/android-test-XXXXXX";
        m_directory = mkdtemp(directory);
        path = m_directory + "/socket";
        sockaddr_un at{};
        at.sun_family = AF_UNIX;
        strncpy(at.sun_path, path.c_str(), sizeof at.sun_path - 1);
        m_listen = Fd(socket(AF_UNIX, SOCK_SEQPACKET, 0));
        bind(m_listen.get(), reinterpret_cast<const sockaddr *>(&at), sizeof at);
        listen(m_listen.get(), 8);
        m_thread = std::thread([this] { serve(); });
    }
    ~OtherSide()
    {
        m_stop = true;
        m_thread.join();
        unlink(path.c_str());
        rmdir(m_directory.c_str());
    }
    std::string path;
    std::atomic<int> guests = 0;

private:
    void serve()
    {
        std::map<int, Fd> open;
        while (!m_stop) {
            std::vector<pollfd> fds{{m_listen.get(), POLLIN, 0}};
            for (const auto &[fd, owner] : open)
                fds.push_back({fd, POLLIN, 0});
            if (poll(fds.data(), fds.size(), 20) <= 0)
                continue;
            for (size_t i = 1; i < fds.size(); ++i) {
                char buffer[2048];
                if (!fds[i].revents)
                    continue;
                const ssize_t size = recv(fds[i].fd, buffer, sizeof buffer, 0);
                std::vector<std::string> answers;
                if (size > 0)
                    answers = m_answer(std::string(buffer, size_t(size)));
                for (const std::string &answer : answers)
                    if (send(fds[i].fd, answer.data(), answer.size(), MSG_NOSIGNAL) < 0)
                        break;
                if (answers.empty())
                    open.erase(fds[i].fd);
            }
            if (fds[0].revents) {
                Fd fd(accept(m_listen.get(), nullptr, nullptr));
                const int number = fd.get();
                open.emplace(number, std::move(fd));
            }
            guests = int(open.size());
        }
    }
    Answer m_answer;
    std::string m_directory;
    Fd m_listen;
    std::thread m_thread;
    std::atomic<bool> m_stop = false;
};

static FingerSensor::Event next(SocketFinger &finger, Bytes &token)
{
    pollfd ready{finger.fd(), POLLIN, 0};
    return poll(&ready, 1, 2000) > 0 ? finger.read(token) : FingerSensor::Event::None;
}

TEST(state_of_the_fingers)
{
    std::string state = "OK 18446744073709551615 7 4294967295 3";
    OtherSide peer([&](const std::string &) { return std::vector<std::string>{state}; });
    SocketFinger finger(peer.path);
    CHECK(finger.present());
    CHECK(finger.authenticatorId() == UINT64_MAX);
    const Bytes list = finger.fingerList();
    CHECK(list.size() == 12);
    state = "OK 18446744073709551615 3 7 4294967295";
    CHECK(finger.fingerList() == list); // the order says nothing
    state = "OK 5";
    CHECK(finger.present() && finger.authenticatorId() == 0 && finger.fingerList().empty());
    for (const char *bad : {"ERR unavailable", "OK", "OK x", "nonsense"}) {
        state = bad;
        CHECK(!finger.present());
    }
}

TEST(a_touch)
{
    const std::string hex(138, 'a');
    std::string asked;
    std::vector<std::string> events{"TOUCH", "NOMATCH", "TOUCH", "MATCH " + hex};
    OtherSide peer([&](const std::string &request) {
        asked = request;
        return events;
    });
    SocketFinger finger(peer.path);
    Bytes token;
    REQUIRE(finger.start(UINT64_MAX));
    CHECK(next(finger, token) == FingerSensor::Event::Touched);
    CHECK(asked == "AUTH 18446744073709551615");
    CHECK(next(finger, token) == FingerSensor::Event::NotRecognised);
    CHECK(next(finger, token) == FingerSensor::Event::Touched);
    CHECK(token.empty());
    CHECK(next(finger, token) == FingerSensor::Event::Matched);
    CHECK(token == Bytes(69, 0xaa));
    finger.cancel();
    for (int i = 0; i < 100 && peer.guests; ++i)
        usleep(10000);
    CHECK(peer.guests == 0); // that is what ends the detection
}

TEST(a_touch_that_cannot_be)
{
    std::vector<std::string> events;
    OtherSide peer([&](const std::string &) { return events; });
    SocketFinger finger(peer.path);
    // hung up, given up, a match without a whole token
    for (const std::string &event : {std::string(), std::string("END busy"), std::string("MATCH"), "MATCH " + std::string(136, 'a'),
                                     "MATCH " + std::string(138, 'x')}) {
        events = event.empty() ? std::vector<std::string>{} : std::vector{event};
        Bytes token;
        REQUIRE(finger.start(1));
        CHECK(next(finger, token) == FingerSensor::Event::Gone);
        CHECK(token.empty());
    }
    SocketFinger nobody("/nonexistent/socket");
    CHECK(!nobody.start(1) && !nobody.present());
}

static std::string packet(int32_t code, size_t size = 0)
{
    return std::string(reinterpret_cast<const char *>(&code), sizeof code) + std::string(size, 'h');
}

TEST(gatekeeper_answers)
{
    std::string answer, asked;
    OtherSide peer([&](const std::string &request) {
        asked = request;
        return answer.empty() ? std::vector<std::string>{} : std::vector{answer};
    });
    SocketGatekeeper gatekeeper(peer.path);
    Bytes handle, token;
    answer = packet(0, 58);
    CHECK(gatekeeper.enroll(7, view("1234"), handle).code == GkAnswer::Ok);
    CHECK(handle.size() == 58 && gatekeeper.secureUserId(handle) == 0x6868686868686868);
    CHECK(asked == std::string("\1\0\0\0\7\0\0\0\0\0\0\0\0\0\0\0\4\0\0\0\0\0\0\0", 24) + "1234");
    answer = packet(0, 57);
    CHECK(gatekeeper.enroll(7, view("1234"), handle).code == GkAnswer::NoAnswer);
    answer = packet(0, 69);
    CHECK(gatekeeper.verify(7, 0x0102030405060708, Bytes(58, 'h'), view("1234"), token).code == GkAnswer::Ok && token.size() == 69);
    CHECK(asked == std::string("\2\0\0\0\7\0\0\0\10\7\6\5\4\3\2\1\4\0\0\0\72\0\0\0", 24) + "1234" + std::string(58, 'h'));
    answer = packet(0, 68);
    CHECK(gatekeeper.verify(7, 1, Bytes(58, 'h'), view("1234"), token).code == GkAnswer::NoAnswer);
    answer = packet(30000);
    const GkAnswer wait = gatekeeper.verify(7, 1, Bytes(58, 'h'), view("1234"), token);
    CHECK(wait.code == GkAnswer::Retry && wait.retryMs == 30000);
    answer = packet(-1);
    CHECK(gatekeeper.verify(7, 1, Bytes(58, 'h'), view("1234"), token).code == GkAnswer::Wrong);
    CHECK(gatekeeper.remove(7));
    CHECK(gatekeeper.enroll(7, view("1234"), handle).code == GkAnswer::NoAnswer);
    // a fault is never a wrong PIN
    for (const std::string &bad : {packet(-3), std::string("ab"), std::string()}) {
        answer = bad;
        CHECK(gatekeeper.verify(7, 1, Bytes(58, 'h'), view("1234"), token).code == GkAnswer::NoAnswer);
        CHECK(!gatekeeper.remove(7));
    }
    answer = packet(0);
    CHECK(gatekeeper.remove(7)); // on a new connection
}

TEST(keymaster_answers)
{
    std::string answer, asked;
    OtherSide peer([&](const std::string &request) {
        asked = request;
        return answer.empty() ? std::vector<std::string>{} : std::vector{answer};
    });
    SocketKeymaster keymaster(peer.path);
    const std::string blob(427, 'b');
    answer = packet(0);
    CHECK(keymaster.hardware() && asked == std::string("\1\0\0\0", 4));

    Import import;
    import.key = Secret(View(Bytes(32, 'k')));
    import.secureUserId = 0x0102030405060708;
    import.authType = AuthType::Fingerprint;
    Bytes made;
    answer = packet(0, 427);
    CHECK(keymaster.importKey(import, made) == KmError::Ok && made.size() == 427);
    CHECK(asked == std::string("\2\0\0\0\2\0\0\0\10\7\6\5\4\3\2\1", 16) + std::string(32, 'k'));
    answer = packet(0);
    CHECK(keymaster.importKey(import, made) == KmError::NoAnswer);

    answer = packet(0, 427);
    CHECK(keymaster.upgradeKey(view(blob), made) == KmError::Ok && asked == std::string("\3\0\0\0", 4) + blob);

    uint64_t operation = 0;
    answer = packet(0, 8);
    CHECK(keymaster.beginDecrypt(view(blob), Bytes(12, 'n'), operation) == KmError::Ok && operation == 0x6868686868686868);
    CHECK(asked == std::string("\4\0\0\0", 4) + std::string(12, 'n') + blob);
    for (const std::string &bad : {packet(0, 7), packet(0) + std::string(8, '\0')}) {
        answer = bad;
        CHECK(keymaster.beginDecrypt(view(blob), Bytes(12, 'n'), operation) == KmError::NoAnswer);
    }

    Secret plain;
    answer = packet(0, 32);
    CHECK(keymaster.finish(0x0102030405060708, Bytes(48, 'c'), Bytes(69, 't'), plain) == KmError::Ok && plain.size() == 32);
    CHECK(asked == std::string("\5\0\0\0\10\7\6\5\4\3\2\1", 12) + std::string(69, 't') + std::string(48, 'c'));
    answer = packet(0);
    CHECK(keymaster.finish(1, Bytes(48, 'c'), Bytes(68, 't'), plain) == KmError::KeyUserNotAuthenticated);
    CHECK(asked == std::string("\6\0\0\0\1\0\0\0\0\0\0\0", 12));

    // what it says about a key goes through, on the same connection
    for (const KmError error : {KmError::InvalidKeyBlob, KmError::KeyRequiresUpgrade, KmError::TooManyOperations, KmError::NoAnswer}) {
        answer = packet(int32_t(error));
        CHECK(keymaster.beginDecrypt(view(blob), Bytes(12, 'n'), operation) == error);
        CHECK(peer.guests == 1);
    }
    // hung up, too short, too long: nothing about the key
    for (const std::string &bad : {std::string(), std::string("ab"), packet(0, 9000)}) {
        answer = bad;
        CHECK(keymaster.beginDecrypt(view(blob), Bytes(12, 'n'), operation) == KmError::NoAnswer);
        CHECK(!keymaster.hardware());
    }
    answer = packet(0);
    CHECK(keymaster.hardware()); // on a new connection
    SocketKeymaster nobody("/nonexistent/socket");
    CHECK(!nobody.hardware());
    nobody.abort(1);
}

int main(int argc, char **argv)
{
    return initSecrets() ? check::run(argc, argv) : 1;
}
