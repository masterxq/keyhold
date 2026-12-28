// SPDX-License-Identifier: GPL-3.0-or-later
// The vault against the real backend processes and an account in memory, with an end at every crash point.
#include "check.h"
#include "code.h"
#include "crashpoint.h"
#include "vault.h"

#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

using namespace keyhold;
namespace fs = std::filesystem;

static constexpr uint32_t Uid = 1000;

static Secret pin(const std::string &text)
{
    return Secret(view(text));
}

struct FakeAccount : Account {
    std::string password = "1111";
    bool answers = true;
    bool refusesChange = false;
    bool losesAnswer = false;

    AccountState state(uint32_t) override
    {
        return !answers ? AccountState::Unknown : password.empty() ? AccountState::NoPassword : AccountState::HasPassword;
    }
    wire::Status check(uint32_t, const Secret &pin) override
    {
        if (!answers)
            return wire::Status::Unavailable;
        return !password.empty() && pin.text() == password ? wire::Status::Ok : wire::Status::WrongPin;
    }
    wire::Status change(uint32_t, const Secret &old, const Secret &pin) override
    {
        if (!answers || refusesChange)
            return wire::Status::Unavailable;
        if (old.text() != password)
            return wire::Status::WrongPin;
        CRASH_POINT("account-before");
        password = pin.text();
        CRASH_POINT("account-after");
        return losesAnswer ? wire::Status::Unavailable : wire::Status::Ok;
    }
};

struct Crash {
};

struct Bench {
    fs::path work;
    std::vector<pid_t> children;
    FakeAccount account;
    std::string configured = "simulator";
    std::unique_ptr<Vault> vault;
    int walletOpened = 0;

    Bench()
    {
        char name[] = "/tmp/keyhold-XXXXXX";
        work = mkdtemp(name);
        fs::create_directory(work / "state");
        for (const char *backend : {"software", "simulator"}) {
            fs::create_directory(work / backend);
            start(backend);
        }
        restart();
    }
    ~Bench()
    {
        setCrashHandler({});
        for (const pid_t child : children) {
            kill(child, SIGKILL);
            waitpid(child, nullptr, 0);
        }
        fs::remove_all(work);
    }
    std::string socketOf(const std::string &backend) const { return work / (backend + ".sock"); }

    void start(const std::string &backend)
    {
        const std::string binary = BIN_DIR "/keyhold-" + backend;
        const std::string state = work / backend;
        const std::string control = work / "control";
        const pid_t child = fork();
        if (child == 0) {
            if (backend == "simulator")
                execl(binary.c_str(), binary.c_str(), socketOf(backend).c_str(), state.c_str(), control.c_str(), nullptr);
            else
                execl(binary.c_str(), binary.c_str(), socketOf(backend).c_str(), state.c_str(), nullptr);
            _exit(127);
        }
        children.push_back(child);
        for (int i = 0; i < 200 && !Channel::connect(socketOf(backend)); ++i)
            usleep(10000);
    }

    // what a new start of the service finds; the sealed session is not handed over
    void restart()
    {
        Settings settings;
        settings.stateDirectory = work / "state";
        settings.backend = configured;
        settings.backendSocket = [this](const std::string &name) {
            return socketOf(name);
        };
        settings.backendTimeoutMs = 400;
        settings.walletOpened = [this](uint32_t) {
            ++walletOpened;
        };
        vault = std::make_unique<Vault>(std::move(settings), account);
    }

    std::string control(const std::string &line)
    {
        sockaddr_un to{};
        to.sun_family = AF_UNIX;
        strncpy(to.sun_path, (work / "control").c_str(), sizeof to.sun_path - 1);
        const Fd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        char answer[512];
        if (connect(fd.get(), reinterpret_cast<const sockaddr *>(&to), sizeof to) != 0
            || write(fd.get(), line.data(), line.size()) < 0)
            return {};
        const ssize_t size = read(fd.get(), answer, sizeof answer);
        return size > 0 ? std::string(answer, size_t(size - 1)) : std::string();
    }

    Result unlock(const std::string &with) { return vault->unlock(Uid, pin(with)).result; }
    std::string wallet()
    {
        Secret password;
        return vault->walletPassword(Uid, password).ok() ? std::string(password.text()) : std::string();
    }
    static KeyRequest request(KeyRequest::Action action, const std::string &name = "vault", const std::string &app = "org.app")
    {
        KeyRequest request;
        request.action = action;
        request.app = app;
        request.name = name;
        return request;
    }
    Result withPin(const KeyRequest &request, const std::string &with, std::string *key = nullptr)
    {
        const Result planned = vault->prepare(Uid, request).answer.result;
        if (planned != Result::Ok)
            return planned;
        Secret secret;
        const Result result = vault->approveWithPin(Uid, request, pin(with), secret).result;
        if (key)
            *key = secret.text();
        return result;
    }
    std::string create(const std::string &with, const std::string &name = "vault", const std::string &app = "org.app")
    {
        std::string key;
        CHECK(withPin(request(KeyRequest::Create, name, app), with, &key) == Result::Ok);
        CHECK(key.size() == 32);
        return key;
    }
    std::string get(const std::string &with, const std::string &name = "vault", const std::string &app = "org.app")
    {
        std::string key;
        return withPin(request(KeyRequest::Get, name, app), with, &key) == Result::Ok ? key : std::string();
    }
    // the way through the finger, as the prompt does it
    std::string getWithFinger()
    {
        const auto plan = vault->prepare(Uid, request(KeyRequest::Get));
        if (!plan.answer.ok() || plan.fingerBlob.empty())
            return {};
        backend::Client client(plan.backendSocket, 2000);
        uint32_t operation = 0;
        if (client.begin(plan.fingerBlob, operation) != wire::Status::Ok || client.awaitFinger(operation) != wire::Status::Ok)
            return {};
        control("finger match");
        while (true) {
            const auto event = client.nextEvent(2000);
            if (event == backend::FingerEvent::Matched)
                break;
            if (event != backend::FingerEvent::Touched)
                return {};
        }
        Secret wrappingKey;
        Secret key;
        if (client.finish(operation, wrappingKey) != wire::Status::Ok
            || !vault->approveWithFinger(Uid, request(KeyRequest::Get), wrappingKey, key).ok())
            return {};
        return std::string(key.text());
    }
    std::string code(const std::string &with)
    {
        Secret shown;
        CHECK(vault->beginRecovery(Uid, pin(with), shown).ok());
        CHECK(vault->confirmRecovery(Uid, 1, Secret(View(shown).subspan(5, 4))).ok());
        return std::string(shown.text());
    }
    bool stateContains(const std::string &text)
    {
        for (const auto &entry : fs::directory_iterator(work / "state")) {
            std::ifstream in(entry.path());
            const std::string content((std::istreambuf_iterator<char>(in)), {});
            if (content.find(text) != std::string::npos)
                return true;
        }
        return false;
    }
    int files() { return int(std::distance(fs::directory_iterator(work / "state"), fs::directory_iterator())); }
};

TEST(wallet_password_comes_with_the_first_pin_and_stays)
{
    Bench bench;
    Secret password;
    CHECK(bench.vault->walletPassword(Uid, password).result == Result::Waiting);
    CHECK(bench.unlock("9999") == Result::WrongPin);
    CHECK(bench.vault->walletPassword(Uid, password).result == Result::Waiting);
    CHECK(bench.files() == 0);
    CHECK(bench.unlock("1111") == Result::Ok);
    const std::string wallet = bench.wallet();
    CHECK(wallet.size() == 43 && bench.walletOpened == 1);
    bench.restart();
    CHECK(bench.wallet().empty());
    CHECK(bench.unlock("1111") == Result::Ok);
    CHECK(bench.wallet() == wallet);
    CHECK(!bench.stateContains(wallet) && !bench.stateContains("1111\""));
}

TEST(wrong_pins_from_the_unlock_socket_cost_the_backend_nothing)
{
    Bench bench;
    bench.unlock("1111");
    const std::string before = bench.control("state");
    for (int i = 0; i < 20; ++i)
        CHECK(bench.unlock("9999") == Result::WrongPin);
    CHECK(bench.control("state") == before);
    bench.restart();
    CHECK(bench.unlock("1111") == Result::Ok);
}

TEST(later_unlocks_leave_the_backend_alone)
{
    Bench bench;
    bench.control("finger add");
    bench.unlock("1111");
    const auto verifies = [&] {
        const std::string state = bench.control("state");
        return state.substr(state.find("verify="));
    };
    const std::string before = verifies();
    CHECK(bench.unlock("1111") == Result::Ok);
    CHECK(verifies() == before);
}

TEST(wallet_without_any_backend)
{
    Bench bench;
    for (const char *fault : {"tee off", "hang enroll", "hang begin"}) {
        bench.control("ok");
        bench.control(fault);
        bench.restart();
        CHECK(bench.unlock("1111") == Result::Ok);
        CHECK(!bench.wallet().empty());
        bench.control("ok");
    }
    // it works as soon as the hardware is back, without another unlock
    const std::string key = bench.create("1111");
    CHECK(bench.get("1111") == key);
}

TEST(account_without_password)
{
    Bench bench;
    bench.account.password.clear();
    const std::string wallet = bench.wallet();
    CHECK(wallet.size() == 43 && bench.stateContains("unprotected"));
    CHECK(bench.withPin(Bench::request(KeyRequest::Create), "1111") == Result::NotSetUp);
    bench.restart();
    CHECK(bench.wallet() == wallet);
    // the first PIN protects it
    bench.account.password = "1111";
    CHECK(bench.wallet().empty());
    CHECK(bench.unlock("1111") == Result::Ok);
    CHECK(bench.wallet() == wallet);
    CHECK(!bench.stateContains("unprotected"));
    bench.restart();
    bench.account.answers = false;
    Secret password;
    const Answer answer = bench.vault->walletPassword(Uid, password);
    CHECK(answer.result == Result::Waiting && answer.seconds > 0);
}

TEST(keys)
{
    Bench bench;
    bench.unlock("1111");
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::NotFound);
    const std::string key = bench.create("1111");
    CHECK(bench.withPin(Bench::request(KeyRequest::Create), "1111") == Result::Exists);
    auto replace = Bench::request(KeyRequest::Create);
    replace.replaceLost = true;
    CHECK(bench.withPin(replace, "1111") == Result::Exists);
    CHECK(bench.get("1111") == key);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "2222") == Result::WrongPin);
    CHECK(bench.get("1111", "vault", "org.other").empty());
    const std::string other = bench.create("1111", "vault", "org.other");
    CHECK(other != key);
    bench.restart();
    CHECK(bench.get("1111") == key); // without an unlock before
    CHECK(!bench.wallet().empty()); // which this makes up for
    CHECK(bench.withPin(Bench::request(KeyRequest::Delete), "1111") == Result::Ok);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::NotFound);
    CHECK(bench.get("1111", "vault", "org.other") == other);
}

TEST(key_swapped_in_the_store_does_not_open)
{
    Bench bench;
    bench.unlock("1111");
    bench.create("1111", "vault", "org.app");
    bench.create("1111", "vault", "org.bad");
    store::Directory directory(bench.work / "state");
    store::User user;
    directory.load(Uid, user);
    std::swap(user.keys[0].box, user.keys[1].box);
    directory.save(Uid, user, store::Previous::Keep);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::Unavailable);
}

TEST(finger)
{
    Bench bench;
    const auto hint = [&] {
        const auto plan = bench.vault->prepare(Uid, Bench::request(KeyRequest::Get));
        CHECK(plan.answer.ok() && plan.fingerBlob.empty());
        return plan.hint;
    };
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    CHECK(hint() == FingerHint::NoFinger);
    bench.control("finger add");
    CHECK(hint() == FingerHint::Changed);
    CHECK(bench.get("1111") == key);
    CHECK(bench.getWithFinger() == key);
    CHECK(bench.getWithFinger() == key);
    bench.control("finger add");
    CHECK(hint() == FingerHint::Changed);
    CHECK(bench.unlock("1111") == Result::Ok); // the PIN of the lock screen is as good
    CHECK(bench.getWithFinger() == key);
    bench.control("sensor off");
    CHECK(hint() == FingerHint::Sensor);
    bench.control("ok");
    CHECK(bench.getWithFinger() == key);
    bench.restart();
    bench.control("reboot");
    CHECK(hint() == FingerHint::FirstPin);
    CHECK(bench.unlock("1111") == Result::Ok);
    CHECK(bench.getWithFinger() == key);
    // the PIN is what counts after a change of the PIN too
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
    CHECK(bench.getWithFinger() == key);
}

TEST(session_goes_on_after_a_restart_of_the_service)
{
    Bench bench;
    bench.control("finger add");
    CHECK(bench.vault->session(Uid).empty());
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    Secret session = bench.vault->session(Uid);
    bench.restart();
    bench.vault->restoreSession(Uid, session);
    CHECK(bench.wallet() == wallet && bench.getWithFinger() == key);
    bench.restart();
    bench.vault->restoreSession(Uid + 1, session);
    CHECK(!bench.vault->unlocked(Uid) && !bench.vault->unlocked(Uid + 1));
    bench.vault->restoreSession(Uid, View(session).first(20));
    CHECK(!bench.vault->unlocked(Uid));
}

TEST(lockout_of_the_backend_and_of_the_account)
{
    Bench bench;
    bench.unlock("1111");
    bench.create("1111");
    Secret key;
    Answer answer;
    for (int i = 0; i < 5; ++i)
        answer = bench.vault->approveWithPin(Uid, Bench::request(KeyRequest::Get), pin("9999"), key);
    CHECK(answer.result == Result::LockedOut && answer.seconds > 0 && answer.seconds <= 30);
    CHECK(bench.vault->approveWithPin(Uid, Bench::request(KeyRequest::Get), pin("1111"), key).result == Result::LockedOut);
    CHECK(bench.unlock("1111") == Result::Ok); // not the wallet
    bench.control("clock 31");
    CHECK(!bench.get("1111").empty());
    for (int i = 0; i < 5; ++i)
        answer = bench.vault->changePin(Uid, pin("9999"), pin("2222"));
    CHECK(answer.result == Result::LockedOut);
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).result == Result::LockedOut);
    CHECK(bench.account.password == "1111");
}

TEST(pin_change)
{
    Bench bench;
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    CHECK(bench.vault->changePin(Uid, pin("9999"), pin("2222")).result == Result::WrongPin);
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("")).result == Result::InvalidArgument);
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("1111")).ok());
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
    CHECK(bench.account.password == "2222");
    CHECK(bench.get("2222") == key);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::WrongPin);
    CHECK(!bench.stateContains("pin-next") && !bench.stateContains("pin-note"));
    bench.restart();
    CHECK(bench.unlock("2222") == Result::Ok && bench.wallet() == wallet);
    // refused by the account: nothing changes
    bench.account.refusesChange = true;
    CHECK(bench.vault->changePin(Uid, pin("2222"), pin("3333")).result == Result::Unavailable);
    CHECK(!bench.stateContains("pin-next"));
    bench.restart();
    CHECK(bench.unlock("2222") == Result::Ok && bench.get("2222") == key);
    CHECK(!bench.stateContains("pin-note"));
    // done, but the answer got lost
    bench.account.refusesChange = false;
    bench.account.losesAnswer = true;
    CHECK(bench.vault->changePin(Uid, pin("2222"), pin("3333")).ok());
    bench.restart();
    CHECK(bench.unlock("3333") == Result::Ok && bench.wallet() == wallet && bench.get("3333") == key);
}

TEST(pin_change_before_the_first_unlock)
{
    Bench bench;
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
    const std::string wallet = bench.wallet();
    bench.restart();
    CHECK(bench.unlock("2222") == Result::Ok && bench.wallet() == wallet && !wallet.empty());
}

TEST(pin_changes_while_the_backend_is_silent)
{
    for (const char *fault : {"tee off", "hang enroll"}) {
        for (const bool restarts : {false, true}) {
            Bench bench;
            bench.control("finger add");
            bench.unlock("1111");
            const std::string key = bench.create("1111");
            const std::string wallet = bench.wallet();
            bench.control(fault);
            std::string now = "1111";
            for (const char *next : {"2222", "3333", "4444"}) {
                CHECK(bench.vault->changePin(Uid, pin(now), pin(next)).ok());
                now = next;
                if (restarts) {
                    bench.restart();
                    CHECK(bench.unlock(now) == Result::Ok);
                }
                CHECK(bench.wallet() == wallet);
            }
            CHECK(bench.stateContains("pin-note"));
            bench.control("ok");
            if (restarts) {
                CHECK(bench.unlock("4444") == Result::Ok); // the next PIN anywhere
                CHECK(!bench.stateContains("pin-note"));
            }
            CHECK(bench.get("4444") == key);
            CHECK(!bench.stateContains("pin-note"));
            CHECK(bench.getWithFinger() == key);
        }
    }
}

TEST(pin_changed_back_while_the_backend_is_silent)
{
    Bench bench;
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    bench.control("tee off");
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
    CHECK(bench.vault->changePin(Uid, pin("2222"), pin("1111")).ok());
    bench.control("ok");
    CHECK(bench.get("1111") == key && !bench.stateContains("pin-note"));
}

// Runs the action once per crash point it passes (and per time it passes it), each time from the same start and with an
// end at that point, and lets the check look at what a restart finds.
static void atEveryPoint(const std::function<void(Bench &)> &before, const std::function<void(Bench &)> &action,
                         const std::function<void(Bench &, const std::string &)> &after, const std::set<std::string> &expected)
{
    std::set<std::string> seen;
    for (int stop = 0;; ++stop) {
        Bench bench;
        before(bench);
        int count = 0;
        std::string point;
        setCrashHandler([&](const char *name) {
            if (count++ == stop) {
                point = name;
                throw Crash();
            }
        });
        try {
            action(bench);
        } catch (const Crash &) {
        }
        setCrashHandler({});
        if (point.empty()) {
            printf("       %d ends\n", stop);
            break;
        }
        seen.insert(point);
        bench.restart();
        const int failures = check::failures();
        after(bench, point);
        if (check::failures() != failures)
            printf("       after an end at %s (%d)\n", point.c_str(), stop);
    }
    for (const std::string &name : expected) {
        if (!seen.contains(name)) {
            printf("       never at %s\n", name.c_str());
            CHECK(false);
        }
    }
}

TEST(crash_during_a_pin_change)
{
    for (const bool silent : {false, true}) {
        std::string key;
        std::string wallet;
        std::set<std::string> points = {"store-backup", "store-write", "store-saved", "pin-prepared", "account-before",
                                        "account-after", "pin-account-changed", "pin-committed"};
        if (!silent)
            points.insert("backend-enrolled");
        atEveryPoint(
            [&](Bench &bench) {
                bench.unlock("1111");
                key = bench.create("1111");
                wallet = bench.wallet();
                if (silent)
                    bench.control("tee off");
            },
            [](Bench &bench) {
                bench.vault->changePin(Uid, pin("1111"), pin("2222"));
            },
            [&](Bench &bench, const std::string &) {
                bench.control("ok");
                const std::string now = bench.account.password;
                CHECK(now == "1111" || now == "2222");
                // once by the prompt of an application right away, once by the lock screen
                if (silent)
                    CHECK(bench.get(now) == key);
                CHECK(bench.unlock(now) == Result::Ok);
                CHECK(bench.wallet() == wallet && bench.get(now) == key);
                CHECK(!bench.stateContains("pin-next") && !bench.stateContains("pin-note"));
                CHECK(bench.vault->changePin(Uid, pin(now), pin("3333")).ok());
                bench.restart();
                CHECK(bench.unlock("3333") == Result::Ok && bench.wallet() == wallet && bench.get("3333") == key);
            },
            points);
    }
}

TEST(crash_while_a_silent_change_is_made_up_for)
{
    std::string key;
    atEveryPoint(
        [&](Bench &bench) {
            bench.unlock("1111");
            key = bench.create("1111");
            bench.control("tee off");
            bench.vault->changePin(Uid, pin("1111"), pin("2222"));
            bench.control("ok");
        },
        [](Bench &bench) {
            bench.unlock("2222");
        },
        [&](Bench &bench, const std::string &) {
            CHECK(bench.unlock("2222") == Result::Ok && bench.get("2222") == key && !bench.stateContains("pin-note"));
        },
        {"backend-enrolled", "store-write"});
}

TEST(crash_during_the_first_unlock)
{
    atEveryPoint(
        [](Bench &) {
        },
        [](Bench &bench) {
            bench.unlock("1111");
        },
        [](Bench &bench, const std::string &) {
            CHECK(bench.unlock("1111") == Result::Ok);
            const std::string wallet = bench.wallet();
            const std::string key = bench.create("1111");
            bench.restart();
            CHECK(bench.unlock("1111") == Result::Ok && bench.wallet() == wallet && bench.get("1111") == key);
        },
        {"store-write", "store-saved", "backend-enrolled"});
}

TEST(crash_while_a_key_is_made_or_removed)
{
    std::string old;
    const auto before = [&](Bench &bench) {
        bench.unlock("1111");
        old = bench.create("1111", "old");
    };
    atEveryPoint(
        before,
        [](Bench &bench) {
            bench.create("1111", "new");
        },
        [&](Bench &bench, const std::string &) {
            CHECK(bench.get("1111", "old") == old);
            const Result result = bench.withPin(Bench::request(KeyRequest::Get, "new"), "1111");
            CHECK(result == Result::Ok || result == Result::NotFound);
        },
        {"store-write", "store-saved"});
    atEveryPoint(
        before,
        [](Bench &bench) {
            bench.withPin(Bench::request(KeyRequest::Delete, "old"), "1111");
        },
        [&](Bench &bench, const std::string &point) {
            const Result result = bench.withPin(Bench::request(KeyRequest::Get, "old"), "1111");
            CHECK(result == (point == "store-saved" ? Result::NotFound : Result::Ok));
        },
        {"store-write", "store-saved"});
}

TEST(recovery_code)
{
    Bench bench;
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    auto secretOnly = Bench::request(KeyRequest::Create, "private");
    secretOnly.recoverable = false;
    CHECK(bench.withPin(secretOnly, "1111") == Result::Ok);
    const std::string wallet = bench.wallet();

    Secret shown;
    CHECK(bench.vault->beginRecovery(Uid, pin("9999"), shown).result == Result::WrongPin);
    CHECK(bench.vault->confirmRecovery(Uid, 0, pin("0000")).result == Result::NotFound);
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), shown).ok());
    CHECK(!bench.vault->status(Uid).recoverySet);
    CHECK(bench.vault->confirmRecovery(Uid, 0, pin("U")).result == Result::WrongCode);
    CHECK(bench.vault->confirmRecovery(Uid, 0, Secret(View(shown).first(4))).ok());
    CHECK(bench.vault->status(Uid).recoverySet);
    CHECK(!bench.stateContains(std::string(shown.text())));
    const std::string late = bench.create("1111", "late");

    // the hardware forgets its keys
    bench.control("wipe");
    bench.restart();
    CHECK(bench.unlock("1111") == Result::Ok && bench.wallet() == wallet);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::KeyLost);
    CHECK(bench.vault->status(Uid).lost && bench.vault->status(Uid).lostKeys.size() == 3);

    Vault::Restored restored;
    std::string typo(shown.text());
    typo[0] = typo[0] == '7' ? '8' : '7';
    CHECK(bench.vault->restore(Uid, pin(typo), pin("1111"), restored).result == Result::BadCode);
    CHECK(bench.vault->restore(Uid, code::generate(), pin("1111"), restored).result == Result::WrongCode);
    CHECK(bench.vault->restore(Uid, shown, pin("9999"), restored).result == Result::WrongPin);
    CHECK(bench.vault->restore(Uid, shown, pin("1111"), restored).ok());
    CHECK(restored.wallet && restored.keys == 2 && restored.missing == 1);
    CHECK(bench.get("1111") == key && bench.get("1111", "late") == late);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get, "private"), "1111") == Result::KeyLost);
    bench.restart();
    CHECK(bench.unlock("1111") == Result::Ok && bench.get("1111") == key && bench.wallet() == wallet);
    // no new code while something is lost, as that would end the old one
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), shown).result == Result::KeyLost);
    CHECK(bench.vault->startOver(Uid, pin("1111")).ok());
    CHECK(!bench.vault->status(Uid).lost && bench.get("1111") == key && bench.wallet() == wallet);
}

TEST(new_code_ends_the_old_one)
{
    Bench bench;
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    const std::string first = bench.code("1111");
    Secret unconfirmed;
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), unconfirmed).ok());
    bench.vault->cancelRecovery(Uid);
    CHECK(bench.vault->confirmRecovery(Uid, 0, Secret(View(unconfirmed).first(4))).result == Result::NotFound);
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, pin(first), pin("1111"), restored).ok());
    const std::string second = bench.code("1111");
    CHECK(bench.vault->restore(Uid, pin(first), pin("1111"), restored).result == Result::WrongCode);
    bench.control("wipe");
    bench.restart();
    CHECK(bench.vault->restore(Uid, pin(second), pin("1111"), restored).ok() && restored.keys == 1);
    CHECK(bench.get("1111") == key);
}

TEST(crash_while_the_code_changes)
{
    std::string key;
    std::string first;
    std::string second;
    atEveryPoint(
        [&](Bench &bench) {
            bench.unlock("1111");
            key = bench.create("1111");
            first = bench.code("1111");
        },
        [&](Bench &bench) {
            Secret shown;
            bench.vault->beginRecovery(Uid, pin("1111"), shown);
            second = shown.text();
            bench.vault->confirmRecovery(Uid, 0, Secret(View(shown).first(4)));
        },
        [&](Bench &bench, const std::string &) {
            bench.control("wipe");
            Vault::Restored restored;
            const bool one = bench.vault->restore(Uid, pin(first), pin("1111"), restored).ok();
            const bool two = bench.vault->restore(Uid, pin(second), pin("1111"), restored).ok();
            CHECK(one != two);
            CHECK(bench.get("1111") == key);
        },
        {"store-write", "store-saved"});
}

TEST(crash_while_restoring)
{
    std::string key;
    std::string code;
    atEveryPoint(
        [&](Bench &bench) {
            bench.unlock("1111");
            key = bench.create("1111");
            code = bench.code("1111");
            bench.control("wipe");
            bench.restart();
        },
        [&](Bench &bench) {
            Vault::Restored restored;
            bench.vault->restore(Uid, pin(code), pin("1111"), restored);
        },
        [&](Bench &bench, const std::string &) {
            Vault::Restored restored;
            CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok());
            CHECK(bench.get("1111") == key);
        },
        {"store-write", "store-saved", "backend-enrolled"});
}

TEST(forgotten_pin_and_another_device)
{
    Bench bench;
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    const std::string code = bench.code("1111");
    // another device: a copy of the store, other hardware, another PIN
    Bench other;
    other.account.password = "5555";
    fs::copy(bench.work / "state", other.work / "state", fs::copy_options::recursive | fs::copy_options::overwrite_existing);
    other.restart();
    CHECK(other.unlock("5555") == Result::WrongPin && other.wallet().empty());
    Vault::Restored restored;
    CHECK(other.vault->restore(Uid, pin(code), pin("5555"), restored).ok());
    CHECK(restored.wallet && restored.keys == 1 && restored.missing == 0);
    CHECK(other.wallet() == wallet && other.get("5555") == key);
    other.restart();
    CHECK(other.unlock("5555") == Result::Ok && other.wallet() == wallet && other.get("5555") == key);
}

TEST(a_silent_backend_never_costs_a_key)
{
    Bench bench;
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    const std::string code = bench.code("1111");
    for (const char *fault : {"tee off", "fail begin 1", "fail finish 1", "fail verify 1", "fail begin -1000", "hang begin"}) {
        bench.control(fault);
        bench.restart();
        CHECK(bench.unlock("1111") == Result::Ok && !bench.wallet().empty());
        CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::Unavailable);
        CHECK(bench.withPin(Bench::request(KeyRequest::Create), "1111") == Result::Exists);
        CHECK(!bench.vault->status(Uid).lost);
        Vault::Restored restored;
        CHECK(bench.vault->startOver(Uid, pin("1111")).ok());
        CHECK(!bench.stateContains("software"));
        CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok());
        bench.control("ok");
        CHECK(bench.get("1111") == key);
    }
}

TEST(restoring_without_the_hardware)
{
    for (const bool recreated : {false, true}) {
        Bench bench;
        bench.control("finger add");
        bench.unlock("1111");
        const std::string key = bench.create("1111");
        auto secretOnly = Bench::request(KeyRequest::Create, "private");
        secretOnly.recoverable = false;
        std::string own;
        CHECK(bench.withPin(secretOnly, "1111", &own) == Result::Ok);
        const std::string wallet = bench.wallet();
        const std::string code = bench.code("1111");
        bench.control("tee off");
        bench.restart();
        CHECK(bench.unlock("1111") == Result::Ok);
        CHECK(bench.vault->status(Uid).backend == "simulator");
        Vault::Restored restored;
        CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok());
        CHECK(restored.keys == 1 && restored.missing == 1);
        CHECK(bench.vault->status(Uid).backend == "software");
        CHECK(bench.vault->status(Uid).capabilities.pin == backend::Level::Software);
        CHECK(bench.get("1111") == key);
        const std::string late = bench.create("1111", "late");
        // life goes on
        CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
        CHECK(bench.vault->changePin(Uid, pin("2222"), pin("3333")).ok());
        bench.restart();
        CHECK(bench.unlock("3333") == Result::Ok && bench.get("3333") == key);
        CHECK(bench.withPin(secretOnly, "3333") == Result::Exists);
        // and one day it is back, with what it had or without
        if (recreated)
            bench.control("wipe");
        bench.control("ok");
        CHECK(bench.unlock("3333") == Result::Ok);
        CHECK(bench.vault->status(Uid).backend == "simulator");
        CHECK(!bench.stateContains("software") && !bench.stateContains("wrap-before") && !bench.stateContains("pin-note"));
        CHECK(bench.get("3333") == key && bench.get("3333", "late") == late && bench.getWithFinger() == key);
        CHECK(bench.get("3333", "private") == (recreated ? std::string() : own));
        CHECK(bench.wallet() == wallet);
        bench.restart();
        CHECK(bench.unlock("3333") == Result::Ok && bench.get("3333") == key);
    }
}

TEST(crash_while_the_hardware_is_given_up_or_comes_back)
{
    std::string key;
    std::string late;
    std::string code;
    const auto restore = [&](Bench &bench) {
        Vault::Restored restored;
        CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok());
    };
    const auto before = [&](Bench &bench) {
        bench.unlock("1111");
        key = bench.create("1111");
        code = bench.code("1111");
        bench.control("tee off");
    };
    atEveryPoint(
        before, restore,
        [&](Bench &bench, const std::string &) {
            restore(bench);
            CHECK(bench.get("1111") == key);
            bench.control("ok");
            CHECK(bench.unlock("1111") == Result::Ok && bench.get("1111") == key);
        },
        {"store-write", "backend-enrolled"});
    atEveryPoint(
        [&](Bench &bench) {
            before(bench);
            restore(bench);
            late = bench.create("1111", "late");
            bench.vault->changePin(Uid, pin("1111"), pin("2222"));
            bench.control("ok");
        },
        [](Bench &bench) {
            bench.unlock("2222");
        },
        [&](Bench &bench, const std::string &) {
            CHECK(bench.unlock("2222") == Result::Ok && bench.vault->status(Uid).backend == "simulator");
            CHECK(bench.get("2222") == key && bench.get("2222", "late") == late);
        },
        {"store-write", "backend-enrolled"});
}

TEST(pin_changed_elsewhere_with_the_one_before)
{
    // passwd: the program tells both
    for (const bool open : {false, true}) {
        Bench bench;
        bench.unlock("1111");
        const std::string key = bench.create("1111");
        const std::string wallet = bench.wallet();
        if (!open)
            bench.restart();
        bench.account.password = "2222";
        const Secret before = pin("1111");
        CHECK(bench.vault->unlock(Uid, pin("3333"), &before).result == Result::WrongPin);
        CHECK(bench.vault->unlock(Uid, pin("2222"), &before).ok());
        CHECK(bench.wallet() == wallet && bench.get("2222") == key && !bench.stateContains("pin-note"));
        bench.restart();
        CHECK(bench.unlock("2222") == Result::Ok && bench.wallet() == wallet);
    }
}

TEST(pin_changed_elsewhere_while_the_wallet_is_open)
{
    Bench bench;
    bench.control("finger add");
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    bench.account.password = "2222"; // root did it, nobody knows the one before
    const auto verifies = [&] {
        const std::string state = bench.control("state");
        return state.substr(state.find("verify="));
    };
    const std::string before = verifies();
    for (int i = 0; i < 8; ++i)
        CHECK(bench.unlock("2222") == Result::Ok);
    CHECK(verifies() == before); // no tries used up on a PIN that cannot be right
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "2222") == Result::Unavailable);
    // one finger, and the present PIN works as well
    CHECK(bench.getWithFinger() == key);
    CHECK(bench.get("2222") == key);
    bench.restart();
    CHECK(bench.unlock("2222") == Result::Ok && bench.wallet() == wallet && bench.get("2222") == key);
    store::User user;
    store::Directory(bench.work / "state").load(Uid, user);
    CHECK(!user.wrap->pinUnknown && user.wrap->nextCredential.empty());
    // twice in a row, and once in the settings, before a finger comes
    bench.account.password = "3333";
    CHECK(bench.unlock("3333") == Result::Ok);
    bench.account.password = "4444";
    CHECK(bench.unlock("4444") == Result::Ok);
    CHECK(bench.vault->changePin(Uid, pin("4444"), pin("5555")).ok());
    CHECK(bench.getWithFinger() == key && bench.get("5555") == key);
}

TEST(replacing_a_lost_key)
{
    Bench bench;
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    const std::string other = bench.create("1111", "vault", "org.other");
    const std::string code = bench.code("1111");
    bench.control("wipe");
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::KeyLost);
    CHECK(bench.withPin(Bench::request(KeyRequest::Create), "1111") == Result::Exists);
    auto replace = Bench::request(KeyRequest::Create);
    replace.replaceLost = true;
    CHECK(bench.withPin(replace, "9999") == Result::WrongPin);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::KeyLost);
    std::string fresh;
    CHECK(bench.withPin(replace, "1111", &fresh) == Result::Ok);
    CHECK(!fresh.empty() && fresh != key && bench.get("1111") == fresh);
    // the other application is as badly off as before, and as recoverable
    CHECK(bench.withPin(Bench::request(KeyRequest::Get, "vault", "org.other"), "1111") == Result::KeyLost);
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok() && restored.keys == 1);
    CHECK(bench.get("1111", "vault", "org.other") == other && bench.get("1111") == fresh);
}

TEST(deleting_a_lost_key)
{
    Bench bench;
    bench.unlock("1111");
    bench.create("1111");
    bench.control("wipe");
    CHECK(bench.withPin(Bench::request(KeyRequest::Delete), "9999") == Result::WrongPin);
    CHECK(bench.withPin(Bench::request(KeyRequest::Delete), "1111") == Result::Ok);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::NotFound);
    CHECK(!bench.create("1111").empty());
}

TEST(damaged_store)
{
    Bench bench;
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    bench.create("1111", "last");
    const fs::path file = bench.work / "state" / "1000.json";
    std::ofstream(file, std::ios::trunc) << "{";
    bench.restart();
    CHECK(bench.unlock("1111") == Result::Ok && bench.wallet() == wallet && bench.get("1111") == key);
    std::ofstream(file, std::ios::trunc) << "{";
    std::ofstream(bench.work / "state" / "1000.previous.json", std::ios::trunc) << "{";
    bench.restart();
    Secret password;
    CHECK(bench.unlock("1111") == Result::Unavailable);
    CHECK(bench.vault->walletPassword(Uid, password).result == Result::Unavailable);
    CHECK(bench.withPin(Bench::request(KeyRequest::Create), "1111") == Result::Unavailable);
    CHECK(bench.vault->status(Uid).lost);
    std::ifstream in(file);
    CHECK(std::string((std::istreambuf_iterator<char>(in)), {}) == "{"); // left for the recovery tool
    CHECK(bench.vault->startOver(Uid, pin("1111")).ok());
    CHECK(!bench.wallet().empty() && !bench.vault->status(Uid).lost && !bench.create("1111").empty());
}

TEST(another_backend_is_configured)
{
    Bench bench;
    bench.configured = "software";
    bench.restart();
    bench.unlock("1111");
    const std::string key = bench.create("1111");
    CHECK(bench.vault->status(Uid).backend == "software");
    bench.configured = "simulator";
    bench.control("tee off");
    bench.restart();
    CHECK(bench.unlock("1111") == Result::Ok && bench.get("1111") == key);
    CHECK(bench.vault->status(Uid).backend == "software");
    bench.control("ok");
    CHECK(bench.unlock("1111") == Result::Ok && bench.get("1111") == key);
    CHECK(bench.vault->status(Uid).backend == "simulator");
}

int main(int argc, char **argv)
{
    if (!initSecrets())
        return 1;
    signal(SIGPIPE, SIG_IGN);
    crypto::setCheapCosts();
    return check::run(argc, argv);
}
