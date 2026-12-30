// SPDX-License-Identifier: GPL-3.0-or-later
// The vault against the real backend processes and an account in memory, with an end at every crash point.
#include "check.h"
#include "code.h"
#include "crashpoint.h"
#include "vault.h"

#include <crypt.h>
#include <signal.h>
#include <sys/prctl.h>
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
#include <sstream>

using namespace keyhold;
namespace fs = std::filesystem;

static constexpr uint32_t Uid = 1000;

static Secret pin(const std::string &text)
{
    return Secret(view(text));
}

struct FakeAccount : Account {
    std::string password = "1111";
    std::string login; ///< the hash in /etc/shadow, once there is one of ours
    bool answers = true;

    AccountState state(uint32_t) override
    {
        return !answers ? AccountState::Unknown : password.empty() && login.empty() ? AccountState::NoPassword : AccountState::HasPassword;
    }
    wire::Status check(uint32_t, const Secret &text) override
    {
        if (!answers)
            return wire::Status::Unavailable;
        if (!login.empty())
            return crypt(std::string(text.text()).c_str(), login.c_str()) == login ? wire::Status::Ok : wire::Status::WrongPin;
        return !password.empty() && text.text() == password ? wire::Status::Ok : wire::Status::WrongPin;
    }
    wire::Status setLogin(uint32_t, const std::string &hash) override
    {
        if (!answers)
            return wire::Status::Unavailable;
        CRASH_POINT("login-begin");
        login = hash;
        password.clear();
        CRASH_POINT("login-changed");
        return wire::Status::Ok;
    }
    wire::Status hasLogin(uint32_t, const std::string &hash) override
    {
        return !answers ? wire::Status::Unavailable : login == hash ? wire::Status::Ok : wire::Status::WrongPin;
    }
    std::string user = "user";
    std::string name(uint32_t) override { return user; }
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
            prctl(PR_SET_PDEATHSIG, SIGKILL);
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
        vault->start();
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

    Answer login(const std::string &text)
    {
        Answer result{Result::InvalidArgument};
        int answers = 0;
        vault->login(Uid, pin(text), [&](const Answer &answer) {
            result = answer;
            ++answers;
        });
        CHECK(answers == 1);
        return result;
    }
    Result unlock(const std::string &with) { return login(with).result; }
    // what pam_keyhold and pam_unix make of it together
    bool letsIn(const std::string &text)
    {
        if (fs::exists(work / "state/accounts/1000")) {
            const Result result = unlock(text);
            if (result != Result::Unavailable)
                return result == Result::Ok;
        }
        return account.check(Uid, pin(text)) == wire::Status::Ok;
    }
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
        const Result result = vault->approveWithPin(Uid, request, pin(with), false, secret).result;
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
    // a new code; the first one sets the account up
    std::string code(const std::string &with)
    {
        Secret shown;
        CHECK(vault->beginRecovery(Uid, pin(with), shown).ok());
        CHECK(vault->confirmRecovery(Uid, shown).ok());
        return std::string(shown.text());
    }
    bool stateContains(const std::string &text)
    {
        for (const auto &entry : fs::directory_iterator(work / "state")) {
            if (!entry.is_regular_file())
                continue;
            std::ifstream in(entry.path());
            const std::string content((std::istreambuf_iterator<char>(in)), {});
            if (content.find(text) != std::string::npos)
                return true;
        }
        return false;
    }
    int files() { return int(std::distance(fs::directory_iterator(work / "state"), fs::directory_iterator())); }
};

TEST(before_the_set_up_nothing_changes)
{
    Bench bench;
    const std::string wallet = bench.wallet();
    CHECK(wallet.size() == 43 && bench.stateContains("unprotected") && bench.walletOpened == 0);
    CHECK(bench.unlock("1111") == Result::NotSetUp && bench.unlock("9999") == Result::NotSetUp);
    CHECK(bench.withPin(Bench::request(KeyRequest::Create), "1111") == Result::NotSetUp);
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).result == Result::NotSetUp);
    bench.restart();
    CHECK(bench.wallet() == wallet);
    // a code that was only begun is worth nothing
    Secret shown;
    CHECK(bench.vault->beginRecovery(Uid, pin("9999"), shown).result == Result::WrongPin);
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), shown).ok());
    CHECK(!bench.vault->status(Uid).setUp && bench.wallet() == wallet);
    bench.restart();
    CHECK(bench.vault->confirmRecovery(Uid, shown).result == Result::NotFound);
    CHECK(bench.wallet() == wallet && bench.account.login.empty() && bench.letsIn("1111"));
    // no hardware, no set-up
    bench.control("tee off");
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), shown).result == Result::Unavailable);
}

TEST(nobody_is_set_up_with_a_backend_that_does_not_work)
{
    Bench bench;
    Secret shown;
    const auto offered = [&] {
        const auto status = bench.vault->status(Uid);
        CHECK(!status.setUp && status.silent != status.canSetUp && status.unlocked);
        CHECK(bench.vault->beginRecovery(Uid, pin("1111"), shown).ok() == status.canSetUp);
        CHECK(bench.account.login.empty() && bench.letsIn("1111") && !bench.wallet().empty());
        return status.canSetUp;
    };
    const auto calls = [&](const std::string &call) {
        const std::string state = bench.control("state");
        const size_t at = state.find(' ' + call + '=');
        return at == std::string::npos ? -1 : std::stoi(state.substr(at + call.size() + 2));
    };
    // it answers, but one step of the way fails
    for (const char *call : {"import", "begin", "finish", "enroll", "verify", "remove"}) {
        CHECK(bench.control(std::string("fail ") + call) == "ok");
        CHECK(!offered());
        bench.control("ok");
    }
    bench.control("tee off");
    CHECK(!offered());
    // found out without a new start of the service, and tried only once
    bench.control("ok");
    CHECK(offered());
    const int finished = calls("finish");
    CHECK(finished > 0 && offered() && bench.vault->status(1001).canSetUp && calls("finish") == finished);
    // nothing of the trial stays
    CHECK(bench.files() == 1 && !fs::exists(bench.work / "state/accounts/1000"));
    // it worked before, but not now
    bench.control("tee off");
    CHECK(!offered());
    bench.control("ok");
    bench.code("1111");
    CHECK(!bench.vault->status(Uid).canSetUp && !bench.vault->status(Uid).silent && bench.unlock("1111") == Result::Ok);
}

TEST(set_up)
{
    Bench bench;
    const std::string wallet = bench.wallet();
    const std::string code = bench.code("1111");
    CHECK(code.size() == 14);
    CHECK(bench.vault->status(Uid).setUp && bench.vault->status(Uid).unlocked);
    CHECK(bench.wallet() == wallet && bench.walletOpened == 1);
    CHECK(bench.account.password.empty() && bench.account.check(Uid, pin(code)) == wire::Status::Ok);
    CHECK(!bench.stateContains(wallet) && !bench.stateContains("1111\"") && !bench.stateContains(code)
          && !bench.stateContains("unprotected"));
    CHECK((fs::status(bench.work / "state/accounts/1000").permissions() & fs::perms::others_read) != fs::perms::none);
    bench.restart();
    CHECK(bench.wallet().empty());
    CHECK(bench.unlock("9999") == Result::WrongPin && bench.wallet().empty());
    CHECK(bench.unlock("1111") == Result::Ok && bench.wallet() == wallet && bench.walletOpened == 2);
    // something else wrote a password into /etc/shadow
    bench.account.login.clear();
    bench.account.password = "1234";
    bench.restart();
    CHECK(!bench.account.login.empty() && bench.account.password.empty());
}

TEST(set_up_with_the_pin_of_the_last_login)
{
    Bench bench;
    Secret shown;
    CHECK(bench.vault->beginPreparedSetup(Uid, shown).result == Result::NotSetUp);
    bench.vault->prepareSetup(Uid, pin("9999"));
    CHECK(!bench.vault->status(Uid).prepared);
    bench.vault->prepareSetup(Uid, pin("1111"));
    CHECK(bench.vault->status(Uid).prepared);
    CHECK(bench.vault->beginPreparedSetup(Uid, shown).ok() && bench.vault->confirmRecovery(Uid, shown).ok());
    CHECK(!bench.vault->status(Uid).prepared && bench.unlock("1111") == Result::Ok);
    CHECK(bench.vault->beginPreparedSetup(Uid, shown).result == Result::Exists);

    // changed since
    Bench other;
    other.vault->prepareSetup(Uid, pin("1111"));
    other.account.password = "2222";
    CHECK(other.vault->beginPreparedSetup(Uid, shown).result == Result::WrongPin);
    CHECK(!other.vault->status(Uid).prepared);
}

TEST(account_without_password)
{
    Bench bench;
    bench.account.password.clear();
    const std::string wallet = bench.wallet();
    const std::string code = bench.code("2222");
    CHECK(bench.unlock("2222") == Result::Ok && bench.wallet() == wallet);
    CHECK(bench.account.check(Uid, pin(code)) == wire::Status::Ok);
}

TEST(login_answers_before_the_rest)
{
    Bench bench;
    bench.code("1111");
    bench.control("finger add");
    int at = 0;
    bench.vault->login(Uid, pin("1111"), [&](const Answer &answer) {
        CHECK(answer.ok() && bench.vault->unlocked(Uid));
        at = bench.vault->prepare(Uid, Bench::request(KeyRequest::Create)).fingerBlob.empty() ? 1 : 2;
    });
    CHECK(at == 1);
    CHECK(!bench.vault->prepare(Uid, Bench::request(KeyRequest::Create)).fingerBlob.empty());
}

TEST(login_while_the_backend_is_silent)
{
    for (const std::string fault : {"tee off", "hang begin", "fail begin -1000 0", "hang verify", "crash"}) {
        Bench bench;
        const std::string code = bench.code("1111");
        const std::string wallet = bench.wallet();
        const std::string key = bench.create("1111");
        bench.restart();
        bench.control(fault);
        CHECK(bench.unlock("1111") == Result::Unavailable && bench.wallet().empty());
        CHECK(bench.vault->codeNeeded(Uid));
        CHECK(!bench.letsIn("1111") && bench.letsIn(code));
        std::string typed = code;
        for (char &c : typed)
            c = c == '-' ? ' ' : char(tolower(c));
        CHECK(bench.unlock(typed) == Result::Ok && bench.wallet() == wallet);
        CHECK(bench.vault->status(Uid).codeKnown && bench.vault->status(Uid).silent);
        if (fault == "crash")
            continue; // nobody starts it again here
        if (fault != "hang verify") {
            // the prompt of an application goes on with the code
            const auto plan = bench.vault->prepare(Uid, Bench::request(KeyRequest::Get));
            CHECK(plan.answer.ok() && plan.code && plan.fingerBlob.empty());
            Secret secret;
            const auto get = Bench::request(KeyRequest::Get);
            CHECK(bench.vault->approveWithPin(Uid, get, pin("1111"), true, secret).result == Result::WrongCode);
            CHECK(bench.vault->approveWithPin(Uid, get, pin(code), true, secret).ok() && secret.text() == key);
            CHECK(bench.vault->prepare(Uid, Bench::request(KeyRequest::Create, "new")).answer.result == Result::Unavailable);
        }
        // no new PIN, and no other backend
        if (fault == "tee off") {
            CHECK(!bench.vault->status(Uid).newPin);
            Vault::Restored restored;
            CHECK(bench.vault->restore(Uid, {}, pin("2222"), restored).result == Result::Unavailable);
            CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).result == Result::Unavailable);
        }
        CHECK(!bench.stateContains("software"));
        // and as soon as it answers the PIN is good as before
        bench.control("ok");
        bench.vault->probe(Uid);
        if (fault != "hang verify") // there only a PIN can tell
            CHECK(!bench.vault->codeNeeded(Uid));
        CHECK(bench.unlock("1111") == Result::Ok && bench.get("1111") == key);
        CHECK(!bench.vault->codeNeeded(Uid) && !bench.vault->status(Uid).codeKnown && !bench.vault->status(Uid).silent);
    }
}

TEST(only_a_well_formed_code_is_a_code)
{
    Bench bench;
    const std::string code = bench.code("1111");
    const std::string wallet = bench.wallet();
    std::string typo = code;
    typo[0] = typo[0] == '7' ? '8' : '7';
    bench.control("tee off");
    CHECK(bench.unlock(typo) == Result::Unavailable);
    CHECK(bench.unlock(std::string(code::format(code::generate()).text())) == Result::Unavailable);
    bench.control("ok");
    CHECK(bench.unlock(typo) == Result::WrongPin);
    // also while everything is well
    bench.restart();
    CHECK(bench.unlock(code) == Result::Ok && bench.wallet() == wallet && !bench.vault->codeNeeded(Uid));
}

TEST(keys)
{
    Bench bench;
    bench.code("1111");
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
    bench.code("1111");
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
    bench.code("1111");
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
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
    CHECK(bench.getWithFinger() == key);
}

// "changed" is only for a finger list that differs from the one the last PIN was for
TEST(finger_hint_until_the_first_pin)
{
    Bench bench;
    const auto hint = [&] {
        const auto plan = bench.vault->prepare(Uid, Bench::request(KeyRequest::Get));
        CHECK(plan.answer.ok() && plan.fingerBlob.empty());
        return plan.hint;
    };
    const auto restartWithSession = [&](bool oldFormat = false) {
        Secret session = bench.vault->session(Uid);
        if (oldFormat) {
            const auto message = wire::Message::parse(session);
            CHECK(message && message->find(wire::Tag::PinKnown));
            wire::Message old(wire::Type::Session);
            for (const auto tag : {wire::Tag::User, wire::Tag::BootId, wire::Tag::Payload, wire::Tag::FingerBlob})
                old.add(tag, message->get(tag));
            session = old.encode();
        }
        bench.restart();
        bench.vault->restoreSession(Uid, session);
        CHECK(bench.vault->unlocked(Uid));
    };
    const std::string code = bench.code("1111");
    const std::string key = bench.create("1111");

    // the first PIN without a finger, then one is added
    bench.restart();
    bench.control("reboot");
    CHECK(bench.unlock("1111") == Result::Ok);
    CHECK(hint() == FingerHint::NoFinger);
    bench.control("finger add");
    CHECK(hint() == FingerHint::Changed);
    restartWithSession();
    CHECK(hint() == FingerHint::Changed);

    // a login with the code is not a PIN
    bench.restart();
    bench.control("reboot");
    CHECK(hint() == FingerHint::FirstPin);
    CHECK(bench.unlock(code) == Result::Ok && bench.vault->unlocked(Uid));
    CHECK(hint() == FingerHint::FirstPin);
    CHECK(hint() == FingerHint::FirstPin);
    restartWithSession();
    CHECK(hint() == FingerHint::FirstPin);
    restartWithSession(true);
    CHECK(hint() == FingerHint::FirstPin);
    CHECK(bench.get("1111") == key);
    CHECK(bench.getWithFinger() == key);

    // a prompt that was cancelled does not make it another reason
    bench.control("finger add");
    CHECK(hint() == FingerHint::Changed);
    CHECK(hint() == FingerHint::Changed);
    restartWithSession();
    CHECK(hint() == FingerHint::Changed);
    CHECK(bench.get("1111") == key);

    // a session of a version without the mark goes on
    restartWithSession(true);
    CHECK(bench.getWithFinger() == key);
    bench.control("finger add");
    CHECK(hint() == FingerHint::Changed);
}

TEST(session_goes_on_after_a_restart_of_the_service)
{
    Bench bench;
    bench.control("finger add");
    CHECK(bench.vault->session(Uid).empty());
    bench.code("1111");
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

TEST(lockout)
{
    Bench bench;
    const std::string code = bench.code("1111");
    bench.create("1111");
    Answer answer;
    for (int i = 0; i < 5; ++i)
        answer = bench.login("9999");
    CHECK(answer.result == Result::LockedOut && answer.seconds > 0 && answer.seconds <= 30);
    CHECK(!bench.vault->codeNeeded(Uid));
    CHECK(bench.unlock("1111") == Result::LockedOut);
    Secret key;
    CHECK(bench.vault->approveWithPin(Uid, Bench::request(KeyRequest::Get), pin("1111"), false, key).result == Result::LockedOut);
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).result == Result::LockedOut);
    bench.restart();
    CHECK(bench.unlock("1111") == Result::LockedOut); // a restart helps nobody
    CHECK(bench.unlock(code) == Result::Ok); // the code does
    bench.control("clock 31");
    CHECK(!bench.get("1111").empty());
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
}

TEST(pin_change)
{
    Bench bench;
    const std::string code = bench.code("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    CHECK(bench.vault->changePin(Uid, pin("9999"), pin("2222")).result == Result::WrongPin);
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("")).result == Result::InvalidArgument);
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("1111")).ok());
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
    CHECK(bench.get("2222") == key);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::WrongPin);
    bench.restart();
    CHECK(bench.unlock("1111") == Result::WrongPin);
    CHECK(bench.unlock("2222") == Result::Ok && bench.wallet() == wallet);
    CHECK(bench.account.check(Uid, pin(code)) == wire::Status::Ok); // nothing to do with it
    bench.control("tee off");
    CHECK(bench.vault->changePin(Uid, pin("2222"), pin("3333")).result == Result::Unavailable);
    bench.control("ok");
    CHECK(bench.unlock("2222") == Result::Ok);
}

TEST(the_old_pin_ends_with_its_change)
{
    Bench bench;
    bench.control("finger add");
    const std::string code = bench.code("1111");
    const std::string key = bench.create("1111");
    CHECK(bench.getWithFinger() == key);
    const auto file = bench.work / "state/1000.json";
    const auto copy = bench.work / "copy";
    const auto oldFiles = [&](const std::string &old, const std::string &now) {
        // someone kept the store from before the change
        fs::copy_file(file, bench.work / "now", fs::copy_options::overwrite_existing);
        fs::copy_file(copy, file, fs::copy_options::overwrite_existing);
        bench.restart();
        CHECK(bench.unlock(old) != Result::Ok && bench.get(old).empty());
        CHECK(bench.wallet().empty());
        fs::copy_file(bench.work / "now", file, fs::copy_options::overwrite_existing);
        bench.restart();
        CHECK(bench.unlock(now) == Result::Ok && bench.get(now) == key);
    };
    fs::copy_file(file, copy);
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
    CHECK(bench.getWithFinger() == key); // no PIN needed in between
    CHECK(!bench.stateContains("retired"));
    oldFiles("1111", "2222");

    // the backend cannot end it right now
    fs::copy_file(file, copy, fs::copy_options::overwrite_existing);
    bench.control("fail remove");
    CHECK(bench.vault->changePin(Uid, pin("2222"), pin("3333")).ok());
    CHECK(bench.stateContains("retired"));
    CHECK(bench.unlock("3333") == Result::Ok);
    CHECK(bench.vault->changePin(Uid, pin("3333"), pin("4444")).ok());
    bench.control("ok");
    CHECK(bench.unlock("4444") == Result::Ok); // the next PIN makes up for it
    CHECK(!bench.stateContains("retired"));
    oldFiles("2222", "4444");

    // a forgotten PIN is as good as changed
    fs::copy_file(file, copy, fs::copy_options::overwrite_existing);
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, pin(code), pin("5555"), restored).ok());
    CHECK(!bench.stateContains("retired"));
    oldFiles("4444", "5555");

    // nor is there a way back when the store that knew of it is damaged, in whatever place the enrolment is
    for (const std::string now : {"5555", "7777"}) {
        if (now == "7777")
            CHECK(bench.vault->changePin(Uid, pin("6666"), pin(now)).ok());
        fs::copy_file(file, copy, fs::copy_options::overwrite_existing);
        fs::remove(bench.work / "state/1000.previous.json");
        std::ofstream(file, std::ios::trunc) << "{";
        bench.restart();
        CHECK(bench.vault->restore(Uid, pin(code), pin("6666"), restored).ok());
        fs::copy_file(file, bench.work / "now", fs::copy_options::overwrite_existing);
        fs::copy_file(copy, file, fs::copy_options::overwrite_existing);
        bench.restart();
        CHECK(bench.unlock(now) != Result::Ok && bench.wallet().empty());
        fs::copy_file(bench.work / "now", file, fs::copy_options::overwrite_existing);
        bench.restart();
        CHECK(bench.unlock("6666") == Result::Ok);
    }
}

TEST(many_pin_changes_leave_nothing_behind)
{
    Bench bench;
    bench.code("1111");
    std::string now = "1111";
    // Gatekeeper has room for ten records, an enrolment takes two
    for (int i = 0; i < 12; ++i) {
        const std::string next = std::to_string(2000 + i);
        if (i % 3 == 1)
            bench.control("fail import 1 1"); // enrolled, and not used
        if (bench.vault->changePin(Uid, pin(now), pin(next)).ok())
            now = next;
    }
    CHECK(now == "2011");
    bench.restart();
    CHECK(bench.unlock(now) == Result::Ok);
}

// Runs the action once per crash point it passes (and per time it passes it), each time from the same start and with an
// end at that point, and lets the check look at what is left.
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

TEST(crash_during_the_set_up)
{
    std::string wallet;
    std::string code;
    atEveryPoint(
        [&](Bench &bench) {
            wallet = bench.wallet();
        },
        [&](Bench &bench) {
            Secret shown;
            bench.vault->beginRecovery(Uid, pin("1111"), shown);
            code = shown.text();
            bench.vault->confirmRecovery(Uid, shown);
        },
        [&](Bench &bench, const std::string &point) {
            // even before keyhold runs again
            CHECK(bench.account.check(Uid, pin("1111")) == wire::Status::Ok || bench.account.check(Uid, pin(code)) == wire::Status::Ok);
            const bool done = !(point == "backend-enrolled" || point == "store-backup" || point == "store-write");
            bench.restart();
            CHECK(bench.letsIn("1111"));
            CHECK(bench.wallet() == wallet);
            CHECK(bench.vault->status(Uid).setUp == done);
            // what a page that asks again hears about the code it shows
            CHECK(bench.vault->confirmRecovery(Uid, pin(code)).result == (done ? Result::Ok : Result::NotFound));
            CHECK(done ? bench.letsIn(code) && bench.account.password.empty() : bench.account.login.empty());
            if (!done)
                bench.code("1111");
            CHECK(!bench.create("1111").empty());
        },
        {"store-backup", "store-write", "store-saved", "backend-enrolled", "code-stored", "code-marked", "login-begin",
         "login-changed", "code-done"});
}

TEST(crash_during_a_pin_change)
{
    std::string key;
    std::string wallet;
    std::string before;
    const auto stored = [](Bench &bench) {
        std::ifstream in(bench.work / "state/1000.json");
        return std::string((std::istreambuf_iterator<char>(in)), {});
    };
    atEveryPoint(
        [&](Bench &bench) {
            bench.code("1111");
            key = bench.create("1111");
            wallet = bench.wallet();
            before = stored(bench);
        },
        [](Bench &bench) {
            bench.vault->changePin(Uid, pin("1111"), pin("2222"));
        },
        [&](Bench &bench, const std::string &) {
            // the first write decides
            const std::string now = stored(bench) == before ? "1111" : "2222";
            bench.restart();
            CHECK(!bench.stateContains("retired")); // made up for at the start
            CHECK(bench.unlock(now == "1111" ? "2222" : "1111") == Result::WrongPin);
            CHECK(bench.unlock(now) == Result::Ok && bench.wallet() == wallet && bench.get(now) == key);
            CHECK(bench.vault->changePin(Uid, pin(now), pin("3333")).ok());
            bench.restart();
            CHECK(bench.unlock("3333") == Result::Ok && bench.wallet() == wallet && bench.get("3333") == key);
        },
        {"store-backup", "store-write", "store-saved", "backend-enrolled", "backend-retired"});
}

TEST(crash_while_a_key_is_made_or_removed)
{
    std::string old;
    const auto before = [&](Bench &bench) {
        bench.code("1111");
        old = bench.create("1111", "old");
    };
    atEveryPoint(
        before,
        [](Bench &bench) {
            bench.create("1111", "new");
        },
        [&](Bench &bench, const std::string &) {
            bench.restart();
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
            bench.restart();
            const Result result = bench.withPin(Bench::request(KeyRequest::Get, "old"), "1111");
            CHECK(result == (point == "store-saved" ? Result::NotFound : Result::Ok));
        },
        {"store-write", "store-saved"});
}

static const std::string Own = "0123456789abcdefghijklmnopqrstuv";

static Result keep(Bench &bench, const std::string &name = "vault", const std::string &key = Own,
                    const std::string &app = "org.app", bool recoverable = true)
{
    auto request = Bench::request(KeyRequest::Create, name, app);
    request.recoverable = recoverable;
    return bench.vault->storeKey(Uid, request, pin(key)).result;
}

static std::string content(Bench &bench, const std::string &file = "1000.json")
{
    std::ifstream in(bench.work / "state" / file);
    return std::string((std::istreambuf_iterator<char>(in)), {});
}

static bool hasFormat(Bench &bench, int format, const std::string &file = "1000.json")
{
    return content(bench, file).find("\"format\": " + std::to_string(format)) != std::string::npos;
}

// as a version of keyhold without storeKey() leaves it
static void dropIntake(Bench &bench)
{
    std::string text = content(bench);
    const size_t at = text.find("    \"intake\": {");
    CHECK(at != std::string::npos);
    text.erase(at, text.find("},\n", at) + 3 - at);
    std::ofstream(bench.work / "state" / "1000.json", std::ios::trunc) << text;
}

TEST(a_stored_key_needs_no_approval_and_comes_out_with_one)
{
    Bench bench;
    CHECK(keep(bench) == Result::NotSetUp && !bench.vault->status(Uid).canStore);
    bench.code("1111");
    CHECK(bench.vault->status(Uid).canStore);
    const std::string made = bench.create("1111", "made");
    CHECK(hasFormat(bench, 1));
    // no PIN since the start
    bench.restart();
    for (const std::string &wrong : {std::string(), Own.substr(1), Own + "x"})
        CHECK(keep(bench, "vault", wrong) == Result::InvalidArgument);
    CHECK(keep(bench) == Result::Ok);
    CHECK(!bench.stateContains(Own) && hasFormat(bench, 2) && content(bench) == content(bench, "1000.previous.json"));
    // never in the place of another one, and not for another application
    const std::string other(32, 'x');
    CHECK(keep(bench, "vault", other) == Result::Exists && keep(bench, "made", other) == Result::Exists);
    CHECK(keep(bench, "vault", other, "org.other") == Result::Ok);
    CHECK(bench.withPin(Bench::request(KeyRequest::Create), "1111") == Result::Exists);
    int listed = 0;
    bench.vault->list(Uid, "org.app", [&](const Vault::Listed &key) {
        ++listed;
        CHECK(!key.lost && key.key->recoverable);
    });
    CHECK(listed == 2);
    std::string key;
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "9999", &key) == Result::WrongPin && key.empty() && hasFormat(bench, 2));
    CHECK(bench.get("1111") == Own && bench.get("1111", "vault", "org.other") == other && bench.get("1111", "made") == made);
    // an ordinary key from then on, also for versions before
    CHECK(hasFormat(bench, 1) && content(bench).find("sealed") == std::string::npos);
    bench.restart();
    CHECK(bench.get("1111") == Own);
    CHECK(keep(bench, "second") == Result::Ok);
    CHECK(bench.withPin(Bench::request(KeyRequest::Delete, "second"), "1111") == Result::Ok);
    CHECK(!bench.stateContains("second") && bench.get("1111") == Own);
}

TEST(a_stored_key_opens_with_the_finger)
{
    Bench bench;
    bench.code("1111");
    bench.control("finger add");
    CHECK(bench.unlock("1111") == Result::Ok && keep(bench) == Result::Ok);
    CHECK(bench.getWithFinger() == Own && hasFormat(bench, 1));
    CHECK(bench.getWithFinger() == Own && bench.get("1111") == Own);
}

TEST(a_finger_from_before_a_new_pin_changes_nothing)
{
    Bench bench;
    bench.code("1111");
    bench.control("finger add");
    CHECK(bench.unlock("1111") == Result::Ok);
    const std::string old = bench.create("1111", "old");
    const auto plan = bench.vault->prepare(Uid, Bench::request(KeyRequest::Create, "made"));
    backend::Client client(plan.backendSocket, 2000);
    uint32_t operation = 0;
    CHECK(client.begin(plan.fingerBlob, operation) == wire::Status::Ok && client.awaitFinger(operation) == wire::Status::Ok);
    bench.control("finger match");
    while (client.nextEvent(2000) == backend::FingerEvent::Touched) { }
    Secret stale;
    CHECK(client.finish(operation, stale) == wire::Status::Ok && !stale.empty());
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok() && keep(bench) == Result::Ok);
    const std::string before = content(bench);
    for (const auto action : {KeyRequest::Create, KeyRequest::Get, KeyRequest::Delete}) {
        Secret key;
        const auto request = Bench::request(action, action == KeyRequest::Create ? "made" : "vault");
        CHECK(bench.vault->approveWithFinger(Uid, request, stale, key).result == Result::Unavailable && key.empty());
        CHECK(content(bench) == before);
    }
    CHECK(bench.get("2222") == Own && bench.get("2222", "old") == old && bench.create("2222", "made").size() == 32);
}

TEST(an_account_from_before_can_store_after_one_pin)
{
    Bench bench;
    const std::string code = bench.code("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    dropIntake(bench);
    bench.restart();
    CHECK(keep(bench, "new") == Result::Unavailable && !bench.vault->status(Uid).canStore);
    // the code does not open the wrapping key
    CHECK(bench.unlock(code) == Result::Ok && keep(bench, "new") == Result::Unavailable);
    CHECK(bench.unlock("9999") == Result::WrongPin && keep(bench, "new") == Result::Unavailable);
    CHECK(bench.unlock("1111") == Result::Ok && bench.vault->status(Uid).canStore && keep(bench, "new") == Result::Ok);
    CHECK(bench.get("1111") == key && bench.get("1111", "new") == Own && bench.wallet() == wallet);
    // the PIN in the prompt does the same
    dropIntake(bench);
    bench.restart();
    CHECK(bench.get("1111") == key && keep(bench, "newer") == Result::Ok);
    CHECK(bench.get("1111", "newer") == Own && bench.get("1111", "new") == Own);
}

TEST(a_stored_key_follows_every_change_before_it_is_used)
{
    const std::vector<std::function<void(Bench &, std::string &pin, std::string &code)>> changes{
        [](Bench &bench, std::string &with, std::string &) {
            CHECK(bench.vault->changePin(Uid, pin(with), pin("2222")).ok());
            with = "2222";
        },
        [](Bench &bench, std::string &with, std::string &code) {
            code = bench.code(with);
        },
        [](Bench &bench, std::string &with, std::string &code) {
            Vault::Restored restored;
            bench.control("wipe");
            CHECK(bench.vault->restore(Uid, pin(code), pin("3333"), restored).ok() && restored.keys == 1 && restored.missing == 0);
            with = "3333";
        },
        [](Bench &bench, std::string &with, std::string &code) { // with the PIN the backend knows
            Vault::Restored restored;
            CHECK(bench.vault->restore(Uid, pin(code), pin(with), restored).ok() && restored.missing == 0);
        },
        [](Bench &bench, std::string &with, std::string &) {
            Vault::Restored restored;
            bench.configured = "software";
            bench.restart();
            CHECK(bench.vault->switchBackend(Uid, pin(with), {}, restored).ok());
        },
    };
    for (const auto &change : changes) {
        Bench bench;
        std::string with = "1111";
        std::string code = bench.code(with);
        CHECK(keep(bench) == Result::Ok);
        change(bench, with, code);
        CHECK(hasFormat(bench, 1) && !bench.stateContains(Own));
        CHECK(keep(bench, "after") == Result::Ok);
        bench.restart();
        CHECK(bench.get(with) == Own && bench.get(with, "after") == Own);
        // and the code of now brings both back
        Vault::Restored restored;
        CHECK(keep(bench, "last") == Result::Ok);
        bench.control("wipe");
        CHECK(bench.vault->restore(Uid, pin(code), pin("4444"), restored).ok());
        bench.restart();
        for (const char *name : {"vault", "after", "last"})
            CHECK(bench.get("4444", name) == Own);
    }
}

TEST(a_stored_key_and_a_backend_in_trouble)
{
    Bench bench;
    const std::string code = bench.code("1111");
    CHECK(keep(bench) == Result::Ok && keep(bench, "local", Own, "org.app", false) == Result::Ok);
    bench.control("tee off");
    CHECK(keep(bench, "new") == Result::Unavailable);
    // the code opens what is still sealed
    const auto plan = bench.vault->prepare(Uid, Bench::request(KeyRequest::Get));
    Secret key;
    CHECK(plan.answer.ok() && plan.code);
    CHECK(bench.vault->approveWithPin(Uid, Bench::request(KeyRequest::Get), pin(code), true, key).ok() && key.text() == Own);
    bench.control("ok");
    CHECK(bench.get("1111") == Own);
    CHECK(keep(bench, "local2", Own, "org.app", false) == Result::Ok);
    bench.control("wipe");
    CHECK(keep(bench, "new") == Result::Unavailable);
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok() && restored.keys == 1 && restored.missing == 2);
    CHECK(bench.get("1111") == Own && hasFormat(bench, 1));
    for (const char *name : {"local", "local2"}) {
        CHECK(bench.withPin(Bench::request(KeyRequest::Get, name), "1111") == Result::KeyLost);
        CHECK(keep(bench, name) == Result::Exists); // a lost one is given up with an approval only
    }
}

TEST(a_stored_key_survives_damage_and_a_failed_write_stores_nothing)
{
    Bench bench;
    bench.code("1111");
    const std::string key = bench.create("1111");
    // the copy cannot be written
    fs::create_directory(bench.work / "state/1000.previous.json.new");
    CHECK(keep(bench, "new") == Result::Unavailable);
    fs::remove(bench.work / "state/1000.previous.json.new");
    CHECK(bench.withPin(Bench::request(KeyRequest::Get, "new"), "1111") == Result::NotFound);
    // the store itself cannot
    fs::create_directory(bench.work / "state/1000.json.new");
    CHECK(keep(bench, "new") == Result::Unavailable);
    fs::remove(bench.work / "state/1000.json.new");
    CHECK(bench.withPin(Bench::request(KeyRequest::Get, "new"), "1111") == Result::NotFound);
    CHECK(keep(bench, "new") == Result::Ok);
    std::ofstream(bench.work / "state" / "1000.json", std::ios::trunc) << "{";
    bench.restart();
    CHECK(bench.get("1111", "new") == Own && bench.get("1111") == key);
}

TEST(a_damaged_intake_leaves_the_stored_key_to_the_code)
{
    Bench bench;
    const std::string code = bench.code("1111");
    const std::string key = bench.create("1111");
    CHECK(keep(bench, "new") == Result::Ok);
    dropIntake(bench);
    bench.restart();
    CHECK(bench.get("1111") == key);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get, "new"), "1111") == Result::KeyLost);
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok() && restored.keys == 1 && restored.missing == 0);
    CHECK(bench.get("1111", "new") == Own && bench.get("1111") == key);
}

TEST(an_application_cannot_store_without_end)
{
    Bench bench;
    bench.code("1111");
    for (int i = 0; i < 64; ++i)
        CHECK(keep(bench, "key" + std::to_string(i)) == Result::Ok);
    CHECK(keep(bench) == Result::TooMany && keep(bench, "vault", Own, "org.other") == Result::Ok);
    CHECK(bench.get("1111", "key63") == Own);
}

TEST(crash_around_a_stored_key)
{
    std::string old;
    const auto works = [&](Bench &bench, const std::string &with) {
        CHECK(bench.get(with, "old") == old);
        const Result result = bench.withPin(Bench::request(KeyRequest::Get, "new"), with);
        CHECK(result == Result::Ok || result == Result::NotFound);
        return result == Result::Ok && bench.get(with, "new") == Own;
    };
    const auto before = [&](Bench &bench) {
        bench.code("1111");
        old = bench.create("1111", "old");
    };
    const auto stored = [&](Bench &bench) {
        before(bench);
        CHECK(keep(bench, "new") == Result::Ok);
    };
    Result told = Result::Unavailable;
    atEveryPoint(
        before,
        [&](Bench &bench) {
            told = Result::Unavailable;
            told = keep(bench, "new");
        },
        [&](Bench &bench, const std::string &point) {
            CHECK(told != Result::Ok);
            bench.restart();
            CHECK(works(bench, "1111") == (point == "store-saved"));
            CHECK(keep(bench, "new") == (point == "store-saved" ? Result::Exists : Result::Ok));
            CHECK(works(bench, "1111"));
        },
        {"store-copied", "store-write", "store-saved"});
    // from here on it was reported as stored
    atEveryPoint(
        stored,
        [](Bench &bench) {
            bench.unlock("1111");
        },
        [&](Bench &bench, const std::string &) {
            bench.restart();
            CHECK(works(bench, "1111"));
        },
        {"store-write", "store-saved"});
    atEveryPoint(
        stored,
        [](Bench &bench) {
            bench.get("1111", "new");
        },
        [&](Bench &bench, const std::string &) {
            bench.restart();
            CHECK(works(bench, "1111"));
        },
        {"store-write", "store-saved"});
    atEveryPoint(
        stored,
        [](Bench &bench) {
            bench.vault->changePin(Uid, pin("1111"), pin("2222"));
        },
        [&](Bench &bench, const std::string &) {
            bench.restart();
            CHECK(works(bench, bench.unlock("2222") == Result::Ok ? "2222" : "1111"));
        },
        {"store-write", "store-saved", "backend-enrolled", "backend-retired"});
}

TEST(hardware_forgets_everything_or_a_part)
{
    for (const std::string part : {"wipe", "wipe keymaster", "wipe gatekeeper", "wipe records"}) {
        Bench bench;
        bench.control("finger add");
        const std::string code = bench.code("1111");
        const std::string key = bench.create("1111");
        auto secretOnly = Bench::request(KeyRequest::Create, "private");
        secretOnly.recoverable = false;
        CHECK(bench.withPin(secretOnly, "1111") == Result::Ok);
        const std::string wallet = bench.wallet();
        bench.control(part);
        bench.restart();
        // never "wrong", however often, and it never turns into a lockout
        for (int i = 0; i < 7; ++i) {
            CHECK(bench.unlock("1111") == Result::Unavailable && bench.vault->codeNeeded(Uid));
            bench.vault->probe(Uid);
            CHECK(bench.vault->codeNeeded(Uid));
        }
        CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).result == Result::Unavailable);
        CHECK(bench.vault->startOver(Uid, pin("1111")).result == Result::Unavailable);
        CHECK(bench.vault->status(Uid).lost || bench.vault->status(Uid).silent);
        CHECK(bench.withPin(Bench::request(KeyRequest::Create, "new"), "1111") == Result::Unavailable);
        CHECK(bench.stateContains("private"));

        Vault::Restored restored;
        std::string typo = code;
        typo[0] = typo[0] == '7' ? '8' : '7';
        CHECK(bench.vault->restore(Uid, pin(typo), pin("2222"), restored).result == Result::BadCode);
        CHECK(bench.vault->restore(Uid, code::generate(), pin("2222"), restored).result == Result::WrongCode);
        CHECK(bench.vault->restore(Uid, {}, pin("2222"), restored).result == Result::NotFound);
        // after an unlock with the code it need not be typed again
        CHECK(bench.letsIn(code) && bench.wallet() == wallet);
        CHECK(bench.vault->status(Uid).newPin && bench.vault->status(Uid).codeKnown);
        CHECK(bench.vault->restore(Uid, {}, pin("2222"), restored).ok());
        CHECK(restored.wallet && restored.keys == 1 && restored.missing == 1);
        CHECK(bench.vault->restore(Uid, {}, pin("3333"), restored).result == Result::NotFound); // once
        // it answers, so it is used again at once
        CHECK(!bench.vault->codeNeeded(Uid) && bench.vault->status(Uid).backend == "simulator");
        CHECK(bench.get("2222") == key && bench.getWithFinger() == key);
        CHECK(bench.withPin(Bench::request(KeyRequest::Get, "private"), "2222") == Result::KeyLost);
        bench.restart();
        CHECK(bench.unlock("2222") == Result::Ok && bench.get("2222") == key && bench.wallet() == wallet);
        // no new code while something is lost, as that would end the old one
        Secret shown;
        CHECK(bench.vault->beginRecovery(Uid, pin("2222"), shown).result == Result::KeyLost);
        CHECK(bench.vault->startOver(Uid, pin("2222")).ok());
        CHECK(!bench.vault->status(Uid).lost && bench.get("2222") == key && bench.wallet() == wallet);
    }
}

TEST(hardware_only_says_that_it_forgot)
{
    // INVALID_KEY_BLOB for a while, though the key is there
    Bench bench;
    bench.code("1111");
    const std::string key = bench.create("1111");
    auto secretOnly = Bench::request(KeyRequest::Create, "private");
    secretOnly.recoverable = false;
    std::string own;
    CHECK(bench.withPin(secretOnly, "1111", &own) == Result::Ok);
    bench.control("fail begin -33");
    CHECK(bench.unlock("1111") == Result::Unavailable);
    bench.control("ok");
    CHECK(bench.unlock("1111") == Result::Ok && bench.get("1111") == key && bench.get("1111", "private") == own);
}

TEST(new_code_ends_the_old_one)
{
    Bench bench;
    const std::string first = bench.code("1111");
    const std::string key = bench.create("1111");
    Secret unconfirmed;
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), unconfirmed).ok());
    bench.vault->cancelRecovery(Uid, unconfirmed);
    CHECK(bench.vault->confirmRecovery(Uid, unconfirmed).result == Result::NotFound);
    CHECK(bench.unlock(first) == Result::Ok);
    const std::string second = bench.code("1111");
    CHECK(bench.unlock(first) == Result::WrongPin && bench.unlock(second) == Result::Ok);
    CHECK(bench.account.check(Uid, pin(first)) == wire::Status::WrongPin && bench.account.check(Uid, pin(second)) == wire::Status::Ok);
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, pin(first), pin("1111"), restored).result == Result::WrongCode);
    bench.control("wipe");
    bench.restart();
    CHECK(bench.vault->restore(Uid, pin(second), pin("1111"), restored).ok() && restored.keys == 1);
    CHECK(bench.get("1111") == key);
}

TEST(only_the_code_that_was_shown)
{
    for (const bool setUp : {false, true}) {
        Bench bench;
        const std::string wallet = bench.wallet();
        if (setUp)
            bench.code("1111");
        // two pages
        Secret first;
        Secret second;
        CHECK(bench.vault->beginRecovery(Uid, pin("1111"), first).ok());
        CHECK(bench.vault->beginRecovery(Uid, pin("1111"), second).ok());
        CHECK(bench.vault->confirmRecovery(Uid, first).result == Result::NotFound);
        CHECK(bench.vault->confirmRecovery(Uid, {}).result == Result::NotFound);
        CHECK(bench.vault->status(Uid).setUp == setUp && !bench.letsIn(std::string(first.text())));
        bench.vault->cancelRecovery(Uid, first); // not its own any more
        CHECK(bench.vault->confirmRecovery(Uid, second).ok());
        CHECK(bench.vault->confirmRecovery(Uid, second).ok()); // the page did not hear the answer
        CHECK(bench.letsIn(std::string(second.text())) && !bench.letsIn(std::string(first.text())));
        // the store changed under it
        CHECK(bench.vault->beginRecovery(Uid, pin("1111"), first).ok());
        Vault::Restored restored;
        CHECK(bench.vault->restore(Uid, second, pin("2222"), restored).ok());
        CHECK(bench.vault->confirmRecovery(Uid, first).result == Result::NotFound);
        CHECK(bench.letsIn(std::string(second.text())) && bench.letsIn("2222") && bench.wallet() == wallet);
    }
}

TEST(a_code_ends_with_the_pin_it_was_made_with)
{
    Bench bench;
    Secret first;
    Secret second;
    // before the set-up: the enrolment for the second page took the place of the first one, and then it failed
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), first).ok());
    bench.control("fail import 1 1");
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), second).result == Result::Unavailable);
    CHECK(bench.vault->confirmRecovery(Uid, first).result == Result::NotFound);
    CHECK(!bench.vault->status(Uid).setUp && bench.letsIn("1111"));
    // a wrong PIN on another page takes nothing away
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), first).ok());
    CHECK(bench.vault->beginRecovery(Uid, pin("9999"), second).result == Result::WrongPin);
    CHECK(bench.vault->confirmRecovery(Uid, first).ok() && bench.letsIn("1111"));
    const std::string key = bench.create("1111");
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), second).ok());
    CHECK(bench.vault->beginRecovery(Uid, pin("9999"), first).result == Result::WrongPin);
    CHECK(bench.vault->confirmRecovery(Uid, second).ok());

    // another PIN while the code is on the screen: a new key, which this code has never seen
    CHECK(bench.vault->beginRecovery(Uid, pin("1111"), first).ok());
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
    CHECK(bench.vault->confirmRecovery(Uid, first).result == Result::NotFound);
    CHECK(bench.letsIn("2222") && bench.letsIn(std::string(second.text())) && !bench.letsIn(std::string(first.text())));
    bench.control("wipe");
    bench.restart();
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, second, pin("3333"), restored).ok() && restored.keys == 1 && bench.get("3333") == key);
}

TEST(earlier_pins_take_no_place_among_the_failures)
{
    Bench bench;
    bench.configured = "software";
    bench.restart();
    bench.code("1111");
    std::string now = "1111";
    for (int i = 0; i < 5; ++i) {
        CHECK(bench.unlock("9999") == Result::WrongPin);
        const std::string next = std::to_string(2000 + i);
        // the count of the one before is not that of the new one
        CHECK(bench.vault->changePin(Uid, pin(now), pin(next)).ok());
        now = next;
    }
    CHECK(bench.unlock("9999") == Result::WrongPin);
    std::ifstream in(bench.work / "software/failures");
    const std::string content((std::istreambuf_iterator<char>(in)), {});
    CHECK(content.size() == 32768);
    // each of the two copies: a line of its own, and the only PIN that has failures
    size_t lines = 0;
    std::istringstream text(content);
    for (std::string line; std::getline(text, line);)
        lines += !line.empty();
    CHECK(lines >= 3 && lines <= 4);
}

TEST(crash_while_the_code_changes)
{
    std::string key;
    std::string first;
    std::string second;
    atEveryPoint(
        [&](Bench &bench) {
            first = bench.code("1111");
            key = bench.create("1111");
        },
        [&](Bench &bench) {
            Secret shown;
            bench.vault->beginRecovery(Uid, pin("1111"), shown);
            second = shown.text();
            bench.vault->confirmRecovery(Uid, shown);
        },
        [&](Bench &bench, const std::string &) {
            bench.restart();
            const bool one = bench.unlock(first) == Result::Ok;
            const bool two = bench.unlock(second) == Result::Ok;
            CHECK(one != two);
            CHECK(bench.account.check(Uid, pin(one ? first : second)) == wire::Status::Ok);
            bench.control("wipe");
            Vault::Restored restored;
            CHECK(bench.vault->restore(Uid, pin(one ? first : second), pin("1111"), restored).ok());
            CHECK(bench.get("1111") == key);
        },
        {"store-write", "store-saved", "code-stored", "login-begin", "login-changed"});
}

TEST(crash_while_restoring)
{
    std::string key;
    std::string code;
    atEveryPoint(
        [&](Bench &bench) {
            code = bench.code("1111");
            key = bench.create("1111");
            bench.control("wipe");
            bench.restart();
        },
        [&](Bench &bench) {
            Vault::Restored restored;
            bench.vault->restore(Uid, pin(code), pin("1111"), restored);
        },
        [&](Bench &bench, const std::string &) {
            bench.restart();
            CHECK(bench.letsIn(code));
            Vault::Restored restored;
            CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok());
            CHECK(bench.get("1111") == key);
        },
        {"store-write", "store-saved", "backend-enrolled", "backend-retired"});
}

TEST(forgotten_pin_and_another_device)
{
    Bench bench;
    const std::string code = bench.code("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, pin(code), pin("4444"), restored).ok());
    CHECK(bench.unlock("4444") == Result::Ok && bench.unlock("1111") == Result::WrongPin && bench.get("4444") == key);
    // another device: a copy of the store, other hardware
    Bench other;
    fs::copy(bench.work / "state", other.work / "state", fs::copy_options::recursive | fs::copy_options::overwrite_existing);
    other.restart();
    CHECK(other.unlock("4444") == Result::Unavailable && other.wallet().empty() && other.letsIn(code));
    CHECK(other.vault->restore(Uid, pin(code), pin("5555"), restored).ok());
    CHECK(restored.wallet && restored.keys == 1 && restored.missing == 0);
    CHECK(other.wallet() == wallet && other.get("5555") == key);
    other.restart();
    CHECK(other.unlock("5555") == Result::Ok && other.wallet() == wallet && other.get("5555") == key);
}

TEST(a_silent_backend_never_costs_a_key)
{
    Bench bench;
    bench.code("1111");
    const std::string key = bench.create("1111");
    for (const char *fault : {"tee off", "fail begin 1", "fail finish 1", "fail begin -1000", "hang begin", "hang finish"}) {
        bench.control(fault);
        bench.restart();
        CHECK(bench.unlock("1111") == Result::Unavailable);
        CHECK(bench.withPin(Bench::request(KeyRequest::Create), "1111") == Result::Exists);
        CHECK(!bench.vault->status(Uid).lost);
        CHECK(bench.vault->startOver(Uid, pin("1111")).result == Result::Unavailable);
        CHECK(!bench.stateContains("software"));
        bench.control("ok");
        CHECK(bench.unlock("1111") == Result::Ok && bench.get("1111") == key);
    }
}

TEST(replacing_or_deleting_a_lost_key)
{
    Bench bench;
    const std::string code = bench.code("1111");
    auto create = Bench::request(KeyRequest::Create);
    create.recoverable = false;
    std::string key;
    CHECK(bench.withPin(create, "1111", &key) == Result::Ok);
    create.name = "second";
    CHECK(bench.withPin(create, "1111") == Result::Ok);
    create.name = "vault";
    const std::string other = bench.create("1111", "vault", "org.other");
    bench.control("wipe");
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok() && restored.keys == 1 && restored.missing == 2);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::KeyLost);
    CHECK(bench.withPin(Bench::request(KeyRequest::Create), "1111") == Result::Exists);
    create.replaceLost = true;
    CHECK(bench.withPin(create, "9999") == Result::WrongPin);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "1111") == Result::KeyLost);
    std::string fresh;
    CHECK(bench.withPin(create, "1111", &fresh) == Result::Ok);
    CHECK(!fresh.empty() && fresh != key && bench.get("1111") == fresh);
    CHECK(bench.get("1111", "vault", "org.other") == other);
    const auto remove = Bench::request(KeyRequest::Delete, "second");
    CHECK(bench.withPin(remove, "9999") == Result::WrongPin && bench.withPin(remove, "1111") == Result::Ok);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get, "second"), "1111") == Result::NotFound);
}

TEST(damaged_store)
{
    Bench bench;
    const std::string code = bench.code("1111");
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
    CHECK(!bench.letsIn("1111") && bench.letsIn(code)); // pam_unix takes it
    CHECK(bench.vault->walletPassword(Uid, password).result == Result::Unavailable);
    CHECK(bench.withPin(Bench::request(KeyRequest::Create), "1111") == Result::Unavailable);
    CHECK(bench.vault->status(Uid).lost);
    std::ifstream in(file);
    CHECK(std::string((std::istreambuf_iterator<char>(in)), {}) == "{"); // left for the recovery tool
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, code::generate(), pin("2222"), restored).result == Result::WrongCode);
    CHECK(bench.vault->restore(Uid, pin(code), pin("2222"), restored).ok() && !restored.wallet);
    CHECK(!bench.wallet().empty() && !bench.vault->status(Uid).lost && !bench.create("2222").empty());
    bench.restart();
    CHECK(bench.letsIn("2222") && bench.letsIn(code));
}

TEST(damaged_before_the_set_up)
{
    Bench bench;
    const std::string wallet = bench.wallet();
    const fs::path file = bench.work / "state" / "1000.json";
    // of a later version: not ours to touch
    std::ofstream(file, std::ios::trunc) << R"({"format": 3, "wallet": {}})";
    bench.restart();
    Secret password;
    CHECK(bench.vault->walletPassword(Uid, password).result == Result::Unavailable);
    CHECK(fs::exists(file));
    for (const char *damaged : {"{", ""}) {
        std::ofstream(file, std::ios::trunc) << damaged;
        bench.restart();
        const std::string fresh = bench.wallet();
        CHECK(!fresh.empty() && fresh != wallet && !bench.vault->status(Uid).lost && bench.letsIn("1111"));
    }
    int kept = 0;
    for (const auto &entry : fs::directory_iterator(bench.work / "state"))
        kept += entry.path().filename() != "1000.json";
    CHECK(kept == 2);
    const std::string code = bench.code("1111");
    CHECK(bench.letsIn("1111") && bench.letsIn(code) && !bench.create("1111").empty());
}

TEST(store_is_gone)
{
    Bench bench;
    const std::string code = bench.code("1111");
    fs::remove(bench.work / "state/1000.json");
    fs::remove(bench.work / "state/1000.previous.json");
    bench.restart();
    CHECK(!bench.letsIn("1111") && bench.letsIn(code));
    CHECK(bench.vault->status(Uid).lost);
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, pin(code), pin("2222"), restored).ok() && !restored.wallet);
    CHECK(bench.letsIn("2222") && bench.letsIn(code) && !bench.wallet().empty());
}

TEST(another_account_with_the_same_number)
{
    Bench bench;
    const std::string code = bench.code("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    // only another name, whether keyhold runs meanwhile or not
    bench.account.user = "renamed";
    CHECK(bench.unlock("1111") == Result::Ok && bench.wallet() == wallet);
    bench.restart();
    CHECK(bench.unlock("1111") == Result::Ok && bench.get("1111") == key);
    // while nobody can tell nothing is given up
    bench.account.user = "third";
    bench.account.answers = false;
    CHECK(bench.unlock("1111") == Result::Ok);
    bench.account.answers = true;
    // another one
    const fs::path state = bench.work / "state";
    const fs::path copy = bench.work / "copy";
    fs::copy(state, copy, fs::copy_options::recursive);
    const auto another = [](Bench &bench) {
        bench.account.user = "fresh";
        bench.account.login.clear();
        bench.account.password = "5555";
    };
    another(bench);
    CHECK(bench.unlock("1111") == Result::NotSetUp && !bench.vault->unlocked(Uid));
    CHECK(!fs::exists(state / "accounts/1000") && !fs::exists(state / "1000.json"));
    CHECK(bench.letsIn("5555") && !bench.letsIn(code));
    const std::string fresh = bench.wallet();
    CHECK(!fresh.empty() && fresh != wallet && !bench.vault->status(Uid).setUp);
    bench.code("5555");
    CHECK(bench.letsIn("5555") && bench.wallet() == fresh);
    CHECK(bench.withPin(Bench::request(KeyRequest::Get), "5555") == Result::NotFound);

    // while keyhold was away, and with a place that nothing can be put aside in
    Bench second;
    fs::remove_all(second.work / "state");
    fs::copy(copy, second.work / "state", fs::copy_options::recursive);
    another(second);
    second.restart();
    CHECK(second.letsIn("5555") && second.account.login.empty());
}

TEST(the_default_backend_changes)
{
    for (const bool withCode : {false, true}) {
        Bench bench;
        bench.configured = "software";
        bench.restart();
        const std::string code = bench.code("1111");
        const std::string key = bench.create("1111");
        const std::string wallet = bench.wallet();
        Vault::Restored restored;
        CHECK(bench.vault->switchBackend(Uid, pin("1111"), {}, restored).result == Result::Exists);
        bench.configured = "simulator";
        bench.restart();
        // what is there stays where it is
        CHECK(bench.unlock("1111") == Result::Ok && bench.get("1111") == key);
        CHECK(bench.vault->status(Uid).backend == "software" && bench.vault->status(Uid).defaultBackend == "simulator");
        CHECK(bench.vault->changePin(Uid, pin("1111"), pin("3333")).ok());
        CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok());
        CHECK(bench.vault->status(Uid).backend == "software" && bench.unlock("1111") == Result::Ok);

        CHECK(bench.vault->switchBackend(Uid, pin("9999"), {}, restored).result == Result::WrongPin);
        bench.control("tee off");
        CHECK(bench.vault->switchBackend(Uid, pin("1111"), {}, restored).result == Result::Unavailable);
        CHECK(bench.vault->switchBackend(Uid, pin(code), pin("2222"), restored).result == Result::Unavailable);
        CHECK(bench.unlock("1111") == Result::Ok);
        bench.control("ok");
        const std::string now = withCode ? "2222" : "1111";
        CHECK(bench.vault->switchBackend(Uid, pin(withCode ? code : "1111"), pin(now), restored).ok() && restored.keys == 1);
        CHECK(!bench.vault->codeNeeded(Uid) && bench.vault->status(Uid).backend == "simulator");
        CHECK(!fs::exists(bench.work / "state/1000.previous.json"));
        bench.restart();
        CHECK(bench.unlock(now) == Result::Ok && bench.get(now) == key && bench.wallet() == wallet);
    }
}

TEST(the_backend_in_use_is_gone)
{
    Bench bench;
    const std::string code = bench.code("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    store::Directory directory(bench.work / "state");
    store::User user;
    directory.load(Uid, user);
    user.wrap->backend = "removed";
    directory.save(Uid, user, store::Previous::Drop);
    bench.restart();
    CHECK(bench.unlock("1111") == Result::Unavailable && bench.vault->codeNeeded(Uid));
    CHECK(bench.letsIn(code) && bench.wallet() == wallet);
    CHECK(bench.vault->prepare(Uid, Bench::request(KeyRequest::Get)).code && !bench.vault->status(Uid).newPin);
    Vault::Restored restored;
    CHECK(bench.vault->restore(Uid, {}, pin("2222"), restored).result == Result::Unavailable);
    CHECK(bench.vault->switchBackend(Uid, pin("1111"), {}, restored).result == Result::Unavailable);
    CHECK(bench.vault->switchBackend(Uid, pin(code), pin("2222"), restored).ok());
    CHECK(bench.unlock("2222") == Result::Ok && bench.get("2222") == key);
}

TEST(crash_while_the_backend_is_switched)
{
    std::string key;
    std::string code;
    atEveryPoint(
        [&](Bench &bench) {
            bench.configured = "software";
            bench.restart();
            code = bench.code("1111");
            key = bench.create("1111");
            bench.configured = "simulator";
            bench.restart();
        },
        [&](Bench &bench) {
            Vault::Restored restored;
            bench.vault->switchBackend(Uid, pin("1111"), {}, restored);
        },
        [&](Bench &bench, const std::string &) {
            // the first write decides
            const bool moved = bench.stateContains("\"backend\": \"simulator\"");
            bench.restart();
            CHECK(bench.letsIn(code) && bench.letsIn("1111") && bench.get("1111") == key);
            Vault::Restored restored;
            CHECK(bench.vault->switchBackend(Uid, pin("1111"), {}, restored).result == (moved ? Result::Exists : Result::Ok));
            CHECK(bench.get("1111") == key);
        },
        {"store-write", "store-saved", "backend-enrolled", "backend-retired"});
}

TEST(protection_without_the_chip)
{
    Bench bench;
    const std::string wallet = bench.wallet();
    Secret shown;
    Vault::Restored restored;
    CHECK(bench.vault->status(Uid).hasPin);
    bench.account.password.clear();
    CHECK(!bench.vault->status(Uid).hasPin);
    bench.account.password = "1111";
    // never while the chip works
    CHECK(bench.vault->tryBackend());
    CHECK(bench.vault->beginWithoutChip(Uid, pin("1111"), shown).result == Result::ChipWorks && shown.empty());
    CHECK(!fs::exists(bench.work / "state/accounts/1000"));
    // also if it was broken a moment ago
    bench.control("tee off");
    CHECK(!bench.vault->tryBackend() && !bench.vault->status(Uid).canSetUp);
    bench.control("ok");
    CHECK(bench.vault->beginWithoutChip(Uid, pin("1111"), shown).result == Result::ChipWorks);

    bench.control("tee off");
    CHECK(bench.vault->beginWithoutChip(Uid, pin("9999"), shown).result == Result::WrongPin);
    CHECK(bench.vault->beginWithoutChip(Uid, pin("1111"), shown).ok());
    CHECK(!bench.vault->status(Uid).setUp);
    CHECK(bench.vault->confirmRecovery(Uid, shown).ok());
    const std::string code(shown.text());
    CHECK(bench.vault->status(Uid).withoutChip && !bench.vault->status(Uid).silent && bench.unlock("1111") == Result::Ok);
    const std::string key = bench.create("1111");
    CHECK(bench.wallet() == wallet && bench.unlock("9999") == Result::WrongPin);
    CHECK(bench.vault->beginWithoutChip(Uid, pin("1111"), shown).result == Result::Exists);
    CHECK(bench.vault->leaveChip(Uid, pin(code), pin("1111"), restored).result == Result::Exists);
    CHECK(bench.vault->returnToChip(Uid, pin("1111"), restored).result == Result::Unavailable);

    // the chip is back: nothing moves by itself, whatever the user does
    bench.control("ok");
    bench.restart();
    CHECK(bench.unlock("1111") == Result::Ok && bench.vault->tryBackend());
    CHECK(bench.vault->changePin(Uid, pin("1111"), pin("2222")).ok());
    CHECK(bench.vault->restore(Uid, pin(code), pin("1111"), restored).ok());
    CHECK(bench.vault->status(Uid).withoutChip);
    CHECK(bench.vault->returnToChip(Uid, {}, restored).result == Result::WrongPin);
    CHECK(bench.vault->returnToChip(Uid, pin("9999"), restored).result == Result::WrongPin);
    CHECK(bench.vault->returnToChip(Uid, pin("1111"), restored).ok() && restored.keys == 1 && restored.wallet);
    CHECK(!bench.vault->status(Uid).withoutChip && bench.vault->status(Uid).backend == "simulator");
    CHECK(bench.vault->returnToChip(Uid, pin("1111"), restored).result == Result::Exists);
    bench.restart();
    CHECK(bench.unlock("1111") == Result::Ok && bench.get("1111") == key && bench.wallet() == wallet);
    CHECK(bench.letsIn(code));
}

TEST(the_chip_dies_later)
{
    Bench bench;
    const std::string code = bench.code("1111");
    const std::string key = bench.create("1111");
    const std::string wallet = bench.wallet();
    Vault::Restored restored;
    CHECK(bench.vault->leaveChip(Uid, pin(code), pin("2222"), restored).result == Result::ChipWorks);
    CHECK(bench.vault->leaveChip(Uid, {}, pin("2222"), restored).result == Result::BadCode);
    bench.control("tee off");
    bench.restart();
    CHECK(bench.unlock("1111") == Result::Unavailable && bench.letsIn(code));
    // the login with the code is not enough
    CHECK(bench.vault->leaveChip(Uid, {}, pin("2222"), restored).result == Result::BadCode);
    CHECK(bench.vault->leaveChip(Uid, pin("1111"), pin("2222"), restored).result == Result::BadCode);
    CHECK(bench.vault->leaveChip(Uid, pin("0123-4567-89AB"), pin("2222"), restored).result != Result::Ok);
    CHECK(bench.vault->status(Uid).backend == "simulator");
    CHECK(bench.vault->leaveChip(Uid, pin(code), pin("2222"), restored).ok() && restored.keys == 1 && restored.wallet && !restored.missing);
    CHECK(bench.vault->status(Uid).withoutChip && !bench.vault->codeNeeded(Uid));
    bench.restart();
    CHECK(bench.unlock("2222") == Result::Ok && bench.unlock("1111") == Result::WrongPin);
    CHECK(bench.get("2222") == key && bench.wallet() == wallet && bench.letsIn(code));
    // the old chip comes back with the enrolment of the old PIN: it opens nothing, and there is a way back
    bench.control("ok");
    bench.restart();
    CHECK(bench.vault->status(Uid).withoutChip && bench.unlock("1111") == Result::WrongPin && bench.unlock("2222") == Result::Ok);
    CHECK(bench.vault->returnToChip(Uid, pin("2222"), restored).ok());
    bench.restart();
    CHECK(bench.unlock("2222") == Result::Ok && bench.get("2222") == key && bench.wallet() == wallet && bench.letsIn(code));
}

TEST(crash_while_the_chip_is_left)
{
    std::string key;
    std::string code;
    std::string wallet;
    for (const bool back : {false, true}) {
        atEveryPoint(
            [&](Bench &bench) {
                code = bench.code("1111");
                key = bench.create("1111");
                wallet = bench.wallet();
                bench.control("tee off");
                Vault::Restored restored;
                if (back) {
                    CHECK(bench.vault->leaveChip(Uid, pin(code), pin("2222"), restored).ok());
                    bench.control("ok");
                }
                bench.restart();
            },
            [&](Bench &bench) {
                Vault::Restored restored;
                if (back)
                    bench.vault->returnToChip(Uid, pin("2222"), restored);
                else
                    bench.vault->leaveChip(Uid, pin(code), pin("2222"), restored);
            },
            [&](Bench &bench, const std::string &) {
                bench.restart();
                const bool chip = !bench.vault->status(Uid).withoutChip;
                CHECK(bench.letsIn(code));
                CHECK(bench.wallet() == wallet);
                Vault::Restored restored;
                if (back) {
                    CHECK(bench.letsIn("2222") && bench.get("2222") == key);
                } else if (chip) {
                    // the code is the way in as before, and the switch can be done again
                    CHECK(bench.vault->leaveChip(Uid, pin(code), pin("2222"), restored).ok() && !restored.missing);
                }
                CHECK(bench.unlock("2222") == Result::Ok && bench.get("2222") == key && bench.wallet() == wallet);
            },
            {"store-write", "store-saved"});
    }
}

int main(int argc, char **argv)
{
    if (!initSecrets())
        return 1;
    signal(SIGPIPE, SIG_IGN);
    crypto::setCheapCosts();
    return check::run(argc, argv);
}
