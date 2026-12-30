// SPDX-License-Identifier: GPL-3.0-or-later
#include "vault.h"
#include "code.h"
#include "crashpoint.h"

#include <QLoggingCategory>

#include <algorithm>
#include <cstring>
#include <ctime>
#include <set>

namespace keyhold
{
using backend::Client;
using backend::FingerState;
using backend::Method;
using crypto::KeyPair;
using store::Load;
using store::Previous;
using BackendStatus = wire::Status;

Q_LOGGING_CATEGORY(lcVault, "keyhold.vault", QtInfoMsg)

namespace
{
constexpr time_t DraftSeconds = 60 * 60; ///< a code that is shown may wait this long for its confirmation
constexpr time_t CodeKnownSeconds = 30 * 60; ///< after a login with the code
constexpr size_t AppKeySize = 32;
constexpr size_t MaxStoredKeys = 64; ///< of one application, as no prompt slows it down
constexpr size_t MaxPin = 512;
const std::string Software = "software"; ///< the backend that needs no hardware
constexpr uint32_t Nobody = 0x03fffffe; ///< account for the trial of a backend; the highest ones a TEE has places for

Answer answerOf(const backend::Outcome &outcome)
{
    switch (outcome.status) {
    case BackendStatus::Ok:
        return {};
    case BackendStatus::WrongPin:
        return {Result::WrongPin};
    case BackendStatus::LockedOut:
        return {Result::LockedOut, outcome.seconds};
    case BackendStatus::Lost:
        return {Result::KeyLost};
    default:
        return {Result::Unavailable};
    }
}

bool usablePin(const Secret &pin)
{
    return !pin.empty() && pin.size() < MaxPin && !memchr(pin.data(), 0, pin.size());
}

std::string hex(View data)
{
    std::string text;
    for (const uint8_t byte : data) {
        text += "0123456789abcdef"[byte >> 4];
        text += "0123456789abcdef"[byte & 15];
    }
    return text;
}

// 256 bit as 43 printable characters, so that it can also be typed into a wallet dialog
Secret newWalletPassword()
{
    static constexpr char Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    Secret password = Secret::random(43);
    for (size_t i = 0; i < password.size(); ++i)
        password.data()[i] = uint8_t(Alphabet[password.data()[i] & 63]);
    return password;
}
}

struct Vault::Session {
    Secret wallet;
    Bytes fingerBlob;
    bool pinKnown = false; ///< a PIN was accepted since the boot, so the finger list it was sealed for is known
    bool wrapLost = false;
    bool codeNeeded = false;
    bool pinTrouble = false; ///< codeNeeded, though the blob is fine: only another PIN shows whether it is over
    Secret setupPin; ///< before the set-up

    std::optional<KeyPair> code; ///< of a login with the code
    time_t codeUntil = 0;

    struct Draft {
        Secret code; ///< so that no other one than the user saw becomes valid
        store::Recovery recovery;
        Secret wrappingKey;
        std::optional<store::Wrap> wrap; ///< of the set-up
        time_t until = 0;
    };
    std::optional<Draft> draft;
};

Vault::Vault(Settings settings, Account &account)
    : m_settings(std::move(settings))
    , m_account(account)
    , m_directory(m_settings.stateDirectory, [this](uint32_t uid, const User &user) {
        return belongs(uid, user);
    })
{
}

Vault::~Vault() = default;

Vault::Session &Vault::sessionOf(uint32_t uid)
{
    auto &session = m_sessions[uid];
    if (!session)
        session = std::make_unique<Session>();
    if (session->draft && session->draft->until < time(nullptr))
        session->draft.reset();
    if (session->code && session->codeUntil < time(nullptr))
        session->code.reset();
    return *session;
}

bool Vault::belongs(uint32_t uid, const User &user)
{
    if (!user.setUp() || user.account.empty())
        return true;
    const std::string name = m_account.name(uid);
    if (name.empty() || name == user.account || m_renamed[uid] == name)
        return true;
    // an account that got another name still has our hash, a new one its own
    switch (m_account.hasLogin(uid, user.recovery->loginHash)) {
    case BackendStatus::Ok:
        m_renamed[uid] = name;
        return true;
    case BackendStatus::WrongPin:
        break;
    default:
        return true;
    }
    if (const auto it = m_sessions.find(uid); it != m_sessions.end())
        *it->second = Session{};
    if (m_settings.walletClosed)
        m_settings.walletClosed(uid);
    return false;
}

Client Vault::client(const std::string &backend) const
{
    Client client(m_settings.backendSocket(backend), m_settings.backendTimeoutMs);
    client.setPatience(m_backendHangs);
    return client;
}

bool Vault::backendWorks()
{
    Client client = this->client(m_settings.backend);
    backend::Capabilities capabilities;
    if (client.capabilities(capabilities) != BackendStatus::Ok || capabilities.pin == backend::Level::None)
        return false;
    if (m_backendProven)
        return true;
    const Secret pin = newWalletPassword();
    const Secret secret = Secret::random(crypto::KeySize);
    Secret opened;
    Bytes credential;
    Bytes blob;
    uint32_t operation = 0;
    const bool enrolled = client.enrollPin(Nobody, pin, {}, credential).status == BackendStatus::Ok;
    m_backendProven = enrolled && client.seal(Method::Pin, credential, secret, blob) == BackendStatus::Ok
        && client.begin(blob, operation) == BackendStatus::Ok
        && client.authorizePin(operation, credential, pin).status == BackendStatus::Ok
        && client.finish(operation, opened) == BackendStatus::Ok && opened.equals(secret);
    // what failed may have ended the connection, and with it what was begun
    const bool ended = !enrolled || this->client(m_settings.backend).retirePin(credential, {}) == BackendStatus::Ok;
    m_backendProven = m_backendProven && ended;
    if (!m_backendProven)
        qCWarning(lcVault) << "the backend" << m_settings.backend.c_str() << "answers but does not work: nobody can be set up";
    return m_backendProven;
}

bool Vault::unlocked(uint32_t uid) const
{
    const auto it = m_sessions.find(uid);
    return it != m_sessions.end() && !it->second->wallet.empty();
}

bool Vault::codeNeeded(uint32_t uid) const
{
    const auto it = m_sessions.find(uid);
    return it != m_sessions.end() && it->second->codeNeeded;
}

// ---- the account

Answer Vault::checkAccount(uint32_t uid, const Secret &password)
{
    if (!usablePin(password))
        return {Result::WrongPin};
    const View id(reinterpret_cast<const uint8_t *>(&uid), sizeof uid);
    if (const uint32_t seconds = m_failures.wait(id))
        return {Result::LockedOut, seconds};
    switch (m_account.check(uid, password)) {
    case BackendStatus::Ok:
        m_failures.success(id);
        return {};
    case BackendStatus::WrongPin: {
        m_failures.attempt(id);
        const uint32_t seconds = m_failures.wait(id);
        return seconds ? Answer{Result::LockedOut, seconds} : Answer{Result::WrongPin};
    }
    default:
        return {Result::Unavailable};
    }
}

bool Vault::settleLogin(uint32_t uid, const User &user)
{
    // The mark first: with it a PIN is checked by us and, should we be gone, by whatever /etc/shadow has. The other way
    // round there would be a moment in which only the code works and nobody says so.
    if (!m_directory.mark(uid)) {
        qCWarning(lcVault) << "cannot mark the account of user" << uid;
        return false;
    }
    CRASH_POINT("code-marked");
    if (user.recovery->loginHash.empty() || m_account.setLogin(uid, user.recovery->loginHash) != BackendStatus::Ok) {
        qCWarning(lcVault) << "the recovery code of user" << uid << "is not a login yet; trying again at the next start";
        return false;
    }
    return true;
}

void Vault::start()
{
    for (const uint32_t uid : m_directory.users()) {
        User user;
        if (m_directory.load(uid, user) != Load::Ok || !user.setUp())
            continue;
        settleLogin(uid, user);
        if (const std::string name = m_account.name(uid); !name.empty() && name != user.account) {
            user.account = name;
            m_directory.save(uid, user, Previous::Keep);
        }
        endRetired(uid, user);
    }
}

// ---- the backend

Answer Vault::open(const store::Wrap &wrap, const Secret &pin, Secret &wrappingKey, bool *begun) const
{
    Client client = this->client(wrap.backend);
    uint32_t operation = 0;
    backend::Outcome outcome{client.begin(wrap.blob, operation)};
    if (begun)
        *begun = outcome.status == BackendStatus::Ok;
    if (outcome.status == BackendStatus::Ok)
        outcome = client.authorizePin(operation, wrap.credential, pin);
    if (outcome.status == BackendStatus::Ok)
        outcome.status = client.finish(operation, wrappingKey);
    return answerOf(outcome);
}

Answer Vault::openWrap(uint32_t uid, const User &user, const Secret &pin, Secret &wrappingKey)
{
    if (!user.wrap)
        return {Result::KeyLost};
    if (!usablePin(pin))
        return {Result::WrongPin};
    Session &session = sessionOf(uid);
    const Answer answer = open(*user.wrap, pin, wrappingKey, &session.pinTrouble);
    session.codeNeeded = answer.result == Result::Unavailable || answer.result == Result::KeyLost;
    if (answer.result != Result::Unavailable)
        session.wrapLost = answer.result == Result::KeyLost;
    return answer;
}

Answer Vault::newWrap(uint32_t uid, User &user, const std::string &backend, const Secret &pin, Secret &wrappingKey) const
{
    const Bytes current = user.wrap && user.wrap->backend == backend ? user.wrap->credential : Bytes();
    store::Wrap wrap;
    wrap.backend = backend;
    if (wrappingKey.empty()) {
        wrappingKey = Secret::random(crypto::KeySize);
        wrap.id = hex(crypto::randomBytes(8));
    } else {
        wrap.id = user.wrap->id;
    }
    Client client = this->client(wrap.backend);
    if (client.enrollPin(uid, pin, current, wrap.credential).status != BackendStatus::Ok)
        return {Result::Unavailable};
    CRASH_POINT("backend-enrolled");
    if (client.seal(Method::Pin, wrap.credential, wrappingKey, wrap.blob) != BackendStatus::Ok)
        return {Result::Unavailable};
    if (user.wrap && !user.wrap->credential.empty())
        user.retired.push_back({user.wrap->backend, user.wrap->credential});
    user.wrap = std::move(wrap);
    return {};
}

void Vault::endRetired(uint32_t uid, User &user)
{
    if (user.retired.empty() || !user.wrap)
        return;
    const size_t count = std::erase_if(user.retired, [&](const store::Retired &old) {
        const bool same = old.backend == user.wrap->backend;
        return client(old.backend).retirePin(old.credential, same ? user.wrap->credential : Bytes()) == BackendStatus::Ok;
    });
    CRASH_POINT("backend-retired");
    if (count && !m_directory.save(uid, user, Previous::Drop))
        qCWarning(lcVault) << "cannot store that the earlier PIN of user" << uid << "has ended; trying again";
}

bool Vault::openWallet(uint32_t uid, const User &user, const Secret &wrappingKey)
{
    Session &session = sessionOf(uid);
    if (!session.wallet.empty())
        return true;
    auto password = store::openWallet(wrappingKey, user);
    if (!password)
        return false;
    session.wallet = std::move(*password);
    if (m_settings.walletOpened)
        m_settings.walletOpened(uid);
    return true;
}

void Vault::sealFinger(uint32_t uid, const User &user, const Secret &wrappingKey)
{
    sessionOf(uid).pinKnown = true;
    Client client = this->client(user.wrap->backend);
    backend::Capabilities capabilities;
    Bytes blob;
    // a sensor that is off for a while leaves the one there is as good as it was
    if (client.capabilities(capabilities) != BackendStatus::Ok || capabilities.fingerState == FingerState::NoSensor)
        return;
    if (capabilities.fingerState == FingerState::Ready)
        client.seal(Method::Finger, user.wrap->credential, wrappingKey, blob);
    sessionOf(uid).fingerBlob = std::move(blob);
}

bool Vault::fingerReady(uint32_t uid, const User &user)
{
    const Session &session = sessionOf(uid);
    if (session.fingerBlob.empty())
        return false;
    Client client = this->client(user.wrap->backend);
    uint32_t operation = 0;
    return client.begin(session.fingerBlob, operation) == BackendStatus::Ok;
}

void Vault::afterPin(uint32_t uid, User &user, const Secret &wrappingKey)
{
    endRetired(uid, user);
    Session &session = sessionOf(uid);
    session.code.reset(); // the PIN works, so nothing has to be restored without a question
    if (store::settle(wrappingKey, user) && !m_directory.save(uid, user, Previous::Keep))
        qCWarning(lcVault) << "cannot store the intake of user" << uid << "; trying again at the next PIN";
    if (!fingerReady(uid, user))
        sealFinger(uid, user, wrappingKey);
}

// ---- login

std::optional<KeyPair> Vault::codeOf(const User &user, const Secret &text) const
{
    // the check character keeps an ordinary wrong PIN from the slow derivation
    const auto parsed = code::parse(text);
    if (!parsed || !user.recovery)
        return {};
    auto pair = code::keyPair(*parsed, user.recovery->salt, user.recovery->cost);
    if (!pair || pair->publicKey != user.recovery->publicKey)
        return {};
    return pair;
}

void Vault::login(uint32_t uid, const Secret &text, const Answered &answered)
{
    User user;
    const Load load = m_directory.load(uid, user);
    if (load != Load::Ok || !user.setUp()) {
        answered({load == Load::Damaged ? Result::Unavailable : Result::NotSetUp});
        return;
    }
    Session &session = sessionOf(uid);
    if (auto pair = codeOf(user, text)) {
        if (session.wallet.empty()) {
            if (auto password = crypto::open(*pair, user.walletRecovery)) {
                session.wallet = std::move(*password);
                if (m_settings.walletOpened)
                    m_settings.walletOpened(uid);
            }
        }
        session.code = std::move(pair);
        session.codeUntil = time(nullptr) + CodeKnownSeconds;
        answered({});
        return;
    }
    Secret wrappingKey;
    const Answer answer = openWrap(uid, user, text, wrappingKey);
    if (answer.ok())
        openWallet(uid, user, wrappingKey);
    if (answer.result == Result::KeyLost)
        qCWarning(lcVault) << "the backend lost the keys of user" << uid << "- only the recovery code helps";
    answered(answer.result == Result::KeyLost ? Answer{Result::Unavailable} : answer);
    if (answer.ok())
        afterPin(uid, user, wrappingKey);
}

void Vault::prepareSetup(uint32_t uid, const Secret &password)
{
    User user;
    const Load load = m_directory.load(uid, user);
    // whoever sent it: it counts only if it is the password
    if (load != Load::Damaged && !user.setUp() && usablePin(password) && m_account.check(uid, password) == BackendStatus::Ok)
        sessionOf(uid).setupPin = password.clone();
}

void Vault::probe(uint32_t uid)
{
    User user;
    if (m_directory.load(uid, user) != Load::Ok || !user.wrap)
        return;
    Client client = this->client(user.wrap->backend);
    uint32_t operation = 0;
    const BackendStatus status = client.begin(user.wrap->blob, operation);
    Session &session = sessionOf(uid);
    if (status == BackendStatus::Ok) {
        client.cancel(operation);
        if (!session.codeNeeded || !session.pinTrouble)
            session.codeNeeded = session.wrapLost = false;
    } else if (status == BackendStatus::Lost) {
        session.codeNeeded = session.wrapLost = true;
    }
}

Answer Vault::walletPassword(uint32_t uid, Secret &password)
{
    // first, as what is open may be of an account that is gone
    User user;
    const Load load = m_directory.load(uid, user);
    if (unlocked(uid)) {
        password = sessionOf(uid).wallet.clone();
        return {};
    }
    switch (load) {
    case Load::Damaged:
        return {Result::Unavailable};
    case Load::None:
        user.walletPlain = newWalletPassword();
        // a password that is not on the disk must not be used for a wallet
        if (!m_directory.save(uid, user, Previous::Drop))
            return {Result::Unavailable};
        break;
    case Load::Ok:
        break;
    }
    if (!user.walletPlain)
        return {Result::Waiting};
    password = std::move(*user.walletPlain);
    return {};
}

// ---- application keys

bool Vault::isLost(uint32_t uid, const User &user, const store::Key &key)
{
    return !user.wrap || key.wrapId != user.wrap->id || sessionOf(uid).wrapLost;
}

Answer Vault::check(uint32_t uid, const User &user, const KeyRequest &request)
{
    const store::Key *key = user.find(request.app, request.name);
    const bool lost = key && isLost(uid, user, *key);
    switch (request.action) {
    case KeyRequest::Create:
        if (key && !(lost && request.replaceLost))
            return {Result::Exists};
        // without a wrapping key there is nothing to protect a new one with
        return {sessionOf(uid).wrapLost ? Result::Unavailable : Result::Ok};
    case KeyRequest::Get:
        return {!key ? Result::NotFound : lost ? Result::KeyLost : Result::Ok};
    case KeyRequest::Delete:
        return {key ? Result::Ok : Result::NotFound};
    }
    return {Result::InvalidArgument};
}

Vault::Plan Vault::prepare(uint32_t uid, const KeyRequest &request)
{
    Session &session = sessionOf(uid);
    Plan plan;
    User user;
    const Load load = m_directory.load(uid, user);
    if (load == Load::Damaged || !user.setUp()) {
        plan.answer = {load == Load::Damaged ? Result::Unavailable : Result::NotSetUp};
        return plan;
    }
    if (!user.wrap) {
        plan.answer = {Result::Unavailable};
        return plan;
    }
    plan.backendSocket = m_settings.backendSocket(user.wrap->backend);
    Client client = this->client(user.wrap->backend);
    backend::Capabilities capabilities;
    uint32_t operation = 0;
    BackendStatus status = client.capabilities(capabilities);
    if (status == BackendStatus::Ok)
        status = client.begin(user.wrap->blob, operation);
    if (status == BackendStatus::Ok)
        client.cancel(operation);
    if (status == BackendStatus::Lost || (status == BackendStatus::Ok && !session.pinTrouble))
        session.wrapLost = status == BackendStatus::Lost;
    if (status == BackendStatus::Ok && session.wrapLost)
        status = BackendStatus::Lost; // the PIN is what it forgot
    plan.answer = check(uid, user, request);

    if (status != BackendStatus::Ok) {
        // the code still opens what can be recovered
        const store::Key *key = user.find(request.app, request.name);
        if (key && (request.action == KeyRequest::Delete || (request.action == KeyRequest::Get && !key->recovery.empty()))) {
            plan.answer = {};
            plan.code = true;
        } else if (plan.answer.ok()) {
            plan.answer = {Result::Unavailable};
        }
        return plan;
    }
    if (!plan.answer.ok())
        return plan;

    if (capabilities.fingerState == FingerState::NoFinger)
        plan.hint = FingerHint::NoFinger;
    if (capabilities.fingerState == FingerState::NoSensor)
        plan.hint = FingerHint::Sensor;
    if (capabilities.fingerState != FingerState::Ready)
        return plan;
    if (!session.pinKnown) { // after a login with the code as well
        plan.hint = FingerHint::FirstPin;
        return plan;
    }
    status = session.fingerBlob.empty() ? BackendStatus::Changed : client.begin(session.fingerBlob, operation);
    if (status == BackendStatus::Ok) {
        client.cancel(operation);
        plan.fingerBlob = session.fingerBlob;
    } else if (status == BackendStatus::Changed || status == BackendStatus::Lost) {
        session.fingerBlob.clear();
        plan.hint = FingerHint::Changed;
    } else {
        plan.hint = FingerHint::Sensor;
    }
    return plan;
}

Answer Vault::perform(uint32_t uid, User &user, const KeyRequest &request, const Secret &wrappingKey, Secret &key)
{
    // a finger may still bring the one from before a new PIN: nothing may be encrypted with that any more
    if (!wrappingKey.empty() && !store::openWallet(wrappingKey, user))
        return {Result::Unavailable};
    const bool settled = !wrappingKey.empty() && store::settle(wrappingKey, user);
    if (settled && request.action == KeyRequest::Get)
        m_directory.save(uid, user, Previous::Keep); // if not, it stays sealed and opens the next time as well
    if (const Answer answer = check(uid, user, request); !answer.ok())
        return answer;
    const auto entry = std::find_if(user.keys.begin(), user.keys.end(), [&](const store::Key &candidate) {
        return candidate.app == request.app && candidate.name == request.name;
    });
    switch (request.action) {
    case KeyRequest::Get: {
        auto opened = store::openKey(wrappingKey, *entry);
        if (!opened)
            return {Result::Unavailable};
        key = std::move(*opened);
        return {};
    }
    case KeyRequest::Delete:
        user.keys.erase(entry);
        // the version before would still have it
        return {m_directory.save(uid, user, Previous::Drop) ? Result::Ok : Result::Unavailable};
    case KeyRequest::Create: {
        if (entry != user.keys.end()) {
            if (!m_directory.archive(uid))
                return {Result::Unavailable};
            user.keys.erase(entry);
        }
        Secret fresh = Secret::random(AppKeySize);
        store::Key made;
        made.app = request.app;
        made.name = request.name;
        made.created = time(nullptr);
        made.recoverable = request.recoverable;
        made.wrapId = user.wrap->id;
        made.box = store::boxKey(wrappingKey, made.app, made.name, fresh);
        if (made.recoverable)
            made.recovery = crypto::seal(user.recovery->publicKey, fresh);
        user.keys.push_back(std::move(made));
        // an application must never get a key that is not on the disk
        if (!m_directory.save(uid, user, Previous::Keep))
            return {Result::Unavailable};
        key = std::move(fresh);
        return {};
    }
    }
    return {Result::InvalidArgument};
}

Answer Vault::approveWithFinger(uint32_t uid, const KeyRequest &request, const Secret &wrappingKey, Secret &key)
{
    User user;
    if (m_directory.load(uid, user) != Load::Ok || !user.setUp())
        return {Result::Unavailable};
    return perform(uid, user, request, wrappingKey, key);
}

Answer Vault::approveWithPin(uint32_t uid, const KeyRequest &request, const Secret &text, bool code, Secret &key)
{
    User user;
    if (m_directory.load(uid, user) != Load::Ok || !user.setUp())
        return {Result::Unavailable};
    if (const auto pair = codeOf(user, text)) {
        const store::Key *entry = user.find(request.app, request.name);
        if (!entry)
            return {request.action == KeyRequest::Create ? Result::Unavailable : Result::NotFound};
        if (request.action == KeyRequest::Delete)
            return perform(uid, user, request, {}, key);
        auto secret = request.action == KeyRequest::Get ? crypto::open(*pair, entry->recovery) : std::nullopt;
        if (!secret)
            return {Result::Unavailable};
        key = std::move(*secret);
        return {};
    }
    Secret wrappingKey;
    if (const Answer answer = openWrap(uid, user, text, wrappingKey); !answer.ok())
        return code && (answer.result == Result::Unavailable || answer.result == Result::KeyLost) ? Answer{Result::WrongCode} : answer;
    openWallet(uid, user, wrappingKey);
    const Answer answer = perform(uid, user, request, wrappingKey, key);
    afterPin(uid, user, wrappingKey);
    return answer;
}

Answer Vault::storeKey(uint32_t uid, const KeyRequest &request, const Secret &key)
{
    if (key.size() != AppKeySize)
        return {Result::InvalidArgument};
    User user;
    const Load load = m_directory.load(uid, user);
    if (load == Load::Damaged || !user.setUp())
        return {load == Load::Damaged ? Result::Unavailable : Result::NotSetUp};
    if (user.find(request.app, request.name))
        return {Result::Exists};
    if (!user.wrap || !user.intake)
        return {Result::Unavailable};
    // nothing is entrusted to a backend that does not know the wrapping key right now
    Client client = this->client(user.wrap->backend);
    uint32_t operation = 0;
    if (client.begin(user.wrap->blob, operation) != BackendStatus::Ok)
        return {Result::Unavailable};
    client.cancel(operation);
    if (sessionOf(uid).wrapLost)
        return {Result::Unavailable};
    const auto count = std::count_if(user.keys.begin(), user.keys.end(), [&](const store::Key &other) {
        return other.app == request.app;
    });
    if (size_t(count) >= MaxStoredKeys)
        return {Result::TooMany};
    store::Key made;
    made.app = request.app;
    made.name = request.name;
    made.created = time(nullptr);
    made.recoverable = request.recoverable;
    made.wrapId = user.wrap->id;
    made.sealed = store::sealKey(*user.intake, made.app, made.name, key);
    if (made.recoverable)
        made.recovery = crypto::seal(user.recovery->publicKey, key);
    user.keys.push_back(std::move(made));
    return {m_directory.save(uid, user, Previous::Same) ? Result::Ok : Result::Unavailable};
}

void Vault::takeBack(uint32_t uid, const KeyRequest &request)
{
    User user;
    if (request.action != KeyRequest::Create || m_directory.load(uid, user) != Load::Ok || !user.setUp())
        return;
    std::erase_if(user.keys, [&](const store::Key &key) {
        return key.app == request.app && key.name == request.name;
    });
    m_directory.save(uid, user, Previous::Drop);
}

std::string Vault::chooseApp(uint32_t uid, const std::vector<std::string> &candidates)
{
    User user;
    if (candidates.size() > 1 && m_directory.load(uid, user) == Load::Ok) {
        for (const std::string &app : candidates) {
            for (const store::Key &key : user.keys) {
                if (key.app == app)
                    return app;
            }
        }
    }
    return candidates.empty() ? std::string() : candidates.front();
}

void Vault::list(uint32_t uid, const std::string &app, const std::function<void(const Listed &)> &each)
{
    User user;
    if (m_directory.load(uid, user) != Load::Ok)
        return;
    for (const store::Key &key : user.keys) {
        if (key.app == app)
            each({&key, isLost(uid, user, key)});
    }
}

// ---- settings

Vault::Status Vault::status(uint32_t uid)
{
    const Session &session = sessionOf(uid);
    Status status;
    status.prepared = !session.setupPin.empty();
    status.backend = status.defaultBackend = m_settings.backend;
    User user;
    const Load load = m_directory.load(uid, user);
    status.setUp = user.setUp();
    status.unlocked = unlocked(uid) || (load != Load::Damaged && !status.setUp);
    if (user.wrap) {
        status.backend = user.wrap->backend;
        status.withoutChip = status.backend == Software && status.backend != status.defaultBackend;
        probe(uid);
    }
    status.lost = load == Load::Damaged || (status.setUp && (!user.wrap || session.wrapLost));
    if (user.recovery)
        status.recoveryCreated = user.recovery->created;
    for (const store::Key &key : user.keys) {
        if (isLost(uid, user, key))
            status.lostKeys.emplace_back(key.app, key.name);
    }
    status.newPin = client(status.backend).capabilities(status.capabilities) == BackendStatus::Ok
        && status.capabilities.pin != backend::Level::None;
    status.silent = !status.newPin || session.codeNeeded;
    if (!status.setUp && load != Load::Damaged) {
        status.noFiles = m_settings.backendFiles && !m_settings.backendFiles();
        status.canSetUp = !status.noFiles && backendWorks();
        status.silent = !status.canSetUp;
        status.hasPin = m_account.state(uid) != AccountState::NoPassword;
    }
    status.codeKnown = session.code.has_value();
    status.canStore = status.setUp && user.wrap && user.intake && !session.wrapLost;
    return status;
}

Answer Vault::draftRecovery(uint32_t uid, User &user, const std::string &backend, const Secret &pin, Secret &shownCode)
{
    Session::Draft draft;
    if (!user.setUp() && m_settings.loginAsks && !m_settings.loginAsks())
        return {Result::Unsupported};
    if (user.setUp()) {
        if (const Answer answer = openWrap(uid, user, pin, draft.wrappingKey); !answer.ok())
            return answer;
        // a new code ends the old one, which may be all that is left for a lost key
        for (const store::Key &key : user.keys) {
            if (isLost(uid, user, key))
                return {Result::KeyLost};
        }
    } else {
        // the draft of another page ends even if this fails: the new enrolment takes the place of its own
        sessionOf(uid).draft.reset();
        if (backend == m_settings.backend && !backendWorks())
            return {Result::Unavailable};
        if (const Answer answer = newWrap(uid, user, backend, pin, draft.wrappingKey); !answer.ok())
            return answer;
        draft.wrap = user.wrap;
    }
    Secret code = code::generate();
    draft.recovery.salt = crypto::randomBytes(crypto::SaltSize);
    draft.recovery.cost = crypto::codeCost();
    const auto pair = code::keyPair(code, draft.recovery.salt, draft.recovery.cost);
    draft.recovery.loginHash = code::loginHash(code);
    if (!pair || draft.recovery.loginHash.empty())
        return {Result::Unavailable};
    draft.recovery.publicKey = pair->publicKey;
    draft.until = time(nullptr) + DraftSeconds;
    shownCode = code::format(code);
    draft.code = std::move(code);
    sessionOf(uid).draft = std::move(draft);
    return {};
}

Answer Vault::beginRecovery(uint32_t uid, const Secret &pin, Secret &shownCode)
{
    return beginWith(m_settings.backend, uid, pin, shownCode);
}

bool Vault::reachable()
{
    std::set<std::string> backends;
    for (const uint32_t uid : m_directory.users()) {
        User user;
        if (m_directory.load(uid, user) == Load::Ok && user.setUp() && user.wrap)
            backends.insert(user.wrap->backend);
    }
    if (backends.empty()) {
        if (m_settings.backendFiles && !m_settings.backendFiles())
            return true;
        backends.insert(m_settings.backend);
    }
    return std::all_of(backends.begin(), backends.end(), [this](const std::string &backend) {
        backend::Capabilities capabilities;
        return client(backend).capabilities(capabilities) == BackendStatus::Ok && capabilities.pin != backend::Level::None;
    });
}

bool Vault::tryBackend()
{
    m_backendProven = false;
    return !(m_settings.backendFiles && !m_settings.backendFiles()) && backendWorks();
}

Answer Vault::beginWithoutChip(uint32_t uid, const Secret &pin, Secret &shownCode)
{
    User user;
    if (m_directory.load(uid, user) == Load::Damaged)
        return {Result::Unavailable};
    if (user.setUp())
        return {Result::Exists};
    if (m_settings.backend == Software || tryBackend())
        return {Result::ChipWorks};
    return beginWith(Software, uid, pin, shownCode);
}

Answer Vault::beginWith(const std::string &backend, uint32_t uid, const Secret &pin, Secret &shownCode)
{
    User user;
    if (m_directory.load(uid, user) == Load::Damaged)
        return {Result::Unavailable};
    if (!usablePin(pin))
        return {Result::InvalidArgument};
    if (!user.setUp()) {
        const AccountState state = m_account.state(uid);
        if (state == AccountState::Unknown)
            return {Result::Unavailable};
        // an account without a password gets its PIN here
        if (state == AccountState::HasPassword) {
            if (const Answer answer = checkAccount(uid, pin); !answer.ok())
                return answer;
        }
    }
    return draftRecovery(uid, user, backend, pin, shownCode);
}

Answer Vault::beginPreparedSetup(uint32_t uid, Secret &shownCode)
{
    User user;
    if (m_directory.load(uid, user) == Load::Damaged)
        return {Result::Unavailable};
    if (user.setUp())
        return {Result::Exists};
    const Secret pin = sessionOf(uid).setupPin.clone();
    if (pin.empty())
        return {Result::NotSetUp};
    // it may have been changed since
    if (const Answer answer = checkAccount(uid, pin); !answer.ok()) {
        sessionOf(uid).setupPin = {};
        return answer;
    }
    return draftRecovery(uid, user, m_settings.backend, pin, shownCode);
}

bool Vault::isDraft(uint32_t uid, const Secret &shownCode)
{
    const Session &session = sessionOf(uid);
    const auto shown = code::parse(shownCode);
    return shown && session.draft && session.draft->code.equals(*shown);
}

Answer Vault::confirmRecovery(uint32_t uid, const Secret &shownCode)
{
    Session &session = sessionOf(uid);
    User user;
    if (m_directory.load(uid, user) == Load::Damaged)
        return {Result::Unavailable};
    // a page that did not hear the answer, because we went away over it, asks again
    if (!isDraft(uid, shownCode))
        return {user.setUp() && codeOf(user, shownCode) ? Result::Ok : Result::NotFound};
    const Session::Draft &draft = *session.draft;
    std::optional<Secret> wallet;
    if (user.setUp() == draft.wrap.has_value()) {
        // set up in another way meanwhile
    } else if (user.setUp()) {
        wallet = store::openWallet(draft.wrappingKey, user);
    } else {
        user.wrap = draft.wrap;
        wallet = user.walletPlain ? std::move(user.walletPlain) : newWalletPassword();
        user.walletPlain.reset();
    }
    if (!wallet) { // or restored: this code will never fit
        session.draft.reset();
        return {Result::NotFound};
    }
    user.account = m_account.name(uid);
    user.recovery = draft.recovery;
    user.recovery->created = time(nullptr);
    user.wallet = store::boxWallet(draft.wrappingKey, *wallet);
    user.walletRecovery = crypto::seal(user.recovery->publicKey, *wallet);
    store::settle(draft.wrappingKey, user);
    for (store::Key &key : user.keys) {
        key.recovery.clear();
        if (!key.recoverable)
            continue;
        const auto secret = store::openKey(draft.wrappingKey, key);
        if (!secret)
            return {Result::Unavailable};
        key.recovery = crypto::seal(user.recovery->publicKey, *secret);
    }
    // the version before opens with the old code, or with nothing at all
    if (!m_directory.save(uid, user, Previous::Drop))
        return {Result::Unavailable};
    CRASH_POINT("code-stored");
    // From here on the PIN works through us, the code through us, and /etc/shadow is one of the two. If it cannot be
    // written now, the next start does it.
    settleLogin(uid, user);
    CRASH_POINT("code-done");
    session.setupPin = {};
    if (session.wallet.empty()) {
        session.wallet = std::move(*wallet);
        if (m_settings.walletOpened)
            m_settings.walletOpened(uid);
    }
    const Secret wrappingKey = std::move(session.draft->wrappingKey);
    session.draft.reset();
    session.code.reset();
    sealFinger(uid, user, wrappingKey);
    return {};
}

void Vault::cancelRecovery(uint32_t uid, const Secret &shownCode)
{
    if (isDraft(uid, shownCode))
        sessionOf(uid).draft.reset();
}

Answer Vault::changePin(uint32_t uid, const Secret &old, const Secret &pin)
{
    if (!usablePin(pin))
        return {Result::InvalidArgument};
    if (!usablePin(old))
        return {Result::WrongPin};
    User user;
    if (m_directory.load(uid, user) == Load::Damaged)
        return {Result::Unavailable};
    if (!user.setUp())
        return {Result::NotSetUp};
    if (!user.wrap)
        return {Result::Unavailable};
    Secret before;
    if (const Answer answer = open(*user.wrap, old, before); !answer.ok())
        return answer.result == Result::KeyLost ? Answer{Result::Unavailable} : answer;
    const auto wallet = store::openWallet(before, user);
    if (!wallet)
        return {Result::Unavailable};
    store::settle(before, user);
    // Everything new, so that the old PIN opens nothing from now on, not even with a copy of the old files. One write
    // decides which of the two counts.
    const std::string beforeId = user.wrap->id;
    Secret wrappingKey;
    if (const Answer answer = newWrap(uid, user, user.wrap->backend, pin, wrappingKey); !answer.ok())
        return answer;
    user.wallet = store::boxWallet(wrappingKey, *wallet);
    for (store::Key &key : user.keys) {
        // one that does not open stays as it is: lost, and the code may bring it back
        const auto secret = key.wrapId == beforeId ? store::openKey(before, key) : std::nullopt;
        if (!secret)
            continue;
        key.box = store::boxKey(wrappingKey, key.app, key.name, *secret);
        key.wrapId = user.wrap->id;
    }
    user.intake.reset();
    store::settle(wrappingKey, user);
    if (!m_directory.save(uid, user, Previous::Drop))
        return {Result::Unavailable};
    endRetired(uid, user);
    Session &session = sessionOf(uid);
    session.draft.reset(); // made for the wrapping key before
    session.fingerBlob.clear(); // the same
    sealFinger(uid, user, wrappingKey);
    return {};
}

Answer Vault::restore(uint32_t uid, const Secret &typedCode, const Secret &pin, Restored &restored)
{
    return restoreIn({}, uid, typedCode, pin, restored);
}

Answer Vault::restoreIn(const std::string &backend, uint32_t uid, const Secret &typedCode, const Secret &pin, Restored &restored)
{
    if (!usablePin(pin))
        return {Result::InvalidArgument};
    restored = {};
    Session &session = sessionOf(uid);
    const auto parsed = code::parse(typedCode);
    if (!typedCode.empty() && !parsed)
        return {Result::BadCode};
    User user;
    const Load load = m_directory.load(uid, user);
    std::optional<KeyPair> pair;
    if (load == Load::Ok && user.setUp()) {
        if (parsed)
            pair = codeOf(user, *parsed);
        else if (session.code)
            pair = KeyPair::fromSecret(session.code->secret.clone());
        if (!pair)
            return {parsed ? Result::WrongCode : Result::NotFound};
        if (!m_directory.archive(uid))
            return {Result::Unavailable};
    } else {
        // The store is gone or damaged, but the account still has the code as its login: the user starts with a new
        // store under the same code.
        if (!parsed)
            return {Result::NotFound};
        if (const Answer answer = checkAccount(uid, code::format(*parsed)); !answer.ok())
            return answer.result == Result::WrongPin ? Answer{Result::WrongCode} : answer;
        if (!m_directory.archive(uid))
            return {Result::Unavailable};
        store::Recovery recovery;
        recovery.salt = crypto::randomBytes(crypto::SaltSize);
        recovery.cost = crypto::codeCost();
        recovery.loginHash = code::loginHash(*parsed);
        recovery.created = time(nullptr);
        pair = code::keyPair(*parsed, recovery.salt, recovery.cost);
        if (!pair || recovery.loginHash.empty())
            return {Result::Unavailable};
        recovery.publicKey = pair->publicKey;
        const Secret password = user.walletPlain ? std::move(*user.walletPlain) : newWalletPassword();
        user = {};
        user.recovery = std::move(recovery);
        user.walletRecovery = crypto::seal(user.recovery->publicKey, password);
    }
    const auto wallet = crypto::open(*pair, user.walletRecovery);
    if (!wallet)
        return {Result::Unavailable};
    restored.wallet = load == Load::Ok;

    // The PIN may still be the one the backend knows; then nothing was lost
    Secret wrappingKey;
    const std::string used = user.wrap ? user.wrap->backend : m_settings.backend;
    const bool stays = backend.empty() || backend == used;
    if (!stays || !openWrap(uid, user, pin, wrappingKey).ok()) {
        wrappingKey = {};
        if (!newWrap(uid, user, stays ? used : backend, pin, wrappingKey).ok())
            return {Result::Unavailable};
    }
    user.account = m_account.name(uid);
    user.wallet = store::boxWallet(wrappingKey, *wallet);
    store::settle(wrappingKey, user); // first, as what does not open is for the code
    for (store::Key &key : user.keys) {
        if (key.wrapId == user.wrap->id)
            continue;
        const auto secret = key.recovery.empty() ? std::nullopt : crypto::open(*pair, key.recovery);
        if (!secret) {
            ++restored.missing;
            continue;
        }
        key.box = store::boxKey(wrappingKey, key.app, key.name, *secret);
        key.wrapId = user.wrap->id;
        ++restored.keys;
    }
    if (!m_directory.save(uid, user, Previous::Drop))
        return {Result::Unavailable};
    settleLogin(uid, user);
    endRetired(uid, user);
    session.fingerBlob.clear();
    session.wrapLost = session.codeNeeded = session.pinTrouble = false;
    session.code.reset();
    session.wallet = wallet->clone();
    if (m_settings.walletOpened)
        m_settings.walletOpened(uid);
    sealFinger(uid, user, wrappingKey);
    return {};
}

Answer Vault::switchBackend(uint32_t uid, const Secret &text, const Secret &newPin, Restored &restored)
{
    restored = {};
    User user;
    if (m_directory.load(uid, user) != Load::Ok)
        return {Result::Unavailable};
    if (!user.setUp())
        return {Result::NotSetUp};
    if (user.wrap && user.wrap->backend == m_settings.backend)
        return {Result::Exists};
    if (codeOf(user, text))
        return restoreIn(m_settings.backend, uid, text, newPin, restored);
    if (!user.wrap)
        return {Result::Unavailable};
    // the wrapping key stays, so one write moves everything
    Secret wrappingKey;
    if (const Answer answer = open(*user.wrap, text, wrappingKey); !answer.ok())
        return answer;
    store::settle(wrappingKey, user);
    if (!newWrap(uid, user, m_settings.backend, text, wrappingKey).ok() || !m_directory.save(uid, user, Previous::Drop))
        return {Result::Unavailable};
    restored.wallet = true;
    restored.keys = uint32_t(user.keys.size());
    Session &session = sessionOf(uid);
    session.wrapLost = session.codeNeeded = session.pinTrouble = false;
    session.fingerBlob.clear();
    endRetired(uid, user);
    openWallet(uid, user, wrappingKey);
    sealFinger(uid, user, wrappingKey);
    return {};
}

Answer Vault::leaveChip(uint32_t uid, const Secret &typedCode, const Secret &pin, Restored &restored)
{
    restored = {};
    User user;
    // a damaged store is replaced with the code, as restore() does it
    if (m_directory.load(uid, user) != Load::Damaged) {
        if (!user.setUp())
            return {Result::NotSetUp};
        if (user.wrap && user.wrap->backend == Software)
            return {Result::Exists};
    }
    if (typedCode.empty()) // also after a login with it: this is for the user alone to decide
        return {Result::BadCode};
    if (m_settings.backend == Software || tryBackend())
        return {Result::ChipWorks};
    return restoreIn(Software, uid, typedCode, pin, restored);
}

Answer Vault::returnToChip(uint32_t uid, const Secret &pin, Restored &restored)
{
    restored = {};
    if (!usablePin(pin))
        return {Result::WrongPin};
    if (!tryBackend())
        return {Result::Unavailable};
    return switchBackend(uid, pin, {}, restored);
}

Answer Vault::startOver(uint32_t uid, const Secret &pin)
{
    User user;
    if (m_directory.load(uid, user) != Load::Ok)
        return {Result::Unavailable};
    if (!user.setUp())
        return {Result::NotSetUp};
    Secret wrappingKey;
    if (const Answer answer = openWrap(uid, user, pin, wrappingKey); !answer.ok())
        return answer.result == Result::KeyLost ? Answer{Result::Unavailable} : answer;
    if (!m_directory.archive(uid))
        return {Result::Unavailable};
    std::erase_if(user.keys, [&](const store::Key &key) {
        return isLost(uid, user, key);
    });
    return {m_directory.save(uid, user, Previous::Drop) ? Result::Ok : Result::Unavailable};
}

// ---- across a restart

Secret Vault::session(uint32_t uid) const
{
    const auto it = m_sessions.find(uid);
    if (it == m_sessions.end() || it->second->wallet.empty())
        return {};
    wire::Message message(wire::Type::Session);
    message.add(wire::Tag::User, uid)
        .add(wire::Tag::BootId, view(bootId()))
        .add(wire::Tag::Payload, it->second->wallet)
        .add(wire::Tag::FingerBlob, it->second->fingerBlob)
        .add(wire::Tag::PinKnown, uint32_t(it->second->pinKnown));
    return message.encode();
}

void Vault::restoreSession(uint32_t uid, View data)
{
    const auto message = wire::Message::parse(data);
    const Secret *boot = message ? message->find(wire::Tag::BootId) : nullptr;
    if (!boot || !message->is(wire::Type::Session) || message->number(wire::Tag::User) != uid || boot->text() != bootId())
        return;
    Session &session = sessionOf(uid);
    session.wallet = Secret(message->get(wire::Tag::Payload));
    session.fingerBlob = message->bytes(wire::Tag::FingerBlob);
    // a session of a version without the mark: a finger blob only ever came from a PIN
    session.pinKnown = message->find(wire::Tag::PinKnown) ? message->number(wire::Tag::PinKnown) == 1 : !session.fingerBlob.empty();
}
}
