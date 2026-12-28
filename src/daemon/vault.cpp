// SPDX-License-Identifier: GPL-3.0-or-later
#include "vault.h"
#include "code.h"
#include "crashpoint.h"

#include <QLoggingCategory>

#include <algorithm>
#include <cstring>
#include <ctime>

namespace keyhold
{
using backend::Client;
using backend::FingerState;
using backend::Method;
using crypto::KeyPair;
using crypto::LockedPair;
using store::Load;
using store::Previous;
using BackendStatus = wire::Status;

Q_LOGGING_CATEGORY(lcVault, "keyhold.vault", QtInfoMsg)

namespace
{
constexpr time_t RecoveryDraftSeconds = 15 * 60;
constexpr size_t AppKeySize = 32;
constexpr size_t MaxPin = 512;
constexpr char Fallback[] = "software"; ///< the backend every machine has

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
    bool wrapLost = false;
    bool settled = false; ///< the backend had its turn since the start

    struct RecoveryDraft {
        Secret code;
        store::Recovery recovery;
        Secret wrappingKey; ///< may be empty when there are no keys
        time_t until = 0;
    };
    std::optional<RecoveryDraft> draft;
};

Vault::Vault(Settings settings, Account &account)
    : m_settings(std::move(settings))
    , m_account(account)
    , m_directory(m_settings.stateDirectory)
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
    return *session;
}

Client Vault::client(const std::string &backend) const
{
    Client client(m_settings.backendSocket(backend), m_settings.backendTimeoutMs);
    client.setPatience(m_backendHangs);
    return client;
}

bool Vault::unlocked(uint32_t uid) const
{
    const auto it = m_sessions.find(uid);
    return it != m_sessions.end() && !it->second->wallet.empty();
}

// ---- the PIN and the store

Answer Vault::verify(uint32_t uid, const Secret &pin)
{
    if (!usablePin(pin))
        return {Result::WrongPin};
    const View id(reinterpret_cast<const uint8_t *>(&uid), sizeof uid);
    if (const uint32_t seconds = m_failures.wait(id))
        return {Result::LockedOut, seconds};
    switch (m_account.check(uid, pin)) {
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

// Changes nothing when a PIN is noted already: that is the one the backend knows.
void Vault::notePin(User &user, const KeyPair &pair, const Secret &pin)
{
    if (user.wrap && user.wrap->pinNote.empty() && !user.wrap->pinUnknown)
        user.wrap->pinNote = crypto::seal(pair.publicKey, pin);
    if (user.wrap)
        user.wrap->nextCredential.clear();
}

void Vault::resealWallet(User &user, const Secret &password, View publicKey)
{
    user.wallet = crypto::seal(publicKey, password);
    user.walletRecovery = user.recovery ? crypto::seal(user.recovery->publicKey, password) : Bytes();
    user.walletPlain.reset();
}

Answer Vault::openStore(uint32_t uid, const Secret &pin, User &user, std::optional<KeyPair> &pair)
{
    Session &session = sessionOf(uid);
    const Load load = m_directory.load(uid, user);
    if (load == Load::Damaged)
        return {Result::Unavailable};
    if (load == Load::None || user.walletPlain) {
        pair = KeyPair::random();
        user.pin = LockedPair::lock(*pair, pin);
        Secret password = user.walletPlain ? std::move(*user.walletPlain) : newWalletPassword();
        resealWallet(user, password, pair->publicKey);
        // a password that is not on the disk must not be used for a wallet
        if (!m_directory.save(uid, user, Previous::Drop))
            return {Result::Unavailable};
        session.wallet = std::move(password);
        return {};
    }
    pair = user.pin->unlock(pin);
    if (pair && user.pinNext) {
        // a change that did not get as far as the account
        user.pinNext.reset();
        m_directory.save(uid, user, Previous::Drop);
    } else if (!pair && user.pinNext && (pair = user.pinNext->unlock(pin))) {
        // a change that got as far as the account
        user.pin = std::move(user.pinNext);
        user.pinNext.reset();
        m_directory.save(uid, user, Previous::Drop);
    }
    if (!pair && !session.wallet.empty()) {
        // The PIN was changed behind our back, but the wallet is open. The backend keeps the PIN before, which nobody
        // can tell it; see settleBackend().
        qCInfo(lcVault) << "the PIN of user" << uid << "was changed elsewhere";
        pair = KeyPair::random();
        user.pin = LockedPair::lock(*pair, pin);
        user.pinNext.reset();
        if (user.wrap) {
            user.wrap->pinNote.clear();
            user.wrap->pinUnknown = true;
            user.wrap->nextCredential.clear();
        }
        user.wrapBefore.reset();
        resealWallet(user, session.wallet, pair->publicKey);
        m_directory.save(uid, user, Previous::Drop);
        return {};
    }
    if (!pair)
        return {Result::WrongPin};
    auto password = crypto::open(*pair, user.wallet);
    if (!password)
        return {Result::Unavailable};
    session.wallet = std::move(*password);
    return {};
}

// ---- the backend

Answer Vault::open(const store::Wrap &wrap, const Secret &pin, Secret &wrappingKey) const
{
    Client client = this->client(wrap.backend);
    uint32_t operation = 0;
    backend::Outcome outcome{client.begin(wrap.blob, operation)};
    if (outcome.status == BackendStatus::Ok)
        outcome = client.authorizePin(operation, wrap.credential, pin);
    if (outcome.status == BackendStatus::Ok)
        outcome.status = client.finish(operation, wrappingKey);
    return answerOf(outcome);
}

Answer Vault::openWrap(uint32_t uid, const User &user, const Secret &pin, Secret &wrappingKey)
{
    if (!user.wrap)
        return {Result::Unavailable};
    const Answer answer = open(*user.wrap, pin, wrappingKey);
    if (answer.ok() || answer.result == Result::KeyLost)
        sessionOf(uid).wrapLost = !answer.ok();
    return answer;
}

// Makes a new enrolment with a backend. With a wrapping key it moves there, without there is a new one.
Answer Vault::newWrap(User &user, const std::string &backend, const Secret &pin, Secret &wrappingKey)
{
    store::Wrap wrap;
    wrap.backend = backend;
    if (wrappingKey.empty()) {
        wrappingKey = Secret::random(crypto::KeySize);
        wrap.id = hex(crypto::randomBytes(8));
    } else {
        wrap.id = user.wrap->id;
    }
    Client client = this->client(wrap.backend);
    if (client.enrollPin(pin, {}, nullptr, wrap.credential).status != BackendStatus::Ok)
        return {Result::Unavailable};
    CRASH_POINT("backend-enrolled");
    if (client.seal(Method::Pin, wrap.credential, wrappingKey, wrap.blob) != BackendStatus::Ok)
        return {Result::Unavailable};
    user.wrap = std::move(wrap);
    return {};
}

bool Vault::settlePin(store::Wrap &wrap, const KeyPair &pair, const Secret &pin) const
{
    if (wrap.pinNote.empty())
        return true;
    const auto old = crypto::open(pair, wrap.pinNote);
    if (old && !old->equals(pin)) {
        Client client = this->client(wrap.backend);
        Bytes credential;
        const auto outcome = client.enrollPin(pin, wrap.credential, &*old, credential);
        if (outcome.status == BackendStatus::WrongPin) {
            // must not happen; asking again would only use up tries
            wrap.pinUnknown = true;
        } else if (outcome.status != BackendStatus::Ok) {
            qCWarning(lcVault) << "backend" << wrap.backend.c_str() << "keeps the PIN before for now:" << wire::name(outcome.status);
            return false;
        } else {
            CRASH_POINT("backend-enrolled");
            wrap.credential = std::move(credential);
        }
    }
    wrap.pinNote.clear();
    return true;
}

void Vault::sealFinger(uint32_t uid, const User &user, const Secret &wrappingKey)
{
    Client client = this->client(user.wrap->backend);
    backend::Capabilities capabilities;
    Bytes blob;
    if (client.capabilities(capabilities) == BackendStatus::Ok && capabilities.fingerState == FingerState::Ready)
        client.seal(Method::Finger, user.wrap->credential, wrappingKey, blob);
    sessionOf(uid).fingerBlob = std::move(blob);
}

// Another backend was configured since, or the hardware is back that was given up for software.
void Vault::moveBackend(uint32_t uid, User &user, const KeyPair &pair, const Secret &pin, const Secret &wrappingKey)
{
    backend::Capabilities capabilities;
    if (client(m_settings.backend).capabilities(capabilities) != BackendStatus::Ok || capabilities.pin == backend::Level::None)
        return;
    const std::string from = user.wrap->backend;
    if (user.wrapBefore && user.wrapBefore->backend == m_settings.backend) {
        // Its own wrapping key first: it also opens the keys that could not be restored
        store::Wrap before = *user.wrapBefore;
        Secret beforeKey;
        Answer answer{Result::Unavailable};
        if (settlePin(before, pair, pin))
            answer = before.pinUnknown ? Answer{Result::WrongPin} : open(before, pin, beforeKey);
        if (answer.ok()) {
            for (store::Key &key : user.keys) {
                if (key.wrapId != user.wrap->id)
                    continue;
                const auto secret = store::openKey(wrappingKey, key);
                if (!secret)
                    return;
                key.box = store::boxKey(beforeKey, key.app, key.name, *secret);
                key.wrapId = before.id;
            }
            user.wrap = std::move(before);
            user.wrapBefore.reset();
            m_directory.save(uid, user, Previous::Drop);
            qCInfo(lcVault) << "application keys are back in backend" << m_settings.backend.c_str();
            return;
        }
        if (answer.result != Result::KeyLost && answer.result != Result::WrongPin)
            return; // the next PIN tries again
        user.wrapBefore.reset();
    }
    Secret same = wrappingKey.clone();
    if (newWrap(user, m_settings.backend, pin, same).ok()) {
        m_directory.save(uid, user, Previous::Drop);
        qCInfo(lcVault) << "application keys moved from backend" << from.c_str() << "to" << m_settings.backend.c_str();
    }
}

void Vault::settleBackend(uint32_t uid, User &user, const KeyPair &pair, const Secret &pin)
{
    Session &session = sessionOf(uid);
    if (user.wrap && !user.wrap->pinNote.empty()) {
        if (!settlePin(*user.wrap, pair, pin))
            return;
        m_directory.save(uid, user, Previous::Drop);
    }
    if (user.wrap && user.wrap->pinUnknown && !user.keys.empty()) {
        // Only a finger gets at the key now. This PIN is enrolled already, so that one finger is all it takes.
        if (user.wrap->nextCredential.empty()) {
            Client client = this->client(user.wrap->backend);
            if (client.enrollPin(pin, {}, nullptr, user.wrap->nextCredential).status == BackendStatus::Ok) {
                CRASH_POINT("backend-enrolled");
                m_directory.save(uid, user, Previous::Keep);
            }
        }
        return;
    }

    Secret wrappingKey;
    Answer answer = user.wrap && !user.wrap->pinUnknown ? openWrap(uid, user, pin, wrappingKey) : Answer{Result::KeyLost};
    if (answer.result == Result::WrongPin) {
        user.wrap->pinUnknown = true;
        m_directory.save(uid, user, Previous::Keep);
        if (user.keys.empty())
            answer = {Result::KeyLost};
    }
    if (answer.result == Result::KeyLost && user.keys.empty()) {
        // nothing depends on it
        wrappingKey = {};
        answer = newWrap(user, m_settings.backend, pin, wrappingKey);
        if (answer.ok() && !m_directory.save(uid, user, Previous::Keep))
            answer = {Result::Unavailable};
        session.wrapLost = false;
    }
    if (!answer.ok()) {
        qCWarning(lcVault) << "application keys are not available:"
                           << (answer.result == Result::KeyLost ? "the backend lost their key" : "no answer from the backend");
        session.fingerBlob.clear();
        return;
    }
    if (user.wrap->backend != m_settings.backend) {
        const std::string before = user.wrap->id;
        moveBackend(uid, user, pair, pin, wrappingKey);
        if (user.wrap->id != before && !openWrap(uid, user, pin, wrappingKey).ok())
            return;
    }
    session.settled = true;
    sealFinger(uid, user, wrappingKey);
}

// Nothing is left to do for the backend that needs a PIN.
bool Vault::settled(const User &user) const
{
    return user.pin && !user.pinNext && user.wrap && user.wrap->pinNote.empty() && !user.wrap->pinUnknown
        && user.wrap->backend == m_settings.backend;
}

// ---- unlocking

Answer Vault::unlock(uint32_t uid, const Secret &pin, const Secret *before)
{
    if (!usablePin(pin))
        return {Result::WrongPin};
    switch (m_account.check(uid, pin)) {
    case BackendStatus::Ok:
        break;
    case BackendStatus::WrongPin:
        return {Result::WrongPin};
    default:
        return {Result::Unavailable};
    }
    User user;
    std::optional<KeyPair> pair;
    if (before && !before->equals(pin) && m_directory.load(uid, user) == Load::Ok && user.pin && !user.pin->unlock(pin)
        && (pair = user.pin->unlock(*before))) {
        // changed by another program, which told us
        user.pin = LockedPair::lock(*pair, pin);
        user.pinNext.reset();
        notePin(user, *pair, *before);
        m_directory.save(uid, user, Previous::Drop);
    }
    const Answer answer = openStore(uid, pin, user, pair);
    if (!answer.ok())
        return answer;
    if (m_settings.walletOpened)
        m_settings.walletOpened(uid);
    const Session &session = sessionOf(uid);
    if (session.settled && settled(user)) {
        // later unlocks have nothing to do unless there is a finger that could be ready and is not
        Client client = this->client(user.wrap->backend);
        backend::Capabilities capabilities;
        uint32_t operation = 0;
        if (client.capabilities(capabilities) != BackendStatus::Ok || capabilities.fingerState != FingerState::Ready
            || (!session.fingerBlob.empty() && client.begin(session.fingerBlob, operation) == BackendStatus::Ok))
            return {};
    }
    settleBackend(uid, user, *pair, pin);
    return {};
}

Answer Vault::walletPassword(uint32_t uid, Secret &password)
{
    if (unlocked(uid)) {
        password = sessionOf(uid).wallet.clone();
        return {};
    }
    User user;
    const Load load = m_directory.load(uid, user);
    if (load == Load::Damaged)
        return {Result::Unavailable};
    const AccountState state = m_account.state(uid);
    if (state == AccountState::Unknown)
        return {Result::Waiting, 5};
    if (state == AccountState::HasPassword)
        return {Result::Waiting};
    if (load == Load::Ok && !user.walletPlain)
        return {Result::NotSetUp};
    if (load == Load::None) {
        user.walletPlain = newWalletPassword();
        if (!m_directory.save(uid, user, Previous::Drop))
            return {Result::Unavailable};
    }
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
        return {!key || (lost && request.replaceLost) ? Result::Ok : Result::Exists};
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
    if (m_account.state(uid) == AccountState::NoPassword) {
        plan.answer = {Result::NotSetUp};
        return plan;
    }
    User user;
    if (m_directory.load(uid, user) == Load::Damaged) {
        plan.answer = {Result::Unavailable};
        return plan;
    }
    plan.answer = check(uid, user, request);
    if (!plan.answer.ok())
        return plan;

    const std::string name = user.wrap ? user.wrap->backend : m_settings.backend;
    plan.backendSocket = m_settings.backendSocket(name);
    Client client = this->client(name);
    backend::Capabilities capabilities;
    BackendStatus status = client.capabilities(capabilities);
    uint32_t operation = 0;
    if (status == BackendStatus::Ok && user.wrap) {
        status = client.begin(user.wrap->blob, operation);
        if (status == BackendStatus::Ok)
            client.cancel(operation);
    }
    if (status == BackendStatus::Lost) {
        // the user is asked only for what can still be done: make a new key, or remove the lost one
        session.wrapLost = true;
        plan.answer = check(uid, user, request);
        return plan;
    }
    if (status != BackendStatus::Ok) {
        plan.answer = {Result::Unavailable};
        return plan;
    }

    if (capabilities.fingerState == FingerState::NoFinger)
        plan.hint = FingerHint::NoFinger;
    if (capabilities.fingerState == FingerState::NoSensor)
        plan.hint = FingerHint::Sensor;
    if (capabilities.fingerState != FingerState::Ready || session.wrapLost)
        return plan;
    if (!unlocked(uid)) {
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
    if (const Answer answer = check(uid, user, request); !answer.ok())
        return answer;
    const auto same = [&](const store::Key &entry) {
        return entry.app == request.app && entry.name == request.name;
    };
    const auto entry = std::find_if(user.keys.begin(), user.keys.end(), same);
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
        if (made.recoverable && user.recovery)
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
    if (m_directory.load(uid, user) != Load::Ok || !user.wrap)
        return {Result::Unavailable};
    if (user.wrap->pinUnknown && !user.wrap->nextCredential.empty()) {
        // the finger stands in for the PIN nobody could tell the backend; from now on the present one works
        Bytes blob;
        if (client(user.wrap->backend).seal(Method::Pin, user.wrap->nextCredential, wrappingKey, blob) == BackendStatus::Ok) {
            user.wrap->blob = std::move(blob);
            user.wrap->credential = std::exchange(user.wrap->nextCredential, {});
            user.wrap->pinUnknown = false;
            m_directory.save(uid, user, Previous::Keep);
        }
    }
    return perform(uid, user, request, wrappingKey, key);
}

Answer Vault::approveWithPin(uint32_t uid, const KeyRequest &request, const Secret &pin, Secret &key)
{
    Session &session = sessionOf(uid);
    User user;
    std::optional<KeyPair> pair;
    const Load load = m_directory.load(uid, user);
    if (load == Load::Damaged)
        return {Result::Unavailable};

    // Something is due before the backend knows this PIN and has the key: that takes the account's word for it.
    // Otherwise the backend is the judge, with its own waiting times.
    if (!settled(user) || session.wrapLost) {
        if (const Answer answer = verify(uid, pin); !answer.ok())
            return answer;
        if (const Answer answer = openStore(uid, pin, user, pair); !answer.ok())
            return {Result::Unavailable};
        settleBackend(uid, user, *pair, pin);
        const store::Key *entry = user.find(request.app, request.name);
        if (request.action == KeyRequest::Delete && entry && isLost(uid, user, *entry))
            return perform(uid, user, request, {}, key);
        if (request.action == KeyRequest::Create && session.wrapLost) {
            Secret wrappingKey;
            if (!m_directory.archive(uid) || !newWrap(user, m_settings.backend, pin, wrappingKey).ok())
                return {Result::Unavailable};
            // from here on the other keys are lost because their wrapping key is another one
            session.wrapLost = false;
            const Answer answer = perform(uid, user, request, wrappingKey, key);
            if (answer.ok())
                sealFinger(uid, user, wrappingKey);
            return answer;
        }
        // the PIN is right, but the backend cannot be made to agree now
        if (!user.wrap || !user.wrap->pinNote.empty() || user.wrap->pinUnknown)
            return {Result::Unavailable};
    }

    Secret wrappingKey;
    if (const Answer answer = openWrap(uid, user, pin, wrappingKey); !answer.ok())
        return answer;
    if (session.wallet.empty()) {
        User again;
        if (openStore(uid, pin, again, pair).ok() && m_settings.walletOpened)
            m_settings.walletOpened(uid);
    }
    if (session.fingerBlob.empty())
        sealFinger(uid, user, wrappingKey);
    return perform(uid, user, request, wrappingKey, key);
}

void Vault::takeBack(uint32_t uid, const KeyRequest &request)
{
    User user;
    if (request.action != KeyRequest::Create || m_directory.load(uid, user) != Load::Ok)
        return;
    std::erase_if(user.keys, [&](const store::Key &key) {
        return key.app == request.app && key.name == request.name;
    });
    m_directory.save(uid, user, Previous::Drop);
}

std::string Vault::chooseApp(uint32_t uid, const std::vector<std::string> &candidates) const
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
    Status status;
    status.pinSet = m_account.state(uid) == AccountState::HasPassword;
    status.unlocked = unlocked(uid);
    status.backend = m_settings.backend;
    User user;
    const Load load = m_directory.load(uid, user);
    status.lost = load == Load::Damaged;
    if (user.recovery) {
        status.recoverySet = true;
        status.recoveryCreated = user.recovery->created;
    }
    for (const store::Key &key : user.keys) {
        if (isLost(uid, user, key))
            status.lostKeys.emplace_back(key.app, key.name);
    }
    status.lost = status.lost || !status.lostKeys.empty();
    if (user.wrap)
        status.backend = user.wrap->backend;
    status.silent = client(status.backend).capabilities(status.capabilities) != BackendStatus::Ok && !user.keys.empty();
    return status;
}

Answer Vault::changePin(uint32_t uid, const Secret &old, const Secret &pin)
{
    if (!usablePin(pin))
        return {Result::InvalidArgument};
    if (const Answer answer = verify(uid, old); !answer.ok())
        return answer;
    if (old.equals(pin))
        return {};
    User user;
    std::optional<KeyPair> pair;
    if (!openStore(uid, old, user, pair).ok()) {
        // nothing of ours opens with the old PIN, so nothing is lost by the new one
        return {m_account.change(uid, old, pin) == BackendStatus::Ok ? Result::Ok : Result::Unavailable};
    }

    // Both PINs open the store while the account changes. The PIN the backend knows is noted for the case that it
    // does not answer afterwards; the note opens with any later PIN, as those only wrap the same pair again.
    user.pinNext = LockedPair::lock(*pair, pin);
    notePin(user, *pair, old);
    if (!m_directory.save(uid, user, Previous::Drop))
        return {Result::Unavailable};
    CRASH_POINT("pin-prepared");
    if (m_account.change(uid, old, pin) != BackendStatus::Ok && m_account.check(uid, pin) != BackendStatus::Ok) {
        if (m_account.check(uid, old) == BackendStatus::Ok) {
            // the note does no harm: it says what is true
            user.pinNext.reset();
            m_directory.save(uid, user, Previous::Drop);
        }
        // else nobody knows; the next PIN will tell
        return {Result::Unavailable};
    }
    CRASH_POINT("pin-account-changed");
    user.pin = std::move(user.pinNext);
    user.pinNext.reset();
    m_directory.save(uid, user, Previous::Drop);
    CRASH_POINT("pin-committed");
    settleBackend(uid, user, *pair, pin);
    return {};
}

Answer Vault::beginRecovery(uint32_t uid, const Secret &pin, Secret &shownCode)
{
    if (const Answer answer = verify(uid, pin); !answer.ok())
        return answer;
    User user;
    std::optional<KeyPair> pair;
    if (!openStore(uid, pin, user, pair).ok())
        return {Result::Unavailable};
    settleBackend(uid, user, *pair, pin);
    Session::RecoveryDraft draft;
    if (!user.keys.empty()) {
        // a new code ends the old one, which may be all that is left for a lost key
        for (const store::Key &key : user.keys) {
            if (isLost(uid, user, key))
                return {Result::KeyLost};
        }
    }
    if (!openWrap(uid, user, pin, draft.wrappingKey).ok() && !user.keys.empty())
        return {Result::Unavailable};
    draft.code = code::generate();
    draft.recovery.salt = crypto::randomBytes(crypto::SaltSize);
    draft.recovery.cost = crypto::codeCost();
    const auto recoveryPair = code::keyPair(draft.code, draft.recovery.salt, draft.recovery.cost);
    if (!recoveryPair)
        return {Result::Unavailable};
    draft.recovery.publicKey = recoveryPair->publicKey;
    draft.until = time(nullptr) + RecoveryDraftSeconds;
    shownCode = code::format(draft.code);
    sessionOf(uid).draft = std::move(draft);
    return {};
}

Answer Vault::confirmRecovery(uint32_t uid, unsigned group, const Secret &typed)
{
    Session &session = sessionOf(uid);
    if (!session.draft)
        return {Result::NotFound};
    if (group >= code::Groups)
        return {Result::InvalidArgument};
    if (!code::groupMatches(session.draft->code, group, typed))
        return {Result::WrongCode};
    User user;
    if (m_directory.load(uid, user) != Load::Ok || session.wallet.empty() || !user.pin)
        return {Result::Unavailable};
    user.recovery = session.draft->recovery;
    user.recovery->created = time(nullptr);
    for (store::Key &key : user.keys) {
        key.recovery.clear();
        if (!key.recoverable)
            continue;
        const auto secret = store::openKey(session.draft->wrappingKey, key);
        if (!secret)
            return {Result::Unavailable}; // made with another wrapping key meanwhile; the user starts again
        key.recovery = crypto::seal(user.recovery->publicKey, *secret);
    }
    resealWallet(user, session.wallet, user.pin->publicKey);
    // the version before still opens with the old code
    if (!m_directory.save(uid, user, Previous::Drop))
        return {Result::Unavailable};
    session.draft.reset();
    return {};
}

void Vault::cancelRecovery(uint32_t uid)
{
    sessionOf(uid).draft.reset();
}

Answer Vault::restore(uint32_t uid, const Secret &typedCode, const Secret &pin, Restored &restored)
{
    const auto parsed = code::parse(typedCode);
    if (!parsed)
        return {Result::BadCode};
    if (const Answer answer = verify(uid, pin); !answer.ok())
        return answer;
    User user;
    const Load load = m_directory.load(uid, user);
    if (load == Load::Damaged)
        return {Result::Unavailable};
    if (load == Load::None || !user.recovery)
        return {Result::NotFound};
    const auto recovery = code::keyPair(*parsed, user.recovery->salt, user.recovery->cost);
    if (!recovery || recovery->publicKey != user.recovery->publicKey)
        return {Result::WrongCode};
    if (!m_directory.archive(uid))
        return {Result::Unavailable};

    Session &session = sessionOf(uid);
    std::optional<KeyPair> pair;
    if (!openStore(uid, pin, user, pair).ok()) {
        auto password = crypto::open(*recovery, user.walletRecovery);
        if (!password)
            return {Result::Unavailable};
        pair = KeyPair::random();
        user.pin = LockedPair::lock(*pair, pin);
        user.pinNext.reset();
        if (user.wrap) {
            // sealed to the pair that is gone
            user.wrap->pinNote.clear();
            user.wrap->pinUnknown = true;
            user.wrap->nextCredential.clear();
        }
        user.wrapBefore.reset();
        resealWallet(user, *password, pair->publicKey);
        if (!m_directory.save(uid, user, Previous::Drop))
            return {Result::Unavailable};
        session.wallet = std::move(*password);
    }
    restored.wallet = true;
    if (m_settings.walletOpened)
        m_settings.walletOpened(uid);
    if (user.keys.empty()) {
        settleBackend(uid, user, *pair, pin);
        return {};
    }

    settleBackend(uid, user, *pair, pin);
    Secret wrappingKey;
    Answer answer = user.wrap && user.wrap->pinUnknown ? Answer{Result::WrongPin} : openWrap(uid, user, pin, wrappingKey);
    if (answer.result == Result::KeyLost || answer.result == Result::WrongPin) {
        wrappingKey = {};
        answer = newWrap(user, m_settings.backend, pin, wrappingKey);
    }
    if (answer.result == Result::Unavailable && (!user.wrap || user.wrap->backend != Fallback)) {
        // The user wants his keys now, and the hardware does not answer. What it holds is kept for the day it does.
        const std::optional<store::Wrap> before = user.wrap;
        wrappingKey = {};
        answer = newWrap(user, Fallback, pin, wrappingKey);
        if (answer.ok() && before && !before->pinUnknown) {
            user.wrapBefore = before;
            if (user.wrapBefore->pinNote.empty())
                user.wrapBefore->pinNote = crypto::seal(pair->publicKey, pin);
        }
        if (answer.ok())
            qCWarning(lcVault) << "application keys restored to software, as the hardware does not answer";
    }
    for (store::Key &key : user.keys) {
        if (answer.ok() && key.wrapId == user.wrap->id)
            continue;
        const auto secret = answer.ok() && !key.recovery.empty() ? crypto::open(*recovery, key.recovery) : std::nullopt;
        if (!secret) {
            ++restored.missing;
            continue;
        }
        key.box = store::boxKey(wrappingKey, key.app, key.name, *secret);
        key.wrapId = user.wrap->id;
        ++restored.keys;
    }
    if (answer.result == Result::LockedOut)
        return answer;
    if (!answer.ok())
        return {}; // the wallet is back; the keys stay as they are for the next try
    if (!m_directory.save(uid, user, Previous::Drop))
        return {Result::Unavailable};
    session.wrapLost = false;
    sealFinger(uid, user, wrappingKey);
    return {};
}

Answer Vault::startOver(uint32_t uid, const Secret &pin)
{
    if (const Answer answer = verify(uid, pin); !answer.ok())
        return answer;
    if (!m_directory.archive(uid))
        return {Result::Unavailable};
    Session &session = sessionOf(uid);
    User user;
    std::optional<KeyPair> pair;
    if (!openStore(uid, pin, user, pair).ok()) {
        Secret password = newWalletPassword();
        pair = KeyPair::random();
        user.pin = LockedPair::lock(*pair, pin);
        user.pinNext.reset();
        if (user.wrap)
            user.wrap->pinUnknown = true;
        resealWallet(user, password, pair->publicKey);
        session.wallet = std::move(password);
    }
    Secret wrappingKey;
    const bool settledPin = !user.wrap || settlePin(*user.wrap, *pair, pin);
    const Result result = user.wrap && user.wrap->pinUnknown ? Result::WrongPin
        : settledPin                                         ? openWrap(uid, user, pin, wrappingKey).result
                                                             : Result::Unavailable;
    // not a key that a finger still opens
    if (result == Result::KeyLost || (result == Result::WrongPin && session.fingerBlob.empty())) {
        user.keys.clear();
        user.wrap.reset();
    }
    std::erase_if(user.keys, [&](const store::Key &key) {
        return isLost(uid, user, key);
    });
    user.wrapBefore.reset();
    if (!m_directory.save(uid, user, Previous::Drop))
        return {Result::Unavailable};
    session.wrapLost = false;
    if (m_settings.walletOpened)
        m_settings.walletOpened(uid);
    settleBackend(uid, user, *pair, pin);
    return {};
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
        .add(wire::Tag::FingerBlob, it->second->fingerBlob);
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
}
}
