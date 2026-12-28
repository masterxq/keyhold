// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "account.h"
#include "client.h"
#include "failures.h"
#include "store.h"

#include <functional>
#include <map>
#include <memory>

namespace keyhold
{
enum class Result {
    Ok,
    Waiting, ///< the first unlock has to come first
    Exists,
    NotFound,
    KeyLost,
    Unavailable,
    NotSetUp,
    InvalidArgument,
    WrongPin,
    LockedOut,
    BadCode,
    WrongCode,
};

struct Answer {
    Result result = Result::Ok;
    uint32_t seconds = 0; ///< with LockedOut
    bool ok() const { return result == Result::Ok; }
};

/// Why a finger is not possible right now.
enum class FingerHint { None, FirstPin, Changed, NoFinger, Sensor };

struct KeyRequest {
    enum Action { Create, Get, Delete } action = Get;
    std::string app;
    std::string name;
    bool recoverable = true;
    bool replaceLost = false;
};

struct Settings {
    std::string stateDirectory;
    std::string backend; ///< name of the configured one
    std::function<std::string(const std::string &name)> backendSocket;
    int backendTimeoutMs = 10000;
    /// Called in the middle of unlock(), as soon as walletPassword() has an answer; the backend may take longer.
    std::function<void(uint32_t uid)> walletOpened;
};

/// Everything keyhold does with secrets, one user at a time and without a user interface. Calls block (Argon2, the
/// backend, PAM), so it lives in one worker thread.
///
/// The order of the writes is what keeps a crash harmless: whatever PIN the account accepts afterwards opens the store,
/// and nothing is ever given up before its replacement is on the disk.
class Vault
{
public:
    Vault(Settings settings, Account &account);
    ~Vault();

    // ---- unlocking

    /// A PIN that was typed somewhere; checked against the account first, whoever sent it.
    /// The one before is there when the PIN was just changed through PAM.
    Answer unlock(uint32_t uid, const Secret &pin, const Secret *before = nullptr);
    /// Ok, Waiting (seconds: ask again then, the account did not answer), NotSetUp (had a PIN, has none now) or Unavailable.
    Answer walletPassword(uint32_t uid, Secret &password);
    bool unlocked(uint32_t uid) const;

    // ---- application keys

    struct Plan {
        Answer answer; ///< Ok: ask the user
        Bytes fingerBlob; ///< empty: no finger, see hint
        FingerHint hint = FingerHint::None;
        std::string backendSocket;
    };
    Plan prepare(uint32_t uid, const KeyRequest &request);
    /// After the user typed the PIN in the prompt. The key is empty for Delete.
    Answer approveWithPin(uint32_t uid, const KeyRequest &request, const Secret &pin, Secret &key);
    /// After a finger opened the finger blob.
    Answer approveWithFinger(uint32_t uid, const KeyRequest &request, const Secret &wrappingKey, Secret &key);

    /// Takes back a key that was just made, when nobody is left to receive it.
    void takeBack(uint32_t uid, const KeyRequest &request);
    /// Of several desktop entries for one program the one that already has keys, else the first.
    std::string chooseApp(uint32_t uid, const std::vector<std::string> &candidates) const;

    struct Listed {
        const store::Key *key;
        bool lost;
    };
    void list(uint32_t uid, const std::string &app, const std::function<void(const Listed &)> &each);

    // ---- settings

    struct Status {
        bool pinSet = false;
        bool unlocked = false;
        bool recoverySet = false;
        int64_t recoveryCreated = 0;
        bool lost = false;
        bool silent = false; ///< there are keys, but their backend does not answer
        std::vector<std::pair<std::string, std::string>> lostKeys;
        std::string backend;
        backend::Capabilities capabilities;
    };
    Status status(uint32_t uid);

    Answer changePin(uint32_t uid, const Secret &old, const Secret &pin);
    Answer beginRecovery(uint32_t uid, const Secret &pin, Secret &shownCode);
    /// WrongCode: this is not the group; may be tried again.
    Answer confirmRecovery(uint32_t uid, unsigned group, const Secret &typed);
    void cancelRecovery(uint32_t uid);

    struct Restored {
        bool wallet = false;
        uint32_t keys = 0;
        uint32_t missing = 0;
    };
    Answer restore(uint32_t uid, const Secret &typedCode, const Secret &pin, Restored &restored);
    Answer startOver(uint32_t uid, const Secret &pin);

    // ---- across a restart of the service

    /// What the next instance needs to go on, for one user; empty when there is nothing.
    Secret session(uint32_t uid) const;
    void restoreSession(uint32_t uid, View data);

private:
    struct Session;
    using User = store::User;

    Session &sessionOf(uint32_t uid);
    /// A PIN typed into one of our own dialogs: account check with waiting times.
    Answer verify(uint32_t uid, const Secret &pin);
    /// The store opened with a PIN the account accepted; leftovers of an interrupted change are cleared.
    /// WrongPin: the account knows this PIN, the store does not.
    Answer openStore(uint32_t uid, const Secret &pin, User &user, std::optional<crypto::KeyPair> &pair);
    /// Everything that is due at the backend once the right PIN is at hand. Never fails the caller: what does not work
    /// now is done at the next PIN.
    void settleBackend(uint32_t uid, User &user, const crypto::KeyPair &pair, const Secret &pin);
    Answer openWrap(uint32_t uid, const User &user, const Secret &pin, Secret &wrappingKey);
    Answer open(const store::Wrap &wrap, const Secret &pin, Secret &wrappingKey) const;
    Answer newWrap(User &user, const std::string &backend, const Secret &pin, Secret &wrappingKey);
    /// Brings the credential to the present PIN where the one before is noted. False: not now.
    bool settlePin(store::Wrap &wrap, const crypto::KeyPair &pair, const Secret &pin) const;
    void moveBackend(uint32_t uid, User &user, const crypto::KeyPair &pair, const Secret &pin, const Secret &wrappingKey);
    bool settled(const User &user) const;
    void sealFinger(uint32_t uid, const User &user, const Secret &wrappingKey);
    Answer perform(uint32_t uid, User &user, const KeyRequest &request, const Secret &wrappingKey, Secret &key);
    Answer check(uint32_t uid, const User &user, const KeyRequest &request);
    bool isLost(uint32_t uid, const User &user, const store::Key &key);
    static void notePin(User &user, const crypto::KeyPair &pair, const Secret &pin);
    void resealWallet(User &user, const Secret &password, View publicKey);
    backend::Client client(const std::string &backend) const;

    Settings m_settings;
    Account &m_account;
    store::Directory m_directory;
    Failures m_failures;
    std::shared_ptr<bool> m_backendHangs = std::make_shared<bool>(false);
    std::map<uint32_t, std::unique_ptr<Session>> m_sessions;
};
}
