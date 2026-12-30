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
    Denied, ///< not for this program
    Unsupported, ///< the login of the system does not ask keyhold
    ChipWorks, ///< nobody leaves a security chip that works
    TooMany, ///< keys of one application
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
    std::string backend; ///< name of the default one, for new set-ups
    std::function<std::string(const std::string &name)> backendSocket;
    int backendTimeoutMs = 8000;
    /// Called as soon as walletPassword() has an answer, while the operation that opened it may still go on.
    std::function<void(uint32_t uid)> walletOpened;
    /// What it opened was of an earlier account with this user id.
    std::function<void(uint32_t uid)> walletClosed;
    /// Whether the login of the system asks keyhold. Not set: it does.
    std::function<bool()> loginAsks;
    /// Whether the files are there that the default backend needs from the manufacturer. Not set: they are.
    std::function<bool()> backendFiles;
};

/// Everything keyhold does with secrets, one user at a time and without a user interface. Calls block (Argon2, the
/// backend, PAM), so it lives in one worker thread.
///
/// The backend is the only one that knows the PIN. What it releases is the key-encryption key ("wrapping key"), which
/// opens the password of the wallet and the application keys; the recovery code opens the same without it. Every
/// change is one write, and nothing is given up before its replacement is on the disk.
class Vault
{
public:
    Vault(Settings settings, Account &account);
    ~Vault();

    // ---- login

    /// Completes what a crash left undone, and puts the hash of the code back where something else replaced it. For
    /// every user that is set up.
    void start();

    using Answered = std::function<void(Answer)>;
    /// A PIN or a code from the login. The answer comes through the callback as soon as it is known; what is left to do
    /// follows. NotSetUp: not ours to say. Unavailable: only the code helps.
    void login(uint32_t uid, const Secret &text, const Answered &answered);
    /// The password of an account that is not set up, accepted by the login. Kept in memory for beginPreparedSetup().
    void prepareSetup(uint32_t uid, const Secret &password);
    /// Whether the last PIN could not be checked, so that the lock screen should ask for the code.
    bool codeNeeded(uint32_t uid) const;
    /// Looks whether the backend answers again.
    void probe(uint32_t uid);

    /// Ok, Waiting or Unavailable.
    Answer walletPassword(uint32_t uid, Secret &password);
    bool unlocked(uint32_t uid) const;

    // ---- application keys

    struct Plan {
        Answer answer; ///< Ok: ask the user
        bool code = false; ///< for the code, as the backend does not know the PIN right now
        Bytes fingerBlob; ///< empty: no finger, see hint
        FingerHint hint = FingerHint::None;
        std::string backendSocket;
    };
    Plan prepare(uint32_t uid, const KeyRequest &request);
    /// After the user typed the PIN in the prompt, or the code: then WrongCode for everything else. The key is empty for
    /// Delete.
    Answer approveWithPin(uint32_t uid, const KeyRequest &request, const Secret &text, bool code, Secret &key);
    /// After a finger opened the finger blob.
    Answer approveWithFinger(uint32_t uid, const KeyRequest &request, const Secret &wrappingKey, Secret &key);

    /// A key the application made itself, without an approval: it is sealed to the intake. Exists for every name that is there,
    /// lost ones too. Ok: it is on the disk, twice. Unavailable before the first PIN since keyhold knows the intake.
    Answer storeKey(uint32_t uid, const KeyRequest &request, const Secret &key);
    /// Takes back a key that was just made, when nobody is left to receive it.
    void takeBack(uint32_t uid, const KeyRequest &request);
    /// Of several desktop entries for one program the one that already has keys, else the first.
    std::string chooseApp(uint32_t uid, const std::vector<std::string> &candidates);

    struct Listed {
        const store::Key *key;
        bool lost;
    };
    void list(uint32_t uid, const std::string &app, const std::function<void(const Listed &)> &each);

    // ---- settings

    struct Status {
        bool setUp = false;
        bool prepared = false;
        bool unlocked = false;
        int64_t recoveryCreated = 0;
        bool lost = false; ///< restore() helps; not said of single keys, see lostKeys
        bool silent = false; ///< the backend does not answer, or not to the PIN
        bool canSetUp = false; ///< it is not set up, and the default backend has shown that it can protect it
        bool hasPin = true; ///< false: it is not set up, and its login needs no password
        bool withoutChip = false; ///< set up with the software backend, though this device has another one
        bool noFiles = false; ///< it cannot be set up as files of the manufacturer are missing
        bool newPin = false; ///< restore() can set a PIN now
        bool codeKnown = false;
        bool canStore = false; ///< storeKey() has an intake
        std::vector<std::pair<std::string, std::string>> lostKeys;
        std::string backend; ///< the one in use
        std::string defaultBackend; ///< the one for new set-ups
        backend::Capabilities capabilities;
    };
    Status status(uint32_t uid);

    /// A new code, valid once confirmRecovery() says that this one was shown. The first one sets the account up.
    Answer beginRecovery(uint32_t uid, const Secret &pin, Secret &shownCode);
    Answer beginPreparedSetup(uint32_t uid, Secret &shownCode);
    /// The first code with the software backend, for a device whose default one does not work. ChipWorks: it does.
    Answer beginWithoutChip(uint32_t uid, const Secret &pin, Secret &shownCode);
    /// NotFound: another code took its place, or it was given up. Ok as well if it is valid already.
    Answer confirmRecovery(uint32_t uid, const Secret &shownCode);
    void cancelRecovery(uint32_t uid, const Secret &shownCode);

    Answer changePin(uint32_t uid, const Secret &old, const Secret &pin);

    struct Restored {
        bool wallet = false;
        uint32_t keys = 0;
        uint32_t missing = 0;
    };
    /// An empty code: the one of the last login, for a while after it.
    /// Stays with the backend in use; Unavailable when that does not answer.
    Answer restore(uint32_t uid, const Secret &typedCode, const Secret &pin, Restored &restored);
    /// Moves everything to the default backend, with the PIN, or with the code and a new PIN. Exists: it is there.
    Answer switchBackend(uint32_t uid, const Secret &text, const Secret &newPin, Restored &restored);
    /// To the software backend with the code and a new PIN, only while the default one does not work.
    Answer leaveChip(uint32_t uid, const Secret &typedCode, const Secret &pin, Restored &restored);
    /// Back to the default backend with the PIN, which stays.
    Answer returnToChip(uint32_t uid, const Secret &pin, Restored &restored);
    /// Whether the backends that hold something answer, or the default one if none does. True as well if files are missing
    /// for that: waiting does not bring them.
    bool reachable();
    /// Tries the default backend anew: files, and something protected and given back.
    bool tryBackend();
    Answer startOver(uint32_t uid, const Secret &pin);

    // ---- across a restart of the service

    /// What the next instance needs to go on, for one user; empty when there is nothing.
    Secret session(uint32_t uid) const;
    void restoreSession(uint32_t uid, View data);

private:
    struct Session;
    using User = store::User;

    Session &sessionOf(uint32_t uid);
    /// False: the store is of an account that is gone, and another one got its user id. Forgets what was open of it.
    bool belongs(uint32_t uid, const User &user);
    backend::Client client(const std::string &backend) const;
    /// Whether the default backend protects something and gives it back. Tried once, with a PIN and an account of nobody;
    /// after that it is enough that it answers.
    bool backendWorks();
    /// The password of an account that is not set up, with waiting times.
    Answer checkAccount(uint32_t uid, const Secret &password);
    /// Marks the account and brings /etc/shadow in line with the store.
    bool settleLogin(uint32_t uid, const User &user);

    /// begun: the backend knew the blob, whatever came of the PIN.
    Answer open(const store::Wrap &wrap, const Secret &pin, Secret &wrappingKey, bool *begun = nullptr) const;
    Answer openWrap(uint32_t uid, const User &user, const Secret &pin, Secret &wrappingKey);
    /// With a wrapping key the present one moves to this backend, without there is a new one.
    /// The PIN enrolment before it goes to User::retired.
    Answer newWrap(uint32_t uid, User &user, const std::string &backend, const Secret &pin, Secret &wrappingKey) const;
    /// Has the backend end the enrolments that were replaced, once the store no longer needs them.
    void endRetired(uint32_t uid, User &user);
    /// Backend empty: the one in use.
    Answer restoreIn(const std::string &backend, uint32_t uid, const Secret &typedCode, const Secret &pin, Restored &restored);
    bool openWallet(uint32_t uid, const User &user, const Secret &wrappingKey);
    void sealFinger(uint32_t uid, const User &user, const Secret &wrappingKey);
    bool fingerReady(uint32_t uid, const User &user);
    /// What can be done once a PIN opened everything. Stored keys get their boxes, and there is an intake afterwards.
    void afterPin(uint32_t uid, User &user, const Secret &wrappingKey);

    /// The pair of a text that is the valid code of this store.
    std::optional<crypto::KeyPair> codeOf(const User &user, const Secret &text) const;
    /// Whether this is the code that waits for its confirmation.
    bool isDraft(uint32_t uid, const Secret &shownCode);
    /// backend: for a set-up.
    Answer draftRecovery(uint32_t uid, User &user, const std::string &backend, const Secret &pin, Secret &shownCode);
    Answer beginWith(const std::string &backend, uint32_t uid, const Secret &pin, Secret &shownCode);

    Answer check(uint32_t uid, const User &user, const KeyRequest &request);
    Answer perform(uint32_t uid, User &user, const KeyRequest &request, const Secret &wrappingKey, Secret &key);
    bool isLost(uint32_t uid, const User &user, const store::Key &key);

    Settings m_settings;
    Account &m_account;
    store::Directory m_directory;
    Failures m_failures;
    bool m_backendProven = false;
    std::shared_ptr<bool> m_backendHangs = std::make_shared<bool>(false);
    std::map<uint32_t, std::unique_ptr<Session>> m_sessions;
    std::map<uint32_t, std::string> m_renamed; ///< known to be the same account under this name
};
}
