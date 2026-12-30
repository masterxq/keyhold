// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "crypto.h"

#include <functional>
#include <optional>
#include <string>
#include <vector>

/// What keyhold keeps of one user, and the file it is in. docs/store.md is the specification; keep both in step.
namespace keyhold::store
{
constexpr int Format = 1;
/// While a key is sealed to the intake. Programs that know only the first format must not touch such a file, as they would
/// drop the key.
constexpr int SealedFormat = 2;

struct Key {
    std::string app;
    std::string name;
    std::string type = "secret";
    int64_t created = 0;
    bool recoverable = true;
    std::string wrapId; ///< which wrapping key the box needs
    Bytes box;
    Bytes recovery; ///< sealed to the recovery key; empty: none
    Bytes sealed; ///< instead of the box: the key as it came without an approval, sealed to the intake
};

/// The key-encryption key of the user, as a backend keeps it.
struct Wrap {
    std::string id;
    std::string backend;
    Bytes credential;
    Bytes blob;
};

/// Takes keys while nobody approves anything: they are sealed to the public part, and the wrapping key opens the secret one.
struct Intake {
    Bytes publicKey;
    Bytes box; ///< the secret part, encrypted with the wrapping key
};

/// A PIN enrolment that was replaced and that the backend has yet to end.
struct Retired {
    std::string backend;
    Bytes credential;
};

struct Recovery {
    Bytes salt;
    crypto::Cost cost;
    Bytes publicKey;
    int64_t created = 0;
    std::string loginHash; ///< what belongs into /etc/shadow
};

struct User {
    /// Whose it is; empty: not known. A user id alone may be given to another account later.
    std::string account;
    /// Before the set-up the password of the wallet lies here as it is, and nothing below exists.
    std::optional<Secret> walletPlain;
    Bytes wallet; ///< encrypted with the key-encryption key
    Bytes walletRecovery; ///< sealed to the recovery key
    std::optional<Wrap> wrap;
    std::optional<Recovery> recovery;
    std::optional<Intake> intake; ///< made as soon as the wrapping key is there
    std::vector<Key> keys;
    std::vector<Retired> retired;

    /// The code was shown, the PIN is with the backend.
    bool setUp() const { return recovery.has_value(); }
    const Key *find(const std::string &app, const std::string &name) const;
};

/// Things in the store encrypted with the key-encryption key, each tied to its place.
Bytes boxWallet(const Secret &wrappingKey, const Secret &password);
std::optional<Secret> openWallet(const Secret &wrappingKey, const User &user);
Bytes boxKey(const Secret &wrappingKey, const std::string &app, const std::string &name, const Secret &key);
std::optional<Secret> openKey(const Secret &wrappingKey, const Key &entry);
/// Without the wrapping key. The user needs an intake.
Bytes sealKey(const Intake &intake, const std::string &app, const std::string &name, const Secret &key);
/// Turns what is sealed into boxes, and sees to it that there is an intake. A key that does not open counts as lost from then
/// on, so that the recovery code may bring it back. Whether anything changed; nothing does with another key than the one the
/// wallet is encrypted with.
bool settle(const Secret &wrappingKey, User &user);

Bytes serialize(const User &user);
/// Empty: damaged, or written by a later version.
std::optional<User> parse(View data);
/// Reads a file; size limited.
std::optional<Bytes> readFile(const std::string &path);

enum class Load { Ok, None, Damaged };
enum class Previous {
    Keep, ///< for the case that this version turns out to be damaged
    Drop, ///< it holds something that has to be gone
    Same, ///< it becomes a copy of this version, and before it: nothing falls back behind this change
};

class Directory
{
public:
    /// Whether a store is of the account that has the user id now.
    using Belongs = std::function<bool(uint32_t uid, const User &user)>;
    explicit Directory(std::string path, Belongs belongs = {})
        : m_path(std::move(path))
        , m_belongs(std::move(belongs))
    {
    }
    /// Falls back to the previous version when the current one is damaged. None, after they were put
    /// aside: the store of another account, and one that got damaged before the set-up.
    Load load(uint32_t uid, User &user);
    bool save(uint32_t uid, const User &user, Previous previous);
    /// Puts a copy aside for good, before something in it is given up. It is for the recovery code only: without the
    /// credentials, by which a PIN could be tried in software.
    bool archive(uint32_t uid);
    /// Users with a store.
    std::vector<uint32_t> users() const;
    /// The file that tells everyone, pam_keyhold above all, that the account is set up.
    bool mark(uint32_t uid) const;

private:
    std::string file(uint32_t uid, const std::string &suffix = {}) const;
    std::string accountFile(uint32_t uid) const;
    Load read(uint32_t uid, User &user) const;
    /// Afterwards the account has no store.
    bool putAside(uint32_t uid);
    std::string m_path;
    Belongs m_belongs;
};
}
