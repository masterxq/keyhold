// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "crypto.h"

#include <optional>
#include <string>
#include <vector>

/// What keyhold keeps of one user, and the file it is in. docs/store.md is the specification; keep both in step.
namespace keyhold::store
{
constexpr int Format = 1;

struct Key {
    std::string app;
    std::string name;
    std::string type = "secret";
    int64_t created = 0;
    bool recoverable = true;
    std::string wrapId; ///< which wrapping key the box needs
    Bytes box;
    Bytes recovery; ///< sealed to the recovery key; empty: none
};

/// The key-encryption key of the application keys, as the backend keeps it.
struct Wrap {
    std::string id;
    std::string backend;
    Bytes credential;
    Bytes blob;
    /// The PIN the credential belongs to, sealed to the pair of the user, when it is not (or may not be) the one of
    /// the account.
    Bytes pinNote;
    /// Nobody knows that PIN any more; it was changed behind our back. Only a finger opens the blob.
    bool pinUnknown = false;
    /// With pinUnknown: an enrolment of the present PIN, waiting for a finger to open the blob once.
    Bytes nextCredential;
};

struct Recovery {
    Bytes salt;
    crypto::Cost cost;
    Bytes publicKey;
    int64_t created = 0;
};

struct User {
    /// Opens the wallet password; its secret part is encrypted with the PIN.
    std::optional<crypto::LockedPair> pin;
    /// The same pair under the next PIN, while a change is under way.
    std::optional<crypto::LockedPair> pinNext;
    Bytes wallet; ///< password, sealed to the pair
    Bytes walletRecovery; ///< and to the recovery key
    std::optional<Secret> walletPlain; ///< instead of both, for an account without a password
    std::optional<Wrap> wrap;
    /// The one of the hardware that did not answer when everything was restored to software. Always with a note.
    std::optional<Wrap> wrapBefore;
    std::optional<Recovery> recovery;
    std::vector<Key> keys;

    const Key *find(const std::string &app, const std::string &name) const;
};

/// An application key in the store: encrypted with the wrapping key, tied to its place.
Bytes boxKey(const Secret &wrappingKey, const std::string &app, const std::string &name, const Secret &key);
std::optional<Secret> openKey(const Secret &wrappingKey, const Key &entry);

Bytes serialize(const User &user);
/// Empty: damaged, or written by a later version.
std::optional<User> parse(View data);
/// Reads a file; size limited.
std::optional<Bytes> readFile(const std::string &path);

enum class Load { Ok, None, Damaged };
enum class Previous {
    Keep, ///< for the case that this version turns out to be damaged
    Drop, ///< it holds something that has to be gone
};

class Directory
{
public:
    explicit Directory(std::string path)
        : m_path(std::move(path))
    {
    }
    /// Falls back to the previous version when the current one is damaged.
    Load load(uint32_t uid, User &user) const;
    bool save(uint32_t uid, const User &user, Previous previous);
    /// Puts a copy aside for good, before something in it is given up.
    bool archive(uint32_t uid);

private:
    std::string file(uint32_t uid, const std::string &suffix = {}) const;
    std::string m_path;
};
}
