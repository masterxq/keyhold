// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "secret.h"

#include <optional>

/// The few constructions keyhold is made of, all of them from libsodium. docs/store.md describes them byte by byte.
namespace keyhold::crypto
{
constexpr size_t KeySize = 32;
constexpr size_t SaltSize = 16;

/// Cost of Argon2id. Stored with everything derived, so the defaults may change.
struct Cost {
    uint32_t passes = 0;
    uint32_t memoryKiB = 0;
    bool sane() const;
};
/// For the PIN, at every unlock.
Cost pinCost();
/// For the recovery code, which is hardly ever typed.
Cost codeCost();
/// Tests only: the cheapest possible derivations from now on.
void setCheapCosts();
bool cheapCosts();

/// Argon2id. Empty: nonsense salt or cost. Throws std::bad_alloc when there is not enough memory.
std::optional<Secret> derive(View password, View salt, const Cost &cost);

/// XChaCha20-Poly1305 under a 32 byte key: nonce, ciphertext, tag. The context is authenticated, not stored.
Bytes encrypt(const Secret &key, View plain, View context);
std::optional<Secret> decrypt(const Secret &key, View box, View context);

/// A key pair (X25519). Anyone can seal to the public part (crypto_box_seal), only the secret part opens it.
struct KeyPair {
    Secret secret;
    Bytes publicKey;
    static KeyPair random();
    static std::optional<KeyPair> fromSeed(const Secret &seed);
    static std::optional<KeyPair> fromSecret(Secret secret);
};
Bytes seal(View publicKey, View plain);
std::optional<Secret> open(const KeyPair &pair, View sealed);

Bytes randomBytes(size_t size);
Bytes hash(View data, size_t size = 16);

/// A key pair whose secret part is encrypted with a password. Things are sealed to it without the password, and a new
/// password leaves them valid.
struct LockedPair {
    Bytes publicKey;
    Cost cost;
    Bytes salt;
    Bytes box;

    static std::optional<LockedPair> create(View password);
    static std::optional<LockedPair> lock(const KeyPair &pair, View password);
    /// Empty: wrong password. Throws std::bad_alloc like derive().
    std::optional<KeyPair> unlock(View password) const;
    bool valid() const;
};
}
