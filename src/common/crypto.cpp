// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto.h"

#include <sodium.h>

#include <new>

namespace keyhold::crypto
{
static_assert(KeySize == crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
static_assert(KeySize == crypto_box_SECRETKEYBYTES && KeySize == crypto_box_PUBLICKEYBYTES);
static_assert(KeySize == crypto_box_SEEDBYTES);
static_assert(SaltSize == crypto_pwhash_argon2id_SALTBYTES);

namespace
{
constexpr size_t NonceSize = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
constexpr size_t TagSize = crypto_aead_xchacha20poly1305_ietf_ABYTES;
bool cheap = false;
}

bool Cost::sane() const
{
    // the upper limits keep a damaged store from taking all memory
    return passes >= 1 && passes <= 64 && memoryKiB >= 8 && memoryKiB <= 1024 * 1024;
}

Cost pinCost()
{
    return cheap ? Cost{1, 8} : Cost{6, 32 * 1024};
}

Cost codeCost()
{
    return cheap ? Cost{1, 8} : Cost{16, 64 * 1024};
}

void setCheapCosts()
{
    cheap = true;
}

bool cheapCosts()
{
    return cheap;
}

std::optional<Secret> derive(View password, View salt, const Cost &cost)
{
    if (salt.size() != SaltSize || !cost.sane())
        return {};
    Secret key(KeySize);
    if (crypto_pwhash_argon2id(key.data(), key.size(), reinterpret_cast<const char *>(password.data()), password.size(),
                               salt.data(), cost.passes, size_t(cost.memoryKiB) * 1024,
                               crypto_pwhash_argon2id_ALG_ARGON2ID13)
        != 0)
        throw std::bad_alloc(); // the only way it fails; not to be taken for a wrong password
    return key;
}

Bytes encrypt(const Secret &key, View plain, View context)
{
    Bytes box(NonceSize + plain.size() + TagSize);
    randombytes_buf(box.data(), NonceSize);
    crypto_aead_xchacha20poly1305_ietf_encrypt(box.data() + NonceSize, nullptr, plain.data(), plain.size(),
                                               context.data(), context.size(), nullptr, box.data(), key.data());
    return box;
}

std::optional<Secret> decrypt(const Secret &key, View box, View context)
{
    if (key.size() != KeySize || box.size() < NonceSize + TagSize)
        return {};
    Secret plain(box.size() - NonceSize - TagSize);
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(plain.data(), nullptr, nullptr, box.data() + NonceSize,
                                                   box.size() - NonceSize, context.data(), context.size(), box.data(),
                                                   key.data())
        != 0)
        return {};
    return plain;
}

KeyPair KeyPair::random()
{
    return *fromSecret(Secret::random(KeySize));
}

std::optional<KeyPair> KeyPair::fromSeed(const Secret &seed)
{
    if (seed.size() != KeySize)
        return {};
    KeyPair pair{Secret(KeySize), Bytes(KeySize)};
    crypto_box_seed_keypair(pair.publicKey.data(), pair.secret.data(), seed.data());
    return pair;
}

std::optional<KeyPair> KeyPair::fromSecret(Secret secret)
{
    if (secret.size() != KeySize)
        return {};
    KeyPair pair{std::move(secret), Bytes(KeySize)};
    crypto_scalarmult_base(pair.publicKey.data(), pair.secret.data());
    return pair;
}

Bytes seal(View publicKey, View plain)
{
    if (publicKey.size() != KeySize)
        return {};
    Bytes sealed(plain.size() + crypto_box_SEALBYTES);
    if (crypto_box_seal(sealed.data(), plain.data(), plain.size(), publicKey.data()) != 0)
        return {};
    return sealed;
}

std::optional<Secret> open(const KeyPair &pair, View sealed)
{
    if (sealed.size() < crypto_box_SEALBYTES)
        return {};
    Secret plain(sealed.size() - crypto_box_SEALBYTES);
    if (crypto_box_seal_open(plain.data(), sealed.data(), sealed.size(), pair.publicKey.data(), pair.secret.data()) != 0)
        return {};
    return plain;
}

Bytes randomBytes(size_t size)
{
    Bytes bytes(size);
    randombytes_buf(bytes.data(), size);
    return bytes;
}

Bytes hash(View data, size_t size)
{
    Bytes out(size);
    crypto_generichash(out.data(), size, data.data(), data.size(), nullptr, 0);
    return out;
}

std::optional<LockedPair> LockedPair::create(View password)
{
    return lock(KeyPair::random(), password);
}

std::optional<LockedPair> LockedPair::lock(const KeyPair &pair, View password)
{
    LockedPair locked{pair.publicKey, pinCost(), randomBytes(SaltSize), {}};
    const auto key = derive(password, locked.salt, locked.cost);
    if (!key)
        return {};
    locked.box = encrypt(*key, pair.secret, locked.publicKey);
    return locked;
}

std::optional<KeyPair> LockedPair::unlock(View password) const
{
    const auto key = derive(password, salt, cost);
    if (!key)
        return {};
    auto secret = decrypt(*key, box, publicKey);
    if (!secret)
        return {};
    auto pair = KeyPair::fromSecret(std::move(*secret));
    if (!pair || pair->publicKey != publicKey)
        return {};
    return pair;
}

bool LockedPair::valid() const
{
    return publicKey.size() == KeySize && cost.sane() && salt.size() == SaltSize
        && box.size() == NonceSize + KeySize + TagSize;
}
}
