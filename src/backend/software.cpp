// SPDX-License-Identifier: GPL-3.0-or-later
#include "software.h"

namespace keyhold::backend
{
using crypto::KeyPair;
using crypto::LockedPair;
using wire::Message;
using wire::Tag;

namespace
{
Bytes packCredential(const LockedPair &pair)
{
    Message message;
    message.add(Tag::PublicKey, pair.publicKey)
        .add(Tag::Passes, pair.cost.passes)
        .add(Tag::MemoryKiB, pair.cost.memoryKiB)
        .add(Tag::Salt, pair.salt)
        .add(Tag::Box, pair.box);
    return wire::pack(message);
}

std::optional<LockedPair> unpackCredential(View credential)
{
    const auto message = Message::parse(credential);
    if (!message)
        return {};
    LockedPair pair{message->bytes(Tag::PublicKey),
                    {message->number(Tag::Passes).value_or(0), message->number(Tag::MemoryKiB).value_or(0)},
                    message->bytes(Tag::Salt),
                    message->bytes(Tag::Box)};
    if (!pair.valid())
        return {};
    return pair;
}
}

class SoftwareOperation : public Operation
{
public:
    SoftwareOperation(SoftwareBackend &backend, Bytes publicKey, Bytes box)
        : m_backend(backend)
        , m_publicKey(std::move(publicKey))
        , m_box(std::move(box))
    {
    }

    Outcome authorizePin(View credential, const Secret &pin) override
    {
        std::optional<KeyPair> pair;
        const Outcome outcome = m_backend.unlock(credential, pin, pair);
        if (outcome.status != Status::Ok)
            return outcome;
        if (pair->publicKey != m_publicKey)
            return {Status::Lost};
        m_pair = std::move(pair);
        return {};
    }

    Status startFinger() override { return Status::Unavailable; }
    int fingerFd() const override { return -1; }
    FingerEvent readFinger() override { return FingerEvent::Unavailable; }

    Status finish(Secret &secret) override
    {
        if (!m_pair)
            return Status::NotApproved;
        auto opened = crypto::open(*m_pair, m_box);
        if (!opened)
            return Status::Lost;
        secret = std::move(*opened);
        return Status::Ok;
    }

private:
    SoftwareBackend &m_backend;
    Bytes m_publicKey;
    Bytes m_box;
    std::optional<KeyPair> m_pair;
};

SoftwareBackend::SoftwareBackend(const std::string &stateDirectory)
    : m_failures(stateDirectory + "/failures")
{
}

Capabilities SoftwareBackend::capabilities()
{
    return {Level::Software, Level::None};
}

Outcome SoftwareBackend::unlock(View credential, const Secret &pin, std::optional<KeyPair> &pair)
{
    const auto locked = unpackCredential(credential);
    if (!locked)
        return {Status::Invalid};
    if (const uint32_t seconds = m_failures.wait(locked->publicKey))
        return {Status::LockedOut, seconds};
    if (!m_failures.attempt(locked->publicKey))
        return {Status::Unavailable};
    pair = locked->unlock(pin);
    if (!pair) {
        const uint32_t seconds = m_failures.wait(locked->publicKey);
        return seconds ? Outcome{Status::LockedOut, seconds} : Outcome{Status::WrongPin};
    }
    m_failures.success(locked->publicKey);
    return {};
}

Outcome SoftwareBackend::enrollPin(uint32_t, const Secret &pin, View, Bytes &credential)
{
    const auto locked = LockedPair::lock(KeyPair::random(), pin);
    if (!locked)
        return {Status::Unavailable};
    credential = packCredential(*locked);
    return {};
}

Status SoftwareBackend::retirePin(View credential, View current)
{
    // nothing but the count is ours: a copy of a credential is all it takes to try PINs, here or elsewhere
    const auto locked = unpackCredential(credential);
    const auto kept = unpackCredential(current);
    if (locked && (!kept || kept->publicKey != locked->publicKey))
        m_failures.success(locked->publicKey);
    return Status::Ok;
}

Status SoftwareBackend::seal(Method method, View credential, const Secret &secret, Bytes &blob)
{
    if (method != Method::Pin)
        return Status::Unavailable;
    const auto locked = unpackCredential(credential);
    if (!locked)
        return Status::Invalid;
    Message message;
    message.add(Tag::PublicKey, locked->publicKey).add(Tag::Box, crypto::seal(locked->publicKey, secret));
    blob = wire::pack(message);
    return Status::Ok;
}

Status SoftwareBackend::begin(View blob, std::unique_ptr<Operation> &operation)
{
    const auto message = Message::parse(blob);
    if (!message || message->get(Tag::PublicKey).empty() || message->get(Tag::Box).empty())
        return Status::Lost;
    operation = std::make_unique<SoftwareOperation>(*this, message->bytes(Tag::PublicKey), message->bytes(Tag::Box));
    return Status::Ok;
}
}
