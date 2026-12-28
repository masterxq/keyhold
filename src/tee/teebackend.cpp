// SPDX-License-Identifier: GPL-3.0-or-later
#include "teebackend.h"

#include <sodium.h>

#include <utility>

namespace keyhold::tee
{
using backend::FingerEvent;
using backend::Level;
using backend::Method;
using backend::Outcome;
using wire::Message;
using wire::Tag;

namespace
{
constexpr size_t NonceSize = crypto_aead_aes256gcm_NPUBBYTES;
constexpr size_t TagSize = crypto_aead_aes256gcm_ABYTES;

Status statusOf(KmError error)
{
    switch (error) {
    case KmError::Ok:
        return Status::Ok;
    case KmError::KeyUserNotAuthenticated:
        return Status::NotApproved;
    case KmError::InvalidKeyBlob:
    case KmError::VerificationFailed:
        return Status::Lost;
    case KmError::TooManyOperations:
        return Status::Busy;
    default:
        // everything else says nothing about the key, and a key is never called lost on a guess
        return Status::Unavailable;
    }
}

Outcome outcomeOf(const GkAnswer &answer)
{
    switch (answer.code) {
    case GkAnswer::Ok:
        return {};
    case GkAnswer::Wrong:
        return {Status::WrongPin};
    case GkAnswer::Retry:
        return {Status::LockedOut, (answer.retryMs + 999) / 1000};
    case GkAnswer::NoAnswer:
        break;
    }
    return {Status::Unavailable};
}
}

class TeeOperation : public backend::Operation
{
public:
    TeeOperation(TeeBackend &backend, uint64_t handle, Bytes ciphertext, bool forFinger)
        : m_backend(backend)
        , m_handle(handle)
        , m_ciphertext(std::move(ciphertext))
        , m_forFinger(forFinger)
    {
    }

    ~TeeOperation() override
    {
        stopFinger();
        if (m_handle)
            m_backend.m_keymaster.abort(m_handle);
    }

    Outcome authorizePin(View credential, const Secret &pin) override
    {
        if (m_forFinger || !m_handle)
            return {Status::Invalid};
        // the handle of the operation is the challenge, which ties the token to it
        return outcomeOf(m_backend.m_gatekeeper.verify(m_handle, credential, pin, m_token));
    }

    Status startFinger() override
    {
        if (!m_forFinger || !m_handle)
            return Status::Invalid;
        if (m_backend.m_fingerBusy)
            return Status::Busy;
        if (!m_backend.m_finger.start(m_handle))
            return Status::Unavailable;
        m_backend.m_fingerBusy = m_fingerStarted = true;
        return Status::Ok;
    }

    int fingerFd() const override { return m_backend.m_finger.fd(); }

    FingerEvent readFinger() override
    {
        if (!m_fingerStarted)
            return FingerEvent::None;
        switch (m_backend.m_finger.read(m_token)) {
        case FingerSensor::Event::None:
            return FingerEvent::None;
        case FingerSensor::Event::Touched:
            return FingerEvent::Touched;
        case FingerSensor::Event::NotRecognised:
            return FingerEvent::NotRecognised;
        case FingerSensor::Event::Matched:
            stopFinger();
            return FingerEvent::Matched;
        case FingerSensor::Event::Gone:
            break;
        }
        stopFinger();
        return FingerEvent::Unavailable;
    }

    Status finish(Secret &secret) override
    {
        if (!m_handle)
            return Status::Invalid;
        if (m_token.empty())
            return Status::NotApproved; // keeps the operation; Keymaster would end it
        stopFinger();
        const uint64_t handle = std::exchange(m_handle, 0);
        const Status status = statusOf(m_backend.m_keymaster.finish(handle, m_ciphertext, m_token, secret));
        // the token was one for this operation: refusing it now is a fault of the hardware, and there is no second try
        return status == Status::NotApproved ? Status::Unavailable : status;
    }

private:
    void stopFinger()
    {
        if (!m_fingerStarted)
            return;
        m_backend.m_finger.cancel();
        m_backend.m_fingerBusy = m_fingerStarted = false;
    }

    TeeBackend &m_backend;
    uint64_t m_handle;
    Bytes m_ciphertext;
    Bytes m_token;
    bool m_forFinger;
    bool m_fingerStarted = false;
};

TeeBackend::TeeBackend(Keymaster &keymaster, Gatekeeper &gatekeeper, FingerSensor &finger, std::function<std::string()> boot)
    : m_keymaster(keymaster)
    , m_gatekeeper(gatekeeper)
    , m_finger(finger)
    , m_boot(std::move(boot))
{
}

backend::Capabilities TeeBackend::capabilities()
{
    const Level level = m_keymaster.hardware() ? Level::Hardware : Level::None;
    using backend::FingerState;
    const FingerState state = !m_finger.present() ? FingerState::NoSensor
        : m_finger.authenticatorId() == 0         ? FingerState::NoFinger
                                                  : FingerState::Ready;
    return {level, level, state};
}

Outcome TeeBackend::enrollPin(const Secret &pin, View oldCredential, const Secret *oldPin, Bytes &credential)
{
    return outcomeOf(m_gatekeeper.enroll(oldPin ? oldCredential : View(), oldPin ? View(*oldPin) : View(), pin, credential));
}

Status TeeBackend::seal(Method method, View credential, const Secret &secret, Bytes &blob)
{
    if (!crypto_aead_aes256gcm_is_available())
        return Status::Unavailable;
    Import import;
    import.key = Secret::random(crypto_aead_aes256gcm_KEYBYTES);
    if (method == Method::Pin) {
        import.authType = AuthType::Password;
        import.secureUserId = m_gatekeeper.secureUserId(credential);
        if (!import.secureUserId)
            return Status::Invalid;
    } else {
        import.authType = AuthType::Fingerprint;
        import.secureUserId = m_finger.authenticatorId();
        if (!import.secureUserId)
            return Status::Unavailable;
    }
    Bytes nonce(NonceSize);
    randombytes_buf(nonce.data(), nonce.size());
    Bytes box(secret.size() + TagSize);
    crypto_aead_aes256gcm_encrypt(box.data(), nullptr, secret.data(), secret.size(), nullptr, 0, nullptr, nonce.data(),
                                  import.key.data());
    Bytes keyBlob;
    if (const Status status = statusOf(m_keymaster.importKey(import, keyBlob)); status != Status::Ok)
        return status == Status::Busy ? status : Status::Unavailable;
    Message message;
    message.add(Tag::Method, uint32_t(method)).add(Tag::KeyBlob, keyBlob).add(Tag::Salt, nonce).add(Tag::Box, box);
    if (method == Method::Finger)
        message.add(Tag::BootId, view(m_boot())).add(Tag::FingerList, m_finger.fingerList());
    blob = wire::pack(message);
    return Status::Ok;
}

Status TeeBackend::begin(View blob, std::unique_ptr<backend::Operation> &operation)
{
    const auto message = Message::parse(blob);
    const auto method = message ? Method(message->number(Tag::Method).value_or(0)) : Method();
    if (method != Method::Pin && method != Method::Finger)
        return Status::Lost;
    const bool finger = method == Method::Finger;
    if (finger) {
        const Secret *boot = message->find(Tag::BootId);
        if (!boot || boot->text() != m_boot())
            return Status::Changed;
        const Bytes list = m_finger.fingerList();
        if (list.empty())
            return Status::Unavailable; // none left, or the sensor does not answer
        if (list != message->bytes(Tag::FingerList))
            return Status::Changed;
    }
    Bytes keyBlob = message->bytes(Tag::KeyBlob);
    const Bytes nonce = message->bytes(Tag::Salt);
    uint64_t handle = 0;
    KmError error = m_keymaster.beginDecrypt(keyBlob, nonce, handle);
    if (error == KmError::KeyRequiresUpgrade) {
        // after an update of the firmware; the stored blob stays as it is and can be upgraded again
        Bytes upgraded;
        error = m_keymaster.upgradeKey(keyBlob, upgraded);
        if (error == KmError::Ok)
            error = m_keymaster.beginDecrypt(upgraded, nonce, handle);
    }
    if (error != KmError::Ok) {
        const Status status = statusOf(error);
        return finger && status == Status::Lost ? Status::Changed : status;
    }
    operation = std::make_unique<TeeOperation>(*this, handle, message->bytes(Tag::Box), finger);
    return Status::Ok;
}
}
