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
// Gatekeeper users of our enrolments, away from those of Android and of other programs of the device. An account has two
// places, so that a new enrolment never touches the one in use, and each place has a user for the PIN and one for the
// probe. Fixed numbers, as Gatekeeper has room for few records, and nobody could clean up numbers that were forgotten.
constexpr uint32_t FirstUser = 0x60000000;
constexpr uint32_t UsersPerPlace = 2;
constexpr uint32_t UsersPerAccount = 2 * UsersPerPlace;
constexpr uint32_t Accounts = 0x04000000;
constexpr uint32_t CheckUser = FirstUser - 1;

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

/// The PIN enrolment. Beside the handle of the PIN it has one of a text that is no secret. When Gatekeeper refuses a PIN
/// and that text as well, it is not the PIN that is wrong: the password key is gone, and with it every enrolment.
struct Credential {
    uint32_t user = 0;
    Bytes handle;
    Bytes probe;

    static std::optional<Credential> parse(View data)
    {
        const auto message = Message::parse(data);
        if (!message || !message->find(Tag::Handle))
            return {};
        return Credential{message->number(Tag::User).value_or(0), message->bytes(Tag::Handle), message->bytes(Tag::Blob)};
    }
    Bytes pack() const
    {
        Message message;
        message.add(Tag::User, user).add(Tag::Handle, handle).add(Tag::Blob, probe);
        return wire::pack(message);
    }
};

const Secret &probeText()
{
    static const Secret text(view("keyhold"));
    return text;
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
        const auto parsed = Credential::parse(credential);
        if (!parsed)
            return {Status::Lost};
        // the handle of the operation is the challenge, which ties the token to it
        return m_backend.explain(*parsed, m_backend.m_gatekeeper.verify(parsed->user, m_handle, parsed->handle, pin, m_token));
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

Outcome TeeBackend::enrollPin(uint32_t account, const Secret &pin, View current, Bytes &credential)
{
    if (account >= Accounts)
        return {Status::Invalid};
    // The place that is not in use. What was in it before, if anything, was never stored or is retired.
    const auto kept = Credential::parse(current);
    Credential result;
    result.user = FirstUser + UsersPerAccount * account;
    if (kept && kept->user == result.user)
        result.user += UsersPerPlace;
    const Outcome outcome = outcomeOf(m_gatekeeper.enroll(result.user, pin, result.handle));
    if (outcome.status != Status::Ok)
        return outcome;
    if (m_gatekeeper.enroll(result.user + 1, probeText(), result.probe).code != GkAnswer::Ok)
        return {Status::Unavailable};
    // Nobody knows of an enrolment that counts, as with the store of a deleted account or a damaged one: what is in the
    // other place would be good for copies of that store for ever
    const uint32_t other = result.user + UsersPerPlace;
    if (!kept && !(m_gatekeeper.remove(other) && m_gatekeeper.remove(other + 1)))
        return {Status::Unavailable};
    credential = result.pack();
    return {};
}

Status TeeBackend::retirePin(View credential, View current)
{
    const auto old = Credential::parse(credential);
    const auto kept = Credential::parse(current);
    if (!old || old->user < FirstUser || old->user >= FirstUser + UsersPerAccount * Accounts)
        return Status::Ok; // none of ours
    if (kept && kept->user == old->user)
        return Status::Ok; // its place was given away, which ended it
    const bool gone = m_gatekeeper.remove(old->user);
    return m_gatekeeper.remove(old->user + 1) && gone ? Status::Ok : Status::Unavailable;
}

bool TeeBackend::gatekeeperWorks()
{
    Bytes handle;
    Bytes token;
    const bool works = m_gatekeeper.enroll(CheckUser, probeText(), handle).code == GkAnswer::Ok
        && m_gatekeeper.verify(CheckUser, 0, handle, probeText(), token).code == GkAnswer::Ok;
    m_gatekeeper.remove(CheckUser);
    return works;
}

Outcome TeeBackend::explain(const Credential &credential, const GkAnswer &answer)
{
    const Outcome outcome = outcomeOf(answer);
    if (outcome.status == Status::Ok || outcome.status == Status::Unavailable)
        return outcome;
    Bytes token;
    const GkAnswer probe = m_gatekeeper.verify(credential.user + 1, 0, credential.probe, probeText(), token);
    if (probe.code == GkAnswer::NoAnswer)
        return {Status::Unavailable};
    // Refused as well: it is lost, but only if a new enrolment works. Some devices call every fault a refusal.
    if (probe.code != GkAnswer::Ok)
        return {gatekeeperWorks() ? Status::Lost : Status::Unavailable};
    return outcome;
}

Status TeeBackend::seal(Method method, View credential, const Secret &secret, Bytes &blob)
{
    if (!crypto_aead_aes256gcm_is_available())
        return Status::Unavailable;
    Import import;
    import.key = Secret::random(crypto_aead_aes256gcm_KEYBYTES);
    if (method == Method::Pin) {
        import.authType = AuthType::Password;
        const auto parsed = Credential::parse(credential);
        import.secureUserId = parsed ? m_gatekeeper.secureUserId(parsed->handle) : 0;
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
