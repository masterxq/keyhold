// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "secret.h"

#include <cstdint>

/// The three device interfaces the Android backend is built on. They follow the HALs (Keymaster 4.x, Gatekeeper 1.0,
/// Fingerprint 2.1) closely, so that a new device only has to pass the calls on.
namespace keyhold::tee
{
/// ErrorCode of Keymaster, the ones that matter here.
enum class KmError : int32_t {
    Ok = 0,
    KeyUserNotAuthenticated = -26,
    VerificationFailed = -30,
    TooManyOperations = -31,
    InvalidKeyBlob = -33,
    InvalidOperationHandle = -28,
    KeyRequiresUpgrade = -62,
    Unimplemented = -100,
    /// not a Keymaster code: no answer at all, or one that says nothing about the key
    NoAnswer = 1,
};

/// HardwareAuthenticatorType
enum class AuthType : uint32_t { Password = 1, Fingerprint = 2 };

struct Import {
    Secret key; ///< AES-256, made by the backend
    uint64_t secureUserId = 0;
    AuthType authType = AuthType::Password;
};

class Keymaster
{
public:
    virtual ~Keymaster() = default;
    /// The keys are kept in a trusted environment or better.
    virtual bool hardware() = 0;
    /// importKey: AES-256, GCM with 128 bit tag and caller nonce, purpose DECRYPT only, USER_SECURE_ID,
    /// USER_AUTH_TYPE, no AUTH_TIMEOUT, so that every operation needs its own token. Decrypt only is what lets the
    /// backend seal without the user: it encrypts in software with the key it is about to import.
    virtual KmError importKey(const Import &import, Bytes &keyBlob) = 0;
    virtual KmError upgradeKey(View keyBlob, Bytes &upgraded) = 0;
    virtual KmError beginDecrypt(View keyBlob, View nonce, uint64_t &operationHandle) = 0;
    /// The ciphertext ends with the tag. The token is a HardwareAuthToken as the HALs hand it out (69 bytes).
    virtual KmError finish(uint64_t operationHandle, View ciphertext, View authToken, Secret &plain) = 0;
    virtual void abort(uint64_t operationHandle) = 0;
};

struct GkAnswer {
    enum Code { Ok, Wrong, Retry, NoAnswer } code = Ok;
    uint32_t retryMs = 0; ///< with Retry
};

class Gatekeeper
{
public:
    virtual ~Gatekeeper() = default;
    virtual GkAnswer enroll(View oldHandle, View oldPassword, View password, Bytes &handle) = 0;
    virtual GkAnswer verify(uint64_t challenge, View handle, View password, Bytes &authToken) = 0;
    /// The secure user id inside of a password handle.
    virtual uint64_t secureUserId(View handle) = 0;
};

class FingerSensor
{
public:
    enum class Event { None, Touched, NotRecognised, Matched, Gone };

    virtual ~FingerSensor() = default;
    /// The sensor answers.
    virtual bool present() = 0;
    /// getAuthenticatorId: changes when a finger is added. 0: no finger, or no sensor.
    virtual uint64_t authenticatorId() = 0;
    /// The ids of the registered fingers in a stable order; the authenticator id alone does not notice a removal.
    virtual Bytes fingerList() = 0;
    /// authenticate(operationId). False: the sensor is not there or busy.
    virtual bool start(uint64_t challenge) = 0;
    virtual void cancel() = 0;
    /// Readable when read() has something.
    virtual int fd() const = 0;
    /// With Matched comes the token for the challenge.
    virtual Event read(Bytes &authToken) = 0;
};
}
