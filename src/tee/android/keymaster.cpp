// SPDX-License-Identifier: GPL-3.0-or-later
#include "keymaster.h"

#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <utility>

namespace keyhold::tee
{
namespace
{
const std::string Interface = "android.hardware.keymaster@4.0::IKeymasterDevice";
// its methods
constexpr uint32_t GetHardwareInfo = 1;
constexpr uint32_t GetHmacSharingParameters = 2;
constexpr uint32_t ImportKey = 7;
constexpr uint32_t UpgradeKey = 12;
constexpr uint32_t Begin = 16;
constexpr uint32_t Finish = 18;
constexpr uint32_t Abort = 19;

constexpr uint32_t PurposeDecrypt = 1;
constexpr uint32_t FormatRaw = 3;

// tags, with their type in the upper bits
constexpr uint32_t TagPurpose = 0x20000001;
constexpr uint32_t TagAlgorithm = 0x10000002;
constexpr uint32_t TagKeySize = 0x30000003;
constexpr uint32_t TagBlockMode = 0x20000004;
constexpr uint32_t TagPadding = 0x20000006;
constexpr uint32_t TagMinMacLength = 0x30000008;
constexpr uint32_t TagUserSecureId = 0xa00001f6;
constexpr uint32_t TagUserAuthType = 0x100001f8;
constexpr uint32_t TagNonce = 0x900003e9;
constexpr uint32_t TagMacLength = 0x300003eb;
constexpr uint32_t Aes = 32;
constexpr uint32_t Gcm = 32;
constexpr uint32_t PaddingNone = 1;
constexpr uint32_t MacBits = 128;

struct Parameter {
    uint32_t tag;
    uint64_t number;
    View blob = {};
};

// hidl_vec<KeyParameter>: tag, a union of the numbers, a hidl_vec for the blobs
void addParameters(Parcel &parcel, const std::vector<Parameter> &parameters)
{
    constexpr size_t Size = 32;
    Bytes raw(parameters.size() * Size);
    for (size_t i = 0; i < parameters.size(); ++i) {
        const uint32_t length = uint32_t(parameters[i].blob.size());
        memcpy(&raw[i * Size], &parameters[i].tag, 4);
        memcpy(&raw[i * Size + 8], &parameters[i].number, 8);
        memcpy(&raw[i * Size + 24], &length, 4);
    }
    const size_t elements = parcel.vec(raw, uint32_t(parameters.size()));
    for (size_t i = 0; i < parameters.size(); ++i)
        parcel.buffer(Secret(parameters[i].blob), ptrdiff_t(elements), i * Size + 16);
}

// HardwareAuthToken: the numbers of the packed form are aligned here, type and time are in the order of the machine
void addAuthToken(Parcel &parcel, View token)
{
    constexpr size_t Mac = 37;
    uint8_t raw[56] = {};
    View mac;
    if (token.size() == 69) {
        uint32_t type;
        uint64_t time;
        memcpy(&type, &token[25], 4);
        memcpy(&time, &token[29], 8);
        type = __builtin_bswap32(type);
        time = __builtin_bswap64(time);
        mac = token.subspan(Mac);
        const uint32_t size = uint32_t(mac.size());
        memcpy(&raw[0], &token[1], 24); // challenge, user, authenticator
        memcpy(&raw[24], &type, 4);
        memcpy(&raw[32], &time, 8);
        memcpy(&raw[48], &size, 4);
    }
    const size_t parent = parcel.buffer(Secret(View(raw)));
    parcel.buffer(Secret(mac), ptrdiff_t(parent), 40);
}

// VerificationToken, from another Keymaster: there is none
void addNoVerificationToken(Parcel &parcel)
{
    const uint8_t raw[56] = {};
    const size_t parent = parcel.buffer(Secret(View(raw)));
    parcel.buffer(Secret(), ptrdiff_t(parent), 16);
    parcel.buffer(Secret(), ptrdiff_t(parent), 40);
}

Bytes copy(View data)
{
    return {data.begin(), data.end()};
}
}

HidlKeymaster::HidlKeymaster(const std::string &device)
    : m_binder(device, [](const std::string &name) {
        return name.starts_with("android.hardware.keymaster@4.") && name.ends_with("::IKeymasterDevice");
    })
{
}

KmError HidlKeymaster::call(uint32_t method, const Parcel &parcel, const std::function<void(const HwBinder::Reply &)> &read)
{
    KmError result = KmError::NoAnswer;
    m_binder.call(method, parcel, [&](const HwBinder::Reply &reply) {
        result = KmError(int32_t(reply.number(0)));
        if (result == KmError::Ok && read)
            read(reply);
    });
    if (result != KmError::Ok)
        fprintf(stderr, "Keymaster method %u: %d\n", method, int(result));
    return result;
}

bool HidlKeymaster::hardware()
{
    const uint32_t registration = m_binder.waitForHal();
    if (!registration) {
        if (!std::exchange(m_missing, true))
            fprintf(stderr, "no Keymaster HAL has registered: nothing can be opened or set up\n");
        return false;
    }
    m_missing = false;
    if (m_checked != registration) {
        uint32_t level = 0;
        const bool answers = m_binder.call(GetHardwareInfo, Parcel(Interface), [&](const HwBinder::Reply &reply) {
            level = reply.number(0);
        });
        if (!answers)
            return false;
        // A HAL that came up before the trusted environment registers, but never works.
        if (call(GetHmacSharingParameters, Parcel(Interface)) != KmError::Ok) {
            fprintf(stderr, "the Keymaster HAL does not reach the trusted environment, starting again\n");
            _exit(1);
        }
        m_hardware = level == 1 || level == 2; // trusted environment, or a chip of its own
        m_checked = registration;
        fprintf(stderr, "Keymaster HAL ready, security level %u\n", level);
    }
    return m_hardware;
}

KmError HidlKeymaster::importKey(const Import &import, Bytes &keyBlob)
{
    if (!hardware())
        return KmError::NoAnswer;
    Parcel parcel(Interface);
    addParameters(parcel, {{TagPurpose, PurposeDecrypt}, {TagAlgorithm, Aes}, {TagKeySize, 256}, {TagBlockMode, Gcm},
                           {TagPadding, PaddingNone}, {TagMinMacLength, MacBits}, {TagUserSecureId, import.secureUserId},
                           {TagUserAuthType, uint32_t(import.authType)}});
    parcel.number(FormatRaw);
    parcel.vec(import.key, uint32_t(import.key.size()));
    const KmError error = call(ImportKey, parcel, [&](const HwBinder::Reply &reply) {
        keyBlob = copy(reply.vec(0));
    });
    return error == KmError::Ok && keyBlob.empty() ? KmError::NoAnswer : error;
}

KmError HidlKeymaster::upgradeKey(View keyBlob, Bytes &upgraded)
{
    Parcel parcel(Interface);
    parcel.vec(keyBlob, uint32_t(keyBlob.size()));
    addParameters(parcel, {});
    const KmError error = call(UpgradeKey, parcel, [&](const HwBinder::Reply &reply) {
        upgraded = copy(reply.vec(0));
    });
    return error == KmError::Ok && upgraded.empty() ? KmError::NoAnswer : error;
}

KmError HidlKeymaster::beginDecrypt(View keyBlob, View nonce, uint64_t &operationHandle)
{
    if (!hardware())
        return KmError::NoAnswer;
    Parcel parcel(Interface);
    parcel.number(PurposeDecrypt);
    parcel.vec(keyBlob, uint32_t(keyBlob.size()));
    addParameters(parcel, {{TagBlockMode, Gcm}, {TagPadding, PaddingNone}, {TagMacLength, MacBits}, {TagNonce, 0, nonce}});
    addAuthToken(parcel, {});
    return call(Begin, parcel, [&](const HwBinder::Reply &reply) {
        operationHandle = reply.number64FromEnd();
    });
}

KmError HidlKeymaster::finish(uint64_t operationHandle, View ciphertext, View authToken, Secret &plain)
{
    Parcel parcel(Interface);
    parcel.number64(operationHandle);
    addParameters(parcel, {});
    parcel.vec(ciphertext, uint32_t(ciphertext.size()));
    parcel.vec({}, 0);
    addAuthToken(parcel, authToken);
    addNoVerificationToken(parcel);
    return call(Finish, parcel, [&](const HwBinder::Reply &reply) {
        plain = Secret(reply.vec(1));
    });
}

void HidlKeymaster::abort(uint64_t operationHandle)
{
    Parcel parcel(Interface);
    parcel.number64(operationHandle);
    call(Abort, parcel);
}
}
