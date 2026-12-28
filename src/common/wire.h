// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "secret.h"

#include <optional>
#include <string>

/// Messages between the processes of keyhold, one per SOCK_SEQPACKET datagram. docs/backend.md has the format.
namespace keyhold::wire
{
constexpr uint8_t Version = 1;
constexpr size_t MaxMessage = 64 * 1024;

enum class Type : uint16_t {
    // keyholdd to a backend
    Capabilities = 1,
    EnrollPin = 2,
    Seal = 3,
    Begin = 4,
    AuthorizePin = 5,
    AwaitFinger = 6,
    Finish = 7,
    CancelOperation = 8,
    RetirePin = 9,
    // backend to keyholdd, while an operation waits for a finger
    FingerEvent = 0x20,
    // pam_keyhold to keyholdd; Login and ChangePin are answered twice: Working at once, then the reply
    Login = 0x100, ///< User, Pin: a PIN or a code
    ChangePin = 0x101, ///< User, OldPin, Pin
    Prepare = 0x102, ///< User, Pin that pam_unix accepted; no reply
    Working = 0x110,
    // keyholdd to keyhold-account
    AccountState = 0x200,
    AccountCheck = 0x201,
    AccountLogin = 0x202, ///< User, Hash: what /etc/shadow has to contain
    AccountHasLogin = 0x203, ///< User, Hash: Ok or WrongPin, whether it does
    // the state keyholdd leaves with systemd for its next start
    Session = 0x300,
    Reply = 0x8000, ///< set in the type of an answer
};

enum class Tag : uint16_t {
    Status = 1, ///< u32, in every reply
    Seconds = 2, ///< u32, with LockedOut
    PinLevel = 3, ///< u32
    FingerLevel = 4, ///< u32
    Method = 5, ///< u32
    Operation = 6, ///< u32
    Event = 7, ///< u32
    User = 8, ///< u32, uid
    FingerState = 9, ///< u32
    Pin = 16,
    OldPin = 17,
    Credential = 18,
    Payload = 19,
    Blob = 20,
    FingerBlob = 21,
    // inside of blobs and credentials
    KeyBlob = 32,
    PublicKey = 33,
    Salt = 34,
    Box = 35,
    Passes = 36,
    MemoryKiB = 37,
    BootId = 38,
    FingerList = 39,
    Handle = 40,
    CurrentCredential = 41, ///< in RetirePin
    // from keyhold-account
    HasPassword = 48, ///< u32, 0 or 1
    Hash = 49,
    // in the session keyholdd hands to its next start
    PinKnown = 56, ///< u32, 0 or 1
};

enum class Status : uint32_t {
    Ok = 0,
    WrongPin = 1,
    LockedOut = 2,
    Lost = 3, ///< this blob never opens again
    Changed = 4, ///< finger blob from before a reboot or a change of the finger list
    Unavailable = 5, ///< the hardware does not answer, or has nothing to offer
    NotApproved = 6, ///< finish without a proof
    Invalid = 7, ///< the request makes no sense
    Busy = 8, ///< the sensor serves another operation
};
const char *name(Status status);

class Message
{
public:
    Message() = default;
    Message(Message &&) = default;
    Message &operator=(Message &&) = default;
    explicit Message(Type type, uint32_t id = 0)
        : m_type(uint16_t(type))
        , m_id(id)
    {
    }
    static Message reply(const Message &to, Status status);
    static std::optional<Message> parse(View data);
    Secret encode() const;

    uint16_t type() const { return m_type; }
    bool is(Type type) const { return m_type == uint16_t(type); }
    uint32_t id() const { return m_id; }

    Message &add(Tag tag, View value);
    Message &add(Tag tag, uint32_t value);
    /// Null when there is none.
    const Secret *find(Tag tag) const;
    /// Empty when there is none.
    View get(Tag tag) const;
    Bytes bytes(Tag tag) const;
    std::optional<uint32_t> number(Tag tag) const;
    /// Of a reply; Invalid when it is missing.
    Status status() const;

private:
    struct Field {
        uint16_t tag;
        Secret value;
    };
    uint16_t m_type = 0;
    uint32_t m_id = 0;
    std::vector<Field> m_fields;
};

/// Non-secret records in the same format, for blobs and credentials.
Bytes pack(const Message &message);
}
