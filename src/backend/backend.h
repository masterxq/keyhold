// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "wire.h"

#include <memory>
#include <string>

/// What a backend has to be able to do. The server turns it into the backend protocol (docs/backend.md), so a new kind
/// of hardware implements this and nothing else.
namespace keyhold::backend
{
using wire::Status;

enum class Level : uint32_t { None = 0, Software = 1, Hardware = 2 };
enum class Method : uint32_t { Pin = 1, Finger = 2 };
enum class FingerState : uint32_t {
    None = 0, ///< this backend knows no fingers
    Ready = 1,
    NoFinger = 2, ///< there is a sensor, but no finger is registered
    NoSensor = 3, ///< the sensor does not answer
};
enum class FingerEvent : uint32_t {
    None = 0, ///< nothing to report
    Touched = 1,
    NotRecognised = 2,
    Matched = 3, ///< the operation can be finished
    Unavailable = 4, ///< no more events, the PIN is what is left
};

struct Capabilities {
    Level pin = Level::None;
    Level finger = Level::None; ///< protection of the finger, whatever its state
    FingerState fingerState = FingerState::None;
};

struct Outcome {
    Status status = Status::Ok;
    uint32_t seconds = 0; ///< with LockedOut
};

/// One use of one blob. Goes away with its connection.
class Operation
{
public:
    virtual ~Operation() = default;
    virtual Outcome authorizePin(View credential, const Secret &pin) = 0;
    /// Starts to wait for a finger. Events are read whenever fingerFd() is readable, until the operation goes away.
    virtual Status startFinger() = 0;
    virtual int fingerFd() const = 0;
    virtual FingerEvent readFinger() = 0;
    /// The secret, once, after a proof for this very operation.
    virtual Status finish(Secret &secret) = 0;
};

/// Calls come from several threads, one at a time.
class Backend
{
public:
    virtual ~Backend() = default;
    virtual Capabilities capabilities() = 0;
    /// Always a new identity: nothing sealed before opens with it. The current enrolment of the account stays valid beside
    /// it, any other one of the account may end, so what a crash leaves behind never adds up.
    virtual Outcome enrollPin(uint32_t account, const Secret &pin, View current, Bytes &credential) = 0;
    /// Ends an enrolment for good, copies of its credential included, as far as the hardware can. Fine if it ended
    /// before. The current one of the account is named so that it cannot be the one that ends.
    virtual Status retirePin(View credential, View current) = 0;
    /// Needs no approval.
    virtual Status seal(Method method, View credential, const Secret &secret, Bytes &blob) = 0;
    virtual Status begin(View blob, std::unique_ptr<Operation> &operation) = 0;
};

/// Serves the backend protocol until SIGTERM. Listens on the socket systemd passed, else on the path.
int serve(Backend &backend, const std::string &socketPath);
}
