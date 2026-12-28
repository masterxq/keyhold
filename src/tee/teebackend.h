// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "backend.h"
#include "devices.h"
#include "failures.h"

#include <functional>

namespace keyhold::tee
{
using backend::Status;
struct Credential;

/// The Android way of releasing a secret: Keymaster holds a key that decrypts only with a token for that very
/// operation, made by Gatekeeper for the PIN or by the finger sensor. The devices share the secret that authenticates
/// the tokens; this code only carries them.
class TeeBackend : public backend::Backend
{
public:
    TeeBackend(Keymaster &keymaster, Gatekeeper &gatekeeper, FingerSensor &finger, std::function<std::string()> boot = bootId);

    backend::Capabilities capabilities() override;
    backend::Outcome enrollPin(uint32_t account, const Secret &pin, View current, Bytes &credential) override;
    Status retirePin(View credential, View current) override;
    Status seal(backend::Method method, View credential, const Secret &secret, Bytes &blob) override;
    Status begin(View blob, std::unique_ptr<backend::Operation> &operation) override;

private:
    friend class TeeOperation;
    /// Tells a wrong PIN from a Gatekeeper that forgot its key.
    backend::Outcome explain(const Credential &credential, const GkAnswer &answer);

    bool gatekeeperWorks();

    Keymaster &m_keymaster;
    Gatekeeper &m_gatekeeper;
    FingerSensor &m_finger;
    bool m_fingerBusy = false;
    std::function<std::string()> m_boot;
};
}
