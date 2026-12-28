// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "backend.h"
#include "crypto.h"
#include "failures.h"

namespace keyhold::backend
{
/// The backend for every machine: PIN only, all in software. The credential is a key pair locked with the PIN, a blob is
/// sealed to it. Wrong PINs cost time as with the hardware, but whoever has the store can try PINs without it.
class SoftwareBackend : public Backend
{
public:
    explicit SoftwareBackend(const std::string &stateDirectory);

    Capabilities capabilities() override;
    Outcome enrollPin(uint32_t account, const Secret &pin, View current, Bytes &credential) override;
    Status retirePin(View credential, View current) override;
    Status seal(Method method, View credential, const Secret &secret, Bytes &blob) override;
    Status begin(View blob, std::unique_ptr<Operation> &operation) override;

private:
    friend class SoftwareOperation;
    Outcome unlock(View credential, const Secret &pin, std::optional<crypto::KeyPair> &pair);
    Failures m_failures;
};
}
