// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "channel.h"
#include "devices.h"

#include <string>

namespace keyhold::tee
{
/// Keymaster behind a socket, for a device where a program of its own talks to the trusted environment instead of a HAL.
/// docs/android-tee.md has the messages.
class SocketKeymaster : public Keymaster
{
public:
    explicit SocketKeymaster(std::string path)
        : m_path(std::move(path))
    {
    }

    bool hardware() override;
    KmError importKey(const Import &import, Bytes &keyBlob) override;
    KmError upgradeKey(View keyBlob, Bytes &upgraded) override;
    KmError beginDecrypt(View keyBlob, View nonce, uint64_t &operationHandle) override;
    KmError finish(uint64_t operationHandle, View ciphertext, View authToken, Secret &plain) override;
    void abort(uint64_t operationHandle) override;

private:
    enum class Command : uint32_t { Hardware = 1, ImportKey, UpgradeKey, Begin, Finish, Abort };
    KmError call(Command command, std::initializer_list<View> parts, Secret &result);
    bool connect();

    std::string m_path;
    Fd m_fd; ///< one for all: the operations belong to it and end with it
    bool m_missing = false; ///< was said in the log
};
}
