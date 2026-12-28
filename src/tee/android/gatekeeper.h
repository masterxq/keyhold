// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "channel.h"
#include "devices.h"

#include <string>

namespace keyhold::tee
{
/// Gatekeeper behind a socket: the library of the manufacturer needs the C library of Android, so a small program of
/// the device talks to it. docs/android-tee.md has the messages.
class SocketGatekeeper : public Gatekeeper
{
public:
    explicit SocketGatekeeper(std::string path)
        : m_path(std::move(path))
    {
    }

    GkAnswer enroll(uint32_t user, View password, Bytes &handle) override;
    GkAnswer verify(uint32_t user, uint64_t challenge, View handle, View password, Bytes &authToken) override;
    bool remove(uint32_t user) override;
    uint64_t secureUserId(View handle) override;

private:
    enum class Command : uint32_t { Enroll = 1, Verify = 2, Delete = 3 };
    GkAnswer call(Command command, uint32_t user, uint64_t challenge, View password, View handle, Bytes &result);
    bool connect();

    std::string m_path;
    Fd m_fd;
};
}
