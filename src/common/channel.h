// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "wire.h"

#include <sys/types.h>

namespace keyhold
{
/// Owns a file descriptor.
class Fd
{
public:
    Fd() = default;
    explicit Fd(int fd)
        : m_fd(fd)
    {
    }
    ~Fd() { reset(); }
    Fd(Fd &&other) noexcept
        : m_fd(other.release())
    {
    }
    Fd &operator=(Fd &&other) noexcept
    {
        if (this != &other)
            reset(other.release());
        return *this;
    }
    int get() const { return m_fd; }
    int release()
    {
        const int fd = m_fd;
        m_fd = -1;
        return fd;
    }
    void reset(int fd = -1);
    explicit operator bool() const { return m_fd >= 0; }

private:
    int m_fd = -1;
};

/// One end of a SOCK_SEQPACKET connection that carries wire messages.
class Channel
{
public:
    Channel() = default;
    explicit Channel(Fd fd)
        : m_fd(std::move(fd))
    {
    }
    static Channel connect(const std::string &path);

    explicit operator bool() const { return bool(m_fd); }
    int fd() const { return m_fd.get(); }
    void close() { m_fd.reset(); }

    /// False: the other side is gone or takes nothing for a second.
    bool send(const wire::Message &message);
    /// Waits up to timeoutMs (-1: for ever). Empty: nothing came, nonsense came, or the other side is gone; the
    /// connection is closed then, as an answer that comes late would be taken for the next one.
    std::optional<wire::Message> receive(int timeoutMs);
    /// Sends a request and waits for its reply.
    std::optional<wire::Message> call(const wire::Message &request, int timeoutMs);

private:
    Fd m_fd;
};

struct Peer {
    uid_t uid = uid_t(-1);
    pid_t pid = 0;
};
Peer peerOf(int fd);

/// The socket systemd handed over under this name (fd), or a new one at the path with these permissions.
Fd listenAt(const std::string &path, mode_t mode, const char *activationName);
/// A descriptor left or handed over by systemd, by its name. The names are used up by the first call.
struct PassedFd {
    std::string name;
    int fd;
};
std::vector<PassedFd> passedFds();
}
