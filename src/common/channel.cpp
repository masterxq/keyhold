// SPDX-License-Identifier: GPL-3.0-or-later
#include "channel.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <systemd/sd-daemon.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>

namespace keyhold
{
void Fd::reset(int fd)
{
    if (m_fd >= 0)
        ::close(m_fd);
    m_fd = fd;
}

static bool address(const std::string &path, sockaddr_un &out)
{
    out = {};
    out.sun_family = AF_UNIX;
    if (path.empty() || path.size() >= sizeof out.sun_path)
        return false;
    memcpy(out.sun_path, path.data(), path.size());
    return true;
}

Channel Channel::connect(const std::string &path)
{
    sockaddr_un to;
    if (!address(path, to))
        return {};
    Fd fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    // a unix socket connects at once or not at all
    if (!fd || ::connect(fd.get(), reinterpret_cast<const sockaddr *>(&to), sizeof to) != 0)
        return {};
    return Channel(std::move(fd));
}

bool Channel::send(const wire::Message &message)
{
    if (!m_fd)
        return false;
    const Secret data = message.encode();
    if (data.size() > wire::MaxMessage)
        return false;
    for (;;) {
        const ssize_t sent = ::send(m_fd.get(), data.data(), data.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
        if (sent == ssize_t(data.size()))
            return true;
        if (errno == EINTR)
            continue;
        pollfd wait{m_fd.get(), POLLOUT, 0};
        if (errno != EAGAIN || poll(&wait, 1, 1000) <= 0)
            return false;
    }
}

std::optional<wire::Message> Channel::receive(int timeoutMs)
{
    if (!m_fd)
        return {};
    pollfd wait{m_fd.get(), POLLIN, 0};
    int ready;
    do {
        ready = poll(&wait, 1, timeoutMs);
    } while (ready < 0 && errno == EINTR);
    if (ready > 0) {
        Secret data(wire::MaxMessage);
        const ssize_t size = recv(m_fd.get(), data.data(), data.size(), MSG_DONTWAIT | MSG_TRUNC);
        if (size > 0 && size_t(size) <= data.size()) {
            if (auto message = wire::Message::parse(View(data).first(size_t(size))))
                return message;
        }
    }
    close();
    return {};
}

std::optional<wire::Message> Channel::call(const wire::Message &request, int timeoutMs)
{
    if (!send(request)) {
        close();
        return {};
    }
    auto reply = receive(timeoutMs);
    if (reply && (reply->type() != (request.type() | uint16_t(wire::Type::Reply)) || reply->id() != request.id())) {
        close();
        return {};
    }
    return reply;
}

Peer peerOf(int fd)
{
    ucred cred{};
    socklen_t size = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &size) != 0)
        return {};
    return {cred.uid, cred.pid};
}

std::vector<PassedFd> passedFds()
{
    std::vector<PassedFd> result;
    char **names = nullptr;
    const int count = sd_listen_fds_with_names(1, &names);
    for (int i = 0; i < count; ++i) {
        result.push_back({names[i], SD_LISTEN_FDS_START + i});
        free(names[i]);
    }
    free(names);
    return result;
}

Fd listenAt(const std::string &path, mode_t mode, const char *activationName)
{
    if (activationName) {
        for (const PassedFd &passed : passedFds()) {
            if (passed.name == activationName)
                return Fd(passed.fd);
        }
    }
    sockaddr_un at;
    if (!address(path, at))
        return {};
    Fd fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    unlink(path.c_str());
    const mode_t before = umask(0777 & ~mode);
    const bool bound = fd && bind(fd.get(), reinterpret_cast<const sockaddr *>(&at), sizeof at) == 0;
    umask(before);
    if (!bound || listen(fd.get(), 64) != 0)
        return {};
    return fd;
}
}
