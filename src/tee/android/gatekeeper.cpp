// SPDX-License-Identifier: GPL-3.0-or-later
#include "gatekeeper.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>

namespace keyhold::tee
{
namespace
{
constexpr int AnswerMs = 5000;
constexpr size_t MaxAnswer = 1024;
constexpr size_t TokenSize = 69;
// password_handle_t: version, secure user id, ...
constexpr size_t HandleSize = 58;
constexpr size_t SecureUserIdAt = 1;

struct Request {
    uint32_t command;
    uint32_t user;
    uint64_t challenge;
    uint32_t passwordSize;
    uint32_t handleSize;
};
}

bool SocketGatekeeper::connect()
{
    sockaddr_un to{};
    to.sun_family = AF_UNIX;
    if (m_path.size() >= sizeof to.sun_path)
        return false;
    memcpy(to.sun_path, m_path.data(), m_path.size());
    m_fd = Fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
    if (m_fd && ::connect(m_fd.get(), reinterpret_cast<const sockaddr *>(&to), sizeof to) == 0)
        return true;
    fprintf(stderr, "Gatekeeper: %s: %s\n", m_path.c_str(), strerror(errno));
    m_fd.reset();
    return false;
}

GkAnswer SocketGatekeeper::call(Command command, uint32_t user, uint64_t challenge, View password, View handle, Bytes &result)
{
    const Request head{uint32_t(command), user, challenge, uint32_t(password.size()), uint32_t(handle.size())};
    Secret request(sizeof head + password.size() + handle.size());
    memcpy(request.data(), &head, sizeof head);
    if (!password.empty())
        memcpy(request.data() + sizeof head, password.data(), password.size());
    if (!handle.empty())
        memcpy(request.data() + sizeof head + password.size(), handle.data(), handle.size());

    // the program may have ended since the last time, which shows only now
    if (m_fd) {
        pollfd idle{m_fd.get(), POLLIN, 0};
        if (poll(&idle, 1, 0) != 0)
            m_fd.reset();
    }
    if (!m_fd && !connect())
        return {GkAnswer::NoAnswer};
    int32_t code = 0;
    Bytes answer(MaxAnswer);
    pollfd ready{m_fd.get(), POLLIN, 0};
    const bool sent = send(m_fd.get(), request.data(), request.size(), MSG_NOSIGNAL) == ssize_t(request.size());
    const ssize_t size = sent && poll(&ready, 1, AnswerMs) > 0 ? recv(m_fd.get(), answer.data(), answer.size(), 0) : -1;
    if (size < ssize_t(sizeof code)) {
        fprintf(stderr, "Gatekeeper does not answer\n");
        m_fd.reset(); // whatever comes now would belong to the wrong question
        return {GkAnswer::NoAnswer};
    }
    // of the Gatekeeper module: 0, or the milliseconds to wait, or -1 for a refusal, or another fault
    memcpy(&code, answer.data(), sizeof code);
    result.assign(answer.begin() + sizeof code, answer.begin() + size);
    if (code > 0)
        return {GkAnswer::Retry, uint32_t(code)};
    if (code == -1)
        return {GkAnswer::Wrong};
    if (code < 0) {
        fprintf(stderr, "Gatekeeper: %d\n", code);
        return {GkAnswer::NoAnswer};
    }
    return {};
}

GkAnswer SocketGatekeeper::enroll(uint32_t user, View password, Bytes &handle)
{
    const GkAnswer answer = call(Command::Enroll, user, 0, password, {}, handle);
    // nothing that could be refused: it is a fault
    return answer.code == GkAnswer::Ok && handle.size() == HandleSize ? answer : GkAnswer{GkAnswer::NoAnswer};
}

GkAnswer SocketGatekeeper::verify(uint32_t user, uint64_t challenge, View handle, View password, Bytes &authToken)
{
    const GkAnswer answer = call(Command::Verify, user, challenge, password, handle, authToken);
    return answer.code != GkAnswer::Ok || authToken.size() == TokenSize ? answer : GkAnswer{GkAnswer::NoAnswer};
}

bool SocketGatekeeper::remove(uint32_t user)
{
    Bytes nothing;
    const auto code = call(Command::Delete, user, 0, {}, {}, nothing).code;
    return code == GkAnswer::Ok || code == GkAnswer::Wrong; // refused: nobody of this number
}

uint64_t SocketGatekeeper::secureUserId(View handle)
{
    uint64_t id = 0;
    if (handle.size() == HandleSize)
        memcpy(&id, &handle[SecureUserIdAt], sizeof id);
    return id;
}
}
