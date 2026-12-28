// SPDX-License-Identifier: GPL-3.0-or-later
#include "finger.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <sstream>

namespace keyhold::tee
{
namespace
{
constexpr int StateMs = 1000; ///< it answers from memory
constexpr size_t MaxMessage = 1024;
constexpr size_t TokenSize = 69;

bool say(int fd, const std::string &text)
{
    return send(fd, text.data(), text.size(), MSG_NOSIGNAL | MSG_DONTWAIT) == ssize_t(text.size());
}

std::optional<std::string> hear(int fd, int timeoutMs)
{
    pollfd ready{fd, POLLIN, 0};
    char buffer[MaxMessage];
    if (poll(&ready, 1, timeoutMs) <= 0)
        return {};
    const ssize_t size = recv(fd, buffer, sizeof buffer, MSG_DONTWAIT);
    if (size <= 0)
        return {};
    return std::string(buffer, size_t(size));
}

Bytes unhex(const std::string &text)
{
    Bytes bytes(text.size() / 2);
    for (size_t i = 0; i < bytes.size(); ++i) {
        const char *at = text.data() + 2 * i;
        if (std::from_chars(at, at + 2, bytes[i], 16).ptr != at + 2)
            return {};
    }
    return bytes;
}
}

Fd SocketFinger::connect() const
{
    sockaddr_un to{};
    to.sun_family = AF_UNIX;
    if (m_path.size() >= sizeof to.sun_path)
        return {};
    memcpy(to.sun_path, m_path.data(), m_path.size());
    Fd fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
    if (!fd || ::connect(fd.get(), reinterpret_cast<const sockaddr *>(&to), sizeof to) != 0)
        return {};
    return fd;
}

SocketFinger::State SocketFinger::state()
{
    std::optional<std::string> answer;
    // a second try, should the other side have started again
    for (int i = 0; i < 2 && !answer; ++i) {
        if (!m_state)
            m_state = connect();
        if (m_state && say(m_state.get(), "STATE"))
            answer = hear(m_state.get(), StateMs);
        if (!answer)
            m_state.reset();
    }
    State state;
    std::istringstream in(answer.value_or(""));
    std::string word;
    if (!(in >> word) || word != "OK" || !(in >> state.authenticatorId))
        return {};
    state.known = true;
    std::vector<uint32_t> fingers;
    for (uint32_t finger; in >> finger;)
        fingers.push_back(finger);
    std::ranges::sort(fingers);
    const auto *data = reinterpret_cast<const uint8_t *>(fingers.data());
    state.list.assign(data, data + fingers.size() * sizeof(uint32_t));
    if (fingers.empty())
        state.authenticatorId = 0;
    return state;
}

bool SocketFinger::start(uint64_t challenge)
{
    m_touch = connect();
    if (m_touch && say(m_touch.get(), "AUTH " + std::to_string(challenge)))
        return true;
    m_touch.reset();
    return false;
}

FingerSensor::Event SocketFinger::read(Bytes &authToken)
{
    std::istringstream in(hear(m_touch.get(), 0).value_or("END"));
    std::string word;
    in >> word;
    if (word == "TOUCH")
        return Event::Touched;
    if (word == "NOMATCH")
        return Event::NotRecognised;
    if (word == "MATCH" && in >> word) {
        authToken = unhex(word);
        if (authToken.size() == TokenSize)
            return Event::Matched;
        authToken.clear();
    }
    return Event::Gone; // END, or the connection is gone
}
}
