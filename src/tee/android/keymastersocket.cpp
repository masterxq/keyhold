// SPDX-License-Identifier: GPL-3.0-or-later
#include "keymastersocket.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <utility>

namespace keyhold::tee
{
namespace
{
constexpr int AnswerMs = 5000;
constexpr size_t MaxAnswer = 8192;
constexpr size_t NonceSize = 12;
constexpr size_t TokenSize = 69;

template<typename Number>
View raw(const Number &number)
{
    return {reinterpret_cast<const uint8_t *>(&number), sizeof number};
}
}

bool SocketKeymaster::connect()
{
    sockaddr_un to{};
    to.sun_family = AF_UNIX;
    if (m_path.size() >= sizeof to.sun_path)
        return false;
    memcpy(to.sun_path, m_path.data(), m_path.size());
    m_fd = Fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
    if (m_fd && ::connect(m_fd.get(), reinterpret_cast<const sockaddr *>(&to), sizeof to) == 0) {
        m_missing = false;
        return true;
    }
    if (!std::exchange(m_missing, true))
        fprintf(stderr, "Keymaster: %s: %s\n", m_path.c_str(), strerror(errno));
    m_fd.reset();
    return false;
}

KmError SocketKeymaster::call(Command command, std::initializer_list<View> parts, Secret &result)
{
    const auto number = uint32_t(command);
    size_t size = sizeof number;
    for (const View part : parts)
        size += part.size();
    Secret request(size);
    memcpy(request.data(), &number, sizeof number);
    size_t at = sizeof number;
    for (const View part : parts) {
        if (!part.empty())
            memcpy(request.data() + at, part.data(), part.size());
        at += part.size();
    }

    // the program may have ended since the last time, which shows only now
    if (m_fd) {
        pollfd idle{m_fd.get(), POLLIN, 0};
        if (poll(&idle, 1, 0) != 0)
            m_fd.reset();
    }
    if (!m_fd && !connect())
        return KmError::NoAnswer;
    int32_t code = 0;
    Secret answer(MaxAnswer);
    pollfd ready{m_fd.get(), POLLIN, 0};
    const bool sent = send(m_fd.get(), request.data(), request.size(), MSG_NOSIGNAL) == ssize_t(request.size());
    const ssize_t got = sent && poll(&ready, 1, AnswerMs) > 0 ? recv(m_fd.get(), answer.data(), answer.size(), MSG_TRUNC) : -1;
    if (got < ssize_t(sizeof code) || size_t(got) > answer.size()) {
        fprintf(stderr, "Keymaster does not answer\n");
        m_fd.reset(); // whatever comes now would belong to the wrong question
        return KmError::NoAnswer;
    }
    memcpy(&code, answer.data(), sizeof code);
    if (code != 0) {
        fprintf(stderr, "Keymaster request %u: %d\n", number, code);
        return KmError(code);
    }
    result = Secret(View(answer.data() + sizeof code, size_t(got) - sizeof code));
    return KmError::Ok;
}

bool SocketKeymaster::hardware()
{
    Secret nothing;
    return call(Command::Hardware, {}, nothing) == KmError::Ok;
}

KmError SocketKeymaster::importKey(const Import &import, Bytes &keyBlob)
{
    const auto type = uint32_t(import.authType);
    Secret result;
    const KmError error = call(Command::ImportKey, {raw(type), raw(import.secureUserId), import.key}, result);
    if (error != KmError::Ok)
        return error;
    keyBlob.assign(result.data(), result.data() + result.size());
    return keyBlob.empty() ? KmError::NoAnswer : KmError::Ok;
}

KmError SocketKeymaster::upgradeKey(View keyBlob, Bytes &upgraded)
{
    Secret result;
    const KmError error = call(Command::UpgradeKey, {keyBlob}, result);
    if (error != KmError::Ok)
        return error;
    upgraded.assign(result.data(), result.data() + result.size());
    return upgraded.empty() ? KmError::NoAnswer : KmError::Ok;
}

KmError SocketKeymaster::beginDecrypt(View keyBlob, View nonce, uint64_t &operationHandle)
{
    if (nonce.size() != NonceSize)
        return KmError::InvalidKeyBlob; // it is stored beside the blob: damaged as well
    Secret result;
    const KmError error = call(Command::Begin, {nonce, keyBlob}, result);
    if (error != KmError::Ok)
        return error;
    if (result.size() != sizeof operationHandle)
        return KmError::NoAnswer;
    memcpy(&operationHandle, result.data(), sizeof operationHandle);
    return operationHandle ? KmError::Ok : KmError::NoAnswer; // 0 is none for the backend
}

KmError SocketKeymaster::finish(uint64_t operationHandle, View ciphertext, View authToken, Secret &plain)
{
    if (authToken.size() != TokenSize) {
        abort(operationHandle); // it ends the operation in any case
        return KmError::KeyUserNotAuthenticated;
    }
    return call(Command::Finish, {raw(operationHandle), authToken, ciphertext}, plain);
}

void SocketKeymaster::abort(uint64_t operationHandle)
{
    Secret nothing;
    if (m_fd) // without the connection it has ended already
        call(Command::Abort, {raw(operationHandle)}, nothing);
}
}
