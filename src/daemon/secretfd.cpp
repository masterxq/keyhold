// SPDX-License-Identifier: GPL-3.0-or-later
#include "secretfd.h"

#include <QPointer>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>

namespace keyhold
{
namespace
{
constexpr size_t MaxSecret = 1024;
constexpr int TimeoutMs = 5000;
}

SecretReader::SecretReader(QObject *owner, Done done)
    : QObject(owner)
    , m_done(std::move(done))
    , m_buffer(MaxSecret + 1)
{
}

void SecretReader::read(int fd, QObject *owner, Done done)
{
    auto *reader = new SecretReader(owner, std::move(done));
    reader->m_fd.reset(fcntl(fd, F_DUPFD_CLOEXEC, 3));
    struct stat info;
    if (!reader->m_fd || fstat(reader->m_fd.get(), &info) != 0) {
        QTimer::singleShot(0, reader, [reader] {
            reader->finish(false);
        });
        return;
    }
    if (S_ISREG(info.st_mode)) {
        // a memfd only: reading any other file could wait for whoever serves its file system
        const bool memfd = fcntl(reader->m_fd.get(), F_GET_SEALS) >= 0;
        const ssize_t size = memfd ? pread(reader->m_fd.get(), reader->m_buffer.data(), reader->m_buffer.size(), 0) : -1;
        reader->m_size = size > 0 ? size_t(size) : 0;
        QTimer::singleShot(0, reader, [reader, size] {
            reader->finish(size >= 0);
        });
        return;
    }
    reader->m_socket = S_ISSOCK(info.st_mode);
    const int flags = fcntl(reader->m_fd.get(), F_GETFL);
    if ((!S_ISFIFO(info.st_mode) && !reader->m_socket) || flags < 0
        || (!reader->m_socket && fcntl(reader->m_fd.get(), F_SETFL, flags | O_NONBLOCK) != 0)) {
        QTimer::singleShot(0, reader, [reader] {
            reader->finish(false);
        });
        return;
    }
    reader->m_notifier = new QSocketNotifier(reader->m_fd.get(), QSocketNotifier::Read, reader);
    QObject::connect(reader->m_notifier, &QSocketNotifier::activated, reader, &SecretReader::more);
    QTimer::singleShot(TimeoutMs, reader, [reader] {
        reader->finish(false);
    });
}

void SecretReader::more()
{
    uint8_t *to = m_buffer.data() + m_size;
    const size_t room = m_buffer.size() - m_size;
    const ssize_t size = m_socket ? recv(m_fd.get(), to, room, MSG_DONTWAIT) : ::read(m_fd.get(), to, room);
    if (size < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    if (size <= 0) {
        finish(size == 0);
        return;
    }
    m_size += size_t(size);
    if (m_size > MaxSecret)
        finish(false);
}

void SecretReader::finish(bool good)
{
    if (!m_done)
        return;
    delete m_notifier;
    m_notifier = nullptr;
    const Done done = std::exchange(m_done, nullptr);
    deleteLater();
    if (good && m_size > 0 && m_size <= MaxSecret) {
        m_buffer.shrink(m_size);
        done(std::move(m_buffer));
    } else {
        done({});
    }
}

Fd secretPipe(View secret)
{
    int fds[2];
    if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) != 0)
        return {};
    Fd out(fds[0]);
    const Fd in(fds[1]);
    if (write(in.get(), secret.data(), secret.size()) != ssize_t(secret.size()))
        return {};
    // whoever gets it should be able to simply read
    fcntl(out.get(), F_SETFL, 0);
    return out;
}

Fd secretMemfd(View secret)
{
    Fd fd(memfd_create("keyhold", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL));
    if (!fd || write(fd.get(), secret.data(), secret.size()) != ssize_t(secret.size())
        || fcntl(fd.get(), F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL) != 0)
        return {};
    return fd;
}
}
