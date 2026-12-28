// SPDX-License-Identifier: GPL-3.0-or-later
#include "service.h"

#include <fcntl.h>
#include <unistd.h>

#include <cstring>

namespace keyhold::service
{
QDBusMessage call(QLatin1StringView interface, const QString &method, const QList<QVariant> &arguments)
{
    auto message = QDBusMessage::createMethodCall(Name, Path, interface, method);
    message.setArguments(arguments);
    return message;
}

QDBusUnixFileDescriptor give(const QString &secret)
{
    int ends[2];
    if (pipe2(ends, O_CLOEXEC | O_NONBLOCK) != 0)
        return {};
    // a pipe takes at least 4096 bytes at once; longer texts are no PIN and no code
    QByteArray text = secret.toUtf8();
    const bool written = write(ends[1], text.constData(), size_t(text.size())) == text.size();
    explicit_bzero(text.data(), size_t(text.size()));
    close(ends[1]);
    QDBusUnixFileDescriptor result;
    if (written) {
        fcntl(ends[0], F_SETFL, fcntl(ends[0], F_GETFL) & ~O_NONBLOCK);
        result.setFileDescriptor(ends[0]);
    }
    close(ends[0]);
    return result;
}

QString take(const QDBusUnixFileDescriptor &descriptor)
{
    char block[256];
    ssize_t size = 0;
    while (size < ssize_t(sizeof block)) {
        const ssize_t n = read(descriptor.fileDescriptor(), block + size, sizeof block - size_t(size));
        if (n <= 0)
            break;
        size += n;
    }
    const QString text = QString::fromUtf8(block, size);
    explicit_bzero(block, sizeof block);
    return text;
}

QString errorName(const QDBusMessage &reply)
{
    return reply.errorName().section(QLatin1Char('.'), -1);
}
}
