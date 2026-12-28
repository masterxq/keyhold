// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "channel.h"

#include <QObject>
#include <QSocketNotifier>
#include <QTimer>

#include <functional>
#include <memory>

namespace keyhold
{
/// Reads a secret from a descriptor someone handed over (pipe, socket or memfd) up to its end, without ever blocking.
/// Deletes itself after calling done, once; empty: nothing usable, too much, or too slow.
class SecretReader : public QObject
{
    Q_OBJECT
public:
    using Done = std::function<void(std::optional<Secret>)>;
    /// The descriptor is duplicated.
    static void read(int fd, QObject *owner, Done done);

private:
    SecretReader(QObject *owner, Done done);
    void more();
    void finish(bool good);

    Done m_done;
    Fd m_fd;
    Secret m_buffer;
    size_t m_size = 0;
    bool m_socket = false;
    QSocketNotifier *m_notifier = nullptr;
};

/// A pipe that holds the secret and then its end.
Fd secretPipe(View secret);
/// A sealed memfd, to be kept by systemd.
Fd secretMemfd(View secret);
}
