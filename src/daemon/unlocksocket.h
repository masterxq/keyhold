// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "channel.h"

#include <QObject>
#include <QPointer>
#include <QSocketNotifier>
#include <QTimer>

#include <functional>

namespace keyhold
{
/// Takes the requests of pam_keyhold: from root about anyone, from a lock screen about its user, from nobody else. So no
/// other program gets to try PINs here, or to use up the tries. "Working" goes back at once, as the check may take a
/// while and the login wants to know whether anyone is there; then the result.
class UnlockSocket : public QObject
{
    Q_OBJECT
public:
    struct Reply {
        wire::Status status = wire::Status::Unavailable;
        uint32_t seconds = 0;
    };
    using Handler = std::function<void(uint32_t uid, wire::Message request, std::function<void(Reply)> reply)>;
    using IsLockScreen = std::function<bool(const Peer &peer)>;

    UnlockSocket(Fd listener, IsLockScreen isLockScreen, Handler handler, QObject *parent = nullptr);

    static constexpr int MaxConnections = 64;

private:
    class Connection;
    void accept();

    Fd m_listener;
    IsLockScreen m_isLockScreen;
    Handler m_handler;
    int m_connections = 0;
};
}
