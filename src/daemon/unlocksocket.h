// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "channel.h"

#include <QDeadlineTimer>
#include <QObject>
#include <QSocketNotifier>
#include <QTimer>

#include <deque>
#include <functional>
#include <map>

namespace keyhold
{
/// Takes the PINs pam_keyhold hands over, from anyone about himself and from root about anyone, and passes them on one
/// at a time.
///
/// Nobody gets to guess here faster than at the login: a wrong PIN is followed by a pause. So that a program sending
/// wrong ones all the time does not hold up the real one, the lock screens have a line of their own, with pauses of
/// its own, and it comes first. Only root waits for nothing.
class UnlockSocket : public QObject
{
    Q_OBJECT
public:
    /// The attempt: check the PIN of the user and call back with whether it was wrong.
    struct Pins {
        Secret pin;
        std::optional<Secret> before; ///< of a PIN that was just changed
    };
    using Attempt = std::function<void(uint32_t uid, Pins pins, std::function<void(bool wrong)> done)>;
    using IsLockScreen = std::function<bool(const Peer &peer, int fd)>;

    UnlockSocket(Fd listener, IsLockScreen isLockScreen, Attempt attempt, QObject *parent = nullptr);

    static constexpr int PauseMs = 2000;
    static constexpr size_t MaxWaiting = 32; ///< per line and user
    static constexpr int MaxConnections = 64;

private:
    enum Line { Root, LockScreen, Others };
    struct Waiting {
        std::deque<Pins> pins;
        QDeadlineTimer pause{0};
    };

    void accept();
    void receive(int fd, Peer peer, Line line);
    void next();

    Fd m_listener;
    IsLockScreen m_isLockScreen;
    Attempt m_attempt;
    std::map<std::pair<Line, uint32_t>, Waiting> m_waiting;
    QTimer m_retry;
    bool m_busy = false;
    int m_connections = 0;
};
}
