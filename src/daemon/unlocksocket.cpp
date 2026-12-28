// SPDX-License-Identifier: GPL-3.0-or-later
#include "unlocksocket.h"

#include <sys/socket.h>

namespace keyhold
{
using wire::Message;
using wire::Tag;

UnlockSocket::UnlockSocket(Fd listener, IsLockScreen isLockScreen, Attempt attempt, QObject *parent)
    : QObject(parent)
    , m_listener(std::move(listener))
    , m_isLockScreen(std::move(isLockScreen))
    , m_attempt(std::move(attempt))
{
    auto *notifier = new QSocketNotifier(m_listener.get(), QSocketNotifier::Read, this);
    connect(notifier, &QSocketNotifier::activated, this, &UnlockSocket::accept);
    m_retry.setSingleShot(true);
    connect(&m_retry, &QTimer::timeout, this, &UnlockSocket::next);
}

void UnlockSocket::accept()
{
    Fd fd(accept4(m_listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
    if (!fd || m_connections >= MaxConnections)
        return;
    const Peer peer = peerOf(fd.get());
    const Line line = peer.uid == 0 ? Root : m_isLockScreen(peer, fd.get()) ? LockScreen : Others;

    ++m_connections;
    auto *notifier = new QSocketNotifier(fd.get(), QSocketNotifier::Read, this);
    auto *limit = new QTimer(notifier);
    const auto end = [this, notifier, raw = fd.release()] {
        notifier->setEnabled(false);
        notifier->deleteLater();
        Fd(raw).reset();
        --m_connections;
    };
    connect(limit, &QTimer::timeout, this, [end, limit] {
        limit->stop();
        end();
    });
    limit->start(5000);
    connect(notifier, &QSocketNotifier::activated, this, [this, end, limit, notifier, peer, line] {
        limit->stop();
        receive(int(notifier->socket()), peer, line);
        end();
    });
}

void UnlockSocket::receive(int fd, Peer peer, Line line)
{
    Secret data(2048);
    const ssize_t size = recv(fd, data.data(), data.size(), MSG_DONTWAIT | MSG_TRUNC);
    if (size <= 0 || size_t(size) > data.size())
        return;
    const auto message = Message::parse(View(data).first(size_t(size)));
    const auto uid = message ? message->number(Tag::User) : std::nullopt;
    if (!uid || (!message->is(wire::Type::Unlock) && !message->is(wire::Type::PinChanged)) || message->get(Tag::Pin).empty() || (peer.uid != 0 && peer.uid != *uid))
        return;
    Waiting &waiting = m_waiting[{line, *uid}];
    if (waiting.pins.size() >= MaxWaiting) {
        if (line == Others)
            return;
        // the newest one is the one that was just typed
        waiting.pins.pop_front();
    }
    Pins pins{Secret(message->get(Tag::Pin)), {}};
    if (const Secret *before = message->find(Tag::OldPin))
        pins.before = before->clone();
    waiting.pins.push_back(std::move(pins));
    next();
}

void UnlockSocket::next()
{
    if (m_busy)
        return;
    qint64 soonest = -1;
    for (auto it = m_waiting.begin(); it != m_waiting.end();) {
        auto &[key, waiting] = *it;
        const auto [line, uid] = key;
        const bool ready = waiting.pause.hasExpired();
        if (waiting.pins.empty()) {
            it = ready ? m_waiting.erase(it) : std::next(it);
            continue;
        }
        if (!ready) {
            const qint64 left = waiting.pause.remainingTime();
            soonest = soonest < 0 ? left : std::min(soonest, left);
            ++it;
            continue;
        }
        m_busy = true;
        Pins pins = std::move(waiting.pins.front());
        waiting.pins.pop_front();
        m_attempt(uid, std::move(pins), [this, line = line, uid = uid](bool wrong) {
            m_busy = false;
            if (wrong && line != Root)
                m_waiting[{line, uid}].pause.setRemainingTime(PauseMs);
            next();
        });
        return;
    }
    if (soonest >= 0)
        m_retry.start(int(soonest) + 1);
}
}
