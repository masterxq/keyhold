// SPDX-License-Identifier: GPL-3.0-or-later
#include "lockstate.h"
#include "service.h"

#include <QDBusArgument>
#include <QDBusPendingCallWatcher>
#include <QFile>

#include <ctime>
#include <unistd.h>

using namespace Qt::StringLiterals;
using namespace keyhold;

namespace
{
constexpr QLatin1StringView Interface("io.github.masterxq.Keyhold1.LockScreen");

// Goes on while the phone sleeps, as the waiting time does
qint64 now()
{
    timespec time{};
    clock_gettime(CLOCK_BOOTTIME, &time);
    return qint64(time.tv_sec) * 1000 + time.tv_nsec / 1000000;
}
}

LockState::LockState(QObject *parent)
    : QObject(parent)
    , m_watcher(service::Name, QDBusConnection::systemBus(), QDBusServiceWatcher::WatchForOwnerChange)
{
    m_second.setInterval(250);
    connect(&m_second, &QTimer::timeout, this, &LockState::count);
    connect(&m_watcher, &QDBusServiceWatcher::serviceOwnerChanged, this, &LockState::refresh);
    QDBusConnection::systemBus().connect(service::Name, service::Path, Interface, u"StateChanged"_s, this, SLOT(refresh()));
    refresh();
}

bool LockState::setUp() const
{
    return m_setUp;
}

int LockState::lockedOut() const
{
    return m_lockedOut;
}

bool LockState::codeNeeded() const
{
    return m_codeNeeded;
}

bool LockState::answering() const
{
    return m_answering;
}

void LockState::refresh()
{
    m_setUp = QFile::exists(u"/var/lib/keyhold/accounts/%1"_s.arg(getuid()));
    auto message = service::call(Interface, u"GetState"_s);
    auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(message, 5000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher] {
        watcher->deleteLater();
        const QDBusMessage reply = watcher->reply();
        m_answering = reply.type() == QDBusMessage::ReplyMessage;
        const QVariantMap state = m_answering ? qdbus_cast<QVariantMap>(reply.arguments().value(0)) : QVariantMap();
        m_codeNeeded = state.value(u"code-needed"_s).toBool();
        m_until = now() + state.value(u"locked-out"_s).toLongLong() * 1000;
        count();
        Q_EMIT changed();
    });
}

void LockState::count()
{
    const int left = int(std::max<qint64>(0, (m_until - now() + 999) / 1000));
    if (left == 0)
        m_second.stop();
    else if (!m_second.isActive())
        m_second.start();
    if (left != m_lockedOut) {
        m_lockedOut = left;
        Q_EMIT changed();
    }
}
