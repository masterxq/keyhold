// SPDX-License-Identifier: GPL-3.0-or-later
#include "agent.h"
#include "service.h"

#include <QDBusObjectPath>
#include <QDBusPendingCall>

using namespace Qt::StringLiterals;
using namespace keyhold;

namespace
{
constexpr QLatin1StringView Interface("io.github.masterxq.Keyhold1.Agents");
const QString Object = u"/io/github/masterxq/Keyhold1/Agent"_s;
}

Agent::Agent(QObject *parent)
    : QObject(parent)
    , m_watcher(service::Name, QDBusConnection::systemBus(), QDBusServiceWatcher::WatchForOwnerChange)
{
    // Window and request of an application that was just opened reach us on two ways,
    // so wait for it. In several steps: when the shell is busy, what the compositor sent meanwhile is read between them
    m_patience.setInterval(300);
    connect(&m_patience, &QTimer::timeout, this, [this] {
        look(--m_patienceLeft <= 0);
    });
    connect(&m_watcher, &QDBusServiceWatcher::serviceUnregistered, this, [this] {
        End(m_prompt, u"failed"_s);
    });
    connect(&m_watcher, &QDBusServiceWatcher::serviceRegistered, this, &Agent::enlist);
    if (QDBusConnection::systemBus().registerObject(Object, this, QDBusConnection::ExportScriptableSlots))
        enlist();
    else
        qWarning("keyhold: this process has a prompt agent already");
}

Agent::~Agent()
{
    if (m_active)
        cancel();
}

void Agent::enlist()
{
    QDBusConnection::systemBus().asyncCall(service::call(Interface, u"RegisterAgent"_s, {QVariant::fromValue(QDBusObjectPath(Object))}));
}

void Agent::setActivePid(int pid)
{
    if (pid == m_activePid)
        return;
    m_activePid = pid;
    Q_EMIT activePidChanged();
    if (m_patience.isActive())
        decide(false);
}

bool Agent::active() const
{
    return m_active;
}

QVariantMap Agent::details() const
{
    return m_details;
}

bool Agent::Begin(const QString &prompt, const QVariantMap &details)
{
    m_prompt = prompt;
    m_details = details;
    m_waiting = message();
    setDelayedReply(true);
    m_patienceLeft = 3;
    m_patience.start();
    look(false);
    return false; // not sent
}

void Agent::look(bool last)
{
    Q_EMIT looking();
    if (m_patience.isActive())
        decide(last);
}

void Agent::decide(bool last)
{
    const bool shown = m_activePid != 0 && m_activePid == m_details.value(u"pid"_s).toInt();
    if (!shown && !last)
        return;
    m_patience.stop();
    if (shown) {
        Q_EMIT detailsChanged();
        m_active = true;
        Q_EMIT activeChanged();
    }
    QDBusConnection::systemBus().send(m_waiting.createReply(shown));
}

void Agent::Update(const QString &prompt, const QString &name, const QVariantMap &details)
{
    if (prompt != m_prompt || !m_active)
        return;
    if (name == u"finger-unavailable") {
        m_details[u"finger"_s] = false;
        m_details[u"finger-hint"_s] = details.value(u"finger-hint"_s);
        Q_EMIT detailsChanged();
    }
    Q_EMIT state(name, details.value(u"seconds"_s).toInt());
}

void Agent::End(const QString &prompt, const QString &)
{
    if (prompt != m_prompt)
        return;
    if (m_patience.isActive()) {
        m_patience.stop();
        QDBusConnection::systemBus().send(m_waiting.createReply(false));
    }
    m_prompt.clear();
    if (std::exchange(m_active, false))
        Q_EMIT activeChanged();
}

void Agent::submit(const QString &text)
{
    if (m_active)
        QDBusConnection::systemBus().asyncCall(service::call(Interface, u"SubmitPin"_s, {m_prompt, QVariant::fromValue(service::give(text))}));
}

void Agent::cancel()
{
    if (!m_active)
        return;
    QDBusConnection::systemBus().asyncCall(service::call(Interface, u"CancelPrompt"_s, {m_prompt}));
    End(m_prompt, u"cancelled"_s); // at once, whatever the service is busy with
}
