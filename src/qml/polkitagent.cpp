// SPDX-License-Identifier: GPL-3.0-or-later
#include "polkitagent.h"
#include "polkithelper.h"
#include "service.h"

#include <QDBusArgument>
#include <QDBusConnectionInterface>
#include <QDBusMetaType>
#include <QDBusPendingCallWatcher>
#include <QFile>

#include <systemd/sd-login.h>

#include <unistd.h>

using namespace Qt::StringLiterals;
using namespace keyhold;

namespace
{
const QString Polkit = u"org.freedesktop.PolicyKit1"_s;
const QString Object_ = u"/io/github/masterxq/Keyhold1/PolkitAgent"_s;
const QString PinSocket = u"/run/polkit/agent-helper.socket"_s;
const QString FingerSocket = u"/run/keyhold/finger.sock"_s;
const QString Cancelled = u"org.freedesktop.PolicyKit1.Error.Cancelled"_s;

// A finger that was put on the phone by somebody else must not let in the next one.
bool pinOnly(const QString &action)
{
    return action == u"net.reactivated.fprint.device.enroll";
}

QString session()
{
    char *id = nullptr;
    // the shell belongs to the user manager and not to a session, so it is the one with the display
    if (sd_pid_get_session(0, &id) < 0 && sd_uid_get_display(getuid(), &id) < 0)
        return {};
    const QString result = QString::fromUtf8(id);
    free(id);
    return result;
}

struct Subject {
    QString kind;
    QVariantMap details;
};
QDBusArgument &operator<<(QDBusArgument &argument, const Subject &subject)
{
    argument.beginStructure();
    argument << subject.kind << subject.details;
    argument.endStructure();
    return argument;
}
const QDBusArgument &operator>>(const QDBusArgument &argument, Subject &subject)
{
    argument.beginStructure();
    argument >> subject.kind >> subject.details;
    argument.endStructure();
    return argument;
}
}
Q_DECLARE_METATYPE(Subject)

PolkitAgent::PolkitAgent(QObject *parent)
    : Question(parent)
    , m_watcher(Polkit, QDBusConnection::systemBus(), QDBusServiceWatcher::WatchForOwnerChange)
{
    m_fingerReady.setSingleShot(true);
    m_fingerReady.setInterval(100);
    connect(&m_fingerReady, &QTimer::timeout, this, [this] {
        show(true);
    });
    m_fingerLimit.setSingleShot(true);
    m_fingerLimit.setInterval(700);
    connect(&m_fingerLimit, &QTimer::timeout, this, [this] {
        show(false);
    });
    if (!qEnvironmentVariable("PLASMA_PLATFORM").split(u':').contains(u"phone"))
        return;
    m_retry.setSingleShot(true);
    m_retry.setInterval(3000);
    connect(&m_retry, &QTimer::timeout, this, &PolkitAgent::enlist);
    qDBusRegisterMetaType<Subject>();
    connect(&m_watcher, &QDBusServiceWatcher::serviceUnregistered, this, [this] {
        // nobody waits for the answers any more
        m_queue.clear();
        end(false);
    });
    connect(&m_watcher, &QDBusServiceWatcher::serviceRegistered, this, [this] {
        m_retries = 0;
        enlist();
    });
    if (QDBusConnection::systemBus().registerVirtualObject(Object_, new Object(this)))
        enlist();
    else
        qWarning("keyhold: this process asks for polkit already");
}

PolkitAgent::~PolkitAgent()
{
    while (!m_queue.isEmpty())
        end(false);
}

void PolkitAgent::enlist()
{
    auto call = QDBusMessage::createMethodCall(Polkit, u"/org/freedesktop/PolicyKit1/Authority"_s, u"org.freedesktop.PolicyKit1.Authority"_s,
                                               u"RegisterAuthenticationAgent"_s);
    call << QVariant::fromValue(Subject{u"unix-session"_s, {{u"session-id"_s, session()}}}) << qEnvironmentVariable("LANG", u"C"_s) << Object_;
    auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(call), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher] {
        watcher->deleteLater();
        const QDBusMessage reply = watcher->reply();
        if (reply.type() == QDBusMessage::ReplyMessage)
            return;
        if (++m_retries < 20) {
            m_retry.start(); // the session may not be known yet, or the agent before this one not gone
        } else {
            qWarning("keyhold: cannot ask for polkit: %s", qPrintable(reply.errorMessage()));
        }
    });
}

bool PolkitAgent::handle(const QDBusMessage &message)
{
    if (message.interface() != u"org.freedesktop.PolicyKit1.AuthenticationAgent"
        || QDBusConnection::systemBus().interface()->serviceOwner(Polkit).value() != message.service())
        return false;
    if (message.member() == u"BeginAuthentication" && message.signature() == u"sssa{ss}sa(sa{sv})") {
        message.setDelayedReply(true);
        m_queue.append(message);
        if (m_queue.size() == 1)
            next();
        return true;
    }
    if (message.member() == u"CancelAuthentication" && message.signature() == u"s") {
        const QString cookie = message.arguments().at(0).toString();
        QDBusConnection::systemBus().send(message.createReply());
        for (qsizetype i = 0; i < m_queue.size(); ++i) {
            if (m_queue[i].arguments().at(4).toString() != cookie)
                continue;
            if (i == 0) {
                end(false);
            } else {
                QDBusConnection::systemBus().send(m_queue.takeAt(i).createErrorReply(Cancelled, u"Cancelled"_s));
            }
            break;
        }
        return true;
    }
    return false;
}

void PolkitAgent::next()
{
    if (m_queue.isEmpty())
        return;
    const QList<QVariant> arguments = m_queue.first().arguments();
    const QString action = arguments.at(0).toString();
    const auto more = qdbus_cast<QMap<QString, QString>>(arguments.at(3));
    m_cookie = arguments.at(4).toString();

    bool mine = false;
    for (const Subject &identity : qdbus_cast<QList<Subject>>(arguments.at(5)))
        mine |= identity.kind == u"unix-user" && identity.details.value(u"uid"_s).toUInt() == getuid();
    if (m_locked || !mine) {
        qWarning("keyhold: %s refused, %s", qPrintable(action), m_locked ? "the screen is locked" : "it needs another user");
        QMetaObject::invokeMethod(this, [this, cookie = m_cookie] {
            if (cookie == m_cookie)
                end(false);
        }, Qt::QueuedConnection);
        return;
    }

    const int pid = more.value(u"polkit.subject-pid"_s).toInt();
    m_details = {
        {u"action"_s, action},
        {u"message"_s, arguments.at(1).toString()},
        {u"pid"_s, pid},
        {u"program"_s, QFile::symLinkTarget(u"/proc/%1/exe"_s.arg(pid))},
        {u"command"_s, more.value(u"command_line"_s, more.value(u"program"_s))},
        {u"user"_s, more.value(u"user"_s)},
        {u"method"_s, u"pin"_s},
        {u"finger"_s, false},
        {u"pin-only"_s, pinOnly(action)},
    };
    m_fingerText.clear();
    Q_EMIT asked();

    // what the lock screen knows: whether the PIN can be checked at all
    auto *watcher = new QDBusPendingCallWatcher(
        QDBusConnection::systemBus().asyncCall(service::call("io.github.masterxq.Keyhold1.LockScreen"_L1, u"GetState"_s), 500), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, cookie = m_cookie] {
        watcher->deleteLater();
        if (cookie != m_cookie)
            return;
        const QVariantMap state = qdbus_cast<QVariantMap>(watcher->reply().arguments().value(0));
        if (state.value(u"code-needed"_s).toBool())
            m_details[u"method"_s] = u"code"_s;
        if (m_details[u"pin-only"_s].toBool()) {
            show(false);
        } else {
            m_fingerLimit.start();
            startFinger();
        }
    });
}

void PolkitAgent::describe(const QVariantMap &details)
{
    m_details.insert(details);
}

void PolkitAgent::startFinger()
{
    m_finger = new PolkitHelper(FingerSocket, m_cookie, this);
    connect(m_finger, &PolkitHelper::info, this, [this](const QString &text) {
        // "touch the sensor", or why it does not work: then the end follows at once
        m_fingerText = text;
        if (!m_active)
            m_fingerReady.start();
    });
    connect(m_finger, &PolkitHelper::problem, this, [this] {
        if (m_active)
            Q_EMIT state(u"finger-not-recognised"_s, 0);
    });
    connect(m_finger, &PolkitHelper::finished, this, [this](bool success) {
        m_finger->deleteLater();
        if (success) {
            end(true);
        } else if (!m_active) {
            show(false);
        } else if (m_details[u"finger"_s].toBool()) {
            m_details[u"finger"_s] = false;
            m_details[u"finger-text"_s] = m_fingerText;
            Q_EMIT detailsChanged();
            Q_EMIT state(u"finger-unavailable"_s, 0);
        }
    });
}

void PolkitAgent::show(bool finger)
{
    m_fingerReady.stop();
    m_fingerLimit.stop();
    if (m_active || m_queue.isEmpty())
        return;
    m_details[u"finger"_s] = finger;
    Q_EMIT detailsChanged();
    m_active = true;
    Q_EMIT activeChanged();
}

void PolkitAgent::submit(const QString &text)
{
    if (!m_active || m_pin || text.isEmpty())
        return;
    Q_EMIT state(u"checking"_s, 0);
    m_pin = new PolkitHelper(PinSocket, m_cookie, this);
    m_pin->setAnswer(text);
    connect(m_pin, &PolkitHelper::finished, this, [this](bool success, bool asked) {
        m_pin->deleteLater();
        m_pin.clear();
        if (success)
            end(true);
        else
            pinFailed(asked);
    });
}

void PolkitAgent::pinFailed(bool asked)
{
    if (!asked) {
        Q_EMIT state(u"failed"_s, 0);
        return;
    }
    auto *watcher = new QDBusPendingCallWatcher(
        QDBusConnection::systemBus().asyncCall(service::call("io.github.masterxq.Keyhold1.LockScreen"_L1, u"GetState"_s), 2000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, cookie = m_cookie] {
        watcher->deleteLater();
        if (cookie != m_cookie || !m_active)
            return;
        const QVariantMap now = qdbus_cast<QVariantMap>(watcher->reply().arguments().value(0));
        const int seconds = now.value(u"locked-out"_s).toInt();
        if (now.value(u"code-needed"_s).toBool() && m_details[u"method"_s] != u"code"_s) {
            m_details[u"method"_s] = u"code"_s;
            Q_EMIT detailsChanged();
            Q_EMIT state(u"waiting"_s, 0);
        } else if (seconds > 0) {
            Q_EMIT state(u"locked-out"_s, seconds);
        } else {
            Q_EMIT state(u"pin-wrong"_s, 0);
        }
    });
}

void PolkitAgent::setLocked(bool locked)
{
    if (locked == m_locked)
        return;
    m_locked = locked;
    Q_EMIT lockedChanged();
    if (locked && !m_queue.isEmpty())
        end(false); // the others follow, one after the other
}

void PolkitAgent::cancel()
{
    if (m_active)
        end(false);
}

// polkit knows from its helper whether it was the user; the reply only says that the question is over.
void PolkitAgent::end(bool success)
{
    m_fingerReady.stop();
    m_fingerLimit.stop();
    for (PolkitHelper *helper : {m_finger.data(), m_pin.data()}) {
        if (helper) {
            helper->disconnect(this);
            helper->deleteLater();
        }
    }
    m_finger.clear();
    m_pin.clear();
    m_cookie.clear();
    if (!m_queue.isEmpty()) {
        const QDBusMessage question = m_queue.takeFirst();
        QDBusConnection::systemBus().send(success ? question.createReply() : question.createErrorReply(Cancelled, u"Cancelled"_s));
    }
    if (std::exchange(m_active, false))
        Q_EMIT activeChanged();
    // the window of this one closes first
    if (!m_queue.isEmpty())
        QTimer::singleShot(400, this, [this] {
            if (m_cookie.isEmpty())
                next();
        });
}
