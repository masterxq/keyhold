// SPDX-License-Identifier: GPL-3.0-or-later
#include "settings.h"
#include "service.h"

#include <QDBusArgument>
#include <QDBusPendingCallWatcher>
#include <QFile>
#include <QJSEngine>
#include <QQmlEngine>
#include <QSettings>
#include <QStandardPaths>

using namespace Qt::StringLiterals;
using namespace keyhold;

namespace
{
constexpr QLatin1StringView Interface("io.github.masterxq.Keyhold1.Settings");

// Name and icon as the menu shows them, from the desktop entry the keys are bound to
QVariantMap application(const QString &id)
{
    QVariantMap result{{u"id"_s, id}, {u"name"_s, id}, {u"icon"_s, u"application-x-executable"_s}};
    const QString path = QStandardPaths::locate(QStandardPaths::ApplicationsLocation, id + u".desktop"_s);
    QFile file(path);
    if (path.isEmpty() || !file.open(QIODevice::ReadOnly))
        return result;
    const QString language = QLocale().name();
    const QStringList names{u"Name[%1]"_s.arg(language), u"Name[%1]"_s.arg(language.section(u'_', 0, 0)), u"Name"_s};
    qsizetype best = names.size();
    bool inside = false;
    while (!file.atEnd()) {
        const QString line = QString::fromUtf8(file.readLine()).trimmed();
        if (line.startsWith(u'['))
            inside = line == u"[Desktop Entry]";
        const QString key = line.section(u'=', 0, 0).trimmed();
        const QString value = line.section(u'=', 1).trimmed();
        if (!inside || value.isEmpty())
            continue;
        if (key == u"Icon")
            result[u"icon"_s] = value;
        if (const qsizetype rank = names.indexOf(key); rank >= 0 && rank < best) {
            best = rank;
            result[u"name"_s] = value;
        }
    }
    return result;
}
}

Settings::Settings(QObject *parent)
    : QObject(parent)
    , m_watcher(service::Name, QDBusConnection::systemBus(), QDBusServiceWatcher::WatchForOwnerChange)
{
    connect(&m_watcher, &QDBusServiceWatcher::serviceUnregistered, this, [this] {
        m_away = true;
        setStatus({});
    });
    connect(&m_watcher, &QDBusServiceWatcher::serviceRegistered, this, &Settings::refresh);
    QDBusConnection::systemBus().connect(service::Name, service::Path, Interface, u"StatusChanged"_s, this, SLOT(refresh()));
    refresh();
}

bool Settings::ready() const
{
    return !m_status.isEmpty();
}

QVariantMap Settings::status() const
{
    return m_status;
}

QVariantList Settings::lostApplications() const
{
    return m_lost;
}

bool Settings::busy() const
{
    return m_running > 0;
}

void Settings::refresh()
{
    auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(service::call(Interface, u"GetStatus"_s)), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher] {
        watcher->deleteLater();
        const QDBusMessage reply = watcher->reply();
        if (reply.type() != QDBusMessage::ReplyMessage) {
            setStatus({});
            return;
        }
        setStatus(qdbus_cast<QVariantMap>(reply.arguments().value(0)));
        if (std::exchange(m_away, false))
            Q_EMIT returned();
    });
}

void Settings::setStatus(const QVariantMap &status)
{
    m_status = status;
    m_lost.clear();
    const auto lost = m_status.take(u"lost-keys"_s).value<QDBusArgument>();
    if (lost.currentType() == QDBusArgument::ArrayType) {
        lost.beginArray();
        while (!lost.atEnd()) {
            QString id;
            QString key;
            lost.beginStructure();
            lost >> id >> key;
            lost.endStructure();
            const auto known = std::find_if(m_lost.begin(), m_lost.end(), [&](const QVariant &entry) {
                return entry.toMap().value(u"id"_s) == id;
            });
            if (known == m_lost.end())
                m_lost.append(application(id));
        }
        lost.endArray();
    }
    Q_EMIT statusChanged();
}

void Settings::send(const QString &method, const QList<QVariant> &arguments, const QJSValue &then)
{
    ++m_running;
    Q_EMIT busyChanged();
    const QDBusMessage message = service::call(Interface, method, arguments);
    // the recovery code is slow on purpose
    auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(message, 120000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, then] {
        watcher->deleteLater();
        --m_running;
        Q_EMIT busyChanged();
        const QDBusMessage reply = watcher->reply();
        QJSEngine *engine = qjsEngine(this);
        if (!engine || !then.isCallable())
            return;
        QJSValue result = engine->newObject();
        const bool good = reply.type() == QDBusMessage::ReplyMessage;
        result.setProperty(u"error"_s, good ? QString() : service::errorName(reply));
        result.setProperty(u"message"_s, good ? QString() : reply.errorMessage());
        QVariant value = reply.arguments().value(0);
        if (value.canConvert<QDBusUnixFileDescriptor>())
            value = service::take(value.value<QDBusUnixFileDescriptor>());
        else if (value.canConvert<QDBusArgument>())
            value = qdbus_cast<QVariantMap>(value);
        result.setProperty(u"value"_s, good ? engine->toScriptValue(value) : QJSValue());
        const QJSValue outcome = then.call({result});
        if (outcome.isError())
            qWarning("keyhold: %s", qPrintable(outcome.toString()));
    });
}

void Settings::beginRecovery(const QString &pin, const QJSValue &then)
{
    send(u"BeginRecovery"_s, {QVariant::fromValue(service::give(pin))}, then);
}

void Settings::beginPreparedSetup(const QJSValue &then)
{
    send(u"BeginPreparedSetup"_s, {}, then);
}

void Settings::beginWithoutChip(const QString &pin, const QJSValue &then)
{
    send(u"BeginWithoutChip"_s, {QVariant::fromValue(service::give(pin))}, then);
}

void Settings::leaveChip(const QString &code, const QString &pin, const QJSValue &then)
{
    send(u"LeaveChip"_s, {QVariant::fromValue(service::give(code)), QVariant::fromValue(service::give(pin))}, then);
}

void Settings::returnToChip(const QString &pin, const QJSValue &then)
{
    send(u"ReturnToChip"_s, {QVariant::fromValue(service::give(pin))}, then);
}

void Settings::tryBackend(const QJSValue &then)
{
    send(u"TryBackend"_s, {}, then);
}

void Settings::confirmRecovery(const QString &code, const QJSValue &then)
{
    send(u"ConfirmRecovery"_s, {QVariant::fromValue(service::give(code))}, then);
}

void Settings::cancelRecovery(const QString &code)
{
    send(u"CancelRecovery"_s, {QVariant::fromValue(service::give(code))}, {});
}

void Settings::checkCode(const QString &code, const QJSValue &then)
{
    send(u"CheckCode"_s, {QVariant::fromValue(service::give(code))}, then);
}

void Settings::changePin(const QString &old, const QString &pin, const QJSValue &then)
{
    send(u"ChangePin"_s, {QVariant::fromValue(service::give(old)), QVariant::fromValue(service::give(pin))}, then);
}

void Settings::restore(const QString &code, const QString &pin, const QJSValue &then)
{
    send(u"Restore"_s, {QVariant::fromValue(service::give(code)), QVariant::fromValue(service::give(pin))}, then);
}

void Settings::startOver(const QString &pin, const QJSValue &then)
{
    send(u"StartOver"_s, {QVariant::fromValue(service::give(pin))}, then);
}
