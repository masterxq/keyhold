// SPDX-License-Identifier: MIT
#include "vault.h"

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusUnixFileDescriptor>

#include <climits>
#include <unistd.h>

static const QString Service = QStringLiteral("io.github.masterxq.Keyhold1"); // also the name of the interface
static const QString Path = QStringLiteral("/io/github/masterxq/Keyhold1");

static Vault::Error errorOf(const QDBusMessage &reply)
{
    static const QHash<QString, Vault::Error> known{
        {QStringLiteral("NotSetUp"), Vault::NotSetUp},
        {QStringLiteral("NotFound"), Vault::NotFound},
        {QStringLiteral("KeyLost"), Vault::KeyLost},
        {QStringLiteral("Unavailable"), Vault::Unavailable},
        {QStringLiteral("Cancelled"), Vault::Cancelled},
        {QStringLiteral("Denied"), Vault::Denied},
        {QStringLiteral("Busy"), Vault::Busy},
    };
    if (reply.errorName().startsWith(Service + QStringLiteral(".Error."))) {
        return known.value(reply.errorName().section(QLatin1Char('.'), -1), Vault::Failed);
    }
    if (reply.errorName() == QLatin1String("org.freedesktop.DBus.Error.ServiceUnknown")) {
        return Vault::NotInstalled;
    }
    return Vault::Unavailable; // the service stopped in the middle of it
}

Vault::Vault(QObject *parent)
    : QObject(parent)
{
    QDBusConnection::systemBus().connect(Service, Path, Service, QStringLiteral("Locked"), this, SIGNAL(locked()));
}

void Vault::call(const QString &method, QVariantList arguments, QVariantMap options, const Answer &answer)
{
    options[QStringLiteral("cancellation-id")] = QString::number(++m_request);
    arguments << options;
    QDBusMessage message = QDBusMessage::createMethodCall(Service, Path, Service, method);
    message.setArguments(arguments);
    // no timeout: the user may take a while
    auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(message, INT_MAX), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [watcher, answer] {
        watcher->deleteLater();
        const QDBusMessage reply = watcher->reply();
        if (reply.type() != QDBusMessage::ReplyMessage) {
            answer(errorOf(reply), {});
            return;
        }
        QByteArray key;
        const auto descriptor = reply.arguments().value(0).value<QDBusUnixFileDescriptor>();
        if (descriptor.isValid()) {
            char block[32];
            for (ssize_t n; (n = read(descriptor.fileDescriptor(), block, sizeof block)) > 0;) {
                key.append(block, n);
            }
            explicit_bzero(block, sizeof block);
        }
        answer(None, key);
    });
}

void Vault::createKey(const QString &name, const QString &reason, bool replaceLost, const Answer &answer)
{
    QVariantMap options;
    if (replaceLost) {
        options[QStringLiteral("replace-lost")] = true;
    }
    call(QStringLiteral("CreateKey"), {name, reason}, options, answer);
}

void Vault::getKey(const QString &name, const QString &reason, const Answer &answer)
{
    call(QStringLiteral("GetKey"), {name, reason}, {}, answer);
}

void Vault::deleteKey(const QString &name, const Answer &answer)
{
    call(QStringLiteral("DeleteKey"), {name}, {}, answer);
}

void Vault::cancel()
{
    QDBusMessage message = QDBusMessage::createMethodCall(Service, Path, Service, QStringLiteral("Cancel"));
    message << QString::number(m_request);
    QDBusConnection::systemBus().send(message);
}
