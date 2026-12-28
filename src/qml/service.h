// SPDX-License-Identifier: GPL-3.0-or-later
// What the QML types share: the names of the service, and secrets that travel through file descriptors.
#pragma once

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusUnixFileDescriptor>
#include <QString>
#include <QVariant>

namespace keyhold::service
{
inline constexpr QLatin1StringView Name("io.github.masterxq.Keyhold1");
inline constexpr QLatin1StringView Path("/io/github/masterxq/Keyhold1");

QDBusMessage call(QLatin1StringView interface, const QString &method, const QList<QVariant> &arguments = {});

// A descriptor that delivers the text and then end of file.
QDBusUnixFileDescriptor give(const QString &secret);
QString take(const QDBusUnixFileDescriptor &descriptor);

// The part of an error name behind the last dot: "WrongPin".
QString errorName(const QDBusMessage &reply);
}
