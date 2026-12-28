// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "vault.h"

#include <QDBusMessage>
#include <QString>

namespace keyhold
{
inline const QString ServiceName = QStringLiteral("io.github.masterxq.Keyhold1");
inline const QString ObjectPath = QStringLiteral("/io/github/masterxq/Keyhold1");
inline const QString AgentInterface = QStringLiteral("io.github.masterxq.Keyhold1.Agent");
inline const QString ErrorPrefix = QStringLiteral("io.github.masterxq.Keyhold1.Error.");

/// Reasons for a refusal that have nothing to do with the vault.
enum class Refusal { Denied, Cancelled, Busy, Unavailable, InvalidArgument };

QString errorName(Refusal refusal);
/// Empty for Ok.
QString errorName(Result result);
/// The error for the caller; seconds are the whole message of LockedOut.
QDBusMessage errorReply(const QDBusMessage &call, const Answer &answer);
QDBusMessage errorReply(const QDBusMessage &call, Refusal refusal, const QString &text);
QString hintName(FingerHint hint);
}
