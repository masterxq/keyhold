// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <QObject>
#include <QtQml/qqmlregistration.h>
#include <QVariantMap>

/**
 * What the prompt window shows and answers: a question whether it is the user, for the key of an application or for
 * polkit.
 */
class Question : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Agent and PolkitAgent are questions")
    /// A prompt is open
    Q_PROPERTY(bool active READ active NOTIFY activeChanged)
    /// app-name, icon, reason, finger, ...: see Begin in docs/interfaces.md
    Q_PROPERTY(QVariantMap details READ details NOTIFY detailsChanged)

public:
    using QObject::QObject;

    bool active() const { return m_active; }
    QVariantMap details() const { return m_details; }

    Q_INVOKABLE virtual void submit(const QString &text) = 0;
    Q_INVOKABLE virtual void cancel() = 0;

Q_SIGNALS:
    void activeChanged();
    void detailsChanged();
    /// waiting, checking, finger-not-recognised, finger-unavailable, pin-wrong, locked-out or failed
    void state(const QString &name, int seconds);

protected:
    QVariantMap m_details;
    bool m_active = false;
};
