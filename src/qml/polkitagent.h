// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "question.h"

#include <QDBusMessage>
#include <QDBusServiceWatcher>
#include <QDBusVirtualObject>
#include <QPointer>
#include <QTimer>

class PolkitHelper;

/**
 * Asks for polkit whether it is the user, with finger and PIN side by side. It takes the place of the agent of the
 * desktop on phones only; elsewhere it stays quiet. Whether finger or PIN are right is decided by the helper of polkit.
 */
class PolkitAgent : public Question
{
    Q_OBJECT
    QML_ELEMENT
    /// Nobody can be asked, so every question is refused
    Q_PROPERTY(bool locked MEMBER m_locked WRITE setLocked NOTIFY lockedChanged)

public:
    explicit PolkitAgent(QObject *parent = nullptr);
    ~PolkitAgent() override;

    void setLocked(bool locked);
    void submit(const QString &text) override;
    void cancel() override;

    /// Answer to asked(): how the application and what it wants are shown
    Q_INVOKABLE void describe(const QVariantMap &details);

Q_SIGNALS:
    void lockedChanged();
    /// A question comes; details has action, pid, program, message and command. Call describe() at once
    void asked();

private:
    class Object : public QDBusVirtualObject
    {
    public:
        explicit Object(PolkitAgent *agent)
            : QDBusVirtualObject(agent)
            , m_agent(agent)
        {
        }
        QString introspect(const QString &) const override { return {}; }
        bool handleMessage(const QDBusMessage &message, const QDBusConnection &) override { return m_agent->handle(message); }

    private:
        PolkitAgent *m_agent;
    };

    void enlist();
    bool handle(const QDBusMessage &message);
    void next();
    void show(bool finger);
    void startFinger();
    void pinFailed(bool asked);
    void end(bool success);

    QDBusServiceWatcher m_watcher;
    QTimer m_retry;
    int m_retries = 0;
    QTimer m_fingerReady; ///< the card waits a moment for the sensor, so that it does not change under the hand
    QTimer m_fingerLimit;
    QList<QDBusMessage> m_queue; ///< the first is the one that is asked now
    QString m_cookie;
    bool m_locked = true;
    QString m_fingerText;
    QPointer<PolkitHelper> m_finger;
    QPointer<PolkitHelper> m_pin;
};
