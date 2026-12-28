// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <QDBusContext>
#include <QDBusMessage>
#include <QDBusServiceWatcher>
#include <QObject>
#include <QTimer>
#include <QtQml/qqmlregistration.h>
#include <QVariantMap>

/**
 * The prompt agent of the session: shows which application asks, takes the PIN. The service decides everything.
 */
class Agent : public QObject, protected QDBusContext
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.masterxq.Keyhold1.Agent")
    QML_ELEMENT
    /// The process whose window is in front, 0 if there is none. The user of this type keeps it up to date
    Q_PROPERTY(int activePid MEMBER m_activePid WRITE setActivePid NOTIFY activePidChanged)
    /// A prompt is open
    Q_PROPERTY(bool active READ active NOTIFY activeChanged)
    /// What Begin of the contract tells; finger and finger-hint follow the updates
    Q_PROPERTY(QVariantMap details READ details NOTIFY detailsChanged)

public:
    explicit Agent(QObject *parent = nullptr);
    ~Agent() override;

    void setActivePid(int pid);
    bool active() const;
    QVariantMap details() const;

    Q_INVOKABLE void submit(const QString &text);
    Q_INVOKABLE void cancel();

public Q_SLOTS:
    // called by the service
    Q_SCRIPTABLE bool Begin(const QString &prompt, const QVariantMap &details);
    Q_SCRIPTABLE void Update(const QString &prompt, const QString &state, const QVariantMap &details);
    Q_SCRIPTABLE void End(const QString &prompt, const QString &result);

Q_SIGNALS:
    void activePidChanged();
    /// A request waits for its window: tell activePid as it is now
    void looking();
    void activeChanged();
    void detailsChanged();
    /// waiting, checking, finger-not-recognised, finger-unavailable, pin-wrong or locked-out
    void state(const QString &name, int seconds);

private:
    void enlist();
    void look(bool last);
    void decide(bool last);

    QDBusServiceWatcher m_watcher;
    QTimer m_patience;
    int m_patienceLeft = 0;
    QDBusMessage m_waiting;
    QString m_prompt;
    QVariantMap m_details;
    int m_activePid = 0;
    bool m_active = false;
};
