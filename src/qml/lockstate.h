// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <QDBusServiceWatcher>
#include <QObject>
#include <QTimer>
#include <QtQml/qqmlregistration.h>

/**
 * What a lock screen has to know: how long no PIN is accepted, and whether the recovery code is asked for instead.
 */
class LockState : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    /// The account has a recovery code
    Q_PROPERTY(bool setUp READ setUp NOTIFY changed)
    /// Seconds until the next PIN is accepted, counts down; 0 if there is nothing to wait for
    Q_PROPERTY(int lockedOut READ lockedOut NOTIFY changed)
    /// The PIN cannot be checked, only the code opens
    Q_PROPERTY(bool codeNeeded READ codeNeeded NOTIFY changed)
    /// The service answered, so codeNeeded says something
    Q_PROPERTY(bool answering READ answering NOTIFY changed)

public:
    explicit LockState(QObject *parent = nullptr);

    bool setUp() const;
    int lockedOut() const;
    bool codeNeeded() const;
    bool answering() const;

public Q_SLOTS:
    void refresh();

Q_SIGNALS:
    void changed();

private:
    void count();

    QDBusServiceWatcher m_watcher;
    QTimer m_second;
    qint64 m_until = 0;
    int m_lockedOut = 0;
    bool m_codeNeeded = false;
    bool m_answering = false;
    bool m_setUp = false;
};
