// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <QDBusServiceWatcher>
#include <QJSValue>
#include <QObject>
#include <QtQml/qqmlregistration.h>
#include <QVariantMap>

/**
 * The settings of keyhold for the user of the session, see docs/interfaces.md.
 *
 * Every method that changes something takes a function as its last argument. It is called once with an object: error is
 * empty or the name of an error of the contract, message what the service said to it (the seconds of LockedOut), value the
 * result.
 */
class Settings : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    /// The service answers and status is filled
    Q_PROPERTY(bool ready READ ready NOTIFY statusChanged)
    /// Several of the names of GetStatus have a dash: status["set-up"]
    Q_PROPERTY(QVariantMap status READ status NOTIFY statusChanged)
    /// Applications that lost keys: id, name, icon
    Q_PROPERTY(QVariantList lostApplications READ lostApplications NOTIFY statusChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)

public:
    explicit Settings(QObject *parent = nullptr);

    bool ready() const;
    QVariantMap status() const;
    QVariantList lostApplications() const;
    bool busy() const;

    Q_INVOKABLE void refresh();
    Q_INVOKABLE void beginRecovery(const QString &pin, const QJSValue &then);
    Q_INVOKABLE void beginPreparedSetup(const QJSValue &then);
    Q_INVOKABLE void beginWithoutChip(const QString &pin, const QJSValue &then);
    Q_INVOKABLE void leaveChip(const QString &code, const QString &pin, const QJSValue &then);
    Q_INVOKABLE void returnToChip(const QString &pin, const QJSValue &then);
    Q_INVOKABLE void tryBackend(const QJSValue &then);
    Q_INVOKABLE void confirmRecovery(const QString &code, const QJSValue &then);
    Q_INVOKABLE void cancelRecovery(const QString &code);
    Q_INVOKABLE void checkCode(const QString &code, const QJSValue &then);
    Q_INVOKABLE void changePin(const QString &old, const QString &pin, const QJSValue &then);
    Q_INVOKABLE void restore(const QString &code, const QString &pin, const QJSValue &then);
    Q_INVOKABLE void startOver(const QString &pin, const QJSValue &then);

Q_SIGNALS:
    void statusChanged();
    void busyChanged();
    /// The service came back after it was away
    void returned();

private:
    void send(const QString &method, const QList<QVariant> &arguments, const QJSValue &then);
    void setStatus(const QVariantMap &status);

    QDBusServiceWatcher m_watcher;
    QVariantMap m_status;
    QVariantList m_lost;
    int m_running = 0;
    bool m_away = false;
};
