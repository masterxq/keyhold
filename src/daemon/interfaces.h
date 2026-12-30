// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "service.h"

#include <QDBusAbstractAdaptor>
#include <QDBusArgument>

/// The interfaces of docs/interfaces.md. All methods answer later, whoever calls is identified first.
namespace keyhold
{
struct KeyInfo {
    QString name;
    QVariantMap details;
};
struct LostKey {
    QString app;
    QString name;
};
QDBusArgument &operator<<(QDBusArgument &argument, const KeyInfo &info);
const QDBusArgument &operator>>(const QDBusArgument &argument, KeyInfo &info);
QDBusArgument &operator<<(QDBusArgument &argument, const LostKey &key);
const QDBusArgument &operator>>(const QDBusArgument &argument, LostKey &key);
void registerTypes();

class ApplicationsAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.masterxq.Keyhold1")
public:
    explicit ApplicationsAdaptor(Service *service)
        : QDBusAbstractAdaptor(service)
        , m_service(service)
    {
    }
public Q_SLOTS:
    QDBusUnixFileDescriptor CreateKey(const QString &name, const QString &reason, const QVariantMap &options, const QDBusMessage &call);
    QDBusUnixFileDescriptor GetKey(const QString &name, const QString &reason, const QVariantMap &options, const QDBusMessage &call);
    void StoreKey(const QString &name, const QDBusUnixFileDescriptor &key, const QVariantMap &options, const QDBusMessage &call);
    void DeleteKey(const QString &name, const QVariantMap &options, const QDBusMessage &call);
    QList<keyhold::KeyInfo> ListKeys(const QDBusMessage &call);
    QVariantMap GetCapabilities(const QDBusMessage &call);
    void Cancel(const QString &cancellation_id, const QDBusMessage &call);
Q_SIGNALS:
    void Locked();

private:
    Service *m_service;
};

class AgentsAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.masterxq.Keyhold1.Agents")
public:
    explicit AgentsAdaptor(Service *service)
        : QDBusAbstractAdaptor(service)
        , m_service(service)
    {
    }
public Q_SLOTS:
    void RegisterAgent(const QDBusObjectPath &path, const QDBusMessage &call);
    void UnregisterAgent(const QDBusMessage &call);
    void SubmitPin(const QString &prompt, const QDBusUnixFileDescriptor &pin, const QDBusMessage &call);
    void CancelPrompt(const QString &prompt, const QDBusMessage &call);

private:
    Service *m_service;
};

class WalletAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.masterxq.Keyhold1.Wallet")
public:
    explicit WalletAdaptor(Service *service)
        : QDBusAbstractAdaptor(service)
        , m_service(service)
    {
    }
public Q_SLOTS:
    QDBusUnixFileDescriptor GetPassword(const QDBusMessage &call);

private:
    Service *m_service;
};

class SettingsAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.masterxq.Keyhold1.Settings")
public:
    explicit SettingsAdaptor(Service *service)
        : QDBusAbstractAdaptor(service)
        , m_service(service)
    {
    }
public Q_SLOTS:
    QVariantMap GetStatus(const QDBusMessage &call);
    void ChangePin(const QDBusUnixFileDescriptor &old_pin, const QDBusUnixFileDescriptor &new_pin, const QDBusMessage &call);
    QDBusUnixFileDescriptor BeginRecovery(const QDBusUnixFileDescriptor &pin, const QDBusMessage &call);
    QDBusUnixFileDescriptor BeginPreparedSetup(const QDBusMessage &call);
    QDBusUnixFileDescriptor BeginWithoutChip(const QDBusUnixFileDescriptor &pin, const QDBusMessage &call);
    QVariantMap LeaveChip(const QDBusUnixFileDescriptor &code, const QDBusUnixFileDescriptor &pin, const QDBusMessage &call);
    QVariantMap ReturnToChip(const QDBusUnixFileDescriptor &pin, const QDBusMessage &call);
    bool TryBackend(const QDBusMessage &call);
    void ConfirmRecovery(const QDBusUnixFileDescriptor &code, const QDBusMessage &call);
    void CancelRecovery(const QDBusUnixFileDescriptor &code, const QDBusMessage &call);
    bool CheckCode(const QDBusUnixFileDescriptor &code, const QDBusMessage &call);
    QVariantMap Restore(const QDBusUnixFileDescriptor &code, const QDBusUnixFileDescriptor &pin, const QDBusMessage &call);
    void StartOver(const QDBusUnixFileDescriptor &pin, const QDBusMessage &call);
    QVariantMap SwitchBackend(uint user, const QDBusUnixFileDescriptor &text, const QDBusUnixFileDescriptor &pin,
                              const QDBusMessage &call);
Q_SIGNALS:
    void StatusChanged();

private:
    /// Runs the job with the secrets in the worker; a refusal is answered, success goes on.
    template<typename Job, typename Then>
    void work(const QDBusMessage &call, const QList<QDBusUnixFileDescriptor> &secrets, Job job, Then then);
    Service *m_service;
};

class LockScreenAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.masterxq.Keyhold1.LockScreen")
public:
    explicit LockScreenAdaptor(Service *service)
        : QDBusAbstractAdaptor(service)
        , m_service(service)
    {
    }
public Q_SLOTS:
    QVariantMap GetState(const QDBusMessage &call);
Q_SIGNALS:
    void StateChanged();

private:
    Service *m_service;
};
}

Q_DECLARE_METATYPE(keyhold::KeyInfo)
Q_DECLARE_METATYPE(keyhold::LostKey)
