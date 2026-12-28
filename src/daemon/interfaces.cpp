// SPDX-License-Identifier: GPL-3.0-or-later
#include "interfaces.h"
#include "code.h"

#include <QDBusMetaType>

using namespace Qt::StringLiterals;

namespace keyhold
{
QDBusArgument &operator<<(QDBusArgument &argument, const KeyInfo &info)
{
    argument.beginStructure();
    argument << info.name << info.details;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, KeyInfo &info)
{
    argument.beginStructure();
    argument >> info.name >> info.details;
    argument.endStructure();
    return argument;
}

QDBusArgument &operator<<(QDBusArgument &argument, const LostKey &key)
{
    argument.beginStructure();
    argument << key.app << key.name;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, LostKey &key)
{
    argument.beginStructure();
    argument >> key.app >> key.name;
    argument.endStructure();
    return argument;
}

void registerTypes()
{
    qDBusRegisterMetaType<KeyInfo>();
    qDBusRegisterMetaType<QList<KeyInfo>>();
    qDBusRegisterMetaType<LostKey>();
    qDBusRegisterMetaType<QList<LostKey>>();
}

// ---- applications

QDBusUnixFileDescriptor ApplicationsAdaptor::CreateKey(const QString &name, const QString &reason, const QVariantMap &options,
                                                       const QDBusMessage &call)
{
    m_service->keyRequest(call, KeyRequest::Create, name, reason, options);
    return {};
}

QDBusUnixFileDescriptor ApplicationsAdaptor::GetKey(const QString &name, const QString &reason, const QVariantMap &options,
                                                    const QDBusMessage &call)
{
    m_service->keyRequest(call, KeyRequest::Get, name, reason, options);
    return {};
}

void ApplicationsAdaptor::DeleteKey(const QString &name, const QVariantMap &options, const QDBusMessage &call)
{
    m_service->keyRequest(call, KeyRequest::Delete, name, {}, options);
}

QList<KeyInfo> ApplicationsAdaptor::ListKeys(const QDBusMessage &call)
{
    m_service->listKeys(call);
    return {};
}

QVariantMap ApplicationsAdaptor::GetCapabilities(const QDBusMessage &call)
{
    m_service->capabilities(call);
    return {};
}

void ApplicationsAdaptor::Cancel(const QString &cancellation_id, const QDBusMessage &call)
{
    m_service->cancel(call, cancellation_id);
}

// ---- agents

void AgentsAdaptor::RegisterAgent(const QDBusObjectPath &path, const QDBusMessage &call)
{
    m_service->registerAgent(call, path.path());
}

void AgentsAdaptor::UnregisterAgent(const QDBusMessage &call)
{
    m_service->unregisterAgent(call);
}

void AgentsAdaptor::SubmitPin(const QString &prompt, const QDBusUnixFileDescriptor &pin, const QDBusMessage &call)
{
    m_service->submitPin(call, prompt, pin);
}

void AgentsAdaptor::CancelPrompt(const QString &prompt, const QDBusMessage &call)
{
    m_service->cancelPrompt(call, prompt);
}

// ---- wallet

QDBusUnixFileDescriptor WalletAdaptor::GetPassword(const QDBusMessage &call)
{
    m_service->walletPassword(call);
    return {};
}

// ---- settings

template<typename Job, typename Then>
void SettingsAdaptor::work(const QDBusMessage &message, const QList<QDBusUnixFileDescriptor> &from, Job job, Then then)
{
    m_service->identify(message, [service = m_service, from, job, then](const Caller &caller, const QDBusMessage &call) {
        const auto go = [service, uid = caller.uid, call, job, then](std::vector<Secret> secrets) {
            service->worker().run(
                service,
                [uid, job, secrets = std::move(secrets)](Vault &vault) {
                    return job(vault, uid, secrets);
                },
                [service, call, then](auto result) {
                    if (result.answer.ok())
                        then(result, call);
                    else
                        service->fail(call, result.answer);
                    service->changed();
                });
        };
        if (from.isEmpty())
            go({});
        else
            service->readSecrets(call, from, go);
    });
}

namespace
{
struct Plain {
    Answer answer;
};
struct WithSecret {
    Answer answer;
    std::shared_ptr<Secret> secret;
};
struct WithRestored {
    Answer answer;
    Vault::Restored restored;
};
}

QVariantMap SettingsAdaptor::GetStatus(const QDBusMessage &message)
{
    m_service->identify(message, [service = m_service](const Caller &caller, const QDBusMessage &call) {
        service->worker().run(
            service,
            [uid = caller.uid](Vault &vault) {
                return vault.status(uid);
            },
            [service, call](const Vault::Status &status) {
                QList<LostKey> lost;
                for (const auto &[app, name] : status.lostKeys)
                    lost.append({QString::fromStdString(app), QString::fromStdString(name)});
                service->reply(call, {QVariantMap{{u"pin-set"_s, status.pinSet},
                                                  {u"unlocked"_s, status.unlocked},
                                                  {u"recovery-set"_s, status.recoverySet},
                                                  {u"recovery-created"_s, qlonglong(status.recoveryCreated)},
                                                  {u"problem"_s, status.lost ? u"lost"_s : status.silent ? u"hardware"_s : QString()},
                                                  {u"lost-keys"_s, QVariant::fromValue(lost)},
                                                  {u"backend"_s, QString::fromStdString(status.backend)}}});
            });
    });
    return {};
}

void SettingsAdaptor::ChangePin(const QDBusUnixFileDescriptor &old_pin, const QDBusUnixFileDescriptor &new_pin,
                                const QDBusMessage &message)
{
    work(
        message, {old_pin, new_pin},
        [](Vault &vault, uint32_t uid, const std::vector<Secret> &secrets) {
            return Plain{vault.changePin(uid, secrets[0], secrets[1])};
        },
        [service = m_service](const Plain &, const QDBusMessage &call) {
            service->reply(call);
        });
}

QDBusUnixFileDescriptor SettingsAdaptor::BeginRecovery(const QDBusUnixFileDescriptor &pin, const QDBusMessage &message)
{
    work(
        message, {pin},
        [](Vault &vault, uint32_t uid, const std::vector<Secret> &secrets) {
            WithSecret result{{}, std::make_shared<Secret>()};
            result.answer = vault.beginRecovery(uid, secrets[0], *result.secret);
            return result;
        },
        [service = m_service](const WithSecret &result, const QDBusMessage &call) {
            service->replySecret(call, *result.secret);
        });
    return {};
}

void SettingsAdaptor::ConfirmRecovery(uint group, const QDBusUnixFileDescriptor &text, const QDBusMessage &message)
{
    work(
        message, {text},
        [group](Vault &vault, uint32_t uid, const std::vector<Secret> &secrets) {
            return Plain{vault.confirmRecovery(uid, group, secrets[0])};
        },
        [service = m_service](const Plain &, const QDBusMessage &call) {
            service->reply(call);
        });
}

void SettingsAdaptor::CancelRecovery(const QDBusMessage &message)
{
    work(
        message, {},
        [](Vault &vault, uint32_t uid, const std::vector<Secret> &) {
            vault.cancelRecovery(uid);
            return Plain{};
        },
        [service = m_service](const Plain &, const QDBusMessage &call) {
            service->reply(call);
        });
}

bool SettingsAdaptor::CheckCode(const QDBusUnixFileDescriptor &code, const QDBusMessage &call)
{
    call.setDelayedReply(true);
    m_service->readSecrets(call, {code}, [service = m_service, call](const std::vector<Secret> &secrets) {
        service->reply(call, {code::parse(secrets[0]).has_value()});
    });
    return false;
}

QVariantMap SettingsAdaptor::Restore(const QDBusUnixFileDescriptor &code, const QDBusUnixFileDescriptor &pin,
                                     const QDBusMessage &message)
{
    work(
        message, {code, pin},
        [](Vault &vault, uint32_t uid, const std::vector<Secret> &secrets) {
            WithRestored result;
            result.answer = vault.restore(uid, secrets[0], secrets[1], result.restored);
            return result;
        },
        [service = m_service](const WithRestored &result, const QDBusMessage &call) {
            service->reply(call, {QVariantMap{{u"wallet"_s, result.restored.wallet},
                                              {u"restored"_s, result.restored.keys},
                                              {u"not-restored"_s, result.restored.missing}}});
        });
    return {};
}

void SettingsAdaptor::StartOver(const QDBusUnixFileDescriptor &pin, const QDBusMessage &message)
{
    work(
        message, {pin},
        [](Vault &vault, uint32_t uid, const std::vector<Secret> &secrets) {
            return Plain{vault.startOver(uid, secrets[0])};
        },
        [service = m_service](const Plain &, const QDBusMessage &call) {
            service->reply(call);
        });
}
}
