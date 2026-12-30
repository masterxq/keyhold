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

void ApplicationsAdaptor::StoreKey(const QString &name, const QDBusUnixFileDescriptor &key, const QVariantMap &options,
                                   const QDBusMessage &call)
{
    m_service->storeKey(call, name, key, options);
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

// ---- settings

namespace
{
struct Setter {
    uint32_t uid;
    bool trusted; ///< one of the programs in Setups=
};
}

template<typename Job, typename Then>
void SettingsAdaptor::work(const QDBusMessage &message, const QList<QDBusUnixFileDescriptor> &from, Job job, Then then)
{
    m_service->identify(message, [service = m_service, from, job, then](const Caller &caller, const QDBusMessage &call) {
        const Setter who{caller.uid, service->maySetUp(caller)};
        const auto go = [service, who, call, job, then](std::vector<Secret> secrets) {
            service->worker().run(
                service,
                [who, job, secrets = std::move(secrets)](Vault &vault) {
                    return job(vault, who, secrets);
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

QVariantMap describe(const Vault::Restored &restored)
{
    return {{u"wallet"_s, restored.wallet}, {u"restored"_s, restored.keys}, {u"not-restored"_s, restored.missing}};
}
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
                service->reply(call, {QVariantMap{{u"set-up"_s, status.setUp},
                                                  {u"prepared"_s, status.prepared},
                                                  {u"starting"_s, service->starting()},
                                                  {u"can-set-up"_s, status.canSetUp},
                                                  {u"has-pin"_s, status.hasPin},
                                                  {u"without-chip"_s, status.withoutChip},
                                                  {u"unlocked"_s, status.unlocked},
                                                  {u"code-known"_s, status.codeKnown},
                                                  {u"recovery-created"_s, qlonglong(status.recoveryCreated)},
                                                  {u"problem"_s, status.lost ? u"lost"_s : status.noFiles ? u"files"_s : status.silent ? u"hardware"_s : QString()},
                                                  {u"new-pin"_s, status.newPin},
                                                  {u"default-backend"_s, QString::fromStdString(status.defaultBackend)},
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
        [](Vault &vault, Setter who, const std::vector<Secret> &secrets) {
            return Plain{vault.changePin(who.uid, secrets[0], secrets[1])};
        },
        [service = m_service](const Plain &, const QDBusMessage &call) {
            service->reply(call);
        });
}

QDBusUnixFileDescriptor SettingsAdaptor::BeginRecovery(const QDBusUnixFileDescriptor &pin, const QDBusMessage &message)
{
    work(
        message, {pin},
        [](Vault &vault, Setter who, const std::vector<Secret> &secrets) {
            WithSecret result{{}, std::make_shared<Secret>()};
            result.answer = vault.beginRecovery(who.uid, secrets[0], *result.secret);
            return result;
        },
        [service = m_service](const WithSecret &result, const QDBusMessage &call) {
            service->replySecret(call, *result.secret);
        });
    return {};
}

QDBusUnixFileDescriptor SettingsAdaptor::BeginPreparedSetup(const QDBusMessage &message)
{
    work(
        message, {},
        [](Vault &vault, Setter who, const std::vector<Secret> &) {
            WithSecret result{{Result::Denied}, std::make_shared<Secret>()};
            if (who.trusted)
                result.answer = vault.beginPreparedSetup(who.uid, *result.secret);
            return result;
        },
        [service = m_service](const WithSecret &result, const QDBusMessage &call) {
            service->replySecret(call, *result.secret);
        });
    return {};
}

QDBusUnixFileDescriptor SettingsAdaptor::BeginWithoutChip(const QDBusUnixFileDescriptor &pin, const QDBusMessage &message)
{
    work(
        message, {pin},
        [](Vault &vault, Setter who, const std::vector<Secret> &secrets) {
            WithSecret result{{Result::Denied}, std::make_shared<Secret>()};
            if (who.trusted)
                result.answer = vault.beginWithoutChip(who.uid, secrets[0], *result.secret);
            return result;
        },
        [service = m_service](const WithSecret &result, const QDBusMessage &call) {
            service->replySecret(call, *result.secret);
        });
    return {};
}

QVariantMap SettingsAdaptor::LeaveChip(const QDBusUnixFileDescriptor &code, const QDBusUnixFileDescriptor &pin,
                                       const QDBusMessage &message)
{
    work(
        message, {code, pin},
        [](Vault &vault, Setter who, const std::vector<Secret> &secrets) {
            WithRestored result{{Result::Denied}, {}};
            if (who.trusted)
                result.answer = vault.leaveChip(who.uid, secrets[0], secrets[1], result.restored);
            return result;
        },
        [service = m_service](const WithRestored &result, const QDBusMessage &call) {
            service->reply(call, {describe(result.restored)});
        });
    return {};
}

QVariantMap SettingsAdaptor::ReturnToChip(const QDBusUnixFileDescriptor &pin, const QDBusMessage &message)
{
    work(
        message, {pin},
        [](Vault &vault, Setter who, const std::vector<Secret> &secrets) {
            WithRestored result{{Result::Denied}, {}};
            if (who.trusted)
                result.answer = vault.returnToChip(who.uid, secrets[0], result.restored);
            return result;
        },
        [service = m_service](const WithRestored &result, const QDBusMessage &call) {
            service->reply(call, {describe(result.restored)});
        });
    return {};
}

bool SettingsAdaptor::TryBackend(const QDBusMessage &message)
{
    m_service->identify(message, [service = m_service](const Caller &caller, const QDBusMessage &call) {
        // it keeps the chip busy for a moment
        if (!service->maySetUp(caller)) {
            service->fail(call, {Result::Denied});
            return;
        }
        service->tryBackend([service, call](bool works) {
            service->reply(call, {works});
        });
    });
    return {};
}

void SettingsAdaptor::ConfirmRecovery(const QDBusUnixFileDescriptor &code, const QDBusMessage &message)
{
    work(
        message, {code},
        [](Vault &vault, Setter who, const std::vector<Secret> &secrets) {
            return Plain{vault.confirmRecovery(who.uid, secrets[0])};
        },
        [service = m_service](const Plain &, const QDBusMessage &call) {
            service->reply(call);
        });
}

void SettingsAdaptor::CancelRecovery(const QDBusUnixFileDescriptor &code, const QDBusMessage &message)
{
    work(
        message, {code},
        [](Vault &vault, Setter who, const std::vector<Secret> &secrets) {
            vault.cancelRecovery(who.uid, secrets[0]);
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
        [](Vault &vault, Setter who, const std::vector<Secret> &secrets) {
            WithRestored result{{Result::Denied}, {}};
            if (who.trusted || !secrets[0].empty())
                result.answer = vault.restore(who.uid, secrets[0], secrets[1], result.restored);
            return result;
        },
        [service = m_service](const WithRestored &result, const QDBusMessage &call) {
            service->reply(call, {describe(result.restored)});
        });
    return {};
}

QVariantMap SettingsAdaptor::SwitchBackend(uint user, const QDBusUnixFileDescriptor &text, const QDBusUnixFileDescriptor &pin,
                                           const QDBusMessage &message)
{
    work(
        message, {text, pin},
        [user](Vault &vault, Setter who, const std::vector<Secret> &secrets) {
            WithRestored result{{Result::Denied}, {}};
            if (who.uid == 0)
                result.answer = vault.switchBackend(user, secrets[0], secrets[1], result.restored);
            return result;
        },
        [service = m_service](const WithRestored &result, const QDBusMessage &call) {
            service->reply(call, {describe(result.restored)});
        });
    return {};
}

void SettingsAdaptor::StartOver(const QDBusUnixFileDescriptor &pin, const QDBusMessage &message)
{
    work(
        message, {pin},
        [](Vault &vault, Setter who, const std::vector<Secret> &secrets) {
            return Plain{vault.startOver(who.uid, secrets[0])};
        },
        [service = m_service](const Plain &, const QDBusMessage &call) {
            service->reply(call);
        });
}

// ---- lock screen

QVariantMap LockScreenAdaptor::GetState(const QDBusMessage &call)
{
    m_service->lockScreenState(call);
    return {};
}
}
