// SPDX-License-Identifier: GPL-3.0-or-later
#include "service.h"
#include "interfaces.h"
#include "secretfd.h"

#include <QDBusArgument>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QLoggingCategory>

#include <sys/syscall.h>
#include <unistd.h>

using namespace Qt::StringLiterals;

namespace keyhold
{
Q_LOGGING_CATEGORY(lcService, "keyhold.service", QtInfoMsg)

namespace
{
const auto LogindService = u"org.freedesktop.login1"_s;
const auto LogindSession = u"org.freedesktop.login1.Session"_s;
const auto Properties = u"org.freedesktop.DBus.Properties"_s;
constexpr int MaxReason = 200;
constexpr int MaxWaitingWallets = 16;
constexpr int ProbeMs = 10000;
constexpr int StartMs = 15000; ///< a login waits 20 s for its answer
constexpr int StartPauseMs = 250;
constexpr int FetchMs = 60000;
constexpr int FetchedMs = 5000; ///< from the files to an answer of the backend
const auto Systemd = u"org.freedesktop.systemd1"_s;
const auto SystemdPath = u"/org/freedesktop/systemd1"_s;
const auto SystemdManager = u"org.freedesktop.systemd1.Manager"_s;

UnlockSocket::Reply replyOf(const Answer &answer)
{
    switch (answer.result) {
    case Result::Ok:
        return {wire::Status::Ok, 0};
    case Result::WrongPin:
        return {wire::Status::WrongPin, 0};
    case Result::LockedOut:
        return {wire::Status::LockedOut, answer.seconds};
    case Result::NotSetUp:
    case Result::InvalidArgument:
        return {wire::Status::Invalid, 0};
    default:
        return {wire::Status::Unavailable, 0};
    }
}

bool validName(const QString &name)
{
    return !name.isEmpty() && name.size() <= 64 && std::all_of(name.begin(), name.end(), [](QChar c) {
        return (c >= u'a' && c <= u'z') || (c >= u'0' && c <= u'9') || c == u'.' || c == u'_' || c == u'-';
    });
}

// one line of plain text; nothing that could rearrange what the prompt shows around it
bool validReason(const QString &reason)
{
    return reason.size() <= MaxReason && std::none_of(reason.begin(), reason.end(), [](QChar c) {
        return c.category() == QChar::Other_Control || c.category() == QChar::Other_Format
            || c.category() == QChar::Separator_Line || c.category() == QChar::Separator_Paragraph;
    });
}
}

Service::Service(const Config &config, Worker &worker, QDBusConnection bus)
    : m_config(config)
    , m_worker(worker)
    , m_bus(std::move(bus))
{
    registerTypes();
    new ApplicationsAdaptor(this);
    new AgentsAdaptor(this);
    new WalletAdaptor(this);
    new SettingsAdaptor(this);
    new LockScreenAdaptor(this);
    m_watcher.setConnection(m_bus);
    m_watcher.setWatchMode(QDBusServiceWatcher::WatchForUnregistration);
    connect(&m_watcher, &QDBusServiceWatcher::serviceUnregistered, this, &Service::gone);
    connect(&m_worker, &Worker::walletOpened, this, [this](uint uid) {
        answerWallets(uid);
        changed();
    });
    connect(&m_worker, &Worker::loginAnswered, this, [this](quint64 number, const Answer &answer) {
        const auto it = m_logins.find(number);
        if (it == m_logins.end())
            return;
        Login login = std::move(it->second);
        m_logins.erase(it);
        if (m_starting && answer.result == Result::Unavailable) {
            m_early.push_back(std::move(login));
            return;
        }
        login.reply(replyOf(answer));
        loginAnswered(login.uid, answer);
    });
}

bool Service::start()
{
    if (!m_bus.isConnected()) {
        qCCritical(lcService) << "no system bus:" << m_bus.lastError().message();
        return false;
    }
    m_bus.connect(LogindService, QString(), Properties, u"PropertiesChanged"_s, this,
                  SLOT(sessionChanged(QString, QVariantMap, QStringList, QDBusMessage)));
    m_bus.connect(Systemd, SystemdPath, SystemdManager, u"JobRemoved"_s, this,
                  SLOT(jobRemoved(uint, QDBusObjectPath, QString, QString)));
    if (!m_bus.registerObject(ObjectPath, this, QDBusConnection::ExportAdaptors) || !m_bus.registerService(ServiceName)) {
        qCCritical(lcService) << "cannot take the name on the bus:" << m_bus.lastError().message();
        return false;
    }
    m_worker.run(
        this,
        [](Vault &vault) {
            vault.start();
            return Answer{};
        },
        [](const Answer &) {
        });
    awaitBackends(QDeadlineTimer(StartMs), [this] {
        started();
    });
    return true;
}

// ---- backends that are slower than we are

void Service::awaitBackends(QDeadlineTimer until, std::function<void()> then)
{
    m_worker.run(
        this,
        [](Vault &vault) {
            return vault.reachable();
        },
        [this, until, then = std::move(then)](bool reachable) mutable {
            if (reachable || until.hasExpired()) {
                then();
                return;
            }
            QTimer::singleShot(StartPauseMs, this, [this, until, then = std::move(then)]() mutable {
                awaitBackends(until, std::move(then));
            });
        });
}

void Service::started()
{
    m_starting = false;
    for (Login &early : std::exchange(m_early, {}))
        login(std::move(early));
    changed();
}

void Service::tryBackend(std::function<void(bool)> then)
{
    const auto attempt = [this, then = std::move(then)] {
        m_worker.run(
            this,
            [](Vault &vault) {
                return vault.tryBackend();
            },
            then);
    };
    const auto missing = [this] {
        return !m_config.backendFiles.empty() && access(m_config.backendFiles.c_str(), F_OK) != 0;
    };
    if (m_config.backendUnit.empty() || !missing()) {
        attempt();
        return;
    }
    // a fixed name from the configuration, and nothing goes with it
    auto call = QDBusMessage::createMethodCall(Systemd, SystemdPath, SystemdManager, u"StartUnit"_s);
    call << QString::fromStdString(m_config.backendUnit) << u"replace"_s;
    auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(call), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, attempt, missing] {
        watcher->deleteLater();
        const QDBusPendingReply<QDBusObjectPath> reply = *watcher;
        if (reply.isError()) {
            qCWarning(lcService) << "cannot start" << m_config.backendUnit.c_str() << reply.error().message();
            attempt();
            return;
        }
        const QString job = reply.value().path();
        m_jobs.insert(job, [this, attempt, missing] {
            if (missing())
                attempt();
            else
                awaitBackends(QDeadlineTimer(FetchedMs), attempt);
        });
        QTimer::singleShot(FetchMs, this, [this, job] {
            jobRemoved(0, QDBusObjectPath(job), {}, {});
        });
    });
}

void Service::jobRemoved(uint, const QDBusObjectPath &job, const QString &, const QString &)
{
    if (const auto done = m_jobs.take(job.path()))
        done();
}

// ---- callers and answers

void Service::identify(const QDBusMessage &call, WithCaller then)
{
    call.setDelayedReply(true);
    auto ask = QDBusMessage::createMethodCall(u"org.freedesktop.DBus"_s, u"/org/freedesktop/DBus"_s, u"org.freedesktop.DBus"_s,
                                              u"GetConnectionCredentials"_s);
    ask << call.service();
    auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(ask), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, call, then = std::move(then), watcher] {
        watcher->deleteLater();
        const QDBusPendingReply<QVariantMap> reply = *watcher;
        const QVariantMap credentials = reply.isError() ? QVariantMap() : reply.value();
        bool known = false;
        Caller caller;
        caller.uid = credentials.value(u"UnixUserID"_s).toUInt(&known);
        caller.pid = credentials.value(u"ProcessID"_s).toUInt();
        if (!known) {
            fail(call, Refusal::Denied, u"The caller cannot be identified"_s);
            return;
        }
        // of the process that connected, taken by the bus at that moment
        const auto process = credentials.value(u"ProcessFD"_s).value<QDBusUnixFileDescriptor>();
        const Fd opened(process.isValid() || !caller.pid ? -1 : int(syscall(SYS_pidfd_open, caller.pid, 0)));
        const int pidfd = process.isValid() ? process.fileDescriptor() : opened.get();
        if (caller.pid && pidfd >= 0)
            caller.executable = identity::executableOf(pid_t(caller.pid), pidfd);
        then(caller, call);
    });
}

void Service::reply(const QDBusMessage &call, const QList<QVariant> &arguments)
{
    m_bus.send(call.createReply(arguments));
}

void Service::replySecret(const QDBusMessage &call, View secret)
{
    const Fd pipe = secretPipe(secret);
    if (!pipe) {
        fail(call, Refusal::Unavailable, u"Out of file descriptors"_s);
        return;
    }
    reply(call, {QVariant::fromValue(QDBusUnixFileDescriptor(pipe.get()))});
}

void Service::fail(const QDBusMessage &call, const Answer &answer)
{
    m_bus.send(errorReply(call, answer));
}

void Service::fail(const QDBusMessage &call, Refusal refusal, const QString &text)
{
    m_bus.send(errorReply(call, refusal, text));
}

void Service::readSecrets(const QDBusMessage &call, const QList<QDBusUnixFileDescriptor> &from,
                          std::function<void(std::vector<Secret>)> then)
{
    struct Reading {
        std::vector<Secret> secrets;
        qsizetype left;
        bool good = true;
    };
    auto reading = std::make_shared<Reading>(Reading{std::vector<Secret>(size_t(from.size())), from.size()});
    for (qsizetype i = 0; i < from.size(); ++i) {
        SecretReader::read(from[i].fileDescriptor(), this, [this, call, reading, i, then](std::optional<Secret> secret) {
            if (secret)
                reading->secrets[size_t(i)] = std::move(*secret);
            else
                reading->good = false;
            if (--reading->left > 0)
                return;
            if (reading->good)
                then(std::move(reading->secrets));
            else
                fail(call, Refusal::InvalidArgument, u"A descriptor did not deliver a text"_s);
        });
    }
}

void Service::signal(const QString &interface, const QString &name)
{
    m_bus.send(QDBusMessage::createSignal(ObjectPath, interface, name));
}

void Service::changed()
{
    signal(ServiceName + u".Settings"_s, u"StatusChanged"_s);
}

void Service::watch(const QString &name)
{
    m_watcher.addWatchedService(name);
}

void Service::gone(const QString &name)
{
    m_watcher.removeWatchedService(name);
    for (auto it = m_agents.begin(); it != m_agents.end();)
        it = it->first == name ? m_agents.erase(it) : std::next(it);
    // cancel() changes the table
    QList<Active> affected;
    for (const Active &active : std::as_const(m_prompts)) {
        if (active.prompt && (active.caller == name || active.prompt->agent().first == name))
            affected.append(active);
    }
    for (const Active &active : std::as_const(affected)) {
        if (active.caller == name)
            active.prompt->cancel(Refusal::Cancelled, u"The caller left"_s);
        else
            active.prompt->cancel(Refusal::Unavailable, u"The prompt went away"_s);
    }
    for (QList<QDBusMessage> &waiting : m_wallets) {
        waiting.removeIf([&](const QDBusMessage &call) {
            return call.service() == name;
        });
    }
}

// ---- applications

void Service::application(const Caller &caller, std::function<void(identity::Application)> then)
{
    const std::vector<identity::Application> candidates = identity::applicationsOf(caller.executable);
    if (candidates.size() < 2) {
        then(candidates.empty() ? identity::Application() : candidates.front());
        return;
    }
    std::vector<std::string> ids;
    for (const identity::Application &candidate : candidates)
        ids.push_back(candidate.id);
    m_worker.run(
        this,
        [uid = caller.uid, ids](Vault &vault) {
            return vault.chooseApp(uid, ids);
        },
        [candidates, then = std::move(then)](const std::string &chosen) {
            for (const identity::Application &candidate : candidates) {
                if (candidate.id == chosen) {
                    then(candidate);
                    return;
                }
            }
            then({});
        });
}

void Service::keyRequest(const QDBusMessage &message, KeyRequest::Action action, const QString &name, const QString &reason,
                         const QVariantMap &options)
{
    identify(message, [=, this](const Caller &caller, const QDBusMessage &call) {
        if (!validName(name) || !validReason(reason)) {
            fail(call, Refusal::InvalidArgument, u"Name: 1 to 64 of a-z 0-9 . _ -; reason: one line of up to 200 characters"_s);
            return;
        }
        application(caller, [=, this](const identity::Application &application) {
            if (application.id.empty()) {
                qCInfo(lcService) << "refused a request of process" << caller.pid << "without an identity:"
                                  << (caller.executable.empty() ? "unknown program" : caller.executable.c_str());
                fail(call, Refusal::Denied, u"Not an installed application with a desktop entry"_s);
                return;
            }
            if (m_locked.contains(caller.uid) || m_prompts.contains(caller.uid)) {
                if (m_locked.contains(caller.uid))
                    fail(call, Refusal::Denied, u"The screen is locked"_s);
                else
                    fail(call, Refusal::Busy, u"Another request is being answered"_s);
                return;
            }
            Prompt::Request request;
            request.key.action = action;
            request.key.app = application.id;
            request.key.name = name.toStdString();
            request.key.recoverable = options.value(u"recoverable"_s, true).toBool();
            request.key.replaceLost = options.value(u"replace-lost"_s, false).toBool();
            request.application = application;
            request.uid = caller.uid;
            request.pid = caller.pid;
            request.reason = reason;
            auto *prompt = new Prompt(
                request, m_worker, m_bus,
                [this, uid = caller.uid, action, call](const Prompt::Outcome &outcome) {
                    m_prompts.remove(uid);
                    if (outcome.refusal)
                        fail(call, *outcome.refusal, outcome.text);
                    else if (!outcome.answer.ok())
                        fail(call, outcome.answer);
                    else if (action == KeyRequest::Delete)
                        reply(call);
                    else
                        replySecret(call, *outcome.secret);
                    if (outcome.ok() && action != KeyRequest::Get)
                        changed();
                },
                this);
            m_prompts.insert(caller.uid, {prompt, call.service(), options.value(u"cancellation-id"_s).toString()});
            watch(call.service());
            prompt->start([this, uid = caller.uid] {
                return m_agents.value(uid);
            });
        });
    });
}

void Service::storeKey(const QDBusMessage &message, const QString &name, const QDBusUnixFileDescriptor &key,
                       const QVariantMap &options)
{
    identify(message, [=, this](const Caller &caller, const QDBusMessage &call) {
        if (!validName(name)) {
            fail(call, Refusal::InvalidArgument, u"Name: 1 to 64 of a-z 0-9 . _ -"_s);
            return;
        }
        application(caller, [=, this](const identity::Application &application) {
            if (application.id.empty()) {
                qCInfo(lcService) << "refused a key of process" << caller.pid << "without an identity:"
                                  << (caller.executable.empty() ? "unknown program" : caller.executable.c_str());
                fail(call, Refusal::Denied, u"Not an installed application with a desktop entry"_s);
                return;
            }
            if (m_locked.contains(caller.uid)) {
                fail(call, Refusal::Denied, u"The screen is locked"_s);
                return;
            }
            KeyRequest request;
            request.app = application.id;
            request.name = name.toStdString();
            request.recoverable = options.value(u"recoverable"_s, true).toBool();
            readSecrets(call, {key}, [this, call, uid = caller.uid, request](std::vector<Secret> secrets) {
                m_worker.run(
                    this,
                    [uid, request, secret = std::make_shared<Secret>(std::move(secrets[0]))](Vault &vault) {
                        return vault.storeKey(uid, request, *secret);
                    },
                    [this, call](const Answer &answer) {
                        if (!answer.ok()) {
                            fail(call, answer);
                            return;
                        }
                        reply(call);
                        changed();
                    });
            });
        });
    });
}

void Service::listKeys(const QDBusMessage &message)
{
    identify(message, [this](const Caller &caller, const QDBusMessage &call) {
        application(caller, [this, uid = caller.uid, call](const identity::Application &application) {
            if (application.id.empty()) {
                fail(call, Refusal::Denied, u"Not an installed application with a desktop entry"_s);
                return;
            }
            m_worker.run(
                this,
                [uid, app = application.id](Vault &vault) {
                    QList<KeyInfo> keys;
                    vault.list(uid, app, [&](const Vault::Listed &listed) {
                        keys.append({QString::fromStdString(listed.key->name),
                                     {{u"type"_s, QString::fromStdString(listed.key->type)},
                                      {u"created"_s, qlonglong(listed.key->created)},
                                      {u"recoverable"_s, listed.key->recoverable},
                                      {u"lost"_s, listed.lost}}});
                    });
                    return keys;
                },
                [this, call](const QList<KeyInfo> &keys) {
                    reply(call, {QVariant::fromValue(keys)});
                });
        });
    });
}

void Service::capabilities(const QDBusMessage &message)
{
    identify(message, [this](const Caller &caller, const QDBusMessage &call) {
        m_worker.run(
            this,
            [uid = caller.uid](Vault &vault) {
                return vault.status(uid);
            },
            [this, call](const Vault::Status &status) {
                const auto name = [](backend::Level level) {
                    return level == backend::Level::Hardware ? u"hardware"_s : level == backend::Level::Software ? u"software"_s : u"none"_s;
                };
                reply(call, {QVariantMap{{u"version"_s, 1u},
                                         {u"pin"_s, name(status.capabilities.pin)},
                                         {u"finger"_s, name(status.capabilities.finger)},
                                         {u"pin-set"_s, status.setUp},
                                         {u"recovery-set"_s, status.setUp},
                                         {u"store-key"_s, status.canStore}}});
            });
    });
}

void Service::cancel(const QDBusMessage &call, const QString &cancellationId)
{
    for (const Active &active : std::as_const(m_prompts)) {
        if (active.prompt && !cancellationId.isEmpty() && active.caller == call.service()
            && active.cancellationId == cancellationId) {
            active.prompt->cancel(Refusal::Cancelled, u"Cancelled by the application"_s);
            return;
        }
    }
}

// ---- agents

void Service::registerAgent(const QDBusMessage &message, const QString &path)
{
    identify(message, [this, path](const Caller &caller, const QDBusMessage &call) {
        if (!identity::matches(caller.executable, m_config.agents)) {
            fail(call, Refusal::Denied, u"This program may not ask for the PIN"_s);
            return;
        }
        m_agents.insert(caller.uid, {call.service(), path});
        watch(call.service());
        reply(call);
    });
}

void Service::unregisterAgent(const QDBusMessage &call)
{
    for (auto it = m_agents.begin(); it != m_agents.end();)
        it = it->first == call.service() ? m_agents.erase(it) : std::next(it);
    const QList<Active> prompts = m_prompts.values();
    for (const Active &active : prompts) {
        if (active.prompt && active.prompt->agent().first == call.service())
            active.prompt->cancel(Refusal::Unavailable, u"The prompt went away"_s);
    }
}

void Service::submitPin(const QDBusMessage &call, const QString &id, const QDBusUnixFileDescriptor &pin)
{
    // the unique name of the agent that was asked is all the identification it takes
    for (const Active &active : std::as_const(m_prompts)) {
        if (!active.prompt || active.prompt->id() != id || active.prompt->agent().first != call.service())
            continue;
        call.setDelayedReply(true);
        readSecrets(call, {pin}, [this, call, prompt = active.prompt](std::vector<Secret> secrets) {
            if (prompt)
                prompt->submitPin(std::move(secrets[0]));
            reply(call);
        });
        return;
    }
}

void Service::cancelPrompt(const QDBusMessage &call, const QString &id)
{
    for (const Active &active : std::as_const(m_prompts)) {
        if (active.prompt && active.prompt->id() == id && active.prompt->agent().first == call.service()) {
            active.prompt->cancel(Refusal::Cancelled, u"Cancelled by the user"_s);
            return;
        }
    }
}

// ---- screen lock

void Service::sessionChanged(const QString &interface, const QVariantMap &changed, const QStringList &, const QDBusMessage &message)
{
    if (interface != LogindSession || !changed.contains(u"LockedHint"_s))
        return;
    const bool isLocked = changed.value(u"LockedHint"_s).toBool();
    auto ask = QDBusMessage::createMethodCall(LogindService, message.path(), Properties, u"Get"_s);
    ask << LogindSession << u"User"_s;
    auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(ask), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, isLocked, watcher] {
        watcher->deleteLater();
        const QDBusPendingReply<QDBusVariant> reply = *watcher;
        if (reply.isError())
            return;
        const auto user = reply.value().variant().value<QDBusArgument>();
        uint uid = 0;
        QDBusObjectPath path;
        user.beginStructure();
        user >> uid >> path;
        user.endStructure();
        if (isLocked)
            locked(uid);
        else
            m_locked.remove(uid);
    });
}

void Service::locked(uint32_t uid)
{
    m_locked.insert(uid);
    if (const auto it = m_prompts.constFind(uid); it != m_prompts.constEnd() && it->prompt)
        it->prompt->cancel(Refusal::Cancelled, u"The screen was locked"_s);
    signal(ServiceName, u"Locked"_s);
}

// ---- wallet

void Service::walletPassword(const QDBusMessage &message)
{
    identify(message, [this](const Caller &caller, const QDBusMessage &call) {
        if (!identity::matches(caller.executable, m_config.wallets)) {
            fail(call, Refusal::Denied, u"This program is not the wallet"_s);
            return;
        }
        askWallet(caller.uid, call);
    });
}

void Service::askWallet(uint32_t uid, const QDBusMessage &call)
{
    if (const auto open = m_worker.openWallet(uid)) {
        replySecret(call, *open);
        return;
    }
    struct Password {
        Answer answer;
        std::shared_ptr<Secret> secret;
    };
    m_worker.run(
        this,
        [uid](Vault &vault) {
            Password password{{}, std::make_shared<Secret>()};
            password.answer = vault.walletPassword(uid, *password.secret);
            return password;
        },
        [this, uid, call](const Password &password) {
            if (password.answer.ok()) {
                replySecret(call, *password.secret);
            } else if (password.answer.result != Result::Waiting) {
                fail(call, password.answer);
            } else if (m_wallets[uid].size() >= MaxWaitingWallets) {
                fail(call, Refusal::Busy, u"Too many requests are waiting"_s);
            } else {
                watch(call.service());
                m_wallets[uid].append(call);
            }
        });
}

void Service::answerWallets(uint32_t uid)
{
    const QList<QDBusMessage> waiting = m_wallets.take(uid);
    for (const QDBusMessage &call : waiting)
        askWallet(uid, call);
}

// ---- login

UnlockSocket::Handler Service::loginHandler()
{
    return [this](uint32_t uid, wire::Message request, std::function<void(UnlockSocket::Reply)> reply) {
        Secret pin(request.get(wire::Tag::Pin));
        if (request.is(wire::Type::Login)) {
            login({uid, std::move(reply), std::move(pin)});
        } else if (request.is(wire::Type::ChangePin)) {
            m_worker.run(
                this,
                [uid, old = Secret(request.get(wire::Tag::OldPin)), pin = std::move(pin)](Vault &vault) {
                    return vault.changePin(uid, old, pin);
                },
                [this, uid, reply = std::move(reply)](const Answer &answer) {
                    if (answer.result == Result::LockedOut)
                        loginAnswered(uid, answer);
                    reply(replyOf(answer));
                });
        } else {
            reply({wire::Status::Ok, 0});
            m_worker.run(
                this,
                [uid, pin = std::move(pin)](Vault &vault) {
                    vault.prepareSetup(uid, pin);
                    return Answer{};
                },
                [this](const Answer &) {
                    changed();
                });
        }
    };
}

UnlockSocket::IsLockScreen Service::lockScreenCheck() const
{
    return [patterns = m_config.unlockers](const Peer &peer) {
        const Fd process(int(syscall(SYS_pidfd_open, peer.pid, 0)));
        return process && identity::matches(identity::executableOf(peer.pid, process.get()), patterns);
    };
}

void Service::login(Login login)
{
    Secret text = std::move(login.text);
    login.text = m_starting ? text.clone() : Secret();
    const uint32_t uid = login.uid;
    // the answer comes through the event loop, after this
    m_logins.emplace(m_worker.login(uid, std::move(text)), std::move(login));
}

void Service::loginAnswered(uint32_t uid, const Answer &answer)
{
    if (answer.result == Result::NotSetUp)
        return;
    setLockScreen(uid, answer.result == Result::Unavailable, answer.result == Result::LockedOut ? answer.seconds : 0);
    // a code opens as well, and says nothing about the backend
    if (answer.ok())
        updateCodeNeeded(uid, false);
    changed();
}

void Service::updateCodeNeeded(uint32_t uid, bool probe)
{
    m_worker.run(
        this,
        [uid, probe](Vault &vault) {
            if (probe)
                vault.probe(uid);
            return vault.codeNeeded(uid);
        },
        [this, uid](bool needed) {
            LockScreen &screen = m_lockScreens[uid];
            const bool was = screen.codeNeeded;
            setLockScreen(uid, needed, uint32_t((screen.lockedOut.remainingTime() + 999) / 1000));
            if (was != needed)
                changed();
        });
}

void Service::setLockScreen(uint32_t uid, bool codeNeeded, uint32_t seconds)
{
    const bool isNew = !m_lockScreens.contains(uid);
    LockScreen &screen = m_lockScreens[uid];
    if (isNew) {
        screen.lockoutEnd.setSingleShot(true);
        screen.probe.setSingleShot(true);
        connect(&screen.lockoutEnd, &QTimer::timeout, this, [this] {
            signal(ServiceName + u".LockScreen"_s, u"StateChanged"_s);
        });
        connect(&screen.probe, &QTimer::timeout, this, [this, uid] {
            updateCodeNeeded(uid, true);
        });
    }
    const bool different = screen.codeNeeded != codeNeeded || seconds || !screen.lockedOut.hasExpired();
    screen.codeNeeded = codeNeeded;
    const qint64 ms = qint64(std::min<uint32_t>(seconds, 7 * 86400)) * 1000;
    screen.lockedOut.setRemainingTime(ms);
    if (seconds)
        screen.lockoutEnd.start(int(ms));
    else
        screen.lockoutEnd.stop();
    if (codeNeeded)
        screen.probe.start(ProbeMs);
    else
        screen.probe.stop();
    if (different)
        signal(ServiceName + u".LockScreen"_s, u"StateChanged"_s);
}

void Service::lockScreenState(const QDBusMessage &message)
{
    identify(message, [this](const Caller &caller, const QDBusMessage &call) {
        const auto it = m_lockScreens.find(caller.uid);
        const bool known = it != m_lockScreens.end();
        const qint64 left = known ? it->second.lockedOut.remainingTime() : 0;
        // someone looks at the lock screen now: it should not ask for the code because of what was true some seconds ago
        if (known && it->second.codeNeeded && !left && it->second.nextProbe.hasExpired()) {
            it->second.nextProbe.setRemainingTime(1000);
            updateCodeNeeded(caller.uid, true);
        }
        reply(call, {QVariantMap{{u"locked-out"_s, uint((left + 999) / 1000)}, {u"code-needed"_s, known && it->second.codeNeeded}}});
    });
}

bool Service::maySetUp(const Caller &caller) const
{
    return identity::matches(caller.executable, m_config.setups);
}
}
