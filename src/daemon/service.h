// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "config.h"
#include "prompt.h"
#include "unlocksocket.h"

#include <QDBusConnection>
#include <QDBusObjectPath>
#include <QDBusServiceWatcher>
#include <QDBusUnixFileDescriptor>
#include <QDeadlineTimer>
#include <QHash>
#include <QSet>

namespace keyhold
{
/// Someone on the bus, as the bus and the kernel describe him.
struct Caller {
    uint32_t uid = 0;
    uint32_t pid = 0;
    std::string executable; ///< empty: cannot be told for sure
};

/// The object on the system bus: finds out who calls, keeps order among the requests, and passes the work on. The
/// interfaces are in the adaptors (interfaces.h).
class Service : public QObject
{
    Q_OBJECT
public:
    Service(const Config &config, Worker &worker, QDBusConnection bus);
    /// False: the name is taken or there is no bus.
    bool start();
    UnlockSocket::Handler loginHandler();
    UnlockSocket::IsLockScreen lockScreenCheck() const;

    using WithCaller = std::function<void(const Caller &caller, const QDBusMessage &call)>;
    /// Marks the call as answered later and finds out who made it.
    void identify(const QDBusMessage &call, WithCaller then);
    void reply(const QDBusMessage &call, const QList<QVariant> &arguments = {});
    /// With the secret in a pipe.
    void replySecret(const QDBusMessage &call, View secret);
    void fail(const QDBusMessage &call, const Answer &answer);
    void fail(const QDBusMessage &call, Refusal refusal, const QString &text);
    /// Reads secrets from the descriptors, then goes on; answers InvalidArgument itself.
    void readSecrets(const QDBusMessage &call, const QList<QDBusUnixFileDescriptor> &from,
                     std::function<void(std::vector<Secret>)> then);

    // applications
    void keyRequest(const QDBusMessage &call, KeyRequest::Action action, const QString &name, const QString &reason,
                    const QVariantMap &options);
    void storeKey(const QDBusMessage &call, const QString &name, const QDBusUnixFileDescriptor &key, const QVariantMap &options);
    void listKeys(const QDBusMessage &call);
    void capabilities(const QDBusMessage &call);
    void cancel(const QDBusMessage &call, const QString &cancellationId);
    // agents
    void registerAgent(const QDBusMessage &call, const QString &path);
    void unregisterAgent(const QDBusMessage &call);
    void submitPin(const QDBusMessage &call, const QString &prompt, const QDBusUnixFileDescriptor &pin);
    void cancelPrompt(const QDBusMessage &call, const QString &prompt);
    // wallet
    void walletPassword(const QDBusMessage &call);

    // lock screen
    void lockScreenState(const QDBusMessage &call);

    /// One of the programs in Setups=.
    bool maySetUp(const Caller &caller) const;
    /// Not all backends answered since the start, and it is too early to call that a failure.
    bool starting() const { return m_starting; }
    /// Has missing files fetched by the unit of the device, and tries the default backend.
    void tryBackend(std::function<void(bool works)> then);
    Worker &worker() { return m_worker; }
    void changed();

private Q_SLOTS:
    void sessionChanged(const QString &interface, const QVariantMap &changed, const QStringList &invalidated,
                        const QDBusMessage &message);
    void jobRemoved(uint id, const QDBusObjectPath &job, const QString &unit, const QString &result);

private:
    /// The application behind an executable; empty id: none.
    void application(const Caller &caller, std::function<void(identity::Application)> then);
    void gone(const QString &name);
    void answerWallets(uint32_t uid);
    void askWallet(uint32_t uid, const QDBusMessage &call);
    void locked(uint32_t uid);
    void loginAnswered(uint32_t uid, const Answer &answer);
    /// Goes on as soon as the backends answer, or when the time is up.
    void awaitBackends(QDeadlineTimer until, std::function<void()> then);
    void started();
    /// Brings what the lock screen shows in line with the vault, and looks again as long as the code is needed.
    void updateCodeNeeded(uint32_t uid, bool probe);
    void setLockScreen(uint32_t uid, bool codeNeeded, uint32_t seconds);
    void signal(const QString &interface, const QString &name);
    void watch(const QString &name);

    Config m_config;
    Worker &m_worker;
    QDBusConnection m_bus;
    QDBusServiceWatcher m_watcher;

    struct Active {
        QPointer<Prompt> prompt;
        QString caller;
        QString cancellationId;
    };
    QHash<uint32_t, Active> m_prompts; ///< one per user
    QHash<uint32_t, Prompt::Agent> m_agents;
    QSet<uint32_t> m_locked; ///< users whose screen is locked
    struct LockScreen {
        bool codeNeeded = false;
        QDeadlineTimer lockedOut{0};
        QTimer lockoutEnd;
        QTimer probe;
        QDeadlineTimer nextProbe{0}; ///< for those who ask
    };
    std::map<uint32_t, LockScreen> m_lockScreens;
    struct Login {
        uint32_t uid;
        std::function<void(UnlockSocket::Reply)> reply;
        Secret text; ///< only while starting
    };
    std::map<quint64, Login> m_logins;
    void login(Login login);
    bool m_starting = true;
    std::vector<Login> m_early; ///< for a backend that does not answer yet
    QHash<QString, std::function<void()>> m_jobs; ///< of systemd
    QHash<uint32_t, QList<QDBusMessage>> m_wallets; ///< calls that wait for the first unlock
};
}
