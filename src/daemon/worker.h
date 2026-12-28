// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "vault.h"

#include <QObject>
#include <QPointer>
#include <QThread>

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>

namespace keyhold
{
/// Runs everything that touches the vault in one thread of its own, in order.
class Worker : public QObject
{
    Q_OBJECT
public:
    Worker(Settings settings, Account &account, QObject *parent = nullptr);
    ~Worker() override;

    /// Runs the job with the vault and then, in the caller's thread, done with its result, unless the receiver is gone.
    template<typename Job, typename Done>
    void run(QObject *receiver, Job job, Done done)
    {
        // Both may own secrets, which do not copy
        auto sharedJob = std::make_shared<Job>(std::move(job));
        auto sharedDone = std::make_shared<Done>(std::move(done));
        post([this, target = QPointer<QObject>(receiver), sharedJob, sharedDone]() mutable {
            using Returned = decltype((*sharedJob)(*m_vault));
            auto result = std::make_shared<Returned>(attempt<Returned>(*sharedJob));
            sharedJob.reset();
            QMetaObject::invokeMethod(this, [target, sharedDone, result] {
                if (target)
                    (*sharedDone)(std::move(*result));
            });
        });
    }

    /// What an earlier instance left with systemd under this name.
    void restoreSession(uint32_t uid, const std::string &name, Secret session);

    /// Vault::login(); the answer comes with the signal of this number.
    quint64 login(uint32_t uid, Secret text);

    /// The password of an open wallet, without a turn in the queue: a slow backend must not hold up the wallet.
    std::optional<Secret> openWallet(uint32_t uid) const;

Q_SIGNALS:
    void walletOpened(uint uid);
    /// The answer to a login, while the rest of it may still go on.
    void loginAnswered(quint64 number, keyhold::Answer answer);

private:
    void post(std::function<void()> work);
    /// Leaves the sessions with systemd, where they changed.
    void keepSessions();

    template<typename Returned, typename Job>
    Returned attempt(Job &job)
    {
        try {
            return job(*m_vault);
        } catch (const std::bad_alloc &) {
            // too little memory for Argon2 right now; default is an answer that says try again
            return outOfMemory<Returned>();
        }
    }
    template<typename Returned>
    static Returned outOfMemory()
    {
        Returned result{};
        if constexpr (requires { result.answer.result; })
            result.answer.result = Result::Unavailable;
        else if constexpr (requires { result.result; })
            result.result = Result::Unavailable;
        return result;
    }

    Account &m_account;
    std::unique_ptr<Vault> m_vault;
    QThread m_thread;
    QObject m_inside; ///< lives in the thread
    struct Kept {
        std::string name;
        Bytes digest;
    };
    std::map<uint32_t, Kept> m_kept;
    std::set<uint32_t> m_users;
    unsigned m_serial = 0;
    quint64 m_logins = 0;
    mutable std::mutex m_walletLock;
    struct Wallet {
        Secret password;
        std::string account;
    };
    std::map<uint32_t, Wallet> m_wallets;
    void copyWallet(uint32_t uid);
};
}
