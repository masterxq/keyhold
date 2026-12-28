// SPDX-License-Identifier: GPL-3.0-or-later
#include "worker.h"
#include "secretfd.h"

#include <systemd/sd-daemon.h>
#include <unistd.h>

namespace keyhold
{
Worker::Worker(Settings settings, Account &account, QObject *parent)
    : QObject(parent)
    , m_account(account)
{
    settings.walletOpened = [this](uint32_t uid) {
        m_users.insert(uid);
        copyWallet(uid);
        // kept before anyone hears of it
        keepSessions();
        QMetaObject::invokeMethod(this, [this, uid] {
            Q_EMIT walletOpened(uid);
        });
    };
    settings.walletClosed = [this](uint32_t uid) {
        const std::lock_guard lock(m_walletLock);
        m_wallets.erase(uid);
    };
    m_vault = std::make_unique<Vault>(std::move(settings), account);
    m_inside.moveToThread(&m_thread);
    m_thread.start();
}

Worker::~Worker()
{
    m_thread.quit();
    m_thread.wait();
}

void Worker::post(std::function<void()> work)
{
    QMetaObject::invokeMethod(&m_inside, [this, work = std::move(work)] {
        work();
        keepSessions();
    });
}

quint64 Worker::login(uint32_t uid, Secret text)
{
    const quint64 number = ++m_logins;
    auto shared = std::make_shared<Secret>(std::move(text));
    post([this, uid, number, shared] {
        bool answered = false;
        const auto answer = [&](const Answer &result) {
            answered = true;
            QMetaObject::invokeMethod(this, [this, number, result] {
                Q_EMIT loginAnswered(number, result);
            });
        };
        try {
            m_vault->login(uid, *shared, answer);
        } catch (const std::bad_alloc &) {
            if (!answered)
                answer({Result::Unavailable});
        }
    });
    return number;
}

void Worker::restoreSession(uint32_t uid, const std::string &name, Secret session)
{
    auto shared = std::make_shared<Secret>(std::move(session));
    post([this, uid, name, shared] {
        m_vault->restoreSession(uid, *shared);
        m_users.insert(uid);
        copyWallet(uid);
        m_kept[uid] = {name, crypto::hash(*shared, 32)};
    });
}

void Worker::copyWallet(uint32_t uid)
{
    Secret password;
    if (!m_vault->unlocked(uid) || !m_vault->walletPassword(uid, password).ok())
        return;
    const std::lock_guard lock(m_walletLock);
    m_wallets[uid] = {std::move(password), m_account.name(uid)};
}

std::optional<Secret> Worker::openWallet(uint32_t uid) const
{
    const std::lock_guard lock(m_walletLock);
    const auto it = m_wallets.find(uid);
    // the vault finds out what another name means
    if (it == m_wallets.end() || it->second.account != m_account.name(uid))
        return {};
    return it->second.password.clone();
}

void Worker::keepSessions()
{
    static const bool possible = getenv("NOTIFY_SOCKET");
    if (!possible)
        return;
    for (const uint32_t uid : m_users) {
        const Secret session = m_vault->session(uid);
        const Bytes digest = crypto::hash(session, 32);
        Kept &kept = m_kept[uid];
        if (session.empty() && !kept.name.empty()) {
            sd_notifyf(0, "FDSTOREREMOVE=1\nFDNAME=%s", kept.name.c_str());
            kept = {};
        }
        if (kept.digest == digest || session.empty())
            continue;
        const Fd fd = secretMemfd(session);
        const std::string name = "session-" + std::to_string(uid) + '-' + std::to_string(getpid()) + '-' + std::to_string(++m_serial);
        const int raw = fd.get();
        if (raw < 0 || sd_pid_notifyf_with_fds(0, 0, &raw, 1, "FDSTORE=1\nFDPOLL=0\nFDNAME=%s", name.c_str()) <= 0)
            continue;
        if (!kept.name.empty())
            sd_notifyf(0, "FDSTOREREMOVE=1\nFDNAME=%s", kept.name.c_str());
        kept = {name, digest};
    }
}
}
