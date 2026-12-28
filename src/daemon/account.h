// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "secret.h"
#include "wire.h"

namespace keyhold
{
enum class AccountState { Unknown, NoPassword, HasPassword };

/// The account as the system knows it, in /etc/shadow.
class Account
{
public:
    virtual ~Account() = default;
    virtual AccountState state(uint32_t uid) = 0;
    /// Ok, WrongPin or Unavailable.
    virtual wire::Status check(uint32_t uid, const Secret &password) = 0;
    /// Puts this hash in place of the password, also in the copies the system keeps, unless it is there already.
    virtual wire::Status setLogin(uint32_t uid, const std::string &hash) = 0;
    /// Whether this hash is there: Ok, WrongPin or Unavailable.
    virtual wire::Status hasLogin(uint32_t uid, const std::string &hash) = 0;
    /// Empty: there is no such user.
    virtual std::string name(uint32_t uid) = 0;
};

/// Asks keyhold-account.
class AccountHelper : public Account
{
public:
    explicit AccountHelper(std::string socketPath)
        : m_path(std::move(socketPath))
    {
    }
    AccountState state(uint32_t uid) override;
    wire::Status check(uint32_t uid, const Secret &password) override;
    wire::Status setLogin(uint32_t uid, const std::string &hash) override;
    wire::Status hasLogin(uint32_t uid, const std::string &hash) override;
    std::string name(uint32_t uid) override;

private:
    std::string m_path;
};
}
