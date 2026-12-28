// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "secret.h"
#include "wire.h"

namespace keyhold
{
enum class AccountState { Unknown, NoPassword, HasPassword };

/// The password of the account, as the login sees it.
class Account
{
public:
    virtual ~Account() = default;
    virtual AccountState state(uint32_t uid) = 0;
    /// Ok, WrongPin or Unavailable.
    virtual wire::Status check(uint32_t uid, const Secret &pin) = 0;
    /// The same; Unavailable also when it is not known whether it happened.
    virtual wire::Status change(uint32_t uid, const Secret &old, const Secret &pin) = 0;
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
    wire::Status check(uint32_t uid, const Secret &pin) override;
    wire::Status change(uint32_t uid, const Secret &old, const Secret &pin) override;

private:
    std::string m_path;
};
}
