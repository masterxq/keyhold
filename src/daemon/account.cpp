// SPDX-License-Identifier: GPL-3.0-or-later
#include "account.h"
#include "channel.h"

#include <pwd.h>

namespace keyhold
{
using wire::Message;
using wire::Status;
using wire::Tag;
using wire::Type;

namespace
{
constexpr int TimeoutMs = 15000;

Status ask(const std::string &path, const Message &request, std::optional<Message> *reply = nullptr)
{
    Channel channel = Channel::connect(path);
    auto answer = channel ? channel.call(request, TimeoutMs) : std::nullopt;
    const Status status = answer ? answer->status() : Status::Unavailable;
    if (reply)
        *reply = std::move(answer);
    return status == Status::Ok || status == Status::WrongPin ? status : Status::Unavailable;
}
}

AccountState AccountHelper::state(uint32_t uid)
{
    Message request(Type::AccountState);
    request.add(Tag::User, uid);
    std::optional<Message> reply;
    if (ask(m_path, request, &reply) != Status::Ok)
        return AccountState::Unknown;
    const auto has = reply->number(Tag::HasPassword);
    return !has ? AccountState::Unknown : *has ? AccountState::HasPassword : AccountState::NoPassword;
}

Status AccountHelper::check(uint32_t uid, const Secret &password)
{
    Message request(Type::AccountCheck);
    request.add(Tag::User, uid).add(Tag::Pin, password);
    return ask(m_path, request);
}

Status AccountHelper::setLogin(uint32_t uid, const std::string &hash)
{
    Message request(Type::AccountLogin);
    request.add(Tag::User, uid).add(Tag::Hash, view(hash));
    return ask(m_path, request);
}

Status AccountHelper::hasLogin(uint32_t uid, const std::string &hash)
{
    Message request(Type::AccountHasLogin);
    request.add(Tag::User, uid).add(Tag::Hash, view(hash));
    return ask(m_path, request);
}

std::string AccountHelper::name(uint32_t uid)
{
    char buffer[4096];
    passwd entry;
    passwd *found = nullptr;
    return getpwuid_r(uid, &entry, buffer, sizeof buffer, &found) == 0 && found ? found->pw_name : std::string();
}
}
