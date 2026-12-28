// SPDX-License-Identifier: GPL-3.0-or-later
#include "account.h"
#include "channel.h"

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

Status AccountHelper::check(uint32_t uid, const Secret &pin)
{
    Message request(Type::AccountCheck);
    request.add(Tag::User, uid).add(Tag::Pin, pin);
    return ask(m_path, request);
}

Status AccountHelper::change(uint32_t uid, const Secret &old, const Secret &pin)
{
    Message request(Type::AccountChange);
    request.add(Tag::User, uid).add(Tag::OldPin, old).add(Tag::Pin, pin);
    return ask(m_path, request);
}
}
