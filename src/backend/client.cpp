// SPDX-License-Identifier: GPL-3.0-or-later
#include "client.h"

#include <poll.h>
#include <sys/eventfd.h>

#include <algorithm>

namespace keyhold::backend
{
using wire::Message;
using wire::Tag;
using wire::Type;

Client::Client(std::string socketPath, int timeoutMs)
    : m_path(std::move(socketPath))
    , m_timeoutMs(timeoutMs)
    , m_wake(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK))
{
}

bool Client::connected()
{
    if (!m_channel) {
        m_events.clear();
        m_channel = Channel::connect(m_path);
    }
    return bool(m_channel);
}

std::optional<Message> Client::call(Message &request)
{
    if (!connected() || !m_channel.send(request)) {
        m_channel.close();
        return {};
    }
    // the user waits for these before he sees anything
    const bool quick = request.is(Type::Capabilities) || request.is(Type::Begin) || request.is(Type::CancelOperation)
        || request.is(Type::AwaitFinger);
    const int limit = m_hangs && *m_hangs ? 1000 : quick ? 3000 : m_timeoutMs;
    for (;;) {
        auto reply = m_channel.receive(std::min(m_timeoutMs, limit));
        if (m_hangs)
            *m_hangs = !reply;
        if (!reply)
            return {};
        if (reply->is(Type::FingerEvent)) {
            m_events.push_back(FingerEvent(reply->number(Tag::Event).value_or(0)));
            continue;
        }
        if (reply->type() == (request.type() | uint16_t(Type::Reply)) && reply->id() == request.id())
            return reply;
        m_channel.close();
        return {};
    }
}

Status Client::capabilities(Capabilities &capabilities)
{
    Message request(Type::Capabilities, ++m_lastId);
    const auto reply = call(request);
    capabilities = {};
    if (!reply)
        return Status::Unavailable;
    capabilities.pin = Level(reply->number(Tag::PinLevel).value_or(0));
    capabilities.finger = Level(reply->number(Tag::FingerLevel).value_or(0));
    capabilities.fingerState = FingerState(reply->number(Tag::FingerState).value_or(0));
    return reply->status();
}

static Outcome outcomeOf(const std::optional<Message> &reply)
{
    if (!reply)
        return {Status::Unavailable};
    return {reply->status(), reply->number(Tag::Seconds).value_or(0)};
}

Outcome Client::enrollPin(uint32_t account, const Secret &pin, View current, Bytes &credential)
{
    Message request(Type::EnrollPin, ++m_lastId);
    request.add(Tag::User, account).add(Tag::Pin, pin).add(Tag::Credential, current);
    const auto reply = call(request);
    if (reply && reply->status() == Status::Ok)
        credential = reply->bytes(Tag::Credential);
    return outcomeOf(reply);
}

Status Client::retirePin(View credential, View current)
{
    Message request(Type::RetirePin, ++m_lastId);
    request.add(Tag::Credential, credential).add(Tag::CurrentCredential, current);
    return outcomeOf(call(request)).status;
}

Status Client::seal(Method method, View credential, const Secret &secret, Bytes &blob)
{
    Message request(Type::Seal, ++m_lastId);
    request.add(Tag::Method, uint32_t(method)).add(Tag::Credential, credential).add(Tag::Payload, secret);
    const auto reply = call(request);
    if (reply && reply->status() == Status::Ok)
        blob = reply->bytes(Tag::Blob);
    return outcomeOf(reply).status;
}

Status Client::begin(View blob, uint32_t &operation)
{
    Message request(Type::Begin, ++m_lastId);
    request.add(Tag::Blob, blob);
    const auto reply = call(request);
    if (reply)
        operation = reply->number(Tag::Operation).value_or(0);
    return outcomeOf(reply).status;
}

Outcome Client::authorizePin(uint32_t operation, View credential, const Secret &pin)
{
    Message request(Type::AuthorizePin, ++m_lastId);
    request.add(Tag::Operation, operation).add(Tag::Credential, credential).add(Tag::Pin, pin);
    return outcomeOf(call(request));
}

Status Client::awaitFinger(uint32_t operation)
{
    Message request(Type::AwaitFinger, ++m_lastId);
    request.add(Tag::Operation, operation);
    return outcomeOf(call(request)).status;
}

Status Client::finish(uint32_t operation, Secret &secret)
{
    Message request(Type::Finish, ++m_lastId);
    request.add(Tag::Operation, operation);
    const auto reply = call(request);
    if (reply && reply->status() == Status::Ok)
        secret = Secret(reply->get(Tag::Payload));
    return outcomeOf(reply).status;
}

void Client::cancel(uint32_t operation)
{
    Message request(Type::CancelOperation, ++m_lastId);
    request.add(Tag::Operation, operation);
    call(request);
}

FingerEvent Client::nextEvent(int timeoutMs)
{
    if (!m_events.empty()) {
        const FingerEvent event = m_events.front();
        m_events.pop_front();
        return event;
    }
    if (!m_channel)
        return FingerEvent::Unavailable;
    pollfd fds[2] = {{m_channel.fd(), POLLIN, 0}, {m_wake.get(), POLLIN, 0}};
    if (poll(fds, 2, timeoutMs) <= 0)
        return FingerEvent::None;
    if (fds[1].revents) {
        m_channel.close();
        return FingerEvent::Unavailable;
    }
    const auto message = m_channel.receive(0);
    if (!message)
        return FingerEvent::Unavailable;
    return message->is(Type::FingerEvent) ? FingerEvent(message->number(Tag::Event).value_or(0)) : FingerEvent::None;
}

void Client::interrupt()
{
    eventfd_write(m_wake.get(), 1);
}
}
