// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "backend.h"
#include "channel.h"

#include <deque>

namespace keyhold::backend
{
/// The keyholdd side of the backend protocol. Blocking; one object belongs to one thread, apart from interrupt().
/// A backend that is gone, hangs or talks nonsense is Unavailable, never anything worse.
class Client
{
public:
    explicit Client(std::string socketPath, int timeoutMs = 10000);
    /// Shared by the clients of one backend: after one of them waited in vain, the others wait a second at most, until
    /// there is an answer again. So a dead backend holds up nothing for long.
    void setPatience(std::shared_ptr<bool> hangs) { m_hangs = std::move(hangs); }

    Status capabilities(Capabilities &capabilities);
    Outcome enrollPin(uint32_t account, const Secret &pin, View current, Bytes &credential);
    Status retirePin(View credential, View current);
    Status seal(Method method, View credential, const Secret &secret, Bytes &blob);
    Status begin(View blob, uint32_t &operation);
    Outcome authorizePin(uint32_t operation, View credential, const Secret &pin);
    Status awaitFinger(uint32_t operation);
    Status finish(uint32_t operation, Secret &secret);
    void cancel(uint32_t operation);

    /// The next finger event; None when the time is up. Unavailable also when the backend goes away.
    FingerEvent nextEvent(int timeoutMs);
    /// Ends the connection and everything begun with it. From another thread it wakes nextEvent().
    void interrupt();
    void close() { m_channel.close(); }

private:
    std::optional<wire::Message> call(wire::Message &request);
    bool connected();

    std::string m_path;
    int m_timeoutMs;
    std::shared_ptr<bool> m_hangs;
    Channel m_channel;
    std::deque<FingerEvent> m_events;
    uint32_t m_lastId = 0;
    Fd m_wake;
};
}
