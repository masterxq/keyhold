// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "channel.h"
#include "devices.h"

#include <string>

namespace keyhold::tee
{
/// The finger sensor behind the socket of the program that owns it and serves the lock screen as well.
/// docs/android-tee.md has the messages. One connection asks for the state, another one belongs to one touch: closing
/// it ends the detection, so nothing late can be taken for something new.
class SocketFinger : public FingerSensor
{
public:
    explicit SocketFinger(std::string path)
        : m_path(std::move(path))
    {
    }

    bool present() override { return state().known; }
    uint64_t authenticatorId() override { return state().authenticatorId; }
    Bytes fingerList() override { return state().list; }
    bool start(uint64_t challenge) override;
    void cancel() override { m_touch.reset(); }
    int fd() const override { return m_touch.get(); }
    Event read(Bytes &authToken) override;

private:
    struct State {
        bool known = false;
        uint64_t authenticatorId = 0; ///< 0 without a finger
        Bytes list;
    };
    State state();
    Fd connect() const;

    std::string m_path;
    Fd m_state;
    Fd m_touch;
};
}
