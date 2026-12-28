// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "channel.h"
#include "devices.h"
#include "failures.h"

#include <condition_variable>
#include <map>
#include <mutex>
#include <set>

namespace keyhold::simulator
{
/// Keymaster, Gatekeeper and a finger sensor in software, for tests only: same calls, same answers, same refusals as the
/// devices, and every fault on command (docs/simulator.md). What the devices keep over a reboot goes to one file.
class Simulator : public tee::Keymaster, public tee::Gatekeeper, public tee::FingerSensor
{
public:
    /// Without a directory nothing is stored.
    explicit Simulator(std::string stateDirectory = {});

    /// Runs one line of the control protocol and returns the answer.
    std::string command(const std::string &line);
    std::string boot();

    bool hardware() override;
    tee::KmError importKey(const tee::Import &import, Bytes &keyBlob) override;
    tee::KmError upgradeKey(View keyBlob, Bytes &upgraded) override;
    tee::KmError beginDecrypt(View keyBlob, View nonce, uint64_t &operationHandle) override;
    tee::KmError finish(uint64_t operationHandle, View ciphertext, View authToken, Secret &plain) override;
    void abort(uint64_t operationHandle) override;

    tee::GkAnswer enroll(uint32_t user, View oldHandle, View oldPassword, View password, Bytes &handle) override;
    tee::GkAnswer verify(uint32_t user, uint64_t challenge, View handle, View password, Bytes &authToken) override;
    uint64_t secureUserId(View handle) override;

    bool present() override;
    uint64_t authenticatorId() override;
    Bytes fingerList() override;
    bool start(uint64_t challenge) override;
    void cancel() override;
    int fd() const override { return m_event.get(); }
    Event read(Bytes &authToken) override;

private:
    struct Fault {
        int code = 1;
        int left = -1; ///< -1: until told otherwise
        bool hang = false;
        int delayMs = 0;
    };
    struct Running {
        Secret key;
        Bytes nonce;
        uint64_t secureUserId;
        uint32_t authType;
    };
    using Lock = std::unique_lock<std::mutex>;

    /// 0: go on, otherwise the code to fail with.
    int fault(Lock &lock, const std::string &call);
    tee::GkAnswer check(Lock &lock, uint32_t user, View handle, View password);
    Bytes token(uint64_t challenge, uint64_t userId, uint64_t authenticatorId, tee::AuthType type) const;
    Bytes handleFor(uint64_t secureUserId, View password) const;
    void post(Event event, Bytes token = {});
    void save() const;
    void load();

    mutable std::mutex m_mutex;
    std::condition_variable m_changed;
    std::string m_file;
    Failures m_failures;
    Fd m_event;

    Secret m_rootKey; ///< of Keymaster; survives everything but "wipe", as the next two
    Secret m_passwordKey; ///< of Gatekeeper
    std::map<uint32_t, uint64_t> m_records; ///< Gatekeeper in its secure storage: user, secure user id; the counts are in m_failures
    Secret m_tokenKey; ///< shared by the three devices, new with every boot
    uint32_t m_patchLevel = 1;
    std::vector<uint32_t> m_fingers;
    uint64_t m_authenticatorId = 0;
    bool m_sensor = true;
    bool m_tee = true;
    uint32_t m_boots = 0;
    int64_t m_clock = 0;

    std::map<uint64_t, Running> m_running;
    std::map<std::string, Fault> m_faults;
    std::map<std::string, uint32_t> m_calls;
    bool m_scanning = false;
    uint64_t m_challenge = 0;
    std::vector<std::pair<Event, Bytes>> m_events;
};

/// Answers one command per connection on a stream socket at the path, in a thread of its own.
bool serveControl(Simulator &simulator, const std::string &path);
}
