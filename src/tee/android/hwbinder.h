// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "channel.h"
#include "secret.h"

#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace keyhold::tee
{
/// The arguments of one HIDL call: plain values, and buffers that go beside them.
class Parcel
{
public:
    explicit Parcel(const std::string &interface);

    void number(uint32_t value) { append(&value, sizeof value); }
    void number64(uint64_t value) { append(&value, sizeof value); }
    /// A buffer the receiver sees at the pointer that is at this offset inside of the parent. Returns its handle.
    size_t buffer(Secret data, ptrdiff_t parent = -1, size_t offset = 0);
    /// hidl_vec of plain elements. Returns the handle of the elements.
    size_t vec(View data, uint32_t count);

private:
    friend class HwBinder;
    void append(const void *data, size_t size);
    Bytes m_data;
    std::vector<uint64_t> m_offsets;
    std::vector<Secret> m_buffers;
    uint64_t m_buffersSize = 0;
};

/// The one service of a binder device of our own: a HAL of Android that runs beside us and registers here, as this side
/// is also its service manager. Works for a HAL in its own mount namespace that has our device as /dev/hwbinder.
class HwBinder
{
public:
    /// serves: whether a registered name (interface, without the instance "default") is the HAL we look for.
    HwBinder(const std::string &device, std::function<bool(const std::string &interface)> serves);
    ~HwBinder();
    HwBinder(const HwBinder &) = delete;
    HwBinder &operator=(const HwBinder &) = delete;

    /// The device is open and ours; otherwise error() says why.
    bool good() const { return m_error.empty(); }
    const std::string &error() const { return m_error; }

    /// Waits for the HAL for a while after our start and after it was gone, but not each time again. The number of the
    /// registration, 0: there is none.
    uint32_t waitForHal();

    /// What the HAL answered, behind the status of the transport. Only valid inside of the call.
    class Reply
    {
    public:
        uint32_t number(size_t at) const;
        uint64_t number64FromEnd() const;
        /// The elements of the hidl_vec with this index among the results.
        View vec(size_t index, size_t elementSize = 1) const;
        /// A buffer an element points to.
        View at(uint64_t address, size_t size) const;

    private:
        friend class HwBinder;
        View m_data;
        View m_offsets;
        const HwBinder *m_binder = nullptr;
    };
    /// False: no HAL, or no answer. One call at a time.
    bool call(uint32_t method, const Parcel &parcel, const std::function<void(const Reply &)> &read);

private:
    struct Waiting;
    bool exchange(View send, uint8_t *receive, size_t *received) const;
    bool command(uint32_t code, const void *data = nullptr, size_t size = 0) const;
    bool process(View commands, Waiting *waiting);
    bool answerManager(const void *transaction);
    bool mapped(uint64_t address, uint64_t size) const;
    void look();
    void watch();

    std::string m_error;
    std::function<bool(const std::string &)> m_serves;
    Fd m_device;
    uint64_t m_map = 0;

    std::mutex m_mutex;
    std::condition_variable m_changed;
    uint32_t m_handle = 0; ///< of the HAL, 0: none
    uint32_t m_generation = 0;
    int64_t m_waitUntil = 0;
    int64_t m_callSince = 0; ///< 0: no call is running
};
}
