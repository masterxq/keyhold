// SPDX-License-Identifier: GPL-3.0-or-later
#include "hwbinder.h"

#include <fcntl.h>
#include <linux/android/binder.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

namespace keyhold::tee
{
namespace
{
constexpr size_t MapSize = 256 * 1024;
constexpr int64_t HalStartMs = 5000; ///< less than keyholdd waits for an answer
constexpr int64_t HangMs = 10000; ///< more than keyholdd waits
constexpr uint64_t DeathCookie = 1;

const std::string Manager = "android.hidl.manager@1.0::IServiceManager";
const std::string Manager12 = "android.hidl.manager@1.2::IServiceManager";
// methods of IServiceManager
constexpr uint32_t GetTransport = 3;
constexpr uint32_t AddWithChain = 12;

int64_t nowMs()
{
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

template<typename T>
T load(View data, size_t at)
{
    T value{};
    if (at <= data.size() && data.size() - at >= sizeof value)
        memcpy(&value, &data[at], sizeof value);
    return value;
}
}

// ---- Parcel

Parcel::Parcel(const std::string &interface)
{
    append(interface.c_str(), interface.size() + 1);
}

void Parcel::append(const void *data, size_t size)
{
    const auto *bytes = static_cast<const uint8_t *>(data);
    m_data.insert(m_data.end(), bytes, bytes + size);
    m_data.resize((m_data.size() + 3) & ~size_t(3)); // everything lies at multiples of four
}

size_t Parcel::buffer(Secret data, ptrdiff_t parent, size_t offset)
{
    binder_buffer_object object{};
    object.hdr.type = BINDER_TYPE_PTR;
    object.buffer = reinterpret_cast<uintptr_t>(data.data());
    object.length = data.size();
    if (parent >= 0) {
        object.flags = BINDER_BUFFER_FLAG_HAS_PARENT;
        object.parent = binder_size_t(parent);
        object.parent_offset = offset;
    }
    m_offsets.push_back(m_data.size());
    append(&object, sizeof object);
    m_buffersSize += (data.size() + 7) & ~size_t(7);
    m_buffers.push_back(std::move(data));
    return m_offsets.size() - 1;
}

size_t Parcel::vec(View data, uint32_t count)
{
    uint8_t header[16] = {}; // the pointer, which the driver sets, the number of elements, who owns it
    memcpy(&header[8], &count, sizeof count);
    const size_t parent = buffer(Secret(View(header)));
    return buffer(Secret(data), ptrdiff_t(parent));
}

// ---- Reply

uint32_t HwBinder::Reply::number(size_t at) const
{
    return load<uint32_t>(m_data, at);
}

uint64_t HwBinder::Reply::number64FromEnd() const
{
    return m_data.size() < 8 ? 0 : load<uint64_t>(m_data, m_data.size() - 8);
}

View HwBinder::Reply::at(uint64_t address, size_t size) const
{
    if (!size || !m_binder->mapped(address, size))
        return {};
    return {reinterpret_cast<const uint8_t *>(address), size};
}

View HwBinder::Reply::vec(size_t index, size_t elementSize) const
{
    for (size_t i = 0; i + 8 <= m_offsets.size(); i += 8) {
        const size_t at = size_t(load<uint64_t>(m_offsets, i)) - sizeof(uint32_t); // of the status before our data
        const auto object = load<binder_buffer_object>(m_data, at);
        if (object.hdr.type != BINDER_TYPE_PTR || (object.flags & BINDER_BUFFER_FLAG_HAS_PARENT) || index--)
            continue;
        const View header = this->at(object.buffer, 16);
        if (object.length != 16 || header.empty())
            return {};
        return this->at(load<uint64_t>(header, 0), size_t(load<uint32_t>(header, 8)) * elementSize);
    }
    return {};
}

// ---- HwBinder

struct HwBinder::Waiting {
    const std::function<void(const Reply &)> &read;
    bool done = false;
    bool good = false;
};

HwBinder::HwBinder(const std::string &device, std::function<bool(const std::string &)> serves)
    : m_serves(std::move(serves))
{
    const auto fail = [&](const char *what) {
        m_error = device + ": " + what + ": " + strerror(errno);
    };
    m_device = Fd(open(device.c_str(), O_RDWR | O_CLOEXEC));
    if (!m_device) {
        fail("open");
        return;
    }
    void *map = mmap(nullptr, MapSize, PROT_READ, MAP_PRIVATE, m_device.get(), 0);
    if (map == MAP_FAILED) {
        fail("map");
        return;
    }
    m_map = reinterpret_cast<uintptr_t>(map);
    flat_binder_object manager{};
    // fails when the device already has a service manager: it has to be one that nobody else uses
    if (ioctl(m_device.get(), BINDER_SET_CONTEXT_MGR_EXT, &manager) < 0) {
        fail("become its service manager");
        return;
    }
    m_waitUntil = nowMs() + HalStartMs;
    std::thread(&HwBinder::look, this).detach();
    std::thread(&HwBinder::watch, this).detach();
}

HwBinder::~HwBinder() = default; // lives as long as the process, as its threads do

bool HwBinder::mapped(uint64_t address, uint64_t size) const
{
    return address >= m_map && address - m_map <= MapSize && size <= MapSize - (address - m_map);
}

bool HwBinder::exchange(View send, uint8_t *receive, size_t *received) const
{
    binder_write_read io{};
    io.write_size = send.size();
    io.write_buffer = reinterpret_cast<uintptr_t>(send.data());
    io.read_size = received ? *received : 0;
    io.read_buffer = reinterpret_cast<uintptr_t>(receive);
    while (ioctl(m_device.get(), BINDER_WRITE_READ, &io) < 0) {
        if (errno != EINTR)
            return false;
    }
    if (received)
        *received = io.read_consumed;
    return io.write_consumed == send.size();
}

bool HwBinder::command(uint32_t code, const void *data, size_t size) const
{
    Bytes bytes(sizeof code + size);
    memcpy(bytes.data(), &code, sizeof code);
    if (size)
        memcpy(&bytes[sizeof code], data, size);
    return exchange(bytes, nullptr, nullptr);
}

// The HAL asks how services are reached, and registers itself.
bool HwBinder::answerManager(const void *transaction)
{
    const auto &request = *static_cast<const binder_transaction_data *>(transaction);
    const View data(reinterpret_cast<const uint8_t *>(request.data.ptr.buffer), request.data_size);
    uint32_t answer[2] = {0, 0};
    const auto reply = [&](const void *bytes, size_t size, uint32_t flags) {
        binder_transaction_data out{};
        out.flags = flags;
        out.data_size = size;
        out.data.ptr.buffer = reinterpret_cast<uintptr_t>(bytes);
        return command(BC_REPLY, &out, sizeof out);
    };
    const int32_t refused = -EBADMSG;
    const std::string interface(data.begin(), std::find(data.begin(), data.end(), 0));
    if (request.sender_euid != 0 || (interface != Manager && interface != Manager12)
        || (request.code != GetTransport && request.code != AddWithChain) || !mapped(request.data.ptr.offsets, request.offsets_size))
        return reply(&refused, sizeof refused, TF_STATUS_CODE);

    const View offsets(reinterpret_cast<const uint8_t *>(request.data.ptr.offsets), request.offsets_size);
    bool isDefault = false;
    bool ours = false;
    uint32_t handle = 0;
    for (size_t i = 0; i + 8 <= offsets.size(); i += 8) {
        const size_t at = size_t(load<uint64_t>(offsets, i));
        const uint32_t type = load<binder_object_header>(data, at).type;
        if (type == BINDER_TYPE_HANDLE) {
            handle = load<flat_binder_object>(data, at).handle;
        } else if (type == BINDER_TYPE_PTR) {
            const auto object = load<binder_buffer_object>(data, at);
            if (object.length < 2 || object.length > 256 || !mapped(object.buffer, object.length))
                continue;
            const std::string text(reinterpret_cast<const char *>(object.buffer), object.length - 1);
            isDefault |= text == "default";
            ours |= m_serves(text);
        }
    }
    const bool known = isDefault && ours;
    if (known && request.code == AddWithChain && handle) {
        struct {
            uint32_t handle;
            binder_uintptr_t cookie;
        } __attribute__((packed)) death = {handle, DeathCookie};
        if (!command(BC_ACQUIRE, &handle, sizeof handle) || !command(BC_REQUEST_DEATH_NOTIFICATION, &death, sizeof death))
            return false;
        const std::lock_guard guard(m_mutex);
        m_handle = handle;
        ++m_generation;
        m_changed.notify_all();
    }
    answer[1] = known; // registered, or: reached through hwbinder
    return reply(answer, sizeof answer, 0);
}

bool HwBinder::process(View commands, Waiting *waiting)
{
    for (size_t at = 0; at + 4 <= commands.size();) {
        const auto code = load<uint32_t>(commands, at);
        const View body = commands.subspan(at + 4, std::min<size_t>(_IOC_SIZE(code), commands.size() - at - 4));
        at += 4 + body.size();
        switch (code) {
        case BR_TRANSACTION:
        case BR_TRANSACTION_SEC_CTX:
        case BR_REPLY: {
            const auto transaction = load<binder_transaction_data>(body, 0);
            const binder_uintptr_t buffer = transaction.data.ptr.buffer;
            const bool readable = mapped(buffer, transaction.data_size);
            bool good = true;
            if (code == BR_REPLY && waiting) {
                Reply reply;
                reply.m_binder = this;
                const View data(reinterpret_cast<const uint8_t *>(buffer), readable ? size_t(transaction.data_size) : 0);
                waiting->done = true;
                waiting->good = data.size() >= 4 && !(transaction.flags & TF_STATUS_CODE) && load<int32_t>(data, 0) == 0
                    && mapped(transaction.data.ptr.offsets, transaction.offsets_size);
                if (waiting->good) {
                    reply.m_data = data.subspan(4);
                    reply.m_offsets = View(reinterpret_cast<const uint8_t *>(transaction.data.ptr.offsets), transaction.offsets_size);
                    waiting->read(reply);
                }
            } else if (code != BR_REPLY && readable && !(transaction.flags & TF_ONE_WAY)) {
                good = answerManager(&transaction);
            }
            if (!command(BC_FREE_BUFFER, &buffer, sizeof buffer) || !good)
                return false;
            break;
        }
        case BR_INCREFS:
        case BR_ACQUIRE:
            if (!command(code == BR_INCREFS ? BC_INCREFS_DONE : BC_ACQUIRE_DONE, body.data(), body.size()))
                return false;
            break;
        case BR_DEAD_BINDER: {
            const auto cookie = load<binder_uintptr_t>(body, 0);
            {
                const std::lock_guard guard(m_mutex);
                m_handle = 0;
                m_waitUntil = nowMs() + HalStartMs;
            }
            fprintf(stderr, "the HAL is gone\n");
            if (!command(BC_DEAD_BINDER_DONE, &cookie, sizeof cookie))
                return false;
            break;
        }
        case BR_DEAD_REPLY:
        case BR_FAILED_REPLY:
        case BR_FROZEN_REPLY:
            if (waiting)
                waiting->done = true;
            break;
        case BR_ERROR:
            return false;
        default:
            break;
        }
    }
    return true;
}

void HwBinder::look()
{
    bool good = command(BC_ENTER_LOOPER);
    while (good) {
        uint8_t buffer[1024];
        size_t size = sizeof buffer;
        good = exchange({}, buffer, &size) && process({buffer, size}, nullptr);
    }
    fprintf(stderr, "binder: %s\n", strerror(errno));
    _exit(1); // a new start sets everything up again
}

// A HAL that hangs blocks us for good, and there is no way out of the call.
void HwBinder::watch()
{
    std::unique_lock lock(m_mutex);
    for (;;) {
        m_changed.wait(lock, [&] {
            return m_callSince != 0;
        });
        const int64_t call = m_callSince;
        const bool ended = m_changed.wait_for(lock, std::chrono::milliseconds(HangMs), [&] {
            return m_callSince != call;
        });
        if (!ended) {
            fprintf(stderr, "the HAL hangs, starting again\n");
            _exit(1);
        }
    }
}

uint32_t HwBinder::waitForHal()
{
    std::unique_lock lock(m_mutex);
    while (good() && !m_handle) {
        const int64_t left = m_waitUntil - nowMs();
        if (left <= 0)
            return 0;
        m_changed.wait_for(lock, std::chrono::milliseconds(left));
    }
    return m_handle ? m_generation : 0;
}

bool HwBinder::call(uint32_t method, const Parcel &parcel, const std::function<void(const Reply &)> &read)
{
    if (!waitForHal())
        return false;
    binder_transaction_data_sg request{};
    {
        const std::lock_guard guard(m_mutex);
        request.transaction_data.target.handle = m_handle;
        m_callSince = nowMs();
        m_changed.notify_all();
    }
    request.transaction_data.code = method;
    request.transaction_data.data_size = parcel.m_data.size();
    request.transaction_data.offsets_size = parcel.m_offsets.size() * sizeof(uint64_t);
    request.transaction_data.data.ptr.buffer = reinterpret_cast<uintptr_t>(parcel.m_data.data());
    request.transaction_data.data.ptr.offsets = reinterpret_cast<uintptr_t>(parcel.m_offsets.data());
    request.buffers_size = parcel.m_buffersSize;

    Waiting waiting{read};
    bool good = command(BC_TRANSACTION_SG, &request, sizeof request);
    while (good && !waiting.done) {
        uint8_t buffer[1024];
        size_t size = sizeof buffer;
        good = exchange({}, buffer, &size) && process({buffer, size}, &waiting);
    }
    // calls come from many threads, each of which the driver remembers otherwise
    ioctl(m_device.get(), BINDER_THREAD_EXIT, nullptr);
    const std::lock_guard guard(m_mutex);
    m_callSince = 0;
    m_changed.notify_all();
    return good && waiting.done && waiting.good;
}
}
