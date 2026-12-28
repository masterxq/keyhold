// SPDX-License-Identifier: GPL-3.0-or-later
#include "failures.h"
#include "channel.h"
#include "crypto.h"

#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <sstream>

namespace keyhold
{
// Two copies, written in turn, so that a write that is cut short leaves the other one. Both have their place on the disk
// from the start and are written over there: without that a full disk would refuse the right PIN, too. A copy is a line
// with its number and the hash of the rest, one line for each entry, and empty lines.
static constexpr size_t CopySize = 16384;

static std::string hex(View data)
{
    static constexpr char Digits[] = "0123456789abcdef";
    std::string text;
    for (const uint8_t byte : data) {
        text += Digits[byte >> 4];
        text += Digits[byte & 15];
    }
    return text;
}

Failures::Failures(std::string file)
    : m_file(std::move(file))
    , m_boot(bootId())
{
    if (m_file.empty())
        return;
    Bytes data(2 * CopySize);
    const Fd fd(::open(m_file.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    m_allocated = fd && pread(fd.get(), data.data(), data.size(), 0) == ssize_t(data.size());
    if (!m_allocated) {
        save();
        return;
    }
    for (size_t copy = 0; copy < 2; ++copy)
        read(View(data).subspan(copy * CopySize, CopySize));
}

void Failures::read(View copy)
{
    std::istringstream in(std::string(copy.begin(), copy.end()));
    std::string line;
    std::getline(in, line);
    std::istringstream head(line);
    uint64_t number = 0;
    std::string hash;
    if (!(head >> number >> hash) || number <= m_number || hash != hex(crypto::hash(copy.subspan(line.size() + 1), 16)))
        return;
    m_number = number;
    m_entries.clear();
    // id count last boot
    while (std::getline(in, line)) {
        std::istringstream fields(line);
        std::string id;
        Entry entry;
        if (fields >> id >> entry.count >> entry.last >> entry.boot)
            m_entries[id] = entry;
    }
}

int64_t Failures::now() const
{
    timespec time{};
    clock_gettime(CLOCK_BOOTTIME, &time);
    return time.tv_sec + m_offset;
}

uint32_t Failures::penalty(uint32_t failures)
{
    if (failures < 5)
        return 0;
    if (failures <= 10)
        return failures % 5 == 0 ? 30 : 0;
    if (failures < 30)
        return 30;
    if (failures < 140)
        return uint32_t(30 * std::pow(2, (failures - 30) / 10));
    return 24 * 60 * 60;
}

uint32_t Failures::wait(View id)
{
    const auto it = m_entries.find(hex(id));
    if (it == m_entries.end())
        return 0;
    Entry &entry = it->second;
    if (entry.boot != m_boot) {
        // the clock started again: the whole time counts from now
        entry.boot = m_boot;
        entry.last = now();
    }
    const int64_t left = entry.last + penalty(entry.count) - now();
    return uint32_t(std::max<int64_t>(left, 0));
}

bool Failures::attempt(View id)
{
    m_latest = hex(id);
    Entry &entry = m_entries[m_latest];
    ++entry.count;
    entry.last = now();
    entry.boot = m_boot;
    return save();
}

void Failures::success(View id)
{
    if (m_entries.erase(hex(id)))
        save();
}

std::string Failures::content() const
{
    std::string text;
    for (const auto &[id, entry] : m_entries)
        text += id + ' ' + std::to_string(entry.count) + ' ' + std::to_string(entry.last) + ' ' + entry.boot + '\n';
    return text;
}

bool Failures::save()
{
    if (m_file.empty())
        return true;
    std::string text = content();
    // more than a hundred credentials: the ones with the fewest failures lose the least, but not the one of this try
    for (; text.size() > CopySize - 100; text = content()) {
        m_entries.erase(std::min_element(m_entries.begin(), m_entries.end(), [this](const auto &a, const auto &b) {
            return std::pair(a.first == m_latest, a.second.count) < std::pair(b.first == m_latest, b.second.count);
        }));
    }
    const std::string number = std::to_string(++m_number);
    text.resize(CopySize - number.size() - 34, '\n');
    text = number + ' ' + hex(crypto::hash(view(text), 16)) + '\n' + text;
    const off_t place = m_number % 2 ? 0 : off_t(CopySize);
    if (!m_allocated) {
        std::string both(2 * CopySize, '\n');
        both.replace(size_t(place), CopySize, text);
        m_allocated = replaceFile(m_file, view(both));
        return m_allocated;
    }
    const Fd fd(::open(m_file.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW));
    return fd && pwrite(fd.get(), text.data(), text.size(), place) == ssize_t(text.size()) && fdatasync(fd.get()) == 0;
}
}
