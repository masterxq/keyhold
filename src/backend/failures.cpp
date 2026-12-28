// SPDX-License-Identifier: GPL-3.0-or-later
#include "failures.h"

#include <time.h>

#include <algorithm>
#include <cmath>
#include <fstream>
#include <sstream>

namespace keyhold
{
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
    // one line each: id count last boot
    std::ifstream in(m_file);
    std::string line;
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
    Entry &entry = m_entries[hex(id)];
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

bool Failures::save() const
{
    if (m_file.empty())
        return true;
    std::string text;
    for (const auto &[id, entry] : m_entries)
        text += id + ' ' + std::to_string(entry.count) + ' ' + std::to_string(entry.last) + ' ' + entry.boot + '\n';
    return replaceFile(m_file, view(text));
}
}
