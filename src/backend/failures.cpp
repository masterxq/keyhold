// SPDX-License-Identifier: GPL-3.0-or-later
#include "failures.h"
#include "channel.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <fstream>
#include <sstream>

namespace keyhold
{
std::string bootId()
{
    std::ifstream file("/proc/sys/kernel/random/boot_id");
    std::string id;
    file >> id;
    return id;
}

bool replaceFile(const std::string &path, View content)
{
    const std::string fresh = path + ".new";
    const std::string directory = path.substr(0, path.rfind('/') + 1);
    Fd fd(::open(fresh.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (!fd)
        return false;
    for (size_t at = 0; at < content.size();) {
        const ssize_t written = write(fd.get(), content.data() + at, content.size() - at);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0) {
            unlink(fresh.c_str());
            return false;
        }
        at += size_t(written);
    }
    if (fsync(fd.get()) != 0 || rename(fresh.c_str(), path.c_str()) != 0) {
        unlink(fresh.c_str());
        return false;
    }
    const Fd parent(::open(directory.empty() ? "." : directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    return parent && fsync(parent.get()) == 0;
}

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
