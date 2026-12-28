// SPDX-License-Identifier: GPL-3.0-or-later
#include "files.h"
#include "channel.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <fstream>

namespace keyhold
{
std::string bootId()
{
    std::ifstream file("/proc/sys/kernel/random/boot_id");
    std::string id;
    file >> id;
    return id;
}

bool syncDirectoryOf(const std::string &path)
{
    const std::string directory = path.substr(0, path.rfind('/') + 1);
    const Fd fd(::open(directory.empty() ? "." : directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    return fd && fsync(fd.get()) == 0;
}

bool replaceFile(const std::string &path, View content)
{
    const std::string fresh = path + ".new";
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
    return syncDirectoryOf(path);
}
}
