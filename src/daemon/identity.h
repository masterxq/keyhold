// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "channel.h"

#include <string>
#include <vector>

/// Who is on the other side, from the kernel and from files that belong to root, never from what it says.
namespace keyhold::identity
{
/// The program a process runs, when that can be told for sure: the file at this path in the system, which belongs to
/// root and lies where only root can write. Empty otherwise. The pidfd makes sure that the process did not end and
/// leave its number to another one.
std::string executableOf(pid_t pid, int pidfd);

struct Application {
    std::string id; ///< name of the desktop entry
    std::string name;
    std::string icon;
};
/// The applications whose desktop entries start this executable, the most fitting first. Empty for interpreters.
std::vector<Application> applicationsOf(const std::string &executable);

bool matches(const std::string &executable, const std::vector<std::string> &patterns);
}
