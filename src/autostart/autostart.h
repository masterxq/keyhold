// SPDX-License-Identifier: GPL-3.0-or-later
// What the two programs have in common that hold back the programs of a session until its first unlock.
#pragma once

#include <string>
#include <unistd.h>

namespace keyhold::autostart
{
/// In the runtime directory of the user: there from the first unlock on, until the user manager ends
inline constexpr const char *Flag = "keyhold-first-unlock";
inline constexpr const char *Unit = "keyhold-first-unlock.service";

inline bool isSetUp(const std::string &accounts = "/var/lib/keyhold/accounts")
{
    return access((accounts + "/" + std::to_string(getuid())).c_str(), F_OK) == 0;
}
}
