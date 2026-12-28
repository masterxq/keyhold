// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <vector>

namespace keyhold
{
/// Key=Value lines, # starts a comment. Lists are separated by spaces and replace the default; they may contain
/// wildcards that do not match a slash.
struct Config {
    std::string backend = "software";
    std::string backendDirectory = "/run/keyhold/backend"; ///< <name>.sock
    std::string stateDirectory = "/var/lib/keyhold";
    std::string unlockSocket = "/run/keyhold/unlock.sock";
    std::string accountSocket = "/run/keyhold/account.sock";
    std::vector<std::string> agents = {"/usr/bin/plasmashell"};
    std::vector<std::string> wallets = {"/usr/bin/ksecretd"};
    std::vector<std::string> unlockers = {"/usr/lib/*/libexec/kscreenlocker_greet", "/usr/libexec/kscreenlocker_greet"};

    /// The package's file, then the administrator's.
    static Config load();
    /// False: there is no such file.
    bool read(const std::string &path);
};
}
