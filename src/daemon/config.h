// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <vector>

namespace keyhold
{
/// Key=Value lines, # starts a comment. Lists are separated by spaces and replace the default; they may contain
/// wildcards that do not match a slash.
struct Config {
    std::string backend = "software"; ///< for new set-ups; a store stays with the one it was made with
    std::string backendFiles; ///< goes with backend: a path that is there as soon as that one has its files; empty: it needs none
    std::string backendUnit; ///< goes with backend: started when someone tries again and the files are not there; it gets them
    std::string backendDirectory = "/run/keyhold/backend"; ///< <name>.sock
    std::string stateDirectory = "/var/lib/keyhold";
    std::string unlockSocket = "/run/keyhold/unlock.sock";
    std::string accountSocket = "/run/keyhold/account.sock";
    std::string loginStack = "/etc/pam.d/common-auth"; ///< where pam_keyhold has to be for the PIN to work
    std::vector<std::string> agents = {"/usr/bin/plasmashell"};
    std::vector<std::string> wallets = {"/usr/bin/ksecretd"};
    std::vector<std::string> setups = {"/usr/bin/systemsettings", "/usr/bin/plasma-settings", "/usr/bin/plasmashell",
                                       "/usr/bin/plasma-mobile-initial-start"};
    std::vector<std::string> unlockers = {"/usr/lib/*/libexec/kscreenlocker_greet", "/usr/libexec/kscreenlocker_greet"};

    /// The file of the package, the snippets of the device (conf.d), then the file of the administrator.
    static Config load();
    /// False: there is no such file.
    bool read(const std::string &path);
    /// Whether the login stack asks keyhold for the PIN. Also true when there is no such file: a system that is laid out
    /// in another way.
    bool loginAsks() const;
};
}
