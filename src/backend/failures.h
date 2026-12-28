// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "files.h"
#include "secret.h"

#include <map>
#include <string>

namespace keyhold
{
/// Counts wrong PINs per credential and says how long to wait, with the timing of the Android Gatekeeper. With a file
/// the count survives a restart of the process and of the machine, and goes on when the disk is full.
class Failures
{
public:
    explicit Failures(std::string file = {});

    /// Seconds until the next try, 0 when it may go on.
    uint32_t wait(View id);
    /// Counts a try before it is checked, so that pulling the plug does not save it. False: it could not be stored.
    bool attempt(View id);
    /// The try was right.
    void success(View id);

    static uint32_t penalty(uint32_t failures);
    /// Seconds added to the clock, for the simulator.
    void setClockOffset(int64_t seconds) { m_offset = seconds; }

private:
    struct Entry {
        uint32_t count = 0;
        int64_t last = 0; ///< CLOCK_BOOTTIME
        std::string boot; ///< the boot it was counted in
    };
    int64_t now() const;
    void read(View copy);
    std::string content() const;
    bool save();

    std::string m_file;
    bool m_allocated = false; ///< the file has its full size
    uint64_t m_number = 0; ///< of the last copy
    std::string m_boot;
    std::string m_latest; ///< the entry of the last try
    std::map<std::string, Entry> m_entries;
    int64_t m_offset = 0;
};

}
