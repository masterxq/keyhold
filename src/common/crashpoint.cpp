// SPDX-License-Identifier: GPL-3.0-or-later
#include "crashpoint.h"

#ifdef KEYHOLD_TEST_POINTS
#include <signal.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

namespace keyhold
{
static std::function<void(const char *)> handler;

const std::vector<const char *> &crashPoints()
{
    static const std::vector<const char *> points = {
        "store-backup", // before the previous store is put aside
        "store-write", // the previous one is put aside or gone, the new one not written
        "store-saved", // the new store is valid
        "pin-prepared", // ChangePin: both PINs open the store, the account still has the old one
        "pin-account-changed", // ChangePin: the account has the new PIN, the store does not know yet
        "pin-committed", // ChangePin: account and store have the new PIN, the backend the old one
        "backend-enrolled", // the backend answered with a new credential that is not stored yet
        "account-before", // keyhold-account: before the password is changed
        "account-after", // keyhold-account: changed, keyholdd was not told
    };
    return points;
}

void setCrashHandler(std::function<void(const char *)> with)
{
    handler = std::move(with);
}

void crashPoint(const char *name)
{
    bool known = false;
    for (const char *point : crashPoints())
        known = known || !strcmp(point, name);
    if (!known) {
        fprintf(stderr, "crash point %s is not in the list\n", name);
        abort();
    }
    if (handler) {
        handler(name);
        return;
    }
    const char *path = getenv("KEYHOLD_CRASH_FILE");
    if (!path)
        return;
    std::ifstream file(path);
    std::string wanted;
    if (file >> wanted && wanted == name) {
        unlink(path);
        kill(getpid(), SIGKILL);
        pause();
    }
}
}
#endif
