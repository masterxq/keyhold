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
        "store-copied", // the copy has a stored key, the store does not
        "store-write", // the previous one is put aside or gone, the new one not written
        "store-saved", // the new store is valid
        "backend-enrolled", // the backend answered with a new credential that is not stored yet
        "backend-retired", // the backend ended the enrolment before, the store still says that it has to
        "code-stored", // the code is valid in the store; the account is not marked, /etc/shadow has what it had
        "code-marked", // the account is marked as set up, /etc/shadow has what it had
        "login-begin", // keyhold-account: before /etc/shadow is replaced
        "login-changed", // keyhold-account: /etc/shadow has the code, the copies may still have the PIN
        "code-done", // everything is in place, the caller was not told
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
