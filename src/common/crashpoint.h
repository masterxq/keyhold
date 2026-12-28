// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <functional>
#include <vector>

/// CRASH_POINT("name") is a place where a test can end the process as SIGKILL would. Only with -DTEST_POINTS=ON; a build
/// that is shipped contains nothing of it. The names are in crashpoint.cpp, `keyholdd --crash-points` lists them.
///
/// KEYHOLD_CRASH_FILE names a file; the process that reaches the point written in it removes the file and dies.
#ifdef KEYHOLD_TEST_POINTS
#define CRASH_POINT(name) keyhold::crashPoint(name)
#else
#define CRASH_POINT(name) ((void)0)
#endif

namespace keyhold
{
#ifdef KEYHOLD_TEST_POINTS
void crashPoint(const char *name);
const std::vector<const char *> &crashPoints();
/// For tests in one process: called instead.
void setCrashHandler(std::function<void(const char *)> handler);
#endif
}
