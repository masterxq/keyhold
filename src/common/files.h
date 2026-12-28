// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "secret.h"

#include <string>

namespace keyhold
{
/// The boot id of the kernel.
std::string bootId();
/// Writes a whole file (0600) so that after a crash there is the old or the new one.
bool replaceFile(const std::string &path, View content);
/// Makes creating, renaming and removing files in the directory of this path permanent.
bool syncDirectoryOf(const std::string &path);
}
