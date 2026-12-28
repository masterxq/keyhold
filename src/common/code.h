// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "crypto.h"

#include <string>

/// The recovery code on paper: 11 random characters and one check character, shown in three groups of four.
namespace keyhold::code
{
constexpr size_t Length = 12;
constexpr size_t Groups = 3;

/// A new code, normalised (12 characters without separators).
Secret generate();
/// "ABCD-EFGH-JKMN"
Secret format(const Secret &code);
/// Spaces and dashes go, case is folded, O reads as 0, I and L as 1. Empty: not a code (length, character, check).
std::optional<Secret> parse(View typed);
/// yescrypt of the code as printed, for /etc/shadow: the emergency login.
std::string loginHash(const Secret &code);
/// The key pair everything recoverable is sealed to.
std::optional<crypto::KeyPair> keyPair(const Secret &code, View salt, const crypto::Cost &cost);
}
