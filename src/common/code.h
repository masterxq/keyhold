// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "crypto.h"

/// The recovery code on paper: 15 random characters and one check character, shown in four groups of four.
namespace keyhold::code
{
constexpr size_t Length = 16;
constexpr size_t Groups = 4;

/// A new code, normalised (16 characters without separators).
Secret generate();
/// "ABCD-EFGH-JKMN-PQRS"
Secret format(const Secret &code);
/// Spaces and dashes go, case is folded, O reads as 0, I and L as 1. Empty: not a code (length, character, check).
std::optional<Secret> parse(View typed);
/// One group of a normalised code, against what the user typed back.
bool groupMatches(const Secret &code, unsigned group, View typed);
/// The key pair everything recoverable is sealed to.
std::optional<crypto::KeyPair> keyPair(const Secret &code, View salt, const crypto::Cost &cost);
}
