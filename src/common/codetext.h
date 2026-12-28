// SPDX-License-Identifier: GPL-3.0-or-later
// The recovery code as text. In C, as pam_keyhold needs it without the rest.
#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { KEYHOLD_CODE = 12, KEYHOLD_CODE_GROUP = 4, KEYHOLD_CODE_PRINTED = KEYHOLD_CODE + KEYHOLD_CODE / KEYHOLD_CODE_GROUP - 1 };

/// Turns 11 random bytes and room for one more into a code; the last character becomes the check character.
void keyhold_code_make(unsigned char code[KEYHOLD_CODE]);
/// Spaces and dashes go, case is folded, O reads as 0, I and L as 1. 0: not a code (length, character, check).
int keyhold_code_parse(const unsigned char *typed, size_t size, unsigned char code[KEYHOLD_CODE]);
/// "ABCD-EFGH-JKMN", without an end.
void keyhold_code_print(const unsigned char code[KEYHOLD_CODE], unsigned char printed[KEYHOLD_CODE_PRINTED]);

#ifdef __cplusplus
}
#endif
