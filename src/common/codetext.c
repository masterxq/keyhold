// SPDX-License-Identifier: GPL-3.0-or-later
#include "codetext.h"

#include <string.h>

static const char alphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static int value_of(unsigned char c)
{
	if (c >= 'a' && c <= 'z')
		c = (unsigned char)(c - 'a' + 'A');
	if (c == 'O')
		c = '0';
	if (c == 'I' || c == 'L')
		c = '1';
	const char *at = c ? memchr(alphabet, c, 32) : NULL;
	return at ? (int)(at - alphabet) : -1;
}

// Sum of v[i] * x^(i+1) in GF(32) with x^5 + x^2 + 1. x generates the field, so the weights x^1..x^11 and the weight 1
// of the check character all differ: one wrong character, or a swap of two different ones anywhere, always changes the
// sum.
static unsigned char check(const unsigned char *values)
{
	unsigned sum = 0;
	for (int i = KEYHOLD_CODE - 2; i >= 0; --i) {
		sum = (sum ^ values[i]) << 1;
		if (sum & 32)
			sum ^= 0x25;
	}
	return (unsigned char)sum;
}

static void to_text(unsigned char *code)
{
	for (int i = 0; i < KEYHOLD_CODE; ++i)
		code[i] = (unsigned char)alphabet[code[i]];
}

void keyhold_code_make(unsigned char code[KEYHOLD_CODE])
{
	for (int i = 0; i < KEYHOLD_CODE - 1; ++i)
		code[i] &= 31;
	code[KEYHOLD_CODE - 1] = check(code);
	to_text(code);
}

int keyhold_code_parse(const unsigned char *typed, size_t size, unsigned char code[KEYHOLD_CODE])
{
	int count = 0;
	for (size_t i = 0; i < size; ++i) {
		if (memchr(" -\n\r\t", typed[i], 5))
			continue;
		const int value = value_of(typed[i]);
		if (value < 0 || count == KEYHOLD_CODE)
			return 0;
		code[count++] = (unsigned char)value;
	}
	if (count != KEYHOLD_CODE || check(code) != code[KEYHOLD_CODE - 1])
		return 0;
	to_text(code);
	return 1;
}

void keyhold_code_print(const unsigned char code[KEYHOLD_CODE], unsigned char printed[KEYHOLD_CODE_PRINTED])
{
	for (int i = 0; i < KEYHOLD_CODE; ++i) {
		if (i && i % KEYHOLD_CODE_GROUP == 0)
			*printed++ = '-';
		*printed++ = code[i];
	}
}
