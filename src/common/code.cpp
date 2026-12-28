// SPDX-License-Identifier: GPL-3.0-or-later
#include "code.h"

#include <cstring>

namespace keyhold::code
{
namespace
{
constexpr char Alphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

int valueOf(uint8_t c)
{
    if (c >= 'a' && c <= 'z')
        c = uint8_t(c - 'a' + 'A');
    if (c == 'O')
        c = '0';
    if (c == 'I' || c == 'L')
        c = '1';
    const auto *at = c ? static_cast<const char *>(memchr(Alphabet, c, 32)) : nullptr;
    return at ? int(at - Alphabet) : -1;
}

// GF(32) with x^5 + x^2 + 1, times x
unsigned timesX(unsigned v)
{
    v <<= 1;
    return v & 32 ? v ^ 0x25 : v;
}

// Sum of v[i] * x^(i+1). x generates the field, so the weights x^1..x^15 and the weight 1 of the check character all
// differ: one wrong character, or a swap of two different ones anywhere, always changes the sum.
unsigned check(const uint8_t *values)
{
    unsigned sum = 0;
    for (int i = int(Length) - 2; i >= 0; --i)
        sum = timesX(sum ^ values[i]);
    return sum;
}

bool separator(uint8_t c)
{
    return c == ' ' || c == '-' || c == '\n' || c == '\r' || c == '\t';
}
}

Secret generate()
{
    Secret values = Secret::random(Length);
    for (size_t i = 0; i < Length; ++i)
        values.data()[i] &= 31;
    values.data()[Length - 1] = uint8_t(check(values.data()));
    for (size_t i = 0; i < Length; ++i)
        values.data()[i] = uint8_t(Alphabet[values.data()[i]]);
    return values;
}

Secret format(const Secret &code)
{
    Secret text(Length + Groups - 1);
    size_t at = 0;
    for (size_t i = 0; i < Length; ++i) {
        if (i && i % (Length / Groups) == 0)
            text.data()[at++] = '-';
        text.data()[at++] = code.data()[i];
    }
    return text;
}

std::optional<Secret> parse(View typed)
{
    Secret values(Length);
    size_t count = 0;
    for (const uint8_t c : typed) {
        if (separator(c))
            continue;
        const int value = valueOf(c);
        if (value < 0 || count == Length)
            return {};
        values.data()[count++] = uint8_t(value);
    }
    if (count != Length || check(values.data()) != values.data()[Length - 1])
        return {};
    for (size_t i = 0; i < Length; ++i)
        values.data()[i] = uint8_t(Alphabet[values.data()[i]]);
    return values;
}

bool groupMatches(const Secret &code, unsigned group, View typed)
{
    constexpr size_t Size = Length / Groups;
    if (group >= Groups || code.size() != Length)
        return false;
    Secret text(Size);
    size_t count = 0;
    for (const uint8_t c : typed) {
        if (separator(c))
            continue;
        const int value = valueOf(c);
        if (value < 0 || count == Size)
            return false;
        text.data()[count++] = uint8_t(Alphabet[value]);
    }
    return count == Size && text.equals(View(code).subspan(group * Size, Size));
}

std::optional<crypto::KeyPair> keyPair(const Secret &code, View salt, const crypto::Cost &cost)
{
    const auto seed = crypto::derive(code, salt, cost);
    if (!seed)
        return {};
    return crypto::KeyPair::fromSeed(*seed);
}
}
