// SPDX-License-Identifier: GPL-3.0-or-later
#include "code.h"
#include "codetext.h"

#include <crypt.h>
#include <strings.h>

#include <cstdlib>
#include <cstring>

namespace keyhold::code
{
Secret generate()
{
    Secret code = Secret::random(Length);
    keyhold_code_make(code.data());
    return code;
}

Secret format(const Secret &code)
{
    Secret text(KEYHOLD_CODE_PRINTED);
    keyhold_code_print(code.data(), text.data());
    return text;
}

std::optional<Secret> parse(View typed)
{
    Secret code(Length);
    if (!keyhold_code_parse(typed.data(), typed.size(), code.data()))
        return {};
    return code;
}

std::string loginHash(const Secret &code)
{
    const Secret printed = format(code);
    // crypt() wants a string with an end
    Secret text(printed.size() + 1);
    memcpy(text.data(), printed.data(), printed.size());
    char setting[CRYPT_GENSALT_OUTPUT_SIZE];
    // N = 16384, r = 32: 64 MiB, four times what Debian uses for passwords
    constexpr unsigned long Cost = 7;
    if (!crypt_gensalt_rn("$y$", crypto::cheapCosts() ? 1 : Cost, nullptr, 0, setting, sizeof setting))
        return {};
    void *data = nullptr;
    int size = 0;
    const char *hash = crypt_ra(reinterpret_cast<const char *>(text.data()), setting, &data, &size);
    const std::string result = hash && hash[0] == '$' ? hash : "";
    if (data)
        explicit_bzero(data, size_t(size));
    free(data);
    return result;
}

std::optional<crypto::KeyPair> keyPair(const Secret &code, View salt, const crypto::Cost &cost)
{
    const auto seed = crypto::derive(code, salt, cost);
    if (!seed)
        return {};
    return crypto::KeyPair::fromSeed(*seed);
}
}
