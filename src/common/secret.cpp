// SPDX-License-Identifier: GPL-3.0-or-later
#include "secret.h"

#include <sodium.h>
#include <sys/prctl.h>
#include <sys/resource.h>

#include <cstring>
#include <new>
#include <utility>

namespace keyhold
{
bool initSecrets()
{
    const rlimit none{0, 0};
    setrlimit(RLIMIT_CORE, &none);
    // also covers core handlers that read the process through a pipe, and ptrace by the same user
    if (prctl(PR_SET_DUMPABLE, 0) != 0)
        return false;
    return sodium_init() >= 0;
}

Secret::Secret(size_t size)
    : m_size(size)
{
    if (!size)
        return;
    m_data = static_cast<uint8_t *>(sodium_malloc(size));
    if (!m_data)
        throw std::bad_alloc();
    sodium_memzero(m_data, size);
}

Secret::Secret(View data)
    : Secret(data.size())
{
    if (!data.empty())
        memcpy(m_data, data.data(), data.size());
}

Secret::~Secret()
{
    if (m_data)
        sodium_free(m_data); // wipes
}

Secret::Secret(Secret &&other) noexcept
    : m_data(std::exchange(other.m_data, nullptr))
    , m_size(std::exchange(other.m_size, 0))
{
}

Secret &Secret::operator=(Secret &&other) noexcept
{
    if (this != &other) {
        if (m_data)
            sodium_free(m_data);
        m_data = std::exchange(other.m_data, nullptr);
        m_size = std::exchange(other.m_size, 0);
    }
    return *this;
}

Secret Secret::random(size_t size)
{
    Secret secret(size);
    if (size)
        randombytes_buf(secret.m_data, size);
    return secret;
}

bool Secret::equals(View other) const
{
    return m_size == other.size() && (m_size == 0 || sodium_memcmp(m_data, other.data(), m_size) == 0);
}

void Secret::shrink(size_t size)
{
    if (size >= m_size)
        return;
    *this = Secret(View(m_data, size));
}
}
