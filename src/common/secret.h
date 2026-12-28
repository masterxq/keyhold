// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace keyhold
{
using Bytes = std::vector<uint8_t>;
using View = std::span<const uint8_t>;

inline View view(std::string_view text)
{
    return {reinterpret_cast<const uint8_t *>(text.data()), text.size()};
}

/// Prepares libsodium and keeps the memory of this process out of core dumps and away from other processes of the
/// user. Every program of keyhold calls it first; false: do not go on.
bool initSecrets();

/// Memory for something secret: locked, between guard pages, wiped when it goes. Moves, never copies silently.
class Secret
{
public:
    Secret() = default;
    explicit Secret(size_t size);
    explicit Secret(View data);
    ~Secret();
    Secret(Secret &&other) noexcept;
    Secret &operator=(Secret &&other) noexcept;
    Secret(const Secret &) = delete;
    Secret &operator=(const Secret &) = delete;

    static Secret random(size_t size);
    Secret clone() const { return Secret(View(*this)); }

    uint8_t *data() { return m_data; }
    const uint8_t *data() const { return m_data; }
    size_t size() const { return m_size; }
    bool empty() const { return m_size == 0; }
    operator View() const { return {m_data, m_size}; }
    std::string_view text() const { return {reinterpret_cast<const char *>(m_data), m_size}; }
    /// Same content, in constant time.
    bool equals(View other) const;
    /// Forgets everything after size.
    void shrink(size_t size);

private:
    uint8_t *m_data = nullptr;
    size_t m_size = 0;
};
}
