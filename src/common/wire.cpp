// SPDX-License-Identifier: GPL-3.0-or-later
#include "wire.h"

#include <cstring>

namespace keyhold::wire
{
namespace
{
constexpr size_t HeaderSize = 12;
constexpr size_t FieldSize = 8;

void put(uint8_t *to, uint32_t value, int size)
{
    for (int i = 0; i < size; ++i)
        to[i] = uint8_t(value >> (8 * i));
}

uint32_t take(const uint8_t *from, int size)
{
    uint32_t value = 0;
    for (int i = 0; i < size; ++i)
        value |= uint32_t(from[i]) << (8 * i);
    return value;
}
}

const char *name(Status status)
{
    switch (status) {
    case Status::Ok:
        return "ok";
    case Status::WrongPin:
        return "wrong PIN";
    case Status::LockedOut:
        return "locked out";
    case Status::Lost:
        return "lost";
    case Status::Changed:
        return "finger list changed";
    case Status::Unavailable:
        return "unavailable";
    case Status::NotApproved:
        return "not approved";
    case Status::Invalid:
        return "invalid";
    case Status::Busy:
        return "busy";
    }
    return "unknown";
}

Message Message::reply(const Message &to, Status status)
{
    Message message;
    message.m_type = to.m_type | uint16_t(Type::Reply);
    message.m_id = to.m_id;
    message.add(Tag::Status, uint32_t(status));
    return message;
}

std::optional<Message> Message::parse(View data)
{
    if (data.size() < HeaderSize || data.size() > MaxMessage || data[0] != 'K' || data[1] != 'H' || data[2] != Version)
        return {};
    Message message;
    message.m_type = uint16_t(take(&data[4], 2));
    message.m_id = take(&data[8], 4);
    size_t at = HeaderSize;
    for (uint32_t count = take(&data[6], 2); count > 0; --count) {
        if (data.size() - at < FieldSize)
            return {};
        const auto tag = uint16_t(take(&data[at], 2));
        const size_t size = take(&data[at + 4], 4);
        at += FieldSize;
        if (size > data.size() - at)
            return {};
        message.m_fields.push_back({tag, Secret(data.subspan(at, size))});
        at += size;
    }
    if (at != data.size())
        return {};
    return message;
}

Secret Message::encode() const
{
    size_t size = HeaderSize;
    for (const Field &field : m_fields)
        size += FieldSize + field.value.size();
    Secret data(size);
    uint8_t *out = data.data();
    out[0] = 'K';
    out[1] = 'H';
    out[2] = Version;
    put(out + 4, m_type, 2);
    put(out + 6, uint32_t(m_fields.size()), 2);
    put(out + 8, m_id, 4);
    out += HeaderSize;
    for (const Field &field : m_fields) {
        put(out, field.tag, 2);
        put(out + 4, uint32_t(field.value.size()), 4);
        out += FieldSize;
        if (!field.value.empty())
            memcpy(out, field.value.data(), field.value.size());
        out += field.value.size();
    }
    return data;
}

Message &Message::add(Tag tag, View value)
{
    m_fields.push_back({uint16_t(tag), Secret(value)});
    return *this;
}

Message &Message::add(Tag tag, uint32_t value)
{
    uint8_t raw[4];
    put(raw, value, 4);
    return add(tag, View(raw));
}

const Secret *Message::find(Tag tag) const
{
    for (const Field &field : m_fields) {
        if (field.tag == uint16_t(tag))
            return &field.value;
    }
    return nullptr;
}

View Message::get(Tag tag) const
{
    const Secret *value = find(tag);
    return value ? View(*value) : View();
}

Bytes Message::bytes(Tag tag) const
{
    const View value = get(tag);
    return {value.begin(), value.end()};
}

std::optional<uint32_t> Message::number(Tag tag) const
{
    const Secret *value = find(tag);
    if (!value || value->size() != 4)
        return {};
    return take(value->data(), 4);
}

Status Message::status() const
{
    return Status(number(Tag::Status).value_or(uint32_t(Status::Invalid)));
}

Bytes pack(const Message &message)
{
    const Secret data = message.encode();
    return {data.data(), data.data() + data.size()};
}
}
