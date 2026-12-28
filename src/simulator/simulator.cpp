// SPDX-License-Identifier: GPL-3.0-or-later
#include "simulator.h"
#include "crypto.h"

#include <endian.h>
#include <sodium.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iterator>
#include <sstream>
#include <thread>

namespace keyhold::simulator
{
using tee::AuthType;
using tee::GkAnswer;
using tee::KmError;
using wire::Message;
using wire::Tag;

namespace
{
constexpr size_t MaxRunning = 16;
constexpr size_t MaxRecords = 10; ///< of Gatekeeper
// HardwareAuthToken: version, challenge, user id, authenticator id, type, timestamp, HMAC-SHA256
constexpr size_t TokenSize = 69;
constexpr size_t TokenSigned = TokenSize - 32;
// password_handle_t: version, user id, flags, salt, signature, hardware backed
constexpr size_t HandleSize = 58;
constexpr size_t HandleSigned = 25;

uint64_t random64()
{
    uint64_t value;
    do {
        randombytes_buf(&value, sizeof value);
    } while (!value);
    return value;
}

Bytes mac(const Secret &key, View first, View second = {})
{
    crypto_auth_hmacsha256_state state;
    crypto_auth_hmacsha256_init(&state, key.data(), key.size());
    crypto_auth_hmacsha256_update(&state, first.data(), first.size());
    crypto_auth_hmacsha256_update(&state, second.data(), second.size());
    Bytes out(crypto_auth_hmacsha256_BYTES);
    crypto_auth_hmacsha256_final(&state, out.data());
    return out;
}

uint64_t load64(View data, size_t at)
{
    uint64_t value;
    memcpy(&value, &data[at], sizeof value);
    return value;
}
}

Simulator::Simulator(std::string stateDirectory)
    : m_file(stateDirectory.empty() ? std::string() : stateDirectory + "/simulator")
    , m_failures(stateDirectory.empty() ? std::string() : stateDirectory + "/simulator-failures")
    , m_event(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK))
    , m_rootKey(Secret::random(32))
    , m_passwordKey(Secret::random(32))
    , m_tokenKey(Secret::random(32))
{
    load();
}

void Simulator::load()
{
    std::ifstream in(m_file, std::ios::binary);
    if (m_file.empty() || !in) {
        save();
        return;
    }
    const Bytes data((std::istreambuf_iterator<char>(in)), {});
    const auto state = Message::parse(data);
    if (!state || state->get(Tag::Payload).size() != 32)
        return;
    m_rootKey = Secret(state->get(Tag::Payload));
    m_passwordKey = Secret(state->get(Tag::Pin));
    const Bytes records = state->bytes(Tag::Credential);
    for (size_t at = 0; at + 12 <= records.size(); at += 12) {
        uint32_t user;
        memcpy(&user, &records[at], sizeof user);
        m_records.emplace_back(user, load64(records, at + 4));
    }
    m_patchLevel = state->number(Tag::Passes).value_or(1);
    const Bytes fingers = state->bytes(Tag::FingerList);
    m_fingers.resize(fingers.size() / 4);
    memcpy(m_fingers.data(), fingers.data(), m_fingers.size() * 4);
    if (const Bytes id = state->bytes(Tag::Handle); id.size() == 8)
        m_authenticatorId = load64(id, 0);
}

void Simulator::save() const
{
    if (m_file.empty())
        return;
    const auto *fingers = reinterpret_cast<const uint8_t *>(m_fingers.data());
    const auto *id = reinterpret_cast<const uint8_t *>(&m_authenticatorId);
    Bytes records;
    for (const auto &[user, secureId] : m_records) {
        const auto *first = reinterpret_cast<const uint8_t *>(&user);
        const auto *second = reinterpret_cast<const uint8_t *>(&secureId);
        records.insert(records.end(), first, first + 4);
        records.insert(records.end(), second, second + 8);
    }
    Message state;
    state.add(Tag::Payload, m_rootKey)
        .add(Tag::Pin, m_passwordKey)
        .add(Tag::Credential, records)
        .add(Tag::Passes, m_patchLevel)
        .add(Tag::FingerList, View(fingers, m_fingers.size() * 4))
        .add(Tag::Handle, View(id, 8));
    replaceFile(m_file, state.encode());
}

int Simulator::fault(Lock &lock, const std::string &call)
{
    ++m_calls[call];
    const auto it = m_faults.find(call);
    if (it != m_faults.end()) {
        Fault &fault = it->second;
        if (fault.delayMs > 0) {
            const int delay = fault.delayMs;
            lock.unlock();
            std::this_thread::sleep_for(std::chrono::milliseconds(delay));
            lock.lock();
        } else if (fault.hang) {
            m_changed.wait(lock, [&] {
                const auto now = m_faults.find(call);
                return now == m_faults.end() || !now->second.hang;
            });
        } else if (fault.left != 0) {
            if (fault.left > 0)
                --fault.left;
            return fault.code;
        }
    }
    return m_tee ? 0 : int(KmError::NoAnswer);
}

// ---- Keymaster

bool Simulator::hardware()
{
    const Lock lock(m_mutex);
    return m_tee;
}

KmError Simulator::importKey(const tee::Import &import, Bytes &keyBlob)
{
    Lock lock(m_mutex);
    if (const int code = fault(lock, "import"))
        return KmError(code);
    Message inside;
    inside.add(Tag::Payload, import.key)
        .add(Tag::Handle, View(reinterpret_cast<const uint8_t *>(&import.secureUserId), 8))
        .add(Tag::Method, uint32_t(import.authType))
        .add(Tag::Passes, m_patchLevel);
    keyBlob = crypto::encrypt(m_rootKey, inside.encode(), {});
    return KmError::Ok;
}

KmError Simulator::upgradeKey(View keyBlob, Bytes &upgraded)
{
    Lock lock(m_mutex);
    if (const int code = fault(lock, "upgrade"))
        return KmError(code);
    const auto plain = crypto::decrypt(m_rootKey, keyBlob, {});
    const auto inside = plain ? Message::parse(*plain) : std::nullopt;
    if (!inside)
        return KmError::InvalidKeyBlob;
    Message fresh;
    fresh.add(Tag::Payload, inside->get(Tag::Payload))
        .add(Tag::Handle, inside->get(Tag::Handle))
        .add(Tag::Method, inside->get(Tag::Method))
        .add(Tag::Passes, m_patchLevel);
    upgraded = crypto::encrypt(m_rootKey, fresh.encode(), {});
    return KmError::Ok;
}

KmError Simulator::beginDecrypt(View keyBlob, View nonce, uint64_t &operationHandle)
{
    Lock lock(m_mutex);
    if (const int code = fault(lock, "begin"))
        return KmError(code);
    const auto plain = crypto::decrypt(m_rootKey, keyBlob, {});
    const auto inside = plain ? Message::parse(*plain) : std::nullopt;
    if (!inside)
        return KmError::InvalidKeyBlob;
    if (inside->number(Tag::Passes) != m_patchLevel)
        return KmError::KeyRequiresUpgrade;
    if (m_running.size() >= MaxRunning)
        return KmError::TooManyOperations;
    operationHandle = random64();
    m_running.emplace(operationHandle,
                      Running{Secret(inside->get(Tag::Payload)), Bytes(nonce.begin(), nonce.end()),
                              load64(inside->get(Tag::Handle), 0), inside->number(Tag::Method).value_or(0)});
    return KmError::Ok;
}

KmError Simulator::finish(uint64_t operationHandle, View ciphertext, View authToken, Secret &plain)
{
    Lock lock(m_mutex);
    const auto it = m_running.find(operationHandle);
    if (it == m_running.end())
        return KmError::InvalidOperationHandle;
    const Running running = std::move(it->second);
    m_running.erase(it); // any answer ends the operation
    if (const int code = fault(lock, "finish"))
        return KmError(code);
    if (authToken.size() != TokenSize)
        return KmError::KeyUserNotAuthenticated;
    const Bytes expected = mac(m_tokenKey, authToken.first(TokenSigned));
    uint32_t type;
    memcpy(&type, &authToken[25], sizeof type);
    const bool good = sodium_memcmp(expected.data(), &authToken[TokenSigned], expected.size()) == 0
        && load64(authToken, 1) == operationHandle
        && (load64(authToken, 9) == running.secureUserId || load64(authToken, 17) == running.secureUserId)
        && (be32toh(type) & running.authType);
    if (!good)
        return KmError::KeyUserNotAuthenticated;
    if (ciphertext.size() < crypto_aead_aes256gcm_ABYTES || running.nonce.size() != crypto_aead_aes256gcm_NPUBBYTES)
        return KmError::VerificationFailed;
    plain = Secret(ciphertext.size() - crypto_aead_aes256gcm_ABYTES);
    if (crypto_aead_aes256gcm_decrypt(plain.data(), nullptr, nullptr, ciphertext.data(), ciphertext.size(), nullptr, 0,
                                      running.nonce.data(), running.key.data())
        != 0)
        return KmError::VerificationFailed;
    return KmError::Ok;
}

void Simulator::abort(uint64_t operationHandle)
{
    const Lock lock(m_mutex);
    m_running.erase(operationHandle);
}

// ---- Gatekeeper

Bytes Simulator::token(uint64_t challenge, uint64_t userId, uint64_t authenticatorId, AuthType type) const
{
    Bytes token(TokenSigned);
    timespec now{};
    clock_gettime(CLOCK_BOOTTIME, &now);
    const uint32_t typeBe = htobe32(uint32_t(type));
    const uint64_t timeBe = htobe64(uint64_t(now.tv_sec) * 1000 + uint64_t(now.tv_nsec) / 1000000);
    memcpy(&token[1], &challenge, 8);
    memcpy(&token[9], &userId, 8);
    memcpy(&token[17], &authenticatorId, 8);
    memcpy(&token[25], &typeBe, 4);
    memcpy(&token[29], &timeBe, 8);
    const Bytes signature = mac(m_tokenKey, token);
    token.insert(token.end(), signature.begin(), signature.end());
    return token;
}

Bytes Simulator::handleFor(uint64_t secureUserId, View password) const
{
    Bytes handle(HandleSigned);
    const uint64_t salt = random64();
    handle[0] = 2;
    memcpy(&handle[1], &secureUserId, 8);
    memcpy(&handle[17], &salt, 8);
    const Bytes signature = mac(m_passwordKey, handle, password);
    handle.insert(handle.end(), signature.begin(), signature.end());
    handle.push_back(1);
    return handle;
}

uint64_t Simulator::secureUserId(View handle)
{
    return handle.size() == HandleSize ? load64(handle, 1) : 0;
}

GkAnswer Simulator::enroll(uint32_t user, View password, Bytes &handle)
{
    Lock lock(m_mutex);
    if (fault(lock, "enroll"))
        return {GkAnswer::NoAnswer};
    const uint64_t id = random64();
    std::erase_if(m_records, [&](const auto &record) {
        return record.first == user;
    });
    // no room: the oldest one goes
    if (m_records.size() >= MaxRecords)
        m_records.erase(m_records.begin());
    m_records.emplace_back(user, id);
    save();
    handle = handleFor(id, password);
    return {};
}

GkAnswer Simulator::verify(uint32_t user, uint64_t challenge, View handle, View password, Bytes &authToken)
{
    Lock lock(m_mutex);
    if (fault(lock, "verify"))
        return {GkAnswer::NoAnswer};
    // without its record the device refuses, as if the password were wrong
    if (handle.size() != HandleSize || std::ranges::find(m_records, std::pair(user, load64(handle, 1))) == m_records.end())
        return {GkAnswer::Wrong};
    const View id = handle.subspan(1, 8);
    m_failures.setClockOffset(m_clock);
    if (const uint32_t seconds = m_failures.wait(id))
        return {GkAnswer::Retry, seconds * 1000};
    m_failures.attempt(id);
    const Bytes signature = mac(m_passwordKey, handle.first(HandleSigned), password);
    if (sodium_memcmp(signature.data(), &handle[HandleSigned], signature.size()) != 0) {
        const uint32_t seconds = m_failures.wait(id);
        return seconds ? GkAnswer{GkAnswer::Retry, seconds * 1000} : GkAnswer{GkAnswer::Wrong};
    }
    m_failures.success(id);
    authToken = token(challenge, load64(handle, 1), 0, AuthType::Password);
    return {};
}

bool Simulator::remove(uint32_t user)
{
    Lock lock(m_mutex);
    if (fault(lock, "remove"))
        return false;
    std::erase_if(m_records, [&](const auto &record) {
        return record.first == user;
    });
    save();
    return true;
}

// ---- finger sensor

bool Simulator::present()
{
    const Lock lock(m_mutex);
    return m_sensor && m_tee;
}

uint64_t Simulator::authenticatorId()
{
    const Lock lock(m_mutex);
    return m_sensor && m_tee && !m_fingers.empty() ? m_authenticatorId : 0;
}

Bytes Simulator::fingerList()
{
    const Lock lock(m_mutex);
    if (!m_sensor || !m_tee)
        return {};
    const auto *data = reinterpret_cast<const uint8_t *>(m_fingers.data());
    return {data, data + m_fingers.size() * 4};
}

bool Simulator::start(uint64_t challenge)
{
    Lock lock(m_mutex);
    if (fault(lock, "finger") || !m_sensor || m_fingers.empty() || m_scanning)
        return false;
    m_events.clear();
    m_scanning = true;
    m_challenge = challenge;
    return true;
}

void Simulator::cancel()
{
    const Lock lock(m_mutex);
    m_scanning = false;
    m_events.clear();
}

void Simulator::post(Event event, Bytes token)
{
    m_events.emplace_back(event, std::move(token));
    eventfd_write(m_event.get(), 1);
}

tee::FingerSensor::Event Simulator::read(Bytes &authToken)
{
    const Lock lock(m_mutex);
    if (m_events.empty()) {
        eventfd_t ignored;
        eventfd_read(m_event.get(), &ignored);
        return Event::None;
    }
    auto [event, token] = std::move(m_events.front());
    m_events.erase(m_events.begin());
    if (event == Event::Matched)
        authToken = std::move(token);
    return event;
}

// ---- control

std::string Simulator::boot()
{
    const Lock lock(m_mutex);
    return bootId() + '+' + std::to_string(m_boots);
}

std::string Simulator::command(const std::string &line)
{
    std::istringstream in(line);
    std::string verb, what;
    in >> verb >> what;
    const Lock lock(m_mutex);
    static const std::set<std::string> Calls = {"import", "upgrade", "begin", "finish", "enroll", "verify", "remove", "finger"};
    const auto newFinger = [&] {
        m_fingers.push_back(uint32_t(random64()));
        m_authenticatorId = random64();
        save();
    };

    if (verb == "finger") {
        if (what == "add") {
            newFinger();
        } else if (what == "remove") {
            // as on the devices: the authenticator id stays
            if (m_fingers.empty())
                return "error no finger";
            m_fingers.pop_back();
            save();
        } else if (what == "clear") {
            m_fingers.clear();
            save();
        } else if (what == "touch" || what == "miss" || what == "match") {
            if (!m_scanning)
                return "error not scanning";
            post(Event::Touched);
            if (what == "miss")
                post(Event::NotRecognised);
            if (what == "match")
                post(Event::Matched, token(m_challenge, 0, m_authenticatorId, AuthType::Fingerprint));
        } else {
            return "error unknown";
        }
    } else if (verb == "sensor" && (what == "on" || what == "off")) {
        m_sensor = what == "on";
        if (!m_sensor && m_scanning)
            post(Event::Gone);
    } else if (verb == "tee" && (what == "on" || what == "off")) {
        m_tee = what == "on";
        if (!m_tee && m_scanning)
            post(Event::Gone);
    } else if ((verb == "fail" || verb == "hang" || verb == "delay") && Calls.contains(what)) {
        Fault fault;
        fault.hang = verb == "hang";
        if (verb == "fail")
            in >> fault.code >> fault.left;
        if (verb == "delay")
            in >> fault.delayMs;
        if (fault.code == 0 || fault.left == 0) {
            // a count that did not parse leaves 0 behind
            fault.code = fault.code ? fault.code : 1;
            fault.left = -1;
        }
        m_faults[what] = fault;
        m_changed.notify_all();
    } else if (verb == "ok") {
        m_faults.clear();
        m_tee = m_sensor = true;
        m_changed.notify_all();
    } else if (verb == "clock") {
        m_clock += atoll(what.c_str());
    } else if (verb == "reboot") {
        ++m_boots;
        m_running.clear();
        m_tokenKey = Secret::random(32);
        if (m_scanning)
            post(Event::Gone);
    } else if (verb == "wipe") {
        // everything, or one of the parts
        if (!what.empty() && what != "keymaster" && what != "gatekeeper" && what != "records")
            return "error unknown";
        if (what.empty() || what == "keymaster")
            m_rootKey = Secret::random(32);
        if (what.empty() || what == "gatekeeper")
            m_passwordKey = Secret::random(32);
        if (what.empty() || what == "records")
            m_records.clear();
        save();
    } else if (verb == "update") {
        ++m_patchLevel;
        save();
    } else if (verb == "crash") {
        _exit(70);
    } else if (verb == "state") {
        std::string text = "fingers=" + std::to_string(m_fingers.size()) + " scanning=" + (m_scanning ? "1" : "0")
            + " operations=" + std::to_string(m_running.size()) + " tee=" + (m_tee ? "1" : "0")
            + " sensor=" + (m_sensor ? "1" : "0");
        for (const std::string &call : Calls)
            text += ' ' + call + '=' + std::to_string(m_calls[call]);
        return text;
    } else {
        return "error unknown";
    }
    return "ok";
}

bool serveControl(Simulator &simulator, const std::string &path)
{
    sockaddr_un at{};
    at.sun_family = AF_UNIX;
    if (path.size() >= sizeof at.sun_path)
        return false;
    memcpy(at.sun_path, path.data(), path.size());
    unlink(path.c_str());
    Fd listener(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!listener || bind(listener.get(), reinterpret_cast<const sockaddr *>(&at), sizeof at) != 0
        || listen(listener.get(), 8) != 0)
        return false;
    std::thread([&simulator, listener = std::move(listener)] {
        for (;;) {
            const Fd peer(accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
            char buffer[256];
            const ssize_t size = peer ? ::read(peer.get(), buffer, sizeof buffer) : 0;
            if (size <= 0)
                continue;
            const std::string answer = simulator.command(std::string(buffer, size_t(size))) + '\n';
            send(peer.get(), answer.data(), answer.size(), MSG_NOSIGNAL);
        }
    }).detach();
    return true;
}
}
