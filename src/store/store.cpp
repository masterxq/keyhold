// SPDX-License-Identifier: GPL-3.0-or-later
#include "store.h"
#include "channel.h"
#include "crashpoint.h"
#include "files.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <ctime>

using namespace Qt::StringLiterals;

namespace keyhold::store
{
Q_LOGGING_CATEGORY(lcStore, "keyhold.store", QtInfoMsg)

namespace
{
constexpr off_t MaxFile = 4 * 1024 * 1024;

QString encode(View data)
{
    return QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(data.data()), qsizetype(data.size())).toBase64());
}

// nonsense counts as missing
Bytes decode(const QJsonValue &value)
{
    const auto result = QByteArray::fromBase64Encoding(value.toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    if (!result)
        return {};
    return {result.decoded.begin(), result.decoded.end()};
}

QJsonObject costJson(const crypto::Cost &cost, View salt)
{
    return {{u"kdf"_s, u"argon2id"_s},
            {u"passes"_s, qint64(cost.passes)},
            {u"memory-kib"_s, qint64(cost.memoryKiB)},
            {u"salt"_s, encode(salt)}};
}

crypto::Cost costOf(const QJsonObject &object)
{
    if (object[u"kdf"].toString() != u"argon2id")
        return {};
    return {uint32_t(object[u"passes"].toInteger()), uint32_t(object[u"memory-kib"].toInteger())};
}

QJsonObject pairJson(const crypto::LockedPair &pair)
{
    QJsonObject object = costJson(pair.cost, pair.salt);
    object[u"public"] = encode(pair.publicKey);
    object[u"secret"] = encode(pair.box);
    return object;
}

bool readPair(const QJsonValue &value, std::optional<crypto::LockedPair> &out)
{
    if (value.isUndefined())
        return true;
    const QJsonObject object = value.toObject();
    out = crypto::LockedPair{decode(object[u"public"]), costOf(object), decode(object[u"salt"]), decode(object[u"secret"])};
    return out->valid();
}

QJsonObject wrapJson(const Wrap &wrap)
{
    QJsonObject object{{u"id"_s, QString::fromStdString(wrap.id)},
                       {u"backend"_s, QString::fromStdString(wrap.backend)},
                       {u"credential"_s, encode(wrap.credential)},
                       {u"blob"_s, encode(wrap.blob)}};
    if (!wrap.pinNote.empty())
        object[u"pin-note"] = encode(wrap.pinNote);
    if (wrap.pinUnknown)
        object[u"pin-unknown"] = true;
    if (!wrap.nextCredential.empty())
        object[u"next-credential"] = encode(wrap.nextCredential);
    return object;
}

bool readWrap(const QJsonValue &value, std::optional<Wrap> &out)
{
    if (value.isUndefined())
        return true;
    const QJsonObject object = value.toObject();
    out = Wrap{object[u"id"].toString().toStdString(),
               object[u"backend"].toString().toStdString(),
               decode(object[u"credential"]),
               decode(object[u"blob"]),
               decode(object[u"pin-note"]),
               object[u"pin-unknown"].toBool(),
               decode(object[u"next-credential"])};
    return !out->id.empty() && !out->backend.empty() && out->backend.find('/') == std::string::npos;
}

Bytes contextOf(const std::string &app, const std::string &name)
{
    // neither part can contain a zero byte
    std::string text = "keyhold app key";
    text += '\0';
    text += app;
    text += '\0';
    text += name;
    const View bytes = view(text);
    return {bytes.begin(), bytes.end()};
}
}

const Key *User::find(const std::string &app, const std::string &name) const
{
    for (const Key &key : keys) {
        if (key.app == app && key.name == name)
            return &key;
    }
    return nullptr;
}

Bytes boxKey(const Secret &wrappingKey, const std::string &app, const std::string &name, const Secret &key)
{
    return crypto::encrypt(wrappingKey, key, contextOf(app, name));
}

std::optional<Secret> openKey(const Secret &wrappingKey, const Key &entry)
{
    return crypto::decrypt(wrappingKey, entry.box, contextOf(entry.app, entry.name));
}

Bytes serialize(const User &user)
{
    QJsonObject root{{u"format"_s, Format}};
    if (user.pin)
        root[u"pin"] = pairJson(*user.pin);
    if (user.pinNext)
        root[u"pin-next"] = pairJson(*user.pinNext);
    QJsonObject wallet;
    if (!user.wallet.empty())
        wallet[u"sealed"] = encode(user.wallet);
    if (!user.walletRecovery.empty())
        wallet[u"recovery"] = encode(user.walletRecovery);
    if (user.walletPlain)
        wallet[u"unprotected"] = encode(*user.walletPlain);
    root[u"wallet"] = wallet;
    if (user.wrap)
        root[u"wrap"] = wrapJson(*user.wrap);
    if (user.wrapBefore)
        root[u"wrap-before"] = wrapJson(*user.wrapBefore);
    if (user.recovery) {
        QJsonObject recovery = costJson(user.recovery->cost, user.recovery->salt);
        recovery[u"public"] = encode(user.recovery->publicKey);
        recovery[u"created"] = qint64(user.recovery->created);
        root[u"recovery"] = recovery;
    }
    QJsonArray keys;
    for (const Key &key : user.keys) {
        QJsonObject object{{u"app"_s, QString::fromStdString(key.app)},
                           {u"name"_s, QString::fromStdString(key.name)},
                           {u"type"_s, QString::fromStdString(key.type)},
                           {u"created"_s, qint64(key.created)},
                           {u"recoverable"_s, key.recoverable},
                           {u"wrap"_s, QString::fromStdString(key.wrapId)},
                           {u"box"_s, encode(key.box)}};
        if (!key.recovery.empty())
            object[u"recovery"] = encode(key.recovery);
        keys.append(object);
    }
    root[u"keys"] = keys;
    const QByteArray text = QJsonDocument(root).toJson();
    return {text.begin(), text.end()};
}

std::optional<User> parse(View data)
{
    const auto document = QJsonDocument::fromJson(
        QByteArray::fromRawData(reinterpret_cast<const char *>(data.data()), qsizetype(data.size())));
    const QJsonObject root = document.object();
    if (root[u"format"].toInt() != Format)
        return {};
    User user;
    if (!readPair(root[u"pin"], user.pin) || !readPair(root[u"pin-next"], user.pinNext))
        return {};
    const QJsonObject wallet = root[u"wallet"].toObject();
    user.wallet = decode(wallet[u"sealed"]);
    user.walletRecovery = decode(wallet[u"recovery"]);
    if (const Bytes plain = decode(wallet[u"unprotected"]); !plain.empty())
        user.walletPlain = Secret(View(plain));
    // either a PIN and the sealed password, or the unprotected one and no PIN
    if (user.walletPlain ? (user.pin || !user.wallet.empty()) : (!user.pin || user.wallet.empty()))
        return {};
    if (!readWrap(root[u"wrap"], user.wrap) || !readWrap(root[u"wrap-before"], user.wrapBefore))
        return {};
    if (root.contains(u"recovery")) {
        const QJsonObject recovery = root[u"recovery"].toObject();
        user.recovery = Recovery{decode(recovery[u"salt"]), costOf(recovery), decode(recovery[u"public"]),
                                 recovery[u"created"].toInteger()};
        if (user.recovery->publicKey.size() != crypto::KeySize || user.recovery->salt.size() != crypto::SaltSize
            || !user.recovery->cost.sane())
            return {};
    }
    const QJsonArray keys = root[u"keys"].toArray();
    for (const QJsonValue &value : keys) {
        const QJsonObject object = value.toObject();
        Key key{object[u"app"].toString().toStdString(),
                object[u"name"].toString().toStdString(),
                object[u"type"].toString().toStdString(),
                object[u"created"].toInteger(),
                object[u"recoverable"].toBool(),
                object[u"wrap"].toString().toStdString(),
                decode(object[u"box"]),
                decode(object[u"recovery"])};
        if (key.app.empty() || key.name.empty() || key.box.empty())
            return {};
        user.keys.push_back(std::move(key));
    }
    return user;
}

std::optional<Bytes> readFile(const std::string &path)
{
    const Fd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK));
    struct stat info;
    if (!fd || fstat(fd.get(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_size > MaxFile)
        return {};
    Bytes data(size_t(info.st_size));
    for (size_t at = 0; at < data.size();) {
        const ssize_t got = read(fd.get(), data.data() + at, data.size() - at);
        if (got <= 0)
            return {};
        at += size_t(got);
    }
    return data;
}

std::string Directory::file(uint32_t uid, const std::string &suffix) const
{
    return m_path + '/' + std::to_string(uid) + suffix + ".json";
}

Load Directory::load(uint32_t uid, User &user) const
{
    bool found = false;
    for (const char *suffix : {"", ".previous"}) {
        const std::string path = file(uid, suffix);
        if (access(path.c_str(), F_OK) != 0)
            continue;
        found = true;
        const auto data = readFile(path);
        if (auto parsed = data ? parse(*data) : std::nullopt) {
            if (*suffix)
                qCWarning(lcStore) << "store of user" << uid << "is damaged or gone, using the version before";
            user = std::move(*parsed);
            return Load::Ok;
        }
    }
    if (found)
        qCWarning(lcStore) << "store of user" << uid << "is damaged";
    return found ? Load::Damaged : Load::None;
}

bool Directory::save(uint32_t uid, const User &user, Previous previous)
{
    const std::string current = file(uid);
    const std::string before = file(uid, ".previous");
    CRASH_POINT("store-backup");
    if (previous == Previous::Drop) {
        // first, so that no crash leaves it behind; the current file is replaced in one step
        unlink(before.c_str());
        syncDirectoryOf(before);
    } else if (const auto data = readFile(current); data && parse(*data) && !replaceFile(before, *data)) {
        // only a version that can be read is worth keeping; the one before stays otherwise
        qCWarning(lcStore) << "cannot keep the version before";
    }
    CRASH_POINT("store-write");
    if (!replaceFile(current, serialize(user))) {
        qCWarning(lcStore) << "cannot write the store of user" << uid;
        return false;
    }
    CRASH_POINT("store-saved");
    return true;
}

bool Directory::archive(uint32_t uid)
{
    auto data = readFile(file(uid));
    if (!data)
        data = readFile(file(uid, ".previous"));
    if (!data)
        return access(file(uid).c_str(), F_OK) != 0; // nothing there is nothing lost
    const std::string stamp = '.' + std::to_string(time(nullptr));
    for (int i = 0; i < 100; ++i) {
        const std::string path = file(uid, i ? stamp + '-' + std::to_string(i) : stamp);
        if (access(path.c_str(), F_OK) != 0)
            return replaceFile(path, *data);
    }
    return false;
}
}
