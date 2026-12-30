// SPDX-License-Identifier: GPL-3.0-or-later
#include "store.h"
#include "channel.h"
#include "crashpoint.h"
#include "files.h"

#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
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

QJsonObject wrapJson(const Wrap &wrap)
{
    return {{u"id"_s, QString::fromStdString(wrap.id)},
            {u"backend"_s, QString::fromStdString(wrap.backend)},
            {u"credential"_s, encode(wrap.credential)},
            {u"blob"_s, encode(wrap.blob)}};
}

std::optional<Wrap> readWrap(const QJsonValue &value)
{
    const QJsonObject object = value.toObject();
    Wrap wrap{object[u"id"].toString().toStdString(), object[u"backend"].toString().toStdString(), decode(object[u"credential"]),
              decode(object[u"blob"])};
    if (wrap.id.empty() || wrap.backend.empty() || wrap.backend.find('/') != std::string::npos)
        return {};
    return wrap;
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
constexpr char WalletContext[] = "keyhold wallet";
constexpr char IntakeContext[] = "keyhold intake";

// the key and its place; a sealed box has no associated data
std::optional<Secret> openSealed(const crypto::KeyPair &pair, const Key &entry)
{
    const auto plain = crypto::open(pair, entry.sealed);
    const Bytes context = contextOf(entry.app, entry.name);
    if (!plain || plain->size() != crypto::KeySize + context.size()
        || !std::equal(context.begin(), context.end(), plain->data() + crypto::KeySize))
        return {};
    return Secret(View(plain->data(), crypto::KeySize));
}

std::optional<crypto::KeyPair> openIntake(const Secret &wrappingKey, const User &user)
{
    if (!user.intake)
        return {};
    auto secret = crypto::decrypt(wrappingKey, user.intake->box, view(IntakeContext));
    auto pair = secret ? crypto::KeyPair::fromSecret(std::move(*secret)) : std::nullopt;
    return pair && pair->publicKey == user.intake->publicKey ? std::move(pair) : std::nullopt;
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

Bytes sealKey(const Intake &intake, const std::string &app, const std::string &name, const Secret &key)
{
    const Bytes context = contextOf(app, name);
    Secret plain(key.size() + context.size());
    std::copy_n(key.data(), key.size(), plain.data());
    std::copy(context.begin(), context.end(), plain.data() + key.size());
    return crypto::seal(intake.publicKey, plain);
}

bool settle(const Secret &wrappingKey, User &user)
{
    if (!openWallet(wrappingKey, user))
        return false;
    const auto pair = openIntake(wrappingKey, user);
    bool changed = false;
    for (Key &key : user.keys) {
        if (key.sealed.empty())
            continue;
        const bool present = user.wrap && key.wrapId == user.wrap->id;
        if (const auto secret = present && pair ? openSealed(*pair, key) : std::nullopt) {
            key.box = boxKey(wrappingKey, key.app, key.name, *secret);
        } else {
            qCWarning(lcStore) << "the key" << key.name.c_str() << "of" << key.app.c_str() << "was stored but does not open";
            key.box = std::move(key.sealed); // opens with nothing, as every lost one
            if (present)
                key.wrapId.clear();
        }
        key.sealed.clear();
        changed = true;
    }
    if (!pair) {
        const crypto::KeyPair fresh = crypto::KeyPair::random();
        user.intake = Intake{fresh.publicKey, crypto::encrypt(wrappingKey, fresh.secret, view(IntakeContext))};
        changed = true;
    }
    return changed;
}

Bytes boxWallet(const Secret &wrappingKey, const Secret &password)
{
    return crypto::encrypt(wrappingKey, password, view(WalletContext));
}

std::optional<Secret> openWallet(const Secret &wrappingKey, const User &user)
{
    return crypto::decrypt(wrappingKey, user.wallet, view(WalletContext));
}

Bytes serialize(const User &user)
{
    const bool sealed = std::any_of(user.keys.begin(), user.keys.end(), [](const Key &key) {
        return !key.sealed.empty();
    });
    QJsonObject root{{u"format"_s, sealed ? SealedFormat : Format}};
    if (!user.account.empty())
        root[u"account"] = QString::fromStdString(user.account);
    QJsonObject wallet;
    if (user.walletPlain) {
        wallet[u"unprotected"] = encode(*user.walletPlain);
    } else {
        wallet[u"box"] = encode(user.wallet);
        wallet[u"recovery"] = encode(user.walletRecovery);
    }
    root[u"wallet"] = wallet;
    if (user.wrap)
        root[u"wrap"] = wrapJson(*user.wrap);
    if (user.recovery) {
        QJsonObject recovery = costJson(user.recovery->cost, user.recovery->salt);
        recovery[u"public"] = encode(user.recovery->publicKey);
        recovery[u"created"] = qint64(user.recovery->created);
        recovery[u"login"] = QString::fromStdString(user.recovery->loginHash);
        root[u"recovery"] = recovery;
    }
    if (user.intake)
        root[u"intake"] = QJsonObject{{u"public"_s, encode(user.intake->publicKey)}, {u"box"_s, encode(user.intake->box)}};
    QJsonArray keys;
    for (const Key &key : user.keys) {
        QJsonObject object{{u"app"_s, QString::fromStdString(key.app)},
                           {u"name"_s, QString::fromStdString(key.name)},
                           {u"type"_s, QString::fromStdString(key.type)},
                           {u"created"_s, qint64(key.created)},
                           {u"recoverable"_s, key.recoverable},
                           {u"wrap"_s, QString::fromStdString(key.wrapId)}};
        if (key.sealed.empty())
            object[u"box"] = encode(key.box);
        else
            object[u"sealed"] = encode(key.sealed);
        if (!key.recovery.empty())
            object[u"recovery"] = encode(key.recovery);
        keys.append(object);
    }
    root[u"keys"] = keys;
    QJsonArray retired;
    for (const Retired &old : user.retired)
        retired.append(QJsonObject{{u"backend"_s, QString::fromStdString(old.backend)}, {u"credential"_s, encode(old.credential)}});
    if (!retired.isEmpty())
        root[u"retired"] = retired;
    const QByteArray text = QJsonDocument(root).toJson();
    return {text.begin(), text.end()};
}

std::optional<User> parse(View data)
{
    const auto document = QJsonDocument::fromJson(
        QByteArray::fromRawData(reinterpret_cast<const char *>(data.data()), qsizetype(data.size())));
    const QJsonObject root = document.object();
    if (const int format = root[u"format"].toInt(); format != Format && format != SealedFormat)
        return {};
    User user;
    user.account = root[u"account"].toString().toStdString();
    const QJsonObject wallet = root[u"wallet"].toObject();
    if (const Bytes plain = decode(wallet[u"unprotected"]); !plain.empty()) {
        // before the set-up there is nothing else
        user.walletPlain = Secret(View(plain));
        return user;
    }
    user.wallet = decode(wallet[u"box"]);
    user.walletRecovery = decode(wallet[u"recovery"]);
    if (user.wallet.empty() || user.walletRecovery.empty())
        return {};
    user.wrap = readWrap(root[u"wrap"]);
    const QJsonObject recovery = root[u"recovery"].toObject();
    user.recovery = Recovery{decode(recovery[u"salt"]), costOf(recovery), decode(recovery[u"public"]),
                             recovery[u"created"].toInteger(), recovery[u"login"].toString().toStdString()};
    if (user.recovery->publicKey.size() != crypto::KeySize || user.recovery->salt.size() != crypto::SaltSize
        || !user.recovery->cost.sane() || user.recovery->loginHash.find_first_of(":\n") != std::string::npos)
        return {};
    const QJsonObject intake = root[u"intake"].toObject();
    // a damaged one is made again, what was sealed to it is for the recovery code then
    if (Intake read{decode(intake[u"public"]), decode(intake[u"box"])}; read.publicKey.size() == crypto::KeySize && !read.box.empty())
        user.intake = std::move(read);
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
                decode(object[u"recovery"]),
                decode(object[u"sealed"])};
        if (key.app.empty() || key.name.empty() || key.box.empty() == key.sealed.empty())
            return {};
        user.keys.push_back(std::move(key));
    }
    const QJsonArray retired = root[u"retired"].toArray();
    for (const QJsonValue &value : retired) {
        Retired old{value[u"backend"].toString().toStdString(), decode(value[u"credential"])};
        if (!old.backend.empty() && old.backend.find('/') == std::string::npos && !old.credential.empty())
            user.retired.push_back(std::move(old));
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

std::string Directory::accountFile(uint32_t uid) const
{
    return m_path + "/accounts/" + std::to_string(uid);
}

Load Directory::load(uint32_t uid, User &user)
{
    User found;
    const Load result = read(uid, found);
    if (result == Load::Ok && m_belongs && !m_belongs(uid, found)) {
        qCWarning(lcStore) << "the store of user" << uid << "is of an earlier account; putting it aside";
        return putAside(uid) ? Load::None : Load::Damaged;
    }
    // Before the set-up no code brings anything back, and waiting does not either. A file that cannot be read right now,
    // or of a later version, is something else.
    if (result == Load::Damaged && access(accountFile(uid).c_str(), F_OK) != 0 && errno == ENOENT) {
        const auto data = readFile(file(uid));
        if (data && !QJsonDocument::fromJson(QByteArray(reinterpret_cast<const char *>(data->data()), qsizetype(data->size()))).isObject()) {
            qCWarning(lcStore) << "nothing of the store of user" << uid << "can be used; putting it aside";
            return putAside(uid) ? Load::None : Load::Damaged;
        }
    }
    if (result == Load::Ok)
        user = std::move(found);
    return result;
}

bool Directory::putAside(uint32_t uid)
{
    // the store itself last, so that the next look goes on where this one was interrupted
    if (!archive(uid) || (unlink(accountFile(uid).c_str()) != 0 && errno != ENOENT))
        return false;
    syncDirectoryOf(accountFile(uid));
    unlink(file(uid, ".previous").c_str());
    unlink(file(uid).c_str());
    return syncDirectoryOf(file(uid));
}

Load Directory::read(uint32_t uid, User &user) const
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
    // an account that is set up has a store, or had one
    found = found || access(accountFile(uid).c_str(), F_OK) == 0;
    if (found)
        qCWarning(lcStore) << "store of user" << uid << "is damaged or gone";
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
    } else if (previous == Previous::Same) {
        if (!replaceFile(before, serialize(user))) {
            qCWarning(lcStore) << "cannot write the copy of the store of user" << uid;
            return false;
        }
        CRASH_POINT("store-copied");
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
    User user;
    const Load found = read(uid, user);
    if (found == Load::None)
        return true;
    Bytes data;
    if (found == Load::Ok) {
        if (user.wrap)
            user.wrap->credential.clear();
        user.retired.clear();
        data = serialize(user);
    } else if (const auto damaged = readFile(file(uid))) {
        data = *damaged;
    } else {
        return access(file(uid).c_str(), F_OK) != 0; // gone, nothing to keep
    }
    const std::string stamp = '.' + std::to_string(time(nullptr));
    for (int i = 0; i < 100; ++i) {
        const std::string path = file(uid, i ? stamp + '-' + std::to_string(i) : stamp);
        if (access(path.c_str(), F_OK) != 0)
            return replaceFile(path, data);
    }
    return false;
}

std::vector<uint32_t> Directory::users() const
{
    std::vector<uint32_t> result;
    const QStringList names = QDir(QString::fromStdString(m_path)).entryList({u"*.json"_s}, QDir::Files);
    for (const QString &name : names) {
        bool number = false;
        const uint uid = QStringView(name).chopped(5).toUInt(&number);
        if (number)
            result.push_back(uid);
    }
    return result;
}

bool Directory::mark(uint32_t uid) const
{
    const std::string directory = m_path + "/accounts";
    // seen by everyone, unlike the store beside it
    if ((mkdir(directory.c_str(), 0755) != 0 && errno != EEXIST) || chmod(directory.c_str(), 0755) != 0
        || chmod(m_path.c_str(), 0711) != 0)
        return false;
    const std::string path = accountFile(uid);
    if (access(path.c_str(), F_OK) == 0)
        return true;
    const Fd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0644));
    return fd && fchmod(fd.get(), 0644) == 0 && syncDirectoryOf(path);
}
}
