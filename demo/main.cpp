// SPDX-License-Identifier: GPL-3.0-or-later
// keyhold-demo: one note, encrypted with a key of keyhold. Shows everything an application has to deal with.
#include "vault.h"

#include <KLocalizedQmlContext>

#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QMetaEnum>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUrl>

#include <fcntl.h>
#include <sodium.h>
#include <unistd.h>

#include <cstdio>

using namespace Qt::StringLiterals;

class Note : public QObject
{
    Q_OBJECT
    /// new: nothing stored; closed; open; lost: stored, and the key is gone
    Q_PROPERTY(QString state MEMBER m_state NOTIFY changed)
    /// as stored
    Q_PROPERTY(QString text MEMBER m_text NOTIFY textChanged)
    Q_PROPERTY(QString error MEMBER m_error NOTIFY changed)
    Q_PROPERTY(bool waiting MEMBER m_waiting NOTIFY changed)

public:
    Note()
        : m_path(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + u"/note"_s)
    {
        connect(&m_vault, &Vault::locked, this, &Note::close);
        close();
        settle([](Vault::Error, bool) { });
    }
    ~Note() override
    {
        close();
    }

    // empty: begin a new note with a key that is there
    Q_INVOKABLE void open(const QString &reason, bool empty = false)
    {
        begin();
        m_vault.getKey(u"note"_s, reason, [this, empty](Vault::Error error, QByteArray key) {
            if (error == Vault::None && !(empty ? store(key, QString(), m_path) : load(key))) {
                error = Vault::Failed;
            }
            finish(error, key);
        });
    }

    // A new key, for the first note or, when the user agreed, in the place of a lost one
    Q_INVOKABLE void create(const QString &reason)
    {
        const bool replace = m_state == u"lost";
        begin();
        if (replace) {
            ask(reason, true);
            return;
        }
        m_vault.listKeys([this, reason](Vault::Error error, const QStringList &names) {
            if (error == Vault::None && names.contains(u"note"_s)) {
                open(reason, true); // a key without a note: the file is gone
            } else if (error == Vault::None) {
                handOver(reason);
            } else {
                finish(error, {});
            }
        });
    }

    // Whether it is stored; if not, the text is not taken over and error says so
    Q_INVOKABLE bool save(const QString &text)
    {
        const bool good = store(m_key, text, m_path);
        if (good) {
            m_text = text;
            Q_EMIT textChanged();
        }
        m_error = good ? QString() : u"NotSaved"_s;
        Q_EMIT changed();
        return good;
    }

    Q_INVOKABLE void close()
    {
        sodium_memzero(m_key.data(), size_t(m_key.size()));
        m_key.clear();
        m_text.clear();
        m_error.clear();
        m_state = QFile::exists(m_path) ? u"closed"_s : u"new"_s;
        Q_EMIT textChanged();
        Q_EMIT changed();
    }

    Q_INVOKABLE void restore()
    {
        QDesktopServices::openUrl(QUrl(u"systemsettings://kcm_keyhold/restore"_s));
    }

Q_SIGNALS:
    void changed();
    void textChanged();

private:
    // Our own key, and nobody is asked: first the note under a name that does not count, then the key, then the right name
    void handOver(const QString &reason)
    {
        QByteArray key(crypto_secretbox_KEYBYTES, 0);
        randombytes_buf(key.data(), size_t(key.size()));
        m_text.clear();
        if (!store(key, m_text, fresh())) {
            m_waiting = false;
            m_error = u"NotSaved"_s;
            Q_EMIT changed();
            return;
        }
        m_vault.storeKey(u"note"_s, key, [this, reason, key](Vault::Error, const QByteArray &) {
            // whatever the answer was, or if there was none: the list tells
            settle([this, reason, key](Vault::Error error, bool stored) {
                if (stored || error != Vault::None) {
                    finish(error, key);
                } else {
                    ask(reason, false); // an older version, or no PIN since the update
                }
            });
        });
    }

    // Completes or ends what handOver() began, now or before a crash
    void settle(const std::function<void(Vault::Error error, bool stored)> &then)
    {
        if (!QFile::exists(fresh()) || QFile::exists(m_path)) {
            QFile::remove(fresh());
            then(Vault::None, false);
            return;
        }
        m_vault.listKeys([this, then](Vault::Error error, const QStringList &names) {
            const bool stored = error == Vault::None && names.contains(u"note"_s);
            if (stored) {
                // not QFile::rename(), which copies if it has to
                if (rename(QFile::encodeName(fresh()).constData(), QFile::encodeName(m_path).constData()) != 0) {
                    error = Vault::Unavailable;
                }
                syncFolder();
                if (m_state == u"new") {
                    m_state = u"closed"_s;
                    Q_EMIT changed();
                }
            } else if (error == Vault::None) {
                QFile::remove(fresh());
            }
            then(error, stored);
        });
    }

    void ask(const QString &reason, bool replace)
    {
        m_vault.createKey(u"note"_s, reason, replace, [this](Vault::Error error, const QByteArray &key) {
            if (error == Vault::None && key.size() == crypto_secretbox_KEYBYTES) {
                m_text.clear();
                if (!store(key, m_text, m_path)) {
                    m_error = u"NotSaved"_s;
                }
            }
            finish(error, key);
        });
    }

    void begin()
    {
        m_waiting = true;
        m_error.clear();
        Q_EMIT changed();
    }

    void finish(Vault::Error error, const QByteArray &key)
    {
        m_waiting = false;
        if (error == Vault::None) {
            m_key = key;
            m_state = u"open"_s;
            Q_EMIT textChanged();
        } else if (error == Vault::KeyLost || (error == Vault::NotFound && m_state == u"closed")) {
            // stored data and no key: never start anew without asking
            m_state = u"lost"_s;
        } else if (error != Vault::Cancelled) {
            m_error = QString::fromLatin1(QMetaEnum::fromType<Vault::Error>().valueToKey(error));
        }
        Q_EMIT changed();
    }

    QString fresh() const { return m_path + u".new"_s; }

    void syncFolder() const
    {
        const int folder = ::open(QFile::encodeName(QFileInfo(m_path).path()).constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (folder >= 0) {
            fsync(folder);
            ::close(folder);
        }
    }

    // key: 32 bytes
    bool store(const QByteArray &key, const QString &text, const QString &path)
    {
        const QByteArray plain = text.toUtf8();
        QByteArray sealed(crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES + plain.size(), 0);
        auto *out = reinterpret_cast<unsigned char *>(sealed.data());
        randombytes_buf(out, crypto_secretbox_NONCEBYTES);
        crypto_secretbox_easy(out + crypto_secretbox_NONCEBYTES, reinterpret_cast<const unsigned char *>(plain.constData()),
                              size_t(plain.size()), out, reinterpret_cast<const unsigned char *>(key.constData()));
        QDir().mkpath(QFileInfo(path).path());
        QSaveFile file(path); // syncs the file, not the folder
        const bool good = file.open(QIODevice::WriteOnly) && file.write(sealed) == sealed.size() && file.commit();
        syncFolder();
        return good;
    }

    bool load(const QByteArray &key)
    {
        QFile file(m_path);
        if (key.size() != crypto_secretbox_KEYBYTES || !file.open(QIODevice::ReadOnly)) {
            return false;
        }
        const QByteArray sealed = file.readAll();
        const qsizetype size = sealed.size() - crypto_secretbox_NONCEBYTES - crypto_secretbox_MACBYTES;
        if (size < 0) {
            return false;
        }
        QByteArray plain(size, 0);
        const auto *in = reinterpret_cast<const unsigned char *>(sealed.constData());
        if (crypto_secretbox_open_easy(reinterpret_cast<unsigned char *>(plain.data()), in + crypto_secretbox_NONCEBYTES,
                                       size_t(sealed.size()) - crypto_secretbox_NONCEBYTES, in,
                                       reinterpret_cast<const unsigned char *>(key.constData()))
            != 0) {
            return false;
        }
        m_text = QString::fromUtf8(plain);
        return true;
    }

    Vault m_vault;
    const QString m_path;
    QByteArray m_key;
    QString m_state;
    QString m_text;
    QString m_error;
    bool m_waiting = false;
};

int main(int argc, char **argv)
{
    QGuiApplication app(argc, argv);
    QGuiApplication::setApplicationName(u"keyhold-demo"_s);
    QGuiApplication::setDesktopFileName(u"io.github.masterxq.keyhold-demo"_s);
    if (sodium_init() < 0) {
        return 1;
    }
    Note note;
    QQmlApplicationEngine engine;
    KLocalization::setupLocalizedContext(&engine);
    engine.rootContext()->setContextProperty(u"note"_s, &note);
    engine.loadFromModule("KeyholdDemo", "Main");
    return engine.rootObjects().isEmpty() ? 1 : QGuiApplication::exec();
}

#include "main.moc"
