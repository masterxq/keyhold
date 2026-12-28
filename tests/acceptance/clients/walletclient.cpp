// SPDX-License-Identifier: GPL-3.0-or-later
// One wallet access the way real applications do it. Prints one JSON line: result, error, duration.
//   walletclient <api> <read|write> <key> [value]
// api: libsecret, qtkeychain, kwallet (synchronous KWallet API), kwallet-async
#include <KWallet>
#include <QApplication>
#include <QElapsedTimer>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTextStream>
#include <qt6keychain/keychain.h>
#undef signals
#include <libsecret/secret.h>

static QElapsedTimer s_clock;

static int report(const QString &result, const QString &value = {}, const QString &error = {})
{
    const QJsonObject line{{QStringLiteral("result"), result},
                           {QStringLiteral("value"), value},
                           {QStringLiteral("error"), error},
                           {QStringLiteral("ms"), s_clock.elapsed()}};
    QTextStream(stdout) << QJsonDocument(line).toJson(QJsonDocument::Compact) << Qt::endl;
    return result == QLatin1String("ok") ? 0 : 1;
}

static int withLibsecret(bool write, const QString &key, const QString &value)
{
    static const SecretSchema schema = {"org.example.keyhold.acceptance",
                                        SECRET_SCHEMA_NONE,
                                        {{"entry", SECRET_SCHEMA_ATTRIBUTE_STRING}, {nullptr, SECRET_SCHEMA_ATTRIBUTE_STRING}},
                                        0, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr};
    GError *error = nullptr;
    if (write) {
        const bool ok = secret_password_store_sync(&schema, SECRET_COLLECTION_DEFAULT, "acceptance", value.toUtf8().constData(),
                                                   nullptr, &error, "entry", key.toUtf8().constData(), nullptr);
        return ok ? report(QStringLiteral("ok")) : report(QStringLiteral("error"), {}, QString::fromUtf8(error ? error->message : ""));
    }
    gchar *secret = secret_password_lookup_sync(&schema, nullptr, &error, "entry", key.toUtf8().constData(), nullptr);
    if (error) {
        return report(QStringLiteral("error"), {}, QString::fromUtf8(error->message));
    }
    return secret ? report(QStringLiteral("ok"), QString::fromUtf8(secret)) : report(QStringLiteral("missing"));
}

static int withQtKeychain(bool write, const QString &key, const QString &value)
{
    QKeychain::Job *job;
    if (write) {
        auto *w = new QKeychain::WritePasswordJob(QStringLiteral("acceptance"));
        w->setTextData(value);
        job = w;
    } else {
        job = new QKeychain::ReadPasswordJob(QStringLiteral("acceptance"));
    }
    job->setKey(key);
    job->setAutoDelete(false);
    QObject::connect(job, &QKeychain::Job::finished, qApp, &QCoreApplication::quit);
    job->start();
    qApp->exec();
    if (job->error() == QKeychain::EntryNotFound) {
        return report(QStringLiteral("missing"));
    }
    if (job->error()) {
        return report(QStringLiteral("error"), {}, job->errorString());
    }
    return report(QStringLiteral("ok"), write ? QString() : static_cast<QKeychain::ReadPasswordJob *>(job)->textData());
}

static int withKWallet(bool async, bool write, const QString &key, const QString &value)
{
    using KWallet::Wallet;
    Wallet *wallet = Wallet::openWallet(Wallet::LocalWallet(), 0, async ? Wallet::Asynchronous : Wallet::Synchronous);
    if (!wallet) {
        return report(QStringLiteral("error"), {}, QStringLiteral("openWallet returned null"));
    }
    if (async) {
        bool opened = false;
        QObject::connect(wallet, &Wallet::walletOpened, qApp, [&](bool ok) {
            opened = ok;
            qApp->quit();
        });
        qApp->exec();
        if (!opened) {
            return report(QStringLiteral("error"), {}, QStringLiteral("walletOpened(false)"));
        }
    }
    if (!wallet->hasFolder(QStringLiteral("acceptance"))) {
        if (!write) {
            return report(QStringLiteral("missing"));
        }
        wallet->createFolder(QStringLiteral("acceptance"));
    }
    wallet->setFolder(QStringLiteral("acceptance"));
    if (write) {
        const int rc = wallet->writePassword(key, value);
        return rc == 0 ? report(QStringLiteral("ok")) : report(QStringLiteral("error"), {}, QStringLiteral("writePassword %1").arg(rc));
    }
    QString read;
    if (wallet->readPassword(key, read) != 0 || read.isEmpty()) {
        return report(QStringLiteral("missing"));
    }
    return report(QStringLiteral("ok"), read);
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    const QStringList a = app.arguments();
    if (a.size() < 4) {
        return 2;
    }
    const bool write = a.at(2) == QLatin1String("write");
    const QString value = a.value(4);
    s_clock.start();
    if (a.at(1) == QLatin1String("libsecret")) {
        return withLibsecret(write, a.at(3), value);
    }
    if (a.at(1) == QLatin1String("qtkeychain")) {
        return withQtKeychain(write, a.at(3), value);
    }
    if (a.at(1) == QLatin1String("kwallet") || a.at(1) == QLatin1String("kwallet-async")) {
        return withKWallet(a.at(1) == QLatin1String("kwallet-async"), write, a.at(3), value);
    }
    return 2;
}
