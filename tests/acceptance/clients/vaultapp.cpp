// SPDX-License-Identifier: GPL-3.0-or-later
// An application with keys of its own. Installed twice, as acceptance-bank and acceptance-notes, so that there are two
// identities. Opens a window, makes one call to keyhold and prints one JSON line with the result.
//   acceptance-bank <create|get|delete|list|capabilities> [key] [reason]
//   acceptance-bank store <key> <64 hex digits>
//      --background         no window
//      --cancel-after <ms>  takes the request back
//      --not-recoverable    option of create
//      --replace-lost       option of create
//      --stay <ms>          keeps the window open afterwards
//      --listen <ms>        no call: prints the seconds until the signal Locked
#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusUnixFileDescriptor>
#include <QElapsedTimer>
#include <QGuiApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPainter>
#include <QRasterWindow>
#include <QTextStream>
#include <QTimer>
#include <climits>
#include <fcntl.h>
#include <unistd.h>

static const QString kName = QStringLiteral("io.github.masterxq.Keyhold1");
static const QString kPath = QStringLiteral("/io/github/masterxq/Keyhold1");

class Window : public QRasterWindow
{
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.fillRect(QRect(QPoint(), size()), QColor(0xe8, 0xf0, 0xe8));
        p.drawText(QRect(QPoint(), size()), Qt::AlignCenter, title());
    }
};

class Listener : public QObject
{
    Q_OBJECT
public:
    QElapsedTimer clock;
public Q_SLOTS:
    void locked()
    {
        QTextStream(stdout) << "{\"result\":\"locked\",\"ms\":" << clock.elapsed() << "}" << Qt::endl;
        QCoreApplication::quit();
    }
};

static void print(QJsonObject line, qint64 ms)
{
    line[QStringLiteral("ms")] = ms;
    QTextStream(stdout) << QJsonDocument(line).toJson(QJsonDocument::Compact) << Qt::endl;
}

int main(int argc, char **argv)
{
    QGuiApplication app(argc, argv);
    const QString program = QString::fromLocal8Bit(argv[0]).section(QLatin1Char('/'), -1);
    app.setDesktopFileName(QStringLiteral("org.example.") + program);
    QStringList words;
    bool window = true, recoverable = true, replaceLost = false;
    int cancelAfter = -1, stay = 0, listen = 0;
    const QStringList arguments = app.arguments().mid(1);
    for (int i = 0; i < arguments.size(); ++i) {
        const QString a = arguments.at(i);
        if (a == QLatin1String("--background")) {
            window = false;
        } else if (a == QLatin1String("--not-recoverable")) {
            recoverable = false;
        } else if (a == QLatin1String("--replace-lost")) {
            replaceLost = true;
        } else if (a == QLatin1String("--cancel-after")) {
            cancelAfter = arguments.value(++i).toInt();
        } else if (a == QLatin1String("--stay")) {
            stay = arguments.value(++i).toInt();
        } else if (a == QLatin1String("--listen")) {
            listen = arguments.value(++i).toInt();
        } else {
            words << a;
        }
    }
    QElapsedTimer clock;
    clock.start();
    QDBusConnection bus = QDBusConnection::systemBus();
    Window w;
    w.setTitle(program);
    if (window) {
        w.showMaximized();
    }
    Listener listener;
    if (listen > 0) {
        listener.clock.start();
        bus.connect(kName, kPath, kName, QStringLiteral("Locked"), &listener, SLOT(locked()));
        QTimer::singleShot(listen, &app, [] {
            print({{QStringLiteral("result"), QStringLiteral("timeout")}}, 0);
            QCoreApplication::quit();
        });
        return app.exec();
    }

    const QString call = words.value(0), key = words.value(1), reason = words.value(2);
    static const QHash<QString, QString> methods{{QStringLiteral("create"), QStringLiteral("CreateKey")},
                                                 {QStringLiteral("get"), QStringLiteral("GetKey")},
                                                 {QStringLiteral("store"), QStringLiteral("StoreKey")},
                                                 {QStringLiteral("delete"), QStringLiteral("DeleteKey")},
                                                 {QStringLiteral("list"), QStringLiteral("ListKeys")},
                                                 {QStringLiteral("capabilities"), QStringLiteral("GetCapabilities")}};
    QDBusMessage message = QDBusMessage::createMethodCall(kName, kPath, kName, methods.value(call));
    QVariantMap options;
    if (cancelAfter >= 0) {
        options[QStringLiteral("cancellation-id")] = QStringLiteral("acceptance");
    }
    if (!recoverable) {
        options[QStringLiteral("recoverable")] = false;
    }
    if (replaceLost) {
        options[QStringLiteral("replace-lost")] = true;
    }
    if (call == QLatin1String("create") || call == QLatin1String("get")) {
        message << key << reason << options;
    } else if (call == QLatin1String("store")) {
        const QByteArray secret = QByteArray::fromHex(reason.toLatin1());
        int ends[2];
        if (pipe2(ends, O_CLOEXEC) != 0 || write(ends[1], secret.constData(), secret.size()) != secret.size()) {
            return 1;
        }
        close(ends[1]);
        QDBusUnixFileDescriptor descriptor;
        descriptor.giveFileDescriptor(ends[0]);
        message << key << QVariant::fromValue(descriptor) << options;
    } else if (call == QLatin1String("delete")) {
        message << key << options;
    }
    const auto send = [&] {
        clock.restart();
        auto *watcher = new QDBusPendingCallWatcher(bus.asyncCall(message, INT_MAX), &app);
        QObject::connect(watcher, &QDBusPendingCallWatcher::finished, &app, [&, watcher] {
            const QDBusMessage reply = watcher->reply();
            QJsonObject line;
            if (reply.type() == QDBusMessage::ErrorMessage) {
                line = {{QStringLiteral("result"), QStringLiteral("error")},
                        {QStringLiteral("error"), reply.errorName().section(QLatin1Char('.'), -1)},
                        {QStringLiteral("name"), reply.errorName()},
                        {QStringLiteral("message"), reply.errorMessage()}};
            } else {
                line = {{QStringLiteral("result"), QStringLiteral("ok")}};
                const QVariant first = reply.arguments().value(0);
                if (first.canConvert<QDBusUnixFileDescriptor>()) {
                    QByteArray secret;
                    char block[256];
                    const int fd = first.value<QDBusUnixFileDescriptor>().fileDescriptor();
                    for (ssize_t n; (n = ::read(fd, block, sizeof block)) > 0;) {
                        secret.append(block, n);
                    }
                    line[QStringLiteral("key")] = QString::fromLatin1(secret.toHex());
                } else if (call == QLatin1String("list")) {
                    QJsonObject keys;
                    const auto argument = first.value<QDBusArgument>();
                    argument.beginArray();
                    while (!argument.atEnd()) {
                        QString name;
                        QVariantMap details;
                        argument.beginStructure();
                        argument >> name >> details;
                        argument.endStructure();
                        keys[name] = QJsonObject::fromVariantMap(details);
                    }
                    argument.endArray();
                    line[QStringLiteral("keys")] = keys;
                } else if (call == QLatin1String("capabilities")) {
                    line[QStringLiteral("capabilities")] = QJsonObject::fromVariantMap(qdbus_cast<QVariantMap>(first));
                }
            }
            print(line, clock.elapsed());
            QTimer::singleShot(stay, &app, &QCoreApplication::quit);
        });
        if (cancelAfter >= 0) {
            QTimer::singleShot(cancelAfter, &app, [&] {
                QDBusMessage cancel = QDBusMessage::createMethodCall(kName, kPath, kName, QStringLiteral("Cancel"));
                cancel << QStringLiteral("acceptance");
                bus.asyncCall(cancel);
            });
        }
    };
    if (window) {
        // like a user who sees the window first
        QObject::connect(&w, &QWindow::activeChanged, &app, [&, sent = false]() mutable {
            if (w.isActive() && !sent) {
                sent = true;
                QTimer::singleShot(300, &app, send);
            }
        });
    } else {
        QTimer::singleShot(0, &app, send);
    }
    return app.exec();
}

#include "vaultapp.moc"
