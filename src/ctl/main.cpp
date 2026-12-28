// SPDX-License-Identifier: GPL-3.0-or-later
// keyholdctl: the settings of keyhold on the command line, and the way to everything recoverable without keyhold.
#include "code.h"
#include "store.h"

#include <QCoreApplication>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusUnixFileDescriptor>
#include <QFile>

#include <termios.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

using namespace keyhold;
using namespace Qt::StringLiterals;

namespace
{
constexpr char Usage[] = R"(usage: keyholdctl COMMAND

with the service, for the user who calls:
  status                       what is set up, what is open, what is lost
  change-pin                   PIN of the account, the wallet and the keys together
  new-code                     make a recovery code; ends the one before
  restore                      bring back what was lost, with the recovery code
  start-over                   give up what is lost

without the service, on any computer, with a copy of a store (/var/lib/keyhold/<uid>.json):
  recover FILE                 list what the recovery code opens
  recover FILE --wallet        print the password of the wallet
  recover FILE --key APP NAME [--raw]
                               print the key of an application, in hexadecimal or as it is

PINs and codes are read from the terminal, or one per line from standard input.
)";

// One line, without an echo when it is typed. Read byte by byte, so that nothing of the next line gets lost.
Secret ask(const char *question)
{
    const bool typed = isatty(STDIN_FILENO);
    termios before{};
    if (typed) {
        fprintf(stderr, "%s: ", question);
        tcgetattr(STDIN_FILENO, &before);
        termios quiet = before;
        quiet.c_lflag &= ~tcflag_t(ECHO);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
    }
    Secret line(1024);
    size_t size = 0;
    while (size < line.size() && read(STDIN_FILENO, line.data() + size, 1) == 1 && line.data()[size] != '\n')
        ++size;
    line.shrink(size);
    if (typed) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &before);
        fputc('\n', stderr);
    }
    return line;
}

int fail(const QString &text)
{
    fprintf(stderr, "keyholdctl: %s\n", qPrintable(text));
    return 1;
}

QVariant pass(const Secret &secret)
{
    int fds[2];
    if (pipe(fds) != 0)
        return {};
    if (write(fds[1], secret.data(), secret.size()) < 0)
        perror("pipe");
    close(fds[1]);
    const auto result = QVariant::fromValue(QDBusUnixFileDescriptor(fds[0]));
    close(fds[0]);
    return result;
}

// Prints the error itself; the reply is of the type ErrorMessage then.
QDBusMessage call(const QString &method, const QList<QVariant> &arguments = {})
{
    auto message = QDBusMessage::createMethodCall(u"io.github.masterxq.Keyhold1"_s, u"/io/github/masterxq/Keyhold1"_s,
                                                  u"io.github.masterxq.Keyhold1.Settings"_s, method);
    message.setArguments(arguments);
    const QDBusMessage reply = QDBusConnection::systemBus().call(message, QDBus::Block, 120000);
    if (reply.type() == QDBusMessage::ErrorMessage) {
        if (reply.errorName().endsWith(u".LockedOut"))
            fail(u"Too many wrong PINs, try again in %1 seconds"_s.arg(reply.errorMessage()));
        else
            fail(reply.errorMessage());
    }
    return reply;
}

bool good(const QDBusMessage &reply)
{
    return reply.type() == QDBusMessage::ReplyMessage;
}

int status()
{
    const QDBusMessage reply = call(u"GetStatus"_s);
    if (!good(reply))
        return 1;
    const QVariantMap status = qdbus_cast<QVariantMap>(reply.arguments().value(0));
    const auto yes = [&](const QString &name) {
        return status.value(name).toBool();
    };
    printf("PIN:            %s\n", yes(u"pin-set"_s) ? "set" : "none, nothing is protected");
    printf("wallet:         %s\n", yes(u"unlocked"_s) ? "unlocked" : "waits for the first PIN");
    printf("backend:        %s\n", qPrintable(status.value(u"backend"_s).toString()));
    if (yes(u"recovery-set"_s)) {
        const time_t created = status.value(u"recovery-created"_s).toLongLong();
        char text[32];
        strftime(text, sizeof text, "%F %R", localtime(&created));
        printf("recovery code:  made %s\n", text);
    } else {
        puts("recovery code:  none");
    }
    const auto lost = status.value(u"lost-keys"_s).value<QDBusArgument>();
    if (!status.value(u"problem"_s).toString().isEmpty())
        puts("problem:        something is lost; see restore and start-over");
    if (lost.currentType() == QDBusArgument::ArrayType) {
        lost.beginArray();
        while (!lost.atEnd()) {
            QString app;
            QString name;
            lost.beginStructure();
            lost >> app >> name;
            lost.endStructure();
            printf("lost key:       %s %s\n", qPrintable(app), qPrintable(name));
        }
        lost.endArray();
    }
    return 0;
}

int changePin()
{
    const Secret old = ask("Current PIN");
    const Secret pin = ask("New PIN");
    if (!pin.equals(ask("New PIN again")))
        return fail(u"These are not the same"_s);
    return good(call(u"ChangePin"_s, {pass(old), pass(pin)})) ? 0 : 1;
}

int newCode()
{
    const QDBusMessage reply = call(u"BeginRecovery"_s, {pass(ask("PIN"))});
    if (!good(reply))
        return 1;
    const auto fd = reply.arguments().value(0).value<QDBusUnixFileDescriptor>();
    Secret shown(64);
    const ssize_t size = read(fd.fileDescriptor(), shown.data(), shown.size());
    if (size <= 0)
        return fail(u"No answer"_s);
    printf("\n    %.*s\n\nWrite it down and keep it apart from this device. Whoever has both needs no PIN.\n", int(size),
           reinterpret_cast<const char *>(shown.data()));
    fflush(stdout);
    if (!good(call(u"ConfirmRecovery"_s, {2u, pass(ask("Third group, as a check"))}))) {
        call(u"CancelRecovery"_s);
        return 1;
    }
    puts("This code is valid from now on.");
    return 0;
}

int restore()
{
    const Secret typed = ask("Recovery code");
    if (!code::parse(typed))
        return fail(u"Not a recovery code; look for a typing error"_s);
    const QDBusMessage reply = call(u"Restore"_s, {pass(typed), pass(ask("Current PIN"))});
    if (!good(reply))
        return 1;
    const QVariantMap restored = qdbus_cast<QVariantMap>(reply.arguments().value(0));
    printf("wallet: %s, keys restored: %u, not restored: %u\n", restored.value(u"wallet"_s).toBool() ? "open" : "lost",
           restored.value(u"restored"_s).toUInt(), restored.value(u"not-restored"_s).toUInt());
    return 0;
}

int startOver()
{
    return good(call(u"StartOver"_s, {pass(ask("PIN"))})) ? 0 : 1;
}

int print(const Secret &secret, bool raw)
{
    if (raw) {
        fwrite(secret.data(), 1, secret.size(), stdout);
    } else {
        for (size_t i = 0; i < secret.size(); ++i)
            printf("%02x", secret.data()[i]);
        putchar('\n');
    }
    return fflush(stdout) == 0 ? 0 : 1;
}

int recover(const QStringList &arguments)
{
    const bool wallet = arguments.size() == 2 && arguments[1] == u"--wallet";
    const bool raw = arguments.size() == 5 && arguments[4] == u"--raw";
    const bool key = (arguments.size() == 4 || raw) && arguments[1] == u"--key";
    if (arguments.size() != 1 && !wallet && !key) {
        fputs(Usage, stderr);
        return 2;
    }
    const auto data = store::readFile(QFile::encodeName(arguments[0]).toStdString());
    if (!data)
        return fail(u"Cannot read %1"_s.arg(arguments[0]));
    const auto user = store::parse(*data);
    if (!user)
        return fail(u"%1 is damaged or no store of keyhold; there may be a .previous.json beside it"_s.arg(arguments[0]));
    if (!user->recovery)
        return fail(u"There was no recovery code when this store was written"_s);
    const auto typed = code::parse(ask("Recovery code"));
    if (!typed)
        return fail(u"Not a recovery code; look for a typing error"_s);
    const auto pair = code::keyPair(*typed, user->recovery->salt, user->recovery->cost);
    if (!pair || pair->publicKey != user->recovery->publicKey)
        return fail(u"Not the recovery code of this store"_s);
    if (wallet) {
        const auto password = crypto::open(*pair, user->walletRecovery);
        if (!password)
            return fail(u"The password of the wallet is damaged"_s);
        printf("%.*s\n", int(password->size()), reinterpret_cast<const char *>(password->data()));
        return 0;
    }
    if (key) {
        const store::Key *entry = user->find(arguments[2].toStdString(), arguments[3].toStdString());
        if (!entry)
            return fail(u"There is no such key"_s);
        if (entry->recovery.empty())
            return fail(u"The application made this key without recovery"_s);
        const auto secret = crypto::open(*pair, entry->recovery);
        return secret ? print(*secret, raw) : fail(u"The key is damaged"_s);
    }
    puts("password of the wallet   --wallet");
    for (const store::Key &entry : user->keys) {
        printf("%-24s --key %s %s\n", entry.recovery.empty() ? "key, NOT recoverable" : "key", entry.app.c_str(), entry.name.c_str());
    }
    return 0;
}
}

int main(int argc, char **argv)
{
    if (!initSecrets())
        return 1;
    setenv("LC_ALL", "C.UTF-8", 1);
    const QCoreApplication app(argc, argv);
    const QStringList arguments = QCoreApplication::arguments().mid(1);
    const QString command = arguments.value(0);
    if (command == u"recover" && arguments.size() > 1)
        return recover(arguments.mid(1));
    if (arguments.size() == 1) {
        if (command == u"status")
            return status();
        if (command == u"change-pin")
            return changePin();
        if (command == u"new-code")
            return newCode();
        if (command == u"restore")
            return restore();
        if (command == u"start-over")
            return startOver();
        if (command == u"--help" || command == u"-h") {
            fputs(Usage, stdout);
            return 0;
        }
        if (command == u"--version") {
            puts(KEYHOLD_VERSION);
            return 0;
        }
    }
    fputs(Usage, stderr);
    return 2;
}
