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

#include <pwd.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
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
  set-up                       protect the wallet and the keys with the PIN, and get a recovery code
  new-code                     make another recovery code; ends the one before
  change-pin
  restore                      set a new PIN and bring back what was lost, with the recovery code
  start-over                   give up the keys that are lost

with the service, for root:
  switch-backend USER          move everything to the backend this device has for new set-ups

without the service, on any computer, with a copy of a store (/var/lib/keyhold/<uid>.json):
  benchmark                    time what a login has to compute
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
    printf("set up:         %s\n", yes(u"set-up"_s) ? "yes" : yes(u"can-set-up"_s) ? "no, nothing is protected; see set-up"
                                                            : "no, and not possible now; the PIN works as without keyhold");
    printf("wallet:         %s\n", yes(u"unlocked"_s) ? "unlocked" : "waits for the first PIN");
    const QString used = status.value(u"backend"_s).toString();
    const QString usual = status.value(u"default-backend"_s).toString();
    printf("backend:        %s%s\n", qPrintable(used),
           used == usual ? "" : qPrintable(u"; new set-ups use %1, the settings or root (switch-backend) can move this one"_s.arg(usual)));
    if (yes(u"set-up"_s)) {
        const time_t created = status.value(u"recovery-created"_s).toLongLong();
        char text[32];
        strftime(text, sizeof text, "%F %R", localtime(&created));
        printf("recovery code:  made %s\n", text);
    } else {
        puts("recovery code:  none");
    }
    const auto lost = status.value(u"lost-keys"_s).value<QDBusArgument>();
    const QString problem = status.value(u"problem"_s).toString();
    if (problem == u"lost")
        puts("problem:        the PIN opens nothing any more; restore with the recovery code");
    else if (problem == u"files")
        puts("problem:        files of the manufacturer for the security chip are missing");
    else if (problem == u"hardware" && !yes(u"set-up"_s))
        puts("problem:        the security chip does not work");
    else if (problem == u"hardware")
        printf("problem:        the PIN cannot be checked; the recovery code opens everything until it can be%s\n",
               yes(u"new-pin"_s) ? ",\n                or set a new PIN with restore" : "");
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

int newCode(const char *question)
{
    const QDBusMessage reply = call(u"BeginRecovery"_s, {pass(ask(question))});
    if (!good(reply))
        return 1;
    const auto fd = reply.arguments().value(0).value<QDBusUnixFileDescriptor>();
    Secret shown(64);
    const ssize_t size = read(fd.fileDescriptor(), shown.data(), shown.size());
    if (size <= 0)
        return fail(u"No answer"_s);
    printf("\n    %.*s\n\nWrite it down and keep it apart from this device. Whoever has both needs no PIN.\n"
           "It opens the account as well, whenever the PIN cannot be checked. It is shown only now.\n", int(size),
           reinterpret_cast<const char *>(shown.data()));
    fflush(stdout);
    ask("Press Enter when it is written down");
    shown.shrink(size_t(size));
    if (!good(call(u"ConfirmRecovery"_s, {pass(shown)})))
        return fail(u"The code above is not valid; make another one"_s);
    puts("This code is valid from now on.");
    return 0;
}

int restore()
{
    const Secret typed = ask("Recovery code");
    if (!code::parse(typed))
        return fail(u"Not a recovery code; look for a typing error"_s);
    const QDBusMessage reply = call(u"Restore"_s, {pass(typed), pass(ask("New PIN"))});
    if (!good(reply))
        return 1;
    const QVariantMap restored = qdbus_cast<QVariantMap>(reply.arguments().value(0));
    printf("wallet: %s, keys restored: %u, not restored: %u\n", restored.value(u"wallet"_s).toBool() ? "open" : "lost",
           restored.value(u"restored"_s).toUInt(), restored.value(u"not-restored"_s).toUInt());
    return 0;
}

int switchBackend(const QString &name)
{
    const passwd *user = getpwnam(qPrintable(name));
    if (!user)
        return fail(u"There is no user %1"_s.arg(name));
    const Secret text = ask("PIN or recovery code");
    const Secret pin = code::parse(text) ? ask("New PIN") : text.clone();
    const QDBusMessage reply = call(u"SwitchBackend"_s, {uint(user->pw_uid), pass(text), pass(pin)});
    if (!good(reply))
        return 1;
    const QVariantMap moved = qdbus_cast<QVariantMap>(reply.arguments().value(0));
    printf("keys moved: %u, lost: %u\n", moved.value(u"restored"_s).toUInt(), moved.value(u"not-restored"_s).toUInt());
    return 0;
}

int benchmark()
{
    const auto time = [](const char *what, const auto &work) {
        long long best = 0;
        for (int i = 0; i < 3; ++i) {
            timespec begin{};
            timespec end{};
            clock_gettime(CLOCK_MONOTONIC, &begin);
            try {
                work();
            } catch (const std::bad_alloc &) {
                printf("%-54s not enough memory\n", what);
                return;
            }
            clock_gettime(CLOCK_MONOTONIC, &end);
            const long long ms = (end.tv_sec - begin.tv_sec) * 1000LL + (end.tv_nsec - begin.tv_nsec) / 1000000;
            best = i == 0 ? ms : std::min(best, ms);
        }
        printf("%-54s %5lld ms\n", what, best);
    };
    const Secret code = code::generate();
    const Bytes salt = crypto::randomBytes(crypto::SaltSize);
    time("PIN, software backend only (32 MiB)", [&] {
        crypto::derive(code, salt, crypto::pinCost());
    });
    time("recovery code opens the wallet (64 MiB)", [&] {
        code::keyPair(code, salt, crypto::codeCost());
    });
    time("recovery code at pam_unix, without keyhold (64 MiB)", [&] {
        code::loginHash(code);
    });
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
    if (command == u"switch-backend" && arguments.size() == 2)
        return switchBackend(arguments[1]);
    if (arguments.size() == 1) {
        if (command == u"status")
            return status();
        if (command == u"change-pin")
            return changePin();
        if (command == u"set-up")
            return newCode("Password of the account");
        if (command == u"new-code")
            return newCode("PIN");
        if (command == u"benchmark")
            return benchmark();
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
