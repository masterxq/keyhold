// SPDX-License-Identifier: GPL-3.0-or-later
// keyholdd: see docs/interfaces.md
#include "account.h"
#include "config.h"
#include "crashpoint.h"
#include "service.h"

#include <QCoreApplication>
#include <QLoggingCategory>
#include <QSocketNotifier>

#include <signal.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <systemd/sd-daemon.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace keyhold;
using namespace Qt::StringLiterals;

namespace
{
// "session-<uid>-..." as Worker::keepSessions() names them
std::optional<uint32_t> userOf(const std::string &name)
{
    unsigned uid = 0;
    if (sscanf(name.c_str(), "session-%u-", &uid) != 1)
        return {};
    return uid;
}

std::optional<Secret> readAll(int fd)
{
    struct stat info;
    if (fstat(fd, &info) != 0 || info.st_size <= 0 || info.st_size > off_t(wire::MaxMessage))
        return {};
    Secret data{size_t(info.st_size)};
    if (pread(fd, data.data(), data.size(), 0) != ssize_t(data.size()))
        return {};
    return data;
}
}

int main(int argc, char **argv)
{
#ifdef KEYHOLD_TEST_POINTS
    if (argc == 2 && !strcmp(argv[1], "--crash-points")) {
        for (const char *point : crashPoints())
            puts(point);
        return 0;
    }
#endif
    if (argc != 1 && !(argc == 3 && !strcmp(argv[1], "--config"))) {
        fprintf(stderr, "usage: keyholdd [--config FILE]\n");
        return 2;
    }
    if (!initSecrets())
        return 1;
    // before the first thread
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGTERM);
    sigaddset(&stop, SIGINT);
    pthread_sigmask(SIG_BLOCK, &stop, nullptr);
    signal(SIGPIPE, SIG_IGN);

    Config config;
    if (argc == 3) {
        if (!config.read(argv[2])) {
            perror(argv[2]);
            return 1;
        }
    } else {
        config = Config::load();
    }

    // texts of files and of the bus are UTF-8, whatever the environment says
    setenv("LC_ALL", "C.UTF-8", 1);
    QCoreApplication app(argc, argv);
    const Fd signals(signalfd(-1, &stop, SFD_CLOEXEC));
    QSocketNotifier stopNotifier(signals.get(), QSocketNotifier::Read);
    QObject::connect(&stopNotifier, &QSocketNotifier::activated, &app, [] {
        // everything is on the disk as soon as it is answered, and a write is replaced as a whole
        _exit(0);
    });

    AccountHelper account(config.accountSocket);
    Settings settings;
    settings.stateDirectory = config.stateDirectory;
    settings.backend = config.backend;
    settings.backendSocket = [directory = config.backendDirectory](const std::string &name) {
        return directory + '/' + name + ".sock";
    };
    settings.loginAsks = [config] {
        return config.loginAsks();
    };
    settings.backendFiles = [path = config.backendFiles] {
        return path.empty() || access(path.c_str(), F_OK) == 0;
    };
    Worker worker(std::move(settings), account);

    Fd listener;
    for (const PassedFd &passed : passedFds()) {
        Fd fd(passed.fd);
        if (passed.name == "unlock") {
            listener = std::move(fd);
        } else if (const auto uid = userOf(passed.name)) {
            if (auto session = readAll(fd.get()))
                worker.restoreSession(*uid, passed.name, std::move(*session));
        }
    }
    if (!listener)
        listener = listenAt(config.unlockSocket, 0666, nullptr);

    Service service(config, worker, QDBusConnection::systemBus());
    if (!listener) {
        fprintf(stderr, "cannot listen on %s\n", config.unlockSocket.c_str());
        return 1;
    }
    UnlockSocket unlock(std::move(listener), service.lockScreenCheck(), service.loginHandler());
    if (!service.start())
        return 1;
    sd_notify(0, "READY=1");
    return app.exec();
}
