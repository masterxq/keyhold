// SPDX-License-Identifier: GPL-3.0-or-later
// keyhold-simulator: the Android backend over simulated devices, for tests only
//   keyhold-simulator SOCKET STATE-DIRECTORY CONTROL-SOCKET    serves
//   keyhold-simulator --send CONTROL-SOCKET WORDS...           sends one command
#include "simulator.h"
#include "teebackend.h"

#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

static int sendCommand(const char *path, int count, char **words)
{
    std::string line;
    for (int i = 0; i < count; ++i)
        line += (i ? " " : "") + std::string(words[i]);
    sockaddr_un to{};
    to.sun_family = AF_UNIX;
    strncpy(to.sun_path, path, sizeof to.sun_path - 1);
    const keyhold::Fd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    char answer[512];
    if (connect(fd.get(), reinterpret_cast<const sockaddr *>(&to), sizeof to) != 0
        || write(fd.get(), line.data(), line.size()) < 0) {
        perror(path);
        return 1;
    }
    const ssize_t size = read(fd.get(), answer, sizeof answer);
    if (size <= 0)
        return 1;
    fwrite(answer, 1, size_t(size), stdout);
    return strncmp(answer, "error", 5) == 0 ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "--send"))
        return sendCommand(argv[2], argc - 3, argv + 3);
    if (argc != 4) {
        fprintf(stderr, "usage: keyhold-simulator SOCKET STATE-DIRECTORY CONTROL-SOCKET\n"
                        "       keyhold-simulator --send CONTROL-SOCKET COMMAND...\n");
        return 2;
    }
    if (!keyhold::initSecrets())
        return 1;
    // before the first thread, so that serve() is the one to see it
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGTERM);
    sigaddset(&stop, SIGINT);
    pthread_sigmask(SIG_BLOCK, &stop, nullptr);
    keyhold::simulator::Simulator simulator(argv[2]);
    if (!serveControl(simulator, argv[3])) {
        perror(argv[3]);
        return 1;
    }
    keyhold::tee::TeeBackend backend(simulator, simulator, simulator, [&] {
        return simulator.boot();
    });
    return keyhold::backend::serve(backend, argv[1]);
}
