// SPDX-License-Identifier: GPL-3.0-or-later
// keyhold-android-tee: the backend on Keymaster, Gatekeeper and the finger sensor of an Android device
#include "finger.h"
#include "gatekeeper.h"
#include "keymaster.h"
#include "teebackend.h"

#include <signal.h>

#include <cstdio>
#include <cstdlib>

static std::string setting(const char *name, const char *otherwise)
{
    const char *value = getenv(name);
    return value && *value ? value : otherwise;
}

int main(int argc, char **argv)
{
    using namespace keyhold;
    if (argc != 2) {
        fprintf(stderr, "usage: keyhold-android-tee SOCKET\n"
                        "the device is told by KEYHOLD_BINDER, KEYHOLD_GATEKEEPER and KEYHOLD_FINGER\n");
        return 2;
    }
    if (!initSecrets())
        return 1;
    // before the first thread, so that serve() is the one to see it
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGTERM);
    sigaddset(&stop, SIGINT);
    pthread_sigmask(SIG_BLOCK, &stop, nullptr);

    tee::HidlKeymaster keymaster(setting("KEYHOLD_BINDER", "/dev/hwbinder"));
    if (!keymaster.error().empty()) // it still serves, and says that there is nothing
        fprintf(stderr, "%s\n", keymaster.error().c_str());
    tee::SocketGatekeeper gatekeeper(setting("KEYHOLD_GATEKEEPER", "/run/keyhold-tee/gatekeeper.sock"));
    tee::SocketFinger finger(setting("KEYHOLD_FINGER", "/run/keyhold-tee/finger.sock"));
    tee::TeeBackend backend(keymaster, gatekeeper, finger);
    return backend::serve(backend, argv[1]);
}
