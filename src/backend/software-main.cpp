// SPDX-License-Identifier: GPL-3.0-or-later
// keyhold-software: the backend for machines without a hardware one
#include "software.h"

#include <cstdio>
#include <cstring>

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: keyhold-software SOCKET STATE-DIRECTORY\n");
        return 2;
    }
    if (!keyhold::initSecrets())
        return 1;
    keyhold::backend::SoftwareBackend backend(argv[2]);
    return keyhold::backend::serve(backend, argv[1]);
}
