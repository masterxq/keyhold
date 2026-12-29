# Acceptance tests

What the user of a phone with keyhold sees and what programs get, flow by flow, in containers with a complete Plasma Mobile
session: lock screen, PAM, wallet, system bus, NetworkManager. Nothing of the machine they run on is used or changed, no
window appears. The tests know the plan and [interfaces.md](../../docs/interfaces.md), not the implementation.

    ./run --image                  build the container image (needed once, and after changes of image/ or clients/)
    ./run                          all cases
    ./run F2 F8-pin                a flow or a case; --list shows them
    ./run --proof                  shows that the tests can tell right from wrong
    ./run --jobs 6 --out DIR       more at once; screenshots, journals and results.json in DIR

Each case runs alone in its own container and may run in parallel with others. Needs Docker, about 1 GB of memory per
job, and works faster with `/dev/dri/renderD128`.

`green`: as planned. `red`: the behaviour differs from the plan, the text says where. `BENCH`: the bench itself failed, this
says nothing about keyhold.

## What is tested

Without settings everything of keyhold is a stand-in (`standin/`): short scripts that answer like the contract and protect
nothing. With `MISTAKE=<name>` they do one thing wrong. `--proof` runs each case with the right stand-in, where it has to be
green, and with each mistake named in the case, where it has to be red.

Real parts take their place:

    KEYHOLD_ACCEPTANCE_DEBS=DIR            folder with packages to install, and the program keyhold-simulator
    KEYHOLD_ACCEPTANCE_STANDIN="wallet ui" parts that still are stand-ins (service, wallet, ui); default with packages: none
    KEYHOLD_ACCEPTANCE_IMAGE=NAME          image of the phone; the real screens need one with the patched Plasma (default: keyhold-acceptance:latest)
    KEYHOLD_ACCEPTANCE_INSTALLED=NAME      the same image with these packages in it; spares the disk, cases with an older state still install them
    KEYHOLD_ACCEPTANCE_PREFIX=NAME         of the containers, for two runs at the same time (default: keyhold-acc-)
    KEYHOLD_ACCEPTANCE_INSTALLER=FILE      the script that installs an image on a phone: F16 keeps what its ERHALT_PFADE has
    KEYHOLD_ACCEPTANCE_SIGMO=DIR           folder with the program sigmo, and in lib/ what it needs beyond Debian testing

The package has to be built with `-DBUILD_TESTING=ON -DTEST_POINTS=ON`: the crash cases need the crash points, and
`keyhold-simulator` stands in for the secure hardware and the finger sensor.

With the real screens (no stand-in `ui`) `--proof` breaks the installed parts instead: each case that names `breaks` has to be
red with each of them.

Some cases are marked in `--list`: `[service]` runs only with the real service, `[wallet]` only with the real wallet, `[ui]`
only with the real screens, `[sigmo]` only with that folder, `[packages]`
only without any stand-in. `[standin-red]` is red with the unmodified kwalletd6, which blocks while a program waits.

## Parts

| Folder | |
|---|---|
| `flows` | the cases |
| `rig` | the phone (container, touch, keys, screen content, windows, notifications), wording in both languages |
| `clients` | programs in the phone: wallet clients, applications with a key of their own, PAM, search for hashes on the disk |
| `standin` | the stand-ins |
| `baseline` | how the unmodified wallet behaves, see its README |

Wording is free as long as the patterns in `rig/setup.py` (`WORDS`) find it, in English and German.
