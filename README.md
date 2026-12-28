# keyhold

Protects the KDE wallet and the keys of applications with the PIN or the fingerprint, in the hardware of the device where there
is a backend for it.

- The PIN is known to the backend alone: nothing on the disk allows to check a guess, not even `/etc/shadow`. (The software
  backend, for machines without such hardware, cannot promise that.)
- The wallet opens with the first unlock after boot.
- An application gets its keys only after a fresh fingerprint or PIN, in a prompt drawn by the shell.
- A recovery code on paper opens everything when the hardware fails, on another device, and without this software. It is also
  the login when the PIN cannot be checked.

In development. Runs on Debian testing with Plasma 6.

## Documentation

- [interfaces.md](docs/interfaces.md): the parts and their contract
- [store.md](docs/store.md): the file format, and recovering by hand
- [backend.md](docs/backend.md): the backend protocol, and how to add a backend
- [simulator.md](docs/simulator.md): hardware with faults on command, for tests

## Using it

Without a page in the settings, `keyholdctl` does everything: `set-up`, `status`, `change-pin`, `new-code`, `restore`.
`keyholdctl recover FILE` works on any computer with a copy of `/var/lib/keyhold/<uid>.json` and the code.

**Before removing the package** have the recovery code at hand: the PIN stops working, and the code is the only login until
root sets an ordinary password with `passwd`.

## Building and testing

    cmake -S . -B build -G Ninja && ninja -C build

The tests run in a container and touch nothing outside of it:

    tests/container/run.sh BUILD-DIRECTORY      builds, then unit, crash and conformance tests
    tests/system/run.sh BUILD-DIRECTORY         the whole system: bus, PAM, prompts, applications
    tests/system/package.sh BUILD-DIRECTORY     the Debian package under systemd

GPL-3.0-or-later
