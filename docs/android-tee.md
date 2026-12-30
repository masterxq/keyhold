# The backend android-tee

PIN and keys in the trusted environment (TEE) of a device that came with Android, through the programs its manufacturer made
for Android: Gatekeeper checks and counts the PIN, Keymaster holds the wrapping keys, the finger sensor approves with its own
token. The logic, `TeeBackend`, is the one the [simulator](simulator.md) runs; this page is about what is below it.

## What the device has to bring

| | keyhold | the package of the device |
|---|---|---|
| Keymaster 4.0 or 4.1 (HIDL) | is the service manager of a binder device and talks to the HAL | starts the HAL, which registers there |
| or any other Keymaster | a client of a socket | a program that talks to the trusted environment, behind the socket |
| Gatekeeper | a client of a socket | a program that has the library of the manufacturer loaded, behind the socket |
| finger sensor | a client of a socket | the program that owns the sensor and serves the lock screen too |

Everything is told by the environment of `keyhold-android-tee`, in a drop-in of its unit:

| Variable | Default | |
|---|---|---|
| `KEYHOLD_BINDER` | `/dev/hwbinder` | a binder device whose service manager is still free. The HAL has to see it as `/dev/hwbinder` |
| `KEYHOLD_KEYMASTER` | | the socket of a Keymaster. With it no binder device is used, and what is said below about the HAL and the binder device does not apply |
| `KEYHOLD_GATEKEEPER` | `/run/keyhold-tee/gatekeeper.sock` | |
| `KEYHOLD_FINGER` | `/run/keyhold-tee/finger.sock` | nothing there: the finger sensor does not answer, the PIN works |

The package of the device also

- adds the binder device to the unit (`DeviceAllow=`, `BindPaths=`),
- has `keyhold.service` want `keyhold-android-tee.socket` and `keyhold-android-tee.service`: neither is enabled by itself,
  and both stop and start again with `keyhold.service`,
- lets the unit of the HAL end with `keyhold-android-tee.service` (`BindsTo=`), as it registers only once,
- makes the backend the default: `Backend=android-tee` in `/usr/lib/keyhold/conf.d/50-device.conf`, and names in the line
  below it, `BackendFiles=<path>`, what is there only once all files of the manufacturer are, and in `BackendUnit=<unit>` the one that gets
  them and starts the HAL, for "Try Again" in the settings.

The files of the manufacturer are no part of any package; the one of the device may take them from the Android on the same
device. Where they are missing, or the chip fails the trial keyholdd makes before the first set-up, nobody can be set up: the
PIN works as without keyhold, and the settings and the first setup say what is missing and offer to try again or to go
[without the chip](interfaces.md#without-the-security-chip). An account that is set up then
has the recovery code; the journal of `keyhold-android-tee` says which part is not there. It never changes to the software
backend by itself.

## Sockets

All `SOCK_SEQPACKET`, one message per packet, for root only.

**Gatekeeper**, numbers little endian:

| Request | Bytes | | Reply | Bytes |
|---|---|---|---|---|
| 1 enroll, 2 verify, 3 delete user | 4 | | code | 4 |
| user | 4 | | with 0: password handle (58), or authentication token (69) | |
| challenge | 8 | | | |
| size of the password, size of the handle | 4 + 4 | | | |
| password, handle | | | | |

The code is the one of the Gatekeeper module: 0, milliseconds to wait (greater than 0), -1 refused, anything else a fault. A PIN is
called wrong for -1 alone. An enrolment comes without an old password, always. User numbers begin at `0x5fffffff`, far away from the
ones Android has given out, and stay the same: two places for each account, each with the PIN and a known text that tells a wrong
PIN from a Gatekeeper that lost its memory, and one number to see whether Gatekeeper works at all.

**Keymaster**, numbers little endian:

| Request: command (4), then | Reply: code (4, signed), with 0 then |
|---|---|
| 1 hardware | nothing: keys are kept in the trusted environment |
| 2 import key: kind of proof (4: 1 PIN, 2 finger), secure user id (8), key (32) | blob |
| 3 upgrade key: blob | blob |
| 4 begin: nonce (12), blob | operation (8), not 0 |
| 5 finish: operation (8), authentication token (69), ciphertext with its tag (16) | plain text |
| 6 abort: operation (8) | nothing |

The code is the one of Keymaster, or 1 for no answer. The keys are AES-256 for GCM with a tag of 128 bit and the nonce of the
caller, to decrypt only, bound to the secure user id and the kind of proof, without a time limit: `finish` takes only a token
whose challenge is the operation, otherwise -26. A blob that is damaged, also in its length, is -33 and the connection goes on: this
is what tells a key that is lost from a Keymaster that is away. keyhold has one connection and several operations on it, which
end with it. After -62 the blob is upgraded for this use only, and the earlier one has to stay good.

**Finger sensor**, text:

| Request | Reply |
|---|---|
| `STATE` | `OK <authenticator id> [<finger id>...]`, or `ERR <reason>`. At once, also while the sensor is in use |
| `AUTH <challenge>` | `TOUCH` and `NOMATCH` as they happen, as often as they happen; `MATCH <authentication token in hex>` or `END <reason>` as the last one |

Closing the connection ends `AUTH`. The lock screen always goes first: it interrupts `AUTH`, which goes on by itself if the sensor
is free again within two seconds and otherwise ends. `AUTH` has to end the detection for certain before anybody else gets the
sensor, and a token goes only to the one who gave the challenge.

## Limits

What the hardware does not promise, keyhold does not promise either:

- **An old copy of the secure storage.** Many devices keep the storage of Gatekeeper in an encrypted file, without a counter in
  the hardware that would show an old copy. Who can write to the disk while the system is off can put back an earlier file, and
  with it the attempts and a PIN that was changed since; each time costs a start of the system. That PIN then opens only old copies
  of the store of keyhold, as each change of the PIN also changes the key the store is wrapped with. A PIN can still only be tried
  on this very device.
- **Room for enrolments** is not told by the hardware. keyhold uses four for an account, two of them only during a change.
- **An update of the firmware of the device** can raise the version the keys are bound to. They are then upgraded at the next use.
  There is no way back to an older one.
- **A HAL that hangs** is only found out by waiting: after 10 seconds the backend starts again and the HAL with it.

## Trying it on a device

    conformance /run/keyhold/backend/android-tee.sock        PIN and keys, for an account number that nobody has
    finger-by-hand /run/keyhold/backend/android-tee.sock     two minutes, with a registered finger; says what to do

Both come with a build with `BUILD_TESTING` and are in no package.
