# Backend protocol

A backend is a process of its own that knows the PIN and releases a secret for it. keyholdd is its only client. What the
messages mean is in [interfaces.md](interfaces.md#backend-protocol); this page is the wire format, and how to add a backend.

## Transport

Unix socket `/run/keyhold/backend/<name>.sock`, `SOCK_SEQPACKET`, one message per datagram, at most 64 KiB, for root only. The
name is the one in the configuration (`Backend=`) and in the store. Under systemd the socket is handed over as `backend`.

A message is a header and fields, all numbers little endian:

| Header | Bytes | | Field | Bytes |
|---|---|---|---|---|
| `KH`, version 1, 0 | 4 | | tag | 2 |
| type | 2 | | 0 | 2 |
| number of fields | 2 | | length | 4 |
| id | 4 | | content | length |

The reply has the type with bit 15 set, the id of the request, and the field `status`. Anything malformed ends the connection.
A connection may have several requests one after the other; closing it ends its operations.

## Messages

Numbers of types and tags are in [wire.h](../src/common/wire.h). u32 unless said otherwise.

| Type | Fields | Reply, besides `status` |
|---|---|---|
| 1 capabilities | | pin level (3), finger level (4): 0 none, 1 software, 2 hardware; finger state (9): 0 none, 1 ready, 2 no finger registered, 3 sensor does not answer |
| 2 enroll-pin | account (8), pin (16, bytes), credential (18): the current one of the account, if any | credential (18) |
| 3 seal | method (5): 1 pin, 2 finger; credential (18); payload (19) | blob (20) |
| 4 begin | blob (20) | operation (6) |
| 5 authorize-pin | operation (6), credential (18), pin (16) | with `locked-out`: seconds (2) |
| 6 await-finger | operation (6) | events follow |
| 7 finish | operation (6) | payload (19) |
| 8 cancel | operation (6) | |
| 9 retire-pin | credential (18), current credential (41) | |
| 32 finger event, from the backend, id 0 | operation (6), event (7): 1 touched, 2 not recognised, 3 matched, 4 unavailable | |

Status: 0 ok, 1 wrong pin, 2 locked out, 3 lost, 4 changed, 5 unavailable, 6 not approved, 7 invalid, 8 busy.

## Rules

- `lost` means never again, and only for certain. Every doubt is `unavailable`: keyholdd then keeps everything and asks the
  user for the recovery code.
- A PIN that is right is never called wrong. A backend that lost its own memory answers `lost` or `unavailable`.
- Wrong PINs are counted across restarts and reboots, before the PIN is checked. The place for it is taken in advance: a full
  disk must not refuse the right PIN.
- An enrolment is always a new identity: nothing that was sealed before opens with it. The current one of the account goes on
  beside it, until keyholdd has stored the new one. Any other enrolment of the account may end, so one that a crash left
  behind takes no room. Without a current one all others end, as far as the hardware can.
- retire-pin ends an enrolment for good, for copies of its credential too, as far as the hardware can. `ok` also when it had
  ended before, and for one that has the place of the current one.
- Credentials and blobs are opaque to keyholdd, which stores them. The backend keeps no state that would have to match them.
- A proof counts for one operation and never leaves the backend.
- No request may take more than a few seconds; keyholdd gives up then.

## Adding one

Implement `backend::Backend` ([backend.h](../src/backend/backend.h)) and call `backend::serve()`. A device with Keymaster,
Gatekeeper and a finger sensor of Android needs none: [android-tee.md](android-tee.md) says what its package has to bring. For
other versions of these three there are the classes in [devices.h](../src/tee/devices.h), as `TeeBackend` has the rest. Then:

    tests/conformance.sh <build>/conformance <the backend>

runs the suite every backend has to pass. The package of the device makes it the default for new set-ups with a line
`Backend=<name>` in `/usr/lib/keyhold/conf.d/50-device.conf`.
