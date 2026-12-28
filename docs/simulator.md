# Simulator

`keyhold-simulator` is the Android backend over simulated devices, with every fault on command. It is for tests, is built with
`BUILD_TESTING`, and never installed.

    keyhold-simulator SOCKET STATE-DIRECTORY CONTROL-SOCKET
    keyhold-simulator --send CONTROL-SOCKET COMMAND...

What real devices keep over a reboot is in the state directory. The control socket is a stream socket: connect, write one
line, read one line. The answer is `ok`, `error ...`, or the text of `state`.

| Command | Effect |
|---|---|
| `finger match` \| `miss` \| `touch` | the sensor sees a registered finger, a stranger, or just a touch. `error not scanning` while nothing waits for a finger |
| `finger add` \| `remove` \| `clear` | changes the registered fingers, as the settings do |
| `sensor on` \| `off` | the finger sensor |
| `tee on` \| `off` | everything: off, nothing answers any more |
| `fail CALL [CODE [COUNT]]` | the call fails with this error of Keymaster (default 1: no answer), COUNT times (default: until `ok`). `fail begin -33`: "invalid key blob" though the key is fine |
| `hang CALL` | the call does not return until `ok` |
| `delay CALL MS` | the call takes longer |
| `ok` | no faults any more, TEE and sensor on |
| `clock SECONDS` | time passes, for waiting times after wrong PINs |
| `reboot` | the devices start again: operations, tokens and prepared fingers are gone |
| `update` | new firmware: keys need an upgrade |
| `wipe [keymaster` \| `gatekeeper` \| `records]` | memory is lost for good, all of it or one part. `keymaster`: keys are invalid. `gatekeeper`: the password key is gone, every PIN is refused as wrong. `records`: the failure records are gone, every check of a PIN is a general failure |
| `crash` | the process ends |
| `state` | `name=value` pairs: fingers, scanning, operations, tee, sensor, and how often each call came |

Calls: `import`, `upgrade`, `begin`, `finish` (Keymaster), `enroll`, `verify` (Gatekeeper), `finger` (start of the sensor).

## Crash points

A build with `-DTEST_POINTS=ON` can be killed between any two steps. `keyholdd --crash-points` lists the names; the process
whose environment has `KEYHOLD_CRASH_FILE=<path>` kills itself at the point named in that file, and removes the file before.
`login-begin` and `login-changed` are in `keyhold-account`, the others in keyholdd.
