# keyhold interfaces (draft 1)

Contract between the parts. Anything here can be challenged; it changes only after the change is agreed.

## Parts

| Part | Runs as | Talks to |
|---|---|---|
| `keyhold` | root, no network, system service | all below |
| backend (`software`, `simulator`, `android-tee`, ...) | own process | keyhold only, unix socket |
| `pam_keyhold` | inside the PAM client (may be the user) | `/run/keyhold/unlock.sock` |
| prompt agent | user session, drawn by the shell | keyhold, system bus |
| ksecretd (patched) | user session | keyhold, system bus |
| `keyholdctl` | user or root; `recover` works offline without the service | keyhold, or a copy of the store |

The PIN and all secrets travel through file descriptors or the unlock socket, never as D-Bus arguments, command line,
environment or log text.

## Applications: `io.github.masterxq.Keyhold1` on the system bus

Calls stay open while the user decides, as with polkit; clients use no timeout. `cancellation_id` in the options cancels
through `Cancel`. A caller that leaves the bus cancels its requests.

| Call | Meaning |
|---|---|
| `CreateKey(s name, s reason, a{sv} options) -> h` | new random 32-byte key, returned at once, so one approval is enough. Error if it exists. Option `recoverable` (b, default true) |
| `GetKey(s name, s reason, a{sv} options) -> h` | never creates anything |
| `DeleteKey(s name, a{sv} options)` | with approval |
| `ListKeys() -> a(sa{sv})` | own keys only, no approval |
| `Cancel(s cancellation_id)` | |
| property `Capabilities` (a{sv}) | PIN and finger, each `hardware`, `software` or `none`; `pin-set`; `recovery-set` |
| signal `Locked` | the screen was locked: drop keys and plaintext |

Errors: `Exists`, `NotFound`, `KeyLost` (permanent), `Unavailable` (try later), `NotSetUp` (no PIN), `Cancelled` (user),
`Denied` (not allowed: identity, not in the foreground), `Busy`.

Identity: keyhold determines the caller itself from the bus connection (process, executable, installed package). The
executable and the desktop entry with name and icon belong to root. Keys are bound to that identity. Nothing the caller
says about itself is used. The type of a key is stored, so that signing keys inside the hardware can follow.

## Prompt agent

The shell registers an agent for its session, as with polkit. keyhold leads, the agent shows: application name and icon,
reason, methods, state (waiting, not recognised, wrong PIN, locked out with remaining time, finger not possible and why).
The agent reports PIN, cancel and whether the application is in the foreground. One prompt at a time.

## First unlock and wallet

- `pam_keyhold` runs after the PIN was accepted by the existing check. It hands the PIN over and never changes the result
  of the login. It returns within 1 s, also if keyhold hangs or is missing.
- ksecretd asks keyhold for the wallet password. The call waits until the first unlock and then returns it. ksecretd asks
  again after its own restart or one of keyhold; nothing has to be pushed.
- The wallet password is random, stored wrapped by the PIN (Argon2id) and to the recovery public key.

## Settings

Change PIN (old, new: account password and backends together, all or nothing), create or replace the recovery key, restore
with the recovery key. Same bus, separate interface.

## Backend protocol

Unix socket, root only, versioned messages. A proof (for example a hardware authentication token) never leaves the backend.

| Message | Meaning |
|---|---|
| capabilities | PIN and finger: hardware, software, none; limits |
| enroll-pin(new, old?) | old PIN present: sealed blobs stay valid |
| seal(method, secret) -> blob | method `pin` (persistent) or `finger` (valid until reboot or a changed finger list) |
| begin(blob) -> operation | |
| authorize-pin(operation, pin) | ok, wrong, locked out for n seconds |
| await-finger(operation) | events: touched, not recognised, matched, unavailable |
| finish(operation) -> secret | only once, only after a proof for this operation |
| cancel(operation) | |

All backends pass the same conformance suite.

## Recovery

Code: 16 characters in four groups, alphabet without look-alikes, one check character. Argon2id turns it into a key pair;
only the public part is stored. Every recoverable secret is also sealed to it. The store format is documented, and
`keyholdctl recover` needs only the code and a copy of the store.
