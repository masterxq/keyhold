# keyhold interfaces (draft 3)

Contract between the parts. Anything here can be challenged; it changes only after the change is agreed.

## Parts

| Part | Runs as | Talks to |
|---|---|---|
| `keyholdd` | root, one capability (to see which program a caller runs), no network, read-only system; `keyhold.service` | all below |
| `keyhold-account` | root, socket activated, the only part that may write `/etc`; checks and changes the account password through PAM | keyholdd only, unix socket |
| backend (`software`, `simulator`, `android-tee`, ...) | own process | keyholdd only, unix socket |
| `pam_keyhold.so` | inside the PAM client (may be the user) | `/run/keyhold/unlock.sock` |
| prompt agent | user session, drawn by the shell | keyholdd, system bus |
| ksecretd (patched) | user session | keyholdd, system bus |
| `keyholdctl` | user or root; `recover` works offline without the service | keyholdd, or a copy of the store |

The PIN and all secrets travel through file descriptors or the unlock socket, never as D-Bus arguments, command line,
environment or log text. A descriptor handed to keyholdd is a pipe, socket or memfd that delivers the text and then end of
file within 5 s, without a line break at the end. A descriptor handed out is a pipe holding the secret and then end of file.

System bus name `io.github.masterxq.Keyhold1`, object `/io/github/masterxq/Keyhold1`. Error names are
`io.github.masterxq.Keyhold1.Error.<Name>`. Calls that wait for the user stay open as with polkit; clients use no timeout. A
caller that leaves the bus cancels its requests.

## Applications: interface `io.github.masterxq.Keyhold1`

| Member | Meaning |
|---|---|
| `CreateKey(s name, s reason, a{sv} options) -> h` | new random 32-byte key, returned at once, so one approval is enough. `Exists` if there is one. Options: `recoverable` (b, default true), `replace-lost` (b, default false: take the place of a key that is lost, never of a working one), `cancellation-id` (s) |
| `GetKey(s name, s reason, a{sv} options) -> h` | never creates anything, always asks for a fresh approval. Option `cancellation-id` |
| `DeleteKey(s name, a{sv} options)` | with approval. Option `cancellation-id` |
| `ListKeys() -> a(sa{sv})` | own keys only, no approval: `type` (s, `secret`), `created` (x, seconds), `recoverable` (b), `lost` (b) |
| `Cancel(s cancellation_id)` | |
| property `Capabilities` (a{sv}) | `pin` and `finger` (s): `hardware`, `software` or `none`; `pin-set`, `recovery-set` (b); `version` (u). Read through `GetCapabilities() -> a{sv}`, as the answer depends on the caller's user |
| signal `Locked()` | the screen was locked: drop keys and plaintext |

`name`: 1 to 64 characters of `a-z 0-9 . _ -`. `reason`: up to 200 characters, shown to the user as the application's words.

Errors: `Exists`, `NotFound`, `KeyLost` (permanent, only recovery helps), `Unavailable` (try later), `NotSetUp` (the account
has no PIN), `Cancelled` (user, screen lock, `Cancel`), `Denied` (identity, not in the foreground), `Busy` (a prompt is open),
`InvalidArgument`.

### Identity

keyholdd determines the caller itself from the bus connection. Nothing the caller says about itself is used.

- Process by pidfd. The file it runs (device and inode of `/proc/<pid>/exe`) is the file at the same path in the system, so a
  private mount namespace cannot pass off another program under that path, and a sandboxed application still works.
- The executable and every directory above it belong to root and are writable by root only.
- A desktop entry in `/usr/share/applications` or `/usr/local/share/applications`, root-owned the same way, starts this
  executable (`Exec`, or `X-Keyhold-Executable=<path>` when `Exec` is a wrapper). Its file name without `.desktop` is the
  application id the keys are bound to; name and icon come from it. An update that moves the executable keeps the keys.
- Interpreters (python, sh, node, java, ...) are refused: they would give every script the same identity.
- An executable replaced by an update while the application runs stays valid, except in a mount namespace of its own: there
  the path of a deleted file proves nothing, and the application has to be restarted.
- Applications inside Flatpak are refused for now.

## Prompt agent: interface `io.github.masterxq.Keyhold1.Agents`

`RegisterAgent(o path)`, `UnregisterAgent()`, `SubmitPin(s prompt, h pin)`, `CancelPrompt(s prompt)`. Only the executables
listed in the configuration (`Agents=`) may register, one agent per user; the last one wins. It implements
`io.github.masterxq.Keyhold1.Agent`:

| Member | Meaning |
|---|---|
| `Begin(s prompt, a{sv} details) -> b` | true: shown. false: the application is not in the foreground, it gets `Denied`. Details: `app-id`, `app-name`, `icon`, `pid` (u), `action` (`create`, `get`, `delete`), `key`, `reason`, `finger` (b), `finger-hint` (s, why not) |
| `Update(s prompt, s state, a{sv} details)` | see states |
| `End(s prompt, s result)` | `ok`, `cancelled`, `failed`; the prompt goes away |

`finger-hint`: `none`, `first-pin` (after boot), `changed` (finger list changed, PIN needed once), `no-finger`, `sensor`.

States: `waiting`, `checking`, `finger-not-recognised`, `finger-unavailable` (`finger-hint`), `pin-wrong`,
`locked-out` (`seconds` u), `previous-pin` (open 1).

When the application leaves the foreground the agent calls `CancelPrompt`. One prompt per user at a time.

## First unlock and wallet

- `pam_keyhold` hands over the PIN after the existing check accepted it. It never changes the result and returns within 1 s, also if keyholdd hangs or is missing.
- keyholdd does not believe the sender: a PIN from the unlock socket counts only after keyholdd checked it against the account
  itself. It reaches the backend only after that, so no program of the user can use up tries of the hardware.
- PINs from the unlock socket are looked at one after the other, and a wrong one is followed by a pause of 2 s, so guessing
  is no faster than at the login. The lock screens (`Unlockers=`) have a line of their own with pauses of its own, which
  comes first; only root waits for nothing. A program sending wrong PINs does not hold up the real one.
- `io.github.masterxq.Keyhold1.Wallet`: `GetPassword() -> h`, only for the executables in `Wallets=`. The call waits until the
  first unlock. ksecretd asks again after its own restart or one of keyholdd; nothing has to be pushed.
- If the user has no wallet yet, the patched ksecretd reports the default collection as existing and locked from the start and
  creates it after the first PIN. Without keyhold installed it behaves as upstream.
- An account without a usable password never unlocks. Its wallet password is made at the first request, stored unwrapped in
  the root-only store and answered at once. The first PIN wraps it and removes the unwrapped copy. Application keys answer
  `NotSetUp` on such an account.
- The wallet password is random printable text, stored wrapped by the PIN (Argon2id) and to the recovery public key.

## Settings: interface `io.github.masterxq.Keyhold1.Settings`

Every call checks a PIN itself, so any program of the user may call.

| Member | Meaning |
|---|---|
| `GetStatus() -> a{sv}`, signal `StatusChanged()` | `pin-set`, `unlocked` (b); `recovery-set` (b), `recovery-created` (x); `problem` (s): empty, `lost` (offer recovery), `hardware` (there are keys, but the backend does not answer: offer to wait or to recover) or, if open 1 is agreed, `previous-pin`; `lost-keys` (a(ss) app id, key); `backend` (s) |
| `ChangePin(h old, h new)` | account password, wallet and backend together, all or nothing. After a crash at any point everything opens with the PIN the account accepts, without a question. Works while the backend is silent: it follows at a later PIN, also after several changes |
| `BeginRecovery(h pin) -> h` | a new code. The old one stays valid until the confirmation |
| `ConfirmRecovery(u group, h text)` | group 0 to 3 typed back; stores it and ends the old one |
| `CancelRecovery()` | |
| `CheckCode(h code) -> b` | typing errors only |
| `Restore(h code, h pin) -> a{sv}` | `wallet` (b), `restored` (u), `not-restored` (u). If the hardware does not answer, the keys go to the software backend and `GetCapabilities` says `software`; at the first PIN after it answers again they move back, together with those that could not be restored |
| `UsePreviousPin(h previous, h pin)` | open 1, not there yet |
| `StartOver(h pin)` | gives up what is lost; the old store is kept beside the new one |

Errors: those above and `WrongPin`, `LockedOut` (message: seconds), `BadCode` (typing error), `WrongCode`.

## Backend protocol

Unix socket (`SOCK_SEQPACKET`), root only, versioned messages. One connection is one context: closing it cancels its
operations. A proof (for example a hardware authentication token) never leaves the backend. Backends keep no state that
belongs to keyholdd: the credential is the PIN enrolment (as the password handle of Gatekeeper) and stored by keyholdd, so
that a PIN change becomes valid with one write.

| Message | Meaning |
|---|---|
| capabilities | PIN and finger: hardware, software, none |
| enroll-pin(new, credential?, old?) -> credential | with the old pair: blobs stay valid under both credentials. Without: a new identity |
| seal(method, credential, secret) -> blob | needs no approval. Method `pin` (persistent) or `finger` (valid until reboot or a changed finger list) |
| begin(blob) -> operation | errors: `lost` (blob will never open again), `changed` (finger list), `unavailable` |
| authorize-pin(operation, credential, pin) | ok, wrong, locked out for n seconds |
| await-finger(operation) | events: touched, not recognised, matched, unavailable |
| finish(operation) -> secret | only once, only after a proof for this operation |
| cancel(operation) | |

All backends pass the same conformance suite. The Android logic is one library over three small device interfaces (Keymaster,
Gatekeeper, finger sensor). The simulator is that library over simulated devices; a real one adds only the transport.

keyholdd seals one key-encryption key per user in the backend and keeps the application keys encrypted with it. So a first PIN
prepares the finger for all applications with one operation. The key-encryption key is wiped right after each use. Keys that never leave the hardware will get their own blob each.

## Recovery

Code: 16 characters in four groups, 32 character alphabet without I, L, O, U (accepted as 1, 1, 0 and refused), the last one
a check character that finds every single wrong character and every swap. Argon2id turns it into a key pair; only the public
part is stored. Every recoverable secret is also sealed to it. The store format is documented (`docs/store.md`), and
`keyholdctl recover` needs only the code and a copy of the store.

## Open, not decided yet

1. **PIN changed outside of the settings, nobody knows the one before, the wallet is closed and no finger is ready** (root
   changed it, then a restart). Proposed: the prompt state, the problem and the call named `previous-pin` / `UsePreviousPin`.
   Until then only the recovery code helps. All other cases repair themselves without a question: with an open wallet at
   the next PIN, the application keys with the next finger.
