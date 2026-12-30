# keyhold interfaces (draft 3)

Contract between the parts. Anything here can be challenged; it changes only after the change is agreed.

## Idea

There is one PIN, and only the backend knows it: the hardware where there is one. keyhold asks the backend for the lock
screen, sudo and polkit. A key-encryption key that the backend releases for the PIN (or a finger) opens the password of the
wallet and the keys of the applications. A recovery code on paper opens the same without the backend, and its hash takes the
place of the PIN hash in `/etc/shadow`, so it is also the emergency login when nothing of keyhold works.

With a hardware backend nothing on the disk allows to check a guessed PIN. The software backend cannot do that: whoever reads
its root-only files can try PINs at his own speed.

**The backend in use never changes by itself.** An account stays with the backend it was set up with, whatever the device or an
update configures later. While that backend is silent, or gone, the code opens everything, and nothing moves elsewhere. An
account moves on purpose only: by its user in the settings, off a security chip that does not work and back once it does (see
Without the security chip), or by root with `keyholdctl switch-backend`.

**An account is set up when its code was shown.** Before that keyhold changes nothing: the login is the one of the system, the
wallet password lies unprotected in the root-only store and is answered at once, and applications get `NotSetUp`.

## Parts

| Part | Runs as | Talks to |
|---|---|---|
| `keyholdd` | root, one capability (to see which program a caller runs), no network, read-only system; `keyhold.service` | all below |
| `keyhold-account` | root, socket activated, the only part that may write `/etc`: checks an account password before the set-up, puts the hash of the code into `/etc/shadow` | keyholdd only, unix socket |
| backend (`software`, `simulator`, `android-tee`, ...) | own process | keyholdd only, unix socket |
| `pam_keyhold.so` | inside the PAM client (the lock screen: as the user) | `/run/keyhold/unlock.sock` |
| prompt agent | user session, drawn by the shell | keyholdd, system bus |
| ksecretd (patched) | user session | keyholdd, system bus |
| `keyholdctl` | user or root; `recover` works offline without the service | keyholdd, or a copy of the store |
| `keyhold-first-unlock` | user session; starts the programs that waited for the first unlock ([autostart.md](autostart.md)) | the user manager, keyholdd, the lock screen |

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
| `StoreKey(s name, h key, a{sv} options)` | takes 32 bytes the application made itself, without an approval, and returns nothing. They come out with `GetKey` only. `Exists` if there is a key of this name, also a lost one. Success means that the key is on the disk, in the store and in its copy. Option `recoverable` (b, default true) |
| `GetKey(s name, s reason, a{sv} options) -> h` | never creates anything, always asks for a fresh approval. Option `cancellation-id` |
| `DeleteKey(s name, a{sv} options)` | with approval. Option `cancellation-id` |
| `ListKeys() -> a(sa{sv})` | own keys only, no approval: `type` (s, `secret`), `created` (x, seconds), `recoverable` (b), `lost` (b) |
| `Cancel(s cancellation_id)` | |
| `GetCapabilities() -> a{sv}` | `pin` and `finger` (s): `hardware`, `software` or `none`; `pin-set` (b, the account is set up); `recovery-set` (b, the same); `store-key` (b): `StoreKey` works now; `version` (u) |
| signal `Locked()` | the screen was locked: drop keys and plaintext |

`name`: 1 to 64 characters of `a-z 0-9 . _ -`. `reason`: one line, up to 200 characters, shown as the application's words.

`StoreKey` needs an application with an identity and an open screen, as the others, but no window in front: there is nothing to
show. It is `Unavailable` until the first PIN after an update from a version without it, and while the backend is silent. At
most 64 keys of one application, then `TooMany`. The bus carries a descriptor and never the key.

Errors: `Exists`, `NotFound`, `KeyLost` (permanent, only recovery helps), `Unavailable` (try later), `NotSetUp` (the account
is not set up), `Cancelled` (user, screen lock, `Cancel`), `Denied` (identity, not in the foreground, locked screen), `Busy`
(a prompt is open), `InvalidArgument`, `TooMany`.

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
- Limit: another program of the same user can manipulate a real application (`LD_PRELOAD`, a shared connection). Only a user
  id or sandbox per application helps against that; the interface would stay the same.

## Prompt agent: interface `io.github.masterxq.Keyhold1.Agents`

`RegisterAgent(o path)`, `UnregisterAgent()`, `SubmitPin(s prompt, h pin)`, `CancelPrompt(s prompt)`. Only the executables
listed in the configuration (`Agents=`) may register, one agent per user; the last one wins. It implements
`io.github.masterxq.Keyhold1.Agent`:

| Member | Meaning |
|---|---|
| `Begin(s prompt, a{sv} details) -> b` | true: shown. false: the application is not in the foreground, it gets `Denied`. Details: `app-id`, `app-name`, `icon`, `pid` (u), `action` (`create`, `get`, `delete`), `key`, `reason`, `method` (s: `pin`, or `code`: say that the recovery code is needed this time, and that a new PIN makes it easy again), `finger` (b), `finger-hint` (s, why not) |
| `Update(s prompt, s state, a{sv} details)` | see states |
| `End(s prompt, s result)` | `ok`, `cancelled`, `failed`; the prompt goes away |

`finger-hint`: `none`, `first-pin` (after boot), `changed` (finger list changed, PIN needed once), `no-finger`, `sensor`.

States: `waiting`, `checking`, `finger-not-recognised`, `finger-unavailable` (`finger-hint`), `pin-wrong` (also for a code),
`locked-out` (`seconds` u).

When the application leaves the foreground the agent calls `CancelPrompt`. One prompt per user at a time.

## Login: `pam_keyhold.so`

In front of `pam_unix`, which stays for accounts that are not set up and for the code when keyhold is gone:

    auth     [success=end auth_err=die maxtries=die default=ignore] pam_keyhold.so
    password [success=end auth_err=die maxtries=die authtok_err=die default=ignore] pam_keyhold.so

and behind the whole block, for accounts that are not set up yet, so that the page with the code need not ask for the PIN:

    auth     optional pam_keyhold.so prepare

Whether an account is set up is told by a file anyone may see, `/var/lib/keyhold/accounts/<uid>`.

keyholdd looks for the first line in the file `LoginStack=` (default `/etc/pam.d/common-auth`) before it makes the first code.
An administrator who changed that file has to add it: without it the PIN would open nothing after the set-up, so that is
`Unsupported` and changes nothing. A system without such a file is laid out in another way and is taken at its word.

| Situation | Result | What the program shows |
|---|---|---|
| account not set up | ignore without asking anything, `pam_unix` decides | as without keyhold |
| PIN or code right | success | |
| wrong | `PAM_AUTH_ERR`, with the usual delay of 2 s | as usual |
| locked out | `PAM_MAXTRIES` | a message with the seconds |
| backend silent or without its memory, or keyhold silent | ignore: `pam_unix` checks the text, a code in the way it is printed | "The PIN cannot be checked right now. Enter the recovery code." |
| login from another machine (`PAM_RHOST`) | only a code goes on to `pam_unix`, everything else is wrong | nobody on the network can try PINs or use up tries |

- It never answers `PAM_AUTHINFO_UNAVAIL`: after that the lock screen of KDE takes no more input. A module that is missing
  or does not load is passed over by the controls above, for the same reason.
- `PAM_AUTHTOK` is left for the modules behind it, so none of them asks again.
- It waits 5 s for a sign of keyholdd, so a restart after a crash loses no PIN, and 20 s for the result.
- keyholdd takes PINs from root and from the lock screens in the configuration (`Unlockers=`); other programs of the user get
  no answer from it.
- Only a text that is a well-formed code (12 characters, right check character) is ever tried as a code, so a wrong PIN costs
  no slow hash.
- **A code at the login** opens the wallet at once, every time. While the backend is silent the prompt of an application asks
  for it (`method` `code`) at every access; new keys and a new PIN are `Unavailable`. As soon as the backend answers, the PIN
  is valid as before.
- **A backend that answers but forgot everything** (repair, reset) is no wrong PIN: it is treated like a silent one, every
  login asks it again, and nothing in the store is given up. After the login with the code, `Restore` sets a new PIN in the
  same backend without the old PIN or a second time the code. The same way out leads from a forgotten PIN.
- `passwd` changes the PIN through keyhold. root without the present PIN is refused: that is what the code is for.
  At its start keyholdd puts the hash of the code back into `/etc/shadow` where something else got there.

### Lock screen: interface `io.github.masterxq.Keyhold1.LockScreen`

| Member | Meaning |
|---|---|
| `GetState() -> a{sv}` | `locked-out` (u): seconds left, 0 none. `code-needed` (b): the PIN cannot be checked, show letters. Answers at once |
| signal `StateChanged()` | |

## Wallet: interface `io.github.masterxq.Keyhold1.Wallet`

- `GetPassword() -> h`, only for the executables in `Wallets=`. The call waits until the first unlock (an account that is not
  set up: no wait). ksecretd asks again after its own restart or one of keyholdd; nothing has to be pushed.
- The password is random printable text. After the set-up it is stored encrypted with the key-encryption key and sealed to the
  recovery key.
- If the user has no wallet yet, the patched ksecretd reports the default collection as existing and locked from the start and
  creates it after the first unlock. Without keyhold installed it behaves as upstream.

## Settings: interface `io.github.masterxq.Keyhold1.Settings`

Every call with a PIN checks it, so any program of the user may call. Those marked * only the executables in `Setups=`.

| Member | Meaning |
|---|---|
| `GetStatus() -> a{sv}`, signal `StatusChanged()` | `set-up` (b); `can-set-up` (b): the account is not set up, and the default backend has shown that it can protect it (it kept something for a PIN and gave it back). While it is false nothing offers a set-up; `has-pin` (b): false for an account that is not set up and has no password, so that a page knows whether to ask for a PIN or to have one chosen; `starting` (b): keyhold has just started and the backend did not answer yet, so a `problem` `hardware` may be none; `prepared` (b): the PIN for `BeginPreparedSetup` is known; `unlocked` (b); `recovery-created` (x); `problem` (s): empty, `lost` (the backend forgot, or the store is damaged; `Restore` ends it, whatever stays in `lost-keys`) or `hardware` (the PIN cannot be checked right now). Of an account that is not set up: `files` (files of the manufacturer are missing, `BackendFiles=`) or `hardware` (the backend does not work), and its PIN works as without keyhold; `new-pin` (b): the backend answers, so `Restore` can set a new PIN now; `code-known` (b): unlocked with the code within the last half hour, `Restore` takes an empty one; `lost-keys` (a(ss) application id, key); `backend` (s), the one in use; `default-backend` (s), the one for new set-ups; `without-chip` (b): set up with `software` although the default is another one |
| `BeginRecovery(h pin) -> h` | a new code. Before the set-up the PIN is the password of the account, or becomes the PIN if it has none. An account whose password field can never match (`!`, `*`) has no way in here: `WrongPin`. `Unsupported`: the login does not ask keyhold |
| `BeginPreparedSetup() -> h` * | the same with the PIN of the last unlock, so that the page with the code does not ask |
| `ConfirmRecovery(h code)` | this code was shown: it is valid now and the one before is not; an account is set up by this. Fine if it is valid already, so a page may repeat a call that got no answer. Without it nothing changed, a restart forgets the code, and the next `Begin...` makes another. `NotFound`: this code will never be valid, as another one took its place or the service started again; the page has to say so and to show a new one |
| `CancelRecovery(h code)` | gives this code up, no other |
| `CheckCode(h code) -> b` | typing errors only |
| `ChangePin(h old, h new)` | one write, after which the old PIN opens nothing; `Unavailable` while the backend is silent |
| `Restore(h code, h pin) -> a{sv}` | sets this PIN and brings back what was lost: `wallet` (b), `restored` (u), `not-restored` (u). An empty code * after an unlock with it. Always in the backend in use; `Unavailable` while that is silent (`new-pin` false) |
| `TryBackend() -> b` * | tries the default backend now, as before a set-up. While its files are missing it starts the unit in `BackendUnit=` first, and nothing else: no name comes from outside |
| `BeginWithoutChip(h pin) -> h` * | `BeginRecovery` for an account that is not set up, with the backend `software`. `ChipWorks` if the default one works |
| `LeaveChip(h code, h pin) -> a{sv}` * | moves everything to the backend `software`, with the code and a new PIN. The code has to be typed, also after an unlock with it. `ChipWorks` as above, `Exists` if it is there already. Answers as `Restore` |
| `ReturnToChip(h pin) -> a{sv}` * | moves everything to the default backend; the PIN stays. `Unavailable` while that does not work, `Exists` if it is there already |
| `StartOver(h pin)` | gives up application keys that are lost |
| `SwitchBackend(u uid, h text, h pin) -> a{sv}` | root only (`keyholdctl switch-backend`): moves the account to the default backend in one write. With the PIN, which stays, or with the code and a new PIN. Answers as `Restore`; `Exists` if it is there already |

Errors: those above and `WrongPin`, `LockedOut` (message: seconds), `BadCode` (typing error), `WrongCode`, `Unsupported` (nothing was changed, see Login),
`ChipWorks` (nothing was changed: a security chip that works is not left).

### Without the security chip

A phone whose chip is broken, or whose files are lost, must not stay without protection for ever, or on the recovery code.
So its user may choose the software backend, knowing that a copy of the disk is then enough to try PINs.

- **The service decides whether it may be, not the page.** `BeginWithoutChip` and `LeaveChip` try the default backend at that
  moment and refuse while it works, so nobody gets rid of the better protection by asking.
- **The PIN or the code is the proof**, typed for this very step: the PIN before the set-up and on the way back, which both can be
  checked then, and the code when the chip that knew the PIN is gone. It is not polkit, as this would ask for the PIN that nobody can check at
  that moment, and not root, whose password the user of a phone does not have.
- **A program of the user cannot do it by itself**: it knows neither PIN nor code, and only the programs in `Setups=` may
  call. A login with the code a moment ago does not count here, other than for `Restore`.
- **Nothing happens by itself**, neither after an update nor after a restart: a chip that works again is offered in the settings.
- One write moves everything, as for a new PIN. A crash before it leaves the account on the chip, with the code as the way in.
- The software backend knows no finger, so applications ask for the PIN. The finger on the lock screen is not a matter of keyhold.

## Backend protocol

Unix socket (`SOCK_SEQPACKET`), root only, versioned messages ([backend.md](backend.md)). One connection is one context:
closing it cancels its operations. A proof (for example a hardware authentication token) never leaves the backend. Backends
keep no state that belongs to keyholdd: the credential is the PIN enrolment (as the password handle of Gatekeeper) and stored
by keyholdd.

**A new PIN** gets a new enrolment and a new wrapping key, and everything in the store is encrypted again with that key. One
write makes all of it valid; then the backend ends the enrolment before, which the store notes until it is done
(`retired`). A crash leaves the old PIN or the new one, never both and never none. From then on the old PIN opens nothing,
not even with a copy of the old files. Limits: what someone copied and opened while the old PIN was valid is his, the
password of the wallet included; the software backend cannot take anything back, as a copy of its files is all it takes to
try PINs; and see the device for what its hardware keeps on the disk.

| Message | Meaning |
|---|---|
| capabilities | PIN and finger: hardware, software, none; state of the finger |
| enroll-pin(account, new, current credential?) -> credential | a new identity; the current one stays valid beside it |
| retire-pin(credential, current credential?) | the enrolment opens nothing any more |
| seal(method, credential, secret) -> blob | needs no approval. Method `pin` (persistent) or `finger` (valid until reboot or a changed finger list) |
| begin(blob) -> operation | errors: `lost` (blob will never open again), `changed` (finger list), `unavailable` |
| authorize-pin(operation, credential, pin) | ok, wrong, locked out for n seconds, `lost` (the enrolment is not known any more; never reported as wrong) |
| await-finger(operation) | events: touched, not recognised, matched, unavailable |
| finish(operation) -> secret | only once, only after a proof for this operation |
| cancel(operation) | |

All backends pass the same conformance suite. The Android logic is one library over three small device interfaces (Keymaster,
Gatekeeper, finger sensor). The simulator ([simulator.md](simulator.md)) is that library over simulated devices; a real one
adds only the transport.

keyholdd seals one key-encryption key per user in the backend and keeps the wallet password and the application keys encrypted
with it. So a first PIN prepares the finger for all applications with one operation. The key-encryption key is wiped right
after each use. Keys that never leave the hardware will get their own blob each.

Which backend protects new set-ups is a setting of the device: `Backend=` in `/usr/lib/keyhold/conf.d/*.conf`, which the
package of the device brings along, or the same in `/etc/keyhold/conf.d` and `/etc/keyhold/keyhold.conf`, which take precedence.
Without one it is `software`. A line `BackendFiles=<path>` after it names what is there as soon as the backend has its files,
and a line `BackendUnit=<name>.service` the unit that gets them.

**A backend that is only starting** is no failure. For 15 s after its own start keyholdd waits until the backends of the accounts
answer once; a PIN typed meanwhile waits with it. Only then the login asks for the code. Whenever a lock screen asks for the
state while the code is needed, keyholdd looks at the backend again.

**Gatekeeper that lost its memory.** Its answers follow the source of Android (`gatekeeper.cpp`): it recomputes an HMAC over the
handle, so without its password key every PIN is just wrong (`ERROR_INVALID`, later waiting times), and without the failure
record of the user it fails with `ERROR_UNKNOWN` before it looks at the PIN. Keymaster in turn answers `INVALID_KEY_BLOB` in
`begin`, before any PIN is asked. The Android logic therefore enrols a second, public text beside the PIN, under a user of its
own. When a PIN is refused it tries that text: refused as well means that the enrolment is lost, not that the PIN is wrong,
provided that a new enrolment works. Otherwise the hardware is out of order, which is no loss.

## Recovery

Code: 12 characters in three groups, `ABCD-EFGH-JKMN`, 32 character alphabet without I, L, O, U (typed ones count as 1, 1, 0
and as an error), the last one a check character that finds every single wrong character and every swap: 55 random bits.
Argon2id (64 MiB, 16 passes) turns it into a key pair; only the public part is stored. Every recoverable secret is also sealed to it.
`/etc/shadow` holds yescrypt of the code as printed, with raised cost. The PIN hash it replaces also goes from `/etc/shadow-`
and `/var/backups`.

The store format is documented ([store.md](store.md)), and `keyholdctl recover` needs only the code and a copy of the store.

Order of the set-up, so that a crash anywhere leaves a login with the PIN or with the code: the store with everything new and
the finished hash; then the file that marks the account; then `/etc/shadow`. A start of keyholdd completes what is missing.
