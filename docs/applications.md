# A key of your own: guide for application authors

keyhold gives an installed application random keys that only come out after the user has touched the fingerprint sensor or
entered the PIN. You encrypt your data with such a key yourself. This page is all you need; the exact contract is
[interfaces.md](interfaces.md).

Use it for what should ask every time: a banking vault, a password safe, private notes. For passwords that should be there
without a question after the first unlock, use the wallet as before (Secret Service, libsecret, QtKeychain, KWallet): it is
protected by the same PIN and needs no code from here.

## What you get

- A key has 32 bytes and a name you choose. It belongs to your application; no other installed application can ask for it.
- **Every** `GetKey` asks the user. How long you keep the key, and when you ask again, is up to you.
- The system shows the prompt with the name and icon of your application and the reason you give. You never see the PIN.
- A key survives updates of your application and of the system, and new fingerprints. It comes back with the recovery code of the
  user after a repair or on a new phone, unless you made it with `recoverable=false`.
- keyhold does not store your data. Losing your files is your problem, losing the key is not the end of them.

## Before you start: identity

keyhold finds out itself who calls. Nothing you say about yourself counts. Your application has to be installed like this:

- The program is a file of its own (no script, no `python`, `node` or `java`) that root owns, in directories only root can
  write: `/usr/bin/mybank`.
- A desktop entry in `/usr/share/applications`, owned by root, starts it: `Exec=/usr/bin/mybank`. If `Exec` starts a wrapper, add
  `X-Keyhold-Executable=/usr/bin/mybank`.
- The keys are bound to the file name of the desktop entry, for example `org.example.mybank`. **Never rename it**, the
  keys would be gone.
- Its window has to be in front when it asks, and the process that owns the window has to make the call.
- Flatpak is not supported yet.

A program from your build directory gets `Denied`. Test with an installed package.

## The calls

System bus, service `io.github.masterxq.Keyhold1`, object `/io/github/masterxq/Keyhold1`, interface
`io.github.masterxq.Keyhold1`.

| Call | |
|---|---|
| `CreateKey(s name, s reason, a{sv} options) -> h` | Makes a key and returns it right away, with one approval. Options: `recoverable` (b, default true), `replace-lost` (b, default false) |
| `StoreKey(s name, h key, a{sv} options)` | Takes a key you made yourself. Asks nothing, returns nothing. Option: `recoverable` (b, default true) |
| `GetKey(s name, s reason, a{sv} options) -> h` | Never makes one |
| `DeleteKey(s name, a{sv} options)` | Asks too |
| `ListKeys() -> a(sa{sv})` | Your keys with `created` (x), `recoverable` (b), `lost` (b). Asks nothing |
| `Cancel(s id)` | Takes back the request with the option `cancellation-id` = id |
| `GetCapabilities() -> a{sv}` | `pin-set` (b): the user has a PIN and a recovery code; `pin` and `finger` (s): `hardware`, `software`, `none` |
| signal `Locked()` | The screen was locked |

- `name`: 1 to 64 characters of `a-z 0-9 . _ -`.
- `reason`: one line, up to 200 characters, in the language of the user, about what happens now: "Open your accounts".
- `h` is a file descriptor: read until end of file, close it. The key never appears in a D-Bus message.
- **Call without a timeout**: the answer comes when the user has decided. The usual 25 s are too short.

In Qt you can copy [vault.h](../demo/vault.h) and [vault.cpp](../demo/vault.cpp) (MIT) into your project; they do all of this:

```cpp
m_vault.getKey("vault", tr("Open your accounts"), [this](Vault::Error error, QByteArray key) {
    ...
});
```

Without Qt, with GIO:

```c
GUnixFDList *fds = NULL;
GVariant *reply = g_dbus_connection_call_with_unix_fd_list_sync(
    system_bus, "io.github.masterxq.Keyhold1", "/io/github/masterxq/Keyhold1", "io.github.masterxq.Keyhold1", "GetKey",
    g_variant_new("(ssa{sv})", "vault", "Open your accounts", NULL), G_VARIANT_TYPE("(h)"),
    G_DBUS_CALL_FLAGS_NONE, G_MAXINT, NULL, &fds, NULL, &error);
/* the descriptor: g_unix_fd_list_get(fds, 0, &error); better the asynchronous call, so that the window goes on drawing */
```

## The errors, and what to do

The names begin with `io.github.masterxq.Keyhold1.Error.`

| Error | Means | Do |
|---|---|---|
| `NotFound` | There never was this key | Offer to set it up, **only if you have no encrypted data**. With data, treat it as `KeyLost` |
| `KeyLost` | The key is gone: a repair, a reset, data of another phone | See below. Never make a new one quietly |
| `Cancelled` | The user, the lock screen or you | Stay locked and say nothing |
| `Unavailable` | The secure hardware does not answer | "Try again later". Keep everything |
| `NotSetUp` | No PIN or no recovery code yet | Say so. The page is Settings, Lock and Security: open `systemsettings://kcm_keyhold` |
| `Denied` | Not in front, or not installed as above | Ask again when the user does something in your window |
| `Busy` | Another prompt is open | Let the user try again |
| `Exists` | `CreateKey` or `StoreKey` for a key that is there | Use `GetKey` |
| `TooMany` | `StoreKey` for the 65th key | A few keys are enough: encrypt data keys with them |
| `org.freedesktop.DBus.Error.UnknownMethod` | `StoreKey` in an older version | Use `CreateKey` |
| `InvalidArgument` | Name or reason | A mistake in your program |
| `org.freedesktop.DBus.Error.ServiceUnknown` | No keyhold on this system | Do without it, or say that your application needs it |

The one rule that saves data: **only `NotFound` together with no data of your own means "new".** Everything else means "not now"
or "lost", and your files stay as they are.

### A lost key

The data is still there and the key may come back. Offer both, in this order:

1. **Restore**: open `systemsettings://kcm_keyhold/restore`. The user enters the recovery code there. Then call `GetKey` again.
2. **Start over**: only after a clear question, because the old data can never be opened again. Then `CreateKey` with
   `replace-lost=true`. It replaces a lost key only, never one that works.

A key made with `recoverable=false` never comes back; use that only if you can get everything again from elsewhere, for example
from the server of the bank. Even then the question above belongs there.

## Setting up without a question

`CreateKey` asks, as you get the key. With `StoreKey` nobody is asked: you make 32 random bytes, hand them over in a descriptor and
encrypt with them right away. From then on they come out like every other key, with one approval for each `GetKey`. An
application with a vault and approvals takes two keys and needs no approval for its set-up, one to open, one for each approval.

Do it in this order, and no crash costs data or leaves a question behind:

1. `ListKeys`: there must be no key of this name yet. If there is one and you have no data, take it with `GetKey`.
2. Make the key from the random numbers of the system. Encrypt, and write the file under a temporary name. Sync the file.
3. `StoreKey`. Success means that the key is on the disk for good.
4. Rename the file and sync its folder. Only now tell anyone else, a server above all, that you are set up.
5. At the next start, with a temporary file but no final one, ask `ListKeys`: the key is there, go on with 4. It is not, throw
   the file away and begin again. `Unavailable`, or no answer at all, does not mean that nothing was stored: look there as well.

- Ask `GetCapabilities` for `store-key` before. Without it, or while it is false (an older version, or no PIN since the update),
  use `CreateKey`. Keys of both calls are the same afterwards.
- The descriptor is a pipe, a socket or a memfd, and its writing end has to be closed. `GetKey` returns exactly these 32 bytes.
- The key is yours until you wipe it. Take two keys for two purposes, and never put the one into the data of the other.
- An authenticated cipher tells you if somebody else wrote your file. It does not tell you that the file is an older one of yours.

## A good vault

1. **First start:** `CreateKey` or `StoreKey` when the user sets the vault up, not when the program starts. Encrypt right away.
2. **Opening:** show your locked screen first, with a button. Call `GetKey` when the window is in front and the user wants in.
   Asking directly after the start of the application is fine as well; asking again by itself after `Cancelled` is not.
3. **Encryption:** an authenticated cipher with a new nonce each time, for example `crypto_secretbox` of libsodium or AES-256-GCM.
   For large data encrypt a random data key with the key of keyhold, and the data with that one.
4. **Open:** keep the key only as long as you need it. If you only read, forget it after decrypting.
5. **`Locked()`:** wipe the key and everything decrypted, show the locked screen. Do the same after some time in the background.
6. **Background work** cannot ask. Data it needs without the user belongs into the wallet, not into this vault.
7. **Export:** `keyholdctl recover` gives the user your key from a backup, also when your application is gone. Document your
   file format, or bring a tool that takes the key as `--raw` (32 bytes) and your file.
8. **Never** write the key to a file, a log, a command line or the environment.

## Limits

- Another program of the same user can manipulate a running application or read its memory. keyhold protects data at rest and
  asks for approval; it is no sandbox.
- With the backend `software` whoever reads the disk as root can try PINs. `GetCapabilities` tells which one is in use.
- Keys that sign inside the hardware and never leave it are planned; the `type` in `ListKeys` is there for them.

## Trying it

`keyhold-demo` (package of the same name, sources in [demo](../demo)) is a note with everything from this page. To see the
error cases on a development machine use the simulator, [simulator.md](simulator.md): it plays the hardware and the finger, and can
fail, stay silent and forget everything.

Check at least: first set-up, opening, cancel, locking while the prompt is open and while the vault is open, no answer (`tee off`),
a lost key (`wipe`) with restore and with starting over, and your application after an update of its package.
