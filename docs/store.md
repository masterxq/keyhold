# Store format

One file per user, `/var/lib/keyhold/<uid>.json`, readable by root only. It is all that `keyholdctl recover` needs, and with
this page and a common crypto library anyone can write that tool again. Every write replaces the file as a whole.

| File | |
|---|---|
| `<uid>.json` | the present version |
| `<uid>.previous.json` | the version before, used when the present one is damaged. Missing after a change that had to remove something for good |
| `<uid>.<seconds>.json` | a copy put aside before something was given up (`Restore`, `StartOver`, replacing a lost key), and the store of a deleted account whose user id went to another one. For the recovery code only: the PIN enrolment is left out |
| `accounts/<uid>` | empty and visible to everyone: the account is set up, `pam_keyhold` asks keyhold for it |

Something that replaces the system and keeps the user takes over this folder as a whole, `/etc/keyhold`, and what the backend
remembers; and it has to stop when the copy fails, before the old system is gone. `/etc/shadow` is the one of the new system: from
the first start of keyholdd on, the recovery code is the login there too, whatever password the new system came with.

## Contents

Binary values are base64 (`"…"` below). `format` is 1, or 2 while a key is `sealed`; a program that finds another number must not touch the file.

Before the set-up there is only the password of the wallet as it is: `{"format": 1, "wallet": {"unprotected": "…"}}`.
Afterwards:

```
{
  "format": 1,
  "account": "user",          name of the account; missing: not known
  "wallet": {
    "box": "…",               password of the wallet, encrypted with the wrapping key
    "recovery": "…"           the same, sealed to the recovery key
  },
  "wrap": {                   the wrapping key (key-encryption key), as the backend keeps it
    "id": "0123456789abcdef",
    "backend": "software",    the backend in use; only this one can read the next two
    "credential": "…",        the PIN enrolment
    "blob": "…"               the wrapping key, released for the PIN
  },
  "recovery": {
    "kdf": "argon2id", "passes": 16, "memory-kib": 65536, "salt": "…",
    "public": "…",            public part of the recovery key
    "created": 1798000000,
    "login": "$y$…"           hash of the code for /etc/shadow
  },
  "intake": {                 takes keys while nobody approves anything
    "public": "…",
    "box": "…"                the secret part, encrypted with the wrapping key
  },
  "keys": [{
    "app": "org.example.app", "name": "vault", "type": "secret", "created": 1798000000, "recoverable": true,
    "wrap": "0123456789abcdef",   id of the wrapping key; another one than above: lost
    "box": "…",               the key, encrypted with the wrapping key
    "recovery": "…"           the same, sealed to the recovery key; missing when it is not recoverable
  }],
  "retired": [{               PIN enrolments that were replaced and that the backend has yet to end; mostly missing
    "backend": "…", "credential": "…"
  }]
}
```

A key of `StoreKey` has `sealed` in the place of `box` until the wrapping key is there the next time: the next PIN, or the
next approval of any key. Then it becomes a `box`, and the format is 1 again. A version that knows only the first format would drop
such a key with its next write; the number keeps it away, and until the update the recovery code is the login there. It ignores
`intake`, and the next PIN makes a new one. A new PIN always gets a new intake.

While a key is `sealed`, `<uid>.previous.json` is a copy with the same key, written first: a damaged store never costs a key that was
reported as stored.

A user id can go to another account later. When the name differs and `/etc/shadow` no longer has `login`, the store is one of
an earlier account: it is put aside, and the mark in `accounts` goes. An account that only got another name still has the hash
and keeps its store. A new account with the same name and the same user id is taken for the old one.

A store that got damaged before the set-up is put aside as well, and a new one begins: no code could ever repair it. The wallet
then asks for its password, which only a copy of the old file still has.

## Cryptography

Everything comes from libsodium; names in brackets are its functions.

- **box**: XChaCha20-Poly1305 [`crypto_aead_xchacha20poly1305_ietf`] with the wrapping key (32 bytes): nonce (24 bytes),
  ciphertext, tag (16 bytes). The associated data ties a box to its place: `keyhold wallet` for the wallet, and for a key
  `keyhold app key`, a zero byte, the application id, a zero byte, the name of the key.
- **intake**: an X25519 key pair; the associated data of its box is `keyhold intake`. **sealed** is a sealed box to its public
  part [`crypto_box_seal`]: the key (32 bytes), then the associated data the box of this key would have.
- **recovery**: a sealed box to the recovery key [`crypto_box_seal`]: X25519, XSalsa20-Poly1305.
- **recovery key**: from the code, normalised to its 12 characters without separators: Argon2id [`crypto_pwhash`,
  `ALG_ARGON2ID13`] with `salt`, `passes` and `memory-kib` gives 32 bytes, the seed of the key pair
  [`crypto_box_seed_keypair`]. If its public part is `public`, the code is right.
- **login**: yescrypt of the code as printed, `ABCD-EFGH-JKMN`, with N = 16384 and r = 32 (64 MiB).

## The code

Alphabet, in the order of the values 0 to 31: `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. When it is typed, case does not matter, `O`
is read as `0`, `I` and `L` as `1`, and spaces and dashes are ignored. The first 11 characters v1 to v11 are random. The last one
is the sum of vi times x to the power of i in GF(32), with x^5 + x^2 + 1 as the polynomial and x = 2.

## Recovering by hand

With Python and PyNaCl:

```python
import base64, json, nacl.bindings, nacl.public, nacl.pwhash
store = json.load(open("1000.json"))
r = store["recovery"]
code = "ABCDEFGHJKMN"
seed = nacl.pwhash.argon2id.kdf(32, code.encode(), base64.b64decode(r["salt"]), r["passes"], r["memory-kib"] * 1024)
box = nacl.public.SealedBox(nacl.public.PrivateKey(nacl.bindings.crypto_box_seed_keypair(seed)[1]))
print(box.decrypt(base64.b64decode(store["wallet"]["recovery"])).decode())
for key in store["keys"]:
    if "recovery" in key:
        print(key["app"], key["name"], box.decrypt(base64.b64decode(key["recovery"])).hex())
```
