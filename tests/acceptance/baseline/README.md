# Baseline: wallet clients with an unmodified KDE

`wallet.py` measures how applications behave while the wallet is closed, with the packages of Debian testing as they are.
A password dialog nobody answers stands for a wallet that waits for the first PIN, typing the password for that PIN.
Raw data: `results-kwallet-6.32.0.jsonl` (KWallet 6.32.0, Chromium 156).

| Who asks | Wallet opens after | Result |
|---|---|---|
| libsecret, QtKeychain, KWallet, KWallet asynchronous, Chromium, each alone | 150 s | right value (1 run each) |
| KWallet client, 2 s later Chromium | 20 s | right value (3 of 3) |
| KWallet client, 2 s later Chromium | 32 s | Chromium loses its cookies for good (3 of 3) |
| KWallet client, 2 s later Chromium | 45 s | Chromium loses its cookies for good (3 of 3) |
| Chromium, 2 s later KWallet client | 32 s | neither has returned 60 s after the wallet opened (3 of 3) |

kwalletd6 waits for the wallet in its main thread (`secret_service_unlock_sync`) and answers nobody meanwhile. The next client
gets no answer to its first question and gives up after the 25 s D-Bus allows by default. Chromium then goes on without its
key, cannot decrypt its cookies and deletes them. ksecretd itself is not the problem: its prompts are asynchronous.

Two more observations: ksecretd writes changes to the disk after 5 s, and an entry whose value did not get there in time is
read as empty after a restart. Without any wallet, reading answers "missing" at once and writing opens the wizard for a new
wallet.
