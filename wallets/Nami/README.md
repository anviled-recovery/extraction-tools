# <img width="28" height="28" alt="6323b6962af97418d3ca663f_public(1)" src="https://github.com/user-attachments/assets/2b0e9078-315b-479f-9785-52f9ffb17a3d" /> Nami extractor

Extracts hashes from the Nami browser extension (Cardano). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90059` | `$nami$<salt>$<nonce>$<first 32 ct bytes>$<pubkey>` | **Seedless**: EMIP-003 root key verifier |

## How Nami protects your wallet

Nami encrypts the root BIP32-ed25519 private key with **EMIP-003**, the Cardano ecosystem standard: `PBKDF2-HMAC-SHA512(password, salt, 19,162)` + **ChaCha20-Poly1305** over the raw 96-byte extended private key (`kL | kR | chaincode`). The ciphertext has no constant prefix to test a password against — but in ed25519-bip32 the public key depends only on `kL`, the first 32 key bytes, and Nami stores each account's public key in plaintext. So the first 32 ciphertext bytes plus the stored public key verify a candidate password at 2^-256, while `kR` and the chaincode — 64 of the 96 key bytes, and everything needed to sign — stay hidden in the remaining ciphertext.

The encrypted blob lives in `chrome.storage.local` (the extension's `Local Extension Settings` LevelDB, or its IndexedDB in a Firefox profile) as a hex string; the account public keys sit next to it in the same records.

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. — and with Firefox (IndexedDB storage in the Firefox profile). Finds Nami storage automatically (`lpfcbjknijpeeillifnkikgncikgfhdo` under `Local Extension Settings`, or the extension's IndexedDB inside the Firefox profile).
- Emits one `$nami$` line per installation, labeled `[Mode] 90059`.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (copies the storage files first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
- Windows, macOS or Linux. No third-party packages.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Open a terminal in this directory and run:

   ```
   python extractor.py
   ```

2. Choose a mode with the up/down arrow keys and press Enter:

   ```
   Select mode: (up/down, Enter)
   > Auto (recommended)
     Manual
   ```

3. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the extension storage directory.
4. The hash line is saved to `nami-hash.txt` next to the script and labeled with its `[Mode]`. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Nami installations detected"** — the extension must have been used on this machine. Portable browser installs are not auto-detected — run again and choose **Manual**.
- **"no Nami vault found (the wallet may be empty or never set up)"** — the profile carries no encrypted key; check that you picked the right browser profile.
- **"encrypted root key found but no account public key in storage"** — rare partial storage; contact us — we will guide you through a manual extraction.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The line carries only the KDF salt, the nonce, 32 of the 96 ciphertext bytes and the account public key — which is public information by design (it is the wallet's account key). Nothing in the line can derive addresses or sign transactions: the key halves that make signing possible (`kR` and the chaincode) never leave your machine.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
