# <img width="28" height="28" alt="658511a5a824e13cb9c7ac80_Lace Wallet Logo(1)" src="https://github.com/user-attachments/assets/1ed9c097-8218-4d08-be3a-980bbb1d1d43" /> Lace extractor

Extracts hashes from the Lace browser extension (Cardano, by IOG). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90059` | `$nami$<salt>$<nonce>$<first 32 ct bytes>$<pubkey>` | **Seedless**: EMIP-003 root key verifier (same proven format as our Nami extractor) |

## How Lace protects your wallet

Lace encrypts the root BIP32-ed25519 private key with **EMIP-003**, the Cardano ecosystem standard: `PBKDF2-HMAC-SHA512(password, salt, 19,162)` + **ChaCha20-Poly1305** over the raw 96-byte extended private key (`kL | kR | chaincode`). The ciphertext has no constant prefix to test a password against — but in ed25519-bip32 the public key depends only on `kL`, the first 32 key bytes, and Lace stores each account's extended public key in plaintext. So the first 32 ciphertext bytes plus the stored public key verify a candidate password at 2^-256, while `kR` and the chaincode — 64 of the 96 key bytes, and everything needed to sign — stay hidden in the remaining ciphertext.

The blob lives in the redux-persist state (`persist:root` in `chrome.storage.local`, the extension's `Local Extension Settings` LevelDB) as `encryptedSecrets.rootPrivateKeyBytes`; the extended account public keys sit in the same state tree.

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. Finds Lace storage automatically (`gafhhkghbfjjkeiendhlofajokpaflmk` under `Local Extension Settings`). Lace has no official Firefox build.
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
4. The hash line is saved to `lace-hash.txt` next to the script and labeled with its `[Mode]`. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Lace installations detected"** — the extension must have been used on this machine. Portable browser installs are not auto-detected — run again and choose **Manual**.
- **"no Lace vault found (the wallet may be empty or never set up)"** — the profile carries no encrypted key; check that you picked the right browser profile.
- **"encrypted root key found but no extended account public key in storage"** — the account was never fully created (or storage is partial); contact us — we will guide you through a manual extraction.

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
