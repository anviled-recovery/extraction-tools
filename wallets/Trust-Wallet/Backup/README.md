# <img width="28" height="28" alt="trustwallet_logo" src="https://avatars.githubusercontent.com/u/32179889?v=4" /> Trust Wallet encrypted cloud backup extractor

Extracts a hash from the Trust Wallet mobile **Encrypted Cloud Backup** file — a wallet-core StoredKey `.json` whose payload is the BIP39 mnemonic. Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90023` | `$ethmn$<n>*<r>*<p>*<salt>*<iv>*<first 32 ct bytes>` | **Seedless**: only a 32-byte sample of the ciphertext — verification is a prefix witness, no seed material anywhere else is touched |

> **Note:** unlike classic keystore crackers, this hash does **not** carry the whole encrypted mnemonic — only scrypt parameters, the salt, the IV and the first 32 bytes of the ciphertext. That sample is enough to verify a password and is harmless on its own.

## How the cloud backup protects your wallet

The backup is a standard **Web3 Secret Storage v3** envelope. **scrypt** (your backup password, salted) derives 32 bytes; the first half keys **AES-128-CTR**, which encrypts the mnemonic text. A password candidate is verified without any MAC: AES-128-CTR is a stream cipher, so the first 32 ciphertext bytes decrypt independently, and real mnemonic text is always lowercase words separated by single spaces — random keys essentially never produce that shape.

scrypt parameters are always read from the file — wallet-core presets seen in the wild are `4096/8/6` (minimal), `16384/8/4` (default) and `262144/8/1` (standard). The empty-salt legacy era is supported in the same grammar.

The extractor also recognizes and reports the variants it does **not** handle: `kdf: "pbkdf2"` (the Ethereum presale/PBKDF2 flow — a different recovery path), an `encodedCrypto` second payload, and 32-byte ciphertexts (a raw private key, not a mnemonic backup).

## Getting the backup file

Trust Wallet writes the backup to hidden cloud storage, and getting the `.json` onto a computer is admittedly fiddly:

- **Android (Google Drive)**: the file lives in the hidden *app data folder*. Open [drive.google.com](https://drive.google.com) → gear icon → **Settings** → **Manage Apps** → **Trust Wallet** to confirm it is there. The most reliable way to get a usable copy is from the phone itself: Trust Wallet → **Settings** → **Wallets** → the wallet's info button → the backup/recovery export flow, then save or send the `.json` to your computer.
- **iOS (iCloud)**: the backup sits in Trust Wallet's iCloud container. Export it during the in-app restore/backup flow and save the `.json` to your computer.

## What it does

- Asks for the backup `.json` file directly (a file-selection window opens on launch) and validates it as a Trust Wallet StoredKey backup.
- One hash per backup file, labeled `[Mode] 90023`.
- Reads backup files **read-only** and never modifies them. Works fully offline and transmits nothing.
- Windows, macOS or Linux.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.
- [pycryptodome](https://pypi.org/project/pycryptodome/) (`pip install pycryptodome`) — only used by `--self-test` to build and verify a synthetic backup end-to-end; extraction itself is stdlib-only.

## Usage

1. Get the backup `.json` onto this computer (see above).
2. Open a terminal in this directory and run:

   ```
   python extractor.py
   ```

3. A file-selection window opens — pick the backup `.json` file (you can also pick a folder that holds it).
4. The hash line(s) are saved to `trust-wallet-backup-hash.txt` next to the script and labeled with their `[Mode]` (`90023`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"error: no Trust Wallet backup found at …"** — the picked file is not a StoredKey cloud backup (or the JSON is damaged). Make sure you exported the **encrypted** backup from the app, not something else.
- **"kdf is pbkdf2"** — this is the Ethereum presale/PBKDF2 flow, a different recovery path; contact us.
- **"encodedCrypto"** — a StoredKey variant this extractor does not support; contact us.
- **"bad ciphertext (expected 33-256 bytes of hex; a 32-byte ciphertext is a raw private key…)"** — the file holds a raw private key, not a mnemonic backup; a safe hash cannot be made from it.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific backup file or directory, skip the picker |
| `--all` | Pick a folder and extract from every backup in it |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format (builds and cracks a synthetic backup end-to-end) |

## Security

Never send the backup file itself — only the hash line. The hash is scrypt parameters, the salt, the IV and **32 bytes of ciphertext**: a harmless sample that can verify a password but exposes nothing on its own. The rest of the mnemonic never leaves your machine.
