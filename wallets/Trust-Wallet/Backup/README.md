# <img width="28" height="28" alt="trustwallet_logo" src="https://avatars.githubusercontent.com/u/32179889?v=4" /> Trust Wallet encrypted cloud backup extractor

Extracts a hash from the Trust Wallet mobile **Encrypted Cloud Backup** file — a wallet-core StoredKey `.json` whose payload is the BIP39 mnemonic. Cracked with stock hashcat:

| Mode | Format | Meaning |
| --- | --- | --- |
| `15710` | `$ethereum$s*<n>*<r>*<p>*<salt>*<ciphertext>*<mac>` | Current backups: 32-byte scrypt salt |
| `15700` | same grammar, **empty** salt field | Legacy era: the salt is empty/missing (upstream accepts 0-32-byte salts in the same grammar) |

## How the cloud backup protects your wallet

The backup is a standard **Web3 Secret Storage v3** envelope. **scrypt** (your backup password, salted) derives 32 bytes; the first half keys **AES-128-CTR**, which encrypts the mnemonic text; the second half plus the ciphertext goes into a **keccak-256 MAC** that hashcat recomputes to test each password candidate.

scrypt parameters are always read from the file — wallet-core presets seen in the wild are `4096/8/6` (minimal), `16384/8/4` (default) and `262144/8/1` (standard). The IV is not part of the hash: it is only needed to decrypt *after* the crack, and the MAC check does not use it.

The extractor also recognizes and reports the variants it does **not** handle: `kdf: "pbkdf2"` (the Ethereum presale/PBKDF2 flow — a different recovery path) and files with an `encodedCrypto` second payload.

## Getting the backup file

Trust Wallet writes the backup to hidden cloud storage, and getting the `.json` onto a computer is admittedly fiddly:

- **Android (Google Drive)**: the file lives in the hidden *app data folder*. Open [drive.google.com](https://drive.google.com) → gear icon → **Settings** → **Manage Apps** → **Trust Wallet** to confirm it is there. The most reliable way to get a usable copy is from the phone itself: Trust Wallet → **Settings** → **Wallets** → the wallet's info button → the backup/recovery export flow, then save or send the `.json` to your computer.
- **iOS (iCloud)**: the backup sits in Trust Wallet's iCloud container. Export it during the in-app restore/backup flow and save the `.json` to your computer.

## What it does

- Asks for the backup `.json` file directly (a file-selection window opens on launch) and validates it as a Trust Wallet StoredKey backup.
- One hash per backup file, labeled `[Mode] 15710` (32-byte salt) or `[Mode] 15700` (legacy empty salt).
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
4. The hash line(s) are saved to `trust-wallet-backup-hash.txt` next to the script and labeled with their `[Mode]` (`15710` or `15700`). Backup hashes are long: they print only when they fit in up to three lines — otherwise copy them from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"error: no Trust Wallet backup found at …"** — the picked file is not a StoredKey cloud backup (or the JSON is damaged). Make sure you exported the **encrypted** backup from the app, not something else.
- **"kdf is pbkdf2"** — this is the Ethereum presale/PBKDF2 flow, a different recovery path; contact us.
- **"encodedCrypto"** — a StoredKey variant this extractor does not support; contact us.
- **"StoredKey type is …, not mnemonic"** — the file is a wallet-core key store, but not the encrypted cloud backup of a mnemonic.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific backup file or directory, skip the picker |
| `--all` | Pick a folder and extract from every backup in it |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format (builds and cracks a synthetic backup end-to-end) |

## Security

Be aware of what this hash carries: the ciphertext field **is the full encrypted mnemonic** — the keccak MAC is computed over the whole ciphertext, so it cannot be truncated to a harmless sample. This is the same class as stock hashcat mode 15700 (an encrypted secret inside the hash) and is the accepted, documented exception for this wallet.

Send **only the hash line**, never the `.json` file itself. After a successful crack the mnemonic — every account derived from it, on every chain — is exposed; treat the hash line with the same care as the backup file.
