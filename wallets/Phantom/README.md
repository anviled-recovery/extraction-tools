# <img width="37" height="28" alt="phantom_wallet_03cd41d63d(2)" src="https://github.com/user-attachments/assets/c9fae2c4-727c-4837-908b-b984c603faeb" /> Phantom extractor

Extracts the encrypted **master key** of a local Phantom wallet. Cracked with our custom hashcat modules:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90011` | `$phantom$4096$8$1$<salt>$<nonce>$<encrypted>` (base58) | **Seedless**: scrypt-era (2023+) master-key wrapper — the wrapper holds random KDF key material, not the seed |
| `90012` | `$phantom$<salt>$<nonce>$<encrypted>` (base64) | **Seedless**: pbkdf2-era (2022-2023) master-key wrapper — same, random key material only |
| `90013` | `$phantom$<salt>$<nonce>$<first 16 ct bytes>` (base64) | **Seedless**: legacy sollet-era (2021) direct vault — 16 bytes decrypt to the constant `{"seed":"` / `{"mnemonic":"` prefix, no tag and no seed material |

## How Phantom protects your wallet

In newer versions, Phantom uses a two-layer scheme:

1. Your **password** encrypts the **master key** (`phantom-labs.encryption.encryptionKey`).
2. The **master key** encrypts the wallet's secrets (seed phrases, private keys).

Only the first layer is bound to your password — so only the encrypted master key is needed for password recovery, and it is all this extractor reads. Vault items (`ed.`/`seed.` blobs) are bound to the master key, not to your password, and are never extracted.

**Legacy vaults (2021-2022)** used direct seed encryption instead. For those, the extractor emits **only the first 16 bytes of the encrypted vault** — enough to test password candidates, never enough to contain your seed phrase.

## What it does

- Works with **any Chromium-based browser** — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, and others — and with **Firefox**.
- Detects all vault eras and emits the matching hash notation:
  - **scrypt** (current): `$phantom$4096$8$1$<salt>$<nonce>$<encrypted>` (base58 fields)
  - **pbkdf2 master-key** (2022-2023): `$phantom$<salt>$<nonce>$<encrypted>` (base64 fields)
  - **pbkdf2 direct / legacy** (2021-2022): `$phantom$<salt>$<nonce>$<first 16 bytes of the encrypted vault>` (base64, truncated)
- Copies the vault folder to a temporary directory before reading — your browser data is never modified.
- Runs fully offline and transmits nothing.
- Supports Windows or macOS

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close all browsers (a running browser may lock its vault files).
2. Open a terminal in this directory and run:

   ```
   python extractor.py
   ```

3. Choose a mode with the up/down arrow keys and press Enter (**Auto** is recommended).
4. **Auto**: pick the browser, then the profile. **Manual**: a folder-selection window opens — pick the folder containing the LevelDB files (`...\Local Extension Settings\bfnaelmomeimhlpmgjnjophhpkkoljpa`).
5. The hash line(s) are saved to `phantom-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is also labeled with its `[Mode]` for the cracking cluster (scrypt: 90011, pbkdf2 master-key: 90012, legacy direct: 90013).
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Phantom installations detected"** — Phantom must have been installed and used in a browser profile on this machine. If it lives in a portable or unusual browser, run again and choose **Manual**.
- **"No master-key wrappers could be read"** — close every browser and run again. If it still fails, contact us for manual extraction guidance.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific vault folder, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
