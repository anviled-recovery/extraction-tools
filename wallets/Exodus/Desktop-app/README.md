# <img width="28" height="28" alt="Exodus_symbol(1)" src="https://github.com/user-attachments/assets/b30416ef-ad7a-4104-a4be-440b01dba585" />    Exodus extractor

Extracts an `EXODUS:...` hash from a local Exodus wallet (`.seco` files). Compatible with **hashcat mode 28200** (`Exodus Desktop Wallet (scrypt)`).

## How Exodus protects your wallet

- Your password goes through **scrypt** (N=16384, r=8, p=1) to derive a wrapping key.
- That key unwraps an **AES-256-GCM "blob key"**, which in turn decrypts the actual seed blob.

The extractor emits only the **wrapped blob key + its GCM tag** (+ salt/params): the encrypted seed blob itself is NOT part of the hash and never leaves your machine. Even after the password is found, the hash alone cannot reconstruct your seed — the wallet file stays with you.

## What it does

- Finds `seed.seco` automatically — both the live wallet (`%APPDATA%\Exodus\exodus.wallet`, `~/Library/Application Support/Exodus/exodus.wallet`, `~/.config/Exodus/exodus.wallet`) **and every backup snapshot** under `<Exodus root>/backups/wallet/<timestamp>/exodus.wallet/`. Backups are valuable: they are encrypted with the password that was set at backup time, so an older password you still half-remember can be the way in.
- Only `seed.seco` is extracted — it is the file that always holds the seed. `storage.seco` (app storage) and `twofactor*.seco` (2FA secret) hold no seed and are ignored by design.
- Validates the container's **SHA-256 checksum** before extracting — corrupted files are rejected with a clear note.
- Interactive menu: no command-line knowledge needed.
- Reads wallet files **read-only** and never modifies them. Works fully offline and transmits nothing.

## Requirements

- Windows or macOS
- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close Exodus.
2. Open a terminal in this directory and run:

   ```
   python extractor.py
   ```

3. Choose a mode with the up/down arrow keys and press Enter:

   ```
   Select mode: (up/down, Enter)
   > Auto (recommended)
     Manual
   ```

4. **Auto**: the extractor lists every `.seco` file found on this machine. Pick one, or choose **All .seco files found**.
   **Manual**: a file-selection window opens — pick the `.seco` file (or a folder containing it).

5. The hash line(s) are printed in the terminal and saved to `exodus-hash.txt` next to the script. Each hash is labeled with its `[Mode]`:

   | Mode | Meaning |
   | --- | --- |
   | `28200` | Exodus wallet (scrypt), hashcat's stock mode |

6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../../inquiries/wallet-recovery.md) template. If several hashes were extracted, send all of them — they all test the same password.

## Troubleshooting

- **"No Exodus wallets detected"** — Exodus must have been used on this machine. If it's a portable or unusual install, run again and choose **Manual**.
- **"file is not encrypted — nothing to crack"** — that wallet has its passphrase stored on disk (`passphrase.json` next to `seed.seco`, auto-unlock), so there is no password to recover. You can simply open Exodus.
- **"file corrupted — checksum validation failed"** — the `.seco` file is damaged (partial copy, disk issue). If you have a backup of the file, try it; otherwise contact us.
- **"not a .seco file (bad magic)" / "unsupported container type"** — that file is not an Exodus secure container; make sure you picked `seed.seco` or `storage.seco` from the `exodus.wallet` folder.
- **"backup file(s) skipped — whole-file-encrypted copies"** — backups written by older Exodus versions (roughly before mid-2026) are encrypted as a whole with the wallet's own key, so they are not crackable containers on their own; the extractor uses only the readable SECO containers (the live wallet and recent backups).
- **"unsupported cipher"** — a newer/older Exodus container layout than `seco-v0-scrypt-aes` — contact us; we'll guide you through a manual extraction.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific .seco file or directory, skip the menu |
| `--all` | Extract from every detected .seco file without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

**Never send the .seco file itself.** The file contains your encrypted seed; the hash contains only the wrapped key-encryption-key needed to test password candidates. The extracted hash cannot be used to recover your seed phrase or private keys — with or without the password.
