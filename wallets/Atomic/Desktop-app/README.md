# Atomic Wallet extractor

Extracts a hash from a local Atomic Wallet (`%APPDATA%\atomic\Local Storage\leveldb`). Two output formats:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90015` | `$atomicx$<salt>$<prefix>` (default) | **Seedless**: salt + only the FIRST 32 BYTES of the mnemonic's ciphertext (custom hashcat module) |
| `2300` | `$openssl$...` (`--stock`) | Official hashcat format (v8.0+): salt + first 256 + last 32 bytes of the ciphertext |

## How Atomic Wallet protects your seed

The mnemonic and asset keys are encrypted with **AES-256-CBC** using an **EVP_BytesToKey (MD5)** key derived from your password (OpenSSL `Salted__` format: 8-byte salt + ciphertext).

- **Default `$atomicx$`**: the hash contains only the salt and a 32-byte prefix. Our hashcat module derives the key and checks that the decrypted prefix is all lowercase words (mnemonic shape). After the password is found, at most 2-3 words of the phrase are exposed — never the whole seed.
- **`--stock $openssl$`**: the official v8.0 format — carries most of the encrypted mnemonic, needed if you crack with a stock hashcat 8.0+.

## What it does

- Finds Atomic Wallet storage automatically (`%APPDATA%\atomic`, `~/Library/Application Support/atomic`).
- Interactive menu: no command-line knowledge needed.
- Reads wallet files **read-only** and never modifies them. Works fully offline and transmits nothing.

## Requirements

- Windows or macOS
- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close Atomic Wallet.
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

4. **Auto**: the extractor scans the detected Atomic Wallet storage. **Manual**: a folder-selection window opens — pick the storage folder.

5. The hash line(s) are printed in the terminal and saved to `atomic-hash.txt` next to the script. Each hash is labeled with its `[Mode]` (`90015` or `2300`).

6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Atomic Wallet installations detected"** — Atomic Wallet must have been used on this machine. If it's a portable or unusual install, run again and choose **Manual**.
- **"no password-protected mnemonic found"** — that wallet has no password; nothing to crack.
- **Only some hashes crack with 90015** — normal: the wallet stores both the mnemonic (lowercase words) and per-asset private keys (JSON). Mode 90015 only tests mnemonic-shaped containers; `--stock` (2300) cracks the rest.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected wallet without prompting |
| `--stock` | Emit the official `$openssl$` (mode 2300) format |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

**Never send the wallet's storage folder or LevelDB files.** They contain your encrypted seed and keys; the default hash contains only the salt and a 32-byte verification prefix needed to test password candidates. The extracted prefix cannot be used to recover your seed phrase — and even after the password is found, it exposes at most 2-3 words of it.
