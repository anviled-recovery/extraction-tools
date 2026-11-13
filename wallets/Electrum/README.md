# Electrum extractor

Extracts a `$electrum$` hash from a local Electrum wallet. Compatible with **hashcat mode 16600**, our **custom mode 90014** (seedless, for fully-encrypted files) and **John the Ripper jumbo** (`--format=electrum`).

## How Electrum protects your wallet

Every version of Electrum (1.0 through 4.x) encrypts the wallet's secrets — the master private key (xprv), the old deterministic seed, and imported WIF keys — the same way:

- Your password is hashed twice with SHA-256 (`SHA256(SHA256(password))`).
- That 32-byte value is the key for AES-256-CBC with a fresh random 16-byte IV prepended to the ciphertext.

Since there are no iterations, password candidates are cheap to test: a small verification fragment is enough to check each one. Recovery of your actual keys happens only after the password is found.

**Newer Electrum (2.8+)** also offers whole-file encryption ("Encrypt wallet file"), which uses a different scheme (PBKDF2-HMAC-SHA512 → ECIES). For these files this extractor emits a `$electrum$6` hash for our custom hashcat mode **90014**: it contains only the ephemeral public key and the **first 32 bytes** of the ciphertext — those 32 bytes decrypt to the very beginning of the wallet's JSON (e.g. `{"seed_version": ...`), provably **before** the region where the (already double-encrypted) seed/keys are stored. Stock hashcat modes 21700/21800 need the whole/partial encrypted file itself, which is why we don't use them.

## What it does

- Covers every Electrum era: 1.x (pre-2.0), 2.x bip32 keystores, multisig/2FA, imported WIF keys, and 2.8+ fully-encrypted wallet files.
- Interactive menu: no command-line knowledge needed. Auto-detects the standard locations (`%APPDATA%\Electrum\wallets`, `~/.electrum/wallets`, portable installs, `ELECTRUMDIR`).
- Reads wallet files **read-only** and never modifies them.
- Works fully offline and transmits nothing.
- Extracts only a **32-byte verification fragment** (16-byte IV + one ciphertext block) for standard wallets — your seed phrase and private keys cannot be recovered from it.

## Requirements

- Windows or macOS
- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close Electrum.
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

4. **Auto**: the extractor lists every Electrum wallet found on this machine. Pick one, or choose **All wallets found**.
   **Manual**: a file-selection window opens — pick the wallet file (or a folder containing wallet files).

5. The hash line(s) are printed in the terminal and saved to `electrum-hash.txt` next to the script. Each hash is also labeled with its `[Mode]`:

   | Mode | Meaning |
   | --- | --- |
   | `16600` | Standard wallet (1.x / bip32 / imported) |
   | `90014` | Fully-encrypted wallet file (2.8+), seedless prefix (custom hashcat module) |
   | `21700` | Fully-encrypted wallet file (2.8+), legacy stock format, whole file (`--stock` only) |
   | `21800` | Fully-encrypted wallet file (2.8+), legacy stock format, first 1024 ct bytes (`--stock` only) |

6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Electrum wallets detected"** — Electrum must have been used on this machine. If it's a portable or unusual install, run again and choose **Manual**.
- **"wallet is not password-protected"** — nothing to crack; that wallet has no password.
- **"looks like a Bitcoin Core wallet.dat"** — that's a different format; use the Bitcoin-core extractor.
- **"encrypted to the wallet's public key (BIE2)"** — that file is encrypted to the wallet's public key, not to a password; there is nothing to crack.
- **"unrecognized format"** — contact us; we'll guide you through a manual extraction.
- **Multiple hashes found** — normal if the wallet has several encrypted secrets or appears in several locations; the extractor deduplicates. If unsure, send all of them.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific wallet file or directory, skip the menu |
| `--all` | Extract from every detected wallet without prompting |
| `--output FILE` | Save the result to a custom file |
| `--stock` | For fully-encrypted files emit the LEGACY stock-hashcat `$electrum$4`/`$electrum$5` (modes 21700/21800) instead of `$electrum$6`. **Warning:** these contain (large parts of) the encrypted wallet file itself — use only if you need stock hashcat/JtR compatibility and accept that |
| `--self-test` | Verify the output format |

## Security

**Never send the wallet file itself.** The wallet file contains your encrypted keys; the hash contains only a small verification fragment needed to test password candidates. The extracted fragment cannot be used to recover your seed phrase or private keys — for fully-encrypted files (`$electrum$6`) it does not contain *any* part of them, not even in encrypted form.
