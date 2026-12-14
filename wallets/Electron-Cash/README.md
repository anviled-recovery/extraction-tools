# <img width="28" height="28" alt="electron_cash_logo" src="https://avatars.githubusercontent.com/u/43519373?v=4" /> Electron Cash extractor

Extracts a `$electrum$` hash from a local Electron Cash wallet. Cracked with our custom hashcat module, the stock modes and John the Ripper jumbo (`--format=electrum`):

| Mode | Format | Meaning |
| --- | --- | --- |
| `16600` | `$electrum$1*…` / `$electrum$2*…` | Standard keystores (old seed / bip32 xprv / imported WIF) — stock hashcat mode |
| `90014` | `$electrum$6*<ephemeral pubkey>*<first 32 ct bytes>` | **Seedless**: fully-encrypted wallet file — 32 bytes decrypt to the start of the wallet JSON, before any key material (custom module) |
| `21700` | `$electrum$4*<whole encrypted file>` | Fully-encrypted file, legacy stock format (`--stock` only) |
| `21800` | `$electrum$5*<first 1024 ct bytes>` | Fully-encrypted file, legacy stock format (`--stock` only) |

Electron Cash is the Bitcoin Cash fork of Electrum — the wallet crypto is identical, so the same modes apply.

## How Electron Cash protects your wallet

Every version encrypts the wallet's secrets — the master private key (xprv), the old deterministic seed, and imported WIF keys — the same way:

- Your password is hashed twice with SHA-256 (`SHA256(SHA256(password))`).
- That 32-byte value is the key for AES-256-CBC with a fresh random 16-byte IV prepended to the ciphertext.

Since there are no iterations, password candidates are cheap to test: a small verification fragment is enough to check each one. Recovery of your actual keys happens only after the password is found.

**Whole-file encryption** ("Encrypt wallet file") uses a different scheme (PBKDF2-HMAC-SHA512 → ECIES). For these files this extractor emits a `$electrum$6` hash for our custom hashcat mode **90014**: it contains only the ephemeral public key and the **first 32 bytes** of the ciphertext — those 32 bytes decrypt to the very beginning of the wallet's JSON (e.g. `{"seed_version": ...`), provably **before** the region where the (already double-encrypted) seed/keys are stored. Stock hashcat modes 21700/21800 need the whole/partial encrypted file itself, which is why we don't use them.

## What it does

- Covers every layout: old/bip32 keystores, multisig, imported WIF keys, and fully-encrypted wallet files (BIE1).
- Interactive menu: no command-line knowledge needed. Auto-detects the standard locations (`%APPDATA%\Electron-Cash\wallets`, `~/.electron-cash/wallets`, portable installs, `ELECTRONCASHDIR`).
- Reads wallet files **read-only** and never modifies them.
- Works fully offline and transmits nothing.
- Extracts only a **32-byte verification fragment** (16-byte IV + one ciphertext block) for standard wallets — your seed phrase and private keys cannot be recovered from it.

## Requirements

- Windows or macOS
- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close Electron Cash.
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

4. **Auto**: the extractor lists every Electron Cash wallet found on this machine. Pick one, or choose **All wallets found**.
   **Manual**: a file-selection window opens — pick the wallet file (or a folder containing wallet files).

5. The hash line(s) are saved to `electron-cash-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is also labeled with its `[Mode]`:

   The `[Mode]` label on each line matches the table above.

6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Electron Cash wallets detected"** — Electron Cash must have been used on this machine. If it's a portable or unusual install, run again and choose **Manual**.
- **"encrypted to the wallet's public key (BIE2)"** — that file is encrypted to the wallet's public key, not to a password; there is nothing to crack.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific wallet file or directory, skip the menu |
| `--all` | Extract from every detected wallet without prompting |
| `--output FILE` | Save the result to a custom file |
| `--stock` | For fully-encrypted files emit the LEGACY stock-hashcat `$electrum$4`/`$electrum$5` (modes 21700/21800) instead of `$electrum$6`. **Warning:** these contain (large parts of) the encrypted wallet file itself — use only if you need stock hashcat/JtR compatibility and accept that |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
