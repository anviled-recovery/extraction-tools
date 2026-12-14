# <img width="28" height="28" alt="ravencoin logo" src="https://raw.githubusercontent.com/RavenProject/Ravencoin/master/src/qt/res/icons/raven.png" /> Ravencoin Core extractor

Extracts a `$bitcoin$` hash from a local Ravencoin Core `wallet.dat`. Cracked with the stock hashcat mode:

| Mode | Format | Meaning |
| --- | --- | --- |
| `11300` | `$bitcoin$96$<48-byte wrapped master key>$16$<8-byte salt>$<iterations>$0$$0$` | **Seedless**: only the wrapped master key + salt + iteration count — no private keys |

## How Ravencoin Core protects your wallet

- Your password goes through an SHA-512-based derivation (`nDeriveIterations` rounds) to produce an AES-256-CBC key.
- That key unwraps the wallet's **master key**, which in turn decrypts the individual private keys.

The extractor emits only the **wrapped master key (48 bytes) + its 8-byte salt + iteration count**. Your private keys are never part of the hash — even after the password is found, the hash alone cannot move funds; the wallet file stays with you.

## What it does

- Covers both storage generations: classic **Berkeley DB** `wallet.dat` and **SQLite descriptor wallets**.
- Finds wallets automatically: `%APPDATA%\Ravencoin` (incl. `wallets\<name>\` and testnet/signet/regtest), `~/Library/Application Support/Ravencoin`.
- Every master key found (key rotation produces several) becomes its own hash.
- Interactive menu: no command-line knowledge needed.
- Reads wallet files **read-only** and never modifies them. Works fully offline and transmits nothing.

## Requirements

- Windows or macOS
- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close Ravencoin Core.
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

4. **Auto**: the extractor lists every `wallet.dat` found on this machine. Pick one, or choose **All wallets found**.
   **Manual**: a file-selection window opens — pick the `wallet.dat` file (or a folder containing one).

5. The hash line(s) are saved to `ravencoin-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is labeled with its `[Mode]`.
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Ravencoin Core wallets detected"** — Ravencoin Core must have been used on this machine. If it's a portable or unusual install, run again and choose **Manual**.
- **"wallet is not encrypted"** — that wallet has no password; nothing to crack.
- **"uses derivation method N"** — a non-SHA-512 derivation (e.g. scrypt) that hashcat 11300 does not handle — contact us; we'll guide you through a manual extraction.
- **"not a Berkeley DB file" / "cannot parse"** — the file is not a recognized wallet database or is damaged; contact us.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific wallet file or directory, skip the menu |
| `--all` | Extract from every detected wallet without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

**Never send the wallet file itself.** The wallet file contains your encrypted keys; the hash contains only the wrapped master key needed to test password candidates. The extracted hash cannot be used to recover your private keys — with or without the password.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
