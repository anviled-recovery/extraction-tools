# <img width="28" height="28" alt="6323b694c42eaaa373f81517_public(1)" src="https://github.com/user-attachments/assets/788dfec9-13c1-4bfc-989d-973ee4135feb" /> Daedalus extractor

Extracts a hash from a local Daedalus wallet database (`wallets/she.*.sqlite`). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90018` | `$cardano$<verifier>` | **Seedless**: the spending-password verifier itself — a PBKDF2 password hash, no key material inside |
| `36700` | `$cardano$2$16384$8$1$<salt>$<hash>` | **Seedless** (`--stock`, Byron era pre-2020): the scrypt spending-password check from `secret.key` / wallet backups — also just a verifier, no key material |

> Why mode `90018`: the community cardano module this is based on used the 07110 slot, too close to the official numbering range — we renumbered it.

## How Daedalus protects your wallet

Each Daedalus wallet lives in a SQLite database. Your spending password is stored as a verifier in the `private_key` table:

```
[1-byte salt length][16-byte salt][PBKDF2-HMAC-SHA512(password, salt, 20000 iterations, 64 bytes)]
```

The verifier is a plain password hash — the encrypted root private key stays in the database and is **not** extracted. The hash line is exactly the stored verifier field, so it is seedless by nature.

## What it does

- Finds Daedalus wallet databases automatically (`%APPDATA%\Daedalus*`, `~/Library/Application Support/Daedalus*`, `~/.local/share/Daedalus*` — mainnet, preview, preprod), one hash per wallet.
- Shows each wallet's own name from the database.
- Interactive menu: no command-line knowledge needed.
- Reads wallet databases **read-only** and never modifies them. Works fully offline and transmits nothing.
- Windows, macOS or Linux.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close Daedalus.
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

4. **Auto**: the extractor lists the detected wallet databases. **Manual**: a file-selection window opens — pick a `she.*.sqlite` database or its folder.
5. The hash line(s) are saved to `daedalus-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is labeled with its `[Mode]` (`90018`).
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Daedalus installations detected"** — Daedalus must have been used on this machine. If it lives in a custom location, run again and choose **Manual**.
- **"no private_key row"** — that database is a hardware-wallet/watch-only profile; it has no spending password to crack.
- **Byron-era wallets (pre-2020)** — run with `--stock`: the extractor scans for `secret.key` (and wallet backups) and emits the stock-hashcat 36700 scrypt check.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific wallet database or directory, skip the menu |
| `--all` | Extract from every detected wallet without prompting |
| `--output FILE` | Save the result to a custom file |
| `--stock` | Byron-era (pre-2020) mode: scan for `secret.key` files (and wallet backups) and emit stock-hashcat 36700 lines instead of the Shelley-era verifier |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
