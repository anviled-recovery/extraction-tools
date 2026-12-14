# <img width="28" height="28" alt="sparrowwallet" src="https://avatars.githubusercontent.com/u/64004273?v=4" /> Sparrow extractor

Extracts a hash from Sparrow Wallet database files (Bitcoin). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90060` | `$sparrow$<argon2 salt>$<h2 salt>$<128 bytes of sector-0 ciphertext>` | **Seedless**: decrypted sector prefix must parse as the MVStore store-header layout (`H:2,block:<hex>,blockSize:1000,chunk:<hex>,clean:<hex>,created:<hex>,format:2,version:<hex>`) — pure bookkeeping metadata |

## How Sparrow protects your wallet

Sparrow stores wallets as encrypted database files (`<name>.mv.db`) — one file per wallet, plus timestamped copies under `backup/`. The wallet password goes through **argon2id** (256 MiB memory, 10 iterations, 4 lanes) to derive a secp256k1 key whose **public** key becomes the database password, then **PBKDF2-HMAC-SHA256** and **AES-128 XTS** encrypt the file sector by sector.

The database always starts with the same bookkeeping header (page layout, chunk ids, a creation timestamp), so a small slice of the first sector verifies a password without holding any wallet content: the hash line carries only the two salts and 128 bytes of ciphertext from that first sector — no seeds, no keys, no transaction data. Even after a successful crack the line reveals nothing beyond "the password is correct".

Wallets created before Sparrow 1.4.2 (April 2021) used a different, JSON-based scheme; those files are detected and reported but not extracted.

## What it does

- Finds Sparrow wallet files automatically (`%APPDATA%\Sparrow\wallets\` on Windows, `~/.sparrow/wallets/` or `~/.local/share/Sparrow/wallets/` on macOS/Linux), including the `backup/` subfolder and non-mainnet wallets (`testnet/`, `signet/`, `regtest/`).
- Emits one hash line per wallet file, labeled `[Mode] 90060`. Identical lines (byte-copies in `backup/`) are collapsed; older backups from before a password change produce their own line.
- Interactive menu: no command-line knowledge needed. Reads files **read-only**, works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists the detected wallet files. **Manual**: a file-selection window opens — pick the `.mv.db` wallet file (or its folder).
4. The hash line(s) are saved to `sparrow-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Sparrow installations detected"** — Sparrow must have been used on this machine. Portable or relocated data directories are not auto-detected — run again and choose **Manual**.
- **"wallet is not password-protected"** — this wallet file was saved without a password; there is nothing to crack.
- **"legacy JSON-era wallet (Sparrow before 1.4.2)"** — the file uses the old pre-database encryption scheme. Contact us — we will guide you through a manual extraction.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific wallet file or directory, skip the menu |
| `--all` | Extract from every detected wallet file without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet database itself — only the hash line. The line carries the two KDF salts and 128 bytes of ciphertext covering database bookkeeping fields — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
