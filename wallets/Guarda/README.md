# <img width="28" height="28" alt="guarda_logo" src="https://avatars.githubusercontent.com/u/36878430?v=4" /> Guarda extractor

Extracts a hash from local Guarda storage and exported backups (`*-guarda-backup.txt`). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90017` | `$guarda$<salt>*<block>` | **Seedless**: 8-byte OpenSSL salt + only the FIRST 16 BYTES of the backup ciphertext (JSON prefix check) |


## How Guarda protects your backup

A Guarda backup is a single line of base64 over an OpenSSL `Salted__` container (CryptoJS): an 8-byte salt plus an **AES-256-CBC**-encrypted JSON. The AES key comes from a two-stage derivation hardcoded in Guarda's code: **PBKDF2-HMAC-SHA1** (1 iteration, fixed salt) whose hex output plus a fixed suffix becomes the passphrase for **OpenSSL EVP_BytesToKey (MD5)**.

The hash carries only the salt and the first ciphertext block. Our module verifies a candidate by decrypting that block and checking the backup JSON's shape (`{"mnemonic"…`, `{"uuid"…`, `{"last-update-time"…`, including the double-encoded variant of older backups). At most a few characters of the first JSON key are exposed after a successful crack — never the whole seed.

## What it does

- Finds Guarda storage automatically: the desktop app's IndexedDB (`%APPDATA%\Guarda`), the browser extension and the web wallet in every detected Chromium profile.
- Reads exported `*-guarda-backup.txt` files via **Manual** mode.
- Keeps exactly one hash per storage location: the current vault (older overwritten backups are skipped).
- Interactive menu: no command-line knowledge needed.
- Reads wallet files **read-only** and never modifies them. Works fully offline and transmits nothing.
- Windows, macOS or Linux.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Fully close Guarda (and the browser, for web/extension wallets — Chromium locks its databases while running).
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

4. **Auto**: the extractor scans the detected Guarda storage. **Manual**: a file-selection window opens — pick an exported `*-guarda-backup.txt` (Guarda → Settings → Backup → Download).
5. The hash line(s) are saved to `guarda-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is labeled with its `[Mode]` (`90017`).
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Guarda installations detected"** — the desktop app, extension or web wallet must have been used on this machine. If you only have the exported backup file, choose **Manual**.
- **"no Guarda backup blob found"** — that profile has no wallet stored in it (never created or already removed).
- **The browser was running** — close it completely and run the extractor again; a locked database can hide the vault.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific backup file or storage directory, skip the menu |
| `--all` | Extract from every detected storage without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet's storage files or the full backup — only the hash line. The hash is seedless by design: it contains the salt and a 16-byte verification fragment, no seed words and no private keys.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
