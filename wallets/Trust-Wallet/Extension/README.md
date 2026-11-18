# <img width="28" height="28" alt="trust_wallet_logo" src="https://avatars.githubusercontent.com/u/32179889?v=4" /> Trust Wallet extension extractor

Extracts a hash from the Trust Wallet browser extension (Chromium extension id `egjidjbpglichdcondbcbdnbeeppgdph`). Cracked with hashcat mode:

| Mode | Format | Meaning |
| --- | --- | --- |
| `26605` | `$trust$<salt1>$<salt2>$<iv>$<data>` | **Seedless**: the plaintext is vault *metadata* (`{"vaultId":...}`), verified by the GCM tag — the mnemonic is NOT in this hash; it lives in a separate scrypt keystore this extractor does not touch |

## How Trust Wallet protects your wallet

The extension keeps an encrypted metadata vault in `chrome.storage.local` (a LevelDB under `Local Extension Settings`), one vault per browser profile. Two records make a hash:

- `trust:pbkdf2` → `{"salt":"0x<64 hex>"}` — the first-stage salt (`salt1`).
- `trust:vault` → `{"data":"<b64>","iv":"<b64>","salt":"<b64>"}` — the GCM blob (`ciphertext || 16-byte tag`), nonce and second-stage salt (`salt2`).

The key chain is a two-stage PBKDF2: **PBKDF2-HMAC-SHA512** (your password, `salt1`, 20000 iterations) stretches to a 512-byte digest; its hex form prefixed with `0x` becomes the password of **PBKDF2-HMAC-SHA256** (`salt2`, 10000 iterations), which yields the 32-byte **AES-256-GCM** key. Verification is baked into the format: a wrong password fails the GCM tag, a right one opens the vault-metadata JSON.

The hash is seedless by nature: this vault holds only metadata (`{"vaultId": ...}`), never seed material. The mnemonic itself lives in a separate scrypt keystore, which this extractor does not touch.

## What it does

- Finds the Trust Wallet extension storage automatically in Chrome, Edge, Brave and other Chromium browsers, one hash per browser profile:
  - Chrome: `%LOCALAPPDATA%\Google\Chrome\User Data\<Default|Profile N>\Local Extension Settings\egjidjbpglichdcondbcbdnbeeppgdph\`
  - Edge: `%LOCALAPPDATA%\Microsoft\Edge\User Data\<...>\Local Extension Settings\egjidjbpglichdcondbcbdnbeeppgdph\`
  - Brave: `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\<...>\Local Extension Settings\egjidjbpglichdcondbcbdnbeeppgdph\`
  - Linux: `~/.config/google-chrome/<profile>/Local Extension Settings/<id>/` (same layout for Brave and Chromium variants)
  - macOS: `~/Library/Application Support/Google/Chrome/<profile>/Local Extension Settings/<id>/`
- Copies the LevelDB to a temporary folder before reading, so a locked database never breaks the scan. The original files are only read, never modified. Works fully offline and transmits nothing.
- Interactive menu: no command-line knowledge needed.
- Windows, macOS or Linux.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close the browser (Chrome, Edge, Brave — whichever hosts the extension). A running browser locks the LevelDB files.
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

4. **Auto**: the extractor lists the detected browser/profile storages. **Manual**: a folder-selection window opens — pick the `egjidjbpglichdcondbcbdnbeeppgdph` folder (or any copy of it).
5. The hash line(s) are saved to `trust-wallet-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is labeled with its `[Mode]` (`26605`).
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Trust Wallet installations detected"** — the Trust Wallet extension must have been used on this machine. If it lives in a portable or unusual browser, run again and choose **Manual**.
- **"no Trust Wallet records found"** — the scanned folder holds no `trust:pbkdf2`/`trust:vault` records: the wallet may be empty or never set up, or you picked the wrong folder. If the vault format changed in a newer extension version, contact us — we will guide you through a manual extraction.
- **"could not copy … close the browser and run again"** — the browser is still running and locking the LevelDB. Close it completely (check the system tray) and run the extractor again.
- **"trust:vault found but the trust:pbkdf2 salt record is missing"** — the storage was copied incompletely (e.g. the `.log` file was left behind). Copy the whole `egjidjbpglichdcondbcbdnbeeppgdph` folder, not single files.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific extension storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the LevelDB folder or the `trust:vault` record itself — only the hash line. The hash is the metadata vault: after a successful crack only the vault ID and account metadata are exposed, never the mnemonic.
