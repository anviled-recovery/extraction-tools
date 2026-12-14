# <img width="28" height="28" alt="bitget_wallet_logo" src="https://avatars.githubusercontent.com/u/117051857?v=4" /> Bitget Wallet extractor

Extracts a hash from the Bitget Wallet browser extension (ex-BitKeep). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90041` | `$bitget$3$<salt>$<iv>$<first 32 ct bytes>` | **Seedless**, era 3 (current): PBKDF2-SHA256 900000 + AES-256-CBC — only the KDF parameters and a 32-byte ciphertext sample |
| `90041` | `$bitget$2$<iv>$<first 32 ct bytes>` | Era 2 (legacy KDF): fixed global salt, 100000 iterations |
| `90041` | `$bitget$1$<salt>$<first 32 ct bytes>` | Era 1 (BitKeep original): OpenSSL `Salted__`, EVP-MD5 |

## How Bitget Wallet protects your seed

Secrets live in chrome.storage: `app` (the `crypto` KDF metadata) and `accounts` (`accounts[].token`). Three eras, all understood by the current extension:

| Era | Container | Key derivation |
| --- | --- | --- |
| 3 (current) | `v2:b64(iv):b64(ct)` | **PBKDF2-HMAC-SHA256**, per-install 32-byte `kdfSalt`, 900000 iterations |
| 2 (legacy) | `v2:b64(iv):b64(ct)` | PBKDF2-HMAC-SHA256, fixed global salt, 100000 iterations |
| 1 (BitKeep) | OpenSSL `Salted__` base64 | `md5hex(password + const + extensionId)` + **EVP_BytesToKey(MD5, 1)** |

The cipher is AES-256-CBC everywhere; the plaintext is a mnemonic, a hex private key or wallet JSON — that shape is the witness; no secret in the hash line. Only `tokenType: 1` (password-protected) accounts are emitted.

## What it does

- Finds Bitget storage automatically (`jiidiaalihmmhddjgbnbgdfflelocpak`) — scans profile `Local Extension Settings` LevelDBs; works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.).
- Reads the `app` and `accounts` records and emits one hash per password-protected token, labeled `[Mode] 90041` with its era in the `[Hash]` prefix (`$bitget$1$` / `$2$` / `$3$`).
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (copies the LevelDB folder first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the extension storage directory (`Local Extension Settings\jiidiaalihmmhddjgbnbgdfflelocpak`).
4. The hash line(s) are saved to `bitget-hash.txt` next to the script and labeled with their `[Mode]` (`90041`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Bitget Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no Bitget vault tokens found"** — the profile has no password-protected accounts (the wallet was never set up, or all accounts are no-password / watch-only).
- **"no app record found (kdf metadata missing)"** — the `app` record is absent; current-era tokens then fall back to the legacy-KDF era automatically.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The hash is the KDF parameters, the IV and **32 bytes of ciphertext**: a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
