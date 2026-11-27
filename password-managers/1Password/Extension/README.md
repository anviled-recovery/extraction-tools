# <img width="28" height="28" alt="1Password" src="https://avatars.githubusercontent.com/u/38230737?v=4" /> 1Password extension extractor

Extracts the master-password verifier from the **1Password 8 browser extension** (Chrome, Edge, Brave, Vivaldi, Opera, Yandex and other Chromium browsers): it reads the extension's IndexedDB in your browser profile, rebuilds the account keyset and emits one hash line per account. Cracked with the stock hashcat mode:

| Mode | Format | Meaning |
| --- | --- | --- |
| `31800` | `$mobilekeychain$<email>$<salt hex64>$<key hex64>$<iterations>$<iv hex>$<data hex>$<tag hex32>` | **Verifier**: 1Password 8 two-secret key derivation — PBKDF2-HMAC-SHA256 + AES-256-GCM against the account's wrapped symmetric key |

**Note on 1Password 8:** version 8 keeps the vault itself in the cloud, but the app and the browser extension cache the account's *keyset* locally — and the keyset's password-wrapped symmetric key is exactly what verifies your master password. That is what this extractor emits. Your stored logins, notes and cards stay encrypted regardless: the hash line only ever contains the *wrapped key*, never vault items.

For the 1Password 8 **desktop app**, `accounts.json`/`keysets.json` exports and legacy `.agilekeychain`/`.opvault` vaults, use the sibling **Desktop** extractor instead.

## How 1Password protects your vault

Your password alone is not enough — the extension combines it with your **Secret Key** (the `A3-…` string from your Emergency Kit) in what 1Password calls two-secret key derivation. Your password goes through **PBKDF2-HMAC-SHA256** (typically 650,000 iterations today), the Secret Key goes through **HKDF**, and the two halves are XORed into the key that unwraps the account's symmetric key, sealed with **AES-256-GCM**. The extractor reads the locally cached account record (email + Secret Key) and keyset, precomputes the Secret-Key half, and emits a single line. Cracking it still only tests the *password* — the Secret Key is already in the line, so it must be kept private just the same.

The hash line is safe to share with us: it can confirm a guessed password but reveals nothing about the vault contents.

## What it does

- Auto-detects the 1Password extension's IndexedDB inside Chromium browser profiles (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.). Emits one line per account, labeled `[Mode] 31800`.
- Interactive menu: no command-line knowledge needed. Reads everything **read-only** (locked browser files are copied to a temp folder first), works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists every browser profile where the 1Password extension's storage was found. **Manual**: a folder-selection window opens — pick the browser profile folder or the extension's `IndexedDB\chrome-extension_..._0.indexeddb.leveldb` folder (e.g. on a backup drive).
4. The hash line(s) are saved to `1password-extension-hash.txt` next to the script and labeled `[Mode] 31800`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No 1Password extension storage detected on this machine."** — the extension was not found in any browser profile. If the browser is portable or the profile is on another disk, run again and choose **Manual**. For the desktop app, use the **Desktop** extractor.
- **"no 1Password 8 extension storage found at …"** — the selected folder is not the extension's IndexedDB. Pick the browser profile folder or the `chrome-extension_..._0.indexeddb.leveldb` folder itself.
- **"no keyset encrypted by the account password (encryptedBy=mp) found"** — the storage was read, but the password-wrapped keyset is not in it (e.g. only device-key records). Contact us — we will guide you through a manual extraction.
- **"could not copy … — close the app/browser and run again"** — the browser has the storage locked. Quit it completely and run again.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific extension storage folder, skip the menu |
| `--all` | Extract from every detected profile without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the browser profile or the extension storage itself — only the hash line. The line carries the KDF parameters, salts and the encrypted symmetric key (a harmless sample that can verify a password but exposes nothing on its own). Your stored logins, secure notes and card details are never read into the line. The line also contains the Secret-Key half of the derivation — treat it as confidential and send it only to us.
