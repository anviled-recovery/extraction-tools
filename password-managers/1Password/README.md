# <img width="28" height="28" alt="1Password" src="https://avatars.githubusercontent.com/u/38230737?v=4" /> 1Password extractor

Extracts password-verifier hashes from local 1Password data: legacy local vaults (`.agilekeychain` and `.opvault` folders) and **1Password 8** account data (the desktop app's local storage, the browser extension's storage, or an `accounts.json`/`keysets.json` export). Cracked with stock hashcat modes:

| Mode | Format | Meaning |
| --- | --- | --- |
| `6600` | `<iterations>:<salt hex16>:<cipher hex2080>` | **Verifier**: PBKDF2-HMAC-SHA1 + AES-CBC padding check against the AgileKeychain master key |
| `8200` | `<hmac hex64>:<salt hex32>:<iterations>:<data hex>` | **Verifier**: PBKDF2-HMAC-SHA512 + HMAC-SHA256 over the OPVault master key blob |
| `31800` | `$mobilekeychain$<email>$<salt hex64>$<key hex64>$<iterations>$<iv hex>$<data hex>$<tag hex32>` | **Verifier**: 1Password 8 two-secret key derivation — PBKDF2-HMAC-SHA256 + AES-256-GCM against the account's wrapped symmetric key |

**Note on 1Password 8:** version 8 keeps the vault itself in the cloud, but the app and the browser extension cache the account's *keyset* locally — and the keyset's password-wrapped symmetric key is exactly what verifies your master password. That is what this extractor emits. Your stored logins, notes and cards stay encrypted regardless: the hash line only ever contains the *wrapped key*, never vault items.

## How 1Password protects your vault

Every vault item is encrypted under random keys, and those keys are what your account password protects. Three generations exist on disk:

- **AgileKeychain** (1Password 1–6, up to ~2015): the folder `data/default/encryptionKeys.js` lists the master key wrapped with a key derived from your password via **PBKDF2-HMAC-SHA1** (the iteration count is stored in the file) and **AES-128-CBC** in OpenSSL's `Salted__` framing. The emitted hash is the iteration count, the 8-byte salt and the wrapped key itself — enough to test a password by its padding, but it contains no vault items.
- **OPVault** (1Password 5–7 local vaults, ~2015–2023): `default/profile.js` holds a 16-byte salt, the iteration count (**PBKDF2-HMAC-SHA512**), and the master key as an `opdata01` blob (AES-256-CBC + an appended **HMAC-SHA256**). The HMAC verifies the password on its own, so the hash line carries the salt, the parameters and that one wrapped-key blob — again, never your stored logins or notes.
- **1Password 8** (1password.com accounts): your password alone is not enough — the app combines it with your **Secret Key** (the `A3-…` string from your Emergency Kit) in what 1Password calls two-secret key derivation. Your password goes through **PBKDF2-HMAC-SHA256** (typically 650,000 iterations today), the Secret Key goes through **HKDF**, and the two halves are XORed into the key that unwraps the account's symmetric key, sealed with **AES-256-GCM**. The extractor reads the locally cached account record (email + Secret Key) and keyset, precomputes the Secret-Key half, and emits a single line. Cracking it still only tests the *password* — the Secret Key is already in the line, so it must be kept private just the same.

All hash lines are safe to share with us: they can confirm a guessed password but reveal nothing about the vault contents.

## What it does

- **1Password 8**: auto-detects the desktop app's data folders (Windows, macOS, Linux), the 1Password browser extension's storage in Chromium profiles (Chrome, Edge, Brave, Vivaldi, Opera, Yandex), and `accounts.json`/`keysets.json` export folders. Emits one line per account, labeled `[Mode] 31800`.
- **Legacy vaults**: scans your home folder, Documents, Desktop, Dropbox, OneDrive, iCloud and the old 1Password app folders for directories ending in `.agilekeychain` / `.opvault`, plus vault paths remembered in 1Password settings files. Emits one line per master key, labeled `[Mode] 6600` or `[Mode] 8200`.
- Interactive menu: no command-line knowledge needed. Reads everything **read-only** (locked browser/app files are copied to a temp folder first), works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists everything it found (legacy vaults, 1Password 8 app/extension storage). **Manual**: a folder-selection window opens — pick a `.agilekeychain` / `.opvault` folder, the 1Password 8 app data folder, the browser extension's storage folder, or a folder with `accounts.json` + `keysets.json` (e.g. on a backup drive).
4. The hash line(s) are saved to `1password-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No 1Password vaults or 1Password 8 storage detected on this machine."** — no legacy vault and no 1Password 8 data was found in the usual places. If you have an old vault, an export, or a browser profile on another disk or backup, run again and choose **Manual**.
- **"no 1Password vault or 1Password 8 storage found at …"** — the selected folder is neither a legacy vault nor 1Password 8 storage. Pick the folder whose name ends in `.agilekeychain`/`.opvault`, the app's data folder, or an export folder holding `accounts.json` + `keysets.json`.
- **"no keyset encrypted by the account password (encryptedBy=mp) found"** — the storage was read, but the password-wrapped keyset is not in it (e.g. only device-key records). Contact us — we will guide you through a manual extraction.
- **"could not copy … — close the app/browser and run again"** — 1Password or the browser has the storage locked. Quit it completely and run again.
- **"the master key does not start with opdata01"** / **"unexpected blob"** — the vault file is damaged or from an unknown generation. Contact us — we will guide you through a manual extraction.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific vault folder, 1Password 8 storage folder or export, skip the menu |
| `--all` | Extract from every detected store without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the vault or the 1Password storage itself — only the hash line. The line carries KDF parameters, salts and the encrypted master/symmetric key (a harmless sample that can verify a password but exposes nothing on its own). Your stored logins, secure notes and card details are never read into the line. For 1Password 8 the line also contains the Secret-Key half of the derivation — treat the line as confidential and send it only to us.
