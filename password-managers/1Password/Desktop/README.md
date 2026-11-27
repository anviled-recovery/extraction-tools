# <img width="1024" height="1024" alt="1Password_icon(1)" src="https://github.com/user-attachments/assets/0cac6c3c-2ff6-4631-92e5-40aaeb506e19" /> 1Password Desktop extractor

Extracts password-verifier hashes from local 1Password data on this computer: the **1Password 8 desktop app**'s local database (`1password.sqlite`, mode 31800), plus legacy local vaults (`.agilekeychain` → mode 6600 and `.opvault` → mode 8200 folders, e.g. old backups). Cracked with stock hashcat modes:

| Mode | Format | Meaning |
| --- | --- | --- |
| `6600` | `<iterations>:<salt hex16>:<cipher hex2080>` | **Verifier**: PBKDF2-HMAC-SHA1 + AES-CBC padding check against the AgileKeychain master key |
| `8200` | `<hmac hex64>:<salt hex32>:<iterations>:<data hex>` | **Verifier**: PBKDF2-HMAC-SHA512 + HMAC-SHA256 over the OPVault master key blob |
| `31800` | `$mobilekeychain$<email>$<salt hex64>$<key hex64>$<iterations>$<iv hex>$<data hex>$<tag hex32>` | **Verifier**: 1Password 8 two-secret key derivation — PBKDF2-HMAC-SHA256 + AES-256-GCM against the account's wrapped symmetric key |

**Note on 1Password 8:** version 8 keeps the vault itself in the cloud, but the desktop app caches the account record and the account's *keyset* locally, in a SQLite database (`1password.sqlite`) — and the keyset's password-wrapped symmetric key is exactly what verifies your master password. That is what this extractor emits. Your stored logins, notes and cards stay encrypted regardless: the hash line only ever contains the *wrapped key*, never vault items.

For 1Password **in the browser** (the extension's storage in a browser profile), use the sibling **Extension** extractor instead.

## How 1Password protects your vault

Every vault item is encrypted under random keys, and those keys are what your account password protects. Three generations exist on disk:

- **AgileKeychain** (1Password 1–6, up to ~2015): the folder `data/default/encryptionKeys.js` lists the master key wrapped with a key derived from your password via **PBKDF2-HMAC-SHA1** (the iteration count is stored in the file) and **AES-128-CBC** in OpenSSL's `Salted__` framing. The emitted hash is the iteration count, the 8-byte salt and the wrapped key itself — enough to test a password by its padding, but it contains no vault items.
- **OPVault** (1Password 5–7 local vaults, ~2015–2023): `default/profile.js` holds a 16-byte salt, the iteration count (**PBKDF2-HMAC-SHA512**), and the master key as an `opdata01` blob (AES-256-CBC + an appended **HMAC-SHA256**). The HMAC verifies the password on its own, so the hash line carries the salt, the parameters and that one wrapped-key blob — again, never your stored logins or notes.
- **1Password 8** (1password.com accounts): your password alone is not enough — the app combines it with your **Secret Key** (the `A3-…` string from your Emergency Kit) in what 1Password calls two-secret key derivation. Your password goes through **PBKDF2-HMAC-SHA256** (typically 650,000 iterations today), the Secret Key goes through **HKDF**, and the two halves are XORed into the key that unwraps the account's symmetric key, sealed with **AES-256-GCM**. The extractor reads the account record (email + Secret Key) and keyset from the app's local `1password.sqlite`, precomputes the Secret-Key half, and emits a single line. Cracking it still only tests the *password* — the Secret Key is already in the line, so it must be kept private just the same.

  Where the 1Password 8 desktop app keeps `1password.sqlite`:
  - **Windows**: `%LOCALAPPDATA%\1Password\1password.sqlite` (some versions: a `data\` subfolder, or under `%APPDATA%\1Password\`)
  - **macOS**: `~/Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password/Data/1password.sqlite`
  - **Linux**: `~/.config/1Password/1password.sqlite` (Flatpak: `~/.var/app/com.onepassword.OnePassword/config/1Password/`)

  The extractor checks these locations automatically and also scans the app folders for any other `*.sqlite`, so version differences are covered.

All hash lines are safe to share with us: they can confirm a guessed password but reveal nothing about the vault contents.

## What it does

- **1Password 8**: auto-detects the desktop app's `1password.sqlite` database (Windows, macOS, Linux) and reads the account + keyset records from it. Emits one line per account, labeled `[Mode] 31800`.
- **Legacy vaults**: scans your home folder, Documents, Desktop, Dropbox, OneDrive, iCloud and the old 1Password app folders for directories ending in `.agilekeychain` / `.opvault`, plus vault paths remembered in 1Password settings files. Emits one line per master key, labeled `[Mode] 6600` or `[Mode] 8200`.
- Interactive menu: no command-line knowledge needed. Reads everything **read-only** (when the app is running and the database is locked or has a live journal, it is copied to a temp folder first — the original is never written), works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists everything it found (legacy vaults, 1Password 8 databases). **Manual**: a folder-selection window opens — pick a `.agilekeychain` / `.opvault` folder, the `1password.sqlite` file itself, or the folder containing it (e.g. on a backup drive).
4. The hash line(s) are saved to `1password-desktop-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No 1Password vaults or 1Password 8 storage detected on this machine."** — no legacy vault and no `1password.sqlite` was found in the usual places. If you have an old vault or an app data folder on another disk or backup, run again and choose **Manual**.
- **"no 1Password vault or 1Password 8 storage found at …"** — the selected path is neither a legacy vault nor a 1Password 8 database. Pick the folder whose name ends in `.agilekeychain`/`.opvault`, the `1password.sqlite` file, or the folder containing it.
- **"no keyset encrypted by the account password (encryptedBy=mp) found"** — the database was read, but the password-wrapped keyset is not in it (e.g. only device-key records). Contact us — we will guide you through a manual extraction.
- **"not a 1Password 8 database (no accounts/keysets tables)"** — the selected SQLite file is from a different application or a much older 1Password generation. Check the path; if you are sure it is 1Password 8, contact us.
- **"could not copy the database — close 1Password and run again"** — 1Password has the database locked. Quit it completely and run again.
- **"the master key does not start with opdata01"** / **"unexpected blob"** — the vault file is damaged or from an unknown generation. Contact us — we will guide you through a manual extraction.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific vault folder, `1password.sqlite` file, or a folder containing one, skip the menu |
| `--all` | Extract from every detected store without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the vault or the 1Password storage itself — only the hash line. The line carries KDF parameters, salts and the encrypted master/symmetric key (a harmless sample that can verify a password but exposes nothing on its own). Your stored logins, secure notes and card details are never read into the line. For 1Password 8 the line also contains the Secret-Key half of the derivation — treat the line as confidential and send it only to us.
