# <img width="28" height="28" alt="1Password" src="https://avatars.githubusercontent.com/u/38230737?v=4" /> 1Password extractor

Extracts password-verifier hashes from legacy local 1Password vaults (`.agilekeychain` and `.opvault` folders). Cracked with stock hashcat modes:

| Mode | Format | Meaning |
| --- | --- | --- |
| `6600` | `<iterations>:<salt hex16>:<cipher hex2080>` | **Verifier**: PBKDF2-HMAC-SHA1 + AES-CBC padding check against the AgileKeychain master key |
| `8200` | `<hmac hex64>:<salt hex32>:<iterations>:<data hex>` | **Verifier**: PBKDF2-HMAC-SHA512 + HMAC-SHA256 over the OPVault master key blob |

**Important — 1Password 8 is not covered.** The current 1Password (version 8, 1password.com accounts) is cloud-first and keeps no crackable vault on disk. This extractor covers **legacy local vaults only**: standalone vaults created by 1Password 4–7, Dropbox/OneDrive/iCloud sync folders, and old backups (folders ending in `.agilekeychain` or `.opvault`).

## How 1Password protects your vault

Every vault item is encrypted under a random **master key**, and that master key is what your vault password protects. Two generations exist on disk:

- **AgileKeychain** (1Password 1–6, up to ~2015): the folder `data/default/encryptionKeys.js` lists the master key wrapped with a key derived from your password via **PBKDF2-HMAC-SHA1** (the iteration count is stored in the file) and **AES-128-CBC** in OpenSSL's `Salted__` framing. The emitted hash is the iteration count, the 8-byte salt and the wrapped key itself — enough to test a password by its padding, but it contains no vault items.
- **OPVault** (1Password 5–7 local vaults, ~2015–2023): `default/profile.js` holds a 16-byte salt, the iteration count (**PBKDF2-HMAC-SHA512**), and the master key as an `opdata01` blob (AES-256-CBC + an appended **HMAC-SHA256**). The HMAC verifies the password on its own, so the hash line carries the salt, the parameters and that one wrapped-key blob — again, never your stored logins or notes.

Both hash lines are safe to share: they can confirm a guessed password but reveal nothing about the vault contents.

## What it does

- Finds legacy vaults automatically: scans your home folder, Documents, Desktop, Dropbox, OneDrive, iCloud and the old 1Password app folders for directories ending in `.agilekeychain` / `.opvault`, plus vault paths remembered in 1Password settings files. Portable drives and NAS backups are covered by the **Manual** option.
- Emits one hash line per master key, labeled `[Mode] 6600` or `[Mode] 8200`. Vaults with several key entries (SL3/SL5) get one line each — all verify the same password.
- Interactive menu: no command-line knowledge needed. Reads everything **read-only**, works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists the detected vaults. **Manual**: a folder-selection window opens — pick the `.agilekeychain` / `.opvault` folder (or a folder that contains it, e.g. a backup drive).
4. The hash line(s) are saved to `1password-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No 1Password vaults detected on this machine."** — you are probably using 1Password 8, which keeps no local vault (see the note at the top). If you have an old vault on another disk or backup, run again and choose **Manual**.
- **"no 1Password vault found (no .agilekeychain or .opvault structure here)"** — the selected folder is not a legacy vault. Pick the folder whose name ends in `.agilekeychain` or `.opvault`.
- **"the master key does not start with opdata01"** / **"unexpected blob"** — the vault file is damaged or from an unknown generation. Contact us — we will guide you through a manual extraction.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific vault folder, skip the menu |
| `--all` | Extract from every detected vault without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the vault itself — only the hash line. The line carries KDF parameters, salts and the encrypted master key (a harmless sample that can verify a password but exposes nothing on its own). Your stored logins, secure notes and card details are never read into the line.
