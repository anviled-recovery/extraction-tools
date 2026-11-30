# <img width="28" height="28" alt="bitwarden" src="https://avatars.githubusercontent.com/u/15990069?v=4" /> Bitwarden Desktop extractor

Extracts the master-password verifier from the **Bitwarden desktop app** (`data.json`, Windows/macOS/Linux, incl. Store/App Store/Flatpak/Snap variants): reads the app's account records and emits one hash line per account. Cracked with:

| Mode | Format | Meaning |
| --- | --- | --- |
| `23400` | `$bitwarden$2*<iterations>*2*<base64 email>*<base64 keyHash>` | **Verifier** (stock hashcat): PBKDF2-HMAC-SHA256 over the master password hash — clients up to 2026.8 |
| `90065` | `$bitwarden2$*<iterations>*<b64 email>*<iv hex>*<mac hex>*<ct hex>` | **Verifier** (our custom mode): HMAC-SHA256 over the master-key-wrapped user key — clients 2026.9+ |

**Era note:** Bitwarden 2026.9+ (PR #19277) no longer stores the master password hash; the persisted verifier is the master-key-wrapped user key (`masterPasswordUnlock_masterPasswordUnlockKey`), which is exactly what the `90065` line carries. Older profiles keep the `masterKeyHash` record and emit mode `23400`.

For Bitwarden **in the browser** (the extension's storage in a browser profile), use the sibling **Extension** extractor instead.

## How Bitwarden protects your vault

Your master password goes through **PBKDF2-HMAC-SHA256** (account iterations, salt = your account email, lowercased and trimmed) to produce the master key; everything else derives from it. Up to 2026.8 the client also stored the *master password hash* (the master key stretched once more) so the vault could be unlocked offline. From 2026.9 the client keeps only the *user key wrapped under the master key* — an `EncString` of type 2 (`iv|ciphertext|mac`), and the **HMAC-SHA256** over `iv‖ciphertext` under the stretched master key is the new offline-unlock check. Either way, the hash line can confirm a guessed password but reveals nothing about vault items: no logins, notes or cards ever enter the line.

## What it does

- Auto-detects the desktop app's `data.json` (Windows `%APPDATA%\Bitwarden`, Microsoft Store and App Store sandbox variants, Flatpak/Snap, macOS and Linux paths, plus `BITWARDEN_APPDATA_DIR`). Emits one line per account, labeled `[Mode] 23400` or `[Mode] 90065`; Argon2id accounts (kdfType 1) are reported, not emitted.
- Interactive menu: no command-line knowledge needed. Reads everything **read-only** (locked app files are copied to a temp folder first), works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists the detected `data.json` files. **Manual**: a folder-selection window opens — pick the Bitwarden app-data folder or the `data.json` file itself (e.g. on a backup drive).
4. The hash line(s) are saved to `bitwarden-desktop-hash.txt` next to the script, labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No Bitwarden installations detected"** — the desktop app must have been used on this machine. Custom/portable installs are not auto-detected — run again and choose **Manual** (or set `BITWARDEN_APPDATA_DIR` on your install and point us there).
- **"no usable master password hash or wrapped user key"** — the account is probably logged out (verifier records are written at unlock). Log in and unlock once, then run again.
- **"account uses Argon2id"** — mode 23400/90065 crack PBKDF2 accounts only. Contact us for the Argon2 path.
- **"could not copy … — close the app and run again"** — Bitwarden has the file locked. Quit it completely and run again.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific data.json or app-data folder, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the `data.json` itself — only the hash line. The line carries only KDF parameters, the account email (base64), and either the master password hash or the wrapped-key verifier sample (iv, MAC, and the ciphertext of a random 64-byte user key — 512 hidden bits, no vault items). Nothing in the line can decrypt your vault.
