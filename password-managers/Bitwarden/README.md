# <img width="28" height="28" alt="Bitwarden" src="https://avatars.githubusercontent.com/u/15990069?v=4" /> Bitwarden extractor

Extracts the master-password verifier from the Bitwarden desktop app and browser extension. Cracked with the stock hashcat mode:

| Mode | Format | Meaning |
| --- | --- | --- |
| `23400` | `$bitwarden$2*<iterations>*2*<base64 email>*<base64 hash>` | **Verifier**: PBKDF2-HMAC-SHA256 master-password hash stored locally by every Bitwarden client |

**Coverage note — PBKDF2 accounts only.** Bitwarden's default (and by far most common) KDF is PBKDF2-SHA256. Accounts that were switched to **Argon2id** (an opt-in setting introduced in 2023) cannot be cracked with mode 23400; the extractor detects them and says so instead of emitting a useless line.

## How Bitwarden protects your vault

Your master password is turned into the vault key with **PBKDF2-HMAC-SHA256**, using your **account email** as the salt and your account's iteration count (default 600,000 today). Every Bitwarden app then stretches that key one more time into a 32-byte **master password hash** and keeps it locally so it can unlock offline without asking the server. That stored verifier — plus the email and the iteration count — is exactly what a password guess can be checked against, and exactly what the hash line contains. Your vault items (logins, notes, cards) are encrypted separately and are never touched.

## What it does

- Finds Bitwarden storage automatically:
  - **Desktop app** — `data.json` in the standard Bitwarden folder (Windows `%APPDATA%\Bitwarden`, macOS `~/Library/Application Support/Bitwarden`, Linux `~/.config/Bitwarden`; Microsoft Store, Mac App Store, Flatpak and Snap variants included).
  - **Browser extension** — the extension storage of Chrome, Edge, Brave, Vivaldi, Opera and Firefox, all generations of the on-disk layout (2019-era single account, multi-account, and the current 2023+ format).
- Emits one hash line per account, labeled `[Mode] 23400`.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (browser storage is copied to a temporary folder first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the Bitwarden folder holding `data.json`, or the extension storage folder.
4. The hash line(s) are saved to `bitwarden-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No Bitwarden installations detected on this machine."** — the desktop app or extension must have been used (and logged into) on this machine. Portable apps are not auto-detected — run again and choose **Manual**.
- **"no Bitwarden login data found (the user is probably logged out…)"** — the storage is there, but it holds no verifier. Log into Bitwarden once on this machine, then run the extractor again.
- **"uses Argon2id … skipped"** — this account was switched to the Argon2id KDF, which stock hashcat mode 23400 does not cover. Contact us to discuss options.
- **"could not copy … close the browser and run again"** — the browser had the storage locked; close it fully and retry.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific data.json or extension storage folder, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the Bitwarden storage itself — only the hash line. The line carries your account email (it is the KDF salt — the format cannot work without it), the iteration count and the 32-byte verifier: a harmless sample that can verify a password but exposes nothing on its own. Your vault items are never read into the line.
