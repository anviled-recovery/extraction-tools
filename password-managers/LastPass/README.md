# <img height="28" alt="LastPass" src="https://upload.wikimedia.org/wikipedia/commons/7/71/LastPass_logo.svg" /> LastPass extractor

Extracts the master-password verifier from the LastPass browser extension. Cracked with the stock hashcat mode:

| Mode | Format | Meaning |
| --- | --- | --- |
| `6800` | `<hex ct>:<iterations>:<email>:<hex iv>` | **Verifier**: the account email, AES-encrypted under the vault key — stored locally by LastPass so the vault can unlock offline |

**Coverage notes.** Accounts created before ~2011 that were never upgraded use a legacy one-round KDF (`iterations=1`) that stock hashcat mode 6800 **cannot** crack — the extractor detects them and says so instead of emitting a useless line. Accounts with **MFA-protected offline login** (YubiKey/Sesame) wrap the offline record under a hardware-token key that never touches the disk — those records are detected and skipped. Everything else (the vast majority of accounts, including the current 600,000-iteration default) is covered.

## How LastPass protects your vault

Your master password is turned into the vault key with **PBKDF2-HMAC-SHA256**, using your **account email** as the salt and your account's iteration count (5,000 historically, 100,100 from 2018, 600,000 today — the count is per account and was raised by LastPass over the years). So you can unlock the vault while offline, the extension keeps a small **offline login record** on disk: your account email, encrypted with AES-256 under the vault key. A password guess can be checked against that record — derive the key from the guess, decrypt, and see if your email comes out. The first encrypted block, the IV, the iteration count and the email are exactly what the hash line contains. Your vault items (logins, notes, cards) are encrypted separately and are never touched. Very old installations (and accounts that migrated) may instead carry a legacy "accts" record holding the same encrypted email, sometimes without an IV — those are extracted the same way.

## What it does

- Finds LastPass storage automatically:
  - **Chromium** (Chrome, Edge, Brave, Vivaldi, Opera, …) — the extension's IndexedDB store (`IndexedDB\chrome-extension_hdokiejnpimakedhajhdlcegeplioahd_0.indexeddb.leveldb` inside the browser profile), its extension-settings store, and the profile's shared local-storage LevelDB where the legacy records live.
  - **Firefox** — the extension's IndexedDB databases inside each profile (`storage\default\moz-extension+++*\idb\*.sqlite`) and its `storage.js`.
- Emits one hash line per account, labeled `[Mode] 6800`, with the iteration count and the record generation in the account label.
- **Live-session notice:** if a LastPass session is (or was recently) active on the machine, a copy of the vault key may still sit in the browser's session storage. The extractor prints a prominent notice when it sees this — the vault may be recoverable **without any cracking**. The key material itself is never printed and never written to the hash file.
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

3. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the LastPass extension storage folder (IndexedDB LevelDB, Local Extension Settings, or a Firefox profile).
4. The hash line(s) are saved to `lastpass-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No LastPass installations detected on this machine."** — the extension must have been installed and logged into on this machine at least once. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"found an offline login record … but the account email is not recoverable from this storage"** — the verifier is there, but the cleartext email (which is the KDF salt — the line is useless without it) is not. This happens when the account was never the last one logged in on this machine. Contact us for a guided manual extraction.
- **"uses the pre-2011 legacy KDF (iterations=1)"** — this account predates PBKDF2 and stock mode 6800 cannot verify it. Contact us: a custom module can cover it.
- **"has MFA-protected offline login (yubikey/sesame)"** — the offline record is wrapped under a hardware-token key that is not stored on disk; it cannot be cracked from the disk data alone.
- **"IMPORTANT — LIVE SESSION DATA FOUND"** — good news: a copy of the vault key may still be recoverable from the browser's session storage, which would unlock the vault without cracking. Contact us before starting a cracking job.
- **"could not copy … close the browser and run again"** — the browser had the storage locked; close it fully and retry.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific extension storage folder / Firefox profile, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the LastPass storage itself — only the hash line. The line carries your account email (it is the KDF salt — the format cannot work without it), the iteration count, and 16 bytes of encrypted data: a harmless sample that can verify a password but exposes nothing on its own. Your vault items are never read into the line. If the extractor reports live session data, mention it to us but do not send the session storage either — we will tell you exactly what (if anything) is needed.
