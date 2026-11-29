# <img width="28" height="28" alt="Proton" src="https://avatars.githubusercontent.com/u/6953970?v=4" /> Proton Pass extractor

Extracts the app-lock password verifier from the Proton Pass desktop app or browser extension. Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90061` | `$protonpass$*1*<passes>*<memory KiB>*<parallelism>*<salt>*<verifier>` | **Seedless**: AES-256-GCM tag of the offline verifier — the 128-bit tag verifies the password at ≈2^-128 |

**Coverage notes.** Only accounts that turned on the **password app lock (offline mode)** keep a crackable verifier on disk — without it there is nothing to extract. Sessions last saved by an app version **before 1.18.0** predate the offline verifier and cannot be cracked offline (unlocking once with a current app upgrades them). The KDF parameters are read from each account's own session, so older and newer parameter sets are both handled. Be aware that Proton's default parameters make Argon2id use **512 MiB of memory per password guess** — cracking is intentionally slow and realistic for weak passwords only.

## How Proton Pass protects your vault

When you enable the password app lock, Proton Pass derives a key from your password with **Argon2id** (per-account parameters, typically 512 MiB of memory) and encrypts a random 32-byte **verifier** with **AES-256-GCM** under that key. Unlocking the app means re-deriving the key from the typed password and decrypting the verifier — if the GCM tag checks out, the password was right. That verifier (salt, KDF parameters, and the 60-byte encrypted blob) is exactly what the hash line contains. Your vault items, account keys, and the verifier plaintext itself (a random value used for nothing else) are never in the line.

## What it does

- Works with the desktop app (classic install and MSIX-packaged — the sandbox path under `Packages\<id>\LocalCache\Roaming` is auto-detected), Finds Proton Pass storage automatically:
  - **Desktop app** (Windows, macOS, Linux) — the app's local-storage LevelDB (`Proton Pass\Local Storage\leveldb` inside the app data folder). One hash line per signed-in account.
  - **Chromium browsers** (Chrome, Edge, Brave, Vivaldi, Opera, …) — the extension's settings store (`Local Extension Settings\ghmbeldphafepmbegfdlkpapadhbakde` inside the browser profile).
  - **Firefox** — the extension's IndexedDB storage inside each profile.
- Emits one hash line per account, labeled `[Mode] 90061`, and reports sessions that cannot be cracked (lock never enabled, or saved by a pre-1.18.0 app) instead of emitting useless lines.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (the storage folder is copied to a temporary folder first, so a running app or browser's locks do not break the read). Works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the Proton Pass storage directory (or a Firefox profile).
4. The hash line(s) are saved to `protonpass-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No Proton Pass installations detected"** — the desktop app or extension must have been used on this machine. Portable installations are not auto-detected — run again and choose **Manual**.
- **"no Proton Pass offline verifier found (the password app lock / offline mode may be disabled)"** — the account never turned on the password app lock, so there is nothing on disk to crack.
- **"offline KDF config present but no offline verifier — session saved by a pre-1.18.0 app version"** — the session predates the offline verifier. If you can still unlock the app, do it once with a current version and run the extractor again; otherwise contact us.
- **"could not copy … close the app/browser and run again"** — a file was locked by the running app. Close Proton Pass / the browser and re-run.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory (or Firefox profile), skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the app storage itself — only the hash line. The line carries KDF parameters, a salt and a small encrypted sample that can verify a password but exposes nothing on its own: no vault items, no account keys, no email content.
