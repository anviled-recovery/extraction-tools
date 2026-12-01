# <img width="28" height="28" alt="image" src="https://github.com/user-attachments/assets/f618802c-8ee7-48dc-ba4f-a6d94f5bf28b" /> RoboForm extractor

Extracts the master-password verifier from the **RoboForm local vault** (the "OneFile" storage used by the desktop app and the browser extension). Cracked with our custom hashcat modules:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90066` | `$roboform$*2*<iterations>*<salt>*<encrypted sample>` | **Master password (algorithm 2 — PBKDF2-SHA256 accounts)** — **Seedless**: a short encrypted sample of the vault header; only the right password decrypts it to the expected gzip marker |
| `90067` | `$roboform$*3*<iterations>*<salt>*<encrypted sample>` | **Master password (algorithm 3 — transitional PBKDF2-SHA512 accounts)** — **Seedless**: same idea, newer key derivation |
| `90067` | `$roboform$*4*<iterations>*<salt>*<encrypted sample>` | **Master password (algorithm 4 — current PBKDF2-SHA512 + AES-256-GCM accounts)** — **Seedless**: same sample, GCM keystream |

**Coverage note — please read.** A RoboForm profile that was set up **without a master password** stores the vault **unencrypted** — there is nothing to crack (the extractor says so and moves on). The same is true for the **very old RoboForm 7-era storage** (`Documents\My RoboForm Data`, one small file per login): that is an older, different format this extractor does not process — it is reported, not scanned. Everything else (RoboForm 8/9/10, Everywhere and Business, desktop app and browser extension) uses the OneFile vault and is covered.

## How RoboForm protects your vault

Your whole RoboForm vault — logins, safenotes, identities, bookmarks, contacts — is packed into a **single encrypted container** per account (RoboForm calls it the OneFile, kept locally as `_user-data.rfo` and synced to RoboForm's server for Everywhere/Business accounts). Your master password is turned into the AES-256 encryption key with **PBKDF2** and a random per-account salt:

- **Algorithm 2** — PBKDF2-HMAC-**SHA256**, then AES-256-CBC. This is what **brand-new local profiles** (default `EncryptionVersion 0`) and older accounts use today.
- **Algorithm 3** — PBKDF2-HMAC-**SHA512**, AES-256-CBC (a transitional variant).
- **Algorithm 4** — PBKDF2-HMAC-**SHA512**, then AES-256-**GCM** (`EncryptionVersion 1`, the current upgrade path).

The iteration count defaults to **1,000,000** and is stored inside the container (the extractor reads it, never assumes it). RoboForm's own documentation confirms that the master password is verified **by decrypting the local storage** — there is no separate password hash anywhere. Each encrypted container starts with a short random padding followed by a **gzip stream** (`1F 8B 08 00`): a password guess only has to decrypt the first ~20 AES blocks to check for that marker. The hash line carries exactly that small sample (salt, parameters, and at most 320 bytes of ciphertext) — **your vault entries never leave your machine**.

## What it does

- Finds RoboForm storage automatically:
  - **Desktop app** — `%LOCALAPPDATA%\RoboForm\Profiles\<profile name>\_user-data.rfo` (the current RoboForm 10 layout), including `_user-data-backup.rfo` and `_gsdata_\_backup_\…` copies; the older `Siber Systems\AI RoboForm` data root is checked as a fallback. Duplicates are removed automatically.
  - **Browser extension** — the Chromium IndexedDB of the RoboForm extension (Chrome, Edge, Brave, Vivaldi, Opera; database `roboform`, record `["profiles", <account>, "user-data.rfo"]`). Only profiles that actually hold a RoboForm vault are listed. (Firefox: point **Manual** at the profile folder — the sweep picks the vault out of Firefox's storage too.)
- Emits one hash line per account vault, labeled `[Mode] 90066` or `90067` — the algorithm number in the line (2, 3 or 4) decides the mode; both are handled automatically.
- **Manual** mode for unusual locations or files copied from another machine: point it at a `_user-data.rfo` file or any folder — it figures out what it is looking at.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (browser storage is copied to a temporary folder first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
- Windows, macOS and Linux (the desktop app paths are Windows/macOS). No third-party packages.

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

3. **Auto**: the extractor scans every detected RoboForm location (you can also pick just one). **Manual**: a file-selection window opens — pick one `_user-data.rfo` vault file, or type a folder path to scan it.
4. The hash line(s) are saved to `roboform-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No RoboForm storage detected on this machine (no desktop profile data, no browser extension data)."** — RoboForm was never used here, or it was used on another machine. If RoboForm **is** installed here, close the browser completely and run again — locked files can hide it. Otherwise copy the relevant folder over (the `RoboForm\Profiles` folder, or the browser profile) and choose **Manual**.
- **"this RoboForm profile has NO master password set — the vault is stored unencrypted, there is nothing to crack"** — the profile was created without a master password, so there is no password to recover. Your data is readable by simply opening RoboForm.
- **"no RoboForm vault found in this extension storage (no RoboForm account uses this profile)"** — the browser profile was read successfully but holds no RoboForm vault.
- **"legacy RoboForm 7-era data folder found at … — this is an older, unsupported format"** — very old per-passcard storage was found; contact us, we will look at it manually.
- **"unsupported encryption algorithm N (only 2, 3, 4 are crackable)"** — a newer or very old container variant we do not support yet; contact us.
- **"iteration count N outside the supported range [100, 67108864] - skipped"** — an unusual KDF setting we chose not to emit rather than risk a bad line; contact us.
- **"could not copy … — close the browser and run again"** — the browser has its storage locked; close it completely and retry.
- **"No crackable hash could be extracted from the scanned storage."** — nothing usable was found; contact us and we will guide you through a manual extraction.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific vault file (`_user-data.rfo`) or a folder, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--include-backups` | Also extract backup/secondary containers (desktop backups, extension sync-state and app-data copies) — normally only the current vault line is emitted |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the RoboForm storage itself — only the hash line. The line carries the KDF parameters, the salt, and at most 320 bytes of encrypted vault header: a harmless sample that can verify a password but exposes nothing on its own.
