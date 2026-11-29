# <img width="28" height="28" alt="Dashlane logo" src="https://avatars.githubusercontent.com/u/2639205?v=4" /> Dashlane extractor

Extracts the master-password verifier from Dashlane — both the **modern Dashlane (6 and later, including the web extension)** and the **legacy Dashlane 4-era desktop apps** (roughly 2013–2016). Cracked with our custom hashcat modules (modern) and a stock hashcat module (legacy):

| Mode | Format | Meaning |
| --- | --- | --- |
| `90063` | `$dashlane6$*argon2d*<t>*<m>*<p>*<salt>*<iv>*<hmac>*<encrypted key>` | **Modern master password (Argon2d accounts)** — the account's encrypted local key; only the right password produces the matching HMAC tag |
| `90064` | `$dashlane6$*pbkdf2-sha256*<iterations>*0*0*<salt>*<iv>*<hmac>*<encrypted key>` | **Modern master password (older PBKDF2 accounts, ~2018–2020)** — same encrypted local key, older key derivation |
| `34900` | `$dashlane$<version>*<salt>*<length>*<encrypted record>` | **Legacy local master password (Dashlane 4 era)** — a short encrypted sample of an `.aes`/`.dash` record file |

**Coverage note — please read.** Accounts that log in **without typing a master password** have nothing offline to crack: **SSO**, **passwordless**, and **security-key** accounts are skipped (the extractor says so). The same is true for **OTP2** accounts (a one-time authenticator code at *every* login): part of the encryption key is held by Dashlane's server, so the password alone can never be checked offline. The extractor detects and reports OTP2 accounts in the dashlane-cli database; in browser and macOS storage these records look identical to normal ones, so please mention it if you always log in with an authenticator code — a hash from such an account cannot be cracked.

## How Dashlane protects your vault

**Modern Dashlane (6+).** Your vault is encrypted with a random **local key** that is generated per device. Your master password is turned into a wrapping key with **Argon2d** (current default: 3 passes, 32 MiB, 2 lanes — the exact settings are stored inside each record and read from it, never assumed) or, for accounts created around 2018–2020, **PBKDF2-HMAC-SHA256 with 200,000 iterations**. The local key is then sealed with AES-256 and an **HMAC-SHA256 tag** that only checks out with the right wrapping key — that tag is what a password guess can be verified against. This sealed local key is stored by the browser extension (Chrome, Edge, Brave, Vivaldi, Opera, Firefox), by the macOS app, and by the official dashlane-cli tool.

The hash line contains exactly that sealed local key: the derivation settings, salt, IV, tag, and the encrypted key itself. The encrypted content is a **random per-device key — not your vault entries**. Your logins, notes and cards are encrypted separately and are never touched.

**Legacy Dashlane (4 era, ~2013–2016).** The old Windows and macOS apps kept the data locally in `%AppData%\Dashlane\profiles\` (Windows) or `~/Library/Application Support/Dashlane/profiles/` (macOS), encrypted with a key derived from the master password via **PBKDF2-HMAC-SHA1 with a fixed 10,204 iterations**, then AES-256. Each record file starts with a 32-byte salt followed by the encrypted record (`.dash` archives additionally wrap it in base64 behind a `Data BEGIN` marker). The extractor reads only the salt and a short encrypted sample — the same bytes John the Ripper's `dashlane2john` would take.

## What it does

- Finds Dashlane storage automatically:
  - **Browser extension** — the extension storage of Chrome, Edge, Brave, Vivaldi, Opera and Firefox (both on-disk backends are probed: the shared local storage and the per-extension storage). Only profiles that actually hold a Dashlane record are listed, each labeled with its account email.
  - **macOS app** — the app container (`Group Containers/group.dashlane.sharedContainer`).
  - **dashlane-cli** — the official CLI's local database.
  - **Legacy apps** — the old `Dashlane` data folder, scanned for `.aes` and `.dash` records.
- Emits one hash line per account and store, labeled `[Mode] 90063`, `90064` or `34900`. Duplicates (the same account seen in several places) are removed.
- **Manual** mode for unusual locations or files copied from another machine: point it at a record file (`localKey`, `userdata.db`, `.aes`, `.dash`) or at any folder — it figures out what it is looking at.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (browser storage is copied to a temporary folder first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
- Windows, macOS and Linux (the legacy apps were Windows/macOS only). No third-party packages.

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

3. **Auto**: the extractor scans every detected Dashlane location (you can also pick just one). **Manual**: a file-selection window opens — pick one record file, or type a folder path to scan it.
4. The hash line(s) are saved to `dashlane-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No Dashlane storage detected on this machine (no browser extension data, no app container, no dashlane-cli database, no legacy files)."** — Dashlane was never used here, or it was used on another machine. If Dashlane **is** installed here, close the browser completely and run again — locked files can hide it. Otherwise copy the relevant folder over (the browser profile, the app container, or the old `Dashlane` folder) and choose **Manual**.
- **"no Dashlane localKey record found (no Dashlane account uses this profile, or the account is SSO / passwordless)"** — the browser profile was read successfully but holds no crackable Dashlane record.
- **"OTP2 account (TOTP at every login …) - skipped"** / **"SSO account (no master password to crack) - skipped"** — these accounts keep part of the key on Dashlane's server (or have no password at all); there is nothing offline to crack.
- **"legacy KWC3 record inside modern storage - not supported by the modern modules …"** — a very old account record was found in modern storage; contact us, we will look at it manually.
- **"could not copy … — close the browser and run again"** — the browser has its storage locked; close it completely and retry.
- **"too short to be a valid database"** — the picked file is not a legacy Dashlane record (or is truncated).
- **"No crackable hash could be extracted from the scanned storage."** — nothing usable was found; contact us and we will guide you through a manual extraction.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific record file (`localKey`, `userdata.db`, `.aes`/`.dash`) or a folder, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the Dashlane storage itself — only the hash line. For modern records the line carries a random per-device key in encrypted form; for legacy records, a short encrypted sample. Either way it is a harmless sample that can verify a password but exposes nothing on its own.
