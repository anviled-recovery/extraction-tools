# <img width="28" height="28" alt="NordPass" src="https://avatars.githubusercontent.com/u/68552972?v=4" /> NordPass extractor

Extracts the master-password hash from the NordPass browser extension and the NordPass desktop app. Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90068` | `$nordpass$*<t>*<m_kib>*<p>*<salt>*<nonce>*<24 ct bytes>*<public key>` | **Seedless**: the 24 ciphertext bytes decrypt to public-key characters (base64 of the account's own public key) — verifies the password without any secret material |

## How NordPass protects your vault

Your master password never leaves your device. At signup, NordPass generates an identity key pair and wraps the private key under a key derived from your master password with **Argon2id** (64 MiB, 4 passes — deliberately slow: one try costs a fraction of a second, and a full sweep runs at only ~48 passwords per second even on a top GPU) and **XChaCha20-Poly1305**. The wrapped record (salt, wrapped key, public key) is cached locally by the browser extension and the desktop app so you can unlock while offline.

The wrapped plaintext is the base64 text of `seed || public key`. Because the public key half is, well, public, a 24-byte slice of the ciphertext — the part that covers only public-key characters — is enough to verify a password guess, while the secret seed stays hidden: even after a successful crack, nothing in the hash line helps reconstruct the key. The line carries only that slice plus salt, nonce, KDF parameters, and the public key itself.

One exclusion: accounts that log in **without a master password** (SSO / "application keys", marked `XChaCha20-Poly1305-HKDF-AppSecret` in the record) wrap their identity key under a server-issued key instead of a password-derived one — there is no password to crack, and the extractor reports and skips them.

## What it does

- Finds NordPass storage automatically: browser-extension IndexedDB (`chrome-extension_<id>_0.indexeddb.leveldb` under `IndexedDB/` — the current extension, the legacy extension, and the Edge build are all recognized) in any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.), and the desktop app (`NordPass/IndexedDB/` in the app-data folder) on Windows, macOS, and Linux.
- Emits one hash line per account, labeled `[Mode] 90068`. Duplicate verifiers for the same account (browser + desktop copies share the same salt) are collapsed automatically.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (copies the database folder first, so a running browser or app does not break the read). Works fully offline and transmits nothing.
- No third-party packages.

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

3. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the IndexedDB directory (extension profile or the desktop app's `NordPass/IndexedDB` folder).
4. The hash line(s) are saved to `nordpass-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No NordPass installations detected"** — the extension or desktop app must have been used on this machine. Portable browsers/apps are not auto-detected — run again and choose **Manual**.
- **"no NordPass identity key found"** — the user is logged out (the record is only cached after an unlock), or the account is passwordless/SSO (see above — nothing to crack), or the profile is elsewhere (try Manual).
- **"passwordless/SSO account … skipped"** — the account has no master password; the vault cannot be recovered by password cracking.
- Cracking is slow by design (~48 guesses/second on an RTX 4090) — a good candidate list matters.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific IndexedDB directory (or the profile/app folder containing it), skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The line carries KDF parameters, salt, nonce, 24 bytes of ciphertext that cover only public-key characters, and the public key — a harmless sample that can verify a password but exposes nothing on its own.
