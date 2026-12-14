# <img width="28" height="28" alt="tonkeeper_logo" src="https://avatars.githubusercontent.com/u/88587596?v=4" /> TON Keeper extractor

Extracts a hash from the TON Keeper browser extension (and the desktop app's unlock password). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90034` | `$tonkeeper2$<salt>$<iv>$<first 32 ct bytes>` | **Seedless**: only the KDF salt, the IV and a 32-byte ciphertext sample — verification is a structural witness, the rest of the secret never leaves your machine |
| `90034` | `$tonkeeper1$<iv>$<first 32 ct bytes>` | Same, legacy era (unsalted key) |
| `1400` | `<64 hex>` | Desktop app unlock password (plain unsalted SHA-256, stock hashcat mode) |

## How TON Keeper protects your seed

The browser extension keeps its accounts in **chrome.storage** (record `accounts`, a JSON array); every password-protected account carries `auth.encryptedSecret`. The cipher is **AES-256-GCM** (12-byte IV) in both eras, and the plaintext is the mnemonic words joined by single spaces — that shape is the witness; no seed material in the hash line.

| Era | `encryptedSecret` format | Key derivation |
| --- | --- | --- |
| v2 (current) | `v2:<saltHex>:600000:<ivHex>:<base64>` | **PBKDF2-HMAC-SHA256**, 16-byte salt, 600000 iterations |
| v1 (legacy) | `<ivHex24><base64>` glued together | plain **SHA-256**(password) — unsalted, no KDF |

The desktop app does not keep the seed under your password at all (secrets live in the OS keychain), but its unlock password is stored as plain unsalted `sha256(password)` in `keychain-settings.json` — the extractor emits that as a stock mode-1400 line when found.

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. — and with Firefox (IndexedDB storage in the Firefox profile).
- Finds TON Keeper storage automatically: the extension (`omaabbefbmiijedngplfjmnooppbclkk`) under `Local Extension Settings` in Chromium profiles, and the extension's IndexedDB inside each Firefox profile.
- Reads the `accounts` record and emits **one hash line per profile** — the first password-protected account of the newest record version (all accounts share one password; older record versions can carry a stale one). Labeled `[Mode] 90034` (v1 and v2 eras are both understood). `--all-records` emits every account if you ever need them.
- Also scans the desktop app's settings and emits the unlock-password hash, labeled `[Mode] 1400`.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (copies the LevelDB folder first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the extension storage directory (`Local Extension Settings\omaabbefbmiijedngplfjmnooppbclkk`) or a Firefox profile folder.
4. The hash line(s) are saved to `tonkeeper-hash.txt` next to the script and labeled with their `[Mode]` (`90034` or `1400`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No TON Keeper installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no TON Keeper vault records found"** — the profile has no password-protected account (TON Keeper was never set up there, or all accounts are watch-only / hardware).
- **"TON Keeper records found but no password-protected account"** — the Firefox profile has the extension's `accounts` record but no account with an encrypted secret (watch-only / hardware accounts only).
- **"no passwordHash found"** — the desktop app settings exist, but no unlock password was ever set in them.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--all-records` | Emit every account of every record version instead of one line per profile |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
