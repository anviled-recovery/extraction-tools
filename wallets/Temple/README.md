# <img width="28" height="28" alt="unnamed(1)" src="https://github.com/user-attachments/assets/75363309-d95d-407c-ab6b-877722bbf1d5" /> Temple extractor

Extracts a hash from the Temple browser extension (Tezos). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90048` | `$temple$<era>$<rounds>$<salt>$<iv>$<first 32 ct bytes>` | **Seedless**: the encrypted record is a random bip39 **canary**, not any account's seed |

## How Temple protects your wallet

Temple keeps vault records in `chrome.storage.local`. One special record, `vault_check`, encrypts a JSON string of a **random 12-word bip39 canary** — generated once, unrelated to any account. Unlocking means decrypting that canary, so its plaintext shape (`"word word …`) verifies a password guess while carrying **zero** seed material.

Two eras, auto-detected by the record form:

- **Era 2 (since 2021-12)**: storage key is the SHA-256 hex of the logical name; PBKDF2-HMAC-SHA256 (**310,000** iterations) over `SHA-256(password)` + AES-256-GCM.
- **Era 1 (2020–2021)**: plain `vault_check` key; PBKDF2 **10,000** over the zero-padded password + AES-256-GCM.

Only the canary record is extracted; the real per-account seeds elsewhere in storage are never touched.

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. Finds Temple storage automatically (`ookjlbkiijinhpmnjffcofjonbfbgaoc` under `Local Extension Settings`). Temple's Firefox build is currently delisted from addons.mozilla.org — but if you have it installed from before, the extractor reads its storage too (the extension's IndexedDB inside the Firefox profile).
- Emits one hash per `vault_check` found, labeled `[Mode] 90048`.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (copies the storage files first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the extension storage directory.
4. The hash line(s) are saved to `temple-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Temple Wallet installations detected"** — the extension must have been used on this machine. Portable browser installs are not auto-detected — run again and choose **Manual**.
- **"no Temple vault_check record found"** — the wallet was never set up with a password, or the record is in a browser/profile the scan did not cover (try Manual).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The line carries KDF parameters, salt, IV and 32 bytes of an encrypted *canary* — it can verify a password but reveals nothing about any real seed.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
