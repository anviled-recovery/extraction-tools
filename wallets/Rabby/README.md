# <img width="28" height="28" alt="rabby_logo" src="https://avatars.githubusercontent.com/u/84845472?v=4" /> Rabby extractor

Extracts a hash from the Rabby Wallet browser extension (DeBank). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90025` | `$rabby-short$[rounds=N]$<salt>$<iv>$<first 32 data bytes>` | **Seedless**: only the salt, IV and a 32-byte ciphertext sample — verification is a prefix witness, the rest of the vault never leaves your machine |

## How Rabby protects your wallet

Rabby is built on MetaMask's **browser-passworder**: **PBKDF2-HMAC-SHA256** derives the key, **AES-256-GCM** encrypts the keyring array, and the blob `{"data","iv","salt"}` sits in the extension's `chrome.storage.local` record `keyringState`. The iteration count changed exactly once:

| Rabby version | Iterations | Marker in the blob |
| --- | --- | --- |
| v0.3 (2021) → v0.93.27 (Apr 2025) | 10000 | none |
| v0.93.28+ (May 2025) | 900000 | `keyMetadata.params.iterations` |

The extractor reads `keyMetadata` when present and otherwise assumes 10000, emitting a `rounds=N` field only for the 900000 era (old blobs are never migrated, so both eras occur on current installs). Two crackable blobs live in the record: **`booted`** (an encryption of the constant `"true"` — the cleanest witness, preferred) and **`vault`** (the keyring array; fallback).

## What it does

- Finds Rabby storage automatically (`acmacodkjbdgmoleebolmdjonilkdbch`) — works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.) under `Local Extension Settings`. Rabby's Firefox build is delisted and not supported.
- One hash per profile, labeled `[Mode] 90025`.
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

3. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the extension storage directory.
4. The hash line(s) are saved to `rabby-hash.txt` next to the script and labeled with their `[Mode]` (`90025`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Rabby Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no Rabby vault records found"** — the profile has no `keyringState` record (the wallet was never set up there, or it is a watch-only setup without a password).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
