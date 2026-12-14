# <img width="28" height="28" alt="ronin-ron-logo(1)" src="https://github.com/user-attachments/assets/a2676c35-36d1-4461-aa87-c27992981d2b" /> Ronin extractor

Extracts a hash from the Ronin Wallet browser extension (Sky Mavis). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90024` | `$ronin-short$<salt>$<iv>$<first 32 data bytes>` | **Seedless**: only the salt, IV and a 32-byte ciphertext sample — verification is a prefix witness, the rest of the vault never leaves your machine |

## How Ronin protects your wallet

Ronin is built on a MetaMask-fork and uses the same **browser-passworder** container: **PBKDF2-HMAC-SHA256** (always **10000** iterations, on every version) derives the key, **AES-256-GCM** encrypts the vault, and the blob `{"data","iv","salt"}` sits in the extension's `chrome.storage.local`. Two storage eras, and the extractor reads both:

- **Extension 1.x (2021–2024)** — the `encryptedVault` record. The plaintext is the mnemonic itself (a double-JSON `{"mnemonic":…}` object).
- **Extension 2.x (2025+)** — the `passcode-storage-key` record. It holds a random 128-byte **master password** encrypted with your passcode; the actual wallet records (`wallet-storage-key`) are encrypted with that master password. Cracking this line yields your passcode, and the master password then decrypts the rest **offline** — the extractor never touches `wallet-storage-key` (it is uncrackable by design).

Version 2.x migrates 1.x on first unlock, but stale LevelDB entries keep the old records — so the extractor scans for both eras and dedupes.

## What it does

- Finds Ronin extension storage automatically — works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.) under `Local Extension Settings`, plus Firefox's `storage.js` (`browser-extension-data/ronin-wallet@axieinfinity.com`).
- Emits one hash per vault found (1.x and 2.x records can yield one line each), labeled `[Mode] 90024`.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (copies the LevelDB folder first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
- Windows, macOS or Linux. No third-party packages.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close the browser if extraction reports copy failures.
2. Open a terminal in this directory and run:

   ```
   python extractor.py
   ```

3. Choose a mode with the up/down arrow keys and press Enter:

   ```
   Select mode: (up/down, Enter)
   > Auto (recommended)
     Manual
   ```

4. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the extension storage directory (or a Firefox `storage.js`).
5. The hash line(s) are saved to `ronin-hash.txt` next to the script and labeled with their `[Mode]` (`90024`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Ronin Wallet installations detected"** — the extension must have been used on this machine. Portable browsers and modern Firefox's IndexedDB storage are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **Only wallet-storage-key records are present** — those are encrypted with a random master password and cannot be cracked directly; the crackable line comes from `passcode-storage-key` (2.x) or `encryptedVault` (1.x).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory or `storage.js`, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
