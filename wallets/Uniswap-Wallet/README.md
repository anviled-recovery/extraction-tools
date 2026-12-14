# <img width="28" height="28" alt="uniswap_wallet_logo" src="https://avatars.githubusercontent.com/u/36115574?v=4" /> Uniswap Wallet extractor

Extracts a hash from the Uniswap Wallet browser extension. Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90042` | `$uniswap$[rounds=N$]<salt>$<iv>$<first 32 ct bytes>` | **Seedless**: only the KDF parameters and a 32-byte ciphertext sample — verification is a structural witness, the rest of the phrase never leaves your machine |

## How Uniswap Wallet protects your seed

Each mnemonic lives in its own chrome.storage record (`com.uniswap.web.mnemonic.<0xADDRESS>`): **PBKDF2-HMAC-SHA256** (iterations from the record, 100000 in current versions) + **AES-256-GCM** (12-byte IV). The plaintext is the BIP39 words joined by single spaces — that shape is the witness; no seed material in the hash line.

## What it does

- Finds Uniswap storage automatically (`nnpmfplkfogfpmcngplhnbdnnilmcdcg`) — scans profile `Local Extension Settings` LevelDBs; works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.).
- Reads every `com.uniswap.web.mnemonic.*` record and emits one hash per distinct mnemonic, labeled `[Mode] 90042`.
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the extension storage directory (`Local Extension Settings\nnpmfplkfogfpmcngplhnbdnnilmcdcg`).
4. The hash line(s) are saved to `uniswap-hash.txt` next to the script and labeled with their `[Mode]` (`90042`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Uniswap Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no Uniswap mnemonic records found"** — the profile has no mnemonic record (Uniswap was never set up there, or the wallet is passkey-based, which has no password to crack).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
