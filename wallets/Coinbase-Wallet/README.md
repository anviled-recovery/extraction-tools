# <img width="28" height="28" alt="coinbase_wallet_logo" src="https://avatars.githubusercontent.com/u/18060234?v=4" /> Coinbase Wallet extractor

Extracts a hash from the Coinbase Wallet browser extension. Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90031` | `$coinbase-short$[rounds=N$]<salt>$<iv>$<first 32 ct bytes>` | **Seedless**: only the salt, IV and a 32-byte ciphertext sample — verification is a structural witness, the rest of the vault never leaves your machine |

## How Coinbase Wallet protects your seed

The encrypted mnemonic lives in the extension page's **localStorage** (not `chrome.storage`), record `CBStore.plaintext:multiAccountEncryptedMnemonic` (mirrored in the `walletExt` IndexedDB). **PBKDF2-HMAC-SHA256** derives the key and **AES-256-GCM** (12-byte IV, 16-byte tag) encrypts each account's phrase with its own fresh salt/IV. Two iteration eras:

| Era | Iterations | Record |
| --- | --- | --- |
| current (v3.x) | 300000 | `multiAccountEncryptedMnemonic` (multi-account map) |
| legacy (v2.x) | 100000 | `encryptedMnemonic` + `passwordSalt` + `passwordIv` |

The extractor reads `keyMetadata`-free records and labels legacy lines with a `rounds=100000` field. The plaintext is the raw BIP39 phrase (lowercase words + spaces) or a `"0x"`-hex private key — that shape is the witness; no MAC and no seed material in the hash line.

## What it does

- Finds Coinbase storage automatically (`hnfanknocfeofbddgcijnmhnfnkdnaad`) — scans the profile `Local Storage/leveldb` for `CBStore.plaintext:` records; works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.). Coinbase's Firefox build is delisted.
- Emits one hash per secret-bearing account (mnemonic and private_key), labeled `[Mode] 90031`.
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the profile's `Local Storage/leveldb` directory.
4. The hash line(s) are saved to `coinbase-hash.txt` next to the script and labeled with their `[Mode]` (`90031`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Coinbase Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no Coinbase vault records found"** — the profile has no `CBStore.plaintext:` records (Coinbase was never set up there). MPC / smart-contract-wallet accounts hold no secrets in this vault and are skipped by design.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
