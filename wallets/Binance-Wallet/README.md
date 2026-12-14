# <img width="28" height="28" alt="binance_wallet_logo" src="https://avatars.githubusercontent.com/u/69836600?v=4" /> Binance Wallet extractor

Extracts a hash from the Binance Wallet browser extension (and the legacy Binance Chain Wallet). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90038` | `$binance$[rounds=N$]<salt>$<iv>$<first 32 ct bytes>` | **Seedless**: only the KDF parameters and a 32-byte ciphertext sample — verification is a structural witness, the rest of the vault never leaves your machine |

## How Binance Wallet protects your seed

Both wallet generations use the browser-passworder container: **PBKDF2-SHA256** + **AES-256-GCM**, salt 32 bytes, iv 16 bytes.

| Era | Extension (id) | Records | Iterations |
| --- | --- | --- | --- |
| B (current) | Binance Wallet (`cadiboklkpojfamcoggejbbdjcoiljjk`) | `keyring-vault` (JSON string + `keyMetadata`) | 600000 (read from `keyMetadata`) |
| A (legacy) | Binance Chain Wallet (`fhbohimaelbohpjbbldcngcnapndodjp`) | `new-vault` / `vault` (plain object) | 10000 |

The era-B plaintext is a keyring array (`[{"type":"hd",...}`), the era-A plaintext starts `{"accounts":[{"id":"` — those shapes are the witness; no seed material in the hash line.

## What it does

- Finds Binance storage automatically (both extension ids) — scans profile `Local Extension Settings` LevelDBs; works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.).
- Reads the `keyring-vault`, `new-vault` and `vault` records and emits one hash per distinct vault, labeled `[Mode] 90038`.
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the extension storage directory (`Local Extension Settings\<extension id>`).
4. The hash line(s) are saved to `binance-hash.txt` next to the script and labeled with their `[Mode]` (`90038`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Binance Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no Binance vault records found"** — the profile has no vault (the wallet was never set up there, or it was reset).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
