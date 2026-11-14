# <img width="28" height="28" alt="Exodus_symbol(1)" src="https://github.com/user-attachments/assets/567302f1-1e14-4db5-a9ef-cf8fddc37391" /> ExodusWeb3 extractor

Extracts an `EXODUS:...` hash from the **Exodus Web3 browser extension** (Chrome, Edge, Brave, Opera, Vivaldi, and other Chromium browsers). Compatible with **hashcat mode 28200** (`Exodus Desktop Wallet (scrypt)`).

## How the extension protects your wallet

The extension stores its password-protected seed under the `!wallet!seed` key in its LevelDB storage — a base64 **SECO container** (the same secure-container format Exodus uses on desktop):

- Your password goes through **scrypt** (N=16384, r=8, p=1) to derive a wrapping key.
- That key unwraps an **AES-256-GCM "blob key"**, which in turn decrypts the actual seed blob.

The extractor emits only the **wrapped blob key + its GCM tag** (+ salt/params): the encrypted seed blob itself is NOT part of the hash and never leaves your machine.

## What it does

- Finds the extension automatically in every Chromium browser profile (`Local Extension Settings`), labeled by browser and profile name.
- Validates the container's **SHA-256 checksum** before extracting — corrupted data is rejected with a clear note.
- Interactive menu: no command-line knowledge needed.
- Reads wallet files **read-only** and never modifies them. Works fully offline and transmits nothing.
- Supports Windows or macOS

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close the browser.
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

4. **Auto**: the extractor lists every browser profile where Exodus Web3 is installed. Pick one, or choose **All installations found**.
   **Manual**: a folder-selection window opens — pick the extension's storage folder.

5. The hash line(s) are printed in the terminal and saved to `exodusweb3-hash.txt` next to the script. Each hash is labeled with its `[Mode]`:

   | Mode | Meaning |
   | --- | --- |
   | `28200` | Exodus wallet (scrypt), hashcat's stock mode |

6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Exodus Web3 installations detected"** — the extension must be installed and used in a browser profile on this machine. If it lives in a portable or unusual browser, run again and choose **Manual**.
- **"no password-protected seed found"** — that wallet has no password (or the storage is empty); nothing to crack.
- **"container corrupted — checksum validation failed"** — the stored container is damaged; contact us.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific extension storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

**Never send the extension's storage folder or LevelDB files.** They contain your encrypted seed; the hash contains only the wrapped key-encryption-key needed to test password candidates. The extracted hash cannot be used to recover your seed phrase or private keys — with or without the password.
