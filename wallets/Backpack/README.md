# <img width="28" height="28" alt="6776d05ba9f535f7a790b370_Backpack(1)" src="https://github.com/user-attachments/assets/36213f06-0ed6-4ec7-b863-bfd42652a05f" /> Backpack extractor

Extracts a hash from a local Backpack wallet (browser extension storage: `Local Extension Settings\aflkmfhebedbjioipglgcbcmnbpgliof` in Chrome, Brave, Edge or any Chromium browser). Two output shapes, both cracked with our custom hashcat module:

| Mode | Shape | Meaning |
| --- | --- | --- |
| `90016` | prefix (default) | **Seedless**: salt + nonce + 16-byte tag + only the FIRST 32 BYTES of the vault ciphertext (JSON prefix check) |
| `90016` | full blob (`--stock`) | The complete secretbox blob, verified by its Poly1305 AEAD tag |

## How Backpack protects your wallet

The vault JSON (accounts, mnemonics, keys) is sealed with **NaCl secretbox (XSalsa20-Poly1305)** under a **PBKDF2-HMAC-SHA256** key derived from your password (iteration count is stored in the vault, typically 100000–600000). Newer (v3) vaults pre-hash the password as `"bp_sha256_" + base64(sha256(password))` before PBKDF2 — the hash line carries the vault version, and the module handles all versions (1/2/3) automatically.

- **Default prefix**: the hash contains only the salt, nonce and a 48-byte verification fragment. Our module derives the key and checks that the decrypted prefix has the right shape (vault JSON or mnemonic words). After the password is found, at most a few words of a phrase may be exposed — never the whole seed or private keys.
- **`--stock` full blob**: carries the whole encrypted vault and is verified by the AEAD tag. Only needed for guided support sessions.

## What it does

- Finds Backpack extension storage automatically in every detected Chromium profile (Windows, macOS, Linux).
- Interactive menu: no command-line knowledge needed.
- Reads wallet files **read-only** and never modifies them. Works fully offline and transmits nothing.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Fully close the browser (Chromium locks its LevelDB storage while running).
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

4. **Auto**: the extractor scans the detected Backpack storage. **Manual**: a folder-selection window opens — pick the extension storage folder.
5. The hash line(s) are saved to `backpack-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is labeled with its `[Mode]` (`90016`).
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Backpack installations detected"** — the Backpack extension must have been used on this machine. If the browser profile lives in an unusual place, run again and choose **Manual**.
- **"no password-protected Backpack vault found"** — that wallet has no password set; nothing to crack.
- **The browser was running** — close it completely and run the extractor again; a locked database can hide the vault.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific extension storage directory, skip the menu |
| `--all` | Extract from every detected vault without prompting |
| `--stock` | Emit the full-blob variant (AEAD tag verification) |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet's storage files themselves — only the hash line. The default (prefix) hash is seedless by design: it contains no seed words and no private keys, only a small verification fragment.
