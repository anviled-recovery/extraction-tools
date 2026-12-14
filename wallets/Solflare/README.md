# <img width="28" height="28" alt="solflare_logo" src="https://avatars.githubusercontent.com/u/89903469?v=4" /> Solflare extractor

Extracts a hash from a local Solflare wallet (browser extension storage: `Local Extension Settings\bhhhlbepdkbapadjdnnojkbgioiodbic` in Chrome, Brave, Edge or any Chromium browser). Cracked with our custom hashcat module:

| Mode | Shape | Meaning |
| --- | --- | --- |
| `90019` | prefix | **Seedless**: salt + nonce + 16-byte MAC + only the FIRST 32 BYTES of the vault ciphertext (vault-JSON prefix check). The full encrypted vault never leaves your machine. |

## How Solflare protects your wallet

The vault JSON (all wallets and the mnemonic) is sealed with **NaCl secretbox (XSalsa20-Poly1305)** under a **PBKDF2-HMAC-SHA256** key. The password preprocessing changed across eras — the hash line carries the era (`$solflare$<ver>$...`) and the module handles both automatically:

| Era (`ver`) | Records | PBKDF2 input | Iterations |
| --- | --- | --- | --- |
| `1` | `solflaredata` (old extension, 2020–2024) | `base58(SHA-512(password))` | stored in vault (typically 100000) |
| `2` | `walletdata` (extension ≥2.35, ~2025+) | the password itself | stored in vault (typically 600000) |

The hash contains only the salt, nonce and a 48-byte verification fragment. Our module derives the key and checks the decrypted prefix is vault-shaped JSON (`{"wallets"`, `{"entities"`). After the password is found, at most a fragment of the vault structure is exposed — never the seed.

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. — and with Firefox (IndexedDB storage in the Firefox profile).
- Finds Solflare extension storage automatically in every detected Chromium profile (`Local Extension Settings\bhhhlbepdkbapadjdnnojkbgioiodbic`) and in every Firefox profile that has the extension (Windows, macOS, Linux).
- Handles **all eras**: old base64 records, ancient base58-encoded records, and the current plain-password scheme.
- When the stored **`solflarexpass` recovery key** is present, the extractor unlocks the vault **on the spot and shows your seed phrase** — no cracking needed.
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

4. **Auto**: the extractor scans the detected Solflare storage. **Manual**: a folder-selection window opens — pick the extension storage folder.
5. The hash line(s) are saved to `solflare-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is labeled with its `[Mode]` (`90019`).
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Solflare installations detected"** — the Solflare extension must have been used on this machine. If the browser profile lives in an unusual place, run again and choose **Manual**.
- **"no password-protected Solflare vault found"** — that profile has no vault stored (wallet never set up or already removed). The same wording appears for a Firefox profile whose records hold no vault.
- **A stored recovery key (xpass) was found** — the extractor unlocks the vault on the spot and **shows your seed phrase directly on the screen**. Write it down and keep it safe.
- **The browser was running** — close it completely and run the extractor again; a locked database can hide the vault.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory or record file, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
