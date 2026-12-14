# <img width="30" height="30" alt="martian1666886649686(1)" src="https://github.com/user-attachments/assets/67ad2372-e953-48df-b8c0-6f89d19a7190" /> Martian extractor

Extracts hashes from the Martian browser extension (Aptos & Sui). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90050` | `$martian$<prefix>$<salt>$<nonce>$<first 32 ct bytes>` | **Seedless**: prefix covers `{"mnemonic":"` + ~2 words (~27 of 128 bits) |

## How Martian protects your wallet

The vault sits in `chrome.storage.local` under `locked` — wrapped as `{passwordNonce, "<id>": record}` (current) or a flat record (legacy). Crypto: **PBKDF2-HMAC-SHA256** (100,000 iterations, 16-byte salt) → **XSalsa20-Poly1305** secretbox over a JSON starting `{"mnemonic":"`.

The quirk: the PBKDF2 password is **not** your password but `base64(SHA256(prefix ‖ password))`, where `prefix` is the vault's `passwordNonce` (or the hardcoded legacy string `lTWLBilOrB`). The prefix is public and travels inside the hash line — it selects the era.

Martian's website is gone and the project looks abandoned, but ~200K installs remain — those vaults are exactly what this extractor is for.

## What it does

- Finds Martian storage automatically (`efbglgofoippbgcjepnhiblaibcnclgk` under `Local Extension Settings`) — works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.).
- Emits one hash per vault entry, labeled `[Mode] 90050`.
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
4. The hash line(s) are saved to `martian-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Martian Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"no Martian locked record found"** — the wallet was never password-protected, or the record is in a browser/profile the scan did not cover (try Manual).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--all-records` | Emit every locked-vault record version instead of one line per profile |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The line carries the KDF salt, the nonce and 32 bytes of ciphertext that decrypt to `{"mnemonic":"…` plus about two seed-phrase words — over 100 of the seed's 128 bits stay hidden even after a successful crack.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
