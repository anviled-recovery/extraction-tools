# <img width="28" height="28" alt="petra_logo" src="https://avatars.githubusercontent.com/u/99841612?v=4" /> Petra extractor

Extracts a hash from the Petra browser extension (Aptos). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90049` | `$petra$<salt>$<nonce>$<first 32 ct bytes>` | **Seedless**: the prefix covers only `{"0x` + address characters — public data |

## How Petra protects your wallet

The vault lives in `chrome.storage.local` as two records: `salt` (16-byte KDF salt, base58) and `encryptedAccounts` — a NaCl **secretbox (XSalsa20-Poly1305)** over `JSON.stringify` of the accounts map, keyed by **PBKDF2-HMAC-SHA256** (10,000 iterations).

The plaintext JSON starts with `{"0x` followed by the account address in lowercase hex — public data. XSalsa20 is a stream cipher, so the first 32 ciphertext bytes verify a password (≈2^-144 false-positive resistance) without the Poly1305 tag and **without any key material** in the hash line.

## What it does

- Finds Petra storage automatically (`ejjladinnckdgjemekebdpeokbikhfci` under `Local Extension Settings`) — works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.).
- Emits one hash per vault, labeled `[Mode] 90049`.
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
4. The hash line(s) are saved to `petra-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Petra Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"encryptedAccounts present but no salt record"** — the profile has only part of the vault (fresh install, never password-protected, or storage corruption); both records are required.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The line carries the KDF salt, the secretbox nonce and 32 bytes of ciphertext that decrypt to `{"0x…` — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
