# <img width="28" height="28" alt="hashpack_logo" src="https://avatars.githubusercontent.com/u/87255978?v=4" /> HashPack extractor

Extracts a hash from the HashPack browser extension (Hedera). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90047` | `$hashpack$<rounds>$<salt>$<iv>$<first 32 ct bytes>` | **Seedless**: the prefix covers `{"wallets":[` + public account metadata |

## How HashPack protects your wallet

The entire user-data object is encrypted as ONE MetaMask-passworder-style record in the extension's `localStorage` (key `userData`): **PBKDF2-HMAC-SHA256** (900,000 iterations current, 10,000 legacy — auto-detected via `keyMetadata`) → **AES-256-GCM**.

The plaintext JSON always starts with `{"wallets":[` — the fixed class field order — followed by public account metadata (account IDs, public keys). The actual secrets (`encPrivateKey`/`encMnemonic` fields) sit far beyond the extracted 32 bytes. AES-GCM is a stream cipher, so the prefix verifies a password without the GCM tag and **without any seed material** in the hash line.

## What it does

- Finds HashPack data automatically: scans browser profiles' shared `Local Storage/leveldb` for the `userData` record under the HashPack origin (`gjagmgiddbbciopjhllkdnddhcglnemk`) — works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.).
- Emits one hash per vault, labeled `[Mode] 90047`.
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

3. **Auto**: the extractor lists the detected browser profiles. **Manual**: a folder-selection window opens — pick the profile's `Local Storage/leveldb` directory.
4. The hash line(s) are saved to `hashpack-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No HashPack installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"no HashPack userData record found"** — the wallet was never password-protected, or the profile is in a location the scan did not cover (try Manual and pick the profile's `Local Storage/leveldb`).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--all-records` | Emit every userData record version instead of one line per profile |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The line carries KDF parameters, salt, IV and 32 bytes of ciphertext that decrypt to `{"wallets":[…` — public metadata only, no secrets.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
