# <img width="28" height="28" alt="sui-mini(1)" src="https://github.com/user-attachments/assets/942ce933-b9b9-42f2-8737-babaa72f0686" /> Slush extractor

Extracts hashes from the Slush browser extension (Sui, ex-Sui Wallet by Mysten Labs). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90046` | `$slush$<rounds>$<salt>$<iv>$<first 16 ct bytes>` | **Seedless**: 13 constant bytes + ~18 bits of inner entropy (110 of 128 stay hidden) |

## How Slush protects your wallet

Every secret (mnemonic or imported key) is its own MetaMask-passworder-style record in an IndexedDB idb-keyval store (`mnemonic__<uuid>`, `imported__<uuid>`): **PBKDF2-HMAC-SHA256** (900,000 iterations since the Slush rebrand, 10,000 in the old Sui Wallet) → **AES-256-GCM**.

passworder JSON-stringifies its input, so the plaintext always starts with the 13 fixed bytes `"{\"data\":\"`. The extracted sample is capped at 16 bytes — beyond the constant prefix only ~3 base64 characters (≈18 bits) of the inner secret show, so even a successful crack cannot reveal the seed.

## What it does

- Finds Slush storage automatically (`chrome-extension_opcgpfmipidbgpenhmajoajpbobppdil_0.indexeddb.leveldb` under `IndexedDB/`) — works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.).
- Emits **one hash line per profile**, labeled `[Mode] 90046`. Slush encrypts every per-secret record (the mnemonic and each imported account) under the same vault password with its own salt, so a single verifier is enough — the extractor keeps the **newest** record (older record versions can still carry a stale pre-change password); `--all-records` emits every record if you ever need them.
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

3. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the IndexedDB directory.
4. The hash line(s) are saved to `slush-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Slush installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"no Slush vault records found"** — the wallet was never password-protected, or the profile is elsewhere (try Manual).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific IndexedDB directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--all-records` | Emit every per-secret record (mnemonic + each imported account) instead of one line per profile |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The line carries KDF parameters, salt, IV and 16 bytes of ciphertext — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
