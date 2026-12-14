# <img width="28" height="28" alt="Jaxx Liberty" src="https://avatars.githubusercontent.com/u/45626217?v=4" /> Jaxx Liberty extractor

Extracts a hash from the Jaxx Liberty wallet — desktop app, Chromium browser extension, or mobile backup (multi-chain: Bitcoin, Ethereum, and dozens more). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90060` | `$jaxx$v1$<salt>$<iv>$<first 12 ct bytes>` | **Seedless**: the prefix decrypts to 12 lowercase hex characters (the start of the BIP-39 entropy hex string) — a wrong password matches at ≈2⁻⁴⁸, 80+ bits of the seed stay hidden |

## How Jaxx Liberty protects your wallet

Jaxx Liberty (2019–2023) offers an optional **security password**. When set, your wallet's BIP-39 seed (as its hex-encoded entropy) is encrypted with **PBKDF2-HMAC-SHA256** (5,000 iterations, 12-byte salt) → **AES-256-GCM** (12-byte iv), and the result is stored as a small JSON record (`et`/`iv`/`sb`, base64) in the app's localForage IndexedDB.

AES-GCM encrypts as a stream cipher, so the first 12 ciphertext bytes only depend on the key, the iv, and the first 12 plaintext characters — which are lowercase hex digits by construction. That tiny prefix is enough to verify a password candidate, while the GCM tag and the rest of the ciphertext (80+ bits of the seed) never leave your machine. Changing or removing the password rewrites the one stored record, so there is exactly one current record per installation — and that is the one the extractor emits.

Three cases are **not** password-cracking jobs, and the extractor tells you instead of emitting a hash:

- **No security password was set** — Jaxx Liberty then encrypts with a built-in constant password. Recovery is a direct decryption; contact us.
- **Jaxx classic (pre-2019)** — the old app encrypted with a publicly known key. Also a direct decryption; contact us.
- **A rare fallback variant** (record with hex `iv`/`saltBuffer`/`encryptedTextBuffer`/`tag` fields, seen only on some old mobile WebViews) — not covered by the standard module; contact us.

Jaxx Liberty was discontinued in 2023, so these formats are final — what the extractor reads today is what the last release wrote.

## What it does

- Finds Jaxx Liberty storage automatically: the desktop app (`com.liberty.jaxx/IndexedDB/file__0.indexeddb.leveldb` in the app-data folder) and the browser extension (`chrome-extension_cjelfplplebdjjenllpjcblmjkfcffne_0.indexeddb.leveldb` under `IndexedDB/`) in any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.). Old Jaxx classic localStorage is detected too, for guidance.
- Emits one hash line per installation (the newest record), labeled `[Mode] 90060`. Installations without a security password, classic-era records, and the rare fallback variant are reported as notes with instructions — never as useless hash lines.
- A phone backup also works: choose **Manual** and point it at the `storage-backup.json` file from the mobile app's data.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (copies the storage folder first, so a running app or browser cannot break the read). Works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the IndexedDB directory (or choose a `storage-backup.json` with `--dir`).
4. The hash line(s) are saved to `jaxx-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Jaxx Liberty installations detected on this machine"** — the wallet must have been used on this machine. Portable apps/browsers are not auto-detected — run again and choose **Manual**.
- **"no Jaxx Liberty wallet record found (the wallet may be empty or never set up)"** — the storage is there but holds no wallet record. If you did use this installation, contact us.
- **"this installation never had a security password …"** — the wallet was encrypted with Jaxx's built-in constant. No cracking needed — contact us and we will decrypt it directly.
- **"no security-password marker found …"** — same situation, but the marker itself is missing. If you never set a password, contact us for a direct decryption; if you DID set one, tell us and mention this message.
- **"rare fallback-encryption (Forge provider) record …"** — an uncommon variant from old mobile WebViews. Contact us — we handle it manually.
- **"Jaxx classic (pre-2019) record …"** — the old Jaxx used a publicly known key. Contact us — this is a direct decryption, not cracking.
- **"could not copy … — close the wallet/browser and run again"** — a file was locked by the running app. Close it and rerun.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory or `storage-backup.json`, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The line carries the KDF salt, the iv and 12 bytes of ciphertext — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
