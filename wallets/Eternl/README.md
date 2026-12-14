# <img width="28" height="28" alt="6323b693d4cecfb380d0fb16_public(1)" src="https://github.com/user-attachments/assets/03c7c03e-c33a-4ff8-839d-b24827b493ad" /> Eternl extractor

Extracts hashes from the Eternl browser extension (Cardano). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90045` | `$eternl$<rounds>$<salt>$<nonce>$<first 16 ct bytes>` | **Seedless**: prefix covers `xprv1` + 11 bech32 chars (55 of 256 bits) |

## How Eternl protects your wallet

Accounts live in an IndexedDB Dexie database (`eternl-<network>-wallet`). The password field is `wallet.rootKey.prv` = `salt(32) | nonce(12) | tag(16) | ciphertext` — **PBKDF2-HMAC-SHA512** (210,012 iterations current, 19,162 legacy) → **ChaCha20-Poly1305** over a bech32 `xprv1…` root key string.

ChaCha20 is a stream cipher, so the first 16 ciphertext bytes (decrypting to the constant `xprv1` prefix + bech32 charset) verify a password at ≈2^-95 — no Poly1305 tag and no key material in the hash line. The iteration count is read from the record's own version tag (`v:"1"` = 19,162 iterations, `v:"2"` = 210,012), so the extractor emits exactly one correctly-parameterized line per profile.

## What it does

- Finds Eternl storage automatically (`chrome-extension_kmhcihpebfmpgmihbkipmjlmmioameka_0.indexeddb.leveldb` under `IndexedDB/`) — works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.). Eternl's Firefox build was delisted by Mozilla — use Manual if you have it.
- Emits exactly one hash line per profile (the newest rootKey blob with the iteration count from its version tag), labeled `[Mode] 90045`. All Eternl accounts share the one vault password, so one account's hash is enough; LevelDB history of past password changes and re-imports is collapsed.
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
4. The hash line(s) are saved to `eternl-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Eternl installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"no Eternl rootKey records found"** — the wallet was never password-protected, or the profile is elsewhere (try Manual). Very old (pre-2023, CCVault-era) vaults use a different format — contact us.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific IndexedDB directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The line carries KDF parameters, salt, nonce and 16 bytes of ciphertext — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
