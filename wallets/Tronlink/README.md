# <img width="28" height="28" alt="ddda31ea01d2ab7567853262bf654f11b3ca7667(1)" src="https://github.com/user-attachments/assets/8abcda87-4bef-41d2-86f0-d8516017b153" /> TronLink extractor

Extracts a hash from the TronLink Wallet browser extension (`Local Extension Settings\ibnejdfjmmkpcnlpebklmnkoeoihofec` in Chrome, Brave, Edge or any Chromium browser — the same Chrome Web Store build is sideloaded everywhere; there is no Firefox version). Cracked with our custom hashcat modules:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90026` | `$tronlink1$<first 32 ct bytes hex>` | **Era A, seedless**: only a 32-byte ciphertext sample of the `accounts` record — verification is a JSON-prefix witness, the rest of the vault never leaves your machine |
| `90027` | `$tronlink2$<salt>$<iv>$<first 32 data bytes>` | **Era B, seedless**: salt + IV + a 32-byte ciphertext sample of the `data_accounts` record — same prefix-witness idea |

## How TronLink protects your wallet

The protection scheme changed completely between generations, and a migrated install can hold **both** records — the extractor reads both and emits one line per era:

- **Era A — TronLink v2/v3 (2018–2019)**, record `accounts`: a long lowercase hex string. It is the wallet JSON encrypted with **AES-256-CTR** under an **unsalted OpenSSL EVP_BytesToKey-MD5** key/IV (MD5(password) chained three times: the first two digests are the key, the third is the IV). No salt and a fast KDF — but the sample in the hash is still only 32 bytes.
- **Era B — TronLink 4.x**, record `data_accounts`: your password is first hashed as `sha256(password + "<trlk>")`, and the resulting hex string feeds the MetaMask **browser-passworder** container — **PBKDF2-HMAC-SHA256** (10000 iterations) derives the key, **AES-256-GCM** encrypts the vault, and the blob `{"data","iv","salt"}` (base64 fields) sits in `chrome.storage.local`.

Everything else in the storage (`common`, `compressed`, `accounts_backup`, settings) is ignored. The legacy **v1 `TronLink_WALLET` localStorage record (2018)** is a different scheme and is **not supported** — if that is all you have, contact us.

## What it does

- Finds TronLink extension storage automatically in every detected Chromium profile (Chrome `%LocalAppData%\Google\Chrome\User Data\<Profile>\`, Brave `...\BraveSoftware\Brave-Browser\User Data\<Profile>\`, Edge `...\Microsoft\Edge\User Data\<Profile>\`). Windows, macOS or Linux.
- Emits one hash per era found (`accounts` and `data_accounts` can yield one line each), labeled `[Mode] 90026` / `[Mode] 90027`, deduplicated.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (copies the LevelDB folder first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
- No third-party packages.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close the browser if extraction reports copy failures.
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

4. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the extension storage directory.
5. The hash line(s) are saved to `tronlink-hash.txt` next to the script and labeled with their `[Mode]` (`90026` or `90027`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No TronLink Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **Only `common` / `accounts_backup` records are present** — those hold no password-protected vault material; the crackable lines come from `accounts` (era A) and `data_accounts` (era B).
- **A very old (2018) wallet with only a `TronLink_WALLET` localStorage record** — that v1 scheme is unsupported; contact us for a manual extraction.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
