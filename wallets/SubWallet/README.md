# <img width="28" height="28" alt="67776836b7bb65a0266b5550_Subwallet(1)" src="https://github.com/user-attachments/assets/59937ce4-98ec-48e0-a7a8-90b134f09ee4" /> SubWallet extractor

Extracts hashes from the SubWallet browser extension (Polkadot / EVM). Cracked with our custom hashcat module and the stock one:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90043` | `$polkadot$<salt>$<N>$<p>$<r>$<nonce>$<first 16 ct bytes>` | **Seedless**: per-account pkcs8 vaults (scrypt 32768 or 131072 + XSalsa20) — same proven format as our PolkadotJS extractor |
| `3200` | `$2a$06$…` / `$2b$06$…` (bcrypt cost 6) | **Seedless**: master-password verifier (`keyring:subwallet`), stock hashcat mode — ~500x cheaper than the per-account scrypt |

## How SubWallet protects your wallet

Every account is one `account:0x<hex public key>` record in the extension's `chrome.storage.local`, holding a polkadot-js **pkcs8 v3 JSON**: scrypt (N=2^15 before ~2025-08, N=2^17 after) + **XSalsa20-Poly1305** over the account blob. The plaintext always begins with the constant 16-byte DER pkcs8 header, so 16 ciphertext bytes verify a password at 2^-128 — **no seed material** in the hash line.

Since 2023-04 SubWallet uses a **master password**: all new accounts are encrypted with it, and a **bcrypt (cost 6)** verifier sits under `keyring:subwallet`. Cracking the bcrypt (fast) gives you the master password, which opens every master-password account. Older accounts (2022–2023) keep per-account passwords and only have the scrypt path.

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. — and with Firefox (IndexedDB storage in the Firefox profile).
- Finds SubWallet storage automatically (`onhogfjeacnfoofkfgppdlbmlmnplgbn` under `Local Extension Settings`) in Chrome-family browsers, plus every Firefox profile that holds SubWallet records.
- Emits **one hash line per profile**: the newest keyring bcrypt verifier when present (labeled `[Mode] 3200` — it checks the same master password as every account and cracks ~500x cheaper than the per-account scrypt records), otherwise the newest account record (`[Mode] 90043`). `--all-records` emits every account and every record version.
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
4. The hash line(s) are saved to `subwallet-hash.txt` next to the script and labeled with their `[Mode]`. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No SubWallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"account …: not password-protected (skipped)"** — that account was created without a password (or is a watch-only account); there is nothing to crack.
- **No bcrypt line extracted** — the wallet is from the per-account era (before 2023-04) or the master password was never set; the per-account scrypt lines are the targets then.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--all-records` | Emit every account and every keyring record version instead of one line per profile |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. Both modes carry only KDF parameters, salt, nonce and 16 bytes of ciphertext — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
