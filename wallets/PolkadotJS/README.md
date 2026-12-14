# <img width="28" height="28" alt="polkadotjs_logo" src="https://avatars.githubusercontent.com/u/33775474?v=4" /> PolkadotJS extractor

Extracts a hash from the polkadot{.js} browser extension (Polkadot / Kusama). Cracked with our custom hashcat modules:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90043` | `$polkadot$<salt>$<N>$<p>$<r>$<nonce>$<first 16 ct bytes>` | **Seedless**: scrypt era (extension 2020-08+, v3 JSON) — N=32768 until 2025-06, N=131072 after; params travel in the line |
| `90044` | `$polkadot1$<nonce>$<first 16 ct bytes>` | **Seedless**: legacy no-KDF era (extension 2019-05 → 2020-08, keyring 2.x, v2 hex JSON) — the key is the passphrase itself, zero-padded to 32 bytes |

## How polkadot{.js} protects your wallet

Every account is one `account:<address>` record in the extension's `chrome.storage.local`, holding a pkcs8 JSON blob encrypted with **XSalsa20-Poly1305** (NaCl secretbox):

- **scrypt era (current)**: the secretbox key is the first 32 bytes of **scrypt** (dkLen 64; N=2^15 before 2025-06, N=2^17 since, r=8, p=1) over the password. The blob carries its own salt and scrypt parameters.
- **Legacy era (2019–2020)**: no KDF at all — the password bytes themselves, truncated or zero-padded to 32, are the secretbox key.

The plaintext always begins with the constant 16-byte DER pkcs8 header `30 53 02 01 …`. XSalsa20 is a stream cipher, so those 16 ciphertext bytes alone verify a password with 2^-128 false-positive resistance — no Poly1305 tag, no full blob, and **no seed material** ever leaves your machine.

Accounts without a password (`type: none`), watch-only and Ledger/hardware accounts carry no hash and are skipped with a note.

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. — and with Firefox (IndexedDB storage in the Firefox profile).
- Finds polkadot{.js} storage automatically (`mopnmbcafieddcagagdcbnhejhlodfdd` under `Local Extension Settings`) in Chrome-family browsers, plus every Firefox profile that holds polkadot{.js} account records.
- Emits one hash per account, labeled `[Mode] 90043` or `[Mode] 90044`. Old accounts keep their era until the password is changed — a long-untouched 2019–2020 account can still be legacy.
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
4. The hash line(s) are saved to `polkadotjs-hash.txt` next to the script and labeled with their `[Mode]`. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No polkadot{.js} installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"account …: not password-protected (skipped)"** — that account was created without a password; there is nothing to crack.
- **"account …: bad scrypt params"** — the blob's KDF parameters are outside what the wallet itself accepts; contact us, we will look manually.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. Both modes carry only salt/KDF parameters, the nonce and 16 bytes of ciphertext — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
