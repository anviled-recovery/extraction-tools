# <img width="28" height="28" alt="talisman_logo" src="https://avatars.githubusercontent.com/u/86999118?v=4" /> Talisman extractor

Extracts hashes from the Talisman browser extension (Polkadot / EVM). Cracked with our custom hashcat modules:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90053` | `$talisman$1$<salt>$<iv>$<first 16 ct bytes>` | **Seedless**: current (T2) vault verifier, plain-password era |
| `90052` | `$talisman$<2-5>$<bcrypt salt>$<salt>$<iv>$<first 16 ct bytes>` | **Seedless**: T2 vault verifier, bcrypt-hashed password eras |
| `90054` | `$talcheck$<rounds>$<salt>$<iv>$<first 16 ct bytes>` | **Seedless**: legacy (T1) auth check, plain-password era |
| `90055` | `$talcheckb$<2-5>$<rounds>$<bcrypt salt>$<salt>$<iv>$<first 16 ct bytes>` | **Seedless**: T1 auth check, bcrypt-hashed password eras |
| `90043` | `$polkadot$<salt>$<N>$<p>$<r>$<nonce>$<first 16 ct bytes>` | **Seedless**: per-account pkcs8 vaults, plain-password era — same proven format as our PolkadotJS/SubWallet extractors |
| `90056` | `$polkadotb$<2-5>$<bcrypt salt>$<salt>$<N>$<p>$<r>$<nonce>$<first 16 ct bytes>` | **Seedless**: per-account pkcs8 vaults, bcrypt-hashed password eras |

## How Talisman protects your wallet

Talisman always had one wallet password, but the *transform* applied to it changed over the years: plain (trimmed), then **bcrypt (cost 13)** of the trimmed password, then bcrypt without trimming. The bcrypt string's prefix also changed with the wallet's bcryptjs dependency — `$2a$` (2022-09 → 2026-06-17, the majority of wallets) vs `$2b$` (after). The extractor reads all of this from the `password` record and labels each line with the right era.

Three seedless targets exist, and none of their hash lines carries any key material:

- **Current vault (T2, since 2025-04)**: the `keyring` record's `passwordCheck` encrypts the constant `PASSWORD_CHECK_PHRASE` (PBKDF2-HMAC-SHA256 100k over `base58(blake3(transformed))` + AES-256-GCM) — a 16-byte prefix verifies the password at 2^-128.
- **Legacy auth check (T1, 2023-04 → 2025-04)**: the `password` record's `check` is a passworder blob (PBKDF2-HMAC-SHA256 10k/900k + AES-256-GCM) over `{"secret":"<uuid>"}` — constant 11-byte prefix.
- **Legacy accounts (T1)**: polkadot-js **pkcs8** vaults (scrypt N=2^15 + XSalsa20) whose plaintext starts with the constant DER pkcs8 header.

Migrated wallets keep **both** generations in storage (legacy data is never deleted), so the extractor emits every applicable line — the wrong one simply never cracks.

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. — and with Firefox (IndexedDB storage in the Firefox profile). Finds Talisman storage automatically (`fijngjgcjhjmmpcmkeiomlglpeiijkld` under `Local Extension Settings`, or the extension's IndexedDB inside the Firefox profile).
- Emits the T2 verifier line when present, the T1 auth-check line when present, and one line per pkcs8 account, labeled `[Mode] 90052`–`90056`, `90053` or `90043`.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (copies the storage files first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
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
4. The hash line(s) are saved to `talisman-hash.txt` next to the script and labeled with their `[Mode]`. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Talisman installations detected"** — the extension must have been used on this machine. Portable browser installs are not auto-detected — run again and choose **Manual**.
- **"no Talisman keyring record found"** — the wallet may be empty or never set up, or the profile is elsewhere (try Manual). If only a legacy (pre-2025-04) vault is present, the T1 auth-check and pkcs8 lines are emitted instead.
- **"keyring: passwordCheck is null"** — the wallet has no password set; there is nothing to crack.
- **"N pkcs8 account(s) found but the 'password' record is missing"** — rare storage corruption; contact us — we will guide you through a manual extraction.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. Every line carries only KDF parameters, salts, nonces and 16 bytes of ciphertext — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
