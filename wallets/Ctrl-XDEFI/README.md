# <img width="28" height="28" alt="unnamed(2)" src="https://github.com/user-attachments/assets/ae133663-2b03-43b7-808c-cf09b6592682" /> Ctrl Wallet extractor

Extracts hashes from the Ctrl Wallet browser extension (multichain, formerly XDEFI — shut down 2026-08-19). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90057` | `$ctrl$<c>$<salt>$<iv>$<first 32 ct bytes>` | **Seedless**: mnemonic keystore — 32 bytes decrypt to a bip39 canary (lowercase words + spaces) |

## How Ctrl protects your wallet

The wallet keeps a **keystore** for the recovery phrase: **PBKDF2-HMAC-SHA256** (iteration count travels in the keystore — 262,144 in the wallet's own fork, 600,000 in current upstream xchain-crypto) → **AES-128-CTR** over the raw mnemonic, plus a blake2b MAC over the whole ciphertext.

We deliberately do **not** use the MAC: it would require the full encrypted phrase in the hash line (real key material — never acceptable). Instead the line carries only the first 32 ciphertext bytes, which decrypt to the start of the phrase: lowercase bip39 words separated by spaces. That "canary" verifies a password while exposing nothing on its own. Both the current `ctrl-keystore` (v3) and legacy XDEFI `xchain-keystore` (v1) containers are recognized — same crypto, different label.

## What it does

- Finds Ctrl/XDEFI storage automatically (`hmeobnfnfcmdkdcmlblgagmfpfboieaf` under `Local Extension Settings` — the extension id survived the rebrand) — works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.).
- Emits one hash line per keystore, labeled `[Mode] 90057`. Keystores are hunted through the whole `persist:root` state, however deeply nested.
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
4. The hash line(s) are saved to `ctrl-hash.txt` next to the script and labeled with their `[Mode]`. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Ctrl Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"no Ctrl/XDEFI keystore found"** — the wallet was never set up on this profile, or the profile is elsewhere (try Manual). If the extension was already uninstalled but its profile folder remains, point Manual at the `Local Extension Settings/hmeobnfnfcmdkdcmlblgagmfpfboieaf` directory directly.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The line carries KDF parameters, salt, iv and 32 bytes of ciphertext — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
