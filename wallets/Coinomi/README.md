# <img width="28" height="28" alt="coinomi_logo" src="https://avatars.githubusercontent.com/u/7957039?v=4" /> Coinomi extractor

Extracts a hash from a local Coinomi wallet (`*.wallet` protobuf files). Compatible with hashcat mode `27700` and JtR `--format=multibit`.

| Mode | Format | Meaning |
| --- | --- | --- |
| `27700` | `$multibit$3*<N>*<r>*<p>*<salt>*<data>` | **Seedless**: scrypt params + 8-byte salt + only the LAST 32 BYTES of the encrypted master key (padding check) |

## How Coinomi protects your wallet

Every Coinomi wallet (Android, Desktop, iOS — all eras since 2014) is a bitcoinj-derived protobuf. The master key is encrypted with **AES-256-CBC** under a **scrypt** key (per-wallet N/r/p, defaults 16384/8/1, per-wallet 8-byte salt) derived from your password, which is first encoded as UTF-16BE.

The hash needs only the scrypt parameters, the salt and the **last 32 bytes** of the encrypted master key: hashcat verifies a candidate by decrypting the final block and checking the PKCS7 padding. No seed words and no key material are present in the hash.

## What it does

- Finds Coinomi Desktop wallets automatically (`%LOCALAPPDATA%\Coinomi`, `~/Library/Application Support/Coinomi`, `~/.coinomi`), one hash per wallet file.
- Shows each wallet's own name (it is stored unencrypted inside the file).
- Interactive menu: no command-line knowledge needed.
- Reads wallet files **read-only** and never modifies them. Works fully offline and transmits nothing.
- Windows, macOS or Linux.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close the Coinomi app.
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

4. **Auto**: the extractor lists the detected wallets. **Manual**: a file-selection window opens — pick a `.wallet` file or its folder. For the **Android** app, copy `wallets/*.wallet` (or the legacy `wallet` file) from the phone first (root required) and use **Manual**.
5. The hash line(s) are saved to `coinomi-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is labeled with its `[Mode]` (`27700`).
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Coinomi installations detected"** — Coinomi Desktop must have been used on this machine. For mobile wallets, copy the `.wallet` files from the device and choose **Manual**.
- **"wallet is not password-protected"** — that wallet has no password; nothing to crack. (Old password-less installs were auto-encrypted by Coinomi with the literal password `coinomi` — worth a try.)
- **Biometrics-protected mobile wallets** — these are locked by the phone's keystore, not by a password; they cannot be cracked this way.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific wallet file or directory, skip the menu |
| `--all` | Extract from every detected wallet without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet file itself — only the hash line. The hash is seedless by design: it contains the scrypt parameters, the salt and 32 bytes of verification material, no seed words and no private keys.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
