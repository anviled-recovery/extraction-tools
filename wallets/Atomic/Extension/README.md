# <img width="28" height="28" alt="atomic_wallet_logo" src="https://avatars.githubusercontent.com/u/36169580?v=4" /> Atomic Wallet Extension extractor

Extracts a hash from the Atomic Wallet **browser extension**. (For the desktop app see the [Atomic Desktop](../Desktop-app/) extractor — a different vault format.) Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90035` | `$atomic-ext$2$<salt>$<iv>$<first 32 ct bytes>` | **Seedless**: only the KDF salt, the IV and a 32-byte ciphertext sample — verification is a structural witness, the rest of the secret never leaves your machine |
| `90035` | `$atomic-ext$1$<salt>$<iv>$<first 32 ct bytes>` | Same, legacy era (heavier scrypt) |

## How the Atomic extension protects your seed

The extension encrypts its chrome.storage records with its **SecureStorage**: **scrypt** (64-byte salt) + **AES-256-GCM** (16-byte IV, AAD = `iv || sha512("atomic-wallet-extension-auth")`), in a JSON container `{"iv","data","tag","salt","version"}`.

| Era | scrypt parameters | Container |
| --- | --- | --- |
| v1 (legacy) | N=32768, r=8, **p=3** | `version` absent (or `1`) |
| v2 (current) | N=16384, r=8, p=1 | `version: 2` |

The extractor reads the **`artifact`** record — it encrypts `sha256(sha256(mnemonic))` rendered as 64 lowercase hex characters, so the first 32 plaintext bytes are always `[0-9a-f]` — that shape is the witness (2⁻¹²⁸); no seed material in the hash line.

> **One era per file:** hashcat's scrypt engine needs a single cost per run, so the extractor writes v2 lines to `atomic-ext-hash.txt` and v1 lines (rare — they are re-encrypted as v2 on unlock) to `atomic-ext-v1-hash.txt`. Send both if both appear.

## What it does

- Finds Atomic storage automatically: Chrome / Brave / Edge / other Chromium browsers (`gjnckgkfmgmibbkoficdidcljeaaaheg`) — scans profile `Local Extension Settings` LevelDBs.
- Reads the `artifact` record and emits one hash per distinct vault, labeled `[Mode] 90035`, split into v1/v2 files.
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the extension storage directory (`Local Extension Settings\gjnckgkfmgmibbkoficdidcljeaaaheg`).
4. The hash line(s) are saved to `atomic-ext-hash.txt` (and possibly `atomic-ext-v1-hash.txt`) next to the script and labeled with their `[Mode]` (`90035`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Atomic Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no Atomic Wallet artifact records found"** — the profile has no vault (the extension was never set up there, or the wallet was reset).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the v2 (current-era) result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The hash is the KDF salt, the IV and **32 bytes of ciphertext**: a harmless sample that can verify a password but exposes nothing on its own.
