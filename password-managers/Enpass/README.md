# <img width="28" height="28" alt="image" src="https://github.com/user-attachments/assets/21d48bb3-23bb-40e6-9e76-97c85cc8d795" /> Enpass extractor

Extracts a hash from the Enpass 6 vault (`vault.enpassdb` — a SQLCipher-encrypted SQLite database, fully offline). Cracked with a stock hashcat module (no custom module needed):

| Mode | Format | Meaning |
| --- | --- | --- |
| `24600` | `SQLCIPHER*3*320000*<16-byte salt>*<16 encrypted bytes>*<16 encrypted bytes>` | **Enpass 6 (SQLCipher, PBKDF2-HMAC-SHA512, 320,000 iterations)** — decrypting the database header with the right password reveals bytes every SQLite file must contain; a wrong password scrambles them |

## How Enpass protects your vault

Your master password never sits in the file. Enpass stretches it through **PBKDF2-HMAC-SHA512 with 320,000 iterations** together with a random 16-byte salt stored at the very start of the vault file, and uses the result directly as the encryption key of a **SQLCipher** database (AES-256 page encryption).

The vault's first page carries everything needed to *test* a password without revealing it: the salt, plus a small encrypted sample of the database header. Every SQLite header contains a run of fixed zero bytes at a known position, so a candidate password can be verified against that sample — no vault entries are ever read. The extractor emits only the salt, the KDF parameters and 48 file bytes — a harmless sample that can verify a password but exposes nothing on its own.

Coverage notes (the honest limits):

- **Keyfile**: Enpass lets you add an extra keyfile (a `.enpasskey` file you keep yourself) on top of the master password. A vault protected this way **cannot be cracked without the keyfile** — and keyfile usage is not recorded inside the vault, so the extractor cannot tell for sure. As a hint, it warns when a `.enpasskey` file sits next to the vault; if you ever enabled one, tell us in the inquiry and include the keyfile.
- **Enpass 5 and older** used a different key derivation (PBKDF2-HMAC-SHA1, 64,000 iterations). This extractor emits the Enpass 6 line only — contact us if your vault dates back to Enpass 5.
- **Early Enpass 6** (vaults created around 2018) used 100,000 iterations instead of 320,000. The file does not record the count, so the extractor emits the current value; if cracking fails but you are sure of the era, tell us — the iteration count is part of the hash line and can be adjusted.

## What it does

- Finds your vaults automatically: the default Enpass data folder (`Documents/Enpass` — e.g. `Vaults/primary/vault.enpassdb`) on Windows, macOS and Linux, plus the usual document and cloud-sync folders (Desktop, Downloads, Dropbox, OneDrive) — and always offers a **Manual** file picker.
- Emits exactly one hash line per vault, labeled `[Mode] 24600`.
- Warns when a `.enpasskey` keyfile is found next to a vault.
- Interactive menu: no command-line knowledge needed. Reads files **read-only**, works fully offline, and transmits nothing.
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

3. **Auto**: the extractor lists the detected vaults — pick one or all. **Manual**: a file-selection window opens — pick your `vault.enpassdb` file (typing a folder path scans it for vaults).
4. The hash line(s) are saved to `enpass-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No Enpass vaults detected on this machine."** — no vault was found in the default Enpass data folder or the common document/cloud folders. Run again and choose **Manual** to point at the vault file directly (custom vault locations are not auto-detected).
- **"file too small to be an Enpass vault (… bytes)"** — the selected file is truncated or is not a vault. Make a fresh copy of the original `vault.enpassdb` and try again.
- **"a .enpasskey keyfile was found next to …"** — the vault likely also requires the keyfile; the hash alone cannot be cracked without it. Mention the keyfile in your inquiry.
- **"could not read (…)"** — the file could not be opened (permissions or it is locked). Copy the vault to another folder and run against the copy.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific `.enpassdb` file (or a folder of them), skip the menu |
| `--all` | Extract from every detected vault without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the vault file itself — only the hash line. The line carries the KDF parameters, the random salt and a short encrypted sample of the database header — a harmless sample that can verify a password but exposes nothing on its own.
