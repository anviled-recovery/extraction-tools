# <img width="28" height="28" alt="xverse1691669184466(1)" src="https://github.com/user-attachments/assets/35e148a9-4f2c-4db3-b614-aeededfe779a" /> Xverse Wallet extractor

Extracts a hash from the Xverse browser extension (Bitcoin / Stacks). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90036` | `$xverse$b$<salt>$<iv>$<first 32 ct bytes>` | **Seedless**, era B (SeedVault): only the KDF salt, the IV and a 32-byte ciphertext sample — the sample decrypts to hex-encoded entropy, that shape is the witness |
| `90036` | `$xverse$c$<salt>$<iv>$<first 32 ct bytes>` | Same, era C (MasterVault, current): the sample decrypts to the vault JSON prefix |
| `90037` | `$xverse-a$<salt>$<salt16>$<hmac>$<ct>` | Legacy era A: two salts, the stored **HMAC-SHA256** verifier and the full ciphertext — no readable seed material |

> **Cracking requires hashcat v8.0.0 or newer** (argon2 support). This is the only extractor in the collection with that requirement.

## How Xverse protects your seed

Current eras derive the vault key the same way: **argon2id**(password, salt, t=3, m=65536, p=4) → the hex of that 16-byte hash is itself the **AES-256-GCM** key (a quirk: the argon2 salt is the 64 ASCII characters of the `passwordSalt` hex string). Era B encrypts the bip39 entropy as a hex string; era C encrypts the vault JSON `{"seedEncryptionKey":"…"}`.

| Era | Records | Extension versions |
| --- | --- | --- |
| A (legacy) | `persist:walletState` → `encryptedSeed` + DOM localStorage `salt` | v0.6 – v0.21 (2021-2022) |
| B (SeedVault) | `passwordSalt` + `encryptedKey` | v0.22 – v0.49 |
| C (MasterVault) | `vault::passwordSalt` + `vault::encryptionVault` | v0.50+ (current) |

The legacy era A chains **argon2i** → hex → **PBKDF2-HMAC-SHA512** (100000 iterations) → AES-128-CBC, and stores an **HMAC-SHA256** of the ciphertext — that HMAC is the verifier. Note: era-A wallets are migrated to era B on their first login in any modern extension version, so era-A lines mostly appear for wallets untouched since early 2022. Era-A lines go to a separate file (`xverse-a-hash.txt`) because they are a different hashcat mode.

## What it does

- Finds Xverse storage automatically: Chrome / Brave / Edge / other Chromium browsers (`idnnbdplmphpflfnlkomgpfbpcgelopg`) — scans profile `Local Extension Settings` LevelDBs, plus the profile's DOM `Local Storage` for the legacy era.
- Reads the era-A/B/C records and emits one hash per vault, labeled with its `[Mode]` (`90036` or `90037`), split into `xverse-hash.txt` (eras b/c) and `xverse-a-hash.txt` (era a).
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the extension storage directory (`Local Extension Settings\idnnbdplmphpflfnlkomgpfbpcgelopg`).
4. The hash line(s) are saved to `xverse-hash.txt` (and possibly `xverse-a-hash.txt` for the legacy era) next to the script and labeled with their `[Mode]` (`90036` or `90037`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Xverse Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no Xverse vault records found"** — the profile has no vault (Xverse was never set up there, or the wallet was reset).
- **"passwordSalt record found but no encryptedKey"** (or vice versa) — the storage is incomplete; if the wallet works in the browser, close the browser fully and run again so the latest records are flushed to disk.
- **"persist:walletState record found but no localStorage salt"** — the legacy-era blob exists but the DOM localStorage `salt` was not found next to it (the profile folder was copied incompletely, or the wallet already migrated to a newer era — in that case the era-b/c line is the one to use).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The hash is the KDF salt, the IV and **32 bytes of ciphertext**: a harmless sample that can verify a password but exposes nothing on its own.
