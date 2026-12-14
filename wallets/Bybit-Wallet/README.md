# <img width="28" height="28" alt="bybit1689607811915(1)" src="https://github.com/user-attachments/assets/043751c1-0014-4c41-b167-aed6b803dc57" /> Bybit Wallet extractor

Extracts a hash from the Bybit Wallet browser extension. Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90039` | `$bybit$<salt>$<iv>$<22-byte blob>` | The `booted` verifier — the whole 22-byte blob (6 ct bytes + 16-byte GCM tag), verified against the full 128-bit tag (2⁻¹²⁸) |
| `90039` | `$bybit$<salt>$<iv>$<first 32 ct bytes>` | The `vault` sample — **seedless**: only the KDF parameters and a 32-byte ciphertext sample |

## How Bybit Wallet protects your seed

Bybit uses a verbatim **browser-passworder 4.1.0**: **PBKDF2-SHA256** (always 10000 iterations — the code has no keyMetadata support) + **AES-256-GCM**, salt 32 bytes, iv 16 bytes. The wallet state lives in the chrome.storage record `keyringState`:

- `booted` = `encrypt(password, "true")` — a 22-byte blob; the cracker verifies its full GCM tag.
- `vault` = the keyring array (`[{"type":"HDKeyring",...}`) — the line carries a 32-byte ciphertext sample and the `[{"type":"` prefix is the witness.

No seed material in either line.

## What it does

- Finds Bybit storage automatically (`pdliaogehgdbhbnmkklieghmmjkpigpa`) — scans profile `Local Extension Settings` LevelDBs; works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.).
- Reads the `keyringState` record and emits the `booted` full-tag line and the `vault` sample, labeled `[Mode] 90039`.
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the extension storage directory (`Local Extension Settings\pdliaogehgdbhbnmkklieghmmjkpigpa`).
4. The hash line(s) are saved to `bybit-hash.txt` next to the script and labeled with their `[Mode]` (`90039`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Bybit Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no Bybit vault records found"** — the profile has no vault (Bybit was never set up there, or the wallet was reset).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--all-records` | Emit vault + booted and every record version instead of one line per profile |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
