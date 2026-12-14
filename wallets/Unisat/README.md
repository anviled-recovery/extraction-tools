# <img width="28" height="28" alt="unisat_wallet_logo" src="https://avatars.githubusercontent.com/u/125119198?v=4" /> UniSat extractor

Extracts a hash from the UniSat Wallet browser extension. Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90033` | `$unisat-short$[rounds=N$]<salt>$<iv>$<first 32 ct bytes>` | **Seedless**: only the KDF parameters and a 32-byte ciphertext sample — verification is a structural witness, the rest of the vault never leaves your machine |
| `90033` | `$unisat-short$<salt>$<iv>$<20-byte blob>` | The era-A `booted` flag — the whole 20-byte blob (4 ct bytes + 16-byte GCM tag), verified against the full 128-bit tag |

## How UniSat protects your seed

UniSat's vault crypto is a byte-identical MetaMask fork. The wallet state lives in **chrome.storage.local** (record `keyringState` -> `booted` / `vault`): the browser-passworder container `{data, iv, salt, iterations?}` — **PBKDF2-HMAC-SHA256** + **AES-256-GCM**, salt 32 bytes, iv 16 bytes.

| Era | Iterations | Notes |
| --- | --- | --- |
| legacy (v1.0.1 – 1.7.5) | 10000 | `booted` is the 4-byte string `"true"` (20-byte blob, full-tag line) |
| mid (v1.7.6 – 1.7.17) | 10000 | adds `boostValue`; `booted` becomes a longer marker (skipped — the vault sample is enough) |
| current (v1.7.19+) | 600000 | the payload carries an explicit `iterations` field, which goes into the hash line as `rounds=` |

The `vault` plaintext is a MetaMask-style keyring array (`[{"type":"HD Key Tree",...}`) — that shape is the witness; no seed material in the hash line.

## What it does

- Finds UniSat storage automatically (`ppbibelpcjmhbdihakflkdcoccbgbkpo`) — scans profile `Local Extension Settings` LevelDBs; works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.).
- Reads the `keyringState` record and emits one hash per usable blob: the era-A `booted` flag (full-tag line) and the `vault` sample, labeled `[Mode] 90033`.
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the extension storage directory (`Local Extension Settings\ppbibelpcjmhbdihakflkdcoccbgbkpo`).
4. The hash line(s) are saved to `unisat-hash.txt` next to the script and labeled with their `[Mode]` (`90033`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No UniSat Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no UniSat vault records found"** — the profile has no vault (UniSat was never set up there, or the wallet was reset).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The hash is the KDF parameters and **32 bytes of ciphertext** (or the 20-byte `booted` blob): a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
