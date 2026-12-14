# <img width="28" height="28" alt="A60595EC12C04739(1)" src="https://github.com/user-attachments/assets/11cb7b03-7b65-4fb6-8315-53f39bcd5c25" /> OKX Wallet extractor

Extracts a hash from the OKX Wallet browser extension. Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90032` | `$okx$<256\|512>$<rounds>$<suffix>$<salt>$<iv>$<first 32 ct bytes>` | **Seedless**: only the KDF parameters, the machine suffix and a 32-byte ciphertext sample — verification is a structural witness, the rest of the vault never leaves your machine |

## How OKX Wallet protects your seed

OKX Wallet is a heavily extended MetaMask fork. The vault lives in **chrome.storage.local** (record `KeyringController` -> `vaultV2`, mirrored in `backupKeyring`; legacy-era vaults sit in the `data` state tree at `KeyringController.vault`). It is the browser-passworder container `{data, iv, salt, keyMetadata}`: **PBKDF2** (iterations and hash from `keyMetadata`) + **AES-256-GCM**.

| Era | Iterations / hash | Machine suffix |
| --- | --- | --- |
| legacy (no `keyMetadata`) | 10000 / SHA-256 | none |
| current | randomized 500000–900000 / SHA-256 or SHA-512 | version 1 |

The OKX-specific twist is the **machine suffix**: with `randomPasswordParams` version 1 the PBKDF2 password is your password plus `sha256(os + extension id + CPU model)` — the components are selected by the stored `successfulList`. These are plain machine facts, not secrets, so the extractor computes the suffix itself and puts it in the hash line. If the profile was moved from another computer, run the extractor on the machine that created the vault.

The plaintext is a MetaMask-style keyring array (`[{"type":"HD Key Tree",...}`) — that shape is the witness; no seed material in the hash line.

## What it does

- Finds OKX storage automatically (`mcohilncbfahbmgdjkbpemcciiolgcge`) — scans profile `Local Extension Settings` LevelDBs; works with any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.). No Firefox build of OKX exists.
- Reads the `KeyringController`, `backupKeyring` and legacy `data` records and emits one hash per distinct vault, labeled `[Mode] 90032`.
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the extension storage directory (`Local Extension Settings\mcohilncbfahbmgdjkbpemcciiolgcge`).
4. The hash line(s) are saved to `okx-hash.txt` next to the script and labeled with their `[Mode]` (`90032`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No OKX Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no OKX vault records found"** — the profile has no vault (OKX was never set up there, or the wallet was reset).
- **"uses a version-1 machine suffix but this machine's CPU model could not be determined"** — the vault was most likely created on another computer; run the extractor there.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. The hash is the KDF parameters, the machine suffix and **32 bytes of ciphertext**: a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
