# <img width="28" height="28" alt="safepal_logo" src="https://avatars.githubusercontent.com/u/52519650?v=4" /> SafePal extractor

Extracts a hash from the SafePal Wallet browser extension. Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90030` | `$safepal-short$<salt>$<iv>$<first 32 data bytes>` | **Seedless**: only the salt, IV and a 32-byte ciphertext sample — verification is a prefix witness, the rest of the vault never leaves your machine |

## How SafePal protects your wallet

The extension's keyrings live in the chrome.storage record `keyringState`, where the blobs are a **verbatim copy of MetaMask's browser-passworder v2**: **PBKDF2-HMAC-SHA256** (always **10000** iterations) derives the key, **AES-256-GCM** encrypts, and each blob `{"data","iv","salt"}` (base64 fields) holds it. There is no `keyMetadata` and no iteration era — the same scheme since launch (verified against the production CRX 2.42.0, with the caller chain traced from `persistAllKeyrings` to the vendored passworder module).

Two crackable blobs live in the record: **`booted`** (an encryption of the constant string `"true"` — the cleanest possible witness, preferred by the extractor) and **`vault`** (the keyring array; used when `booted` is missing).

The password witness needs no MAC: a wrong key essentially never decrypts the first 32 bytes into a keyring-array prefix (`[{"type":"HD Key Tree","data":{"…` for mnemonic wallets, `[{"type":"Simple Key Pair","data…` for private-key ones).

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc.
- Finds SafePal storage automatically: the extension (`lgmpcpglpngdoalbgeoldeajfclnhafa`) under `Local Extension Settings` in Chromium profiles. SafePal has no official Firefox build on addons.mozilla.org today (only a placeholder listing) — but if you have an older Firefox install, the extractor reads its storage too (`storage\default\moz-extension+++*\idb` inside the Firefox profile).
- One hash per profile, labeled `[Mode] 90030`.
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

3. **Auto**: the extractor lists the detected storage locations. **Manual**: a folder-selection window opens — pick the extension storage directory (or a Firefox profile folder).
4. The hash line(s) are saved to `safepal-hash.txt` next to the script and labeled with their `[Mode]` (`90030`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No SafePal Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no SafePal vault records found"** — the profile has no `keyringState` record (the wallet was never set up there).
- **"SafePal records found but no crackable vault blob"** — the Firefox profile has the extension's records but no `booted`/`vault` blob (the wallet may be empty or never set up).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
