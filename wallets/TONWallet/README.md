# <img width="28" height="28" alt="mytonwallet_logo" src="https://avatars.githubusercontent.com/u/102837730?v=4" /> MyTonWallet extractor

Extracts a hash from the MyTonWallet browser extension (and the official TON Foundation "Gram Wallet" — the same product). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90040` | `$tonwallet$c$<verifierSalt>$<verifier>` | Era C ("Enclave"): the stored PBKDF2 passcode verifier — a pure KDF compare, no seed material at all |
| `90040` | `$tonwallet$b$<salt>$<iv>$<blob>` | Era B: `mnemonicEncrypted` (PBKDF2-100k + GCM) — small blobs verified against the full GCM tag, larger ones as a 32-byte sample |
| `90040` | `$tonwallet$a$<iv>$<blob>` | Era A (oldest): same field without colons, bare SHA-256 key |

## How MyTonWallet protects your seed

| Era | Records | Scheme |
| --- | --- | --- |
| C (current) | IndexedDB `enclave`: `PasscodeAuth:salt`, `verifierSalt`, `verifier` | **PBKDF2-SHA256** 100000 — the verifier is stored in the clear |
| B (most installs) | `accounts[].mnemonicEncrypted` = `saltHex:ivHex:ctBase64` | PBKDF2-SHA256 100000 + **AES-256-GCM** (12-byte IV), plaintext = BIP39 words joined by commas |
| A (oldest) | same field, no colons | plain **SHA-256**(password) + AES-256-GCM |

The extractor scans the extension's `Local Extension Settings` LevelDB (eras A/B) and the profile's **IndexedDB** store (era C), for both extension ids (`fldfpgipfncgndfolcbkdeeknbbbnhcc` and `nphplpgoakhhjchkkhmiggakijnkhfnd`).

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. — and with Firefox (IndexedDB storage in the Firefox profile).
- Finds MyTonWallet/Gram Wallet storage automatically: the extension under `Local Extension Settings` in Chromium profiles, the extension's IndexedDB inside each Firefox profile, and the **My Wallet desktop app** (Electron, `%APPDATA%\MyTonWallet` — every IndexedDB origin folder is scanned).
- Reads the `accounts` record (eras A/B) and the enclave IndexedDB records (era C, Chromium profiles), emitting **one hash line per profile**, labeled `[Mode] 90040`. All accounts share one passcode, and older record versions can still carry a stale pre-change passcode — so the extractor keeps the current era's newest record; `--all-records` emits every candidate if you ever need them.
- Interactive menu: no command-line knowledge needed. Reads storage **read-only** (copies the LevelDB folders first, so a running browser's locks do not break the read). Works fully offline and transmits nothing.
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

3. **Auto**: the extractor lists the detected profiles. **Manual**: a folder-selection window opens — pick the extension storage directory (`Local Extension Settings\<extension id>`) or a Firefox profile folder.
4. The hash line(s) are saved to `tonwallet-hash.txt` next to the script and labeled with their `[Mode]` (`90040`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No MyTonWallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"could not copy … — close the browser and run again"** — the browser is holding LevelDB files open. Close it and retry.
- **"no MyTonWallet vault records found"** — the profile has no vault (the wallet was never set up there, or it was reset).
- **"MyTonWallet records found but no encrypted mnemonic"** — the Firefox profile has the extension's `accounts` record but no password-encrypted mnemonic in it. Note: in Firefox only the `accounts` record (eras A/B) is read — the era C enclave store is Chromium-only.
- **"verifierSalt found but no PasscodeAuth:verifier"** (or vice versa) — the enclave store is incomplete; close the browser fully and run again so the latest records are flushed.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--all-records` | Emit every verifier candidate (all accounts, all record versions) instead of one line per profile |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. Era C lines are just a public KDF verifier; era A/B lines are the KDF salt, the IV and a ciphertext sample (or a small blob with its GCM tag): material that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
