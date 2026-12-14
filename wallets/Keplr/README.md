# <img width="28" height="28" alt="keplr_logo" src="https://avatars.githubusercontent.com/u/54980741?v=4" /> Keplr extractor

Extracts a hash from the Keplr Wallet browser extension (Cosmos, Chainapsis). Cracked with our custom hashcat modules:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90028` | `$keplr$<salt>$<cipher tail>$<mac>` | **Seedless by nature**: VaultService era (extension v0.12.0+, May 2023) — the plaintext is random KDF material, the verifier covers only its last 16 bytes |
| `90029` | `$keplr-scrypt$<n>*<r>*<p>*<salt>*<iv>*<first 32 ct bytes>` | **Seedless**: legacy KeyStore era (≤ v0.11.x) — scrypt + AES-256-CTR, mnemonic-shape prefix witness |

## How Keplr protects your wallet

Two eras, both read by the extractor:

- **VaultService (current)**: **PBKDF2-HMAC-SHA256** (4000 iterations, 16-byte salt) wraps a random 32-byte master key with **AES-256-CTR**. The `userPasswordMac` verifier is `SHA256(dk[16:32] ‖ passwordCipher[16:32])` — so the hash needs only the salt, the cipher's tail and the mac. After the crack, the master key (and with it `aesCounter` and the vault contents) decrypts offline.
- **Legacy KeyStore (≤ 2023)**: an ethereum-keystore-v3-lookalike (`keyring/key-store`, `keyring/key-multi-store`): **scrypt 131072/8/1** + **AES-256-CTR** (the file says `aes-128-ctr`, but the code feeds the full 32-byte derived key). The first 32 ciphertext bytes decrypt independently and must look like mnemonic words — that shape is the witness, no MAC and no seed in the line.

Private-key keystores (ct exactly 32 bytes = the whole secret) are declined with an explanation.

## What it does

- Works with any Chromium-based browser — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. — and with Firefox (IndexedDB storage in the Firefox profile).
- Finds Keplr storage automatically: Chrome / Brave (`dmkamcknogkgcdfhhbddcghachkejeap`) and Edge (`ocodgmmffbkkeecmadcijjhkmeohinei`) under `Local Extension Settings`, plus every Firefox profile that holds Keplr records.
- Emits one hash per vault era found, labeled `[Mode] 90028` or `[Mode] 90029`.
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
4. The hash line(s) are saved to `keplr-hash.txt` next to the script and labeled with their `[Mode]`. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Keplr Wallet installations detected"** — the extension must have been used on this machine. Portable browsers are not auto-detected — run again and choose **Manual**.
- **"incomplete vault/* records"** — the profile has only part of the VaultService triple (salt/cipher/mac); all three are required.
- **"keystore type privateKey"** — that KeyStore holds a raw private key; a safe hash cannot be made from it.
- **"keystore kdf … (mobile pbkdf2/sha256 variant)"** — those files come from the Keplr mobile app; the desktop extractor does not cover them.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific storage directory, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet storage itself — only the hash line. Era B lines are seedless by design; era A lines carry only scrypt parameters, the IV and 32 bytes of ciphertext — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
