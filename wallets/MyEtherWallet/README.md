# <img width="28" height="28" alt="myetherwallet_logo" src="https://avatars.githubusercontent.com/u/24321658?v=4" /> MyEtherWallet keystore extractor

Extracts a hash from a MyEtherWallet **keystore** file (Web3 Secret Storage v3 JSON, usually named `UTC--<date>--<address>`). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90023` | `$ethmn$<n>*<r>*<p>*<salt>*<iv>*<first 32 ct bytes>` | **Seedless**: only a 32-byte sample of the ciphertext — verification is a prefix witness, no secret material anywhere else is touched |

## How a keystore protects your wallet

**scrypt** (your keystore password, salted) derives 32 bytes; the first half keys **AES-128-CTR**, which encrypts the payload. A password candidate is verified without any MAC: AES-128-CTR is a stream cipher, so the first 32 ciphertext bytes decrypt independently, and mnemonic text is always lowercase words separated by single spaces — random keys essentially never produce that shape.

Two payload kinds exist, and honesty matters here:

- **BIP39 mnemonic** (ct longer than 32 bytes) — the extractor emits the seedless hash above.
- **Raw private key** (ct exactly 32 bytes) — a safe hash is **impossible**: the whole ciphertext is the secret itself. Such files are rejected with an explanation. Most classic MEW keystores are of this kind.

The `kdf: "pbkdf2"` variant (Ethereum presale class) is detected and reported, not extracted.

## What it does

- Asks for the keystore file directly (a file-selection window opens on launch) and validates it as a keystore v3 document. Extension-less `UTC--...` files are fine.
- One hash per keystore, labeled `[Mode] 90023`.
- Reads files **read-only** and never modifies them. Works fully offline and transmits nothing.
- Windows, macOS or Linux.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.
- [pycryptodome](https://pypi.org/project/pycryptodome/) (`pip install pycryptodome`) — only used by `--self-test`; extraction itself is stdlib-only.

## Usage

1. Have the keystore file on this computer.
2. Open a terminal in this directory and run:

   ```
   python extractor.py
   ```

3. A file-selection window opens — pick the keystore file (you can also pick a folder that holds it).
4. The hash line(s) are saved to `mew-hash.txt` next to the script and labeled with their `[Mode]` (`90023`). In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"the ciphertext is exactly 32 bytes — a raw private key…"** — this keystore encrypts a private key, not a mnemonic. A seedless hash cannot be made from it.
- **"kdf is pbkdf2"** — the Ethereum presale/PBKDF2 flow, a different recovery path; contact us.
- **"error: no MyEtherWallet keystore found at …"** — the picked file is not a keystore v3 document (or the JSON is damaged).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific keystore file or directory, skip the picker |
| `--all` | Pick a folder and extract from every keystore in it |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the keystore file itself — only the hash line. The hash is scrypt parameters, the salt, the IV and **32 bytes of ciphertext**: a harmless sample that can verify a password but exposes nothing on its own.
