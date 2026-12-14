# <img width="28" height="28" alt="monero_logo" src="https://avatars.githubusercontent.com/u/7450663?v=4" /> Monero GUI extractor

Extracts a hash from a local Monero GUI or CLI wallet (`<name>.keys`). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90022` | `$monero-short$<iv>*<ct>` | **Seedless**: only the 8-byte iv plus the first 32 bytes of the ciphertext — verification is a known-JSON-prefix check, the encrypted spend key never leaves your machine |
| `45500` | `$monero$0*<whole .keys file hex>` | Legacy stock format (`--stock` only): the full encrypted wallet — direct storage, use only when support asks |

## How Monero protects your wallet

Every Monero wallet — GUI or CLI — stores its secrets in a `<name>.keys` file with a simple layout: an 8-byte **iv**, a varint length, then the **chacha20-encrypted** account JSON (ancient wallets used **chacha8** — both eras are covered automatically by the cracking module, chacha20 first with a chacha8 fallback).

The encryption key comes from your password through **CryptoNight** (`cn_slow_hash` v0): a deliberately memory-hard KDF that needs a 2 MiB scratchpad per attempt. On a modern GPU expect roughly **1.5 kH/s** — that slowness is by design and is normal, so supply every password variant you can think of.

Verification is baked into the format: after decryption, the plaintext must begin with the constant JSON prefix (`"key_data"` in modern wallets, `"m_creation_timestamp"` in ancient ones). Because that prefix sits at the very start of the blob, the hash needs only the iv and the first 32 ciphertext bytes — the encrypted spend key, which lives further into the file, never leaves your machine.

## What it does

- Finds Monero wallets automatically (`%USERPROFILE%\Documents\Monero\wallets` on Windows, `~/Monero/wallets` on Linux/macOS, plus the pre-2020 flat `Documents\Monero` layout), one hash per `.keys` file.
- Interactive menu: no command-line knowledge needed. CLI wallets can live anywhere — pick them with **Manual**.
- Reads wallet files **read-only** and never modifies them. Works fully offline and transmits nothing.
- Windows, macOS or Linux.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close the Monero GUI / CLI wallet.
2. Open a terminal in this directory and run:

   ```
   python extractor.py
   ```

3. Choose a mode with the up/down arrow keys and press Enter:

   ```
   Select mode: (up/down, Enter)
   > Auto (recommended)
     Manual
   ```

4. **Auto**: the extractor lists the detected wallets. **Manual**: a file-selection window opens — pick a wallet `.keys` file or its folder (use this for CLI wallets in custom locations).
5. The hash line(s) are saved to `monero-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is labeled with its `[Mode]` (`90022`).
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No Monero wallets detected"** — a Monero GUI wallet must have been created on this machine. CLI wallets live wherever you put them: run again and choose **Manual**.
- **"size sanity check failed ... assumed a 2-byte varint"** — the file's internal length did not match its size; a hash was still emitted under the standard layout assumption. Mention the note when you send it.
- **"too small to be a Monero .keys file"** — that file is truncated or not a wallet; it was skipped.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific wallet file or directory, skip the menu |
| `--all` | Extract from every detected wallet without prompting |
| `--output FILE` | Save the result to a custom file |
| `--stock` | Emit the legacy stock-hashcat format `$monero$0*` (mode 45500, whole `.keys` file as hex) instead of the seedless `$monero-short$` (mode 90022). **Warning**: the stock hash contains the full encrypted wallet |
| `--self-test` | Verify the output format |

## Security

Never send the `.keys` file itself — only the hash line. The hash is the 8-byte iv plus 32 bytes of ciphertext whose plaintext is a constant JSON prefix: it contains **zero secret material**. The encrypted spend key stays on your machine; only after a successful crack is the wallet's password recovered.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
