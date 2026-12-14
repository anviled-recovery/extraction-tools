# <img width="28" height="28" alt="multibit_hd_logo" src="https://avatars.githubusercontent.com/u/29645007?v=4" /> MultiBit HD extractor

Extracts a hash from a local MultiBit HD wallet (`mbhd.wallet.aes`). Compatible with hashcat mode `22700` and JtR `--format=multibit`.

| Mode | Format | Meaning |
| --- | --- | --- |
| `22700` | `$multibit$2*<iv>*<block1>*<block2>` | **Seedless**: only 48 bytes of the encrypted wallet — the verification is the protobuf header, never seed words or keys |

## How MultiBit HD protects your wallet

The wallet protobuf is encrypted with **AES-256-CBC** under a **scrypt** key (N=16384, r=8, p=1) derived from your password, which is first encoded as UTF-16BE. MultiBit HD famously uses a **hardcoded scrypt salt** shared by every installation, so the hash needs no salt at all.

- **v0.5.0 and newer**: a random 16-byte IV is prepended to `mbhd.wallet.aes`.
- **Older releases**: no prepended IV — the file is encrypted under a hardcoded IV. The hash format covers both eras automatically; hashcat tries the correct one.

## What it does

- Finds MultiBit HD wallets automatically (`%APPDATA%\MultiBitHD`, `~/Library/Application Support/MultiBitHD`, `~/.MultiBitHD`), including wallets recoverable only from their rolling backups.
- Interactive menu: no command-line knowledge needed.
- Reads wallet files **read-only** and never modifies them. Works fully offline and transmits nothing.
- Windows, macOS or Linux.

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close MultiBit HD.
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

4. **Auto**: the extractor lists the detected wallets (one per MultiBit HD wallet-id folder). **Manual**: a file-selection window opens — pick `mbhd.wallet.aes` or its folder.
5. The hash line(s) are saved to `multibit-hd-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file. Each hash is labeled with its `[Mode]` (`22700`).
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No MultiBit HD installations detected"** — MultiBit HD must have been used on this machine. If the data directory was moved, run again and choose **Manual** and point at the wallet-id folder.
- **"wallet is not password-protected"** — that wallet file is a plaintext protobuf; nothing to crack.
- **Only a rolling backup was found** — normal: the extractor falls back to the newest `rolling-backup/mbhd-*.wallet.aes`, which is encrypted with the same wallet password.
- **The `*.zip.aes` backups are not used** — they are encrypted with the BIP39 seed phrase, not the wallet password, and cannot be cracked with this mode.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific wallet file or directory, skip the menu |
| `--all` | Extract from every detected wallet without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the wallet file itself — only the hash line. The hash is seedless by design: it contains just 48 bytes of verification material (the encrypted protobuf header), no seed words and no private keys.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
