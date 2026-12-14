# <img width="28" height="28" alt="dogechain_logo" src="https://avatars.githubusercontent.com/u/10207538?v=4" /> Dogechain extractor

Extracts a hash from a dogechain.info wallet backup (JSON download). Cracked with our custom hashcat module:

| Mode | Format | Meaning |
| --- | --- | --- |
| `90058` | `$dogechain$1*<iterations>*<32 payload bytes>*<salt>` | **Seedless**: 16-byte iv + one ciphertext block — decrypts to the constant `{"guid":"` + 7 hex chars, no key material |
| `32500` | `$dogechain$0*<iterations>*<full 240-byte payload>*<salt>` | Stock hashcat format (direct storage: the decrypted JSON holds the private keys — we do not emit it) |

## How dogechain.info protected your wallet

The backup JSON (`payload`, `salt`, `pbkdf2_iterations`) holds your keys encrypted with **AES-256-CBC**: the password is hashed (`base64(sha256(pw))` as the HMAC key) and stretched through **PBKDF2-HMAC-SHA256** (default 5,000 iterations). The decrypted payload always starts with `{"guid":"<36 hex>`, which is what makes a small sample enough to verify a password.

Two shapes we cannot help with (the extractor reports them, never emits a bad line): the newer **AES-GCM** wallet format (no hashcat mode yet) and **RSA-wrapped** transport payloads (the wrapping key existed only in your browser session).

## What it does

- Scans a backup file or a folder; auto-scan looks in Downloads / Desktop / Documents.
- Interactive menu: no command-line knowledge needed. Reads files **read-only**, works fully offline and transmits nothing.
- Emits exactly one hash line per backup, labeled `[Mode] 90058`.
- Windows, macOS or Linux. Third-party packages only for the self-test (PyCryptodome) — the extractor itself is stdlib-only.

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

3. **Auto**: the extractor lists the backups it found. **Manual**: a file-selection window opens — pick the backup JSON you downloaded from dogechain.info.
4. The hash line(s) are saved to `dogechain-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No dogechain.info backups detected"** — the backup is a file you downloaded yourself; the auto-scan only covers Downloads / Desktop / Documents. Run again and choose **Manual**.
- **"the newer AES-GCM wallet format is not crackable yet"** — your backup uses the post-2023 wallet format; contact us — we will tell you when a module exists.
- **"RSA-wrapped transport payload"** — that backup was captured mid-transport; its wrapping key lived only in the browser session and cannot be recovered offline. You need the real backup file instead.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific backup file or directory, skip the menu |
| `--all` | Extract from every detected backup without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the whole backup file — only the hash line. The line carries iterations, salt, iv and one ciphertext block — a harmless sample that can verify a password but exposes nothing on its own.

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
