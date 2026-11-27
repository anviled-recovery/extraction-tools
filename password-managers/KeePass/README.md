# <img width="28" height="28" alt="KeePass logo" src="https://upload.wikimedia.org/wikipedia/commons/thumb/0/07/KeePass_Logo_%282016%29.svg/250px-KeePass_Logo_%282016%29.svg.png" /> KeePass extractor

Extracts hashes from KeePass databases (`.kdbx` files — KeePass 2, KeePassXC and compatible apps). Cracked with stock hashcat modules (no custom module needed):

| Mode | Format | Meaning |
| --- | --- | --- |
| `13400` | `$keepass$*2*<rounds>*0*<master seed>*<transform seed>*<encryption IV>*<stream start bytes>*<32 encrypted bytes>` | **KDBX 3.1 / 2 (AES-KDF)** — a wrong password scrambles the stream start bytes; a right one reproduces them |
| `34300` | `$keepass$*4*<iterations>*<kdf-id>*<memory>*<argon-version>*<lanes>*<master seed>*<argon salt>*<file header>*<header HMAC>` | **KDBX 4 with Argon2d/Argon2id** — the header's HMAC-SHA256 verifies the password |
| `34301` | `$keepass$*4*<rounds>*c9d9f39a*0*0*0*<master seed>*<kdf seed>*<file header>*<header HMAC>` | **KDBX 4 with AES-KDF** — same HMAC verifier, classic AES key-stretching |

## How KeePass protects your database

Your master password never sits in the file. KeePass stretches it through a key-derivation function — classic **AES-KDF** (hundreds of thousands of rounds) or memory-hard **Argon2d/Argon2id** on modern databases — mixes the result with a random master seed, and uses that as the vault's encryption key.

The file header carries everything needed to *test* a password without revealing it: for KDBX 3.1, the encrypted stream must begin with 32 known "stream start bytes"; for KDBX 4, the whole header is authenticated by an HMAC-SHA256 keyed from the password. The extractor reads only the header, the KDF parameters, and the verifier — never your entries — so the hash line can verify a password but exposes nothing on its own.

Coverage notes (the honest limits):

- **Key files**: whether a database also requires a key file is *not* recorded inside the `.kdbx`. The emitted line is password-only — if your database uses a key file, tell us in the inquiry (cracking then needs the key file too). Databases secured by a key file *alone* (no password) are a different attack (hashcat mode 29700) and are not covered here.
- **KeePass 1.x** (`.kdb`, the pre-2008 format) is not covered by this extractor — contact us if you have one.

## What it does

- Finds your databases automatically: the recent-file lists of **KeePass 2** (`KeePass.config.xml`) and **KeePassXC** (`keepassxc.ini`), plus the usual document folders (Documents, Desktop, Downloads, Dropbox, OneDrive) — and always offers a **Manual** file picker.
- Emits exactly one hash line per database, labeled with its `[Mode]` (13400, 34300 or 34301), auto-detected from the file's own header (KDBX 2/3.1 vs 4.x, AES-KDF vs Argon2d/id).
- Interactive menu: no command-line knowledge needed. Reads files **read-only**, works fully offline, and transmits nothing.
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

3. **Auto**: the extractor lists the detected databases — pick one or all. **Manual**: a file-selection window opens — pick your `.kdbx` file (typing a folder path scans it for `.kdbx` files).
4. The hash line(s) are saved to `keepass-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No KeePass databases detected on this machine."** — the database was not found in the recent-file lists or common folders. Run again and choose **Manual** to point at the `.kdbx` file directly (portable KeePass installations are not auto-detected).
- **"not a KDBX file (bad signature)"** — the selected file is not a KeePass 2/3/4 database (it may be a KeePass 1.x `.kdb`, or simply the wrong file).
- **"header SHA-256 mismatch (file corrupt?)"** — the KDBX 4 file is damaged or truncated; make a fresh copy of the original and try again.
- **"unsupported KDF (UUID …)"** — the database uses a key-derivation function hashcat cannot crack (only AES-KDF and Argon2d/id are supported).
- **"a KeePass recent-list entry references a key file"** — the hash is password-only; mention the key file in your inquiry.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific `.kdbx` file (or a folder of them), skip the menu |
| `--all` | Extract from every detected database without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the `.kdbx` database itself — only the hash line. The line carries KDF parameters, random seeds, the file header and a short encrypted sample — a harmless sample that can verify a password but exposes nothing on its own.
