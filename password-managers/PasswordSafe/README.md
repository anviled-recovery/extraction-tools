# <img width="28" height="28" alt="Password Safe logo" src="https://avatars.githubusercontent.com/u/13781344?v=4" /> Password Safe extractor

Extracts hashes from Password Safe databases (`.psafe3` files, and older version-2 databases). Cracked with stock hashcat modules (no custom module needed):

| Mode | Format | Meaning |
| --- | --- | --- |
| `40011` | hex of the 72-byte v3 header (`"PWS3"` + 32-byte salt + iterations + 32-byte verifier) | **Password Safe v3** — the verifier is the SHA-256 of your iterated key; only the right password reproduces it |
| `9000` | hex of the 56-byte v2 header (8-byte salt + 20-byte verifier + header words) | **Password Safe v2** — the SHA-1-stretched verifier (fixed 1,000 iterations) |

One technical detail, in plain terms: hashcat's Password Safe modes read the database **file** directly rather than a text hash — but only a small fixed header (72 bytes for v3, 56 for v2). The extractor emits exactly those bytes as a hex line; on our side we rebuild the tiny header file for the GPU. The line contains the salt, the iteration count and the password verifier — **no entry data, no passwords, no notes**.

## How Password Safe protects your database

Your master password is never stored. A v3 database (`PWS3`) stretches it with SHA-256, iterated the number of times recorded in the header, and stores a final verifier hash; a v2 database does the same with 1,000 iterations of SHA-1. Testing a candidate password means redoing the stretching and comparing the verifier — which is all the GPU needs, and all the extractor extracts.

## What it does

- Finds your databases automatically: Password Safe's **recent-database traces** (the Windows registry MRU list and `pwsafe.cfg`), plus the usual document folders (Documents, Desktop, Downloads, Dropbox, OneDrive) — and always offers a **Manual** file picker.
- Tells v3 from v2 by the file's own signature and emits one hash line per database, labeled with its `[Mode]` (40011 or 9000).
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

3. **Auto**: the extractor lists the detected databases — pick one or all. **Manual**: a file-selection window opens — pick your database file (`.psafe3`, or an older `.dat`/`.psafe` for v2; typing a folder path scans it).
4. The hash line(s) are saved to `passwordsafe-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No Password Safe databases detected on this machine."** — no recent-database traces or `.psafe3` files were found. Run again and choose **Manual** to point at the database directly. Note: old version-2 files (often named `*.dat`) are only picked up via Manual or the recent-file list, because they have no recognizable signature.
- **"not a Password Safe v3 file (no PWS3 signature)"** — the `.psafe3` file does not start with the expected signature (corrupt, or not a Password Safe database).
- **"too short to be a Password Safe v2 database"** — the picked file is truncated or not a database.
- **"unusual iteration count — file may be corrupt"** — the v3 header parses but looks implausible; send the line anyway and mention this note in your inquiry.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific database file (or a folder), skip the menu |
| `--all` | Extract from every detected database without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the database file itself — only the hash line. The line carries the file's signature, the KDF salt, the iteration count and the password verifier — a harmless sample that can verify a password but exposes nothing on its own.
