# <img width="28" height="28" alt="Dashlane logo" src="https://avatars.githubusercontent.com/u/2639205?v=4" /> Dashlane (legacy local) extractor

Extracts hashes from the **legacy local files of Dashlane 4-era desktop apps** (roughly 2013–2016): the `.aes` record databases and `.dash` secure archives. Cracked with a stock hashcat module (no custom module needed):

| Mode | Format | Meaning |
| --- | --- | --- |
| `34900` | `$dashlane$<version>*<salt>*<length>*<encrypted record>` | **Legacy local master password** — a short encrypted sample that only the right password decrypts into a valid record |

**Important — read this first:** modern Dashlane (version 6 and later, including today's web extension) does **not** store a crackable vault on your computer. The vault lives in Dashlane's cloud and is unlocked with device keys and Argon2d — there is simply nothing local to extract. This extractor is for *old* installations only, and it tells you honestly when it finds nothing.

## How legacy Dashlane protected your vault

The Dashlane 4-era Windows and macOS apps kept your data locally in `%AppData%\Dashlane\profiles\` (Windows) or `~/Library/Application Support/Dashlane/profiles/` (macOS), encrypted with a key derived from your master password via **PBKDF2-HMAC-SHA1 with a fixed 10,204 iterations**, then AES-256. Each record file starts with a 32-byte random salt followed by the encrypted record (`.dash` archives additionally wrap it in base64 behind a `Data BEGIN` marker, and compressed records carry a `KWC3` marker).

The extractor reads only the salt and a short encrypted sample of each record — the same bytes John the Ripper's `dashlane2john` would take — never any decrypted content (decryption is impossible without the password; that is exactly what the GPU checks).

## What it does

- Finds legacy Dashlane data automatically (`Dashlane` under the per-user app-data folder) and scans it for `.aes` and `.dash` records — always with a **Manual** option for unusual locations or copied files.
- Emits one hash line per record, labeled `[Mode] 34900` (all records verify the same master password — one good line is enough, extras are deduplicated).
- Interactive menu: no command-line knowledge needed. Reads files **read-only**, works fully offline, and transmits nothing.
- Windows and macOS (the legacy apps never existed on Linux). No third-party packages.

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

3. **Auto**: the extractor scans the detected legacy data folders. **Manual**: a file-selection window opens — pick one `.aes` / `.dash` record file (typing a folder path scans it).
4. The hash line(s) are saved to `dashlane-hash.txt` next to the script and labeled with their `[Mode]`.
5. Copy the hash line into the **Hash:** field of the [password manager recovery inquiry](../../inquiries/password-manager-recovery.md) template.

## Troubleshooting

- **"No legacy Dashlane data detected on this machine."** — either Dashlane was never installed here, or you used a modern version: Dashlane 6 and later store the vault in the cloud and there is nothing local to extract. If you used Dashlane around 2013–2016 on another machine, copy its `Dashlane` folder over and choose **Manual**.
- **"no legacy Dashlane records found (modern Dashlane stores the vault in the cloud…)"** — the folder exists but holds no `.aes`/`.dash` records, which is typical for modern installations.
- **"too short to be a valid database"** — the picked file is not a legacy Dashlane record (or is truncated).

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific `.aes`/`.dash` file (or a folder), skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format |

## Security

Never send the Dashlane data files themselves — only the hash line. The line carries the record's salt and a short encrypted sample — a harmless sample that can verify a password but exposes nothing on its own.
