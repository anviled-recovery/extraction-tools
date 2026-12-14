# <img width="28" height="28" alt="MetaMask_Fox svg" src="https://github.com/user-attachments/assets/8c950003-443e-407f-8114-530f5754067d" /> MetaMask extractor

Extracts a `$metamask-short$` hash from the local MetaMask vault. Cracked with hashcat mode 37240:

| Mode | Format | Meaning |
| --- | --- | --- |
| `37240` | `$metamask-short$<salt>$<iv>$<first 32 ct bytes>` (`+rounds=N` when custom) | **Seedless**: 32 bytes decrypt to the start of the vault JSON — no seed material |

## What it does

- Works with **any Chromium-based browser** — Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, Yandex, Whale, Arc, etc. Also with **Firefox**
- Shows an interactive menu: no command-line knowledge needed.
- Copies the vault folder to a temporary directory before reading — your browser data is never modified.
- Extracts only the KDF salt, IV, and the **first 32 bytes** of the encrypted vault. Your seed phrase and private keys cannot be recovered from this data.
- Runs fully offline and transmits nothing.
- Supports Windows or macOS

## Requirements

- Python 3.8 or newer ([python.org/downloads](https://www.python.org/downloads/)). On Windows, enable **"Add python.exe to PATH"** during installation.

## Usage

1. Close all browsers (a running browser may lock its vault files).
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

4. **Auto**: the extractor lists the browsers where MetaMask is installed, then the profiles of the browser you pick (profiles are shown with the names you gave them in the browser, where available):

   ```
   Select browser with MetaMask: (up/down, Enter)
   > Microsoft Edge
     Google Chrome

   Select profile: (up/down, Enter)
   > All profiles of this browser
     Default ("Personal")
     Profile 1 ("Work")
   ```

   **Manual**: a folder-selection window opens — pick the folder containing the LevelDB files (`...\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn`, Edge: `ejbalbakoplchlghecdalmeeeajnimhm`).

5. The hash line(s) are saved to `metamask-hash.txt` next to the script. In the terminal a hash is printed when it fits in up to three lines - longer ones are copied from the saved file.
6. Copy the hash line into the **Hash:** field of the [wallet recovery inquiry](../../inquiries/wallet-recovery.md) template.

## Troubleshooting

- **"No MetaMask installations detected"** — MetaMask must have been installed and used in a browser profile on this machine. If it lives in a portable or unusual browser, run again and choose **Manual**.
- **"No vault records could be read"** — close every browser and run again. If it still fails, contact us for manual extraction guidance.

## Support flags

Usually not needed — for guided support sessions only:

| Flag | Effect |
| --- | --- |
| `--dir PATH` | Scan a specific vault folder, skip the menu |
| `--all` | Extract from every detected installation without prompting |
| `--output FILE` | Save the result to a custom file |
| `--self-test` | Verify the output format against the hashcat example |

Found an error? Email **recovery@anviled.io** — please include the wallet version and/or the year the wallet file was created. Your wallet is not on the list? Write to the same address — we will build it.
