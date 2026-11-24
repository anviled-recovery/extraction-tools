# Ctrl Wallet / XDEFI extractor

Extracts crackable hashes from **Ctrl Wallet** (formerly XDEFI, shut
down 2026-08-19) — offline, read-only.

## What it extracts

Mnemonic keystores from chrome.storage.local
(`Local Extension Settings/hmeobnfnfcmdkdcmlblgagmfpfboieaf` LevelDB —
the extension id survived the XDEFI→Ctrl rebrand). Keystores live
inside the redux-persist `persist:root` JSON (possibly double-encoded);
the extractor hunts keystore-shaped objects at any nesting depth.

Format (vendored `encryptDataToKeystore`): PBKDF2-HMAC-SHA256
(`c` in `kdfparams`: 262144 in the wallet, 600000 in upstream
xchain-crypto 1.0.8) → AES-128-CTR over the raw mnemonic phrase.
Both `ctrl-keystore` (v3) and legacy `xchain-keystore` (v1) are
recognized.

Only the first 32 ciphertext bytes enter the hash line; verification is
a bip39 canary (lowercase words + spaces). The blake2b MAC is
deliberately **not** extracted — it would require the full encrypted
mnemonic in the line.

| Mode | Line |
|------|------|
| 90057 | `$ctrl$<c>$<salt hex>$<iv hex>$<ct32 hex>` |

## Usage

```
python extractor.py              # interactive (auto-detect browser profiles)
python extractor.py --all        # every detected installation
python extractor.py --dir PATH   # a specific extension storage folder
python extractor.py --self-test  # verify against GPU-cracked fixtures
```

The hash lines are printed and saved to `ctrl-hash.txt` next to the
script.

## Cracking

Custom hashcat mode 90057 (anviled recovery server): PBKDF2-HMAC-SHA256
→ AES-128-CTR prefix → bip39 canary witness.
