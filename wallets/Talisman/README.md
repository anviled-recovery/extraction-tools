# Talisman extractor

Extracts crackable hashes from the **Talisman** browser extension
(Polkadot/EVM wallet) — offline, read-only.

## What it extracts

The T2 keyring's `passwordCheck` blob from chrome.storage.local
(`Local Extension Settings/fijngjgcjhjmmpcmkeiomlglpeiijkld` LevelDB).
The blob encrypts the constant `PASSWORD_CHECK_PHRASE` — no seed or
key material is ever present in the output line.

| Era | Transform | Mode | Line |
|-----|-----------|------|------|
| 1 | password as-is | 90053 | `$talisman$1$<salt>$<iv>$<ct16>` |
| 2 | bcrypt13(trim(pw)) | 90052 | `$talisman$2$<bcrypt salt>$<salt>$<iv>$<ct16>` |
| 3 | bcrypt13(pw), no trim | 90052 | `$talisman$3$<bcrypt salt>$<salt>$<iv>$<ct16>` |

The era and the bcrypt salt are read from the `password` record
(`isHashed` / `isTrimmed` / `salt`).

Legacy (T1) vaults have no `keyring` record; their `password.check`
passworder verifier is detected but reported as a note only (no module
covers it yet).

## Usage

```
python extractor.py              # interactive (auto-detect browser profiles)
python extractor.py --all        # every detected installation
python extractor.py --dir PATH   # a specific extension storage folder
python extractor.py --self-test  # verify against GPU-cracked fixtures
```

The hash lines are printed and saved to `talisman-hash.txt` next to the
script.

## Cracking

Custom hashcat modes (anviled recovery server):

- 90053 — blake3 → base58 → PBKDF2-HMAC-SHA256(100k) → AES-256-GCM prefix
- 90052 — bcrypt(cost 13) → blake3 → base58 → PBKDF2(100k) → AES-256-GCM
