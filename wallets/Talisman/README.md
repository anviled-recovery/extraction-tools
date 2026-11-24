# Talisman extractor

Extracts crackable hashes from the **Talisman** browser extension
(Polkadot/EVM wallet) — offline, read-only.

## What it extracts

Three seedless target families from chrome.storage.local
(`Local Extension Settings/fijngjgcjhjmmpcmkeiomlglpeiijkld` LevelDB),
all free of any seed or key material:

1. **T2 `keyring.passwordCheck`** — encrypts the constant
   `PASSWORD_CHECK_PHRASE`.
2. **T1 `password.check`** — a passworder blob encrypting
   `{"secret":"<uuid>"}` (the wallet's auth verifier).
3. **T1 `account:0x…` pkcs8 keystores** — XSalsa20 stream whose
   plaintext starts with the constant DER pkcs8 header.

Migrated wallets keep both generations, so both lines are emitted.

| Target | Era | Transform | Mode | Line |
|--------|-----|-----------|------|------|
| T2 | 1 | password (trimmed) | 90053 | `$talisman$1$<salt>$<iv>$<ct16>` |
| T2 | 2/3 | bcrypt13 `$2b$` (±trim) | 90052 | `$talisman$<2\|3>$<bcrypt salt>$<salt>$<iv>$<ct16>` |
| T2 | 4/5 | bcrypt13 `$2a$` (±trim) | 90052 | `$talisman$<4\|5>$<bcrypt salt>$<salt>$<iv>$<ct16>` |
| T1 check | 1 | password (trimmed) | 90054 | `$talcheck$<rounds>$<salt>$<iv>$<ct16>` |
| T1 check | 2-5 | bcrypt13 (±trim, ±prefix) | 90055 | `$talcheckb$<era>$<rounds>$<bcrypt salt>$<salt>$<iv>$<ct16>` |
| T1 pkcs8 | 1 | password (trimmed) | 90043 | `$polkadot$<salt>$<N>$<p>$<r>$<nonce>$<ct16>` |
| T1 pkcs8 | 2-5 | bcrypt13 (±trim, ±prefix) | 90056 | `$polkadotb$<era>$<bcrypt salt>$<salt>$<N>$<p>$<r>$<nonce>$<ct16>` |

The era is derived from the `password` record (`isHashed` / `isTrimmed`
and the `$2a$`/`$2b$` prefix of `salt`; bcryptjs 2.4.3 = `$2a$` was the
wallet's dependency 2022-09 → 2026-06-17, so `$2a$` dominates the wild).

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
- 90054 — PBKDF2-HMAC-SHA256(10k/900k) → AES-256-GCM prefix
- 90055 — bcrypt(cost 13) → PBKDF2-HMAC-SHA256(10k/900k) → AES-256-GCM
- 90043 — scrypt(N from blob) → XSalsa20 pkcs8 header prefix
- 90056 — bcrypt(cost 13) → scrypt(N from blob) → XSalsa20 pkcs8 header
