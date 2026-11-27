#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""1Password extractor — emits stock hashcat lines for legacy local vaults.

AgileKeychain (*.agilekeychain, mode 6600): the master key lives in
data/default/encryptionKeys.js; each entry's "data" is base64 of an
OpenSSL blob "Salted__" + 8-byte salt + 1040-byte ciphertext, encrypted
with PBKDF2-HMAC-SHA1 (entry "iterations") -> AES-128-CBC. Emitted line
(module_06600 decode contract):

  <iterations>:<salt hex16>:<ciphertext hex2080>

OPVault (*.opvault, mode 8200): default/profile.js holds "salt" (base64,
16 bytes), "iterations" (PBKDF2-HMAC-SHA512) and "masterKey", a base64
opdata01 blob whose last 32 bytes are an HMAC-SHA256 over the rest — the
blob alone verifies the password. Emitted line (module_08200 contract):

  <hmac hex64>:<salt hex32>:<iterations>:<opdata01-without-hmac hex>

1Password 8 (mode 31800, "mobilekeychain"): the account's keyset holds
encSymKey = {alg "PBES2g-HS256", p2c iterations, p2s salt, iv, data}
where data = AES-256-GCM ciphertext || 16-byte tag of the account's
symmetric key (a JWK), encrypted under the Master Unlock Key. The MUK is
the XOR of PBKDF2-HMAC-SHA256(password, HKDF(p2s, email, alg), p2c) and
HKDF(Secret Key secret, account id, "A3") — the two-secret key
derivation (2SKD). The account + keyset material is cached locally by
the 1Password 8 desktop app and by the browser extension (Chromium
IndexedDB LevelDB), and shows up in exports as accounts.json +
keysets.json. Emitted line (module_31800 decode contract):

  $mobilekeychain$<email>$<hkdf salt hex64>$<hkdf key hex64>$<iterations>
  $<iv hex24-32>$<ciphertext hex16-4096>$<tag hex32>

Only the wrapped symmetric key is emitted — vault items stay encrypted
under it and are never read.
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import threading

MODE_AGILEKEYCHAIN = 6600
MODE_OPVAULT = 8200
MODE_MOBILEKEYCHAIN = 31800
OUTPUT_NAME = "1password-hash.txt"

# 1Password 8 browser extension ids (Chromium). The current companion
# extension and the legacy "desktop app required" one.
OP8_EXTENSION_IDS = (
    "aeblfdkhhhdcdjpifhhbdiojplfjncoa",   # 1Password - Password Manager
    "aomjjhallfgjeglblehebfpbcfeobpgk",   # 1Password extension (classic)
)
OP8_IDB_DIRNAMES = tuple(
    "chrome-extension_%s_0.indexeddb.leveldb" % eid
    for eid in OP8_EXTENSION_IDS)
IDB_PARENT = "IndexedDB"
STORE_MAX_DEPTH = 6
OP8_JSON_ACCOUNTS = "accounts.json"
OP8_JSON_KEYSETS = "keysets.json"

MAX_DEPTH = 5
SKIP_DIRS = {
    "cache", "caches", "cache2", "cachestorage", "code cache", "gpucache",
    "shadercache", "dawngraphitecache", "dawnwebglcache", "service worker",
    "temp", "tmp", "crashpad", "node_modules", "$recycle.bin",
    "system volume information",
}

AGILE_MAGIC = b"Salted__"
AGILE_BLOB_LEN = 8 + 8 + 1040          # magic + salt + ciphertext
OPDATA_MAGIC = b"opdata01"
OPDATA_LEN_MIN = 8 + 8 + 16 + 16 + 32  # magic + plen + iv + 1 block + hmac
OPDATA_DATA_MAX = 1024                 # module_08200: data token <= 2048 hex


# ------------------------------------------------------------------ hashing

def format_agilekeychain(iterations, salt, ciphertext):
    """<iterations>:<salt hex16>:<cipher hex2080> (hashcat mode 6600)."""
    return "%d:%s:%s" % (iterations, salt.hex(), ciphertext.hex())


def format_opvault(hmac_part, salt, iterations, data):
    """<hmac hex64>:<salt hex32>:<iterations>:<data hex> (mode 8200)."""
    return "%s:%s:%d:%s" % (hmac_part.hex(), salt.hex(), iterations,
                            data.hex())


# ------------------------------------------------- 1Password 8 (mode 31800)

def format_mobilekeychain(email, hkdf_salt, hkdf_key, iterations, iv,
                          ciphertext, tag):
    """$mobilekeychain$email$hkdf_salt$hkdf_key$iter$iv$ct$tag
    (hashcat mode 31800; field order per module_31800 decode)."""
    return "$mobilekeychain$%s$%s$%s$%d$%s$%s$%s" % (
        email, hkdf_salt.hex(), hkdf_key.hex(), iterations, iv.hex(),
        ciphertext.hex(), tag.hex())


def _op_b64d(text):
    """1Password base64: URL-safe alphabet, padding often omitted."""
    s = str(text).strip().replace("-", "+").replace("_", "/")
    mod = len(s) % 4
    if mod == 2:
        s += "=="
    elif mod == 3:
        s += "="
    return base64.b64decode(s, validate=True)


def _hkdf_sha256(ikm, salt, info, length=32):
    """HKDF (RFC 5869) over HMAC-SHA256 -> `length` bytes."""
    if not salt:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]),
                     hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


_SK_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def _parse_secret_key(secret_key):
    """'A3-XXXXXX-<secret>' -> (version, account id, secret), all str.
    -> None when the shape is not a 1Password Secret Key."""
    clean = str(secret_key).upper().replace("-", "").replace(" ", "")
    if len(clean) < 9 or any(c not in _SK_ALPHABET for c in clean):
        return None
    version, account_id, secret = clean[:2], clean[2:8], clean[8:]
    if not version or not account_id or not secret:
        return None
    return version, account_id, secret


def build_mobilekeychain(account, keyset, notes, where):
    """One account dict ({email, secretKey}) + one keyset dict
    ({uuid, encryptedBy, encSymKey}) -> (hash_line, label) or None.

    2SKD derivation (what the 1Password 8 client does):
      pbkdf2 salt = HKDF(ikm = p2s, salt = email, info = alg)
      secret half = HKDF(ikm = SK secret, salt = SK account id,
                         info = SK version "A3")
      MUK = PBKDF2-HMAC-SHA256(password, pbkdf2 salt, p2c) XOR secret half
    The hash line carries both HKDF outputs precomputed, so hashcat only
    runs the PBKDF2 half per guess."""
    email = account.get("email")
    secret_key = account.get("secretKey")
    if not isinstance(email, str) or not 1 <= len(email) <= 255:
        notes.append("%s: account record has no usable email - skipped"
                     % where)
        return None
    sk = _parse_secret_key(secret_key or "")
    if sk is None:
        notes.append("%s: account %s has no usable Secret Key - skipped"
                     % (where, email))
        return None
    if str(keyset.get("encryptedBy") or "").lower() != "mp":
        notes.append("%s: keyset %s is not encrypted by the account "
                     "password (encryptedBy=%s) - skipped"
                     % (where, keyset.get("uuid") or "?",
                        keyset.get("encryptedBy") or "?"))
        return None
    enc = keyset.get("encSymKey")
    if not isinstance(enc, dict):
        notes.append("%s: keyset %s has no encSymKey - skipped"
                     % (where, keyset.get("uuid") or "?"))
        return None
    alg, p2c = enc.get("alg"), enc.get("p2c")
    if not isinstance(alg, str) or not alg:
        notes.append("%s: encSymKey has no alg - skipped" % where)
        return None
    if alg != "PBES2g-HS256":
        notes.append("%s: encSymKey alg is %r (only PBES2g-HS256 is "
                     "known) - the line may not verify" % (where, alg))
    if enc.get("enc") not in (None, "A256GCM"):
        notes.append("%s: encSymKey uses %r encryption, not A256GCM - "
                     "skipped" % (where, enc.get("enc")))
        return None
    if not isinstance(p2c, int) or isinstance(p2c, bool) or p2c < 1:
        notes.append("%s: encSymKey has no usable iteration count (p2c) "
                     "- skipped" % where)
        return None
    try:
        p2s = _op_b64d(enc.get("p2s") or "")
        iv = _op_b64d(enc.get("iv") or "")
        blob = _op_b64d(enc.get("data") or "")
    except (binascii.Error, ValueError):
        notes.append("%s: encSymKey fields are not valid base64 - skipped"
                     % where)
        return None
    if not p2s:
        notes.append("%s: encSymKey has no PBKDF2 salt (p2s) - skipped"
                     % where)
        return None
    if not 12 <= len(iv) <= 16:      # module: iv token is 24-32 hex
        notes.append("%s: encSymKey iv is %d bytes (12-16 expected) - "
                     "skipped" % (where, len(iv)))
        return None
    if len(blob) <= 16:
        notes.append("%s: encSymKey data is too short (no ciphertext) - "
                     "skipped" % where)
        return None
    ciphertext, tag = blob[:-16], blob[-16:]
    if not 8 <= len(ciphertext) <= 2048:  # module: ct token is 16-4096 hex
        notes.append("%s: encSymKey ciphertext is %d bytes (mode 31800 "
                     "takes 8-2048) - skipped" % (where, len(ciphertext)))
        return None
    version, account_id, secret = sk
    hkdf_salt = _hkdf_sha256(p2s, email.encode("utf-8"),
                             alg.encode("utf-8"), 32)
    hkdf_key = _hkdf_sha256(secret.encode("utf-8"),
                            account_id.encode("utf-8"),
                            version.encode("utf-8"), 32)
    label = ("1Password 8 account %s (keyset %s, %d iterations)"
             % (email, keyset.get("uuid") or "?", p2c))
    return (format_mobilekeychain(email, hkdf_salt, hkdf_key, p2c, iv,
                                  ciphertext, tag), label)


def pair_accounts_keysets(accounts, keysets, notes, where):
    """Pair account records with their password-encrypted ('mp') keyset.
    -> [(account, keyset)]. Linkage: keyset.account_id == account.id
    when present; otherwise the only sane fallback (a single account or
    a single mp keyset) is used — ambiguous leftovers are noted, never
    guessed."""
    accounts = [a for a in accounts if isinstance(a, dict)]
    mp = [k for k in keysets if isinstance(k, dict)
          and str(k.get("encryptedBy") or "").lower() == "mp"]
    if not accounts:
        notes.append("%s: no 1Password 8 account record found (email + "
                     "Secret Key)" % where)
        return []
    if not mp:
        if keysets:
            notes.append("%s: no keyset encrypted by the account password "
                         "(encryptedBy=mp) found" % where)
        return []
    pairs = []
    for acc in accounts:
        acc_id = acc.get("id")
        if acc_id is not None:
            ks = next((k for k in mp if k.get("account_id") == acc_id),
                      None)
            if ks is not None:
                pairs.append((acc, ks))
    if not pairs:
        if len(accounts) == 1:
            pairs = [(accounts[0], k) for k in mp]
        elif len(mp) == 1:
            pairs = [(a, mp[0]) for a in accounts]
        else:
            notes.append("%s: %d accounts and %d password-encrypted "
                         "keysets cannot be matched reliably - skipped "
                         "(contact us for a manual extraction)"
                         % (where, len(accounts), len(mp)))
    return pairs


def scan_mobile_records(accounts, keysets, notes, where):
    """-> [{'hash','mode','where'}] from account/keyset dict lists."""
    found = []
    seen = set()
    for account, keyset in pair_accounts_keysets(accounts, keysets, notes,
                                                 where):
        built = build_mobilekeychain(account, keyset, notes, where)
        if built is None:
            continue
        line, label = built
        if line in seen:
            continue
        seen.add(line)
        found.append({"hash": line, "mode": MODE_MOBILEKEYCHAIN,
                      "where": label})
    return found


def _json_any(text):
    """Parse a JSON file that holds a list or an object -> list/dict/None."""
    text = text.strip()
    if not text:
        return None
    start = min([i for i in (text.find("{"), text.find("[")) if i >= 0],
                default=-1)
    if start < 0:
        return None
    end = max(text.rfind("}"), text.rfind("]"))
    if end < start:
        return None
    try:
        obj = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return obj if isinstance(obj, (dict, list)) else None


def scan_mobile_json(path, notes):
    """A folder with accounts.json / keysets.json (1Password exports),
    or one JSON file holding both lists. -> {'hashes', 'note'}."""
    accounts, keysets = [], []
    if os.path.isfile(path):
        obj = _json_any(_read_text(path) or "")
        if isinstance(obj, dict):
            if isinstance(obj.get("accounts"), list):
                accounts = obj["accounts"]
            if isinstance(obj.get("keysets"), list):
                keysets = obj["keysets"]
            if not accounts and isinstance(obj.get("email"), str):
                accounts = [obj]
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict) and "encSymKey" in item:
                    keysets.append(item)
                elif isinstance(item, dict) and "email" in item:
                    accounts.append(item)
    else:
        acc_obj = _json_any(
            _read_text(os.path.join(path, OP8_JSON_ACCOUNTS)) or "")
        ks_obj = _json_any(
            _read_text(os.path.join(path, OP8_JSON_KEYSETS)) or "")
        if isinstance(acc_obj, list):
            accounts = acc_obj
        elif isinstance(acc_obj, dict):
            accounts = acc_obj.get("accounts") or [acc_obj]
        if isinstance(ks_obj, list):
            keysets = ks_obj
        elif isinstance(ks_obj, dict):
            keysets = ks_obj.get("keysets") or [ks_obj]
    found = scan_mobile_records(accounts, keysets, notes, path)
    note = None
    if not found and not notes:
        note = ("%s: no usable 1Password 8 account/keyset JSON here"
                % path)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    return {"hashes": found, "note": note}


# ----------------------------------------- Chromium LevelDB (stdlib reader)
# Same battle-tested reader as the other extractors: log files, sstables
# and raw Snappy, no third-party packages. The originals are copied to a
# temp dir first so a running browser's locks cannot break the read.

LOG_BLOCK_SIZE = 32768
SSTABLE_MAGIC = 0xDB4775248B80FB57


def _varint(data, pos):
    result = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
    raise ValueError("truncated varint")


def snappy_decompress(data):
    """Decompress a raw (unframed) Snappy stream."""
    _, pos = _varint(data, 0)
    out = bytearray()
    while pos < len(data):
        tag = data[pos]
        pos += 1
        kind = tag & 0x03
        if kind == 0:  # literal
            n = tag >> 2
            if n < 60:
                length = n + 1
            else:
                nbytes = n - 59
                length = int.from_bytes(data[pos:pos + nbytes], "little") + 1
                pos += nbytes
            out += data[pos:pos + length]
            pos += length
        else:
            if kind == 1:      # copy, 1-byte offset
                length = ((tag >> 2) & 0x07) + 4
                offset = ((tag & 0xE0) << 3) | data[pos]
                pos += 1
            elif kind == 2:    # copy, 2-byte offset
                length = (tag >> 2) + 1
                offset = int.from_bytes(data[pos:pos + 2], "little")
                pos += 2
            else:              # copy, 4-byte offset
                length = (tag >> 2) + 1
                offset = int.from_bytes(data[pos:pos + 4], "little")
                pos += 4
            if offset < 1 or offset > len(out):
                raise ValueError("snappy: invalid copy offset")
            for _ in range(length):
                out.append(out[-offset])
    return bytes(out)


def _read_block(data, offset, size):
    block = data[offset:offset + size]
    trailer = data[offset + size:offset + size + 5]
    if len(block) < size or len(trailer) < 5:
        raise ValueError("truncated block")
    ctype = trailer[0]
    if ctype == 0:
        return block
    if ctype == 1:
        return snappy_decompress(block)
    raise ValueError("unknown block compression type %d" % ctype)


def _entry_items(block):
    """(internal_key, value) of all entries in an uncompressed block
    (restart-point format with prefix-shared keys)."""
    if len(block) < 4:
        return
    try:
        num_restarts = int.from_bytes(block[-4:], "little")
        limit = len(block) - 4 - 4 * num_restarts
        pos = 0
        key = b""
        while pos < limit:
            shared, pos = _varint(block, pos)
            non_shared, pos = _varint(block, pos)
            vlen, pos = _varint(block, pos)
            key = key[:shared] + bytes(block[pos:pos + non_shared])
            pos += non_shared
            yield key, bytes(block[pos:pos + vlen])
            pos += vlen
    except (ValueError, IndexError):
        return


def _entry_values(block):
    """Values of all entries in an uncompressed block (restart-point
    format)."""
    if len(block) < 4:
        return
    try:
        num_restarts = int.from_bytes(block[-4:], "little")
        limit = len(block) - 4 - 4 * num_restarts
        pos = 0
        while pos < limit:
            _, pos = _varint(block, pos)
            non_shared, pos = _varint(block, pos)
            vlen, pos = _varint(block, pos)
            pos += non_shared
            yield bytes(block[pos:pos + vlen])
            pos += vlen
    except (ValueError, IndexError):
        return


def sstable_payloads(path):
    """Decompressed contents of every data block in a .ldb/.sst file."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return
    if len(data) < 48 or int.from_bytes(data[-8:], "little") != SSTABLE_MAGIC:
        return
    try:
        footer = data[-48:-8]
        _, p = _varint(footer, 0)
        _, p = _varint(footer, p)
        idx_off, p = _varint(footer, p)
        idx_size, p = _varint(footer, p)
        index_block = _read_block(data, idx_off, idx_size)
    except (ValueError, IndexError):
        return
    for handle in _entry_values(index_block):
        try:
            off, q = _varint(handle, 0)
            size, q = _varint(handle, q)
            yield _read_block(data, off, size)
        except (ValueError, IndexError):
            continue


def log_record_payloads(path):
    """Logical record payloads (WriteBatches) from a .log file,
    reassembled across 32 KiB block fragments."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return
    fragments = []
    for block_start in range(0, len(data), LOG_BLOCK_SIZE):
        block = data[block_start:block_start + LOG_BLOCK_SIZE]
        pos = 0
        while pos + 7 <= len(block):
            length = int.from_bytes(block[pos + 4:pos + 6], "little")
            rtype = block[pos + 6]
            pos += 7
            if rtype == 0 and length == 0:
                break
            if pos + length > len(block):
                break
            payload = block[pos:pos + length]
            pos += length
            if rtype == 1:
                yield bytes(payload)
                fragments = []
            elif rtype == 2:
                fragments = [payload]
            elif rtype == 3:
                if fragments:
                    fragments.append(payload)
            elif rtype == 4:
                if fragments:
                    fragments.append(payload)
                    yield b"".join(fragments)
                    fragments = []


def writebatch_items(record):
    """All (key, value) pairs stored by a WriteBatch log record."""
    if len(record) < 12:
        return
    pos = 12
    try:
        while pos < len(record):
            rtype = record[pos]
            pos += 1
            klen, pos = _varint(record, pos)
            key = bytes(record[pos:pos + klen])
            pos += klen
            if rtype == 1:
                vlen, pos = _varint(record, pos)
                yield key, bytes(record[pos:pos + vlen])
                pos += vlen
            elif rtype == 0:
                continue
            else:
                break
    except (ValueError, IndexError):
        return


def leveldb_values(db_dir):
    """Every value readable from a LevelDB directory (.ldb/.sst data
    blocks and .log WriteBatches)."""
    try:
        names = os.listdir(db_dir)
    except OSError:
        return
    for name in sorted(names):
        low = name.lower()
        if low.endswith((".ldb", ".sst")):
            for block in sstable_payloads(os.path.join(db_dir, name)):
                for _ikey, value in _entry_items(block):
                    yield value
    for name in sorted(names):
        if name.lower().endswith(".log"):
            for record in log_record_payloads(os.path.join(db_dir, name)):
                for _key, value in writebatch_items(record):
                    yield value


def copy_to_temp(src_dir, dst):
    """Copy a (possibly locked) LevelDB folder; returns the file paths
    that could not be copied. The originals are only read."""
    failures = []
    for root, _dirs, files in os.walk(src_dir):
        rel = os.path.relpath(root, src_dir)
        target = os.path.join(dst, rel)
        os.makedirs(target, exist_ok=True)
        for name in files:
            if name == "LOCK":  # the lock file itself is never needed
                continue
            s = os.path.join(root, name)
            try:
                shutil.copy2(s, os.path.join(target, name))
            except OSError:
                failures.append(os.path.join(rel, name))
    return failures


# -------------------------------------------- V8-serialized record carving
# The 1Password 8 app and its browser extension keep the account record
# (email + Secret Key) and the keyset records (encSymKey{alg,p2c,p2s,iv,
# data}, encryptedBy) as V8-serialized objects inside Chromium IndexedDB
# values. The carver below ports the proven approach: hunt the field-name
# patterns in the raw bytes and decode just enough V8 (strings, ints,
# nested objects) to recover the records.

_V8_STR = 0x22     # '"' string tag
_V8_OBJ = 0x6F     # 'o' begin-object tag
_V8_END = 0x7B     # '{' end-object tag
_V8_INT = 0x49     # 'I' zigzag-varint int32 tag


def _v8_read_string(data, pos):
    """V8 string at pos ('"' tag + varint length + bytes) -> (str, pos)."""
    if pos >= len(data) or data[pos] != _V8_STR:
        return None, pos
    pos += 1
    length, pos = _varint(data, pos)
    if pos + length > len(data):
        return None, pos
    return data[pos:pos + length].decode("utf-8", "replace"), pos + length


def _v8_parse_object(data, pos):
    """V8 object at pos ('o' tag) -> (dict, pos). Tolerant: unknown value
    tags are skipped one byte at a time (the records we carve only use
    strings, zigzag ints and nested objects)."""
    if pos >= len(data) or data[pos] != _V8_OBJ:
        return None, pos
    pos += 1
    obj = {}
    while pos < len(data):
        if data[pos] == _V8_END:
            pos += 1
            try:
                _, pos = _varint(data, pos)
            except ValueError:
                pass
            break
        key, new_pos = _v8_read_string(data, pos)
        if key is None:
            break
        pos = new_pos
        if pos >= len(data):
            break
        tag = data[pos]
        if tag == _V8_STR:
            obj[key], pos = _v8_read_string(data, pos)
            if obj[key] is None:
                break
        elif tag == _V8_OBJ:
            obj[key], pos = _v8_parse_object(data, pos)
            if obj[key] is None:
                break
        elif tag == _V8_INT:
            pos += 1
            try:
                val, pos = _varint(data, pos)
            except ValueError:
                break
            obj[key] = (val >> 1) ^ -(val & 1)  # zigzag decode
        else:
            pos += 1  # null/oddball/double/other: skip the tag
    return obj, pos


def _carve_accounts(blob):
    """Account records carved from raw IndexedDB bytes: an 'email' string
    field followed (within 300 bytes) by a 'secretKey' string field."""
    out = []
    seen = set()
    idx = 0
    while True:
        pos = blob.find(b'"\x05email"', idx)
        if pos == -1:
            break
        idx = pos + 1
        try:
            email, epos = _v8_read_string(blob, pos + len(b'"\x05email'))
        except ValueError:
            continue
        if not email or "@" not in email or len(email) > 255:
            continue
        window = blob[epos:epos + 300]
        secret = None
        for pat in (b'\x09secretKey"', b'"\x09secretKey"'):
            s = window.find(pat)
            if s == -1:
                continue
            try:
                cand, _ = _v8_read_string(window, s + len(pat) - 1)
            except ValueError:
                continue
            if cand and len(cand) < 100 and "-" in cand:
                secret = cand
                break
        if secret is None:
            continue
        if _parse_secret_key(secret) is None:
            continue
        if (email, secret) in seen:
            continue
        seen.add((email, secret))
        out.append({"email": email, "secretKey": secret})
    return out


def _carve_keysets(blob):
    """Keyset records carved from raw IndexedDB bytes: every
    '"\\x09encSymKey" + V8-object occurrence, with uuid/encryptedBy read
    from the 100 bytes in front of it."""
    out = []
    seen = set()
    idx = 0
    while True:
        pos = blob.find(b'"\x09encSymKeyo', idx)
        if pos == -1:
            break
        idx = pos + 1
        try:
            enc, _ = _v8_parse_object(blob, pos + len(b'"\x09encSymKey'))
        except (ValueError, IndexError):
            continue
        if not isinstance(enc, dict) \
                or not enc.get("data") or not enc.get("alg"):
            continue
        ks = {"uuid": None, "encryptedBy": None, "encSymKey": enc}
        chunk = blob[max(0, pos - 100):pos]
        for name, field in ((b'"\x04uuid"', "uuid"),
                            (b'"\x0bencryptedBy"', "encryptedBy")):
            fpos = chunk.rfind(name)
            if fpos == -1:
                continue
            try:
                val, _ = _v8_read_string(chunk, fpos + len(name) - 1)
            except ValueError:
                continue
            if val and len(val) < 100:
                ks[field] = val
        key = ks["uuid"] or enc["data"]
        if key in seen:
            continue
        seen.add(key)
        out.append(ks)
    return out


def scan_mobile_leveldb(db_dir, where, notes):
    """Scan one Chromium LevelDB folder (browser-extension IndexedDB or
    a 1Password 8 app store) for 1Password 8 account/keyset records.
    -> {'hashes', 'note'}."""
    blob = bytearray()
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for value in leveldb_values(tmp):
            blob += value
    if failures:
        notes.append("%s: could not copy %s — close the app/browser and "
                     "run again" % (db_dir, ", ".join(failures)))
    found = scan_mobile_records(_carve_accounts(bytes(blob)),
                                _carve_keysets(bytes(blob)),
                                notes, where)
    note = None
    if not found and not notes:
        note = ("%s: no 1Password 8 account/keyset records found in this "
                "database" % db_dir)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    return {"hashes": found, "note": note}


# ---------------------------------------------------------------- extraction

def _json_object(text):
    """Parse a .js file that holds a JSON object, tolerating a leading
    'var name =' wrapper. -> dict or None."""
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        return None
    try:
        obj = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def parse_agilekeychain(keys_obj, notes):
    """encryptionKeys.js object -> [(hash_line, label)]."""
    entries = keys_obj.get("list")
    if not isinstance(entries, list):
        notes.append("encryptionKeys.js has no key list")
        return []
    out = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        level = entry.get("level") or entry.get("identifier") or "key"
        data_b64 = entry.get("data")
        iterations = entry.get("iterations")
        if not isinstance(data_b64, str) or not isinstance(iterations, int):
            notes.append("key entry %s misses data/iterations - skipped"
                         % level)
            continue
        if iterations < 1:
            notes.append("key entry %s has no usable iteration count - "
                         "skipped" % level)
            continue
        try:
            blob = base64.b64decode(data_b64, validate=True)
        except (binascii.Error, ValueError):
            notes.append("key entry %s: data is not valid base64 - skipped"
                         % level)
            continue
        if len(blob) != AGILE_BLOB_LEN or blob[:8] != AGILE_MAGIC:
            notes.append("key entry %s: unexpected blob (%d bytes, no "
                         "Salted__ header) - skipped" % (level, len(blob)))
            continue
        salt, ciphertext = blob[8:16], blob[16:]
        out.append((format_agilekeychain(iterations, salt, ciphertext),
                    "AgileKeychain master key (%s, %d iterations)"
                    % (level, iterations)))
    return out


def parse_opvault_profile(profile, notes):
    """profile.js object -> [(hash_line, label)]."""
    missing = [k for k in ("salt", "masterKey", "iterations")
               if k not in profile]
    if missing:
        notes.append("profile.js misses %s" % ", ".join(missing))
        return []
    try:
        salt = base64.b64decode(profile["salt"], validate=True)
        blob = base64.b64decode(profile["masterKey"], validate=True)
        iterations = int(profile["iterations"])
    except (binascii.Error, ValueError, TypeError):
        notes.append("profile.js fields are malformed (bad base64 or "
                     "iteration count)")
        return []
    if len(salt) != 16:
        notes.append("the salt is %d bytes, mode 8200 needs 16"
                     % len(salt))
        return []
    if iterations < 1:
        notes.append("the iteration count is unusable")
        return []
    if blob[:8] != OPDATA_MAGIC:
        notes.append("the master key does not start with opdata01 - "
                     "unknown vault format")
        return []
    if len(blob) < OPDATA_LEN_MIN or (len(blob) - 32) % 16 != 0:
        notes.append("the master key blob has an unexpected size (%d "
                     "bytes)" % len(blob))
        return []
    data = blob[:-32]
    if len(data) > OPDATA_DATA_MAX:
        notes.append("the master key blob is too large for hashcat mode "
                     "8200 (%d bytes)" % len(blob))
        return []
    label = "OPVault master key (%s, %d iterations)" % (
        profile.get("profileName") or profile.get("uuid") or "profile",
        iterations)
    return [(format_opvault(blob[-32:], salt, iterations, data), label)]


def vault_kind(path):
    """-> 'agile' | 'opvault' | None for a vault folder (or loose file)."""
    if os.path.isfile(path):
        name = os.path.basename(path)
        if name == "encryptionKeys.js":
            return "agile"
        if name == "profile.js":
            return "opvault"
        return None
    if not os.path.isdir(path):
        return None
    if os.path.isfile(os.path.join(path, "data", "default",
                                   "encryptionKeys.js")) \
            or os.path.isfile(os.path.join(path, "encryptionKeys.js")):
        return "agile"
    if os.path.isfile(os.path.join(path, "default", "profile.js")) \
            or os.path.isfile(os.path.join(path, "profile.js")):
        return "opvault"
    return None


def _first_existing(path, candidates):
    for rel in candidates:
        c = os.path.join(path, rel)
        if os.path.isfile(c):
            return c
    return None


def scan_vault(path):
    """Scan one vault folder (or a direct .js file). -> {'hashes', 'note'}.
    Read-only: the small .js files are only read, never written."""
    kind = vault_kind(path)
    found, notes = [], []
    if kind == "agile":
        f = path if os.path.isfile(path) else _first_existing(path, [
            os.path.join("data", "default", "encryptionKeys.js"),
            "encryptionKeys.js"])
        obj = _json_object(_read_text(f) or "")
        if obj is None:
            notes.append("%s: encryptionKeys.js is not readable JSON" % f)
        else:
            for line, label in parse_agilekeychain(obj, notes):
                found.append({"hash": line, "mode": MODE_AGILEKEYCHAIN,
                              "where": label})
    elif kind == "opvault":
        f = path if os.path.isfile(path) else _first_existing(path, [
            os.path.join("default", "profile.js"), "profile.js"])
        obj = _json_object(_read_text(f) or "")
        if obj is None:
            notes.append("%s: profile.js is not readable JSON" % f)
        else:
            for line, label in parse_opvault_profile(obj, notes):
                found.append({"hash": line, "mode": MODE_OPVAULT,
                              "where": label})
    note = None
    if not found and not notes:
        note = ("%s: no 1Password vault found (no .agilekeychain or "
                ".opvault structure here)" % path)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    return {"hashes": found, "note": note}


# ---------------------------------------------------------------- discovery

def _candidate_roots():
    """Directories worth walking for *.agilekeychain / *.opvault folders."""
    system = platform.system()
    home = os.path.expanduser("~")
    roots = [home,
             os.path.join(home, "Documents"),
             os.path.join(home, "Desktop"),
             os.path.join(home, "Dropbox")]
    for env in ("OneDrive", "OneDriveCommercial", "OneDriveConsumer"):
        if os.environ.get(env):
            roots.append(os.environ[env])
    try:
        for e in os.scandir(home):
            if e.is_dir(follow_symlinks=False) \
                    and e.name.lower().startswith(("onedrive", "dropbox")):
                roots.append(e.path)
    except OSError:
        pass
    if system == "Windows":
        la = os.environ.get("LOCALAPPDATA",
                            os.path.join(home, "AppData", "Local"))
        ra = os.environ.get("APPDATA",
                            os.path.join(home, "AppData", "Roaming"))
        roots += [os.path.join(la, "1Password"), os.path.join(ra, "1Password")]
    elif system == "Darwin":
        lib = os.path.join(home, "Library")
        asup = os.path.join(lib, "Application Support")
        try:
            for e in os.scandir(asup):
                if e.is_dir(follow_symlinks=False) \
                        and e.name.lower().startswith("1password"):
                    roots.append(e.path)
        except OSError:
            pass
        gc = os.path.join(lib, "Group Containers")
        try:
            for e in os.scandir(gc):
                if e.is_dir(follow_symlinks=False) \
                        and ("1password" in e.name.lower()
                             or "agilebits" in e.name.lower()):
                    roots.append(e.path)
        except OSError:
            pass
        roots.append(os.path.join(lib, "Mobile Documents"))
    else:
        roots.append(os.path.join(home, ".1password"))
    out, seen = [], set()
    for r in roots:
        r = os.path.normpath(r)
        if r not in seen and os.path.isdir(r):
            seen.add(r)
            out.append(r)
    return out


def _trace_paths():
    """Vault paths referenced from 1Password settings files (recent-file
    traces). Any JSON string ending in .agilekeychain/.opvault counts."""
    out = []
    for root in _candidate_roots():
        if os.path.basename(root).lower() != "1password":
            continue
        for dirpath, _dirs, files in os.walk(root):
            if dirpath.count(os.sep) - root.count(os.sep) > 3:
                continue
            for name in files:
                if not name.endswith(".json"):
                    continue
                obj = _json_object(_read_text(os.path.join(dirpath, name))
                                   or "")
                if obj is None:
                    continue
                stack = [obj]
                while stack:
                    cur = stack.pop()
                    if isinstance(cur, dict):
                        stack.extend(cur.values())
                    elif isinstance(cur, list):
                        stack.extend(cur)
                    elif isinstance(cur, str) and cur.lower().endswith(
                            (".agilekeychain", ".opvault")) \
                            and os.path.isdir(cur):
                        out.append(cur)
    return out


def find_vaults():
    """-> [{'path', 'where'}] vault folders detected on this machine."""
    found, seen = [], set()

    def add(path, where):
        path = os.path.normpath(path)
        if path in seen:
            return
        kind = vault_kind(path)
        if kind is None:
            return
        seen.add(path)
        found.append({"path": path,
                      "where": "%s (%s)" % (
                          "AgileKeychain" if kind == "agile" else "OPVault",
                          where)})

    for path in _trace_paths():
        add(path, "referenced by 1Password settings")
    for root in _candidate_roots():
        stack = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            if depth > MAX_DEPTH:
                continue
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        low = entry.name.lower()
                        if low.endswith((".agilekeychain", ".opvault")):
                            add(entry.path, entry.name)
                            continue
                        try:
                            if not entry.is_dir(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        if low not in SKIP_DIRS and not low.startswith("."):
                            stack.append((entry.path, depth + 1))
            except OSError:
                continue
    return sorted(found, key=lambda s: s["path"])


def vaults_under(path):
    """Manual/--dir target: the path itself if it is a vault, else vaults
    nested inside it (shallow)."""
    if vault_kind(path) is not None:
        return [{"path": path, "where": os.path.basename(path)}]
    if not os.path.isdir(path):
        return None
    found = []
    stack = [(path, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth >= 4:
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    low = entry.name.lower()
                    if low.endswith((".agilekeychain", ".opvault")) \
                            and vault_kind(entry.path) is not None:
                        found.append({"path": entry.path, "where": low})
                    else:
                        try:
                            if entry.is_dir(follow_symlinks=False) \
                                    and low not in SKIP_DIRS \
                                    and not low.startswith("."):
                                stack.append((entry.path, depth + 1))
                        except OSError:
                            continue
        except OSError:
            continue
    return found or None


# -------------------------------------------------- 1Password 8 discovery

BROWSER_LABELS = {
    "chrome sxs": "Chrome Canary",
    "chrome": "Google Chrome",
    "microsoft edge": "Microsoft Edge",
    "edge": "Microsoft Edge",
    "brave-browser": "Brave",
    "vivaldi": "Vivaldi",
    "opera stable": "Opera",
    "opera": "Opera",
    "com.operasoftware.opera": "Opera",
    "yandexbrowser": "Yandex Browser",
    "whale": "Naver Whale",
    "chromium": "Chromium",
}


def _path_parts(path):
    return [p for p in re.split(r"[\\/]+", path) if p]


def _store_label(store_path):
    parts = [p.lower() for p in _path_parts(store_path)]
    for p in parts:
        if p in BROWSER_LABELS:
            return BROWSER_LABELS[p]
    if "user data" in parts:
        i = parts.index("user data")
        if i > 0:
            return _path_parts(store_path)[i - 1]
    return None


def _looks_like_leveldb(path):
    try:
        return any(e.name.lower().endswith((".log", ".ldb", ".sst"))
                   for e in os.scandir(path))
    except OSError:
        return False


def _op8_app_roots():
    """1Password 8 desktop app data directories, per platform."""
    system = platform.system()
    home = os.path.expanduser("~")
    roots = []
    if system == "Windows":
        la = os.environ.get("LOCALAPPDATA",
                            os.path.join(home, "AppData", "Local"))
        ra = os.environ.get("APPDATA",
                            os.path.join(home, "AppData", "Roaming"))
        roots += [os.path.join(ra, "1Password"),
                  os.path.join(la, "1Password")]
    elif system == "Darwin":
        lib = os.path.join(home, "Library")
        roots.append(os.path.join(lib, "Application Support", "1Password"))
        gc = os.path.join(lib, "Group Containers")
        try:
            for e in os.scandir(gc):
                if e.is_dir(follow_symlinks=False) \
                        and "1password" in e.name.lower():
                    roots.append(e.path)
        except OSError:
            pass
    else:
        roots.append(os.path.join(home, ".config", "1Password"))
    return [r for r in roots if os.path.isdir(r)]


def find_mobile_stores():
    """-> [{'kind', 'path', 'where'}] 1Password 8 storage on this machine:
    the browser extension's IndexedDB LevelDB (Chromium profiles), any
    LevelDB store inside the desktop app's data dirs, and exported
    accounts.json/keysets.json pairs."""
    found, seen = [], set()

    def add(kind, path, where):
        path = os.path.normpath(path)
        if path in seen:
            return
        seen.add(path)
        found.append({"kind": kind, "path": path, "where": where})

    # 1Password app dirs: LevelDB stores + exported JSON pairs
    for root in _op8_app_roots():
        stack = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            if depth > 8:
                continue
            try:
                entries = list(os.scandir(path))
            except OSError:
                continue
            names = {e.name for e in entries}
            if OP8_JSON_ACCOUNTS in names and OP8_JSON_KEYSETS in names:
                add("json", path, "1Password 8 export")
                continue
            if any(n.lower().endswith((".log", ".ldb", ".sst"))
                   for n in names):
                add("leveldb", path, "1Password 8 app data")
                continue
            for e in entries:
                low = e.name.lower()
                try:
                    if e.is_dir(follow_symlinks=False) \
                            and low not in SKIP_DIRS \
                            and not low.startswith("."):
                        stack.append((e.path, depth + 1))
                except OSError:
                    continue

    # Chromium browser profiles: the extension's IndexedDB LevelDB
    home = os.path.expanduser("~")
    system = platform.system()
    if system == "Windows":
        roots = [
            os.environ.get("LOCALAPPDATA",
                           os.path.join(home, "AppData", "Local")),
            os.environ.get("APPDATA",
                           os.path.join(home, "AppData", "Roaming")),
        ]
    elif system == "Darwin":
        roots = [os.path.join(home, "Library", "Application Support")]
    else:
        roots = [os.path.join(home, ".config")]
    for root in roots:
        if not os.path.isdir(root):
            continue
        stack = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            if depth >= STORE_MAX_DEPTH:
                continue
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        if entry.name in OP8_IDB_DIRNAMES \
                                and os.path.basename(path) == IDB_PARENT \
                                and _looks_like_leveldb(entry.path):
                            browser = _store_label(entry.path) \
                                or "Chromium browser"
                            profile = os.path.basename(
                                os.path.dirname(path))
                            add("leveldb", entry.path,
                                "%s extension, profile %s, IndexedDB"
                                % (browser, profile))
                            continue
                        try:
                            if not entry.is_dir(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        if entry.name.lower() not in SKIP_DIRS \
                                and not entry.name.startswith("."):
                            stack.append((entry.path, depth + 1))
            except OSError:
                continue
    return sorted(found, key=lambda s: s["path"])


def mobile_targets_under(path):
    """Manual/--dir target: the path itself when it is a 1Password 8
    store (LevelDB folder, JSON export folder or single JSON file), else
    such stores nested inside it (shallow)."""
    if os.path.isfile(path):
        obj = _json_any(_read_text(path) or "")
        looks = isinstance(obj, dict) and (
            isinstance(obj.get("accounts"), list)
            or isinstance(obj.get("keysets"), list)
            or ("email" in obj and "secretKey" in obj))
        if isinstance(obj, list):
            looks = any(isinstance(i, dict)
                        and ("encSymKey" in i or "email" in i)
                        for i in obj)
        if looks:
            return [{"kind": "json", "path": path,
                     "where": "1Password 8 JSON file"}]
        return None
    if not os.path.isdir(path):
        return None
    found = []
    stack = [(path, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth >= 4:
            continue
        try:
            entries = list(os.scandir(cur))
        except OSError:
            continue
        names = {e.name for e in entries}
        if OP8_JSON_ACCOUNTS in names and OP8_JSON_KEYSETS in names:
            found.append({"kind": "json", "path": cur,
                          "where": "1Password 8 export"})
            continue
        if any(n.lower().endswith((".log", ".ldb", ".sst")) for n in names):
            found.append({"kind": "leveldb", "path": cur,
                          "where": "1Password 8 database"})
            continue
        for e in entries:
            low = e.name.lower()
            try:
                if e.is_dir(follow_symlinks=False) \
                        and low not in SKIP_DIRS and not low.startswith("."):
                    stack.append((e.path, depth + 1))
            except OSError:
                continue
    return found or None


# ---------------------------------------------------------------- interaction

GRAY = "\x1b[90m"
CYAN = "\x1b[36m"
RESET = "\x1b[0m"


def _enable_console_features():
    """Enable ANSI colors and UTF-8 output on the Windows console."""
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleOutputCP(65001)  # UTF-8
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_ulong()
        kernel32.GetConsoleMode(handle, ctypes.byref(mode))
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


class Spinner:
    """A \\|/- spinner inside a terminal-width box, redrawn in place."""

    FRAMES = "\\|/-"

    def __init__(self, text):
        self.text = text
        self.inner = max(1, shutil.get_terminal_size().columns - 2)
        self.rows = -(-len(text + " " + self.FRAMES[0]) // self.inner) + 2
        self._stop = None
        self._thread = None

    def _render(self, frame):
        border = "+" + "=" * self.inner + "+"
        line = "%s %s" % (self.text, frame)
        chunks = [line[i:i + self.inner]
                  for i in range(0, len(line), self.inner)]
        rows = [border] + ["|" + c + " " * (self.inner - len(c)) + "|"
                           for c in chunks] + [border]
        return "\n".join(rows) + "\n"

    def __enter__(self):
        if sys.stdout.isatty():
            sys.stdout.write(self._render(self.FRAMES[0]))
            sys.stdout.flush()
            self._stop = threading.Event()
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        else:
            print(self.text)
        return self

    def _spin(self):
        i = 1
        while not self._stop.is_set():
            sys.stdout.write("\x1b[%dA" % self.rows + "\x1b[J" +
                             self._render(self.FRAMES[i % 4]))
            sys.stdout.flush()
            i += 1
            self._stop.wait(0.1)

    def __exit__(self, *exc):
        if self._thread:
            self._stop.set()
            self._thread.join()
        return False


def _read_key():
    """One keypress -> 'up', 'down', 'enter', or None."""
    if os.name == "nt":
        import msvcrt
        ch = msvcrt.getwch()
        if ch in ("\r", "\n"):
            return "enter"
        if ch in ("\x00", "\xe0"):  # special-key prefix
            return {"H": "up", "P": "down"}.get(msvcrt.getwch())
        return None
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if ch in ("\r", "\n"):
            return "enter"
        if ch == "\x1b" and sys.stdin.read(1) == "[":
            return {"A": "up", "B": "down"}.get(sys.stdin.read(1))
        return None
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _visible_len(s):
    """Length of a string without ANSI escape sequences."""
    return len(re.sub(r"\x1b\[[0-9;]*m", "", s))


def print_box(lines):
    """Print lines inside a terminal-width frame, hard-wrapping long ones.
    The frame is drawn with colored spaces, so copying the text does not
    pick up any border characters. On a non-terminal, prints as-is."""
    if not sys.stdout.isatty():
        for line in lines:
            print(line)
        return
    inner = max(1, shutil.get_terminal_size().columns - 2)
    border = "+" + "=" * inner + "+"
    print(border)
    for line in lines:
        if line.startswith("[Hash] ") and len(line) > inner:
            # Borderless wrap: no right border on the first row (it fills the
            # full terminal width) and no left border on continuations, so
            # copying the wrapped hash does not pick up border characters.
            print("|" + line[:inner + 1])
            rest = line[inner + 1:]
            for i in range(0, len(rest), inner):
                chunk = rest[i:i + inner]
                print(chunk + " " * (inner + 1 - len(chunk)) + "|")
        else:
            chunks = [line[i:i + inner] for i in range(0, len(line), inner)] \
                     if line else [""]
            for chunk in chunks:
                print("|" + chunk + " " * (inner - len(chunk)) + "|")
    print(border)


def arrow_select(title, options, default=0):
    """Interactive selector in a box: up/down arrows, Enter to confirm.

    options: list of (text, hint) tuples; the hint is rendered gray and is
    only visible while the cursor is NOT on that option.
    The whole box is erased after the selection, leaving no trace.
    Falls back to a numbered prompt when there is no real terminal, and to an
    unboxed menu when the terminal is too narrow for the box.
    """
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return prompt_choice(
            title, [t + ((" " + h) if h else "") for t, h in options], default)
    _enable_console_features()
    sel = default

    hint_text = "(up/down, Enter)"
    inner = max([len(title) + 1 + len(hint_text)] +
                [2 + len(text) + (1 + len(hint) if hint else 0)
                 for text, hint in options])
    use_box = inner <= shutil.get_terminal_size().columns - 2

    def display_rows():
        """Rows the unboxed menu really occupies, counting wraps on a
        narrow terminal (the boxed path never wraps by construction)."""
        if use_box:
            return len(options) + 3
        width = shutil.get_terminal_size().columns
        r = max(1, -(-(len(title) + 1 + len(hint_text)) // width))
        for i, (text, hint) in enumerate(options):
            line = "  " + text + ((" " + hint) if hint and i != sel else "")
            r += max(1, -(-len(line) // width))
        return r

    def row(content):
        pad = inner - _visible_len(content)
        return "|" + content + " " * max(0, pad) + "|"

    def render():
        if use_box:
            print("\x1b[2K" + "+" + "=" * inner + "+")
        title_line = title + " " + GRAY + hint_text + RESET
        print("\x1b[2K" + (row(title_line) if use_box else title_line))
        for i, (text, hint) in enumerate(options):
            pointer = "> " if i == sel else "· "
            body = pointer + text + ((" " + GRAY + hint + RESET)
                                     if hint and i != sel else "")
            line = CYAN + body + RESET if i == sel else body
            print("\x1b[2K" + (row(line) if use_box else line))
        if use_box:
            print("\x1b[2K" + "+" + "=" * inner + "+")

    render()
    while True:
        key = _read_key()
        if key == "enter":
            # erase the whole menu (box or plain lines); the cursor sits one
            # row below the last rendered line
            sys.stdout.write("\x1b[%dA" % display_rows() + "\x1b[J")
            return sel
        if key == "up" and sel > 0:
            sel -= 1
        elif key == "down" and sel < len(options) - 1:
            sel += 1
        else:
            continue
        sys.stdout.write("\x1b[%dA" % display_rows())
        render()
        sys.stdout.flush()


def prompt_choice(title, options, default=0):
    """Numbered menu. Returns the 0-based index; Enter picks the default."""
    print("\n" + title)
    for i, opt in enumerate(options):
        print("  %d) %s" % (i + 1, opt))
    while True:
        try:
            raw = input("Enter number [%d]: " % (default + 1)).strip()
        except EOFError:
            return default
        if raw == "":
            return default
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return int(raw) - 1
        print("Please enter a number between 1 and %d." % len(options))


def manual_pick_path():
    """Native folder-picker dialog (tkinter); falls back to typed input."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askdirectory(
            title="Select the 1Password folder (legacy vault, 1Password 8 "
                  "app data or browser extension storage)")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the vault folder path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# Pure-python AES-256-GCM (stdlib only) — used ONLY by --self-test to
# prove the emitted mode-31800 line verifies the fixture password.


def _gf_mul8(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def _build_sbox():
    sbox = []
    for b in range(256):
        inv = 0
        if b:
            a, n, inv = b, 254, 1  # inv = b**254 in GF(2^8)
            while n:
                if n & 1:
                    inv = _gf_mul8(inv, a)
                a = _gf_mul8(a, a)
                n >>= 1
        s = inv
        for i in range(1, 5):
            s ^= ((inv << i) | (inv >> (8 - i))) & 0xFF
        sbox.append(s ^ 0x63)
    return tuple(sbox)


_AES_SBOX = _build_sbox()
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _aes256_key_expand(key):
    """AES-256 key schedule -> 15 round keys (column-major bytes)."""
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_AES_SBOX[b] for b in temp]
            temp[0] ^= _AES_RCON[i // 8 - 1]
        elif i % 8 == 4:
            temp = [_AES_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return [bytes(w[4 * r] + w[4 * r + 1] + w[4 * r + 2] + w[4 * r + 3])
            for r in range(15)]


def _mix_column(col):
    a, b, c, d = col
    xa, xb, xc, xd = (_gf_mul8(2, a), _gf_mul8(2, b),
                      _gf_mul8(2, c), _gf_mul8(2, d))
    return [xa ^ (xb ^ b) ^ c ^ d,
            a ^ xb ^ (xc ^ c) ^ d,
            a ^ b ^ xc ^ (xd ^ d),
            (xa ^ a) ^ b ^ c ^ xd]


def _aes_encrypt_block(round_keys, block):
    state = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 15):
        state = [_AES_SBOX[b] for b in state]
        # ShiftRows (state index i = row i%4, column i//4)
        state = [state[r + 4 * ((c + r) % 4)]
                 for c in range(4) for r in range(4)]
        if rnd < 14:
            mixed = []
            for c in range(4):
                mixed += _mix_column(state[4 * c:4 * c + 4])
            state = mixed
        state = [state[i] ^ round_keys[rnd][i] for i in range(16)]
    return bytes(state)


_GCM_R = 0xE1000000000000000000000000000000


def _gf_mul128(x, y):
    """x * y in GF(2^128) with the GCM reduction polynomial."""
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ _GCM_R
        else:
            v >>= 1
    return z


def _pad16(data):
    return data + b"\x00" * (-len(data) % 16)


def _ghash(h_bytes, data):
    h = int.from_bytes(h_bytes, "big")
    y = 0
    for off in range(0, len(data), 16):
        y = _gf_mul128(y ^ int.from_bytes(data[off:off + 16], "big"), h)
    return y.to_bytes(16, "big")


def _inc32(block):
    return block[:12] + ((int.from_bytes(block[12:], "big") + 1)
                         & 0xFFFFFFFF).to_bytes(4, "big")


def _gctr(round_keys, j0, data):
    out = bytearray()
    cb = j0
    for off in range(0, len(data), 16):
        cb = _inc32(cb)
        ks = _aes_encrypt_block(round_keys, cb)
        chunk = data[off:off + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def _gcm_open(key, iv, data):
    """AES-256-GCM open: data = ciphertext || 16-byte tag. The tag is
    verified FIRST; -> plaintext, or None on tag failure."""
    ct, tag = data[:-16], data[-16:]
    rk = _aes256_key_expand(key)
    h = _aes_encrypt_block(rk, bytes(16))
    if len(iv) == 12:
        j0 = iv + b"\x00\x00\x00\x01"
    else:  # J0 = GHASH_H(pad16(iv) || 0^64 || [len(iv)]64)
        j0 = _ghash(h, _pad16(iv) + bytes(8) + (len(iv) * 8).to_bytes(8,
                                                                     "big"))
    lens = (0).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    s = _ghash(h, _pad16(ct) + lens)
    expected = bytes(a ^ b for a, b in zip(_aes_encrypt_block(rk, j0), s))
    if expected != tag:
        return None
    return _gctr(rk, j0, ct)


def _varint_bytes(value):
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _write_log(path, entries):
    """Synthetic LevelDB .log holding (key, value) WriteBatch entries."""
    out = bytearray()
    pos_block = 0
    for key, value in entries:
        batch = (bytes(8) + (1).to_bytes(4, "little")
                 + b"\x01" + _varint_bytes(len(key)) + key
                 + _varint_bytes(len(value)) + value)
        if pos_block + 7 + len(batch) > LOG_BLOCK_SIZE:
            out += b"\x00" * (LOG_BLOCK_SIZE - pos_block)
            pos_block = 0
        out += b"\x00\x00\x00\x00" + len(batch).to_bytes(2, "little") \
            + b"\x01" + batch
        pos_block += 7 + len(batch)
    with open(path, "wb") as f:
        f.write(bytes(out))


def _v8_ser(value):
    """Minimal V8 value serializer for the record shapes the 1Password 8
    stores keep (nested objects, strings, non-negative ints)."""
    if isinstance(value, dict):
        out = b"o"
        for k, v in value.items():
            kb = k.encode("utf-8")
            out += b"\x22" + _varint_bytes(len(kb)) + kb + _v8_ser(v)
        return out + b"{" + _varint_bytes(len(value))
    if isinstance(value, int):
        return b"I" + _varint_bytes(value << 1)  # zigzag for >= 0
    vb = str(value).encode("utf-8")
    return b"\x22" + _varint_bytes(len(vb)) + vb


# Synthetic fixtures, hand-computed against the module decode contracts:
#   6600: <iterations>:<salt 16 hex>:<cipher 2080 hex>
#   8200: <hmac 64 hex>:<salt 32 hex>:<iterations>:<data hex, <= 2048>
#   31800: $mobilekeychain$email$hkdf_salt 64$hkdf_key 64$iter$iv 24-32$
#          ct 16-4096$tag 32  — the fixture below is a REAL 2SKD chain:
#          the JWK plaintext was AES-256-GCM-encrypted under the MUK
#          derived from ST_M_PASSWORD exactly the way the client does it
#          (fixture built once with a reference AES-GCM; --self-test
#          re-verifies it with the stdlib GCM above).
ST_A_ITER = 25000
ST_A_SALT = bytes.fromhex("d61a54f1efdfcf57")
ST_A_CT = bytes((i * 7 + 3) & 0xFF for i in range(1040))
ST_A_LINE = "25000:d61a54f1efdfcf57:" + ST_A_CT.hex()

ST_O_ITER = 40000
ST_O_SALT = bytes.fromhex("30b952120ca9a190ac673a5e12a358e4")
ST_O_BLOB = (b"opdata01" + (256).to_bytes(8, "little")
             + bytes(range(16))                  # IV
             + bytes((i * 5 + 1) & 0xFF for i in range(48))   # 3 blocks
             + bytes((i * 11 + 7) & 0xFF for i in range(32)))  # HMAC
ST_O_LINE = (ST_O_BLOB[-32:].hex() + ":"
             + "30b952120ca9a190ac673a5e12a358e4:40000:"
             + ST_O_BLOB[:-32].hex())

# 1Password 8 fixture (see the note above): account + mp keyset, the
# expected line, and the password/JWK it protects.
ST_M_PASSWORD = b"correct horse battery"
ST_M_JWK = (b'{"key_ops":["encrypt","decrypt"],"kty":"oct",'
            b'"alg":"A256GCM",'
            b'"k":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",'
            b'"ext":true,"kid":"mptestkeysetuuid0000000000"}')
ST_M_ACCOUNT = {"uuid": "TESTACCOUNTUUID00000000000", "id": 1,
                "name": "Test Account", "email": "test.user@example.com",
                "secretKey": "A3-ABC123-WR9CSX-CZ5T9-2H67C-NN5SX-7N4X9"}
ST_M_KEYSET = {"uuid": "mptestkeysetuuid0000000000", "encryptedBy": "mp",
               "sn": 1, "account_id": 1,
               "encSymKey": {
                   "alg": "PBES2g-HS256", "cty": "b5+jwk+json",
                   "data": "AEcFa7qittf-qFIgPZbWEW6aUBNNt8mtHrtuO-MtmsPHv"
                           "w6NbubCFnVEARIjQbOZn9ZZTGvJiNt-Kk5C4Yu34KVjBM"
                           "y6VbMdNoLcy-71-wra_SLug0lvz4F6hXTdUceY-9JtaFQ"
                           "kKLNHT_W3O4g5-bKrtSP-DqusRiietGPxzBNzGZ8uFQXU"
                           "9S4CWD0SxmMD-D5oV4JhMqURkZeNMMRyeT215w27K7s5G"
                           "GqCTgU",
                   "enc": "A256GCM", "iv": "qdZWgXfQkemY1NK0",
                   "kid": "mp", "p2c": 100000,
                   "p2s": "LH2Elq2yVS0swpMibykzRA"}}
ST_M_LINE = (
    "$mobilekeychain$test.user@example.com"
    "$5e51087d04323771b839382723e446d44fec36d4915263d040bf91ca95d91131"
    "$4214203fafffcb2c9bc14abb0086ce3b9cd63a34887446fe0191221dbe563454"
    "$100000$a9d6568177d091e998d4d2b4"
    "$0047056bbaa2b6d7fea852203d96d6116e9a50134db7c9ad1ebb6e3be32d9ac3"
    "c7bf0e8d6ee6c216754401122341b3999fd6594c6bc988db7e2a4e42e18bb7e0a5"
    "6304ccba55b31d3682dccbeef5fb0adafd22ee83496fcf817a8574dd51c798fbd"
    "26d68542428b3474ff5b73b8839f9b2abb523fe0eabac46289eb463f1cc137319"
    "9f2e1505d4f52e02583d12c66303f83e6857826132a51191978d30"
    "$c472793db5e70dbb2bbb39186a824e05")


def self_test():
    # --- AgileKeychain record parsing -> the hand-computed mode-6600 line
    blob = AGILE_MAGIC + ST_A_SALT + ST_A_CT
    keys = {"list": [
        {"data": base64.b64encode(blob).decode(), "identifier": "A" * 32,
         "iterations": ST_A_ITER, "level": "SL5", "validation": "x"},
        {"data": "!!!not-base64!!!", "iterations": 1000, "level": "SL3"},
    ], "version": 3}
    notes = []
    out = parse_agilekeychain(keys, notes)
    assert len(out) == 1 and out[0][0] == ST_A_LINE, out
    assert notes  # the malformed SL3 entry produced a note
    assert len(ST_A_LINE.split(":")) == 3
    assert len(ST_A_LINE.split(":")[1]) == 16
    assert len(ST_A_LINE.split(":")[2]) == 2080

    # junk: missing list, wrong blob size, zero iterations
    assert parse_agilekeychain({}, []) == []
    bad = {"list": [{"data": base64.b64encode(blob[:-16]).decode(),
                     "iterations": 1000}]}
    assert parse_agilekeychain(bad, []) == []
    bad2 = {"list": [{"data": base64.b64encode(blob).decode(),
                      "iterations": 0}]}
    assert parse_agilekeychain(bad2, []) == []

    # --- OPVault record parsing -> the hand-computed mode-8200 line
    profile = {"salt": base64.b64encode(ST_O_SALT).decode(),
               "iterations": ST_O_ITER,
               "masterKey": base64.b64encode(ST_O_BLOB).decode(),
               "overviewKey": "e30=", "uuid": "UUID", "profileName": "T"}
    notes = []
    out = parse_opvault_profile(profile, notes)
    assert len(out) == 1 and out[0][0] == ST_O_LINE, out
    parts = ST_O_LINE.split(":")
    assert len(parts) == 4 and len(parts[0]) == 64 and len(parts[1]) == 32
    assert 2 <= len(parts[3]) <= 2048

    # junk: missing fields, wrong magic, odd block count
    assert parse_opvault_profile({"salt": "e30="}, []) == []
    badblob = b"notmagic" + ST_O_BLOB[8:]
    badp = dict(profile, masterKey=base64.b64encode(badblob).decode())
    assert parse_opvault_profile(badp, []) == []
    badblob2 = ST_O_BLOB[:-33]  # (len-32) not a multiple of 16
    badp2 = dict(profile, masterKey=base64.b64encode(badblob2).decode())
    assert parse_opvault_profile(badp2, []) == []

    # --- end-to-end through synthetic vault folders on disk
    with tempfile.TemporaryDirectory() as td:
        agile = os.path.join(td, "Old Backup.agilekeychain")
        os.makedirs(os.path.join(agile, "data", "default"))
        with open(os.path.join(agile, "data", "default",
                               "encryptionKeys.js"), "w") as f:
            f.write(json.dumps(keys))
        res = scan_vault(agile)
        assert [h["hash"] for h in res["hashes"]] == [ST_A_LINE], res
        assert res["hashes"][0]["mode"] == MODE_AGILEKEYCHAIN

        opv = os.path.join(td, "Primary.opvault")
        os.makedirs(os.path.join(opv, "default"))
        with open(os.path.join(opv, "default", "profile.js"), "w") as f:
            f.write("var profile=" + json.dumps(profile) + ";")
        res = scan_vault(opv)
        assert [h["hash"] for h in res["hashes"]] == [ST_O_LINE], res
        assert res["hashes"][0]["mode"] == MODE_OPVAULT

        # vaults_under finds both from the parent
        nested = vaults_under(td)
        assert nested and len(nested) == 2, nested

        # empty directory -> note, no crash
        empty = os.path.join(td, "empty")
        os.mkdir(empty)
        res = scan_vault(empty)
        assert res["hashes"] == [] and res["note"]

    # --- 1Password 8 record parsing -> the hand-computed 31800 line
    notes = []
    out = scan_mobile_records([ST_M_ACCOUNT], [ST_M_KEYSET], notes,
                              "fixture")
    assert len(out) == 1 and out[0]["hash"] == ST_M_LINE, out
    assert out[0]["mode"] == MODE_MOBILEKEYCHAIN
    parts = ST_M_LINE.split("$")
    # ["", "mobilekeychain", email, hkdf_salt, hkdf_key, iter, iv, ct, tag]
    assert len(parts) == 9 and parts[1] == "mobilekeychain"
    assert parts[2] == ST_M_ACCOUNT["email"]
    assert len(parts[3]) == 64 and len(parts[4]) == 64
    assert parts[5].isdigit() and 1 <= len(parts[5]) <= 10
    assert 24 <= len(parts[6]) <= 32
    assert 16 <= len(parts[7]) <= 4096
    assert len(parts[8]) == 32

    # the line really verifies the fixture password: full 2SKD chain,
    # stdlib only — PBKDF2-HMAC-SHA256 XOR hkdf_key -> MUK -> GCM open
    hkdf_salt = bytes.fromhex(parts[3])
    hkdf_key = bytes.fromhex(parts[4])
    iv = bytes.fromhex(parts[6])
    sealed = bytes.fromhex(parts[7]) + bytes.fromhex(parts[8])
    pk = hashlib.pbkdf2_hmac("sha256", ST_M_PASSWORD, hkdf_salt,
                             int(parts[5]), 32)
    muk = bytes(a ^ b for a, b in zip(pk, hkdf_key))
    assert _gcm_open(muk, iv, sealed) == ST_M_JWK
    pk = hashlib.pbkdf2_hmac("sha256", b"not the password", hkdf_salt,
                             int(parts[5]), 32)
    muk = bytes(a ^ b for a, b in zip(pk, hkdf_key))
    assert _gcm_open(muk, iv, sealed) is None  # wrong password: tag fails

    # junk / missing-field cases: skipped with notes, never a crash
    def m_out(acc, ks):
        n = []
        return scan_mobile_records([acc], [ks], n, "junk"), n
    assert m_out(dict(ST_M_ACCOUNT, secretKey=None), ST_M_KEYSET)[0] == []
    assert m_out(dict(ST_M_ACCOUNT, secretKey="XX-1"), ST_M_KEYSET)[0] == []
    assert m_out(dict(ST_M_ACCOUNT, email=""), ST_M_KEYSET)[0] == []
    assert m_out(ST_M_ACCOUNT, dict(ST_M_KEYSET,
                                    encryptedBy="someotherkey"))[0] == []
    enc = dict(ST_M_KEYSET["encSymKey"])
    del enc["p2s"]
    assert m_out(ST_M_ACCOUNT,
                 dict(ST_M_KEYSET, encSymKey=enc))[0] == []
    assert m_out(ST_M_ACCOUNT, dict(ST_M_KEYSET, encSymKey=dict(
        ST_M_KEYSET["encSymKey"], data="!!!not-base64!!!")))[0] == []
    assert m_out(ST_M_ACCOUNT, dict(ST_M_KEYSET, encSymKey=dict(
        ST_M_KEYSET["encSymKey"], data="QUJD"))) [0] == []  # 3 bytes
    assert m_out(ST_M_ACCOUNT, dict(ST_M_KEYSET, encSymKey=dict(
        ST_M_KEYSET["encSymKey"], iv="QUJDREVGRw"))) [0] == []  # 8-byte iv
    assert m_out(ST_M_ACCOUNT, dict(ST_M_KEYSET, encSymKey=dict(
        ST_M_KEYSET["encSymKey"], p2c=0)))[0] == []
    # ambiguous pairing (2 accounts, 2 unlinked mp keysets) -> noted skip
    acc2 = dict(ST_M_ACCOUNT, id=2, email="second.user@example.com")
    ks2 = dict(ST_M_KEYSET, uuid="otherkeysetuuid00000000000")
    for k in (ST_M_KEYSET, ks2):
        k.pop("account_id", None)
    n = []
    assert scan_mobile_records([ST_M_ACCOUNT, acc2],
                               [ST_M_KEYSET, ks2], n, "amb") == [] and n
    ST_M_KEYSET["account_id"] = 1

    # --- end-to-end: JSON export folder and synthetic LevelDB
    with tempfile.TemporaryDirectory() as td:
        export = os.path.join(td, "export")
        os.mkdir(export)
        with open(os.path.join(export, OP8_JSON_ACCOUNTS), "w") as f:
            json.dump([ST_M_ACCOUNT], f)
        with open(os.path.join(export, OP8_JSON_KEYSETS), "w") as f:
            json.dump([ST_M_KEYSET], f)
        res = scan_mobile_json(export, [])
        assert [h["hash"] for h in res["hashes"]] == [ST_M_LINE], res

        # single combined JSON file
        combo = os.path.join(td, "combo.json")
        with open(combo, "w") as f:
            json.dump({"accounts": [ST_M_ACCOUNT],
                       "keysets": [ST_M_KEYSET]}, f)
        res = scan_mobile_json(combo, [])
        assert [h["hash"] for h in res["hashes"]] == [ST_M_LINE], res

        # synthetic Chromium IndexedDB LevelDB (.log WriteBatch holding
        # V8-serialized account + keyset records)
        db = os.path.join(td, "chrome-extension_x_0.indexeddb.leveldb")
        os.mkdir(db)
        account_rec = {"email": ST_M_ACCOUNT["email"],
                       "secretKey": ST_M_ACCOUNT["secretKey"],
                       "uuid": ST_M_ACCOUNT["uuid"]}
        keyset_rec = {"uuid": ST_M_KEYSET["uuid"], "encryptedBy": "mp",
                      "encSymKey": ST_M_KEYSET["encSymKey"]}
        _write_log(os.path.join(db, "000003.log"), [
            (b"_https://my.1password.com\x00\x01account",
             b"\xff\x0f" + _v8_ser(account_rec)),
            (b"_https://my.1password.com\x00\x01keyset",
             b"\xff\x0f" + _v8_ser(keyset_rec)),
        ])
        res = scan_mobile_leveldb(db, "synthetic leveldb", [])
        assert [h["hash"] for h in res["hashes"]] == [ST_M_LINE], res

        # mobile_targets_under finds both stores from the parent
        nested = mobile_targets_under(td)
        assert nested and len(nested) == 2, nested

        # empty directory -> note, no crash
        empty = os.path.join(td, "emptydb")
        os.mkdir(empty)
        res = scan_mobile_leveldb(empty, "empty", [])
        assert res["hashes"] == [] and res["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def scan_target(target):
    """Dispatch one target by kind -> {'hashes','note'}."""
    kind = target.get("kind", "vault")
    notes = []
    if kind == "json":
        return scan_mobile_json(target["path"], notes)
    if kind == "leveldb":
        return scan_mobile_leveldb(target["path"], target["where"], notes)
    return scan_vault(target["path"])


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract stock hashcat lines (modes 6600/8200/31800) "
                    "from local 1Password vaults and 1Password 8 app / "
                    "browser-extension data. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific vault folder, 1Password 8 "
                             "storage folder or JSON export (or a folder "
                             "containing them) instead of the "
                             "interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected store without "
                             "prompting")
    parser.add_argument("--output", metavar="FILE", default=None,
                        help="where to save the result (default: "
                             + OUTPUT_NAME + " next to the script)")
    parser.add_argument("--self-test", action="store_true",
                        help="verify the output format and exit")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    targets = None
    if args.dir:
        targets = (vaults_under(args.dir) or []) \
                  + (mobile_targets_under(args.dir) or []) or None
        if targets is None:
            print("error: no 1Password vault or 1Password 8 storage found "
                  "at %s" % args.dir, file=sys.stderr)
            return 1
    elif args.all:
        targets = find_vaults() + find_mobile_stores()
        if not targets:
            print("No 1Password vaults or 1Password 8 storage detected on "
                  "this machine.")
            return 1
    else:
        mode = arrow_select("Select mode:", [
            ("Auto", "(recommended)"),
            ("Manual", None),
        ])
        if mode == 1:
            path = manual_pick_path()
            if not path:
                print("No folder selected.")
                return 1
            targets = (vaults_under(path) or []) \
                      + (mobile_targets_under(path) or []) or None
            if targets is None:
                print("error: no 1Password vault or 1Password 8 storage "
                      "found at %s" % path, file=sys.stderr)
                return 1
        else:
            targets = find_vaults() + find_mobile_stores()
            if not targets:
                print("No 1Password vaults or 1Password 8 storage "
                      "detected on this machine.")
                print("If 1Password 8 is installed, its data was not "
                      "found in the usual places — run again and choose "
                      "Manual to point at the app's data folder, the "
                      "browser profile, or an accounts.json/keysets.json "
                      "export. Legacy .agilekeychain/.opvault backups "
                      "are covered too.")
                return 1
            options = [("Everything found", None)] + \
                      [("%s — %s" % (s.get("where") or s["path"],
                                     s["path"]), None)
                       for s in targets]
            choice = arrow_select("Select source:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            result = scan_target(t)
        for e in result["hashes"]:
            all_hashes.append((t["path"], e["where"], e["hash"], e["mode"]))
        if result["note"]:
            notes.append(result["note"])

    if sys.stdout.isatty():
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in notes:
        print("note: %s" % n, file=sys.stderr)

    if not all_hashes:
        print("\nNo crackable hash could be extracted from the scanned "
              "source(s).")
        print("If the vault is password-protected and extraction still "
              "fails, contact us — we will guide you through a manual "
              "extraction.")
        return 1

    lines = []
    box = ["Successfully extracted!", ""]
    seen = set()
    for path, where, h, mode in all_hashes:
        if h in seen:
            continue
        seen.add(h)
        box.append("[Directory] %s (%s)" % (path, where))
        _hl = "[Hash] %s" % h
        if (not sys.stdout.isatty()) \
                or len(_hl) <= 3 * (shutil.get_terminal_size().columns - 2):
            box.append(_hl)
        else:
            box.append("[Hash] (too long to display - in the saved file)")
        box.append("[Mode] %d" % mode)
        box.append("")
        lines.append(h)

    output = args.output or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), OUTPUT_NAME)
    try:
        with open(output, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except OSError:
        output = os.path.join(os.getcwd(), OUTPUT_NAME)
        with open(output, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    box.append("Saved to %s" % output)
    print_box(box)
    return 0


if __name__ == "__main__":
    sys.exit(main())
