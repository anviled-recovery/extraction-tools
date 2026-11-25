#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Talisman extractor — emits $talisman$/$talcheck$ hashes
(modes 90052/90053/90054/90055).

Talisman (Polkadot/EVM browser extension) keeps its vault in
chrome.storage.local ("Local Extension Settings/<id>" LevelDB on
Chromium browsers; an IndexedDB sqlite inside the profile on Firefox).
Two seedless recovery targets:

1. T2 "keyring" record's passwordCheck blob (plaintext is the constant
   "PASSWORD_CHECK_PHRASE"):

     blob = salt(16) || iv(12) || AES-256-GCM.ct || tag(16)   (base64)
     key  = PBKDF2-HMAC-SHA256(100000, utf8(base58(blake3(transformed))))

2. T1 "password" record's check blob (passworder encrypt of
   {secret: uuid}, plaintext '{"secret":"<uuid>"}'):

     key  = PBKDF2-HMAC-SHA256(10k/900k, transformed)

The transform is read from the "password" record (PasswordStoreData
{salt, isTrimmed, isHashed}):

  era 1:  pw                    (unhashed, trimmed)
  era 2:  bcrypt13(trim(pw))    "$2b$" (bcryptjs 3.x, 2026-06-17 ->)
  era 3:  bcrypt13(pw)          "$2b$"
  era 4:  bcrypt13(trim(pw))    "$2a$" (bcryptjs 2.4.3, 2022-09 -> 2026-06-17)
  era 5:  bcrypt13(pw)          "$2a$"

  $talisman$1$<salt hex>$<iv hex>$<ct16 hex>                          (90053)
  $talisman$<2-5>$<bcrypt salt>$<salt hex>$<iv hex>$<ct16 hex>        (90052)
  $talcheck$<rounds>$<salt b64>$<iv b64>$<ct16 b64>                   (90054)
  $talcheckb$<2-5>$<rounds>$<bcrypt salt>$<salt b64>$<iv b64>$<ct16>  (90055)
  $polkadot$<salt hex>$<N>$<p>$<r>$<nonce hex>$<ct16 hex>             (90043)
  $polkadotb$<2-5>$<bcrypt salt>$<salt hex>$<N>$<p>$<r>$<nonce>$<ct16> (90056)

Migrated wallets carry both generations (legacy data is never deleted),
so all applicable lines are emitted when present.
"""

import argparse
import base64
import json
import os
import platform
import re
import shutil
import sqlite3
import struct
import sys
import tempfile
import threading

MODE_TALISMAN_BCRYPT = 90052
MODE_TALISMAN_PLAIN = 90053
MODE_TALCHECK = 90054
MODE_TALCHECKB = 90055
MODE_POLKADOT = 90043
MODE_POLKADOTB = 90056
OUTPUT_NAME = "talisman-hash.txt"

TALISMAN_EXTENSION_ID = "fijngjgcjhjmmpcmkeiomlglpeiijkld"
TALISMAN_EXTENSION_IDS = {
    TALISMAN_EXTENSION_ID: "Chrome/Brave/Edge",
}
LES_NAME = "Local Extension Settings"
MAX_DEPTH = 6
SKIP_DIRS = {
    "cache", "caches", "cache2", "cachestorage", "code cache", "gpucache",
    "shadercache", "dawngraphitecache", "dawnwebglcache", "service worker",
    "temp", "tmp", "crashpad",
}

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

BCRYPT_SALT_RE = re.compile(r"^\$2([ab])\$(\d{2})\$([./A-Za-z0-9]{22})")

# transform era from (isHashed, isTrimmed, bcrypt prefix):
#   1 = unhashed (trimmed)
#   2 = $2b$ trim, 3 = $2b$ no-trim   (bcryptjs 3.x, 2026-06-17 ->)
#   4 = $2a$ trim, 5 = $2a$ no-trim   (bcryptjs 2.4.3, 2022-09 -> 2026-06-17)


def _era_of(is_hashed, is_trimmed, prefix):
    if not is_hashed:
        return 1
    if prefix == "b":
        return 2 if is_trimmed else 3
    return 4 if is_trimmed else 5


# ------------------------------------------------------------------ hashing

def format_hash_plain(salt, iv, ct16):
    """era 1: $talisman$1$<salt16 hex>$<iv12 hex>$<ct16 hex> (mode 90053)."""
    return "$talisman$1$%s$%s$%s" % (salt.hex(), iv.hex(), ct16.hex())


def format_hash_bcrypt(era, bcrypt_salt22, salt, iv, ct16):
    """eras 2/3: $talisman$<era>$<salt22>$<salt16 hex>$<iv12 hex>$<ct16>."""
    return "$talisman$%d$%s$%s$%s$%s" % (
        era, bcrypt_salt22, salt.hex(), iv.hex(), ct16.hex())


# ---------------------------------------------------------------- extraction

def _json_layers(value):
    """Decode a chrome.storage record value: an optional 0x01 type byte,
    then JSON — possibly a JSON string inside JSON. -> object or None."""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value)
        if value[:1] == b"\x01":
            value = value[1:]
        try:
            text = value.decode("utf-8", "strict")
        except UnicodeDecodeError:
            return None
    else:
        text = value
    obj = text
    for _ in range(3):  # unwrap JSON-encoded JSON strings
        if not isinstance(obj, str):
            break
        try:
            obj = json.loads(obj)
        except ValueError:
            break
    return obj


def parse_password_record(value):
    """'password' record PasswordStoreData {salt, isTrimmed, isHashed,
    secret?, check?} -> (era, bcrypt_salt22 or None, check payload or None).
    era: 1 unhashed / 2-3 $2b$ / 4-5 $2a$ (see _era_of)."""
    obj = _json_layers(value)
    if not isinstance(obj, dict):
        return None
    is_hashed = obj.get("isHashed") is True
    is_trimmed = obj.get("isTrimmed") is True
    bcrypt_salt22 = None
    prefix = None
    if is_hashed:
        salt = obj.get("salt")
        if not isinstance(salt, str):
            return None
        m = BCRYPT_SALT_RE.match(salt)
        if not m or m.group(2) != "13":
            return None
        prefix = m.group(1)
        bcrypt_salt22 = m.group(3)
    era = _era_of(is_hashed, is_trimmed, prefix)
    check = obj.get("check") if isinstance(obj.get("check"), str) else None
    return (era, bcrypt_salt22, check)


def parse_keyring_record(value, password_info, notes):
    """'keyring' record {passwordCheck: b64, ...} + transform era from the
    'password' record -> (mode, hash_line, label) or None."""
    obj = _json_layers(value)
    if not isinstance(obj, dict):
        return None
    pc = obj.get("passwordCheck")
    if pc is None:
        notes.append("keyring: passwordCheck is null (wallet has no "
                     "password set)")
        return None
    if not isinstance(pc, str):
        return None
    try:
        blob = base64.b64decode(pc, validate=True)
    except (ValueError, TypeError):
        notes.append("keyring: bad base64 in passwordCheck")
        return None
    # salt(16) || iv(12) || ct || tag(16); ct is 21 bytes for
    # "PASSWORD_CHECK_PHRASE" but accept any >= 16
    if len(blob) < 16 + 12 + 16 + 16:
        notes.append("keyring: passwordCheck blob too short (%d bytes)"
                     % len(blob))
        return None
    salt = blob[0:16]
    iv = blob[16:28]
    ct16 = blob[28:44]
    if password_info is None:
        notes.append("keyring found but the 'password' record is missing "
                     "or malformed - cannot determine the transform era")
        return None
    era, bcrypt_salt22, _ = password_info
    if era == 1:
        return (MODE_TALISMAN_PLAIN,
                format_hash_plain(salt, iv, ct16),
                "T2 passwordCheck, era 1")
    return (MODE_TALISMAN_BCRYPT,
            format_hash_bcrypt(era, bcrypt_salt22, salt, iv, ct16),
            "T2 passwordCheck, era %d" % era)


def parse_check_blob(check, password_info, notes):
    """T1 auth verifier: check = passworder.encrypt(transformedPw,
    {secret: uuid}) payload JSON {data, iv, salt, keyMetadata?}.
    -> (mode, hash_line, label) or None."""
    payload = _json_layers(check)
    if not isinstance(payload, dict):
        return None
    data, iv, salt = payload.get("data"), payload.get("iv"), payload.get("salt")
    if not all(isinstance(x, str) for x in (data, iv, salt)):
        notes.append("password.check: missing data/iv/salt fields")
        return None
    rounds = 900000 if isinstance(payload.get("keyMetadata"), dict) else 10000
    try:
        ct_full = base64.b64decode(data)
        base64.b64decode(iv)
        base64.b64decode(salt)
    except (ValueError, TypeError):
        notes.append("password.check: bad base64 in data/iv/salt")
        return None
    if len(ct_full) < 16:
        notes.append("password.check: data too short (%d bytes)" % len(ct_full))
        return None
    ct16 = base64.b64encode(ct_full[:16]).decode()
    era, bcrypt_salt22, _ = password_info
    if era == 1:
        return (MODE_TALCHECK,
                "$talcheck$%d$%s$%s$%s" % (rounds, salt, iv, ct16),
                "T1 auth check, era 1")
    return (MODE_TALCHECKB,
            "$talcheckb$%d$%d$%s$%s$%s$%s" % (
                era, rounds, bcrypt_salt22, salt, iv, ct16),
            "T1 auth check, era %d" % era)


def parse_account_record(value, password_info, notes):
    """One 'account:0x...' pkcs8 v3 JSON -> (mode, hash_line, label), None.
    Blob: salt(32) || N,p,r (u32 LE) || nonce(24) || tag(16) || ct.
    Plaintext starts with the constant DER pkcs8 header (witness), so the
    first 16 stream bytes suffice — no key material in the line."""
    obj = _json_layers(value)
    if not isinstance(obj, dict):
        return None
    enc = obj.get("encoding")
    encoded = obj.get("encoded")
    if not isinstance(enc, dict) or not isinstance(encoded, str):
        return None
    address = obj.get("address") if isinstance(obj.get("address"), str) \
        else "<unknown>"
    etype = enc.get("type")
    etypes = etype if isinstance(etype, list) else [etype]
    if "none" in etypes:
        notes.append("account %s: not password-protected (skipped)" % address)
        return None
    if "scrypt" not in etypes or "xsalsa20-poly1305" not in etypes:
        notes.append("account %s: unknown encoding type %r" % (address, etype))
        return None
    try:
        blob = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        notes.append("account %s: bad base64 in encoded" % address)
        return None
    if len(blob) < 44 + 24 + 16 + 16:
        notes.append("account %s: blob too short (%d bytes)"
                     % (address, len(blob)))
        return None
    salt = blob[0:32]
    n, p, r = struct.unpack_from("<III", blob, 32)
    # wallet-side limits (util-crypto scrypt/fromU8a.ts)
    if (n & (n - 1)) or n % 1024 or n > (1 << 20) \
            or p < 1 or p > 4 or r < 1 or r > 16:
        notes.append("account %s: bad scrypt params N=%d p=%d r=%d"
                     % (address, n, p, r))
        return None
    nonce = blob[44:68]
    ct16 = blob[84:100]
    era, bcrypt_salt22, _ = password_info
    if era == 1:
        return (MODE_POLKADOT,
                "$polkadot$%s$%d$%d$%d$%s$%s" % (
                    salt.hex(), n, p, r, nonce.hex(), ct16.hex()),
                "pkcs8 account %s (era 1)" % address)
    return (MODE_POLKADOTB,
            "$polkadotb$%d$%s$%s$%d$%d$%d$%s$%s" % (
                era, bcrypt_salt22, salt.hex(), n, p, r,
                nonce.hex(), ct16.hex()),
            "pkcs8 account %s (era %d)" % (address, era))


def copy_to_temp(src_dir, dst):
    """Copy a (possibly locked) LevelDB folder; returns the list of file
    paths that could not be copied. The originals are only read."""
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


def scan_dir(db_dir):
    """Scan a Talisman extension LevelDB directory for keyring/password
    records. The folder is copied to a temporary directory first so a
    running browser's locks cannot break the read."""
    found = []
    notes = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        password_info = None
        keyring_value = None
        saw_password_backup = None
        account_values = []
        for key, value in leveldb_payloads(tmp):
            if not isinstance(key, bytes):
                continue
            bare = key.rstrip(b"\x00")
            if bare.endswith(b"password"):
                password_info = parse_password_record(value)
            elif bare.endswith(b"passwordPjsBackup"):
                saw_password_backup = parse_password_record(value)
            elif bare.endswith(b"keyring"):
                keyring_value = value
            elif b"account:0x" in bare:
                account_values.append(value)

        # migrated wallets keep both generations; the current 'password'
        # record describes the transform of the current passwordCheck
        if password_info is None and saw_password_backup is not None:
            password_info = saw_password_backup

        if keyring_value is not None:
            one = parse_keyring_record(keyring_value, password_info, notes)
            if one:
                found.append(one)

        # T1 auth verifier (migrated wallets keep it next to the T2
        # keyring; both are valid targets, emit both)
        if password_info is not None and password_info[2]:
            one = parse_check_blob(password_info[2], password_info, notes)
            if one:
                found.append(one)

        # pkcs8 accounts (era from the same password record)
        if account_values:
            if password_info is None:
                notes.append("%d pkcs8 account(s) found but the 'password' "
                             "record is missing - cannot determine the "
                             "transform era" % len(account_values))
            else:
                for value in account_values:
                    one = parse_account_record(value, password_info, notes)
                    if one:
                        found.append(one)

    entries = []
    seen = set()
    for mode, h, label in found:
        if h in seen:
            continue
        seen.add(h)
        entries.append({"hash": h, "mode": mode, "where": label})

    note = None
    if not entries:
        note = ("%s: no Talisman keyring record found (the wallet may "
                "be empty or never set up)" % db_dir)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    if failures:
        warn = ("%s: could not copy %s — close the browser and run again"
                % (db_dir, ", ".join(failures)))
        note = "%s; %s" % (note, warn) if note else warn
    return {"hashes": entries, "note": note}


# ---------------------------------------------------------------- discovery

def _talisman_key(key):
    """True when a decoded chrome.storage key name is a Talisman record."""
    return key in ("password", "passwordPjsBackup", "keyring") \
        or key.startswith("account:0x")


def _profile_records(profile, wanted):
    """(key, data_blob) pairs for wanted keys from one Firefox profile
    (all extension IndexedDB databases under storage/default)."""
    default = os.path.join(profile, "storage", "default")
    try:
        origins = [e.path for e in os.scandir(default)
                   if e.is_dir(follow_symlinks=False)
                   and e.name.startswith("moz-extension+++")]
    except OSError:
        return
    for origin in origins:
        for key, data in _read_idb_dir(os.path.join(origin, "idb")):
            ok = wanted(key) if callable(wanted) else key in wanted
            if ok:
                yield key, data


def _firefox_profiles_with_records(wanted):
    """Firefox profiles holding at least one wanted storage record."""
    seen = set()
    for profile, _key, _data in firefox_storage_records(wanted):
        seen.add(profile)
    return sorted(seen)


def scan_firefox_profile(profile):
    """Talisman records from one Firefox profile (IndexedDB storage)."""
    found = []
    notes = []
    password_info = None
    keyring_value = None
    saw_password_backup = None
    account_values = []
    for key, data in _profile_records(profile, _talisman_key):
        value = extract_json_value(data)
        if value is None:
            continue
        if key == "password":
            password_info = parse_password_record(value)
        elif key == "passwordPjsBackup":
            saw_password_backup = parse_password_record(value)
        elif key == "keyring":
            keyring_value = value
        elif key.startswith("account:0x"):
            account_values.append(value)

    # migrated wallets keep both generations; the current 'password'
    # record describes the transform of the current passwordCheck
    if password_info is None and saw_password_backup is not None:
        password_info = saw_password_backup

    if keyring_value is not None:
        one = parse_keyring_record(keyring_value, password_info, notes)
        if one:
            found.append(one)

    if password_info is not None and password_info[2]:
        one = parse_check_blob(password_info[2], password_info, notes)
        if one:
            found.append(one)

    if account_values:
        if password_info is None:
            notes.append("%d pkcs8 account(s) found but the 'password' "
                         "record is missing - cannot determine the "
                         "transform era" % len(account_values))
        else:
            for value in account_values:
                one = parse_account_record(value, password_info, notes)
                if one:
                    found.append(one)

    entries = []
    seen = set()
    for mode, h, label in found:
        if h in seen:
            continue
        seen.add(h)
        entries.append({"hash": h, "mode": mode, "where": label})

    note = None
    if not entries:
        note = ("%s: no Talisman keyring record found (the wallet may "
                "be empty or never set up)" % profile)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    return {"hashes": entries, "note": note}


def path_parts(path):
    return [p for p in re.split(r"[\\/]+", path) if p]


def scan_roots():
    system = platform.system()
    home = os.path.expanduser("~")
    if system == "Windows":
        roots = [
            os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local")),
            os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming")),
        ]
    elif system == "Darwin":
        roots = [os.path.join(home, "Library", "Application Support")]
    else:
        roots = [os.path.join(home, ".config")]
    return [r for r in roots if os.path.isdir(r)]


def browser_label_for(les_path):
    parts = path_parts(les_path)
    lowered = [p.lower() for p in parts]
    for p in lowered:
        if p in BROWSER_LABELS:
            return BROWSER_LABELS[p]
    if "user data" in lowered:
        i = lowered.index("user data")
        if i > 0:
            return parts[i - 1]
    return parts[-2] if len(parts) >= 2 else les_path


def find_stores():
    """-> [{'path', 'where'}] Talisman storage: Chromium extension
    LevelDB directories plus Firefox profiles holding Talisman records."""
    found = []
    seen = set()
    for root in scan_roots():
        stack = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            if depth >= MAX_DEPTH:
                continue
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        if entry.name in TALISMAN_EXTENSION_IDS \
                                and os.path.basename(path) == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                found.append({
                                    "path": entry.path,
                                    "where": "%s, %s" % (
                                        TALISMAN_EXTENSION_IDS[entry.name],
                                        os.path.basename(
                                            os.path.dirname(path)))})
                            continue
                        try:
                            if not entry.is_dir(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        if entry.name.lower() not in SKIP_DIRS:
                            stack.append((entry.path, depth + 1))
            except OSError:
                continue
    for profile in _firefox_profiles_with_records(_talisman_key):
        found.append({"path": profile,
                      "where": "Firefox, %s" % os.path.basename(profile),
                      "firefox": True})
    return sorted(found, key=lambda s: s["path"])


# ------------------------------------------------------------------ leveldb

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


def _entry_values(block):
    """Values of all entries in an uncompressed block (restart-point format)."""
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


def log_record_payloads(path):
    """Logical record payloads (WriteBatches) from a .log file, reassembled
    across 32 KiB block fragments."""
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


def leveldb_payloads(db_dir):
    """Every (user_key, value) pair we can read from a LevelDB directory.
    user_key is None when it cannot be determined."""
    try:
        names = os.listdir(db_dir)
    except OSError:
        return
    for name in sorted(names):
        low = name.lower()
        if low.endswith((".ldb", ".sst")):
            for block in sstable_payloads(os.path.join(db_dir, name)):
                for ikey, value in _entry_items(block):
                    # internal key = user key + 8-byte (sequence<<8 | type)
                    user_key = ikey[:-8] if len(ikey) >= 8 else None
                    yield user_key, value
    for name in sorted(names):
        if name.lower().endswith(".log"):
            for record in log_record_payloads(os.path.join(db_dir, name)):
                for key, value in writebatch_items(record):
                    yield key, value


# ------------------------------------------------------ firefox indexeddb
# Canonical Firefox chrome.storage.local reader (validated 2026-11-25
# against a live Firefox 145 profile; keys and JSON values recovered
# byte-exact). Firefox stores chrome.storage.local as an IndexedDB
# database (SQLite) per extension:
#   <profile>/storage/default/moz-extension+++<internal-uuid>/idb/<db>.sqlite
# object_data rows: key = 0x30 marker + (each byte of the key name +1),
# data = structured-clone blob with the value (JSON) in plaintext after a
# ~30-byte header. The store is named "store" (ExtensionStorageIDB
# backend).


def _decode_idb_key(raw):
    """Firefox IDB string-key encoding: 0x30 marker, then each key byte +1."""
    if isinstance(raw, str):
        return raw
    raw = bytes(raw)
    if raw[:1] == b"0":
        try:
            return bytes((b - 1) & 0xff for b in raw[1:]).decode("utf-8")
        except (UnicodeDecodeError, ValueError):
            return None
    return None


_SC_STR_RUN = re.compile(rb"[A-Za-z0-9+/][ -~]{3,}")
_SC_NAME_RUN = re.compile(rb"[A-Za-z_][A-Za-z0-9_]{2,39}")


def _sc_value_at(blob, j):
    """Value following a field name in a Firefox structured-clone blob:
    string (printable run, must start with a base64-ish char), or bool,
    or a uint32 number (after zero padding)."""
    for s in range(j, min(j + 12, len(blob))):
        if blob[s] in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/":
            m = _SC_STR_RUN.match(blob[s:])
            if m:
                return m.group(0).decode("ascii", "replace")
    for s in range(j, min(j + 12, len(blob) - 3)):
        if blob[s] == 0:
            continue
        v = int.from_bytes(blob[s:s + 4], "little")
        if v == 1:
            return True
        if 2 <= v <= 10 ** 9:
            return v
        break
    return None


def sc_fields(blob):
    """Tolerant field map of a Firefox structured-clone blob (extension
    storage stores OBJECT values this way: field names as tagged ASCII,
    values as tagged strings/numbers). Returns every (name -> value)
    pair that parses; callers pick the names they know."""
    blob = bytes(blob)
    out = {}
    for m in _SC_NAME_RUN.finditer(blob):
        name = m.group(0).decode()
        if name in out:
            continue
        v = _sc_value_at(blob, m.end())
        if v is not None:
            out[name] = v
    return out


def extract_json_value(blob):
    """structured-clone blob -> the embedded value. Two real-world
    shapes: a JSON text stored as a string (scan + raw_decode), or a
    structured-clone OBJECT (field map via sc_fields)."""
    blob = bytes(blob)
    for i in range(len(blob)):
        c = blob[i]
        if c not in (0x7b, 0x5b, 0x22):  # { [ "
            continue
        try:
            obj, _end = json.JSONDecoder().raw_decode(
                blob[i:].decode("utf-8", "replace"))
        except ValueError:
            continue
        return obj
    fields = sc_fields(blob)
    return fields if fields else None


def _read_idb_dir(db_dir):
    """(key, json_value) pairs from one idb directory holding
    <name>.sqlite[/-shm/-wal]."""
    try:
        names = os.listdir(db_dir)
    except OSError:
        return
    main = None
    for n in names:
        if n.endswith(".sqlite"):
            main = n
            break
    if main is None:
        return
    src = os.path.join(db_dir, main)
    with tempfile.TemporaryDirectory() as tmp:
        # copy sqlite + wal + shm so a running browser's lock/WAL is no issue
        for suffix in ("", "-wal", "-shm"):
            try:
                shutil.copy2(src + suffix, os.path.join(tmp, main + suffix))
            except OSError:
                pass
        path = os.path.join(tmp, main)
        try:
            con = sqlite3.connect("file:%s?mode=ro" % path.replace("\\", "/"),
                                  uri=True)
        except sqlite3.Error:
            return
        try:
            cur = con.cursor()
            stores = [r[0] for r in cur.execute(
                "SELECT name FROM object_store")]
            if not any(s in ("store", "storage-local-data", "keyval")
                       for s in stores):
                return
            for raw_key, data in cur.execute("SELECT key, data FROM object_data"):
                key = _decode_idb_key(raw_key)
                if key is None:
                    continue
                yield key, data
        except sqlite3.Error:
            return
        finally:
            con.close()


def firefox_profile_dirs():
    """Existing Firefox profile directories on this machine."""
    system = platform.system()
    home = os.path.expanduser("~")
    if system == "Windows":
        root = os.path.join(os.environ.get(
            "APPDATA", os.path.join(home, "AppData", "Roaming")),
            "Mozilla", "Firefox", "Profiles")
    elif system == "Darwin":
        root = os.path.join(home, "Library", "Application Support",
                            "Firefox", "Profiles")
    else:
        root = os.path.join(home, ".mozilla", "firefox")
    out = []
    try:
        for entry in os.scandir(root):
            if entry.is_dir(follow_symlinks=False):
                out.append(entry.path)
    except OSError:
        pass
    return sorted(out)


def firefox_storage_records(wanted_keys):
    """Yield (key, data_blob) for every chrome.storage.local record whose
    decoded key is in wanted_keys, across all Firefox profiles and all
    extension idb databases. wanted_keys: set of exact key names, or
    a callable(key) -> bool."""
    for profile in firefox_profile_dirs():
        default = os.path.join(profile, "storage", "default")
        try:
            origins = [e.path for e in os.scandir(default)
                       if e.is_dir(follow_symlinks=False)
                       and e.name.startswith("moz-extension+++")]
        except OSError:
            continue
        for origin in origins:
            idb = os.path.join(origin, "idb")
            for key, data in _read_idb_dir(idb):
                ok = wanted_keys(key) if callable(wanted_keys) \
                    else key in wanted_keys
                if ok:
                    yield profile, key, data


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
            title="Select the Talisman extension storage folder")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the extension storage folder path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# GPU-verified producer vectors (modes 90052/90053, RTX 4090 cracked;
# producer: @talismn/keyring 2.0.4, password "talisman-test-1").

# era 2 (bcrypt13 of the trimmed password)
ST_E2_BCRYPT_SALT = "d395/nO6ONs1onSiNprHHO"
ST_E2_SALT_HEX = "58cd3a8f854beb80373bfc6f68bb5bdf"
ST_E2_IV_HEX = "760b56a647be4683edd3db4e"
ST_E2_CT16_HEX = "c36e62b7be81f85d5235b9d825f1f78a"
ST_E2_LINE = ("$talisman$2$d395/nO6ONs1onSiNprHHO$"
              "58cd3a8f854beb80373bfc6f68bb5bdf$"
              "760b56a647be4683edd3db4e$c36e62b7be81f85d5235b9d825f1f78a")

# era 1 (unhashed transform)
ST_E1_SALT_HEX = "5262bc0eb412ac93906f790538d09b0e"
ST_E1_IV_HEX = "105c05383b9337e6508748d1"
ST_E1_CT16_HEX = "2bb98c9465ccb8c1fc24d64943e8e451"
ST_E1_LINE = ("$talisman$1$5262bc0eb412ac93906f790538d09b0e$"
              "105c05383b9337e6508748d1$2bb98c9465ccb8c1fc24d64943e8e451")

# T1 auth check vectors (GPU-cracked, modes 90054/90055)
ST_C1_SALT = "seMFQC6g9sVQ3IZ6sRo9OqYhVRf9Xzb6J9wiyL2WZJc="
ST_C1_IV = "0+WAfcc/P5Ekso4mmOrkOg=="
ST_C1_CT16 = "zOYhIInjEBTkG5silEsn8w=="
ST_C1_LINE = ("$talcheck$900000$seMFQC6g9sVQ3IZ6sRo9OqYhVRf9Xzb6J9wiyL2WZJc="
              "$0+WAfcc/P5Ekso4mmOrkOg==$zOYhIInjEBTkG5silEsn8w==")

ST_C4_BSALT = "iKBI7s6kF.XFLt3NwiFe5."
ST_C4_SALT = "UQX16PrkoP6ONLT9oHlm6emzng/SsO15HoMad43x6Xg="
ST_C4_IV = "zlWp6/NcE7rX2rBRmBM5hw=="
ST_C4_CT16 = "1GpdcSeTwLO2ZSL6WjJQ5Q=="
ST_C4_LINE = ("$talcheckb$4$900000$iKBI7s6kF.XFLt3NwiFe5.$"
              "UQX16PrkoP6ONLT9oHlm6emzng/SsO15HoMad43x6Xg=$"
              "zlWp6/NcE7rX2rBRmBM5hw==$1GpdcSeTwLO2ZSL6WjJQ5Q==")

# pkcs8 account vector (GPU-cracked, mode 90056; era-4 bcrypt passphrase)
ST_P_SALT = "395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4"
ST_P_NONCE = "6a8fb4d9fe23486d92b7dc01264b7095badf04294e7398bd"
ST_P_CT16 = "349aa1b7a49386a1e37ed3c6505b6269"
ST_P4_BSALT = "h9O2iHfavfH0SeZEb3C6Fu"
ST_P4_LINE = ("$polkadotb$4$h9O2iHfavfH0SeZEb3C6Fu$395e83a8cdf2173c6186ab"
              "d0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4$32768$1$8$6a8fb4d"
              "9fe23486d92b7dc01264b7095badf04294e7398bd$349aa1b7a49386a1e"
              "37ed3c6505b6269")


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
    out = bytearray()
    pos_block = 0
    for key, value in entries:
        batch = (bytes(8) + (1).to_bytes(4, "little")
                 + b"\x01" + _varint_bytes(len(key)) + key
                 + _varint_bytes(len(value)) + value)
        if pos_block + 7 + len(batch) > LOG_BLOCK_SIZE:
            out += b"\x00" * (LOG_BLOCK_SIZE - pos_block)
            pos_block = 0
        out += b"\x00\x00\x00\x00" + len(batch).to_bytes(2, "little") + b"\x01" + batch
        pos_block += 7 + len(batch)
    with open(path, "wb") as f:
        f.write(bytes(out))


def _passwordcheck_b64(salt_hex, iv_hex, ct16_hex):
    blob = bytes.fromhex(salt_hex) + bytes.fromhex(iv_hex) \
        + bytes.fromhex(ct16_hex) + bytes(5 + 16)  # rest of ct + tag
    return base64.b64encode(blob).decode()


def _check_payload(salt_b64, iv_b64, ct16_b64, with_metadata=True):
    payload = {
        "data": base64.b64encode(
            base64.b64decode(ct16_b64) + bytes(40)).decode(),
        "iv": iv_b64,
        "salt": salt_b64,
    }
    if with_metadata:
        payload["keyMetadata"] = {"algorithm": "PBKDF2",
                                  "params": {"iterations": 900000}}
    return json.dumps(payload)


# 40-byte structured-clone blob header from a live Firefox profile sample
# (MetaMask KeyringController record; extract_json_value finds the JSON
# positionally, so the embedded "vault" field name is harmless)
FF_IDB_HEADER = bytes.fromhex(
    "f021040300010104f1ff0106540800ff"
    "ff050000800400ffff7661756c740000"
    "00b9100910f4c710")


def _write_idb_db(path, records):
    """Synthetic Firefox IndexedDB sqlite (object_store 'store') holding
    the given {key_name: json_value} records — Firefox-path fixture."""
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE object_store "
                    "(id INTEGER PRIMARY KEY, name TEXT)")
        con.execute("CREATE TABLE object_data (key BLOB PRIMARY KEY, "
                    "data BLOB)")
        con.execute("INSERT INTO object_store (name) VALUES ('store')")
        for name, value in records.items():
            key = b"0" + bytes(b + 1 for b in name.encode())
            blob = FF_IDB_HEADER + json.dumps(value).encode() \
                + b"\x00" * 8 + b"\x13\x00\xff\xff"
            con.execute("INSERT INTO object_data (key, data) "
                        "VALUES (?, ?)", (key, blob))
        con.commit()
    finally:
        con.close()


def self_test():
    # --- 1. password record parsing (all eras + junk)
    pw2 = {"salt": "$2b$13$" + ST_E2_BCRYPT_SALT, "isTrimmed": True,
           "isHashed": True}
    assert parse_password_record(json.dumps(pw2)) == (2, ST_E2_BCRYPT_SALT, None)
    pw3 = {"salt": "$2b$13$" + ST_E2_BCRYPT_SALT, "isTrimmed": False,
           "isHashed": True}
    assert parse_password_record(json.dumps(pw3)) == (3, ST_E2_BCRYPT_SALT, None)
    pw4 = {"salt": "$2a$13$" + ST_C4_BSALT, "isTrimmed": True,
           "isHashed": True}
    assert parse_password_record(json.dumps(pw4)) == (4, ST_C4_BSALT, None)
    pw5 = {"salt": "$2a$13$" + ST_C4_BSALT, "isTrimmed": False,
           "isHashed": True}
    assert parse_password_record(json.dumps(pw5)) == (5, ST_C4_BSALT, None)
    pw1 = {"salt": "", "isTrimmed": True, "isHashed": False}
    assert parse_password_record(json.dumps(pw1)) == (1, None, None)
    chk = _check_payload(ST_C1_SALT, ST_C1_IV, ST_C1_CT16)
    pw1c = {"salt": "", "isTrimmed": True, "isHashed": False, "check": chk}
    assert parse_password_record(json.dumps(pw1c)) == (1, None, chk)
    assert parse_password_record(json.dumps(42)) is None
    assert parse_password_record(json.dumps({"isHashed": True})) is None
    # wrong bcrypt cost -> rejected
    pwc = {"salt": "$2a$12$" + ST_C4_BSALT, "isTrimmed": True,
           "isHashed": True}
    assert parse_password_record(json.dumps(pwc)) is None

    # --- 2. keyring record -> era 2 line
    kr2 = {"passwordCheck": _passwordcheck_b64(ST_E2_SALT_HEX, ST_E2_IV_HEX,
                                               ST_E2_CT16_HEX)}
    mode, h, _ = parse_keyring_record(json.dumps(kr2),
                                      (2, ST_E2_BCRYPT_SALT, None), [])
    assert mode == MODE_TALISMAN_BCRYPT and h == ST_E2_LINE, h

    # --- 3. keyring record -> era 1 line
    kr1 = {"passwordCheck": _passwordcheck_b64(ST_E1_SALT_HEX, ST_E1_IV_HEX,
                                               ST_E1_CT16_HEX)}
    mode, h, _ = parse_keyring_record(json.dumps(kr1), (1, None, None), [])
    assert mode == MODE_TALISMAN_PLAIN and h == ST_E1_LINE, h

    # --- 4. null passwordCheck / missing password record
    notes = []
    assert parse_keyring_record(json.dumps({"passwordCheck": None}),
                                (1, None, None), notes) is None
    assert notes
    notes = []
    assert parse_keyring_record(json.dumps(kr1), None, notes) is None
    assert notes

    # --- 5. T1 check blob -> $talcheck$ (era 1) and $talcheckb$ (era 4)
    mode, h, _ = parse_check_blob(chk, (1, None, chk), [])
    assert mode == MODE_TALCHECK and h == ST_C1_LINE, h
    chk4 = _check_payload(ST_C4_SALT, ST_C4_IV, ST_C4_CT16)
    mode, h, _ = parse_check_blob(chk4, (4, ST_C4_BSALT, chk4), [])
    assert mode == MODE_TALCHECKB and h == ST_C4_LINE, h
    # legacy payload without keyMetadata -> 10000 rounds
    chk_legacy = _check_payload(ST_C1_SALT, ST_C1_IV, ST_C1_CT16,
                                with_metadata=False)
    mode, h, _ = parse_check_blob(chk_legacy, (1, None, chk_legacy), [])
    assert h.startswith("$talcheck$10000$"), h

    # --- 6. end-to-end through a synthetic LevelDB .log (T2 + T1 together)
    pw4c = dict(pw4)
    pw4c["check"] = chk4
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"password", b"\x01" + json.dumps(pw4c).encode()),
            (b"keyring", b"\x01" + json.dumps(kr2).encode()),
            (b"settings_general", b"\x01" + json.dumps({"a": 1}).encode()),
        ])
        res = scan_dir(db)
    hashes = {e["hash"] for e in res["hashes"]}
    assert ST_C4_LINE in hashes, res
    assert len(hashes) == 2, res  # era-4 T2 line + era-4 T1 line

    # --- 7. legacy vault (no keyring, check blob only) -> T1 line
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"password", b"\x01" + json.dumps(pw1c).encode()),
        ])
        res = scan_dir(db)
    assert [e["hash"] for e in res["hashes"]] == [ST_C1_LINE], res

    # --- 8. pkcs8 account record -> era-routed lines
    pblob = bytes.fromhex(ST_P_SALT) + struct.pack("<III", 32768, 1, 8) \
        + bytes.fromhex(ST_P_NONCE) + bytes(16) + bytes.fromhex(ST_P_CT16) \
        + bytes(32)
    acct = {"encoded": base64.b64encode(pblob).decode(),
            "encoding": {"type": ["scrypt", "xsalsa20-poly1305"]},
            "address": "5Test"}
    mode, h, _ = parse_account_record(json.dumps(acct), (1, None, None), [])
    exp1 = "$polkadot$%s$32768$1$8$%s$%s" % (ST_P_SALT, ST_P_NONCE, ST_P_CT16)
    assert mode == MODE_POLKADOT and h == exp1, h
    mode, h, _ = parse_account_record(json.dumps(acct),
                                      (4, ST_P4_BSALT, None), [])
    assert mode == MODE_POLKADOTB and h == ST_P4_LINE, h
    notes = []
    assert parse_account_record(json.dumps({"address": "5X", "encoding":
        {"type": "none"}, "encoded": "eA=="}), (1, None, None), notes) is None
    assert notes

    # --- 9. accounts end-to-end through a synthetic LevelDB .log
    pw4p = dict(pw4)
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"password", b"\x01" + json.dumps(pw4p).encode()),
            (b"account:0x" + b"aa" * 32, b"\x01" + json.dumps(acct).encode()),
        ])
        res = scan_dir(db)
    # era of the ST password record is 4 but its salt22 is ST_C4_BSALT, so
    # the emitted line carries that salt, not the vector's
    exp4 = ST_P4_LINE.replace("$h9O2iHfavfH0SeZEb3C6Fu$",
                              "$" + ST_C4_BSALT + "$")
    assert [e["hash"] for e in res["hashes"]] == [exp4], res

    # --- 10. Firefox IndexedDB path through a synthetic sqlite
    # (same records as case 6 -> the same two era-4 lines)
    with tempfile.TemporaryDirectory() as td:
        profile = os.path.join(td, "profile.default")
        idb = os.path.join(profile, "storage", "default",
                           "moz-extension+++fake-uuid", "idb")
        os.makedirs(idb)
        _write_idb_db(os.path.join(idb, "store.sqlite"), {
            "password": pw4c,
            "keyring": kr2,
        })
        res = scan_firefox_profile(profile)
    exp_kr4 = ST_E2_LINE.replace("$talisman$2$" + ST_E2_BCRYPT_SALT,
                                 "$talisman$4$" + ST_C4_BSALT)
    hashes = {e["hash"] for e in res["hashes"]}
    assert hashes == {ST_C4_LINE, exp_kr4}, res

    # --- 11. empty directory -> note, no crash
    with tempfile.TemporaryDirectory() as td:
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isdir(path):
        return [{"path": path, "where": "Talisman"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $talisman$ hashes from the Talisman browser "
                    "extension. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific extension storage directory "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected installation "
                             "without prompting")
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
        targets = _targets_from_path(args.dir)
        if targets is None:
            print("error: no Talisman storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No Talisman installations detected on this machine.")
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
            targets = _targets_from_path(path)
            if targets is None:
                print("error: no Talisman storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No Talisman installations detected on this machine.")
                print("If the extension lives in a portable or unusual "
                      "browser, run again and choose Manual — or contact us.")
                return 1
            options = [("All storage found", None)] + \
                      [("%s (%s)" % (s["where"], s["path"]), None)
                       for s in targets]
            choice = arrow_select("Select storage:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            if t.get("firefox"):
                result = scan_firefox_profile(t["path"])
            else:
                result = scan_dir(t["path"])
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
              "storage.")
        print("If the wallet is password-protected and extraction still "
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
