#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Proton Pass extractor — emits $protonpass$ hashes (mode 90061, seedless).

Proton Pass accounts with the password app lock (offline mode) enabled keep
a local password verifier in the persisted session JSON: `offlineConfig`
(Argon2id salt + params) and `offlineVerifier` (a 60-byte AES-256-GCM blob
nonce12||ct32||tag16 of a random 32-byte value, AAD "offline"). Unlock
derives the key with Argon2id and GCM-decrypts the verifier, so the 128-bit
GCM tag is the password check — no server round-trip.

  $protonpass$*1*<passes>*<memory_kib>*<parallelism>*<salt_b64>*<verifier_b64>

Fixed by the scheme: argon2id v0x13, dkLen=32, password=UTF-8, AES-256-GCM,
AAD = ASCII "offline". memory_kib = 1 << memoryExponent (read from the
session, never assumed). CRITICAL: `offlineConfig.salt` and
`offlineVerifier` inside the JSON are latin-1 binary strings (char code =
byte), NOT base64 — char codes are converted to bytes before base64.

Storage: (a) the desktop Electron app's Chromium localStorage LevelDB at
".../Proton Pass/Local Storage/leveldb", keys "ps-<localID>"; (b) the
browser extension's chrome.storage.local, key "ps" — Chromium "Local
Extension Settings/ghmbeldphafepmbegfdlkpapadhbakde/", Firefox profile
IndexedDB (gecko id 78272b6fa58f4a1abaac99321d503a20@proton.me).

Sessions saved by app versions before 1.18.0 have no `offlineVerifier`
(the offline key sits inside the clientKey-encrypted session blob) and are
NOT offline-crackable; they are reported, never guessed at.
"""

import argparse
import base64
import json
import os
import platform
import re
import shutil
import sqlite3
import sys
import tempfile
import threading

MODE_PROTONPASS = 90061
OUTPUT_NAME = "protonpass-hash.txt"

PROTONPASS_EXTENSION_ID = "ghmbeldphafepmbegfdlkpapadhbakde"
APP_DIR_NAME = "Proton Pass"
LES_NAME = "Local Extension Settings"
LS_NAME = "Local Storage"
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

SALT_LEN = 32
VERIFIER_LEN = 60  # nonce12 || ct32 || tag16
SESSION_MARKERS = ("localID", "UID", "blob", "payloadVersion",
                   "accessToken", "refreshToken", "sessionLockToken")


# ------------------------------------------------------------------ hashing

def format_hash(passes, memory_kib, parallelism, salt, verifier):
    """$protonpass$*1*<t>*<m_kib>*<p>*<salt b64>*<verifier b64>."""
    return "$protonpass$*1*%d*%d*%d*%s*%s" % (
        passes, memory_kib, parallelism,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(verifier).decode("ascii"))


# ---------------------------------------------------------------- extraction

def _binstr_bytes(s):
    """JS binary string (char code = byte) -> bytes, or None."""
    if not isinstance(s, str):
        return None
    try:
        return bytes(ord(c) for c in s)
    except ValueError:  # char above U+00FF — not a binary string
        return None


def parse_session(obj, key_label, notes):
    """Parsed EncryptedAuthSession JSON -> (hash_line, label) or None.
    Skip cases are reported as human-readable notes, never raise."""
    if not isinstance(obj, dict):
        notes.append("record %s: not a session object (skipped)" % key_label)
        return None
    config = obj.get("offlineConfig")
    verifier = obj.get("offlineVerifier")
    if config is None and verifier is None:
        if any(k in obj for k in SESSION_MARKERS):
            notes.append(
                "record %s: no offline verifier stored — the password app "
                "lock (offline mode) was never enabled on this account"
                % key_label)
        else:
            notes.append("record %s: does not look like a Proton Pass "
                         "session (skipped)" % key_label)
        return None
    if not isinstance(config, dict):
        notes.append("record %s: malformed offlineConfig (skipped)"
                     % key_label)
        return None
    if verifier is None:
        notes.append(
            "record %s: offline KDF config present but no offline verifier "
            "— session saved by a pre-1.18.0 app version, not crackable "
            "offline (unlocking once with a current app upgrades it)"
            % key_label)
        return None
    salt = _binstr_bytes(config.get("salt"))
    if salt is None or len(salt) != SALT_LEN:
        notes.append("record %s: offlineConfig.salt missing or not a "
                     "%d-byte binary string (skipped)" % (key_label, SALT_LEN))
        return None
    vblob = _binstr_bytes(verifier)
    if vblob is None or len(vblob) != VERIFIER_LEN:
        notes.append("record %s: offlineVerifier missing or not a %d-byte "
                     "binary string (skipped)" % (key_label, VERIFIER_LEN))
        return None
    params = config.get("params")
    if not isinstance(params, dict):
        notes.append("record %s: offlineConfig.params missing (skipped)"
                     % key_label)
        return None
    passes = params.get("passes")
    memexp = params.get("memoryExponent")
    parallel = params.get("parallelism")
    taglen = params.get("tagLength", 32)
    if not isinstance(passes, int) or isinstance(passes, bool) \
            or not 1 <= passes <= 64:
        notes.append("record %s: unsupported Argon2 passes value %r "
                     "(skipped)" % (key_label, passes))
        return None
    if not isinstance(memexp, int) or isinstance(memexp, bool) \
            or not 3 <= memexp <= 26:
        notes.append("record %s: unsupported Argon2 memoryExponent %r "
                     "(skipped)" % (key_label, memexp))
        return None
    if not isinstance(parallel, int) or isinstance(parallel, bool) \
            or not 1 <= parallel <= 64:
        notes.append("record %s: unsupported Argon2 parallelism %r "
                     "(skipped)" % (key_label, parallel))
        return None
    if taglen != 32:
        notes.append("record %s: unsupported Argon2 tagLength %r "
                     "(skipped)" % (key_label, taglen))
        return None
    return (format_hash(passes, 1 << memexp, parallel, salt, vblob),
            "offline verifier (%s)" % key_label)


def _raw_json(text):
    try:
        obj, _end = json.JSONDecoder().raw_decode(text)
    except ValueError:
        return None
    return obj


def _value_candidates(value):
    """Parsed-JSON candidates from a LevelDB storage value. Handles the
    chrome.storage form (0x01 + UTF-8 JSON), the Chromium localStorage
    one-byte form (0x01 + latin-1 bytes, char code = byte — the form the
    desktop app's session JSON takes because of its binary-string fields)
    and the UTF-16 form (0x00 + utf-16-le), then unwraps nested JSON
    strings."""
    outs = []
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if raw[:1] == b"\x01":
            bodies = [("utf-8", raw[1:]), ("latin-1", raw[1:])]
        elif raw[:1] == b"\x00":
            bodies = [("utf-16-le", raw[1:])]
        else:
            bodies = [("utf-8", raw), ("latin-1", raw)]
        for enc, body in bodies:
            try:
                outs.append(body.decode(enc, "strict"))
            except (UnicodeDecodeError, ValueError):
                continue
    else:
        outs.append(value)
    results = []
    for text in outs:
        obj = text
        for _ in range(3):  # unwrap JSON-encoded JSON strings
            if not isinstance(obj, str):
                break
            try:
                obj = json.loads(obj)
            except ValueError:
                break
        results.append(obj)
    return results


def _line_from_candidates(cands, key_label, notes):
    """First crackable session among the parsed candidates. The strict
    length checks in parse_session reject wrong-decoding candidates, so
    trying several encodings is safe. Diagnostics for the skip case are
    produced from the first decodable candidate."""
    for obj in cands:
        one = parse_session(obj, key_label, [])
        if one:
            return one
    if cands:
        parse_session(cands[0], key_label, notes)  # diagnostics only
    return None


def _session_from_value(value, key_label, notes):
    cands = _value_candidates(value)
    one = _line_from_candidates(cands, key_label, notes)
    if one is None and not cands:
        notes.append("record %s: could not decode/parse the stored value "
                     "(skipped)" % key_label)
    return one


def _key_label(key):
    """LevelDB key bytes -> the Proton Pass session key name
    ("ps" or "ps-<localID>"), or None for unrelated keys."""
    if not isinstance(key, bytes):
        return None
    bare = key.rstrip(b"\x00")
    if bare == b"ps":  # extension chrome.storage.local key
        return "ps"
    if bare.startswith(b"ps-"):
        return bare.decode("utf-8", "replace")
    # Chromium localStorage (desktop app): "_" origin 0x00 0x01 <8-bit name>
    # or "_" origin 0x00 0x00 <utf-16-le name>
    if key[:1] != b"_":
        return None
    sep = key.find(b"\x00\x01")
    if sep >= 0:
        name_bytes = key[sep + 2:].rstrip(b"\x00")
        try:
            name = name_bytes.decode("utf-8", "strict")
        except UnicodeDecodeError:
            name = name_bytes.decode("latin-1", "replace")
        if name == "ps" or name.startswith("ps-"):
            return name
        return None
    sep = key.find(b"\x00\x00")
    if sep >= 0:
        raw = key[sep + 2:]
        if len(raw) % 2:
            raw = raw[:-1]
        try:
            name = raw.decode("utf-16-le", "strict").rstrip("\x00")
        except (UnicodeDecodeError, ValueError):
            return None
        if name == "ps" or name.startswith("ps-"):
            return name
    return None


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
    """Scan a Proton Pass storage LevelDB (desktop localStorage or
    extension settings) for session records. The folder is copied to a
    temporary directory first so a running app's locks cannot break the
    read."""
    entries = []
    notes = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for key, value in leveldb_payloads(tmp):
            label = _key_label(key)
            if label is None:
                continue
            one = _session_from_value(value, label, notes)
            if one:
                entries.append({"hash": one[0], "mode": MODE_PROTONPASS,
                                "where": one[1]})

    seen = set()
    uniq = []
    for e in entries:
        if e["hash"] in seen:
            continue
        seen.add(e["hash"])
        uniq.append(e)

    note = None
    if not uniq:
        note = ("%s: no Proton Pass offline verifier found (the password "
                "app lock / offline mode may be disabled)" % db_dir)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    if failures:
        warn = ("%s: could not copy %s — close the app/browser and run again"
                % (db_dir, ", ".join(failures)))
        note = "%s; %s" % (note, warn) if note else warn
    return {"hashes": uniq, "note": note}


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
# against a live Firefox 145 profile; keys recovered byte-exact). Firefox
# stores chrome.storage.local as an IndexedDB database (SQLite) per
# extension:
#   <profile>/storage/default/moz-extension+++<internal-uuid>/idb/<db>.sqlite
# object_data rows: key = 0x30 marker + (each byte of the key name +1),
# data = structured-clone blob. The store is named "store"
# (ExtensionStorageIDB backend).
#
# Proton Pass deviation from the canonical extract_json_value: the
# persisted session JSON holds latin-1 binary strings (salt/verifier), and
# Firefox stores such strings as one-byte atoms (char code = byte), so the
# blob is decoded as latin-1 (never UTF-8-with-replacement, which would
# corrupt the binary fields). UTF-16 atoms are tried as well.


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


def _read_idb_dir(db_dir):
    """(key, data_blob) pairs from one idb directory holding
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


def _blob_session_candidates(blob):
    """Session-JSON dicts found inside a Firefox structured-clone blob.
    The persisted session is a JSON *string*; the blob may hold it as
    one-byte (latin-1) or two-byte (utf-16-le) string data. Every '{'
    position is tried with each plausible decoding; the strict field
    checks in parse_session discard false starts."""
    blob = bytes(blob)
    cands = []
    n = len(blob)
    for i in range(n):
        if blob[i] != 0x7B:  # '{'
            continue
        if i + 1 < n and blob[i + 1] == 0x00:  # utf-16-le JSON text
            for cut in (0, 1):
                try:
                    text = blob[i:n - cut if cut else n].decode(
                        "utf-16-le", "strict")
                except (UnicodeDecodeError, ValueError):
                    continue
                obj = _raw_json(text)
                if isinstance(obj, dict):
                    cands.append(obj)
            continue
        for enc in ("utf-8", "latin-1"):
            try:
                text = blob[i:].decode(enc, "strict")
            except UnicodeDecodeError:
                continue
            obj = _raw_json(text)
            if isinstance(obj, dict):
                cands.append(obj)
    return cands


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
    for profile in firefox_profile_dirs():
        for _key, _data in _profile_records(profile, wanted):
            seen.add(profile)
            break
    return sorted(seen)


def scan_firefox_profile(profile):
    """Proton Pass session records from one Firefox profile (IndexedDB
    storage, key "ps")."""
    entries = []
    notes = []
    for key, data in _profile_records(profile, lambda k: k == "ps"):
        one = _line_from_candidates(_blob_session_candidates(data), key, notes)
        if one:
            entries.append({"hash": one[0], "mode": MODE_PROTONPASS,
                            "where": one[1]})

    seen = set()
    uniq = []
    for e in entries:
        if e["hash"] in seen:
            continue
        seen.add(e["hash"])
        uniq.append(e)

    note = None
    if not uniq:
        note = ("%s: no Proton Pass offline verifier found (the password "
                "app lock / offline mode may be disabled)" % profile)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    return {"hashes": uniq, "note": note}


# ---------------------------------------------------------------- discovery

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


def _msix_candidates():
    r"""MSIX-packaged desktop app: the sandbox redirects the data dir to
    %LOCALAPPDATA%\Packages\<PackageFamilyName>\LocalCache\Roaming.
    -> [{'path', 'where'}]"""
    out = []
    if platform.system() != "Windows":
        return out
    import glob as _glob
    local = os.environ.get("LOCALAPPDATA",
                           os.path.join(os.path.expanduser("~"),
                                        "AppData", "Local"))
    # the Electron app uses a named session partition (persist:app), so
    # localStorage lives under Proton Pass\Partitionspp (pass-desktop
    # main.ts) — glob both the plain and the partitioned layout

    for name in ("Proton Pass", "ProtonPass"):
        for mid in ((), ("Partitions", "app")):
            pat = os.path.join(local, "Packages", "*", "LocalCache",
                               "Roaming", name, *mid, LS_NAME, "leveldb")
            for lvl in _glob.glob(pat):
                if os.path.isdir(lvl):
                    out.append({"path": lvl,
                                "where": "Proton Pass desktop app (MSIX)"})
    return out


def find_stores():
    """-> [{'path', 'where'}] Proton Pass storage: the desktop app's
    localStorage LevelDB, Chromium extension-settings LevelDB directories,
    and Firefox profiles holding session records."""
    found = _msix_candidates()
    seen = set(s["path"] for s in found)
    for root in scan_roots():
        stack = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            if depth >= MAX_DEPTH:
                continue
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        if entry.name == PROTONPASS_EXTENSION_ID \
                                and os.path.basename(path) == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                found.append({
                                    "path": entry.path,
                                    "where": "%s extension, %s" % (
                                        browser_label_for(entry.path),
                                        os.path.basename(
                                            os.path.dirname(path)))})
                            continue
                        if entry.name == APP_DIR_NAME:
                            lvl = os.path.join(entry.path, LS_NAME, "leveldb")
                            if os.path.isdir(lvl) and lvl not in seen:
                                seen.add(lvl)
                                found.append({
                                    "path": lvl,
                                    "where": "Proton Pass desktop app"})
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
    home = os.path.expanduser("~")
    if platform.system() == "Windows":
        parts = [os.environ.get("APPDATA",
                                os.path.join(home, "AppData", "Roaming"))]
    elif platform.system() == "Darwin":
        parts = [os.path.join(home, "Library", "Application Support")]
    else:
        parts = [os.path.join(home, ".config")]
    for root in parts:
        lvl = os.path.join(root, "Proton Pass", "Partitions", "app",
                           LS_NAME, "leveldb")
        if os.path.isdir(lvl) and lvl not in seen:
            seen.add(lvl)
            found.append({"path": lvl,
                          "where": "Proton Pass desktop app"})

    for profile in _firefox_profiles_with_records(lambda k: k == "ps"):
        found.append({"path": profile,
                      "where": "Firefox, %s" % os.path.basename(profile),
                      "firefox": True})
    return sorted(found, key=lambda s: s["path"])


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
            title="Select the Proton Pass storage folder")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the Proton Pass storage folder path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# Producer-gate vectors (mode 90061; producer: _research/proton-pass/producer,
# cross-verified argon2-cffi vs Proton's vendored argon2id WASM).
# v1 = RECOMMENDED params (t=1, memoryExponent 19 -> 524288 KiB, p=4);
# v2 = MINIMUM params (t=3, memoryExponent 16 -> 65536 KiB, p=4).
ST_V1_SALT_B64 = "rGmgNed7ZzjoZuC+jqdjJgr3WPb77/iNtLjcZf70MNc="
ST_V1_BLOB_B64 = ("wEuXFd/PImatcoWQZJSkjRXzLSfA5DHhDNAQxahXrYFb+02hwBup"
                  "9LQshi7tQ4WyJqh3GFULL6WSI1BS")
ST_V1_LINE = ("$protonpass$*1*1*524288*4*"
              "rGmgNed7ZzjoZuC+jqdjJgr3WPb77/iNtLjcZf70MNc=*"
              "wEuXFd/PImatcoWQZJSkjRXzLSfA5DHhDNAQxahXrYFb+02hwBup"
              "9LQshi7tQ4WyJqh3GFULL6WSI1BS")
ST_V2_SALT_B64 = "HWg1GQh+0Ht1wgNO0gW4kJTkUVNywsUnWv415G9MvmY="
ST_V2_BLOB_B64 = ("/xbs7sa9gQCF1n+cWqZBhW8bjTfToY4cBEarIQPzeTRJ/lsULv0B"
                  "k9uE/tu0NYR2i3FOxoEQ5wuy/Bv1")
ST_V2_LINE = ("$protonpass$*1*3*65536*4*"
              "HWg1GQh+0Ht1wgNO0gW4kJTkUVNywsUnWv415G9MvmY=*"
              "/xbs7sa9gQCF1n+cWqZBhW8bjTfToY4cBEarIQPzeTRJ/lsULv0B"
              "k9uE/tu0NYR2i3FOxoEQ5wuy/Bv1")


def _st_session(local_id, salt_b64, blob_b64, passes, memexp, parallel):
    """Synthetic persisted-session record: salt and verifier as latin-1
    binary strings, exactly as the real client writes them."""
    return {
        "localID": local_id,
        "payloadVersion": 2,
        "UID": "selftest-uid",
        "offlineConfig": {
            "salt": base64.b64decode(salt_b64).decode("latin-1"),
            "params": {"passes": passes, "parallelism": parallel,
                       "memoryExponent": memexp, "tagLength": 32}},
        "offlineVerifier": base64.b64decode(blob_b64).decode("latin-1"),
    }


ST_V1 = _st_session(0, ST_V1_SALT_B64, ST_V1_BLOB_B64, 1, 19, 4)
ST_V2 = _st_session(1, ST_V2_SALT_B64, ST_V2_BLOB_B64, 3, 16, 4)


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


# 40-byte structured-clone blob header from a live Firefox profile sample
# (extract_json_value-style positional scan finds the JSON; the header
# bytes are never valid JSON starts)
FF_IDB_HEADER = bytes.fromhex(
    "f021040300010104f1ff0106540800ff"
    "ff050000800400ffff7661756c740000"
    "00b9100910f4c710")


def _write_idb_db(path, records):
    """Synthetic Firefox IndexedDB sqlite (object_store 'store') holding
    the given {key_name: blob_bytes} records — Firefox-path fixture."""
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE object_store "
                    "(id INTEGER PRIMARY KEY, name TEXT)")
        con.execute("CREATE TABLE object_data (key BLOB PRIMARY KEY, "
                    "data BLOB)")
        con.execute("INSERT INTO object_store (name) VALUES ('store')")
        for name, blob in records.items():
            key = b"0" + bytes(b + 1 for b in name.encode())
            con.execute("INSERT INTO object_data (key, data) "
                        "VALUES (?, ?)", (key, blob))
        con.commit()
    finally:
        con.close()


def self_test():
    # --- 1. record parsing: both producer vectors, byte-exact lines
    one = parse_session(ST_V1, "ps-0", [])
    assert one is not None and one[0] == ST_V1_LINE, one
    one = parse_session(ST_V2, "ps-1", [])
    assert one is not None and one[0] == ST_V2_LINE, one

    # --- 2. latin-1 binary strings survive the JSON round trip
    text = json.dumps(ST_V1, ensure_ascii=False)
    assert any(ord(c) > 0x7F for c in text)  # really exercises latin-1
    assert _binstr_bytes(json.loads(text)["offlineConfig"]["salt"]) == \
        base64.b64decode(ST_V1_SALT_B64)
    assert _binstr_bytes("Ā" + "x" * 31) is None  # char > U+00FF rejected

    # --- 3. storage-value decodings: desktop latin-1 and extension UTF-8
    raw_latin1 = b"\x01" + text.encode("latin-1")
    raw_utf8 = b"\x01" + text.encode("utf-8")
    notes = []
    assert _session_from_value(raw_latin1, "ps-0", notes)[0] == ST_V1_LINE
    assert _session_from_value(raw_utf8, "ps-0", notes)[0] == ST_V1_LINE

    # --- 4. skip cases: clear notes, no line, no crash
    notes = []
    assert parse_session({"localID": 4, "UID": "x", "blob": "AAAA"},
                         "ps-4", notes) is None
    assert any("never enabled" in n for n in notes), notes
    notes = []
    legacy = {"localID": 5, "payloadVersion": 1,
              "offlineConfig": ST_V1["offlineConfig"]}  # no offlineVerifier
    assert parse_session(legacy, "ps-5", notes) is None
    assert any("1.18.0" in n for n in notes), notes
    notes = []
    assert parse_session({"offlineVerifier": ST_V1["offlineVerifier"]},
                         "ps-6", notes) is None
    assert notes
    notes = []
    assert parse_session({"foo": "bar"}, "ps", notes) is None
    assert any("does not look like" in n for n in notes), notes
    notes = []
    assert _session_from_value(b"\x01{not json", "ps-bad", notes) is None
    assert notes  # undecodable value -> note

    # --- 5. key discrimination
    assert _key_label(b"ps") == "ps"
    assert _key_label(b"_file://\x00\x01ps-12") == "ps-12"
    assert _key_label(b"_file://\x00\x00"
                      + "ps-7".encode("utf-16-le")) == "ps-7"
    assert _key_label(b"_https://x\x00\x01https-ps-not") is None
    assert _key_label(b"_https://x\x00\x01other") is None
    assert _key_label(b"unrelated") is None

    # --- 6. end-to-end through a synthetic LevelDB .log: extension record
    # (key "ps", UTF-8), two desktop localStorage accounts (8-bit and
    # UTF-16 keys, latin-1 values), a junk record and a look-alike key
    text2 = json.dumps(ST_V2, ensure_ascii=False)
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"ps", b"\x01" + text.encode("utf-8")),
            (b"_file://\x00\x01ps-0", b"\x01" + text.encode("latin-1")),
            (b"_file://\x00\x01ps-1", b"\x01" + text2.encode("latin-1")),
            (b"_file://\x00\x00" + "ps-2".encode("utf-16-le"),
             b"\x01" + text2.encode("latin-1")),
            (b"ps-junk", b"\x01{not json"),
            (b"_https://x\x00\x01https-ps-not",
             b"\x01" + text.encode("latin-1")),
            (b"settings_general", b"\x01" + json.dumps({"a": 1}).encode()),
        ])
        res = scan_dir(db)
    hashes = {e["hash"] for e in res["hashes"]}
    assert hashes == {ST_V1_LINE, ST_V2_LINE}, res  # multi-account + dedupe
    assert res["note"] and "ps-junk" in res["note"], res

    # --- 7. Firefox IndexedDB path through a synthetic sqlite: two
    # extension origins, one-byte (latin-1) and two-byte (utf-16-le)
    # string storage of the same session JSON
    with tempfile.TemporaryDirectory() as td:
        profile = os.path.join(td, "profile.default")
        idb_a = os.path.join(profile, "storage", "default",
                             "moz-extension+++aaaa-uuid", "idb")
        idb_b = os.path.join(profile, "storage", "default",
                             "moz-extension+++bbbb-uuid", "idb")
        os.makedirs(idb_a)
        os.makedirs(idb_b)
        blob_a = FF_IDB_HEADER + text.encode("latin-1") \
            + b"\x00" * 8 + b"\x13\x00\xff\xff"
        blob_b = FF_IDB_HEADER + text2.encode("utf-16-le") \
            + b"\x00" * 8 + b"\x13\x00\xff\xff"
        _write_idb_db(os.path.join(idb_a, "store.sqlite"), {"ps": blob_a})
        _write_idb_db(os.path.join(idb_b, "store.sqlite"), {"ps": blob_b})
        res = scan_firefox_profile(profile)
    hashes = {e["hash"] for e in res["hashes"]}
    assert hashes == {ST_V1_LINE, ST_V2_LINE}, res

    # --- 8. empty directory -> note, no crash
    with tempfile.TemporaryDirectory() as td:
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if not os.path.isdir(path):
        return None
    # a Firefox profile picked directly
    if os.path.isdir(os.path.join(path, "storage", "default")):
        return [{"path": path,
                 "where": "Firefox, %s" % os.path.basename(path),
                 "firefox": True}]
    # the desktop app's userData dir picked directly
    sub = os.path.join(path, LS_NAME, "leveldb")
    if os.path.isdir(sub):
        return [{"path": sub, "where": "Proton Pass desktop app"}]
    return [{"path": path, "where": "Proton Pass"}]


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $protonpass$ hashes from the Proton Pass "
                    "desktop app or browser extension. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific storage directory (or Firefox "
                             "profile) instead of the interactive menu")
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
            print("error: no Proton Pass storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No Proton Pass installations detected on this machine.")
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
                print("error: no Proton Pass storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No Proton Pass installations detected on this machine.")
                print("If the app lives in a portable or unusual location, "
                      "run again and choose Manual — or contact us.")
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
        print("Only accounts with the password app lock (offline mode) "
              "enabled keep a crackable verifier on disk — without it "
              "there is nothing to extract. Sessions saved by app versions "
              "before 1.18.0 are not supported.")
        print("If the lock was enabled and extraction still fails, contact "
              "us — we will guide you through a manual extraction.")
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
    box.append("")
    box.append("Note: only accounts that turned on the password app lock "
               "(offline mode) have a crackable verifier; sessions saved "
               "by app versions before 1.18.0 are not supported.")
    box.append("Note: Argon2id typically uses 512 MiB of memory per "
               "password guess, so cracking is slow — realistic for weak "
               "passwords.")
    print_box(box)
    return 0


if __name__ == "__main__":
    sys.exit(main())
