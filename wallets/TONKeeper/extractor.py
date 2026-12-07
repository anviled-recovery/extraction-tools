#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TON Keeper extractor — emits $tonkeeper1$/$tonkeeper2$ hashes (mode 90034).

The TON Keeper browser extension keeps its accounts in the chrome.storage
record `accounts` (a JSON array); every password-protected account carries
`auth.encryptedSecret`:

  v2 (current, since 2026-05):
      "v2:<saltHex>:600000:<ivHex>:<base64(ct || 16-byte tag)>"
      key = PBKDF2-HMAC-SHA256(password, salt 16B, 600000 iters, 32B)
  v1 (legacy 2021-2026):
      "<ivHex24><base64(ct || tag)>"  (iv hex glued to the base64)
      key = plain SHA-256(password)   — unsalted, no KDF

Cipher is AES-256-GCM (12-byte iv) in both eras; the plaintext is the raw
mnemonic words joined by single spaces.

Hash grammar (our module 90034):

    $tonkeeper1$<iv hex>$<first 32 ct bytes hex>            (legacy)
    $tonkeeper2$<salt hex>$<iv hex>$<first 32 ct bytes hex> (current)

The desktop app does not use the password vault (secrets live in the OS
keychain), but its unlock password is stored as plain unsalted
sha256(password) in keychain-settings.json — the extractor emits that as a
stock mode-1400 line when found.

The line carries only the salt, the iv and a 32-byte ciphertext sample;
the rest of the secret never leaves the machine.

Every password-protected account carries its own encryptedSecret under
the SAME password, so one profile can hold many verifier records — and
a password change leaves stale record versions in LevelDB. Default
emission is ONE line per profile: the first account of the newest
record version (LevelDB sequence numbers); --all-records emits all.

Firefox is supported too: there chrome.storage.local lives in the
extension's IndexedDB (sqlite) inside the Firefox profile.
"""

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import shutil
import sqlite3
import sys
import tempfile
import threading

MODE = 90034
MODE_DESKTOP = 1400  # stock sha256 (desktop keychain-settings passwordHash)
OUTPUT_NAME = "tonkeeper-hash.txt"

TONKEEPER_EXTENSION_ID = "omaabbefbmiijedngplfjmnooppbclkk"
LES_NAME = "Local Extension Settings"
V2_ITERATIONS = "600000"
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

DESKTOP_APP_DIRNAMES = ("Tonkeeper", "tonkeeper", "@tonkeeper/desktop")


# ------------------------------------------------------------------ hashing

def format_hash_v2(salt_hex, iv_hex, ct32):
    return "$tonkeeper2$%s$%s$%s" % (salt_hex, iv_hex, ct32.hex())


def format_hash_v1(iv_hex, ct32):
    return "$tonkeeper1$%s$%s" % (iv_hex, ct32.hex())


def derive_key_v2(password, salt):
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", password, salt, 600000, 32)


def derive_key_v1(password):
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.sha256(password).digest()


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
    if not isinstance(text, str):
        return None
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    for _ in range(2):  # unwrap a JSON-encoded JSON string
        if isinstance(obj, str):
            try:
                obj = json.loads(obj)
            except ValueError:
                return None
    return obj


def parse_encrypted_secret(s):
    """auth.encryptedSecret -> ("v2", salt_hex, iv_hex, blob_bytes) or
    ("v1", None, iv_hex, blob_bytes) or None."""
    if not isinstance(s, str):
        return None
    if s.startswith("v2:"):
        f = s.split(":")
        if len(f) != 5:
            return None
        _, salt_hex, iters, iv_hex, ct_b64 = f
        if iters != V2_ITERATIONS:
            return None
        if len(salt_hex) != 32 or len(iv_hex) != 24:
            return None
        try:
            bytes.fromhex(salt_hex)
            bytes.fromhex(iv_hex)
            blob = base64.b64decode(ct_b64, validate=True)
        except ValueError:
            return None
        if len(blob) < 32:
            return None
        return ("v2", salt_hex.lower(), iv_hex.lower(), blob)
    # v1: <ivHex24><base64(ct||tag)> glued together
    if len(s) < 24 + 28:
        return None
    iv_hex = s[:24]
    try:
        bytes.fromhex(iv_hex)
        blob = base64.b64decode(s[24:], validate=True)
    except ValueError:
        return None
    if len(blob) < 32:
        return None
    return ("v1", None, iv_hex.lower(), blob)


def parse_accounts_record(value):
    """`accounts` record (JSON array) -> list of parsed encryptedSecret
    blobs from password-protected accounts."""
    obj = _json_layers(value)
    if not isinstance(obj, list):
        return []
    out = []
    for item in obj:
        if not isinstance(item, dict):
            continue
        auth = item.get("auth")
        if not isinstance(auth, dict):
            continue
        parsed = parse_encrypted_secret(auth.get("encryptedSecret"))
        if parsed is not None:
            out.append(parsed)
    return out


def parse_keychain_settings(path):
    """Desktop keychain-settings.json -> unsalted sha256 passwordHash
    (64 hex chars), or None."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    h = obj.get("passwordHash")
    if isinstance(h, str) and re.fullmatch(r"[0-9a-fA-F]{64}", h):
        return h.lower()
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


def scan_dir(db_dir, all_records=False):
    """Scan a TON Keeper extension LevelDB directory for the `accounts`
    record. The folder is copied to a temporary directory first so a
    running browser's file locks cannot break the read.

    Every account carries its own encryptedSecret (own salt) under the
    SAME password, and a password change leaves STALE record versions
    in LevelDB. Default emission is ONE line per profile: the first
    account of the NEWEST record version (LevelDB sequence numbers —
    the only true write order); all_records=True emits every account
    of every version."""
    blobs = []  # (seq, account order, ver, salt_hex, iv_hex, blob)
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for seq, key, value in leveldb_payloads_seq(tmp):
            if not isinstance(key, bytes):
                continue
            if key.endswith(b"\x00\x01accounts") or key == b"accounts":
                for order, (ver, salt_hex, iv_hex, blob) in enumerate(
                        parse_accounts_record(value)):
                    blobs.append((seq, order, ver, salt_hex, iv_hex,
                                  blob))
    skipped = 0
    if not all_records and len(blobs) > 1:
        newest = max(b[0] for b in blobs)
        same = sorted((b for b in blobs if b[0] == newest),
                      key=lambda b: b[1])
        skipped = len(blobs) - 1
        blobs = same[:1]
    entries = []
    seen = set()
    for _s, _o, ver, salt_hex, iv_hex, blob in blobs:
        if ver == "v2":
            h = format_hash_v2(salt_hex, iv_hex, blob[:32])
        else:
            h = format_hash_v1(iv_hex, blob[:32])
        if h in seen:
            continue
        seen.add(h)
        entries.append({"hash": h, "mode": MODE,
                        "where": "TON Keeper account (%s)" % ver})
    note = None
    if skipped:
        note = ("kept the first account of the newest record version "
                "(all accounts share one password, older versions can "
                "carry a stale one); %d skipped — rerun with "
                "--all-records to emit them all" % skipped)
    if not entries:
        note = ("%s: no TON Keeper vault records found (the wallet may be "
                "empty or never set up)" % db_dir)
    if failures:
        warn = ("%s: could not copy %s — close the browser and run again"
                % (db_dir, ", ".join(failures)))
        note = "%s; %s" % (note, warn) if note else warn
    return {"hashes": entries, "note": note}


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


def find_stores():
    """-> [{'path', 'where'}] TON Keeper extension LevelDB directories."""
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
                        try:
                            if not entry.is_dir(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        if entry.name == TONKEEPER_EXTENSION_ID \
                                and os.path.basename(path) == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                found.append({
                                    "path": entry.path,
                                    "where": "%s, %s" % (
                                        browser_label_for(path),
                                        os.path.basename(
                                            os.path.dirname(path)))})
                        elif entry.name.lower() not in SKIP_DIRS:
                            stack.append((entry.path, depth + 1))
            except OSError:
                continue
    for profile in _firefox_profiles_with_records():
        if profile not in seen:
            seen.add(profile)
            found.append({"path": profile,
                          "where": "Firefox, %s" % os.path.basename(profile),
                          "firefox": True})
    return sorted(found, key=lambda s: s["path"])


def find_desktop_settings():
    """-> [{'path', 'where'}] desktop-app keychain-settings.json files."""
    found = []
    seen = set()
    system = platform.system()
    home = os.path.expanduser("~")
    if system == "Windows":
        bases = [os.environ.get("APPDATA",
                                os.path.join(home, "AppData", "Roaming"))]
    elif system == "Darwin":
        bases = [os.path.join(home, "Library", "Application Support")]
    else:
        bases = [os.path.join(home, ".config")]
    for base in bases:
        for dirname in DESKTOP_APP_DIRNAMES:
            path = os.path.join(base, dirname, "keychain-settings.json")
            if path not in seen and os.path.isfile(path):
                seen.add(path)
                found.append({"path": path, "where": "TON Keeper desktop"})
    return sorted(found, key=lambda s: s["path"])


def scan_desktop(targets):
    """Read desktop keychain-settings.json files -> mode-1400 entries."""
    entries = []
    notes = []
    for t in targets:
        h = parse_keychain_settings(t["path"])
        if h is None:
            notes.append("%s: no passwordHash found" % t["path"])
            continue
        entries.append({"hash": h, "mode": MODE_DESKTOP,
                        "path": t["path"],
                        "where": "desktop unlock password (unsalted sha256)"})
    note = "; ".join(notes) if notes else None
    return {"hashes": entries, "note": note}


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


def writebatch_items_seq(record):
    """All (seq, key, value) triples stored by a WriteBatch log record:
    seq = batch base sequence + entry index (deletions count too) — the
    true global write order within one LevelDB."""
    if len(record) < 12:
        return
    base = int.from_bytes(record[0:8], "little")
    pos = 12
    i = 0
    try:
        while pos < len(record):
            rtype = record[pos]
            pos += 1
            klen, pos = _varint(record, pos)
            key = bytes(record[pos:pos + klen])
            pos += klen
            if rtype == 1:
                vlen, pos = _varint(record, pos)
                yield base + i, key, bytes(record[pos:pos + vlen])
                pos += vlen
            elif rtype != 0:
                break
            i += 1
    except (ValueError, IndexError):
        return


def leveldb_payloads_seq(db_dir):
    """Every (seq, user_key, value) triple readable from a LevelDB
    directory. The sequence number is the ONLY trustworthy "newest
    record" signal: file-type ordering (.ldb vs .log) is not
    chronological."""
    try:
        names = os.listdir(db_dir)
    except OSError:
        return
    for name in sorted(names):
        low = name.lower()
        if low.endswith((".ldb", ".sst")):
            for block in sstable_payloads(os.path.join(db_dir, name)):
                for ikey, value in _entry_items(block):
                    if len(ikey) < 8:
                        yield 0, None, value
                        continue
                    tag = int.from_bytes(ikey[-8:], "little")
                    yield tag >> 8, ikey[:-8], value
    for name in sorted(names):
        if name.lower().endswith(".log"):
            for record in log_record_payloads(os.path.join(db_dir, name)):
                for seq, key, value in writebatch_items_seq(record):
                    yield seq, key, value


# ---------------------------------------------------------------- firefox idb
# Canonical Firefox chrome.storage.local reader (validated against a live
# Firefox 145 profile): Firefox stores chrome.storage.local as an IndexedDB
# database (SQLite) per extension:
#   <profile>/storage/default/moz-extension+++<internal-uuid>/idb/<db>.sqlite
# object_data rows: key = 0x30 marker + (each byte of the key name +1),
# data = structured-clone blob with the value (JSON) in plaintext after a
# ~30-byte header. The store is named "store" (ExtensionStorageIDB backend).

FF_WANTED_KEYS = {"accounts"}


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


def _firefox_entries(key, obj, profile):
    """One Firefox chrome.storage record -> hash entries (per account)."""
    if obj is None or key != "accounts":
        return []
    out = []
    for ver, salt_hex, iv_hex, blob in parse_accounts_record(
            obj if isinstance(obj, str) else json.dumps(obj)):
        if ver == "v2":
            h = format_hash_v2(salt_hex, iv_hex, blob[:32])
        else:
            h = format_hash_v1(iv_hex, blob[:32])
        out.append({"hash": h, "mode": MODE,
                    "where": "Firefox, %s, TON Keeper account (%s)"
                             % (os.path.basename(profile), ver)})
    return out


def scan_firefox(profile, all_records=False):
    """Firefox profile -> entries from its extension IndexedDB storage.
    Firefox sqlite keeps only the current record version, but one
    record can hold several accounts — default emission is one line
    per profile (first account)."""
    entries = []
    seen = set()
    matched = False
    for p, key, data in firefox_storage_records(FF_WANTED_KEYS):
        if p != profile:
            continue
        matched = True
        for e in _firefox_entries(key, extract_json_value(data), profile):
            if e["hash"] in seen:
                continue
            seen.add(e["hash"])
            entries.append(e)
    note = None
    if not all_records and len(entries) > 1:
        note = ("kept the first account (all accounts share one "
                "password); %d skipped — rerun with --all-records to "
                "emit them all" % (len(entries) - 1))
        entries = entries[:1]
    if matched and not entries:
        note = ("%s: TON Keeper records found but no password-protected "
                "account (accounts may be watch-only or hardware)" % profile)
    return {"hashes": entries, "note": note}


def _firefox_profiles_with_records():
    """Firefox profiles that hold any of our chrome.storage records."""
    profiles = []
    seen = set()
    for profile, _key, _data in firefox_storage_records(FF_WANTED_KEYS):
        if profile not in seen:
            seen.add(profile)
            profiles.append(profile)
    return profiles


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
            title="Select the TON Keeper extension storage folder")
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

# Pure-python AES-256-GCM (stdlib only) — used ONLY by --self-test to
# verify the full crypto chain against the GPU-verified fixtures below.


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
    """AES-256-GCM open: data = ciphertext || 16-byte tag, 96-bit iv.
    The tag is verified FIRST; -> plaintext, or None on tag failure."""
    ct, tag = data[:-16], data[-16:]
    rk = _aes256_key_expand(key)
    h = _aes_encrypt_block(rk, bytes(16))
    if len(iv) == 12:
        j0 = iv + b"\x00\x00\x00\x01"
    else:  # J0 = GHASH_H(pad16(iv) || 0^64 || [len(iv)]64)
        j0 = _ghash(h, _pad16(iv) + bytes(8) + (len(iv) * 8).to_bytes(8, "big"))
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
    out = bytearray()
    pos_block = 0
    for i, (key, value) in enumerate(entries):
        batch = (i.to_bytes(8, "little") + (1).to_bytes(4, "little")
                 + b"\x01" + _varint_bytes(len(key)) + key
                 + _varint_bytes(len(value)) + value)
        if pos_block + 7 + len(batch) > LOG_BLOCK_SIZE:
            out += b"\x00" * (LOG_BLOCK_SIZE - pos_block)
            pos_block = 0
        out += b"\x00\x00\x00\x00" + len(batch).to_bytes(2, "little") + b"\x01" + batch
        pos_block += 7 + len(batch)
    with open(path, "wb") as f:
        f.write(bytes(out))


def _key(name):
    return b"_" + TONKEEPER_EXTENSION_ID.encode() + b"\x00\x01" + name


# Synthetic Firefox IndexedDB fixture (self-test only): the 40-byte
# structured-clone header from a live Firefox profile sample + the record
# JSON + the terminator trailer.
_FF_IDB_HEADER = bytes.fromhex(
    "f021040300010104f1ff0106540800ff"
    "ff050000800400ffff7661756c740000"
    "00b9100910f4c710")
_FF_IDB_TAIL = b"\x00" * 8 + b"\x13\x00\xff\xff"


def _write_ff_idb_fixture(db_path, keyname, record_obj):
    """A synthetic Firefox chrome.storage.local IndexedDB database with a
    single record (self-test only)."""
    con = sqlite3.connect(db_path)
    try:
        con.execute("CREATE TABLE object_store (id INTEGER PRIMARY KEY, "
                    "name TEXT)")
        con.execute("CREATE TABLE object_data (key BLOB PRIMARY KEY, "
                    "data BLOB)")
        con.execute("INSERT INTO object_store (id, name) VALUES (1, 'store')")
        key = b"0" + bytes((b + 1) & 0xff for b in keyname.encode("utf-8"))
        blob = (_FF_IDB_HEADER + json.dumps(record_obj).encode("utf-8")
                + _FF_IDB_TAIL)
        con.execute("INSERT INTO object_data (key, data) VALUES (?, ?)",
                    (key, blob))
        con.commit()
    finally:
        con.close()


# ---------------------------------------------------------------- fixtures

# GPU-verified fixtures (mode 90034, password "tonkeeper-test-1"); the blobs
# were produced by the wallet's own JS crypto (interop-verified).
ST_PASSWORD = "tonkeeper-test-1"
ST_MNEMONIC = ("result spike glow arena inherit swarm sheriff day wheel "
               "spider juice copper honey mirror lady crime soul banana "
               "fiber enemy gentle crush taxi sail")

# v2 (current): "v2:<saltHex>:600000:<ivHex>:<base64(ct || tag)>"
ST_V2_SECRET = (
    "v2:bcb67c31071b6e7f3c39f541ec8fbbe6:600000:9b0897f8241da3affc1610cb:"
    "yCtc3TtpTPbr2PO5zLhAroXyEVqbwJp+o9g76RRHQjuVoKEQYwwrWO94TbdWP1km6xU3"
    "WQmEcsUZRZoxs8nx+FL9eZgH5c/DY05V85gi66TnN1qk3a/A/RlFJxfS638LldVURtZw"
    "YcVjf5j1vEkyrasXJG9fkrn3PdiB2VW3IGEs0UcGXR6q0roq4Gt+SqCJszRYos7OzG"
    "R8t3OeWQOa9q12")
ST_LINE_V2 = ("$tonkeeper2$bcb67c31071b6e7f3c39f541ec8fbbe6$"
              "9b0897f8241da3affc1610cb$"
              "c82b5cdd3b694cf6ebd8f3b9ccb840ae85f2115a9bc09a7ea3d83be91447423b")

# v1 (legacy): "<ivHex24><base64(ct || tag)>" glued together
ST_V1_SECRET = (
    "df0f1b3494c9ca133c27f909/WPeJXFwDlViiXiBWmK6aCZ8sjaudOh0HsUWtULXjUe7"
    "XnPeqHZk1OOSBXKh9YNcuW8Lrx1sN9AXea4r9tS1KeVshaqnR71ARg9+D1AN9aKeInxa"
    "0SoWHPp7Th6lbp1glTfcd7mGWfqcNtbjPftQiq/L6QWypYDXG0d95HsC/BJoSJtpnMvI"
    "1Lg8mT7Ryup0KXBm02RmJMB2QrfZL7hw4PQp")
ST_LINE_V1 = ("$tonkeeper1$df0f1b3494c9ca133c27f909$"
              "fd63de2571700e55628978815a62ba68267cb236ae74e8741ec516b542d78d47")


def self_test():
    # --- pure-python AES sanity: FIPS-197 AES-256 vector
    assert _AES_SBOX[0] == 0x63 and _AES_SBOX[1] == 0x7C
    assert _AES_SBOX[255] == 0x16
    rk = _aes256_key_expand(bytes(range(32)))
    assert _aes_encrypt_block(rk, bytes.fromhex("00112233445566778899aabbccddeeff")) \
        == bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")

    # --- 1. encryptedSecret parsing (both eras)
    ver, salt_hex, iv_hex, blob2 = parse_encrypted_secret(ST_V2_SECRET)
    assert ver == "v2"
    assert salt_hex == "bcb67c31071b6e7f3c39f541ec8fbbe6"
    assert iv_hex == "9b0897f8241da3affc1610cb"
    ver1, salt1, iv1, blob1 = parse_encrypted_secret(ST_V1_SECRET)
    assert ver1 == "v1" and salt1 is None
    assert iv1 == "df0f1b3494c9ca133c27f909"

    # rejections: wrong iteration count, wrong field count, bad hex/base64,
    # truncated values, non-strings
    assert parse_encrypted_secret(
        ST_V2_SECRET.replace(":600000:", ":500000:")) is None
    assert parse_encrypted_secret("v2:bcb6:600000:9b08:eWV5") is None
    assert parse_encrypted_secret(
        "v2:zzb67c31071b6e7f3c39f541ec8fbbe6:600000:9b0897f8241da3affc1610cb:"
        "eWV5") is None
    assert parse_encrypted_secret("df0f1b3494c9ca133c27f909eWV5") is None
    assert parse_encrypted_secret("short") is None
    assert parse_encrypted_secret(None) is None
    assert parse_encrypted_secret(12345) is None

    # --- 2. full crypto chains (both GPU-verified fixtures)
    pt2 = _gcm_open(derive_key_v2(ST_PASSWORD, bytes.fromhex(salt_hex)),
                    bytes.fromhex(iv_hex), blob2)
    assert pt2 is not None and pt2 == ST_MNEMONIC.encode(), pt2
    pt1 = _gcm_open(derive_key_v1(ST_PASSWORD), bytes.fromhex(iv1), blob1)
    assert pt1 is not None and pt1 == ST_MNEMONIC.encode(), pt1
    # wrong passwords fail the GCM tag in both eras
    assert _gcm_open(derive_key_v2("wrong-password",
                                   bytes.fromhex(salt_hex)),
                     bytes.fromhex(iv_hex), blob2) is None
    assert _gcm_open(derive_key_v1("wrong-password"),
                     bytes.fromhex(iv1), blob1) is None

    # --- 3. hash lines from the fixture blobs match the GPU-cracked lines
    assert format_hash_v2(salt_hex, iv_hex, blob2[:32]) == ST_LINE_V2
    assert format_hash_v1(iv1, blob1[:32]) == ST_LINE_V1

    # --- grammar: $tonkeeper2$salt32$iv24$ct64 / $tonkeeper1$iv24$ct64
    p2 = ST_LINE_V2.split("$")
    assert p2[0] == "" and p2[1] == "tonkeeper2" and len(p2) == 5, p2
    assert len(p2[2]) == 32 and len(p2[3]) == 24 and len(p2[4]) == 64
    bytes.fromhex(p2[2]); bytes.fromhex(p2[3]); bytes.fromhex(p2[4])
    p1 = ST_LINE_V1.split("$")
    assert p1[0] == "" and p1[1] == "tonkeeper1" and len(p1) == 4, p1
    assert len(p1[2]) == 24 and len(p1[3]) == 64
    bytes.fromhex(p1[2]); bytes.fromhex(p1[3])

    # --- 4. accounts record parsing: JSON array -> per-account blobs
    accounts = [{"name": "A", "auth": {"encryptedSecret": ST_V2_SECRET}},
                {"name": "B", "auth": {"encryptedSecret": ST_V1_SECRET}},
                {"name": "watchonly"},          # no auth at all
                {"auth": {"kind": "ledger"}},   # no encryptedSecret
                "junk"]
    acc_json = json.dumps(accounts)
    for value in (b"\x01" + acc_json.encode(),      # 0x01 type byte + JSON
                  acc_json.encode(),                # bare JSON bytes
                  acc_json,                         # str value
                  b"\x01" + json.dumps(acc_json).encode()):  # nested JSON
        parsed = parse_accounts_record(value)
        assert len(parsed) == 2, value
        assert parsed[0][0] == "v2" and parsed[1][0] == "v1"
    assert parse_accounts_record(b"\x01not json") == []
    assert parse_accounts_record(b'\x01{"accounts": []}') == []
    assert parse_accounts_record(None) == []

    # --- 5. end-to-end through a synthetic LevelDB .log
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"), [
            (_key(b"accounts"), b"\x01" + acc_json.encode()),
            (_key(b"other"), b'\x01{"foo": 1}'),
        ])
        res = scan_dir(td)
        res_all = scan_dir(td, all_records=True)
    # default: ONE line per profile — the first account of the newest
    # record version (account A is the v2 one)
    assert [e["hash"] for e in res["hashes"]] == [ST_LINE_V2], res
    assert res["note"] and "skipped" in res["note"], res
    hashes = sorted(e["hash"] for e in res_all["hashes"])
    assert hashes == sorted([ST_LINE_V1, ST_LINE_V2]), res_all
    assert all(e["mode"] == MODE for e in res_all["hashes"])

    # bare "accounts" key (no extension-id prefix) is picked up as well
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"),
                   [(b"accounts", b"\x01" + acc_json.encode())])
        res = scan_dir(td)
    assert len(res["hashes"]) == 1, res

    # --- 5c. stale record version: a password change rewrote `accounts`
    #         with a new salt — the newer sequence must win
    stale_secret = (ST_V2_SECRET[:3]
                    + ("0" if ST_V2_SECRET[3] != "0" else "1")
                    + ST_V2_SECRET[4:])  # same length, different salt
    acc_stale = json.dumps([{"name": "A",
                             "auth": {"encryptedSecret": stale_secret}}])
    acc_new = json.dumps([{"name": "A",
                           "auth": {"encryptedSecret": ST_V2_SECRET}}])
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"), [
            (_key(b"accounts"), b"\x01" + acc_stale.encode()),  # seq 0
            (_key(b"accounts"), b"\x01" + acc_new.encode()),    # seq 1
        ])
        res = scan_dir(td)
        res_all = scan_dir(td, all_records=True)
    assert [e["hash"] for e in res["hashes"]] == [ST_LINE_V2], res
    assert len(res_all["hashes"]) == 2, res_all

    # no TON Keeper records at all -> no hash, note
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"),
                   [(b"other-app", b'\x01{"data":{"foo":1}}')])
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"], res

    # --- 5b. Firefox path: synthetic IndexedDB sqlite -> the same
    #         GPU-verified lines
    with tempfile.TemporaryDirectory() as td:
        idb = os.path.join(
            td, "profile", "storage", "default",
            "moz-extension+++00000000-0000-0000-0000-000000000000", "idb")
        os.makedirs(idb)
        _write_ff_idb_fixture(os.path.join(idb, "storage.sqlite"),
                              "accounts", accounts)
        rows = list(_read_idb_dir(idb))
    assert len(rows) == 1 and rows[0][0] == "accounts", rows
    ff_entries = _firefox_entries(rows[0][0], extract_json_value(rows[0][1]),
                                  os.path.join(td, "profile"))
    assert sorted(e["hash"] for e in ff_entries) \
        == sorted([ST_LINE_V1, ST_LINE_V2]), ff_entries
    assert all(e["mode"] == MODE for e in ff_entries)
    assert all(e["where"].startswith("Firefox, ") for e in ff_entries)

    # --- 6. desktop keychain-settings.json -> stock sha256 line
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "keychain-settings.json")
        h64 = hashlib.sha256(b"desktop-test-1").hexdigest()
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"passwordHash": h64.upper()}, f)
        assert parse_keychain_settings(p) == h64
        dres = scan_desktop([{"path": p, "where": "TON Keeper desktop"}])
        assert dres["note"] is None
        assert dres["hashes"] == [{
            "hash": h64, "mode": MODE_DESKTOP, "path": p,
            "where": "desktop unlock password (unsalted sha256)"}]
        # bad content -> no entry, note
        with open(p, "w", encoding="utf-8") as f:
            f.write('{"passwordHash": "zzz"}')
        assert parse_keychain_settings(p) is None
        dres = scan_desktop([{"path": p, "where": "x"}])
        assert dres["hashes"] == [] and dres["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isdir(path):
        if os.path.isdir(os.path.join(path, "storage", "default")):
            return [{"path": path, "where": "Firefox, %s"
                     % os.path.basename(path), "firefox": True}]
        return [{"path": path, "where": "TON Keeper"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $tonkeeper1$/$tonkeeper2$ hashes from the "
                    "TON Keeper browser extension and desktop app. "
                    "Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific extension storage directory "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected installation "
                             "without prompting")
    parser.add_argument("--all-records", action="store_true",
                        help="emit every account of every record "
                             "version instead of one line per profile")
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
            print("error: no TON Keeper storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No TON Keeper installations detected on this machine.")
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
                print("error: no TON Keeper storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No TON Keeper installations detected on this machine.")
                print("If the extension lives in a portable or unusual "
                      "browser, run again and choose Manual — or contact us.")
                return 1
            options = [("All storage found", None)] + \
                      [("%s (%s)" % (s["where"], s["path"]), None)
                       for s in targets]
            choice = arrow_select("Select storage:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    desktop_targets = find_desktop_settings()

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            result = scan_firefox(t["path"],
                                  all_records=args.all_records) \
                if t.get("firefox") \
                else scan_dir(t["path"], all_records=args.all_records)
        for e in result["hashes"]:
            all_hashes.append((t["path"], e["where"], e["hash"], e["mode"]))
        if result["note"]:
            notes.append(result["note"])
    if desktop_targets:
        with Spinner("Scanning desktop app settings") as sp:
            scan_rows += sp.rows
            dres = scan_desktop(desktop_targets)
        for e in dres["hashes"]:
            all_hashes.append((e["path"], e["where"], e["hash"], e["mode"]))
        if dres["note"]:
            notes.append(dres["note"])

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
