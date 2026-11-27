#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Jaxx Liberty extractor — emits $jaxx$v1 hashes (mode 90060, seedless).

Jaxx Liberty (2019-2023, discontinued) encrypts the wallet's BIP-39
entropy hex with PBKDF2-HMAC-SHA256 (5,000 iterations, 12-byte salt) ->
AES-256-GCM (12-byte iv) and stores the record as a localForage value
(IndexedDB database "localforage", store "keyvaluepairs", key
"mnemonic"):

  {"et": b64(ct || 16B tag), "iv": b64(12B), "sb": b64(12B salt)}

GCM is CTR + GHASH, so the first 12 ciphertext bytes are a pure
keystream XOR over the start of the lowercase-hex entropy string (16 of
256 byte values): a wrong password survives at (16/256)^12 = 2^-48, no
tag or full ciphertext ever leaves the machine.

  $jaxx$v1$<sb b64>$<iv b64>$<first 12 ct bytes b64>

Era detection (records that are NOT cracking targets get guidance, not
a hash line):
- era 2a + "hasPassword" true  -> the crackable record (hash line)
- era 2a + "hasPassword" false/absent -> wallet encrypted with Jaxx's
  built-in constant password: a decryption job, contact us
- era 2b (Forge fallback; hex keys iv/saltBuffer/encryptedTextBuffer/
  tag) -> rare variant, contact us (no module)
- era 1 (Jaxx classic, pre-2019): bare-base64 "mnemonic" value in old
  localStorage -> hardcoded public key: a decryption job, contact us

Sources scanned: the desktop app IndexedDB LevelDB
(com.liberty.jaxx/IndexedDB/file__0.indexeddb.leveldb), the Chromium
extension IndexedDB LevelDB (chrome-extension_<id>_0.indexeddb.leveldb),
a mobile storage-backup.json, and Jaxx classic localStorage (guidance
only). Chromium IndexedDB values are V8-framed around the raw JSON
string, so records are recovered by cutting the first "{" to the last
"}" of each value and validating the record shape strictly.
"""

import argparse
import base64
import binascii
import json
import os
import platform
import re
import shutil
import sqlite3
import sys
import tempfile
import threading

MODE_JAXX = 90060
OUTPUT_NAME = "jaxx-hash.txt"

JAXX_EXTENSION_ID = "cjelfplplebdjjenllpjcblmjkfcffne"
JAXX_CLASSIC_EXTENSION_ID = "ancbofgphhmhcchnaognahmjfajaecmo"
DESKTOP_APP_DIR = "com.liberty.jaxx"
CLASSIC_APP_DIR = "jaxx"
BACKUP_NAME = "storage-backup.json"
IDB_SUFFIX = ".indexeddb.leveldb"
IDB_DIR_NAME = "IndexedDB"
LS_DIR_NAME = "Local Storage"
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

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

NOTE_NO_PASSWORD = (
    "this installation never had a security password — Jaxx Liberty "
    "encrypts password-less wallets with a built-in constant, so "
    "recovery is a DECRYPTION job, not password cracking. Contact us — "
    "we will decrypt it directly")
NOTE_NO_FLAG = (
    "no security-password marker found in this storage — if you never "
    "set a security password, this is a decryption job (built-in "
    "constant) and we can decrypt it directly; if you DID set one, "
    "contact us and mention this message")
NOTE_FORGE = (
    "rare fallback-encryption (Forge provider) record — this variant is "
    "not crackable with the standard module. Contact us — we handle it "
    "manually")
NOTE_CLASSIC = (
    "Jaxx classic (pre-2019) record — it is encrypted with a publicly "
    "known key, so recovery is a DECRYPTION job, not password cracking. "
    "Contact us — we will decrypt it directly")


# ------------------------------------------------------------------ hashing

def _b64decode(text):
    """Strict base64 -> bytes (padding tolerated), or None."""
    if not isinstance(text, str):
        return None
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def format_hash(sb_b64, iv_b64, et):
    """$jaxx$v1$<sb b64>$<iv b64>$<first 12 ct bytes b64>. et = ct||tag;
    only the first 12 ct bytes are emitted — never the tag, never the
    full ciphertext."""
    ct12 = base64.b64encode(et[:12]).decode("ascii")
    return "$jaxx$v1$%s$%s$%s" % (sb_b64, iv_b64, ct12)


# ---------------------------------------------------------------- extraction

def _record_from_value(value):
    """One storage value -> the record dict or None. Tolerates Chromium
    IndexedDB V8 framing and JSON-string-in-JSON by cutting the first
    '{' to the last '}' (the record fields are base64/hex, brace-free)."""
    if isinstance(value, str):
        value = value.encode("utf-8", "replace")
    if not isinstance(value, (bytes, bytearray)):
        return None
    raw = bytes(value)
    texts = []
    v = raw[1:] if raw[:1] == b"\x01" else raw
    try:
        texts.append(v.decode("utf-8", "strict"))
    except UnicodeDecodeError:
        # V8 framing bytes (0xff ...) are not UTF-8; the JSON record
        # itself is ASCII, so a lossy decode still recovers it
        texts.append(v.decode("utf-8", "replace"))
    if raw[:1] == b"\x00":
        try:
            texts.append(raw[1:].decode("utf-16-le", "strict"))
        except (UnicodeDecodeError, ValueError):
            pass
    for text in texts:
        text = text.strip().strip("\x00").strip()
        if text.startswith('"'):
            try:
                inner = json.loads(text)
            except ValueError:
                inner = None
            if isinstance(inner, str):
                text = inner
        i, j = text.find("{"), text.rfind("}")
        if i < 0 or j <= i:
            continue
        try:
            obj = json.loads(text[i:j + 1])
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def classify_record(obj):
    """Record dict -> ("2a", hash_line) | ("2b", None) | None.
    Era 2a: keys {et, iv, sb} base64, sb 12B, iv 12B, et >= 12 ct + 16
    tag bytes. Era 2b: keys {iv, saltBuffer, encryptedTextBuffer, tag}
    hex (Forge fallback)."""
    if not isinstance(obj, dict):
        return None
    if all(k in obj for k in ("et", "iv", "sb")):
        sb = _b64decode(obj.get("sb"))
        iv = _b64decode(obj.get("iv"))
        et = _b64decode(obj.get("et"))
        if sb is None or iv is None or et is None:
            return None
        if len(sb) != 12 or len(iv) != 12 or not (28 <= len(et) <= 4096):
            return None
        return ("2a", format_hash(obj["sb"], obj["iv"], et))
    if all(k in obj for k in
           ("iv", "saltBuffer", "encryptedTextBuffer", "tag")):
        if all(isinstance(obj[k], str) and HEX_RE.match(obj[k])
               for k in ("iv", "saltBuffer", "encryptedTextBuffer", "tag")):
            return ("2b", None)
    return None


def _looks_era1(value):
    """Jaxx classic record: a bare base64 string (AES-128-CBC ct under a
    hardcoded key), no JSON — value of the localStorage key "mnemonic"."""
    if isinstance(value, str):
        value = value.encode("utf-8", "replace")
    if not isinstance(value, (bytes, bytearray)):
        return False
    raw = bytes(value)
    cands = [raw]
    if raw[:1] in (b"\x00", b"\x01"):
        cands.append(raw[1:])
    for cand in cands:
        for enc in ("utf-8", "utf-16-le"):
            try:
                text = cand.decode(enc, "strict")
            except (UnicodeDecodeError, ValueError):
                continue
            text = text.strip().strip("\x00").strip()
            if text.startswith('"') and text.endswith('"'):
                text = text[1:-1]
            if not (32 <= len(text) <= 2048) or "{" in text:
                continue
            if not B64_RE.match(text):
                continue
            try:
                blob = base64.b64decode(text + "=" * (-len(text) % 4),
                                        validate=True)
            except (binascii.Error, ValueError):
                continue
            if 16 <= len(blob) <= 1024:
                return True
    return False


def _decode_bool(value):
    """A hasPassword value: V8-serialized boolean (..T/..F), JSON
    true/false, or a JSON string. -> True | False | None."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().strip('"').lower()
        if low == "true":
            return True
        if low == "false":
            return False
        return None
    if not isinstance(value, (bytes, bytearray)):
        return None
    v = bytes(value).rstrip(b"\x00")
    if len(v) > 16:
        return None
    if b"true" in v or v.endswith(b"T"):
        return True
    if b"false" in v or v.endswith(b"F"):
        return False
    return None


def _decide(newest, has_password, where, label=None):
    """(kind, line) of the newest record + the hasPassword flag ->
    {"hashes", "note"}. Only era-2a records with a user-set password are
    crackable; everything else is guidance for a manual job."""
    if newest is None:
        return {"hashes": [],
                "note": "%s: no Jaxx Liberty wallet record found (the "
                        "wallet may be empty or never set up)" % where}
    kind, line = newest
    if kind == "2a":
        if has_password is True:
            where_label = ("%s, mnemonic record" % label) if label \
                else "mnemonic record"
            return {"hashes": [{"hash": line, "mode": MODE_JAXX,
                                "where": where_label}],
                    "note": None}
        note = NOTE_NO_PASSWORD if has_password is False else NOTE_NO_FLAG
        return {"hashes": [], "note": "%s: %s" % (where, note)}
    if kind == "2b":
        return {"hashes": [], "note": "%s: %s" % (where, NOTE_FORGE)}
    return {"hashes": [], "note": "%s: %s" % (where, NOTE_CLASSIC)}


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


def scan_dir(db_dir, label=None):
    """Scan a Jaxx Liberty IndexedDB LevelDB directory (or a classic
    localStorage leveldb) for the mnemonic record. The folder is copied
    to a temporary directory first so a running app's locks cannot break
    the read.

    LevelDB keeps history: password changes rewrite the "mnemonic" key,
    leaving older records behind. Later writes win (.ldb ascending, then
    .log), so only the NEWEST record is considered — one answer per
    installation."""
    newest = None       # (kind, line) of the last valid record seen
    saw_era1 = False
    has_password = None
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for key, value in leveldb_payloads(tmp):
            if isinstance(key, bytes) and b"hasPassword" in key:
                decoded = _decode_bool(value)
                if decoded is not None:
                    has_password = decoded
                continue
            obj = _record_from_value(value)
            if obj is not None:
                kind = classify_record(obj)
                if kind is not None:
                    newest = kind
                    continue
            if isinstance(key, bytes) and b"mnemonic" in key \
                    and _looks_era1(value):
                saw_era1 = True
    if newest is None and saw_era1:
        newest = ("era1", None)
    result = _decide(newest, has_password, db_dir, label)
    if failures:
        warn = ("%s: could not copy %s — close the wallet/browser and "
                "run again" % (db_dir, ", ".join(failures)))
        result["note"] = ("%s; %s" % (result["note"], warn)
                          if result["note"] else warn)
    return result


def scan_backup_json(path, label=None):
    """Scan a mobile storage-backup.json ({mnemonic: <record string>,
    installDate, hasPassword}). The file is only read."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {"hashes": [], "note": "%s: not a readable JSON file" % path}
    if not isinstance(data, dict) or "mnemonic" not in data:
        return {"hashes": [],
                "note": "%s: not a Jaxx Liberty storage-backup.json "
                        "(no \"mnemonic\" field)" % path}
    where = "%s (mobile backup)" % path
    has_password = _decode_bool(data.get("hasPassword"))
    rec = data.get("mnemonic")
    newest = None
    if isinstance(rec, dict):
        newest = classify_record(rec)
    elif isinstance(rec, str):
        obj = _record_from_value(rec)
        if obj is not None:
            newest = classify_record(obj)
        elif _looks_era1(rec):
            newest = ("era1", None)
    return _decide(newest, has_password, where, label)


def scan_classic_sqlite(path):
    """Scan a Jaxx classic localStorage sqlite (file__0.localstorage or
    chrome-extension_<classic-id>_0.localstorage) for the era-1 record.
    Guidance only — era 1 is a decryption job."""
    with tempfile.TemporaryDirectory() as tmp:
        dst = os.path.join(tmp, os.path.basename(path))
        try:
            shutil.copy2(path, dst)
        except OSError:
            return {"hashes": [],
                    "note": "%s: could not copy the file — close the "
                            "wallet/browser and run again" % path}
        for suffix in ("-wal", "-shm"):
            try:
                shutil.copy2(path + suffix, dst + suffix)
            except OSError:
                pass
        try:
            con = sqlite3.connect("file:%s?mode=ro" % dst.replace("\\", "/"),
                                  uri=True)
        except sqlite3.Error:
            return {"hashes": [], "note": "%s: not a readable sqlite "
                                          "database" % path}
        saw = False
        try:
            for key, value in con.execute("SELECT key, value FROM ItemTable"):
                kb = key if isinstance(key, bytes) else str(key).encode(
                    "utf-8", "replace")
                if b"mnemonic" not in kb:
                    continue
                if _looks_era1(value) or _record_from_value(value) is not None:
                    saw = True
        except sqlite3.Error:
            pass
        finally:
            con.close()
    if saw:
        return {"hashes": [], "note": "%s: %s" % (path, NOTE_CLASSIC)}
    return {"hashes": [],
            "note": "%s: no Jaxx classic wallet record found (the wallet "
                    "may be empty or never set up)" % path}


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


def browser_label_for(idb_path):
    parts = path_parts(idb_path)
    lowered = [p.lower() for p in parts]
    for p in lowered:
        if p in BROWSER_LABELS:
            return BROWSER_LABELS[p]
    if "user data" in lowered:
        i = lowered.index("user data")
        if i > 0:
            return parts[i - 1]
    return parts[-3] if len(parts) >= 3 else idb_path


def find_stores():
    """-> [{'kind', 'path', 'where'}] Jaxx storage on this machine:
    Liberty desktop-app and extension IndexedDB dirs, plus classic
    localStorage (guidance only)."""
    found = []
    seen = set()
    want_ext = "chrome-extension_%s_0%s" % (JAXX_EXTENSION_ID, IDB_SUFFIX)
    classic_ls = {
        "chrome-extension_%s_0.localstorage" % JAXX_CLASSIC_EXTENSION_ID,
        "chrome-extension_%s_0.localstorage-leveldb"
        % JAXX_CLASSIC_EXTENSION_ID,
    }
    classic_desktop = {"file__0.localstorage",
                       "file__0.localstorage-leveldb"}

    def add(kind, path, where):
        if path not in seen:
            seen.add(path)
            found.append({"kind": kind, "path": path, "where": where})

    for root in scan_roots():
        stack = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            if depth >= MAX_DEPTH:
                continue
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        base = os.path.basename(path)
                        parent = os.path.basename(os.path.dirname(path))
                        if base == IDB_DIR_NAME:
                            if entry.name == "file__0" + IDB_SUFFIX \
                                    and parent == DESKTOP_APP_DIR:
                                add("leveldb", entry.path,
                                    "Jaxx Liberty desktop app")
                                continue
                            if entry.name == want_ext:
                                add("leveldb", entry.path,
                                    "%s, %s" % (
                                        browser_label_for(entry.path),
                                        parent))
                                continue
                        elif base == LS_DIR_NAME:
                            if entry.name in classic_ls:
                                kind = "leveldb" if entry.name.endswith(
                                    "-leveldb") else "classic-sqlite"
                                add(kind, entry.path,
                                    "Jaxx classic extension (%s)"
                                    % browser_label_for(entry.path))
                                continue
                            if entry.name in classic_desktop \
                                    and parent.lower() == CLASSIC_APP_DIR:
                                kind = "leveldb" if entry.name.endswith(
                                    "-leveldb") else "classic-sqlite"
                                add(kind, entry.path,
                                    "Jaxx classic desktop app")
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
    return sorted(found, key=lambda s: s["path"])


def targets_from_path(path):
    """--dir / Manual: accept an IndexedDB LevelDB dir, the desktop app
    data dir, a storage-backup.json file (or a folder holding one), or a
    classic localStorage file/dir."""
    if os.path.isfile(path):
        low = os.path.basename(path).lower()
        if low.endswith(".json"):
            return [{"kind": "backup", "path": path, "where": BACKUP_NAME}]
        if low.endswith(".localstorage"):
            return [{"kind": "classic-sqlite", "path": path,
                     "where": "Jaxx classic localStorage"}]
        return None
    if not os.path.isdir(path):
        return None
    try:
        names = {e.name for e in os.scandir(path)}
    except OSError:
        return None
    if BACKUP_NAME in names:
        return [{"kind": "backup", "path": os.path.join(path, BACKUP_NAME),
                 "where": BACKUP_NAME}]
    app_idb = os.path.join(path, IDB_DIR_NAME, "file__0" + IDB_SUFFIX)
    if os.path.isdir(app_idb):
        return [{"kind": "leveldb", "path": app_idb,
                 "where": "Jaxx Liberty desktop app"}]
    if "file__0.localstorage" in names:
        return [{"kind": "classic-sqlite",
                 "path": os.path.join(path, "file__0.localstorage"),
                 "where": "Jaxx classic desktop app"}]
    if any(n.lower().endswith((".log", ".ldb", ".sst")) for n in names):
        return [{"kind": "leveldb", "path": path, "where": "Jaxx Liberty"}]
    return None


def scan_target(target):
    kind = target["kind"]
    if kind == "backup":
        return scan_backup_json(target["path"], target.get("where"))
    if kind == "classic-sqlite":
        return scan_classic_sqlite(target["path"])
    return scan_dir(target["path"], target.get("where"))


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
            title="Select the Jaxx Liberty storage folder")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the Jaxx Liberty storage folder path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# Producer vectors (_research/jaxx/producer/vectors.json, ALL PASS; the
# first three are user-password era-2a records, the fourth was encrypted
# with Jaxx's built-in no-password constant and the fifth is the rare
# Forge fallback).
ST_V1_RECORD = '{"et":"nwCd3Pzgomw4cPBuxR4fls+tlx53DeVU82ILitPbgUlckvPj0IsJM6oteHgSwnWi","iv":"UUjGJW4067qZ4rJW","sb":"tPSJV6vyFMYJIBOr"}'
ST_V1_LINE = "$jaxx$v1$tPSJV6vyFMYJIBOr$UUjGJW4067qZ4rJW$nwCd3Pzgomw4cPBu"
ST_V2_RECORD = '{"et":"BqI1olet20XHWLyXOkDQqEim2KU/MG4nlklTn9i3qKWwa1GJjSZ2t0yUVcMtKwhUMCGrQ1wfNzI433FVqKtAhVWOU8kUKLYyNmRJwrlrTnY=","iv":"79PfeEpgvO61zD9d","sb":"VAaWTC69VQN0GFqO"}'
ST_V2_LINE = "$jaxx$v1$VAaWTC69VQN0GFqO$79PfeEpgvO61zD9d$BqI1olet20XHWLyX"
ST_V3_RECORD = '{"et":"v6o+PjFCGUOoKYm5+j0VhcJk7STZ82hJrjJGs9fJdV0tfkL13p0fXN3RAXapndba","iv":"HMVQ+Z1SKwrsof3V","sb":"WQ6LWzIo/N7AzXAA"}'
ST_V3_LINE = "$jaxx$v1$WQ6LWzIo/N7AzXAA$HMVQ+Z1SKwrsof3V$v6o+PjFCGUOoKYm5"
ST_NOPW_RECORD = '{"et":"q2of9TGA8odjGooswbZGrsIYyRYN2066d0vBph9Sro1UoChcQxwR0b9RawvAtuEn","iv":"aZvBMArRI0AWWUr1","sb":"45KLeErJUySN8Lwo"}'
ST_NOPW_LINE = "$jaxx$v1$45KLeErJUySN8Lwo$aZvBMArRI0AWWUr1$q2of9TGA8odjGoos"
ST_V5_2B_RECORD = '{"iv":"2049e55954c31402b26d7f2d03a160c5","saltBuffer":"cd0032a9b78d1658837c231f34fb393131465a9962e094b2af71f07c78d87d47276d0a6ed21a2588f80017a8fa6287882fafe7712017b3163b568c33909af87459ad2ae71ff77750b1c5c127d21f300e9d35ea12ae915b77669c66e6577970359736a210ac0cad9a04ce87e29f9d32c45c9838485cfee37d6d43703a0d4bb6fa","encryptedTextBuffer":"03d3063300d1039a6758b87e1f572292efbb1c586f08d2774ce74060e320b4f1","tag":"a2af463b7dcfec0668e0db45fd483c92"}'

# Chromium IndexedDB-style keys: the ASCII key name survives the encoding
K_MNEMONIC = b"\x01\x01\x01\x02\x08mnemonic"
K_HASPW = b"\x01\x01\x01\x02\x0chasPassword"
V8_TRUE = b"\xff\x0fT"
V8_FALSE = b"\xff\x0fF"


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


def _v8_string(text):
    """A V8-serialized one-byte string (as Chromium IndexedDB values)."""
    raw = text.encode("utf-8")
    return b"\xff\x0f\x22" + _varint_bytes(len(raw)) + raw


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


def _classify_line(record_json):
    return classify_record(_record_from_value(record_json.encode()))


def self_test():
    # --- line assembly is byte-exact against the producer vectors
    assert _classify_line(ST_V1_RECORD) == ("2a", ST_V1_LINE)
    assert _classify_line(ST_V2_RECORD) == ("2a", ST_V2_LINE)
    assert _classify_line(ST_V3_RECORD) == ("2a", ST_V3_LINE)
    assert _classify_line(ST_NOPW_RECORD) == ("2a", ST_NOPW_LINE)

    # --- only the first 12 ct bytes are emitted: never the tag, never
    # the full et (the line's last field is 16 b64 chars = 12 bytes)
    et = _b64decode(json.loads(ST_V1_RECORD)["et"])
    assert len(et) == 48 and len(et[:12]) == 12
    assert ST_V1_LINE.rsplit("$", 1)[1] == \
        base64.b64encode(et[:12]).decode()
    assert base64.b64encode(et).decode() not in ST_V1_LINE

    # --- era 2b (Forge fallback) is recognized and NOT emitted
    assert _classify_line(ST_V5_2B_RECORD) == ("2b", None)

    # --- junk records never parse
    assert _classify_line('{"et":"!!!","iv":"UUjGJW4067qZ4rJW","sb":"tPSJV6vyFMYJIBOr"}') is None
    assert _classify_line('{"et":"nwCd3Pzgomw4cPBu","iv":"UUjGJW4067qZ4rJW"}') is None
    assert _classify_line('{"foo":"bar"}') is None
    assert _classify_line('plain text, not json') is None
    short_et = base64.b64encode(b"x" * 20).decode()  # < 12 ct + 16 tag
    assert _classify_line(json.dumps(
        {"et": short_et, "iv": "UUjGJW4067qZ4rJW",
         "sb": "tPSJV6vyFMYJIBOr"})) is None

    # --- V8-framed and JSON-string-wrapped values parse the same
    assert classify_record(_record_from_value(_v8_string(ST_V1_RECORD))) \
        == ("2a", ST_V1_LINE)
    assert classify_record(
        _record_from_value(json.dumps(ST_V1_RECORD).encode())) \
        == ("2a", ST_V1_LINE)

    # --- boolean decoding (V8 + JSON forms)
    assert _decode_bool(V8_TRUE) is True
    assert _decode_bool(V8_FALSE) is False
    assert _decode_bool(True) is True and _decode_bool("true") is True
    assert _decode_bool(b"\x01" + b"x" * 40) is None

    # --- end-to-end: synthetic IndexedDB LevelDB, password-protected;
    # an OLD record generation is present and only the NEWEST is emitted
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (K_MNEMONIC, _v8_string(ST_V1_RECORD)),   # old generation
            (K_HASPW, V8_TRUE),
            (K_MNEMONIC, _v8_string(ST_V2_RECORD)),   # newest wins
            (b"\x01\x01\x01\x02\x0binstallDate", _v8_string("{}")),
        ])
        res = scan_dir(db)
    assert [h["hash"] for h in res["hashes"]] == [ST_V2_LINE], res
    assert res["hashes"][0]["mode"] == MODE_JAXX, res
    assert res["note"] is None, res

    # --- era 2a record + hasPassword false -> decryption-job guidance
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (K_MNEMONIC, _v8_string(ST_NOPW_RECORD)),
            (K_HASPW, V8_FALSE),
        ])
        res = scan_dir(db)
    assert res["hashes"] == [] and "security password" in res["note"], res

    # --- era 2a record + no hasPassword key at all -> guidance
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (K_MNEMONIC, _v8_string(ST_NOPW_RECORD)),
        ])
        res = scan_dir(db)
    assert res["hashes"] == [] and "security-password marker" in res["note"], res

    # --- era 2b record -> Forge guidance, never a line
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (K_MNEMONIC, _v8_string(ST_V5_2B_RECORD)),
            (K_HASPW, V8_TRUE),
        ])
        res = scan_dir(db)
    assert res["hashes"] == [] and "Forge" in res["note"], res

    # --- era 1 (classic): bare-base64 value under a mnemonic key ->
    # decryption-job guidance (classic localStorage-leveldb key form)
    era1_value = b"\x01" + base64.b64encode(b"\x11" * 48)
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"_file://\x00\x01mnemonic", era1_value),
            (b"_file://\x00\x01other", b"\x01not-a-record"),
        ])
        res = scan_dir(db)
    assert res["hashes"] == [] and "Jaxx classic" in res["note"], res
    assert _looks_era1(era1_value)
    assert not _looks_era1(_v8_string(ST_V1_RECORD))
    assert not _looks_era1(b"\x01too-short")

    # --- junk records -> no hashes, generic note
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (K_MNEMONIC, _v8_string('{"foo":"bar"}')),
            (b"\x01\x01\x01\x02\x05other", b"\x00\xff\x0f\x2d\x04junk"),
        ])
        res = scan_dir(db)
    assert res["hashes"] == [] and "no Jaxx Liberty wallet record" in \
        res["note"], res

    # --- empty directory -> note, no crash
    with tempfile.TemporaryDirectory() as td:
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"]

    # --- mobile storage-backup.json: password set -> line; not set ->
    # guidance
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, BACKUP_NAME)
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"mnemonic": ST_V3_RECORD, "hasPassword": True,
                       "installDate": {"timeStamp": 1}}, f)
        res = scan_backup_json(p)
    assert [h["hash"] for h in res["hashes"]] == [ST_V3_LINE], res
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, BACKUP_NAME)
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"mnemonic": ST_NOPW_RECORD, "hasPassword": False}, f)
        res = scan_backup_json(p)
    assert res["hashes"] == [] and "security password" in res["note"], res
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, BACKUP_NAME)
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"unrelated": True}, f)
        res = scan_backup_json(p)
    assert res["hashes"] == [] and "not a Jaxx Liberty" in res["note"], res

    # --- classic localStorage sqlite (file__0.localstorage) -> guidance
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "file__0.localstorage")
        con = sqlite3.connect(p)
        try:
            con.execute("CREATE TABLE ItemTable (key TEXT UNIQUE ON "
                        "CONFLICT REPLACE, value BLOB NOT NULL ON "
                        "CONFLICT FAIL)")
            con.execute("INSERT INTO ItemTable (key, value) VALUES "
                        "(?, ?)", ("mnemonic",
                                   base64.b64encode(b"\x22" * 64)))
            con.commit()
        finally:
            con.close()
        res = scan_classic_sqlite(p)
    assert res["hashes"] == [] and "Jaxx classic" in res["note"], res

    print("self-test OK")


# ---------------------------------------------------------------- main

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $jaxx$v1 hashes (mode 90060) from Jaxx "
                    "Liberty desktop, browser-extension and mobile-backup "
                    "storage. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific storage directory or "
                             "storage-backup.json instead of the "
                             "interactive menu")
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
        targets = targets_from_path(args.dir)
        if targets is None:
            print("error: no Jaxx Liberty storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No Jaxx Liberty installations detected on this machine.")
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
            targets = targets_from_path(path)
            if targets is None:
                print("error: no Jaxx Liberty storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No Jaxx Liberty installations detected on this machine.")
                print("If the wallet lives in a portable app or unusual "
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
              "storage.")
        print("If the wallet IS protected by a security password and "
              "extraction still fails, contact us — we will guide you "
              "through a manual extraction.")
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
