#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PolkadotJS extractor — emits $polkadot$ / $polkadot1$ hashes.

polkadot{.js} (Polkadot/Kusama browser extension) stores one record per
account in chrome.storage.local ("account:<ss58 address>") holding the
keyring pkcs8 JSON. Three vault eras:

  * Era B (extension 2020-08 -> 2025-06, keyring 3.x+, v3 JSON, base64):
    scrypt 32768/8/1 -> XSalsa20-Poly1305 over "pkcs8" plaintext.
    Blob: salt(32) || N,p,r (u32 LE) || nonce(24) || tag(16) || stream.

  * Era C (extension 2025-06+, v3 JSON, base64): same but scrypt N=131072.
    Params travel inside the blob, so B and C share the hash format.

  * Era A (extension 2019-05 -> 2020-08, keyring 2.x, v2 JSON, 0x-hex):
    NO KDF — the secretbox key is the passphrase itself, truncated to /
    zero-padded to 32 bytes. Blob: nonce(24) || tag(16) || stream.

The pkcs8 plaintext always starts with the constant 16-byte DER header
30 53 02 01 01 30 05 06 03 2b 65 70 04 22 04 20, so the first 16 stream
bytes are a 2^-128 prefix witness: the hash lines carry only salt, params,
nonce and 16 ciphertext bytes — no key material, no seed.

  $polkadot$<salt hex>$<N>$<p>$<r>$<nonce hex>$<first 16 ct bytes hex>
  $polkadot1$<nonce hex>$<first 16 ct bytes hex>

Firefox is supported as well: the same chrome.storage.local records are
read from the extension's IndexedDB (sqlite) storage in each Firefox
profile.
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
import struct
import sys
import tempfile
import threading

MODE_ERA_BC = 90043
MODE_ERA_A = 90044
OUTPUT_NAME = "polkadotjs-hash.txt"

POLKADOT_EXTENSION_ID = "mopnmbcafieddcagagdcbnhejhlodfdd"
POLKADOT_EXTENSION_IDS = {
    POLKADOT_EXTENSION_ID: "Chrome/Brave/Edge",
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

# constant DER pkcs8 header at plaintext offset 0 (keyring pair/defaults.ts)
PAIR_HDR = bytes([48, 83, 2, 1, 1, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32])


# ------------------------------------------------------------------ hashing

def format_hash_era_bc(salt_hex, n, p, r, nonce_hex, ct16_hex):
    """Eras B/C: $polkadot$<salt>$<N>$<p>$<r>$<nonce>$<16 ct bytes>."""
    return "$polkadot$%s$%d$%d$%d$%s$%s" % (
        salt_hex, n, p, r, nonce_hex, ct16_hex)


def format_hash_era_a(nonce_hex, ct16_hex):
    """Era A: $polkadot1$<nonce>$<16 ct bytes>."""
    return "$polkadot1$%s$%s" % (nonce_hex, ct16_hex)


def era_a_key(password):
    """u8aFixLength(pass, 256, atStart=True): truncate to / zero-pad 32.
    Used ONLY by --self-test to verify the era-A crypto chain."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    return password[:32].ljust(32, b"\x00")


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


# genesisHash -> (ss58 prefix, network name) for UI-form labels
CHAIN_PREFIXES = {
    "0x91b171bb158e2d3848fa23a9f1c25182fb8e20313b2c1eb49219da7a70ce90c3":
        (0, "Polkadot"),
    "0xb0a8d493285c2df73290dfb7e61f870f17b41801197a149ca93654499ea3dafe":
        (2, "Kusama"),
    "0xe143f23803ac50e8f6f8e62695d1ce9e78cc41b2943f5081eeacb01189e35b63":
        (42, "Westend"),
}


def parse_account_record(value, notes):
    """One 'account:<addr>' KeyringJson -> (mode, hash_line, address,
    genesis_hash), None."""
    obj = _json_layers(value)
    if not isinstance(obj, dict):
        return None
    enc = obj.get("encoding")
    encoded = obj.get("encoded")
    if not isinstance(enc, dict) or not isinstance(encoded, str):
        return None
    address = obj.get("address") if isinstance(obj.get("address"), str) \
        else "<unknown>"
    meta = obj.get("meta")
    genesis = meta.get("genesisHash") if isinstance(meta, dict) else None
    if isinstance(meta, dict) and meta.get("isTesting"):
        notes.append("account %s: testing account (skipped)" % address)
        return None
    etype = enc.get("type")
    etypes = etype if isinstance(etype, list) else [etype]
    if "none" in etypes:
        notes.append("account %s: not password-protected (skipped)" % address)
        return None
    if "xsalsa20-poly1305" not in etypes:
        notes.append("account %s: unknown encoding type %r" % (address, etype))
        return None

    if "scrypt" in etypes:
        # eras B/C: base64 blob = salt(32)|N,p,r LE|nonce(24)|tag(16)|stream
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
        return (MODE_ERA_BC,
                format_hash_era_bc(salt.hex(), n, p, r,
                                   nonce.hex(), ct16.hex()),
                address, genesis)

    # era A: no KDF, v2 JSON, 0x-hex blob = nonce(24)|tag(16)|stream
    hx = encoded[2:] if encoded.startswith("0x") else encoded
    if not re.fullmatch(r"[0-9a-fA-F]+", hx or "x") or len(hx) % 2:
        notes.append("account %s: bad hex in encoded" % address)
        return None
    blob = bytes.fromhex(hx)
    if len(blob) < 24 + 16 + 16:
        notes.append("account %s: blob too short (%d bytes)"
                     % (address, len(blob)))
        return None
    nonce = blob[0:24]
    ct16 = blob[40:56]
    return (MODE_ERA_A, format_hash_era_a(nonce.hex(), ct16.hex()),
            address, genesis)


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
    """Scan a polkadot{.js} extension LevelDB directory for 'account:'
    records. The folder is copied to a temporary directory first so a
    running browser's file locks cannot break the read."""
    found = []
    notes = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for key, value in leveldb_payloads(tmp):
            if not isinstance(key, bytes):
                continue
            if b"account:" not in key:
                continue
            one = parse_account_record(value, notes)
            if one:
                found.append(one)

    entries = []
    seen = set()
    for mode, h, address, genesis in found:
        if h in seen:
            continue
        seen.add(h)
        entries.append({"hash": h, "mode": mode,
                        "where": _account_label(address, genesis)})

    note = None
    if not entries:
        note = ("%s: no PolkadotJS account records found (the wallet may "
                "be empty or never set up)" % db_dir)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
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
    """-> [{'path', 'where'}] polkadot{.js} extension LevelDB directories."""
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
                        if entry.name in POLKADOT_EXTENSION_IDS \
                                and os.path.basename(path) == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                found.append({
                                    "path": entry.path,
                                    "where": "%s, %s" % (
                                        POLKADOT_EXTENSION_IDS[entry.name],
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
    for profile in sorted({p for p, _k, _d in
                           firefox_storage_records(_ff_wanted)}):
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


# ------------------------------------------------------------------ firefox
# Canonical Firefox chrome.storage.local reader (validated 2026-11-25
# against a live Firefox profile). Firefox stores chrome.storage.local as
# an IndexedDB database (SQLite) per extension:
#   <profile>/storage/default/moz-extension+++<internal-uuid>/idb/<db>.sqlite
# object_data rows: key = 0x30 marker + (each byte of the key name +1),
# data = structured-clone blob with the value (JSON) in plaintext after a
# ~30-byte header. The store is named "store" (ExtensionStorageIDB backend).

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


def _ff_wanted(key):
    return key.startswith("account:")


def _firefox_profile_records(profile, wanted_keys):
    """(key, data_blob) pairs from one Firefox profile — the same walk
    firefox_storage_records() does, restricted to this profile."""
    default = os.path.join(profile, "storage", "default")
    try:
        origins = [e.path for e in os.scandir(default)
                   if e.is_dir(follow_symlinks=False)
                   and e.name.startswith("moz-extension+++")]
    except OSError:
        return
    for origin in origins:
        for key, data in _read_idb_dir(os.path.join(origin, "idb")):
            ok = wanted_keys(key) if callable(wanted_keys) \
                else key in wanted_keys
            if ok:
                yield key, data


def scan_firefox(profile):
    """Scan one Firefox profile for polkadot{.js} chrome.storage.local
    account records (IndexedDB under storage/default/moz-extension+++*/
    idb/)."""
    found = []
    notes = []
    for key, data in _firefox_profile_records(profile, _ff_wanted):
        one = parse_account_record(extract_json_value(data), notes)
        if one:
            found.append(one)

    entries = []
    seen = set()
    for mode, h, address, genesis in found:
        if h in seen:
            continue
        seen.add(h)
        entries.append({"hash": h, "mode": mode,
                        "where": "Firefox, %s, %s"
                                 % (os.path.basename(profile),
                                    _account_label(address, genesis))})

    note = None
    if not entries:
        note = ("%s: no PolkadotJS account records found (the wallet may "
                "be empty or never set up)" % profile)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    return {"hashes": entries, "note": note}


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
            title="Select the PolkadotJS extension storage folder")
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


def _key(name):
    return b"_" + POLKADOT_EXTENSION_ID.encode() + b"\x00\x01" + name


# structured-clone blob header from a live Firefox profile (40 bytes);
# extract_json_value() skips it positionally
_FF_CLONE_HEADER = bytes.fromhex(
    "f021040300010104f1ff0106540800ff"
    "ff050000800400ffff7661756c740000"
    "00b9100910f4c710")


def _write_ff_idb(profile_dir, records):
    """Synthetic Firefox IndexedDB (chrome.storage.local) for --self-test:
    <profile>/storage/default/moz-extension+++<uuid>/idb/ext.sqlite with
    Firefox's key encoding (0x30 marker + each key byte +1) and the
    structured-clone framing (header + JSON value + terminator)."""
    idb = os.path.join(profile_dir, "storage", "default",
                       "moz-extension+++00000000-0000-0000-0000-000000000000",
                       "idb")
    os.makedirs(idb)
    con = sqlite3.connect(os.path.join(idb, "ext.sqlite"))
    con.execute("CREATE TABLE object_store (id INTEGER PRIMARY KEY, name TEXT)")
    con.execute("CREATE TABLE object_data (key BLOB PRIMARY KEY, data BLOB)")
    con.execute("INSERT INTO object_store VALUES (1, 'store')")
    for key, obj in records:
        raw_key = b"0" + bytes(b + 1 for b in key.encode("utf-8"))
        blob = (_FF_CLONE_HEADER + json.dumps(obj).encode("utf-8")
                + b"\x00" * 8 + b"\x13\x00\xff\xff")
        con.execute("INSERT INTO object_data VALUES (?, ?)", (raw_key, blob))
    con.commit()
    con.close()


# ---------------------------------------------------------------- self-test
# Pure-python XSalsa20 (stdlib only) — used ONLY by --self-test to verify
# both crypto chains against the producer-gated fixtures below (all blobs
# were generated by the wallet's own JS code and independently verified).

SIGMA = b"expand 32-byte k"


def _rotl32(x, c):
    return ((x << c) | (x >> (32 - c))) & 0xFFFFFFFF


def _salsa20_core(inp16, k32, c16, h):
    """tweetnacl core(): 20 rounds; h=True -> 32-byte HSalsa20 subkey,
    h=False -> 64-byte Salsa20 block (with feedforward)."""
    ld = lambda b, i: int.from_bytes(b[i:i + 4], "little")
    x = [0] * 16
    for i in range(4):
        x[5 * i] = ld(c16, 4 * i)
        x[1 + i] = ld(k32, 4 * i)
        x[6 + i] = ld(inp16, 4 * i)
        x[11 + i] = ld(k32, 16 + 4 * i)
    y = x[:]
    for _ in range(20):
        w = [0] * 16
        for j in range(4):
            t = [x[(5 * j + 4 * m) % 16] for m in range(4)]
            t[1] ^= _rotl32((t[0] + t[3]) & 0xFFFFFFFF, 7)
            t[2] ^= _rotl32((t[1] + t[0]) & 0xFFFFFFFF, 9)
            t[3] ^= _rotl32((t[2] + t[1]) & 0xFFFFFFFF, 13)
            t[0] ^= _rotl32((t[3] + t[2]) & 0xFFFFFFFF, 18)
            for m in range(4):
                w[4 * j + (j + m) % 4] = t[m]
        x = w
    if h:
        x = [(a + b) & 0xFFFFFFFF for a, b in zip(x, y)]
        out = bytearray(32)
        for i in range(4):
            out[4 * i:4 * i + 4] = ((x[5 * i] - ld(c16, 4 * i))
                                    & 0xFFFFFFFF).to_bytes(4, "little")
            out[16 + 4 * i:16 + 4 * i + 4] = (
                (x[6 + i] - ld(inp16, 4 * i)) & 0xFFFFFFFF).to_bytes(4, "little")
        return bytes(out)
    out = bytearray(64)
    for i in range(16):
        out[4 * i:4 * i + 4] = ((x[i] + y[i]) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out)


def _xsalsa20_keystream(key32, nonce24, nbytes, offset=0):
    """crypto_stream_xor keystream (message=None path), arbitrary offset."""
    sub = _salsa20_core(nonce24[:16], key32, SIGMA, True)  # HSalsa20
    z = bytearray(16)
    z[:8] = nonce24[16:24]
    ctr = offset // 64
    for i in range(8, 16):
        z[i] = ctr & 0xFF
        ctr >>= 8
    out = bytearray()
    skip = offset % 64
    while len(out) < nbytes + skip:
        out += _salsa20_core(bytes(z), sub, SIGMA, False)
        u = 1
        for i in range(8, 16):
            u = (u + z[i]) & 0xFFFFFFFF
            z[i] = u & 0xFF
            u >>= 8
    return bytes(out[skip:skip + nbytes])


def _prefix_witness(key32, nonce24, ct16):
    """What the hashcat kernel does: first 16 stream-XOR bytes == PAIR_HDR."""
    ks = _xsalsa20_keystream(key32, nonce24, 16, offset=32)
    return bytes(a ^ b for a, b in zip(ct16, ks)) == PAIR_HDR


def _b58encode(b):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = alphabet[r] + s
    pad = 0
    for c in b:
        if c == 0:
            pad += 1
        else:
            break
    return "1" * pad + s


def _ss58_encode(pub, prefix=42):
    payload = bytes([prefix]) + pub
    chk = hashlib.blake2b(b"SS58PRE" + payload, digest_size=64).digest()[:2]
    return _b58encode(payload + chk)


def _b58decode(s):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for c in s:
        n = n * 58 + alphabet.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = 0
    for c in s:
        if c == "1":
            pad += 1
        else:
            break
    return b"\x00" * pad + b


def _ss58_decode(addr):
    """SS58 address -> (prefix, pubkey) or None (checksum-verified)."""
    try:
        raw = _b58decode(addr)
    except (ValueError, IndexError):
        return None
    if len(raw) != 35:
        return None
    body, chk = raw[:33], raw[33:]
    expect = hashlib.blake2b(b"SS58PRE" + body, digest_size=64) \
        .digest()[:2]
    if chk != expect:
        return None
    return raw[0], raw[1:33]


def _account_label(address, genesis):
    """'account <addr>' plus the PolkadotJS-UI network form in parens
    when the record is chain-bound (meta.genesisHash in CHAIN_PREFIXES)
    — the UI renders the same pubkey with the chain's ss58 prefix."""
    chain = CHAIN_PREFIXES.get(_norm_genesis(genesis))
    if not chain:
        return "account %s" % address
    decoded = _ss58_decode(address) if address != "<unknown>" else None
    if not decoded:
        return "account %s" % address
    prefix, name = chain
    ui = _ss58_encode(decoded[1], prefix)
    if ui == address:
        return "account %s" % address
    return "account %s (%s: %s)" % (address, name, ui)


def _norm_genesis(genesis):
    g = (genesis or "").lower()
    if not g:
        return ""
    return g if g.startswith("0x") else "0x" + g


# ---------------------------------------------------------------- fixtures
# GPU-verified fixtures (modes 90043/90044): all blobs were produced by the
# wallet's own JS code and cracked on an RTX 4090; FP sweep 20k clean.

# era B (scrypt 32768/8/1), deterministic: salt = bytes(range(32)),
# nonce = bytes(range(24))
ST_B_PASSWORD = "polkadotjs-test-1"
ST_B_KEY = "d6e2b6c93cf510f05cd8025d5e9c0a8b5f1bb8f85d53c52adeb13a75a443c32d"
ST_B_CT16 = "7b41fd2de371df5429bf69f117b3a5dd"
ST_B_LINE = ("$polkadot$" + bytes(range(32)).hex() + "$32768$1$8$"
             + bytes(range(24)).hex() + "$" + ST_B_CT16)

# era C (scrypt 131072/8/1), untouched wallet path (pair.toJson):
# encoding {"content":["pkcs8","sr25519"],"type":["scrypt","xsalsa20-poly1305"],
#           "version":"3"}
ST_C_PASSWORD = "polkadotjs-test-2"
ST_C_B64 = ("QeONLJwEbvO0hrJob1ltIRvrjbID/7n2jmsgRJXWfggAAAIAAQAAAAgAAAB35cqJ"
            "ZwpHnUuiVEH/lUWTf71eUB9XnzlXN0iuqyxVRQ1cRewIuCWBdvO4/cNsG+75sw"
            "Pb/vv/cNf25X9ok+epPPHMVv+S08Dqui96ZIXeCutWBnx4A8gFt/B04Mc+iE"
            "XsXriQAUMjrJP/AsCORghidzfFeJsLzGUUs4P/Qyk01NDWCza2iwBD8B6t3r"
            "39k3S0L2vHOB7oX7PsNLxt")
ST_C_ADDRESS = "5EHNdY3BeDbXzLpGqmnMTEBbmcMMPf2vZkNBGvh82eUR9DPV"
ST_C_PUB = "6221ef6bbf590ca36a848f077cf47e020bf2c8f208b392a437c785e8a42f246d"

# era A (no KDF), deterministic: nonce = bytes(range(24))
ST_A_PASSWORD = "polkadotjs-test-1"
ST_A_KEY = "706f6c6b61646f746a732d746573742d31" + "00" * 15
ST_A_CT16 = "69648245a4d7db72a53832c3181e2643"
ST_A_LINE = "$polkadot1$" + bytes(range(24)).hex() + "$" + ST_A_CT16

# era A, produced by the REAL @polkadot/keyring@2.18.1 (pair.toJson):
# encoding {"content":["pkcs8","sr25519"],"type":"xsalsa20-poly1305",
#           "version":"2"}
ST_A6_PASSWORD = "polkadotjs-test-6"
ST_A6_ENCODED = (
    "0x6b3fd8454e557e03d48c2fb44fdd01e857b5485594c5e44aae689de5c224cfe5"
    "b2c15c43f2b106552205769727f41882d8359e1c4736d6370669453bcf2da30bef"
    "b5a11df49d601940c41bf146fce4124b339fe6bc039bc396c42a00ba0a3f6394ee"
    "51b0105806c65767453b6a38d0ba1751607dedb91c9d54eb4900ca2ea67b764908"
    "164559727a182f9bd7f31d74e0b268a6dfead273ffd746c685e0")
ST_A6_ADDRESS = "5Ec26Uog1W8vGK7s2FVUEytFyduUzxKbXjcAqiDBLTa7gbTW"


def self_test():
    # --- 1. era B crypto chain: scrypt 32768 -> key, prefix witness
    salt_b, nonce_b = bytes(range(32)), bytes(range(24))
    dk = hashlib.scrypt(ST_B_PASSWORD.encode(), salt=salt_b,
                        n=32768, r=8, p=1, dklen=32, maxmem=1 << 30)
    assert dk.hex() == ST_B_KEY, dk.hex()
    assert _prefix_witness(dk, nonce_b, bytes.fromhex(ST_B_CT16))
    h_b = format_hash_era_bc(salt_b.hex(), 32768, 1, 8,
                             nonce_b.hex(), ST_B_CT16)
    assert h_b == ST_B_LINE, h_b
    bad = hashlib.scrypt(b"wrong-password", salt=salt_b,
                         n=32768, r=8, p=1, dklen=32, maxmem=1 << 30)
    assert not _prefix_witness(bad, nonce_b, bytes.fromhex(ST_B_CT16))

    # --- 2. era C crypto chain: untouched wallet blob, N from the blob
    blob_c = base64.b64decode(ST_C_B64)
    assert len(blob_c) == 44 + 24 + 16 + 117, len(blob_c)
    n_c, p_c, r_c = struct.unpack_from("<III", blob_c, 32)
    assert (n_c, p_c, r_c) == (131072, 1, 8), (n_c, p_c, r_c)
    dk_c = hashlib.scrypt(ST_C_PASSWORD.encode(), salt=blob_c[:32],
                          n=n_c, r=r_c, p=p_c, dklen=32, maxmem=1 << 30)
    assert _prefix_witness(dk_c, blob_c[44:68], blob_c[84:100])
    # full plaintext layout + ss58 binding (stream decrypt of the record)
    ks = _xsalsa20_keystream(dk_c, blob_c[44:68], 117, offset=32)
    pt_c = bytes(a ^ b for a, b in zip(blob_c[84:], ks))
    assert pt_c[:16] == PAIR_HDR
    assert pt_c[80:85] == bytes([161, 35, 3, 33, 0])  # PAIR_DIV @ gen3 offset
    assert pt_c[85:117].hex() == ST_C_PUB
    assert _ss58_encode(pt_c[85:117]) == ST_C_ADDRESS
    json_c = {"address": ST_C_ADDRESS, "encoded": ST_C_B64,
              "encoding": {"content": ["pkcs8", "sr25519"],
                           "type": ["scrypt", "xsalsa20-poly1305"],
                           "version": "3"},
              "meta": {}}
    parsed_c = parse_account_record(json.dumps(json_c), [])
    assert parsed_c is not None and parsed_c[0] == MODE_ERA_BC
    h_c = format_hash_era_bc(blob_c[:32].hex(), n_c, p_c, r_c,
                             blob_c[44:68].hex(), blob_c[84:100].hex())
    assert parsed_c[1] == h_c

    # --- UI-form labels: chain-bound records get the network form in
    #     parens (same pubkey, chain ss58 prefix); round-trip byte-exact
    pub_c = bytes.fromhex(ST_C_PUB)
    dot = _ss58_encode(pub_c, 0)
    kus = _ss58_encode(pub_c, 2)
    assert _ss58_decode(ST_C_ADDRESS) == (42, pub_c)
    assert _ss58_decode(dot) == (0, pub_c)
    assert _ss58_encode(_ss58_decode(ST_C_ADDRESS)[1], 42) == ST_C_ADDRESS
    polk_gen = ("0x91b171bb158e2d3848fa23a9f1c25182fb8e20313b2c1eb49"
                "219da7a70ce90c3")
    kus_gen = ("0xb0a8d493285c2df73290dfb7e61f870f17b41801197a149ca93"
               "654499ea3dafe")
    assert _account_label(ST_C_ADDRESS, polk_gen) == \
        "account %s (Polkadot: %s)" % (ST_C_ADDRESS, dot)
    assert _account_label(ST_C_ADDRESS, kus_gen) == \
        "account %s (Kusama: %s)" % (ST_C_ADDRESS, kus)
    assert _account_label(ST_C_ADDRESS, None) == \
        "account %s" % ST_C_ADDRESS
    assert _account_label("<unknown>", polk_gen) == "account <unknown>"

    # --- 3. era A crypto chain: no KDF, zero-padded key, prefix witness
    key_a = era_a_key(ST_A_PASSWORD)
    assert key_a.hex() == ST_A_KEY, key_a.hex()
    assert _prefix_witness(key_a, bytes(range(24)), bytes.fromhex(ST_A_CT16))
    assert not _prefix_witness(era_a_key("wrong-password"),
                               bytes(range(24)), bytes.fromhex(ST_A_CT16))
    h_a = format_hash_era_a(bytes(range(24)).hex(), ST_A_CT16)
    assert h_a == ST_A_LINE, h_a

    # --- 4. era A real-wallet record (keyring 2.18.1 pair.toJson)
    json_a6 = {"address": ST_A6_ADDRESS, "encoded": ST_A6_ENCODED,
               "encoding": {"content": ["pkcs8", "sr25519"],
                            "type": "xsalsa20-poly1305", "version": "2"},
               "meta": {}}
    parsed_a6 = parse_account_record(json.dumps(json_a6), [])
    assert parsed_a6 is not None and parsed_a6[0] == MODE_ERA_A
    blob_a6 = bytes.fromhex(ST_A6_ENCODED[2:])
    assert len(blob_a6) == 24 + 16 + 117, len(blob_a6)
    assert _prefix_witness(era_a_key(ST_A6_PASSWORD),
                           blob_a6[:24], blob_a6[40:56])
    assert parsed_a6[1] == format_hash_era_a(blob_a6[:24].hex(),
                                             blob_a6[40:56].hex())
    assert parsed_a6[2] == ST_A6_ADDRESS

    # --- 5. record routing: skips and junk
    notes = []
    none_acc = {"address": "5X", "encoded": "0x1234",
                "encoding": {"content": ["pkcs8", "sr25519"],
                             "type": ["none"], "version": "3"}, "meta": {}}
    assert parse_account_record(json.dumps(none_acc), notes) is None and notes
    notes = []
    test_acc = dict(json_c)
    test_acc["meta"] = {"isTesting": True}
    assert parse_account_record(json.dumps(test_acc), notes) is None and notes
    assert parse_account_record(json.dumps({"foo": "bar"}), []) is None
    assert parse_account_record(json.dumps(42), []) is None
    bad_c = dict(json_c)
    bad_c["encoded"] = "!!!not-base64!!!"
    assert parse_account_record(json.dumps(bad_c), []) is None
    unknown = dict(json_c)
    unknown["encoding"] = {"content": ["pkcs8"], "type": ["rot13"],
                           "version": "3"}
    assert parse_account_record(json.dumps(unknown), []) is None

    # --- 6. end-to-end through a synthetic LevelDB .log
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (_key(b"account:" + ST_C_ADDRESS.encode()),
             b"\x01" + json.dumps(json_c).encode()),
            (_key(b"account:" + ST_A6_ADDRESS.encode()),
             b"\x01" + json.dumps(json_a6).encode()),
            (_key(b"metadata:genesis"), b"\x01" + json.dumps("junk").encode()),
        ])
        res = scan_dir(db)
    assert res["note"] is None and len(res["hashes"]) == 2, res
    got = sorted((e["mode"], e["hash"]) for e in res["hashes"])
    assert got == sorted([(MODE_ERA_BC, parsed_c[1]),
                          (MODE_ERA_A, parsed_a6[1])]), res

    # --- 7. empty directory -> note, no crash
    with tempfile.TemporaryDirectory() as td:
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"]

    # --- 8. end-to-end through a synthetic Firefox IndexedDB sqlite
    with tempfile.TemporaryDirectory() as td:
        profile = os.path.join(td, "ff.default")
        _write_ff_idb(profile, [
            ("account:" + ST_C_ADDRESS, json_c),
            ("account:" + ST_A6_ADDRESS, json_a6),
            ("metadata:genesis", "junk"),
        ])
        res = scan_firefox(profile)
    assert res["note"] is None and len(res["hashes"]) == 2, res
    got = sorted((e["mode"], e["hash"]) for e in res["hashes"])
    assert got == sorted([(MODE_ERA_BC, parsed_c[1]),
                          (MODE_ERA_A, parsed_a6[1])]), res
    assert all(e["where"].startswith("Firefox, ") for e in res["hashes"])

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isdir(path):
        return [{"path": path, "where": "PolkadotJS"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $polkadot$/$polkadot1$ hashes from the "
                    "polkadot{.js} browser extension. Offline, read-only.")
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
            print("error: no PolkadotJS storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No polkadot{.js} installations detected on this machine.")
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
                print("error: no PolkadotJS storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No polkadot{.js} installations detected on this machine.")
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
                result = scan_firefox(t["path"])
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
