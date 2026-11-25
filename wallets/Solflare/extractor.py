#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Solflare extractor — emits $solflare$ hashes (custom hashcat module 90019).

Solflare (Chromium extension, id bhhhlbepdkbapadjdnnojkbgioiodbic) stores
the encrypted vault in the extension's Local Extension Settings LevelDB:

    record "solflaredata" (old era) / "walletdata" (~2025+) /
    "solflarexpass" (recovery key)

    value = {"data": {"encrypted64": ..., "salt64": ..., "nonce64": ...,
                      "iterations": N, "kdf": "pbkdf2"}, "locked": ...}

encrypted64 = [16-byte Poly1305 MAC || XSalsa20-Poly1305 ciphertext].
The key derivation is era-dependent:

    ver 1 (old era, "solflaredata"):
        h512  = SHA-512(utf8(password))
        b58pw = base58(h512)            (88 ASCII chars)
        key   = PBKDF2-HMAC-SHA256(b58pw, salt, iterations, 32)
    ver 2 (~2025+, "walletdata"):
        key   = PBKDF2-HMAC-SHA256(password, salt, iterations, 32)

Hash line grammar (ours; cyclone's public Go tool uses hex instead):

    $solflare$<ver>$<iter>$<salt_b64>$<nonce_b64>$<enc_b64>

The hash is always a 48-byte SEEDLESS prefix (16-byte MAC + first 32
ciphertext bytes); our module verifies the decrypted vault-JSON prefix.
The full encrypted vault never leaves the machine.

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

MODE = 90019
OUTPUT_NAME = "solflare-hash.txt"

SOLFLARE_EXTENSION_ID = "bhhhlbepdkbapadjdnnojkbgioiodbic"
LES_NAME = "Local Extension Settings"
MAX_DEPTH = 6

# record key -> (ver, label)
RECORD_KINDS = (
    ("solflarexpass", None),  # special: recovery key record
    ("solflaredata", 1),
    ("walletdata", 2),
)


# ------------------------------------------------------------------ hashing

def format_hash(ver, iterations, salt, nonce, enc):
    """$solflare$<ver>$<iter>$<salt_b64>$<nonce_b64>$<enc_b64> —
    always the 48-byte seedless prefix (MAC + first 32 ct bytes)."""
    enc = enc[:48]  # MAC(16) + first 32 ct bytes = seedless prefix
    return "$solflare$%d$%d$%s$%s$%s" % (
        ver, iterations,
        base64.b64encode(salt).decode(),
        base64.b64encode(nonce).decode(),
        base64.b64encode(enc).decode())


def _pbkdf2_input(password, ver):
    if ver == 1:
        return b58encode(hashlib.sha512(password).digest()).encode()
    return password


def derive_key(password, ver, salt, iterations):
    """Solflare era-dependent PBKDF2 key."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", _pbkdf2_input(password, ver),
                               salt, iterations, 32)


# ---------------------------------------------------------------- extraction

def _decode_crypto_field(data, b64_name, b58_name):
    """Era B/C use base64 field names; era A (2020-2022) used base58."""
    if b64_name in data:
        try:
            return base64.b64decode(data[b64_name], validate=True)
        except ValueError:
            return None
    if b58_name in data:
        try:
            return b58decode(data[b58_name])
        except (ValueError, KeyError):
            return None
    return None


def parse_record(value):
    """-> {'iterations', 'salt', 'nonce', 'enc'} or None."""
    try:
        obj = json.loads(value.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(obj, dict):
        return None
    data = obj.get("data")
    if not isinstance(data, dict):
        return None
    salt = _decode_crypto_field(data, "salt64", "salt")
    nonce = _decode_crypto_field(data, "nonce64", "nonce")
    enc = _decode_crypto_field(data, "encrypted64", "encrypted")
    if len(nonce) != 24 or len(salt) < 8 or len(enc) < 48:
        return None
    iterations = data.get("iterations", 600000)
    if not isinstance(iterations, int) or iterations < 1:
        return None
    return {"salt": salt, "nonce": nonce, "enc": enc, "iterations": iterations}


def extract_from_store(key, value):
    """-> entries for one LevelDB (key, value) pair, or []."""
    klow = key.decode("utf-8", "replace").lower() if isinstance(key, bytes) else ""
    kind = None
    ver = None
    for name, v in RECORD_KINDS:
        if name in klow:
            kind = name
            ver = v
            break
    if kind is None or ver is None:
        return []
    rec = parse_record(value)
    if rec is None:
        return []
    where = "Solflare vault (%s)" % kind
    return [{"hash": format_hash(ver, rec["iterations"], rec["salt"],
                                 rec["nonce"], rec["enc"]),
             "mode": MODE, "record": kind, "where": where}]


def _parse_xpass(value):
    """solflarexpass record: a JSON string with the derived PBKDF2 input
    (base58(SHA-512(password)) stored by 'keep unlocked'). If present, the
    vault opens WITHOUT cracking — the string feeds PBKDF2 directly."""
    try:
        s = json.loads(value.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return None
    if isinstance(s, str) and 40 <= len(s) <= 120 and \
            all(c in _B58_ALPHABET for c in s):
        return s
    return None


def _find_seed_strings(obj, out):
    """Hunt mnemonic candidates anywhere in the vault JSON:
    data.base (base58-encoded mnemonic) and direct mnemonic strings."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = k.lower()
            if kl == "base" and isinstance(v, str):
                try:
                    dec = b58decode(v).decode("utf-8", "strict")
                    if dec.count(" ") >= 3:
                        out.append(dec)
                except (ValueError, UnicodeDecodeError):
                    pass
            elif kl in ("mnemonic", "seedphrase", "seed") and isinstance(v, str):
                if v.count(" ") >= 3:
                    out.append(v)
            else:
                _find_seed_strings(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _find_seed_strings(v, out)


def try_xpass_unlock(xpass, rec):
    """xpass = base58(SHA-512(password)) stored by 'keep unlocked'; it is the
    PBKDF2 input itself. -> seed phrase string, or None."""
    key = hashlib.pbkdf2_hmac("sha256", xpass.encode("ascii"),
                              rec["salt"], rec["iterations"], 32)
    pt = _secretbox_open(key, rec["nonce"], rec["enc"])
    if pt is None:
        return None
    try:
        obj = json.loads(pt.decode("utf-8", "strict"))
    except (ValueError, UnicodeDecodeError):
        return None
    seeds = []
    _find_seed_strings(obj, seeds)
    return seeds[0] if seeds else None


def scan_dir(db_dir):
    """Scan a Solflare extension LevelDB directory. One hash per record
    kind (the newest version wins); also harvests solflarexpass and tries
    the instant xpass unlock."""
    latest = {}
    latest_rec = {}
    xpass = None
    for key, value in leveldb_payloads(db_dir):
        klow = key.decode("utf-8", "replace").lower() if isinstance(key, bytes) else ""
        if "solflarexpass" in klow:
            xp = _parse_xpass(value)
            if xp:
                xpass = xp
            continue
        for entry in extract_from_store(key, value):
            latest[entry["record"]] = entry
            rec = parse_record(value)
            if rec is not None:
                latest_rec[entry["record"]] = rec
    seed = None
    if xpass:
        for record_name in ("walletdata", "solflaredata"):
            rec = latest_rec.get(record_name)
            if rec is not None:
                seed = try_xpass_unlock(xpass, rec)
                if seed:
                    break
    entries = [] if seed else list(latest.values())
    note = None
    if not entries and not seed:
        note = ("%s: no password-protected Solflare vault found (the wallet "
                "may be empty or never set up)" % db_dir)
    return {"hashes": entries, "note": note, "xpass": xpass, "seed": seed}


def scan_file(path):
    """Scan a raw record-value JSON file (support mode)."""
    try:
        with open(path, "rb") as f:
            value = f.read(16 << 20)
    except OSError as e:
        return {"hashes": [], "note": "%s: cannot read (%s)" % (path, e)}
    entries = []
    for name, ver in RECORD_KINDS:
        if ver is None:
            continue
        rec = parse_record(value)
        if rec is not None:
            entries.append({"hash": format_hash(ver, rec["iterations"],
                                                rec["salt"], rec["nonce"],
                                                rec["enc"]),
                            "mode": MODE, "record": name,
                            "where": "Solflare vault (%s)" % name})
            break
    note = None
    if not entries:
        note = "%s: no Solflare vault record found" % path
    xpass = _parse_xpass(value)
    seed = None
    if xpass:
        rec = parse_record(value)
        if rec is not None:
            seed = try_xpass_unlock(xpass, rec)
    if seed:
        entries = []
    return {"hashes": entries, "note": note, "xpass": xpass, "seed": seed}


# ---------------------------------------------------------------- discovery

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


def find_stores():
    """-> [{'path', 'where'}] Solflare extension LevelDB directories."""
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
                        name = entry.name
                        if name == SOLFLARE_EXTENSION_ID \
                                and os.path.basename(path) == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                browser = os.path.basename(
                                    os.path.dirname(os.path.dirname(path)))
                                profile = os.path.basename(
                                    os.path.dirname(path))
                                found.append({
                                    "path": entry.path,
                                    "where": "%s, %s" % (browser, profile)})
                        else:
                            stack.append((entry.path, depth + 1))
            except OSError:
                continue
    for profile in _firefox_profiles_with_records():
        if profile not in seen:
            seen.add(profile)
            found.append({"path": profile,
                          "where": "Firefox, %s" % os.path.basename(profile),
                          "kind": "firefox"})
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


# ---------------------------------------------------------------- firefox idb
# Canonical Firefox chrome.storage.local reader (validated against a live
# Firefox 145 profile): Firefox stores chrome.storage.local as an IndexedDB
# database (SQLite) per extension:
#   <profile>/storage/default/moz-extension+++<internal-uuid>/idb/<db>.sqlite
# object_data rows: key = 0x30 marker + (each byte of the key name +1),
# data = structured-clone blob with the value (JSON) in plaintext after a
# ~30-byte header. The store is named "store" (ExtensionStorageIDB backend).

FF_WANTED_KEYS = {"solflaredata", "walletdata", "solflarexpass"}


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


_SC_DATA_FIELDS = ("kdf", "encrypted64", "salt64", "nonce64",
                   "iterations", "digest", "encoding")


def _sc_normalize(obj):
    """Firefox stores OBJECT values as structured-clone field maps, so a
    Solflare vault record arrives flat ({locked, data: <junk>, kdf,
    encrypted64, ...}) instead of nested ({locked, data: {...}}).
    Rebuild the record shape parse_record expects; JSON-text records
    (already nested) pass through unchanged."""
    if not isinstance(obj, dict):
        return obj
    if isinstance(obj.get("data"), dict):
        return obj
    inner = {k: obj[k] for k in _SC_DATA_FIELDS if k in obj}
    if not inner:
        return obj
    return {"locked": obj.get("locked"), "data": inner}


def scan_firefox(profile):
    """Firefox profile -> entries from its extension IndexedDB storage.
    Mirrors scan_dir: one hash per record kind, plus the xpass harvest and
    the instant unlock when the stored recovery key is present."""
    latest = {}
    latest_rec = {}
    xpass = None
    matched = False
    for p, key, data in firefox_storage_records(FF_WANTED_KEYS):
        if p != profile:
            continue
        matched = True
        obj = _sc_normalize(extract_json_value(data))
        if obj is None:
            continue
        raw = json.dumps(obj).encode("utf-8")
        if key.lower() == "solflarexpass":
            xp = _parse_xpass(raw)
            if xp:
                xpass = xp
            continue
        for entry in extract_from_store(key.encode("utf-8"), raw):
            latest[entry["record"]] = entry
            rec = parse_record(raw)
            if rec is not None:
                latest_rec[entry["record"]] = rec
    seed = None
    if xpass:
        for record_name in ("walletdata", "solflaredata"):
            rec = latest_rec.get(record_name)
            if rec is not None:
                seed = try_xpass_unlock(xpass, rec)
                if seed:
                    break
    entries = [] if seed else list(latest.values())
    for e in entries:
        e["where"] = "Firefox, %s (Solflare vault %s)" % (
            os.path.basename(profile), e["record"])
    note = None
    if matched and not entries and not seed:
        note = ("%s: no password-protected Solflare vault found in the "
                "Firefox records (the wallet may be empty or never set up)"
                % profile)
    return {"hashes": entries, "note": note, "xpass": xpass, "seed": seed}


def _firefox_profiles_with_records():
    """Firefox profiles that hold any of our chrome.storage records."""
    profiles = []
    seen = set()
    for profile, _key, _data in firefox_storage_records(FF_WANTED_KEYS):
        if profile not in seen:
            seen.add(profile)
            profiles.append(profile)
    return profiles



# ------------------------------------------------------------------- base58

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {c: i for i, c in enumerate(_B58_ALPHABET)}


def b58decode(s):
    """Decode a base58 (Bitcoin alphabet) string into bytes."""
    num = 0
    for c in s:
        num = num * 58 + _B58_MAP[c]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58encode(b):
    """Encode bytes into a base58 (Bitcoin alphabet) string."""
    num = int.from_bytes(b, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = _B58_ALPHABET[rem] + out
    pad = len(b) - len(b.lstrip(b"\x00"))
    return "1" * pad + (out or "")




_SIGMA = (0x61707865, 0x3320646e, 0x79622d32, 0x6b206574)


def _rotl32(v, n):
    v &= 0xFFFFFFFF  # C's u32 wrap: discard bits >= 2^32 before rotating
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _salsa20_rounds(state):
    x = list(state)
    for _ in range(10):
        x[4] ^= _rotl32(x[0] + x[12], 7)
        x[8] ^= _rotl32(x[4] + x[0], 9)
        x[12] ^= _rotl32(x[8] + x[4], 13)
        x[0] ^= _rotl32(x[12] + x[8], 18)
        x[9] ^= _rotl32(x[5] + x[1], 7)
        x[13] ^= _rotl32(x[9] + x[5], 9)
        x[1] ^= _rotl32(x[13] + x[9], 13)
        x[5] ^= _rotl32(x[1] + x[13], 18)
        x[14] ^= _rotl32(x[10] + x[6], 7)
        x[2] ^= _rotl32(x[14] + x[10], 9)
        x[6] ^= _rotl32(x[2] + x[14], 13)
        x[10] ^= _rotl32(x[6] + x[2], 18)
        x[3] ^= _rotl32(x[15] + x[11], 7)
        x[7] ^= _rotl32(x[3] + x[15], 9)
        x[11] ^= _rotl32(x[7] + x[3], 13)
        x[15] ^= _rotl32(x[11] + x[7], 18)
        x[1] ^= _rotl32(x[0] + x[3], 7)
        x[2] ^= _rotl32(x[1] + x[0], 9)
        x[3] ^= _rotl32(x[2] + x[1], 13)
        x[0] ^= _rotl32(x[3] + x[2], 18)
        x[6] ^= _rotl32(x[5] + x[4], 7)
        x[7] ^= _rotl32(x[6] + x[5], 9)
        x[4] ^= _rotl32(x[7] + x[6], 13)
        x[5] ^= _rotl32(x[4] + x[7], 18)
        x[11] ^= _rotl32(x[10] + x[9], 7)
        x[8] ^= _rotl32(x[11] + x[10], 9)
        x[9] ^= _rotl32(x[8] + x[11], 13)
        x[10] ^= _rotl32(x[9] + x[8], 18)
        x[12] ^= _rotl32(x[15] + x[14], 7)
        x[13] ^= _rotl32(x[12] + x[15], 9)
        x[14] ^= _rotl32(x[13] + x[12], 13)
        x[15] ^= _rotl32(x[14] + x[13], 18)
    return x


def _hsalsa20(key, nonce16):
    s = (_SIGMA[0],
         int.from_bytes(key[0:4], "little"),
         int.from_bytes(key[4:8], "little"),
         int.from_bytes(key[8:12], "little"),
         int.from_bytes(key[12:16], "little"),
         _SIGMA[1],
         int.from_bytes(nonce16[0:4], "little"),
         int.from_bytes(nonce16[4:8], "little"),
         int.from_bytes(nonce16[8:12], "little"),
         int.from_bytes(nonce16[12:16], "little"),
         _SIGMA[2],
         int.from_bytes(key[16:20], "little"),
         int.from_bytes(key[20:24], "little"),
         int.from_bytes(key[24:28], "little"),
         int.from_bytes(key[28:32], "little"),
         _SIGMA[3])
    out = _salsa20_rounds(s)
    return b"".join(out[i].to_bytes(4, "little") for i in (0, 5, 10, 15, 6, 7, 8, 9))


def _salsa20_block(key, nonce8, counter):
    s = (_SIGMA[0],
         int.from_bytes(key[0:4], "little"),
         int.from_bytes(key[4:8], "little"),
         int.from_bytes(key[8:12], "little"),
         int.from_bytes(key[12:16], "little"),
         _SIGMA[1],
         int.from_bytes(nonce8[0:4], "little"),
         int.from_bytes(nonce8[4:8], "little"),
         counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF,
         _SIGMA[2],
         int.from_bytes(key[16:20], "little"),
         int.from_bytes(key[20:24], "little"),
         int.from_bytes(key[24:28], "little"),
         int.from_bytes(key[28:32], "little"),
         _SIGMA[3])
    out = _salsa20_rounds(s)
    return b"".join(((out[i] + s[i]) & 0xFFFFFFFF).to_bytes(4, "little")
                    for i in range(16))


def _xsalsa20_stream(key, nonce, length):
    sub = _hsalsa20(key, nonce[:16])
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += _salsa20_block(sub, nonce[16:24], counter)
        counter += 1
    return bytes(out[:length])


def _poly1305_mac(msg, key):
    r0 = int.from_bytes(key[0:4], "little") & 0x0fffffff
    r1 = int.from_bytes(key[4:8], "little") & 0x0ffffffc
    r2 = int.from_bytes(key[8:12], "little") & 0x0ffffffc
    r3 = int.from_bytes(key[12:16], "little") & 0x0ffffffc
    s1, s2, s3 = r1 + (r1 >> 2), r2 + (r2 >> 2), r3 + (r3 >> 2)
    h0 = h1 = h2 = h3 = h4 = 0
    for off in range(0, len(msg), 16):
        block = msg[off:off + 16]
        n = int.from_bytes(block, "little") + (1 << (8 * len(block)))
        # block add with inter-limb carry (h0 -> h1 -> h2 -> h3), then padbit
        d0 = h0 + (n & 0xffffffff)
        h0 = d0 & 0xffffffff
        d1 = h1 + (d0 >> 32) + ((n >> 32) & 0xffffffff)
        h1 = d1 & 0xffffffff
        d2 = h2 + (d1 >> 32) + ((n >> 64) & 0xffffffff)
        h2 = d2 & 0xffffffff
        d3 = h3 + (d2 >> 32) + ((n >> 96) & 0xffffffff)
        h3 = d3 & 0xffffffff
        h4 += (d3 >> 32) + (n >> 128)
        # h *= r mod 2^130-5
        d0 = h0 * r0 + h1 * s3 + h2 * s2 + h3 * s1
        d1 = h0 * r1 + h1 * r0 + h2 * s3 + h3 * s2 + h4 * s1
        d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s3 + h4 * s2
        d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s3
        h4 = h4 * r0
        h0 = d0 & 0xffffffff
        d1 += d0 >> 32
        h1 = d1 & 0xffffffff
        d2 += d1 >> 32
        h2 = d2 & 0xffffffff
        d3 += d2 >> 32
        h3 = d3 & 0xffffffff
        h4 += d3 >> 32
        c = (h4 >> 2) + (h4 & ~3)
        h4 &= 3
        t = h0 + c
        h0 = t & 0xffffffff
        t = h1 + (t >> 32)
        h1 = t & 0xffffffff
        t = h2 + (t >> 32)
        h2 = t & 0xffffffff
        t = h3 + (t >> 32)
        h3 = t & 0xffffffff
        h4 += t >> 32
    # final: h = min(h, p) conditionally via g = h + 5 (carry from unmasked sums)
    t64 = h0 + 5
    g0 = t64 & 0xffffffff
    t64 = h1 + (t64 >> 32)
    g1 = t64 & 0xffffffff
    t64 = h2 + (t64 >> 32)
    g2 = t64 & 0xffffffff
    t64 = h3 + (t64 >> 32)
    g3 = t64 & 0xffffffff
    g4 = h4 + (t64 >> 32)
    mask = (0 - (g4 >> 2)) & 0xFFFFFFFF
    h0 = (h0 & ~mask) | (g0 & mask)
    h1 = (h1 & ~mask) | (g1 & mask)
    h2 = (h2 & ~mask) | (g2 & mask)
    h3 = (h3 & ~mask) | (g3 & mask)
    mac = (h0 + int.from_bytes(key[16:20], "little")
           + (h1 + int.from_bytes(key[20:24], "little")) * (1 << 32)
           + (h2 + int.from_bytes(key[24:28], "little")) * (1 << 64)
           + (h3 + int.from_bytes(key[28:32], "little")) * (1 << 96))
    return (mac & ((1 << 128) - 1)).to_bytes(16, "little")


def _secretbox_seal(key, nonce, plaintext):
    stream = _xsalsa20_stream(key, nonce, len(plaintext) + 32)
    ct = bytes(a ^ b for a, b in zip(plaintext, stream[32:32 + len(plaintext)]))
    tag = _poly1305_mac(ct, stream[:32])
    return tag + ct


def _secretbox_open(key, nonce, blob):
    tag, ct = blob[:16], blob[16:]
    stream = _xsalsa20_stream(key, nonce, len(ct) + 32)
    if _poly1305_mac(ct, stream[:32]) != tag:
        return None
    return bytes(a ^ b for a, b in zip(ct, stream[32:32 + len(ct)]))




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


def format_wallet_option(f):
    return os.path.basename(f["dir"].rstrip("/\\"))


def interactive_auto(files):
    """Picker: wallet(s) to extract from. Returns the chosen entries."""
    options = [("All wallets found", None)] + \
              [(format_wallet_option(f), None) for f in files]
    choice = arrow_select("Select wallet:", options, default=0)
    if choice == 0:
        return files
    return [files[choice - 1]]


def manual_pick_path():
    """Native file-picker dialog (tkinter); falls back to typed input.
    Accepts either a .wallet.aes file or a wallet directory."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select the Solflare extension storage folder or record file")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the wallet file (or folder) path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path




# ---------------------------------------------------------------- self-test

# community module ST vector (ver 1 era, password 123123123)
ST_HASH_VER1 = ("$solflare$100000$sGFOKyzuFHv7vdiQPBV/RA==$VAqvKG0JQV6KY9//"
                "5Y5BLdrqSoIGqHAr$K0moadA3RVBLqgAAIsNTV9nuTf+0xydDRvISOYET"
                "uVlzfOZplfMINKG0ZomQRZ2zXg==")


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


def _make_record(password, ver, iterations=100000):
    """A Solflare record-value JSON with a real secretbox blob."""
    salt = bytes(range(16))
    nonce = bytes(range(24))
    key = derive_key(password, ver, salt, iterations)
    pt = b'{"wallets":{"id-1":{"data":{"base":"5abc123"}}}}'
    blob = _secretbox_seal(key, nonce, pt)
    obj = {"data": {"encrypted64": base64.b64encode(blob).decode(),
                    "salt64": base64.b64encode(salt).decode(),
                    "nonce64": base64.b64encode(nonce).decode(),
                    "iterations": iterations, "kdf": "pbkdf2"},
           "locked": True}
    return json.dumps(obj, separators=(",", ":")).encode(), blob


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


def self_test():
    # anchor: community ST vector, ver 1 chain must open the secretbox
    parts = ST_HASH_VER1.split("$")
    iters = int(parts[2])
    salt = base64.b64decode(parts[3])
    nonce = base64.b64decode(parts[4])
    enc = base64.b64decode(parts[5])
    key = derive_key(b"123123123", 1, salt, iters)
    pt = _secretbox_open(key, nonce, enc)
    assert pt == b"test_solflare_mnemonic_seed_words", pt

    # era round-trips: both ver 1 (SHA512+b58) and ver 2 (plain)
    for ver in (1, 2):
        raw, blob = _make_record("solflare-test-pw", ver)
        entries = extract_from_store(b"solflaredata" if ver == 1
                                     else b"walletdata", raw)
        assert len(entries) == 1, (ver, entries)
        h = entries[0]["hash"]
        assert h.startswith("$solflare$%d$100000$" % ver), h
        # prefix emission = exactly 48 bytes
        enc_field = base64.b64decode(h.split("$")[6])
        assert len(enc_field) == 48, len(enc_field)
        # and it is the prefix of the full blob
        assert enc_field == blob[:48]
        # the full key must open the full blob
        key = derive_key(b"solflare-test-pw", ver, bytes(range(16)), 100000)
        assert _secretbox_open(key, bytes(range(24)), blob) is not None
        # wrong password must fail the tag
        bad = derive_key(b"nope", ver, bytes(range(16)), 100000)
        assert _secretbox_open(bad, bytes(range(24)), blob) is None

    # store scan: both record kinds, one hash each, right eras
    raw1, _ = _make_record("solflare-test-pw", 1)
    raw2, _ = _make_record("solflare-test-pw", 2)
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"solflaredata", raw1),
            (b"walletdata", raw2),
        ])
        res = scan_dir(db)
    assert res["note"] is None and len(res["hashes"]) == 2, res
    eras = sorted(h["hash"].split("$")[2] for h in res["hashes"])
    assert eras == ["1", "2"], eras

    # newer version of the same record wins
    raw1b, _ = _make_record("solflare-test-pw2", 1)
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"solflaredata", raw1),
            (b"solflaredata", raw1b),
        ])
        res = scan_dir(db)
    assert len(res["hashes"]) == 1, res

    # xpass instant-unlock: vault opens without cracking, seed extracted
    words = " ".join(["abandon"] * 11 + ["ability"])
    salt = bytes(range(16))
    nonce = bytes(range(24))
    pt_json = ('{"wallets":{"id-1":{"type":"MNEMONIC","data":{"base":"'
               + b58encode(words.encode()) + '"}}}}').encode()
    key = derive_key(b"solflare-test-pw", 1, salt, 100000)
    blob = _secretbox_seal(key, nonce, pt_json)
    obj = {"data": {"encrypted64": base64.b64encode(blob).decode(),
                    "salt64": base64.b64encode(salt).decode(),
                    "nonce64": base64.b64encode(nonce).decode(),
                    "iterations": 100000, "kdf": "pbkdf2"},
           "locked": True}
    raw = json.dumps(obj, separators=(",", ":")).encode()
    rec = parse_record(raw)
    xpass = _pbkdf2_input(b"solflare-test-pw", 1).decode()
    seed = try_xpass_unlock(xpass, rec)
    assert seed == words, seed
    # wrong xpass must not open
    assert try_xpass_unlock(b58encode(hashlib.sha512(b"nope").digest()),
                            rec) is None

    # non-solflare keys and junk values are ignored
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"other-app", b'{"data":{"foo":1}}'),
            (b"solflaredata", b"not json"),
        ])
        res = scan_dir(db)
    assert res["hashes"] == [] and res["note"]

    # Firefox path: synthetic IndexedDB sqlite -> the GPU-verified ver-1 line
    st_parts = ST_HASH_VER1.split("$")
    st_iters = int(st_parts[2])
    st_salt = base64.b64decode(st_parts[3])
    st_nonce = base64.b64decode(st_parts[4])
    st_enc = base64.b64decode(st_parts[5])
    ff_record = {"data": {"encrypted64": st_parts[5], "salt64": st_parts[3],
                          "nonce64": st_parts[4],
                          "iterations": st_iters, "kdf": "pbkdf2"},
                 "locked": True}
    with tempfile.TemporaryDirectory() as td:
        idb = os.path.join(
            td, "profile", "storage", "default",
            "moz-extension+++00000000-0000-0000-0000-000000000000", "idb")
        os.makedirs(idb)
        _write_ff_idb_fixture(os.path.join(idb, "storage.sqlite"),
                              "solflaredata", ff_record)
        rows = list(_read_idb_dir(idb))
    assert len(rows) == 1 and rows[0][0] == "solflaredata", rows
    ff_entries = extract_from_store(
        b"solflaredata",
        json.dumps(extract_json_value(rows[0][1])).encode("utf-8"))
    expected_ff = format_hash(1, st_iters, st_salt, st_nonce, st_enc)
    assert len(ff_entries) == 1 and ff_entries[0]["hash"] == expected_ff, \
        ff_entries
    assert ff_entries[0]["hash"].startswith("$solflare$1$100000$")

    # Firefox structured-clone OBJECT shape (no JSON text inside the blob):
    # field names/values as tagged runs -> sc_fields + _sc_normalize
    def _scf(name, value):
        return (b"\x0d\x18\x08" + name + b"\x01\x13\x00\x00\x11\x40\x20"
                + value + b"\x00\x00")
    sc_blob = (b"\x88\x0a\xa0\x03\x00\x09\x00\x00\x00\xf1\xff\x00\x00\x00\x00\x08"
               b"\x00\xff\xff\x06\x00\x00\x80\x04\x00\xff\xfflocked"
               b"\x00\x00\x01\x00\x00\x00\x02\x00\xff\xff"
               b"\x04\x0d\x18\x0cdata\x01\x2c\x01\x01\x01\x30\x00\x03"
               + _scf(b"kdf", b"pbkdf2")
               + _scf(b"encrypted64", st_parts[5].encode())
               + _scf(b"nonce64", st_parts[4].encode())
               + _scf(b"salt64", st_parts[3].encode())
               + b"iterations" + b"\x00" * 6 + st_iters.to_bytes(4, "little")
               + b"\x03\x00\xff\xff"
               + _scf(b"digest", b"sha256")
               + _scf(b"encoding", b"base64")
               + b"\x00" * 4 + b"\x13\x00\xff\xff")
    sc_obj = extract_json_value(sc_blob)
    assert sc_obj is not None and sc_obj.get("kdf") == "pbkdf2", sc_obj
    assert sc_obj.get("iterations") == st_iters, sc_obj
    sc_norm = _sc_normalize(sc_obj)
    assert json.loads(json.dumps(sc_norm))["data"]["encrypted64"] == st_parts[5]
    sc_rec = parse_record(json.dumps(sc_norm).encode("utf-8"))
    assert sc_rec is not None, sc_norm
    assert sc_rec["iterations"] == st_iters and sc_rec["nonce"] == st_nonce

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isfile(path):
        return [{"path": path, "where": "Solflare", "kind": "file"}]
    if os.path.isdir(path):
        if os.path.isdir(os.path.join(path, "storage", "default")):
            return [{"path": path, "where": "Firefox, %s"
                     % os.path.basename(path), "kind": "firefox"}]
        if os.path.basename(path) == SOLFLARE_EXTENSION_ID or \
                any(n.endswith((".log", ".ldb", ".sst"))
                    for n in os.listdir(path)
                    if os.path.isfile(os.path.join(path, n))):
            return [{"path": path, "where": "Solflare", "kind": "store"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $solflare$ hashes from the Solflare browser "
                    "extension. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific storage directory or record file "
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
            print("error: no Solflare storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = [{"kind": "store", **s} for s in find_stores()]
        if not targets:
            print("No Solflare installations detected on this machine.")
            return 1
    else:
        mode = arrow_select("Select mode:", [
            ("Auto", "(recommended)"),
            ("Manual", None),
        ])
        if mode == 1:
            path = manual_pick_path()
            if not path:
                print("No file selected.")
                return 1
            targets = _targets_from_path(path)
            if targets is None:
                print("error: no Solflare storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = [{"kind": "store", **s} for s in find_stores()]
            if not targets:
                print("No Solflare installations detected on this machine.")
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
    xpass_found = None
    seed_found = None
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            if t.get("kind") == "firefox":
                result = scan_firefox(t["path"])
            elif t.get("kind") == "store":
                result = scan_dir(t["path"])
            else:
                result = scan_file(t["path"])
        for e in result["hashes"]:
            all_hashes.append((t["path"], e["where"], e["hash"], e["mode"]))
        if result["note"]:
            notes.append(result["note"])
        if result.get("xpass"):
            xpass_found = result["xpass"]
        if result.get("seed") and not seed_found:
            seed_found = result["seed"]

    if sys.stdout.isatty():
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in notes:
        print("note: %s" % n, file=sys.stderr)

    if seed_found:
        print()
        print("=" * 60)
        print(" YOUR WALLET IS UNLOCKED (via the stored recovery key)")
        print(" Write down your seed phrase and keep it safe:")
        print()
        print("   %s" % seed_found)
        print("=" * 60)
        if not all_hashes:
            return 0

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
