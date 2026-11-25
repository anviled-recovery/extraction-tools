#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Keplr Wallet extractor — emits $keplr$ / $keplr-scrypt$ hashes.

Keplr (Cosmos, Chainapsis browser extension) has two vault eras:

  * Era B (extension >= v0.12.0, May 2023; VaultService): PBKDF2-HMAC-SHA256
    (4000 iterations, 16-byte salt) wraps a random master key with
    AES-256-CTR; the verifier is SHA256(dk[16:32] || passwordCipher[16:32]).
    Seedless by nature — the plaintext is random KDF material.
    Hash: $keplr$<salt16 hex>$<cipher[16:32] hex>$<mac hex>

  * Era A (legacy <= v0.11.x): ethereum-keystore-v3-lookalike KeyStores
    (keyring/key-store, keyring/key-multi-store): scrypt 131072/8/1 plus
    AES-256-CTR (labeled aes-128-ctr but fed the full 32-byte dk).
    Hash: $keplr-scrypt$<n>*<r>*<p>*<salt hex>*<iv hex>*<first 32 ct bytes hex>

Both lines carry only salt + iv/cipher samples; no seed material.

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
import sys
import tempfile
import threading

MODE_ERA_A = 90029
MODE_ERA_B = 90028
OUTPUT_NAME = "keplr-hash.txt"

KEPLR_EXTENSION_IDS = {
    "dmkamcknogkgcdfhhbddcghachkejeap": "Chrome/Brave",
    "ocodgmmffbkkeecmadcijjhkmeohinei": "Microsoft Edge",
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


# ------------------------------------------------------------------ hashing

def format_hash_era_b(salt_hex, cipher_hex, mac_hex):
    """Era B: $keplr$<salt16 hex>$<cipher[16:32] hex>$<mac hex>."""
    return "$keplr$%s$%s$%s" % (salt_hex, cipher_hex[32:], mac_hex)


def format_hash_era_a(n, r, p, salt_hex, iv_hex, ct_hex):
    """Era A: $keplr-scrypt$<n>*<r>*<p>*<salt>*<iv>*<first 32 ct bytes>."""
    return "$keplr-scrypt$%d*%d*%d*%s*%s*%s" % (
        n, r, p, salt_hex, iv_hex, ct_hex[:64])


def evp_bytes_to_key_md5(password):
    """Unsalted OpenSSL EVP_BytesToKey (MD5): key = d1||d2, iv = d3.
    Used ONLY by --self-test to verify the era-A crypto chain."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    d1 = hashlib.md5(password).digest()
    d2 = hashlib.md5(d1 + password).digest()
    d3 = hashlib.md5(d2 + password).digest()
    return d1 + d2, d3


# ---------------------------------------------------------------- extraction

def _json_layers(value):
    """Decode a chrome.storage record value: an optional 0x01 type byte,
    then JSON — possibly a JSON string inside JSON. A decoded layer that
    is not itself valid JSON is kept as-is (era A values are plain hex
    strings). -> object or None."""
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


def parse_vault_records(values):
    """Era B vault/* triple -> (salt_hex, cipher_hex, mac_hex), or None."""
    salt = values.get("salt")
    cipher = values.get("cipher")
    mac = values.get("mac")
    if not all(isinstance(v, str) for v in (salt, cipher, mac)):
        return None
    if not (re.fullmatch(r"[0-9a-fA-F]{32}", salt)
            and re.fullmatch(r"[0-9a-fA-F]{64}", cipher)
            and re.fullmatch(r"[0-9a-fA-F]{64}", mac)):
        return None
    return salt.lower(), cipher.lower(), mac.lower()


def parse_keystore(obj, notes):
    """One legacy KeyStore object -> a format_hash_era_a tuple, or None."""
    if not isinstance(obj, dict):
        return None
    if obj.get("version") not in ("1", "1.2", 1):
        notes.append("keystore with unsupported version %r" % obj.get("version"))
        return None
    if obj.get("type") == "privateKey":
        notes.append("keystore type privateKey (ct is the whole secret — "
                     "no safe hash)")
        return None
    crypto = obj.get("crypto")
    if not isinstance(crypto, dict):
        notes.append("keystore without a crypto section")
        return None
    kdf = crypto.get("kdf")
    if kdf != "scrypt":
        notes.append("keystore kdf %r (mobile pbkdf2/sha256 variant — "
                     "not supported here)" % (kdf,))
        return None
    if crypto.get("cipher") != "aes-128-ctr":
        notes.append("keystore cipher %r" % (crypto.get("cipher"),))
        return None
    kp = crypto.get("kdfparams")
    if not isinstance(kp, dict):
        return None
    n, r, p = kp.get("n"), kp.get("r"), kp.get("p")
    salt = kp.get("salt") or ""
    iv = (crypto.get("cipherparams") or {}).get("iv") or ""
    ct = crypto.get("ciphertext") or ""
    if not (isinstance(n, int) and isinstance(r, int) and isinstance(p, int)
            and n > 0 and n % 1024 == 0 and r > 0 and p > 0):
        notes.append("keystore with bad scrypt params")
        return None
    if kp.get("dklen") != 32:
        notes.append("keystore dklen != 32")
        return None
    if not (re.fullmatch(r"[0-9a-fA-F]{64}", salt)
            and re.fullmatch(r"[0-9a-fA-F]{32}", iv)
            and re.fullmatch(r"[0-9a-fA-F]+", ct or "x")
            and len(ct) % 2 == 0 and len(ct) >= 66):
        notes.append("keystore with bad salt/iv/ciphertext")
        return None
    return (n, r, p, salt.lower(), iv.lower(), ct.lower())


def parse_keyring_record(value, notes):
    """keyring/key-store (object) or keyring/key-multi-store (array of
    KeyStores) -> list of era-A tuples."""
    obj = _json_layers(value)
    if isinstance(obj, dict):
        one = parse_keystore(obj, notes)
        return [one] if one else []
    if isinstance(obj, list):
        out = []
        for item in obj:
            one = parse_keystore(item, notes)
            if one:
                out.append(one)
        return out
    return []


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
    """Scan a Keplr extension LevelDB directory: vault/* records (era B)
    and keyring/key-store|key-multi-store (era A). The folder is copied
    to a temporary directory first so a running browser's file locks
    cannot break the read."""
    era_b = {}
    era_a = []
    notes = []
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for key, value in leveldb_payloads(tmp):
            if not isinstance(key, bytes):
                continue
            if key.endswith(b"vault/userPasswordSalt"):
                obj = _json_layers(value)
                if isinstance(obj, str):
                    era_b["salt"] = obj
            elif key.endswith(b"vault/passwordCipher"):
                obj = _json_layers(value)
                if isinstance(obj, str):
                    era_b["cipher"] = obj
            elif key.endswith(b"vault/userPasswordMac"):
                obj = _json_layers(value)
                if isinstance(obj, str):
                    era_b["mac"] = obj
            elif key.endswith(b"keyring/key-store") \
                    or key.endswith(b"keyring/key-multi-store"):
                era_a.extend(parse_keyring_record(value, notes))

    entries = []
    seen = set()
    triple = parse_vault_records(era_b)
    if triple is not None:
        h = format_hash_era_b(*triple)
        entries.append({"hash": h, "mode": MODE_ERA_B,
                        "where": "Keplr VaultService (vault/)"})
        seen.add(h)
    elif era_b:
        notes.append("incomplete vault/* records (need salt, cipher, mac)")

    for (n, r, p, salt, iv, ct) in era_a:
        h = format_hash_era_a(n, r, p, salt, iv, ct)
        if h in seen:
            continue
        seen.add(h)
        entries.append({"hash": h, "mode": MODE_ERA_A,
                        "where": "Keplr legacy KeyStore (keyring/)"})

    note = None
    if not entries:
        note = ("%s: no Keplr vault records found (the wallet may be "
                "empty or never set up)" % db_dir)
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
    """-> [{'path', 'where'}] Keplr extension LevelDB directories."""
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
                        if entry.name in KEPLR_EXTENSION_IDS \
                                and os.path.basename(path) == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                found.append({
                                    "path": entry.path,
                                    "where": "%s, %s" % (
                                        KEPLR_EXTENSION_IDS[entry.name],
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
                           firefox_storage_records(FF_WANTED_KEYS)}):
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


FF_WANTED_KEYS = {
    "vault/userPasswordSalt",
    "vault/passwordCipher",
    "vault/userPasswordMac",
    "keyring/key-store",
    "keyring/key-multi-store",
}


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
    """Scan one Firefox profile for Keplr chrome.storage.local records
    (IndexedDB under storage/default/moz-extension+++*/idb/)."""
    era_b = {}
    era_a = []
    notes = []
    for key, data in _firefox_profile_records(profile, FF_WANTED_KEYS):
        if key == "vault/userPasswordSalt":
            obj = _json_layers(extract_json_value(data))
            if isinstance(obj, str):
                era_b["salt"] = obj
        elif key == "vault/passwordCipher":
            obj = _json_layers(extract_json_value(data))
            if isinstance(obj, str):
                era_b["cipher"] = obj
        elif key == "vault/userPasswordMac":
            obj = _json_layers(extract_json_value(data))
            if isinstance(obj, str):
                era_b["mac"] = obj
        else:  # keyring/key-store | keyring/key-multi-store
            era_a.extend(parse_keyring_record(extract_json_value(data), notes))

    entries = []
    seen = set()
    triple = parse_vault_records(era_b)
    if triple is not None:
        h = format_hash_era_b(*triple)
        entries.append({"hash": h, "mode": MODE_ERA_B,
                        "where": "Firefox, %s (VaultService)"
                                 % os.path.basename(profile)})
        seen.add(h)
    elif era_b:
        notes.append("incomplete vault/* records (need salt, cipher, mac)")

    for (n, r, p, salt, iv, ct) in era_a:
        h = format_hash_era_a(n, r, p, salt, iv, ct)
        if h in seen:
            continue
        seen.add(h)
        entries.append({"hash": h, "mode": MODE_ERA_A,
                        "where": "Firefox, %s (legacy KeyStore)"
                                 % os.path.basename(profile)})

    note = None
    if not entries:
        note = ("%s: no Keplr vault records found (the wallet may be "
                "empty or never set up)" % profile)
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
            title="Select the Keplr extension storage folder")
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
# Pure-python AES-256 + GCM (stdlib only) — used ONLY by --self-test to
# verify both crypto chains against the GPU-validated fixtures below.

ST_PASSWORD = "hashcat1"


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
    """AES-256 key schedule (Nk=8) -> 15 round keys (column-major bytes)."""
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


def _aes256_ctr_crypt(key, iv, data):
    """AES-256-CTR with a big-endian 128-bit counter starting at iv."""
    rk = _aes256_key_expand(key)
    out = bytearray()
    counter = int.from_bytes(iv, "big")
    for off in range(0, len(data), 16):
        ks = _aes_encrypt_block(rk, counter.to_bytes(16, "big"))
        chunk = data[off:off + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
        counter = (counter + 1) & ((1 << 128) - 1)
    return bytes(out)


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
    """AES-256-GCM open: data = ciphertext || 16-byte tag, 96- or 128-bit iv.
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
    return b"_" + b"dmkamcknogkgcdfhhbddcghachkejeap" + b"\x00\x01" + name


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


# ---------------------------------------------------------------- fixtures


# ---------------------------------------------------------------- fixtures

ST_PASSWORD = "password"
ST_B_SALT = "00112233445566778899aabbccddeeff"
ST_B_CIPHER_FULL = ("5cb416749cfc1094ef3924df8220e8308932"
                    "03a7b4b5417b58f5504e7059e57f")
ST_B_MAC = "8c832637ed5b3f5a4dc0522e805a7c55e794214e15aace26457782b3139d526f"
ST_B_DK = "a598eb28740b01ccf997c8aa4507d1e781ab030fc4e3d4762ea6c0c5e5981a0c"
ST_B_LINE = ("$keplr$" + ST_B_SALT + "$" + ST_B_CIPHER_FULL[32:]
             + "$" + ST_B_MAC)
ST_A_IV = "f0e1d2c3b4a5968778695a4b3c2d1e0f"
ST_A_CT32 = "200dac6d6f8605563c3986595e162b08386710709fdf51c21e61d1c2999438e6"
ST_A_DK = "02f2d9dfc303157c37b89e3085acdeb382970dd873f6d0850a01998b4ba633af"
ST_A_LINE = ("$keplr-scrypt$131072*8*1*"
             + bytes(range(32)).hex() + "*" + ST_A_IV + "*" + ST_A_CT32)


def self_test():
    # --- pure-python AES sanity: FIPS-197 AES-256 vector
    rk = _aes256_key_expand(bytes(range(32)))
    assert _aes_encrypt_block(rk, bytes.fromhex("00112233445566778899aabbccddeeff")) \
        == bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")

    # --- 1. era B: PBKDF2 4000 + SHA256 verifier (seedless by nature)
    dk = hashlib.pbkdf2_hmac("sha256", ST_PASSWORD.encode(),
                             bytes.fromhex(ST_B_SALT), 4000, 32)
    assert dk.hex() == ST_B_DK, dk.hex()
    cipher_tail = bytes.fromhex(ST_B_CIPHER_FULL[32:])
    assert hashlib.sha256(dk[16:32] + cipher_tail).hexdigest() == ST_B_MAC
    h_b = format_hash_era_b(ST_B_SALT, ST_B_CIPHER_FULL, ST_B_MAC)
    assert h_b == ST_B_LINE, h_b
    bad = hashlib.pbkdf2_hmac("sha256", b"wrong-password",
                              bytes.fromhex(ST_B_SALT), 4000, 32)
    assert hashlib.sha256(bad[16:32] + cipher_tail).hexdigest() != ST_B_MAC

    # --- 2. era A: scrypt 131072/8/1 + AES-256-CTR prefix witness
    dk_a = hashlib.scrypt(ST_PASSWORD.encode(), salt=bytes(range(32)),
                          n=131072, r=8, p=1, dklen=32, maxmem=1 << 30)
    assert dk_a.hex() == ST_A_DK, dk_a.hex()
    pt = _aes256_ctr_crypt(dk_a, bytes.fromhex(ST_A_IV),
                           bytes.fromhex(ST_A_CT32))
    assert pt == b"abandon abandon abandon abandon ", pt
    ks_obj = {"version": "1.2", "type": "mnemonic",
              "crypto": {"cipher": "aes-128-ctr",
                         "cipherparams": {"iv": ST_A_IV},
                         "ciphertext": ST_A_CT32 + "00" * 64,
                         "kdf": "scrypt",
                         "kdfparams": {"salt": bytes(range(32)).hex(),
                                       "dklen": 32, "n": 131072,
                                       "r": 8, "p": 1},
                         "mac": "00" * 32}}
    one = parse_keystore(ks_obj, [])
    assert one is not None, one
    h_a = format_hash_era_a(*one)
    assert h_a == ST_A_LINE, h_a

    # --- 3. record routing: vault triple, key-store, key-multi-store, junk
    triple = parse_vault_records({"salt": ST_B_SALT,
                                  "cipher": ST_B_CIPHER_FULL,
                                  "mac": ST_B_MAC})
    assert triple is not None and triple[0] == ST_B_SALT
    assert parse_vault_records({"salt": ST_B_SALT}) is None
    notes = []
    multi = parse_keyring_record(json.dumps([ks_obj, ks_obj]), notes)
    assert len(multi) == 2, multi
    bad = json.loads(json.dumps(ks_obj))
    bad["type"] = "privateKey"
    assert parse_keystore(bad, notes) is None and notes
    bad = json.loads(json.dumps(ks_obj))
    bad["crypto"]["kdf"] = "pbkdf2"
    assert parse_keystore(bad, notes) is None

    # --- 4. end-to-end through a synthetic LevelDB .log
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (_key(b"vault/userPasswordSalt"),
             b"\x01" + json.dumps(ST_B_SALT).encode()),
            (_key(b"vault/passwordCipher"),
             b"\x01" + json.dumps(ST_B_CIPHER_FULL).encode()),
            (_key(b"vault/userPasswordMac"),
             b"\x01" + json.dumps(ST_B_MAC).encode()),
            (_key(b"keyring/key-multi-store"),
             b"\x01" + json.dumps([ks_obj]).encode()),
        ])
        res = scan_dir(db)
    assert res["note"] is None and len(res["hashes"]) == 2, res
    got = sorted(e["hash"] for e in res["hashes"])
    assert got == sorted([h_b, h_a]), res

    # --- 5. end-to-end through a synthetic Firefox IndexedDB sqlite
    with tempfile.TemporaryDirectory() as td:
        profile = os.path.join(td, "ff.default")
        _write_ff_idb(profile, [
            ("vault/userPasswordSalt", ST_B_SALT),
            ("vault/passwordCipher", ST_B_CIPHER_FULL),
            ("vault/userPasswordMac", ST_B_MAC),
            ("keyring/key-multi-store", [ks_obj]),
        ])
        res = scan_firefox(profile)
    assert res["note"] is None and len(res["hashes"]) == 2, res
    got = sorted(e["hash"] for e in res["hashes"])
    assert got == sorted([h_b, h_a]), res
    assert all(e["where"].startswith("Firefox, ") for e in res["hashes"])

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isdir(path):
        return [{"path": path, "where": "Keplr"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $keplr$/$keplr-scrypt$ hashes from the Keplr "
                    "Wallet browser extension. Offline, read-only.")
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
            print("error: no Keplr storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No Keplr Wallet installations detected on this machine.")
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
                print("error: no Keplr storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No Keplr Wallet installations detected on this machine.")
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
