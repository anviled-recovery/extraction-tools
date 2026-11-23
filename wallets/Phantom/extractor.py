#!/usr/bin/env python3
"""
Anviled Phantom extractor — $phantom$ hashes for the master-key wrapper.

Reads Phantom wallet data from Chromium-based browser profiles on the local
machine and extracts the encrypted master key ("encryptedKey" wrapper) in a
crackable form. Phantom's scheme is two-layer: the user password protects
the master key; the master key protects the vault items. Only the layer that
is bound to the password is extracted here.

- Works with any Chromium browser (Chrome, Edge, Brave, Opera, Vivaldi,
  Yandex, Whale, Arc, ...) and with Firefox (IndexedDB/SQLite and legacy
  JSON storage), across any number of browser profiles
- Two hash notations: scrypt-era vaults as
  $phantom$4096$8$1$<salt>$<nonce>$<encrypted> (base58 fields),
  pbkdf2-era vaults as $phantom$<salt>$<nonce>$<encrypted> (base64 fields)
- Interactive menu by default; no command-line knowledge needed
- Works fully offline, nothing is transmitted anywhere
- Does not modify any browser data (vault folders are copied to a temporary
  directory before reading)
- No third-party dependencies, Python 3.8+

Usage:
    python extractor.py                 interactive menu (recommended)
    python extractor.py --all           extract from everything found
    python extractor.py --dir PATH      scan a manually copied vault folder
    python extractor.py --self-test     verify the output format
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
from urllib.request import pathname2url

LES_NAME = "Local Extension Settings"
MAX_DEPTH = 5
# Directories that never contain extension data — pruning them keeps the
# scan fast (caches can hold thousands of subdirectories).
SKIP_DIRS = {
    "cache", "caches", "cache2", "cachestorage", "code cache", "gpucache",
    "shadercache", "dawngraphitecache", "dawnwebglcache", "service worker",
    "temp", "tmp", "crashpad",
}

PHANTOM_EXTENSION_IDS = [
    ("bfnaelmomeimhlpmgjnjophhpkkoljpa", "Phantom"),  # Chrome Web Store build (all Chromium browsers)
]

# Lowercase directory name -> display label. First path component that
# matches wins; unknown browsers fall back to their folder name.
BROWSER_LABELS = {
    "chrome sxs": "Chrome Canary",
    "chrome": "Google Chrome",
    "microsoft edge": "Microsoft Edge",   # macOS folder name
    "edge": "Microsoft Edge",             # Windows: Microsoft\Edge\User Data
    "brave-browser": "Brave",
    "vivaldi": "Vivaldi",
    "opera stable": "Opera",
    "opera": "Opera",
    "com.operasoftware.opera": "Opera",   # macOS folder name
    "yandexbrowser": "Yandex Browser",
    "whale": "Naver Whale",
    "chromium": "Chromium",
    "arc": "Arc",
}

# Phantom fields are base58-encoded (Solana tooling), unlike MetaMask's
# base64. Quote-escaping tolerance is still needed: the wrapper may be
# stored as a JSON string inside another JSON object (legacy sollet-era
# {"expiry":...,"value":"<escaped json>"} wrappers).
Q = rb'\\*"'
B58 = rb"([1-9A-HJ-NP-Za-km-z]+)"

# The master-key wrapper: "encryptedKey":{ ... "kdf":"scrypt"|"pbkdf2" ... }
# Layer-2 blobs ("content":{...}) are never matched — they are bound to the
# master key, not to the user password.
EK_RE = re.compile(Q + rb'encryptedKey' + Q + rb'\s*:\s*' + rb'\{')

# Legacy direct-seed wrappers (sollet-derived, 2021-2022): a JSON object
# that STARTS with one of the four field names. Master-key wrappers
# ("encryptedKey" ancestor) and layer-2 blobs ("content" ancestor) never
# start with any of them, which keeps the families apart.
DIRECT_START_RES = [
    re.compile(rb'\{' + Q + field + Q + rb'\s*:\s*' + Q + B58 + Q)
    for field in (rb'encrypted', rb'nonce', rb'kdf', rb'salt')
]
KDF_RE = re.compile(Q + rb'kdf' + Q + rb'\s*:\s*' + Q +
                    rb'(scrypt|pbkdf2)' + Q)
ITER_RE = re.compile(Q + rb'iterations' + Q + rb'\s*:\s*(\d+)')
SALT_RE = re.compile(Q + rb'salt' + Q + rb'\s*:\s*' + Q + B58 + Q)
NONCE_RE = re.compile(Q + rb'nonce' + Q + rb'\s*:\s*' + Q + B58 + Q)
ENCRYPTED_RE = re.compile(Q + rb'encrypted' + Q + rb'\s*:\s*' + Q +
                          B58 + Q)

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    """Decode a Bitcoin-style base58 string to bytes."""
    n = 0
    for ch in s:
        n = n * 58 + B58_ALPHABET.index(ch)
    data = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip(B58_ALPHABET[0]))
    return b"\x00" * pad + data


def b58encode(data):
    """Encode bytes as a Bitcoin-style base58 string (test helper)."""
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58_ALPHABET[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return B58_ALPHABET[0] * pad + out


# ---------------------------------------------------------------- discovery

def path_parts(path):
    """Split a path into components, accepting both / and \\ separators."""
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
        roots = []
    return [r for r in roots if os.path.isdir(r)]


def find_les_dirs():
    """Breadth-first search for every directory named 'Local Extension
    Settings' (one per browser profile), up to MAX_DEPTH levels deep."""
    found = []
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
                        if name == LES_NAME:
                            found.append(entry.path)
                        elif name.lower() not in SKIP_DIRS:
                            stack.append((entry.path, depth + 1))
            except OSError:
                continue
    return sorted(set(found))


def browser_label_for(les_path):
    """Human-readable browser name for a 'Local Extension Settings' path."""
    parts = path_parts(les_path)
    lowered = [p.lower() for p in parts]
    for p in lowered:
        if p in BROWSER_LABELS:
            return BROWSER_LABELS[p]
    if "user data" in lowered:
        i = lowered.index("user data")
        if i > 0:
            return parts[i - 1]
    if len(parts) >= 2 and lowered[-1] == LES_NAME.lower():
        return parts[-2]
    return parts[-1] if parts else les_path


def read_profile_names(profile_dir):
    """Map profile folder names ('Profile 1') to display names ('Work')
    using the browser's 'Local State' JSON, if readable."""
    for base in (profile_dir, os.path.dirname(profile_dir)):
        local_state = os.path.join(base, "Local State")
        if not os.path.isfile(local_state):
            continue
        try:
            with open(local_state, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        cache = data.get("profile", {}).get("info_cache", {})
        names = {}
        for folder, info in cache.items():
            if isinstance(info, dict):
                name = info.get("name") or info.get("gaia_name")
                if name:
                    names[folder] = name
        if names:
            return names
    return {}


def find_installations():
    """Every Phantom installation on this machine:
    {path, browser, profile_folder, profile_name, extension}."""
    installs = []
    for les in find_les_dirs():
        profile_dir = os.path.dirname(les)
        profile_folder = os.path.basename(profile_dir)
        names = None  # loaded lazily, only if Phantom is actually present
        for ext_id, ext_name in PHANTOM_EXTENSION_IDS:
            path = os.path.join(les, ext_id)
            if os.path.isdir(path):
                if names is None:
                    names = read_profile_names(profile_dir)
                extra = []
                # v3.5-v4.2 (2017-2018): vault lived in window.localStorage,
                # which Chromium also keeps as LevelDB.
                legacy = os.path.join(profile_dir, "Local Storage", "leveldb")
                if os.path.isdir(legacy):
                    extra.append(legacy)
                # v13.26+ (2026+): the PersistenceManager also backs up the
                # KeyringController state (with the vault) into IndexedDB,
                # which is LevelDB too.
                idb = os.path.join(profile_dir, "IndexedDB",
                                   "chrome-extension_%s_0.indexeddb.leveldb"
                                   % ext_id)
                if os.path.isdir(idb):
                    extra.append(idb)
                installs.append({
                    "path": path,
                    "extra_dirs": extra,
                    "browser": browser_label_for(les),
                    "profile_folder": profile_folder,
                    "profile_name": names.get(profile_folder),
                    "extension": ext_name,
                })
    installs.extend(find_firefox_installations())
    return installs


# ---------------------------------------------------------------- leveldb
#
# Minimal dependency-free LevelDB reader. Chromium's extension storage keeps
# recent writes in the uncompressed .log (WriteBatch records, fragmented
# across 32 KiB blocks) and compacted data in .ldb tables (SSTable format,
# data blocks usually Snappy-compressed). Both must be readable: an old
# vault lives almost exclusively in the compressed .ldb blocks.

LOG_BLOCK_SIZE = 32768
SSTABLE_MAGIC = 0xDB4775248B80FB57


def _varint(data, pos):
    """Read a base-128 varint; returns (value, new_pos)."""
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


def _varint_bytes(value):
    """Encode a non-negative int as a base-128 varint (test helper)."""
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def snappy_decompress(data):
    """Decompress a raw (unframed) Snappy stream."""
    _, pos = _varint(data, 0)  # preamble: uncompressed length (informational)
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
            for _ in range(length):  # byte-wise: handles overlapping copies
                out.append(out[-offset])
    return bytes(out)


def _snappy_literal(data):
    """Encode data as a valid literal-only Snappy stream (test helper)."""
    out = bytearray(_varint_bytes(len(data)))
    pos = 0
    while pos < len(data):
        chunk = data[pos:pos + 65536]
        pos += len(chunk)
        n = len(chunk) - 1
        if n < 60:
            out.append(n << 2)
        elif n <= 0xFF:
            out.append(60 << 2)
            out.append(n)
        else:
            out.append(61 << 2)
            out += n.to_bytes(2, "little")
        out += chunk
    return bytes(out)


def _read_block(data, offset, size):
    """Read and (if needed) decompress one SSTable block."""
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
            _, pos = _varint(block, pos)      # shared key prefix length
            non_shared, pos = _varint(block, pos)
            vlen, pos = _varint(block, pos)
            pos += non_shared                  # skip key delta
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
        return  # not a (or a truncated) sstable — skip silently
    try:
        footer = data[-48:-8]
        _, p = _varint(footer, 0)            # metaindex handle: offset
        _, p = _varint(footer, p)            # metaindex handle: size
        idx_off, p = _varint(footer, p)      # index handle: offset
        idx_size, p = _varint(footer, p)     # index handle: size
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
            # record header: CRC32C (4 bytes) + length (2) + type (1)
            length = int.from_bytes(block[pos + 4:pos + 6], "little")
            rtype = block[pos + 6]
            pos += 7
            if rtype == 0 and length == 0:
                break  # zero padding at the end of a block
            if pos + length > len(block):
                break  # truncated record
            payload = block[pos:pos + length]
            pos += length
            if rtype == 1:      # FULL
                yield bytes(payload)
                fragments = []
            elif rtype == 2:    # FIRST
                fragments = [payload]
            elif rtype == 3:    # MIDDLE
                if fragments:
                    fragments.append(payload)
            elif rtype == 4:    # LAST
                if fragments:
                    fragments.append(payload)
                    yield b"".join(fragments)
                    fragments = []


def writebatch_values(record):
    """All values stored by a WriteBatch log record."""
    if len(record) < 12:
        return
    pos = 12  # skip 8-byte sequence number + 4-byte record count
    try:
        while pos < len(record):
            rtype = record[pos]
            pos += 1
            klen, pos = _varint(record, pos)
            pos += klen
            if rtype == 1:      # kTypeValue
                vlen, pos = _varint(record, pos)
                yield bytes(record[pos:pos + vlen])
                pos += vlen
            elif rtype == 0:    # kTypeDeletion
                continue
            else:
                break
    except (ValueError, IndexError):
        return


# ---------------------------------------------------------------- firefox

PHANTOM_MARKERS = (b"phantom-labs", b"encryptedKey")


def firefox_roots():
    system = platform.system()
    home = os.path.expanduser("~")
    if system == "Windows":
        appdata = os.environ.get("APPDATA",
                                 os.path.join(home, "AppData", "Roaming"))
        return [os.path.join(appdata, "Mozilla", "Firefox")]
    if system == "Darwin":
        return [os.path.join(home, "Library", "Application Support", "Firefox")]
    return []


def profiles_ini_names(root):
    """Map profile folder names to display names from profiles.ini."""
    names = {}
    try:
        with open(os.path.join(root, "profiles.ini"),
                  "r", encoding="utf-8", errors="replace") as f:
            current = {}
            for line in f:
                line = line.strip()
                if line.startswith("[") and line.endswith("]"):
                    if current.get("Path") and current.get("Name"):
                        names[os.path.basename(current["Path"])] = \
                            current["Name"]
                    current = {}
                elif "=" in line:
                    k, _, v = line.partition("=")
                    current[k] = v
            if current.get("Path") and current.get("Name"):
                names[os.path.basename(current["Path"])] = current["Name"]
    except OSError:
        pass
    return names


def sniffs_phantom(path):
    """Cheap content check: does any file here mention Phantom internals?
    Used to pick Phantom's storage among all extensions, since the
    per-install extension UUID is not cheaply resolvable."""
    try:
        names = os.listdir(path)
    except OSError:
        return False
    for name in names:
        fpath = os.path.join(path, name)
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, "rb") as f:
                blob = f.read()
        except OSError:
            continue
        if any(m in blob for m in PHANTOM_MARKERS):
            return True
    return False


def find_firefox_installations():
    """Phantom installations in Firefox profiles.

    Firefox keeps storage.local in IndexedDB (SQLite) under
    storage/default/moz-extension+++<uuid>/idb; Firefox < 79 used plain JSON
    files at browser-extension-data/<id>/storage.js. The per-install UUID is
    resolved by content sniffing, not by id lookup."""
    installs = []
    for root in firefox_roots():
        profiles_dir = os.path.join(root, "Profiles")
        if not os.path.isdir(profiles_dir):
            continue
        names = profiles_ini_names(root)
        try:
            profiles = [d for d in os.listdir(profiles_dir)
                        if os.path.isdir(os.path.join(profiles_dir, d))]
        except OSError:
            continue
        for prof in profiles:
            pdir = os.path.join(profiles_dir, prof)
            paths = []
            bed = os.path.join(pdir, "browser-extension-data")
            if os.path.isdir(bed):
                try:
                    ext_dirs = os.listdir(bed)
                except OSError:
                    ext_dirs = []
                for ext_dir in ext_dirs:
                    candidate = os.path.join(bed, ext_dir)
                    if os.path.isdir(candidate) and sniffs_phantom(candidate):
                        paths.append(candidate)
            storage_default = os.path.join(pdir, "storage", "default")
            if os.path.isdir(storage_default):
                try:
                    origins = os.listdir(storage_default)
                except OSError:
                    origins = []
                for origin in origins:
                    if not origin.startswith("moz-extension+++"):
                        continue
                    idb = os.path.join(storage_default, origin, "idb")
                    if os.path.isdir(idb) and sniffs_phantom(idb):
                        paths.append(idb)
            if paths:
                installs.append({
                    "path": paths[0],
                    "extra_dirs": paths[1:],
                    "browser": "Firefox",
                    "profile_folder": prof,
                    "profile_name": names.get(prof),
                    "extension": "Phantom",
                })
    return installs


def sqlite_blobs(path):
    """Text/blob values from every table of a SQLite database, read via the
    stdlib sqlite3 module (Firefox IndexedDB storage)."""
    try:
        con = sqlite3.connect("file:%s?mode=ro" % pathname2url(path), uri=True)
    except sqlite3.Error:
        return
    try:
        tables = [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        for t in tables:
            try:
                rows = con.execute('SELECT * FROM "%s"' % t.replace('"', '""'))
                for row in rows:
                    for val in row:
                        if isinstance(val, bytes):
                            yield val
                        elif isinstance(val, str):
                            yield val.encode("utf-8", "replace")
            except sqlite3.Error:
                continue
    finally:
        con.close()


# ---------------------------------------------------------------- extraction

def copy_to_temp(src_dir, dst):
    """Copy a (possibly locked) vault folder, including subdirectories such as
    'lost/' (LevelDB repair leftovers); returns the list of file paths that
    could not be copied."""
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


def extract_encrypted_keys(blob):
    """Find encryptedKey (master-key) wrappers in raw bytes.

    Only layer-1 wrappers are collected; layer-2 "content" blobs (ed./seed./
    client-jwt/auth2 keys) are bound to the master key, not to the user
    password, so they are never matched by EK_RE. Field pairing is bounded
    by the next wrapper start, so multiple wrappers in one blob do not get
    cross-paired.
    """
    wrappers = []
    matches = list(EK_RE.finditer(blob))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(blob)
        window = blob[m.end():min(m.end() + 4096, end)]
        kdf_m = KDF_RE.search(window)
        salt_m = SALT_RE.search(window)
        nonce_m = NONCE_RE.search(window)
        enc_m = ENCRYPTED_RE.search(window)
        if not (kdf_m and salt_m and nonce_m and enc_m):
            continue
        iter_m = ITER_RE.search(window)
        wrappers.append({
            "kdf": kdf_m.group(1).decode(),
            "iterations": int(iter_m.group(1)) if iter_m else None,
            "salt": salt_m.group(1),
            "nonce": nonce_m.group(1),
            "encrypted": enc_m.group(1),
        })
    return wrappers


B58_RUN_RE = re.compile(rb"[1-9A-HJ-NP-Za-km-z]{18,}")


def extract_structured_wrappers(blob):
    """Firefox IndexedDB (structured-clone) wrappers.

    There the wrapper is a real object, not a JSON string: 'encryptedKey' as
    a plain field name, and each field serialized as
    [u8 declared length][2-4 framing bytes][optional pad char][value].
    The pad char can itself be in the base58 alphabet, so greedy runs
    overcapture it; the declared length byte (found by scanning back from
    the run) is the ground truth, and the value is right-aligned to it.
    Fields are classified by decoded length: <=17 bytes = salt, 24 = nonce,
    >=32 = encrypted payload. 'kdf' is a plain word that is absent in some
    framing versions (defaulting to scrypt, the current era).
    """
    wrappers = []
    matches = list(re.finditer(rb"encryptedKey", blob))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(blob)
        window = blob[m.end():min(m.end() + 600, end)]
        cands = []
        for cm in B58_RUN_RE.finditer(window):
            run = cm.group(0)
            declared = None
            for back in range(1, 7):
                pos = cm.start() - back
                if pos < 0:
                    break
                b = window[pos]
                if len(run) - 1 <= b <= len(run):
                    declared = b
                    break
            if declared is None:
                continue
            value = run[len(run) - declared:]
            try:
                raw = b58decode(value.decode())
            except Exception:
                continue
            cands.append((raw, value))
        salt = next((v for raw, v in cands if len(raw) <= 17), None)
        nonce = next((v for raw, v in cands if len(raw) == 24), None)
        encrypted = next((v for raw, v in cands if len(raw) >= 32), None)
        if not (salt and nonce and encrypted):
            continue
        kdf = "pbkdf2" if b"pbkdf2" in window else "scrypt"
        wrappers.append({
            "kdf": kdf,
            "iterations": None,
            "salt": salt,
            "nonce": nonce,
            "encrypted": encrypted,
        })
    return wrappers


def _json_object_end(blob, start):
    """End offset of the JSON object starting at blob[start] ('{')."""
    depth = 0
    for i in range(start, len(blob)):
        c = blob[i:i + 1]
        if c == b'{':
            depth += 1
        elif c == b'}':
            depth -= 1
            if depth == 0:
                return i + 1
    return None


def extract_direct_wrappers(blob):
    """Legacy direct-seed wrappers (sollet-derived, 2021-2022).

    Shape: {"encrypted":"...","nonce":"...","kdf":"pbkdf2","salt":"...",
    "iterations":N,"digest":"..."} — plain (sollet's locked/unlocked keys)
    or escaped inside an {"expiry":...,"value":"..."} / {"value":"..."}
    envelope (encryptedMnemonic / encryptedSeedAndMnemonic storage keys).

    IDEOLOGY: these wrappers hold the encrypted SEED. Only the first 16
    bytes of ciphertext may ever leave the machine — truncation happens at
    format time (see format_hash), never the full blob.
    """
    wrappers = []
    starts = set()
    for rx in DIRECT_START_RES:
        for m in rx.finditer(blob):
            starts.add(m.start())
    for start in sorted(starts):
        end = _json_object_end(blob, start)
        if end is None:
            continue
        raw_json = blob[start:end]
        text = raw_json.replace(b'\\"', b'"').replace(b'\\\\', b'\\')
        try:
            obj = json.loads(text.decode('utf-8', 'replace'))
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(obj, dict):
            continue
        if str(obj.get('kdf', '')).lower() != 'pbkdf2':
            continue
        try:
            wrappers.append({
                'kdf': 'pbkdf2',
                'direct': True,
                'iterations': int(obj['iterations']),
                'salt': obj['salt'].encode(),
                'nonce': obj['nonce'].encode(),
                'encrypted': obj['encrypted'].encode(),
            })
        except (KeyError, TypeError, ValueError):
            continue
    return wrappers


def dedupe(wrappers):
    """Drop duplicate wrappers, keeping the order they were found."""
    seen = set()
    out = []
    for v in wrappers:
        key = (v["salt"], v["nonce"], v["encrypted"])
        if key not in seen:
            seen.add(key)
            out.append(v)
    return out


def format_hash(wrapper):
    """Build the $phantom$ hash line; raises ValueError on bad/unknown data."""
    def decode(field):
        try:
            return b58decode(wrapper[field].decode())
        except Exception:
            raise ValueError("invalid base58 in '%s'" % field)

    if len(decode("nonce")) != 24:
        raise ValueError("nonce is not 24 bytes (XSalsa20-Poly1305)")
    kdf = wrapper["kdf"]
    if kdf == "scrypt":
        # scrypt params are fixed in the extension code (4096/8/1); the
        # wrapper's "iterations" field is vestigial for scrypt vaults
        return "$phantom$4096$8$1$%s$%s$%s" % (
            wrapper["salt"].decode(), wrapper["nonce"].decode(),
            wrapper["encrypted"].decode())
    if kdf == "pbkdf2":
        enc = base64.b64encode
        ct_raw = decode("encrypted")
        if wrapper.get("direct"):
            # direct vaults hold the encrypted SEED — only the first 16
            # bytes of ciphertext ever leave the machine (no tag included).
            # secretbox blob layout is [16-byte MAC tag || ciphertext], so
            # the first 16 ct bytes start at offset 16.
            if len(ct_raw) < 32:
                raise ValueError("ciphertext too short to truncate")
            ct_out = ct_raw[16:32]
        else:
            # master-key wrappers hold random KDF key material, not the
            # seed — the full ciphertext+tag may leave the machine
            ct_out = ct_raw
        return "$phantom$%s$%s$%s" % (enc(decode("salt")).decode(),
                                      enc(decode("nonce")).decode(),
                                      enc(ct_out).decode())
    raise ValueError("unknown kdf %r" % kdf)


def scan_directory(src_dir, label):
    """Copy src_dir to a temp dir, scan for master-key wrappers; returns
    (hashes, warnings).

    Every file is scanned in up to three ways: raw bytes (uncompressed .log
    and loose JSON), decompressed .ldb data blocks, and reassembled .log
    WriteBatch values. Wrappers are deduplicated across the whole folder,
    since compaction leaves the same record in both .log and .ldb.
    """
    wrappers = []
    warnings = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(src_dir, tmp)
        if failures:
            warnings.append(
                "%s: could not copy %s — close the browser and run again"
                % (label, ", ".join(failures)))
        for root, _dirs, files in os.walk(tmp):
            for name in sorted(files):
                if name == "LOCK":
                    continue
                path = os.path.join(root, name)
                try:
                    with open(path, "rb") as f:
                        raw = f.read()
                except OSError:
                    continue
                blobs = [raw]
                if name.endswith((".ldb", ".sst")):
                    blobs.extend(sstable_payloads(path))
                elif name.endswith(".log"):
                    for record in log_record_payloads(path):
                        blobs.extend(writebatch_values(record))
                elif name.endswith(".sqlite"):
                    blobs.extend(sqlite_blobs(path))
                for blob in blobs:
                    wrappers.extend(extract_encrypted_keys(blob))
                    wrappers.extend(extract_structured_wrappers(blob))
                    wrappers.extend(extract_direct_wrappers(blob))
    hashes = []
    for v in dedupe(wrappers):
        try:
            hashes.append((label, v, format_hash(v)))
        except ValueError as e:
            warnings.append("%s: skipped a wrapper (%s)" % (label, e))
    return hashes, warnings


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


def format_profile_option(inst):
    label = inst["profile_folder"]
    if inst["profile_name"]:
        label += ' ("%s")' % inst["profile_name"]
    return label


def interactive_auto(installs):
    """Two-step menu: browser, then profile. Returns a list of vault paths."""
    browsers = []
    for inst in installs:
        if inst["browser"] not in browsers:
            browsers.append(inst["browser"])
    browser = browsers[arrow_select(
        "Select browser with Phantom:", [(b, None) for b in browsers])]
    profs = [i for i in installs if i["browser"] == browser]
    options = [("All profiles of this browser", None)] + \
              [(format_profile_option(p), None) for p in profs]
    choice = arrow_select("Select profile:", options, default=0)
    if choice == 0:
        return profs
    return [profs[choice - 1]]


def manual_pick_folder():
    """Native folder-picker dialog (tkinter); falls back to typed input."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askdirectory(
            title="Select the folder containing the LevelDB files")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the folder path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

def self_test():
    # --- base58 round-trip ---
    for raw in (b"\x00\x00\x01", b"\x11" * 16, b"\x22" * 24, b"\x33" * 48):
        assert b58decode(b58encode(raw)) == raw

    # --- hash notations ---
    salt_b58 = b58encode(b"\x11" * 16).encode()
    nonce_b58 = b58encode(b"\x22" * 24).encode()
    # non-uniform ct: [tag 16B || ct 32B] — truncation must take the ct part
    ct_b58 = b58encode(b"\x33" * 16 + b"\x44" * 32).encode()
    wrapper = {"kdf": "scrypt", "iterations": 10000,
               "salt": salt_b58, "nonce": nonce_b58, "encrypted": ct_b58}
    expected_scrypt = "$phantom$4096$8$1$%s$%s$%s" % (
        salt_b58.decode(), nonce_b58.decode(), ct_b58.decode())
    assert format_hash(wrapper) == expected_scrypt

    enc = base64.b64encode
    expected_pbkdf2 = "$phantom$%s$%s$%s" % (
        enc(b"\x11" * 16).decode(), enc(b"\x22" * 24).decode(),
        enc(b"\x33" * 16 + b"\x44" * 32).decode())
    assert format_hash(dict(wrapper, kdf="pbkdf2")) == expected_pbkdf2

    try:
        format_hash(dict(wrapper, kdf="argon2"))
        assert False, "unknown kdf must be rejected"
    except ValueError:
        pass
    try:
        format_hash(dict(wrapper, nonce=b58encode(b"\x22" * 12).encode()))
        assert False, "non-24-byte nonce must be rejected"
    except ValueError:
        pass

    # Browser labels: known browsers and the unknown-browser fallback.
    assert browser_label_for(r"C:\Users\x\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings") == "Google Chrome"
    assert browser_label_for(r"C:\Users\x\AppData\Roaming\Opera Software\Opera Stable\Local Extension Settings") == "Opera"
    assert browser_label_for(r"C:\Users\x\AppData\Local\Vivaldi\User Data\Default\Local Extension Settings") == "Vivaldi"
    assert browser_label_for(r"C:\Users\x\AppData\Local\Yandex\YandexBrowser\User Data\Profile 1\Local Extension Settings") == "Yandex Browser"
    assert browser_label_for("/Users/x/Library/Application Support/BraveSoftware/Brave-Browser/Default/Local Extension Settings") == "Brave"
    assert browser_label_for(r"C:\Users\x\AppData\Local\FutureBrowser\User Data\Default\Local Extension Settings") == "FutureBrowser"

    # Profile display names from a 'Local State' JSON.
    with tempfile.TemporaryDirectory() as t:
        prof = os.path.join(t, "Profile 7")
        os.makedirs(prof)
        with open(os.path.join(t, "Local State"), "w", encoding="utf-8") as f:
            json.dump({"profile": {"info_cache": {"Profile 7": {"name": "Test"}}}}, f)
        assert read_profile_names(prof).get("Profile 7") == "Test"

    # --- wrapper search in raw bytes ---
    wrapper_json = (b'{"encryptedKey":{"digest":"sha256","encrypted":"' +
                    ct_b58 + b'","iterations":10000,"kdf":"scrypt","nonce":"' +
                    nonce_b58 + b'","salt":"' + salt_b58 + b'"},"version":1}')

    # plain wrapper
    found = extract_encrypted_keys(b"noise" + wrapper_json + b"noise")
    assert len(found) == 1 and format_hash(found[0]) == expected_scrypt

    # escaped wrapper inside a legacy {"expiry":...,"value":"..."} envelope
    legacy = (b'{"expiry":12345,"value":"' +
              wrapper_json.replace(b'"', b'\\"') + b'"}')
    found = extract_encrypted_keys(legacy)
    assert len(found) == 1 and format_hash(found[0]) == expected_scrypt

    # layer-2 "content" blobs must be ignored
    layer2 = (b'{"content":{"digest":"sha256","encrypted":"' + ct_b58 +
              b'","nonce":"' + nonce_b58 + b'","salt":"' + salt_b58 +
              b'"},"version":1}')
    assert extract_encrypted_keys(b"noise" + layer2) == []

    # --- legacy direct (sollet) wrappers: truncated to 16 ct bytes ---
    direct_json = (b'{"encrypted":"' + ct_b58 + b'","nonce":"' + nonce_b58 +
                   b'","kdf":"pbkdf2","salt":"' + salt_b58 +
                   b'","iterations":10000,"digest":"sha256"}')
    expected_direct = "$phantom$%s$%s$%s" % (
        enc(b"\x11" * 16).decode(), enc(b"\x22" * 24).decode(),
        enc(b"\x44" * 16).decode())
    found = extract_direct_wrappers(b"noise" + direct_json + b"noise")
    assert len(found) == 1 and format_hash(found[0]) == expected_direct

    # escaped inside a legacy envelope {"expiry":...,"value":"..."}
    envelope = (b'{"expiry":12345,"value":"' +
                direct_json.replace(b'"', b'\\"') + b'"}')
    found = extract_direct_wrappers(envelope)
    assert len(found) == 1 and format_hash(found[0]) == expected_direct

    # different field order (nonce-first): must be found the same way
    alt_json = (b'{"nonce":"' + nonce_b58 + b'","kdf":"pbkdf2","salt":"' +
                salt_b58 + b'","iterations":10000,"encrypted":"' + ct_b58 +
                b'","digest":"sha256"}')
    found = extract_direct_wrappers(b"noise" + alt_json + b"noise")
    assert len(found) == 1 and format_hash(found[0]) == expected_direct

    # master-key and layer-2 wrappers must NOT match the direct path
    assert extract_direct_wrappers(b"noise" + wrapper_json) == []
    assert extract_direct_wrappers(b"noise" + layer2) == []

    # structured-clone (Firefox IndexedDB): [u8 declared length][2 framing
    # bytes][pad char that may be in base58][value of declared length];
    # the pad is swallowed by the greedy b58 run and right-aligned away
    def sc_field(value, pad):
        return bytes([len(value)]) + b"\x0d\x10" + pad + value

    sc_blob = (b"\xff\xffbinary-noise" + b"encryptedKey" + b"\x01\x02\x03" +
               sc_field(salt_b58, b"d") + b"\x00" +
               sc_field(nonce_b58, b"J") + b"\x00" +
               b"kdf" + b"\x06 scrypt" + b"\x00" +
               sc_field(ct_b58, b"C") + b"\x00\xff\xff")
    found = extract_structured_wrappers(sc_blob)
    assert len(found) == 1 and format_hash(found[0]) == expected_scrypt

    # --- LevelDB pipeline: snappy, .log, .ldb ---

    # Snappy: literal round-trip and a copy operation
    # (stream: length=7, literal "abc", copy offset=3 length=4 -> "abcabca").
    assert snappy_decompress(_snappy_literal(wrapper_json)) == wrapper_json
    assert snappy_decompress(b"\x07\x08abc\x01\x03") == b"abcabca"

    # .log: a small WriteBatch fits one FULL record; a big one (>32 KiB) is
    # fragmented across two 32 KiB blocks as FIRST+LAST.
    small_batch = (b"\x00" * 12 + b"\x01" + _varint_bytes(1) + b"k" +
                   _varint_bytes(len(wrapper_json)) + wrapper_json)
    junk = b"\xAA" * 40000
    big_batch = (b"\x00" * 12 +
                 b"\x01" + _varint_bytes(3) + b"jnk" +
                 _varint_bytes(len(junk)) + junk +
                 b"\x01" + _varint_bytes(1) + b"k" +
                 _varint_bytes(len(wrapper_json)) + wrapper_json)

    def log_record(rtype, payload):
        return b"\x00" * 4 + len(payload).to_bytes(2, "little") + \
               bytes([rtype]) + payload

    first = big_batch[:LOG_BLOCK_SIZE - 7]
    last = big_batch[LOG_BLOCK_SIZE - 7:]
    log_full = (log_record(1, small_batch) +
                b"\x00" * (LOG_BLOCK_SIZE - 7 - len(small_batch)))
    log_fragmented = (log_record(2, first) + log_record(4, last) +
                      b"\x00" * (LOG_BLOCK_SIZE - 7 - len(last)))

    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "000001.log")
        with open(p, "wb") as f:
            f.write(log_full)
        records = list(log_record_payloads(p))
        assert len(records) == 1 and records[0] == small_batch
        values = list(writebatch_values(records[0]))
        assert values == [wrapper_json]

        p = os.path.join(t, "000002.log")
        with open(p, "wb") as f:
            f.write(log_fragmented)
        records = list(log_record_payloads(p))
        assert len(records) == 1 and records[0] == big_batch
        values = list(writebatch_values(records[0]))
        assert values == [junk, wrapper_json]
        assert extract_encrypted_keys(values[1])

    # .ldb: one Snappy-compressed data block containing the vault,
    # referenced by a one-entry index block.
    data_block_plain = b"key-noise" + wrapper_json + b"more-noise"
    data_block_comp = _snappy_literal(data_block_plain)
    index_value = _varint_bytes(0) + _varint_bytes(len(data_block_comp))
    key = b"idx"
    index_entry = (_varint_bytes(0) + _varint_bytes(len(key)) +
                   _varint_bytes(len(index_value)) + key + index_value)
    index_block = index_entry + b"\x00" * 4 + (1).to_bytes(4, "little")
    idx_off = len(data_block_comp) + 5
    footer = (_varint_bytes(0) + _varint_bytes(0) +
              _varint_bytes(idx_off) + _varint_bytes(len(index_block)))
    footer += b"\x00" * (40 - len(footer)) + SSTABLE_MAGIC.to_bytes(8, "little")
    sst = (data_block_comp + b"\x01" + b"\x00" * 4 +
           index_block + b"\x00" * 5 + footer)

    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "000003.ldb")
        with open(p, "wb") as f:
            f.write(sst)
        payloads = list(sstable_payloads(p))
        assert len(payloads) == 1 and payloads[0] == data_block_plain
        assert extract_encrypted_keys(payloads[0])

    # End-to-end through scan_directory: a .log holding the wrapper must
    # yield exactly the expected hash line.
    batch = (b"\x00" * 12 + b"\x01" + _varint_bytes(1) + b"k" +
             _varint_bytes(len(wrapper_json)) + wrapper_json)
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "000001.log")
        with open(p, "wb") as f:
            f.write(log_record(1, batch) +
                    b"\x00" * (LOG_BLOCK_SIZE - 7 - len(batch)))
        hashes, warnings = scan_directory(t, "test")
        assert [e[2] for e in hashes] == [expected_scrypt]

    # Firefox: the wrapper must be found inside a SQLite (IndexedDB) database.
    with tempfile.TemporaryDirectory() as t:
        db = os.path.join(t, "1.sqlite")
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE object_data (id INTEGER PRIMARY KEY, "
                    "data BLOB)")
        con.execute("INSERT INTO object_data VALUES (1, ?)",
                    (sqlite3.Binary(b"state-noise" + wrapper_json),))
        con.commit()
        con.close()
        blobs = list(sqlite_blobs(db))
        assert any(extract_encrypted_keys(b) for b in blobs)

    # Firefox: profiles.ini name mapping and Phantom storage sniffing.
    with tempfile.TemporaryDirectory() as t:
        with open(os.path.join(t, "profiles.ini"), "w",
                  encoding="utf-8") as f:
            f.write("[Profile0]\nName=Work\n"
                    "Path=Profiles/abc.default-release\n")
        assert profiles_ini_names(t).get("abc.default-release") == "Work"
        idb = os.path.join(t, "moz-extension+++some-uuid", "idb")
        os.makedirs(idb)
        with open(os.path.join(idb, "1.sqlite"), "wb") as f:
            f.write(b"binary-noise phantom-labs.encryption.encryptionKey "
                    b"more-noise")
        assert sniffs_phantom(idb)
        assert not sniffs_phantom(t)

    print("self-test OK")


# ---------------------------------------------------------------- main

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $phantom$ hashes from local Phantom master-key "
                    "wrappers. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a manually copied vault folder instead of "
                             "the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected Phantom installation "
                             "without prompting")
    parser.add_argument("--output", metavar="FILE", default=None,
                        help="where to save the result (default: phantom-hash.txt "
                             "next to the script)")
    parser.add_argument("--self-test", action="store_true",
                        help="verify the output format and exit")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    if args.dir:
        if not os.path.isdir(args.dir):
            print("error: %s is not a directory" % args.dir, file=sys.stderr)
            return 1
        targets = [args.dir]
    elif args.all:
        installs = find_installations()
        if not installs:
            print("No Phantom installations detected on this machine.")
            return 1
        targets = [d for i in installs for d in [i["path"]] + i["extra_dirs"]]
    else:
        mode = arrow_select("Select mode:", [
            ("Auto", "(recommended)"),
            ("Manual", None),
        ])
        if mode == 1:
            path = manual_pick_folder()
            if not path:
                print("No folder selected.")
                return 1
            targets = [path]
        else:
            installs = find_installations()
            if not installs:
                print("No Phantom installations detected on this machine.")
                print("If Phantom lives in a portable or unusual browser, "
                      "run again and choose Manual — or contact us.")
                return 1
            chosen = interactive_auto(installs)
            targets = [d for i in chosen
                       for d in [i["path"]] + i["extra_dirs"]]

    all_hashes = []
    all_warnings = []
    print()
    scan_rows = 1  # the blank separator row above the whole scanning block
    for t in targets:
        with Spinner("Scanning %s" % t) as sp:
            scan_rows += sp.rows  # boxed spinner: cursor ends below the box
            hashes, warnings = scan_directory(t, t)
        all_hashes.extend(hashes)
        all_warnings.extend(warnings)

    if sys.stdout.isatty():
        # erase the whole scanning block (the cursor sits one row below it,
        # after the trailing print() of the last spinner)
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for w in all_warnings:
        print("warning: %s" % w, file=sys.stderr)

    if not all_hashes:
        print("\nNo master-key wrappers could be read. Close all browsers "
              "and run again.")
        print("If it still fails, contact us — we will guide you through a "
              "manual extraction.")
        return 1

    lines = []
    box = ["Successfully extracted!", ""]
    seen = set()  # the same vault may exist in several storage backends
    for label, wrapper, h in all_hashes:
        if h in seen:
            continue
        seen.add(h)
        if wrapper["kdf"] == "scrypt":
            mode = 90011
        elif wrapper.get("direct"):
            mode = 90013
        else:
            mode = 90012
        box.append("[Directory] %s" % label)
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
        os.path.dirname(os.path.abspath(__file__)), "phantom-hash.txt")
    try:
        with open(output, "w") as f:
            f.write("\n".join(lines) + "\n")
    except OSError:
        # script directory is not writable — fall back to the cwd
        output = os.path.abspath("phantom-hash.txt")
        with open(output, "w") as f:
            f.write("\n".join(lines) + "\n")
    box.append("Saved to %s" % output)
    print()
    print_box(box)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nAborted.")
        sys.exit(1)
