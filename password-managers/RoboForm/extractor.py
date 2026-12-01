#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""RoboForm extractor — master-password hashes from the local "OneFile"
vault (custom modes 90066 and 90067).

RoboForm packs the whole vault (logins, safenotes, identities, bookmarks,
contacts) into one AES-256 encrypted container per account. The master
password is turned into the encryption key with PBKDF2 and the container
starts with enough public structure to verify a password guess offline:

  outer  "onefile1" + flags byte + MD5/CRC/SHA256-framed chunks
  inner  "gsencst1" + extra_len + algorithm byte + iterations (u32 LE)
         + salt_len + salt + options byte + ciphertext

  alg 2  PBKDF2-HMAC-SHA256(pw, salt, iters, 64) -> AES-256-CBC
  alg 3  PBKDF2-HMAC-SHA512(pw, salt, iters, 64) -> AES-256-CBC
  alg 4  PBKDF2-HMAC-SHA512(pw, salt, iters, 64) -> AES-256-GCM

Decrypted plaintext begins with a short random obfuscation chain and then
a gzip stream (1f 8b 08 00) — the first ~320 ciphertext bytes are all a
password guess needs; the vault itself never enters the hash line.

Emitted lines:
  90066  $roboform$*2*<iters>*<salt hex>*<ct prefix hex>   (alg 2)
  90067  $roboform$*3*<iters>*<salt hex>*<ct prefix hex>   (alg 3)
  90067  $roboform$*4*<iters>*<salt hex>*<ct prefix hex>   (alg 4)

Storage probed (offline, read-only, copy-first):
  (a) Desktop app: %LOCALAPPDATA%\\RoboForm\\Profiles\\<name>\\_user-data.rfo
      (current v10 layout), plus _user-data-backup.rfo and
      _gsdata_\\_backup_\\**\\_user-data.rfo, plus the older
      %LOCALAPPDATA%\\Siber Systems\\AI RoboForm\\ root as fallback.
  (b) Browser extension (Chrome, Edge, Brave, ...): the Chromium IndexedDB
      of extension pnlccmojcmeohlpggmfnbbiapkmbliob, record keys
      ["profiles", <id>, "user-data.rfo"]. Blob values live OUTSIDE the
      leveldb in the .indexeddb.blob sibling directory (raw bytes), so
      both are scanned for the "onefile1" container magic and the exact
      IndexedDB record encoding does not matter.

Skipped honestly (a note is printed, never a useless line): profiles with
no master password (vault stored unencrypted), the legacy v7-era
"Documents\\My RoboForm Data" per-passcard format, and containers whose
parameters fall outside the module contracts (algorithm other than 2/3/4,
iteration counts outside [100, 67108864], empty salt).
"""

import argparse
import hashlib
import os
import platform
import re
import shutil
import struct
import sys
import tempfile
import threading

MODE_RF_ALG2 = 90066         # enc_algorithm 2: PBKDF2-HMAC-SHA256 + AES-256-CBC
MODE_RF_ALG34 = 90067        # enc_algorithm 3/4: PBKDF2-HMAC-SHA512 + CBC / GCM
OUTPUT_NAME = "roboform-hash.txt"

ROBOFORM_EXTENSION_IDS = (
    "pnlccmojcmeohlpggmfnbbiapkmbliob",  # Chrome Web Store (v10.0.2.0)
    "gjfebfigbebgpponknomcdjfaebaolob",  # second build id seen in the bundle
)

ONEFILE_MAGIC = b"onefile1"
GS_MAGIC = b"gsencst1"

CT_TAKE = 320            # ct prefix bytes carried in the line (module max)
CT_MIN = 48              # module minimum (witness needs <= 259 plaintext bytes)
ITERS_MIN = 100          # module/policy contract (coordinator spec)
ITERS_MAX = 67108864
MAX_FILE_SCAN = 512 * 1024 * 1024   # raw magic-scan size cap
MAX_DEPTH = 8

SKIP_DIRS_BROWSER = {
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

LOG_BLOCK_SIZE = 32768
SSTABLE_MAGIC = 0xDB4775248B80FB57


# ------------------------------------------------------------- note helpers

def _merge_note(note, extra):
    return "%s; %s" % (note, extra) if note else extra


# ------------------------------------------------------ OneFile container

def _unframe(blob, pos, notes, where):
    """flags&1: read checksum-framed chunks starting at blob[pos] (the
    method byte). Returns the concatenated payload, or None on malformed
    framing (a note is appended)."""
    if pos >= len(blob):
        notes.append("%s: truncated container (no frame method byte)" % where)
        return None
    method = blob[pos]
    pos += 1
    csum_len = {0: 4, 1: 16, 3: 32}.get(method)
    if csum_len is None:
        notes.append("%s: unsupported frame checksum method %d"
                     % (where, method))
        return None
    payload = bytearray()
    while True:
        if pos + 4 > len(blob):
            notes.append("%s: malformed frame (truncated length)" % where)
            return None
        (n,) = struct.unpack_from("<I", blob, pos)
        pos += 4
        if n == 0:
            break
        if n > 64 * 1024 * 1024 or pos + csum_len + n > len(blob):
            notes.append("%s: malformed frame (implausible length %d)"
                         % (where, n))
            return None
        csum = blob[pos:pos + csum_len]
        pos += csum_len
        chunk = blob[pos:pos + n]
        pos += n
        if method == 1 and hashlib.md5(chunk).digest() != csum:
            notes.append("%s: frame checksum mismatch" % where)
            return None
        payload += chunk
        if len(payload) >= 512 + CT_TAKE:
            break  # far more than header + ct prefix ever needs
    return bytes(payload)


def parse_onefile(blob, where, notes, expect=False):
    """One OneFile container -> (mode, hash_line, label) | None.

    expect=True means the file was explicitly picked (or named like a
    vault), so even structural rejections deserve a human note; with
    expect=False, foreign bytes stay silent."""
    if len(blob) < 9 or blob[:8] != ONEFILE_MAGIC:
        if expect:
            notes.append("%s: not a RoboForm OneFile container "
                         "(missing onefile1 magic)" % where)
        return None
    flags = blob[8]
    if not (flags & 2):
        notes.append("%s: this RoboForm profile has NO master password set "
                     "— the vault is stored unencrypted, there is nothing "
                     "to crack" % where)
        return None
    if flags & 1:
        gs = _unframe(blob, 9, notes, where)
        if gs is None:
            return None
    else:
        gs = blob[9:]
    if len(gs) < 8 or gs[:8] != GS_MAGIC:
        notes.append("%s: unexpected inner format (gsencst1 magic missing)"
                     % where)
        return None
    if len(gs) < 15:
        notes.append("%s: truncated gsencst1 header" % where)
        return None
    extra_len = gs[8]
    alg = gs[9]
    if alg not in (2, 3, 4):
        notes.append("%s: unsupported encryption algorithm %d "
                     "(only 2, 3, 4 are crackable)" % (where, alg))
        return None
    (iters,) = struct.unpack_from("<I", gs, 10)
    if not (ITERS_MIN <= iters <= ITERS_MAX):
        notes.append("%s: iteration count %d outside the supported range "
                     "[%d, %d] - skipped" % (where, iters, ITERS_MIN,
                                             ITERS_MAX))
        return None
    salt_len = gs[14]
    if salt_len == 0:
        notes.append("%s: empty KDF salt - skipped" % where)
        return None
    ct_off = 15 + salt_len + extra_len
    if ct_off > len(gs):
        notes.append("%s: truncated gsencst1 header (salt/options)"
                     % where)
        return None
    # module contract: never emit a line the module would reject
    if alg == 2 and not (16 <= salt_len <= 33):
        notes.append("%s: salt length %d outside the mode %d contract "
                     "(16..33 bytes) - skipped" % (where, salt_len,
                                                   MODE_RF_ALG2))
        return None
    if alg in (3, 4) and not (32 <= salt_len <= 33):
        notes.append("%s: salt length %d outside the mode %d contract "
                     "(32..33 bytes) - skipped" % (where, salt_len,
                                                   MODE_RF_ALG34))
        return None
    salt = gs[15:15 + salt_len]
    ct = gs[ct_off:]
    ct_take = min(CT_TAKE, len(ct))
    ct_take -= ct_take % 16
    if ct_take < CT_MIN:
        notes.append("%s: ciphertext prefix too short for the witness "
                     "(%d bytes available, %d needed) - skipped"
                     % (where, ct_take, CT_MIN))
        return None
    line = "$roboform$*%d*%d*%s*%s" % (alg, iters, salt.hex(),
                                       ct[:ct_take].hex())
    mode = MODE_RF_ALG2 if alg == 2 else MODE_RF_ALG34
    era = {2: "PBKDF2-SHA256 + AES-256-CBC",
           3: "PBKDF2-SHA512 + AES-256-CBC",
           4: "PBKDF2-SHA512 + AES-256-GCM"}[alg]
    return (mode, line, "RoboForm OneFile, algorithm %d (%s)" % (alg, era))


def _scan_bytes_for_onefile(data, where, notes):
    """Every 'onefile1' magic occurrence in a byte buffer, parsed."""
    out = []
    start = 0
    while True:
        i = data.find(ONEFILE_MAGIC, start)
        if i < 0:
            break
        start = i + 1
        one = parse_onefile(data[i:], where, notes)
        if one:
            out.append(one)
    return out


def _verifier_key(hash_line, mode):
    """One verifier per (mode, KDF params, salt): the line up to the end
    of the salt field (gotcha: hashcat refuses same-salt duplicates)."""
    parts = hash_line.split("*")
    return (mode, parts[1], parts[2], parts[3])  # alg, iters, salt


def scan_rfo_blob(blob, where, expect=True):
    """Parse one vault blob (already in memory). Returns result dict."""
    notes = []
    one = parse_onefile(blob, where, notes, expect=expect)
    note = None
    for n in notes[:8]:
        note = _merge_note(note, n)
    if one:
        mode, line, label = one
        return {"hashes": [{"hash": line, "mode": mode, "where": label}],
                "note": note}
    if note is None and not expect:
        note = "%s: no RoboForm vault found" % where
    return {"hashes": [], "note": note}


def scan_rfo_file(path, expect=True):
    where = os.path.basename(path)
    try:
        with open(path, "rb") as f:
            blob = f.read(MAX_FILE_SCAN + 1)
    except OSError:
        return {"hashes": [],
                "note": "%s: could not read the file" % path}
    res = scan_rfo_blob(blob, path, expect=expect)
    for h in res["hashes"]:
        h["path"] = path
    return res


# ---------------------------------------------------------- leveldb reader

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


# ------------------------------------------------- browser extension scan

# RoboForm's extension IndexedDB file layout (verified in the v10 bundle,
# module 5240 / the aC/aK file-save path): record keys are
# [...profile, "<file>", <part>] with part in {"body", "etag",
# "sync-state", "sync-etag"}; "body" and "sync-state" values are Blobs
# (the bytes live in the .blob sibling, files named by blob number), the
# etags are plain strings. app-data.rfo is a separate container under the
# same master password but NOT the vault, and "sync-state" is an
# encrypted sync-metadata container — both must be skipped by default or
# one account yields three hash lines.

def _rfo_key_category(key):
    """Classify a record key: 'vault' is user-data.rfo body (the only
    container emitted by default)."""
    if not key:
        return "blob"
    if b"app-data.rfo" in key:
        return "app-data"
    if b"backup" in key:
        return "backup"
    if b"user-data.rfo" in key:
        if b"sync-state" in key or b"sync-etag" in key:
            return "sync-state"
        if b"etag" in key and b"body" not in key:
            return "etag"
        return "vault"
    return "blob"


def _ssv_blob_sizes(value):
    """Byte sizes of Blob references inside a V8-serialized value
    (tag 'b', one-byte-string uuid, string mime type, u64le size).
    Tolerant — returns whatever parses, never raises."""
    sizes = []
    i = 0
    while True:
        i = value.find(b"\x62\x22", i)
        if i < 0:
            return sizes
        p = i + 2
        ok = False
        if p < len(value):
            ln = value[p]  # short uuids: single-byte varint
            if 0 < ln <= 0x3F and p + 1 + ln + 2 < len(value):
                uuid = value[p + 1:p + 1 + ln]
                if all(32 <= c < 127 for c in uuid):
                    q = p + 1 + ln
                    if value[q] in (0x22, 0x53) and q + 1 < len(value):
                        ln2 = value[q + 1]
                        r = q + 2 + ln2
                        if r + 8 <= len(value):
                            (size,) = struct.unpack_from("<Q", value, r)
                            if size > 0:
                                sizes.append(size)
                                ok = True
        i = (r + 8) if ok else i + 2


def scan_indexeddb_dir(db_dir, blob_dir=None, source_hint=None,
                       include_backups=False):
    """Scan one Chromium IndexedDB leveldb (and its .blob sibling) for
    RoboForm OneFile vaults. The container carries its own magic, so the
    exact IndexedDB record encoding does not matter. Blob values are
    paired back to their record keys by exact byte size (the SSV blob
    reference carries the size), so the current user-data.rfo body can
    be told apart from app-data / sync-state / backup containers."""
    entries = []
    notes = []
    ref_cats = {}  # blob byte size -> record-key category
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        db_mtime = 0.0
        for name in os.listdir(tmp):
            try:
                db_mtime = max(db_mtime, os.path.getmtime(
                    os.path.join(tmp, name)))
            except OSError:
                pass
        for key, value in leveldb_payloads(tmp):
            cat = _rfo_key_category(key)
            for size in _ssv_blob_sizes(value):
                if ref_cats.get(size, cat) != cat:
                    ref_cats[size] = "blob"  # ambiguous size — no pairing
                else:
                    ref_cats.setdefault(size, cat)
            for mode, line, label in _scan_bytes_for_onefile(
                    value, db_dir, notes):
                entries.append({"hash": line, "mode": mode, "where": label,
                                "cat": cat, "mtime": db_mtime,
                                "size": len(value)})
    if failures:
        notes.append("%s: could not copy %s — close the browser and run "
                     "again" % (db_dir, ", ".join(failures)))
    if blob_dir and os.path.isdir(blob_dir):
        with tempfile.TemporaryDirectory() as tmp:
            failures2 = copy_to_temp(blob_dir, tmp)
            blob_files = []
            for root, _dirs, files in os.walk(tmp):
                for name in files:
                    blob_files.append(os.path.join(root, name))
            concat = bytearray()
            concat_mtime = 0.0
            for p in sorted(blob_files):
                try:
                    with open(p, "rb") as f:
                        data = f.read(MAX_FILE_SCAN + 1)
                    mtime = os.path.getmtime(p)
                except OSError:
                    continue
                concat_mtime = max(concat_mtime, mtime)
                cat = ref_cats.get(len(data), "blob")
                for mode, line, label in _scan_bytes_for_onefile(
                        data, blob_dir, notes):
                    entries.append({"hash": line, "mode": mode,
                                    "where": label, "cat": cat,
                                    "mtime": mtime, "size": len(data)})
                # a vault chunked across several blob files only shows
                # its magic in the first chunk — scan the concatenation
                # too (framing checksums reject spans crossing into
                # unrelated files)
                if len(concat) <= MAX_FILE_SCAN:
                    concat += data
            if concat:
                for mode, line, label in _scan_bytes_for_onefile(
                        bytes(concat), blob_dir, notes):
                    entries.append({"hash": line, "mode": mode,
                                    "where": label, "cat": "blob",
                                    "mtime": concat_mtime,
                                    "size": len(concat)})
            if failures2:
                notes.append("%s: could not copy %s — close the browser "
                             "and run again"
                             % (blob_dir, ", ".join(failures2)))
    uniq, seen = [], set()
    for e in entries:
        if e["hash"] in seen:
            continue
        seen.add(e["hash"])
        if source_hint:
            e = dict(e, where="%s (%s)" % (e["where"], source_hint))
        uniq.append(e)
    if not include_backups and len(uniq) > 1:
        vaults = [e for e in uniq if e["cat"] == "vault"]
        kept = None
        if len(vaults) == 1:
            kept = vaults[0]
        elif not vaults:
            # categories unknown (unpaired blobs): keep the newest
            # container — the current revision is written last
            kept = max(uniq, key=lambda e: (e["mtime"], e["size"]))
        else:
            kept = vaults[0]
        skipped = len(uniq) - 1
        notes.append(
            "kept the current user-data.rfo vault only; %d other "
            "container(s) skipped (sync-state/app-data/older copies) — "
            "rerun with --include-backups to extract them all" % skipped)
        uniq = [kept]
    uniq = [{k: v for k, v in e.items()
             if k in ("hash", "mode", "where")} for e in uniq]
    note = None
    for n in notes[:8]:
        note = _merge_note(note, n)
    if not uniq:
        note = _merge_note(
            "%s: no RoboForm vault found in this extension storage "
            "(no RoboForm account uses this profile)" % db_dir, None)
    return {"hashes": uniq, "note": note}


# ---------------------------------------------------------- desktop files

RFO_NAMES = ("_user-data.rfo", "user-data.rfo", "_user-data-backup.rfo",
             "user-data-backup.rfo")


def _is_rfo_name(name):
    low = name.lower()
    if low in RFO_NAMES:
        return True
    return low.endswith("_user-data.rfo")


_EMAIL_RE = None


def _profile_email(profile_dir):
    """The account email from the profile's _settings.rfo (plaintext),
    else None. Used only for labels — never for cracking."""
    global _EMAIL_RE
    if _EMAIL_RE is None:
        import re as _re
        _EMAIL_RE = _re.compile(
            rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    for name in ("_settings.rfo", "settings.rfo"):
        path = os.path.join(profile_dir, name)
        try:
            blob = open(path, "rb").read(300000)
        except OSError:
            continue
        m = _EMAIL_RE.search(blob)
        if m:
            return m.group(0).decode("ascii", "replace")
    return None


def scan_profiles_root(root, include_backups=False):
    """One RoboForm desktop root (…/RoboForm/Profiles or the Siber Systems
    fallback): ONE line per profile — the current _user-data.rfo (or the
    newest backup when no current file exists). Backup copies are skipped
    by default so one account means one line; --include-backups emits
    them too (older passwords may differ)."""
    entries = []
    notes = []
    seen_lines = set()
    by_profile = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if _is_rfo_name(name):
                rel = os.path.relpath(dirpath, root)
                profile = rel.split(os.sep)[0] if rel != "." else "."
                by_profile.setdefault(profile, []).append(
                    os.path.join(dirpath, name))
    if not by_profile:
        return {"hashes": [],
                "note": "%s: no _user-data.rfo vault file found" % root}

    skipped_total = 0
    for profile in sorted(by_profile):
        paths = by_profile[profile]
        current = [p for p in paths
                   if os.path.basename(p) in ("_user-data.rfo",
                                              "user-data.rfo")]
        primary = current[0] if current else max(
            paths, key=os.path.getmtime)
        emit_paths = paths if include_backups else [primary]
        skipped_total += len(paths) - len(emit_paths)

        for path in sorted(emit_paths):
            res = scan_rfo_file(path)
            if res["note"]:
                notes.append(res["note"])
            for e in res["hashes"]:
                if e["hash"] in seen_lines:
                    continue
                seen_lines.add(e["hash"])
                e = dict(e)
                e["path"] = path
                email = _profile_email(os.path.join(root, profile))                     if profile != "." else None
                e["where"] = "%s, profile '%s'%s" % (
                    e["where"], profile,
                    " (%s)" % email if email else "")
                entries.append(e)

    note = None
    if skipped_total and not include_backups:
        note = ("%d backup copy(ies) skipped — one line per account. "
                "If the master password changed since, rerun with "
                "--include-backups to extract them too." % skipped_total)
    for n in notes[:8]:
        note = _merge_note(note, n)
    return {"hashes": entries, "note": note}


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


def find_firefox_targets():
    """-> [{'path', 'where', 'kind'}] Firefox extension IndexedDB dirs
    whose payloads mention onefile1 (probe = raw magic scan of every
    .sqlite under moz-extension+++*/idb)."""
    found = []
    seen = set()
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
            if not os.path.isdir(idb) or idb in seen:
                continue
            try:
                names = os.listdir(idb)
            except OSError:
                continue
            hit = False
            for name in names:
                if not name.endswith(".sqlite"):
                    continue
                try:
                    with open(os.path.join(idb, name), "rb") as f:
                        blob = f.read()
                except OSError:
                    continue
                if ONEFILE_MAGIC in blob:
                    hit = True
                    break
            if hit:
                seen.add(idb)
                found.append({"path": idb,
                              "where": "Firefox extension, profile %s"
                                       % os.path.basename(profile),
                              "kind": "firefox-idb"})
    return found


def roboform_desktop_roots():
    """Candidate RoboForm desktop data roots on this machine."""
    system = platform.system()
    home = os.path.expanduser("~")
    roots = []
    if system == "Windows":
        local = os.environ.get("LOCALAPPDATA",
                               os.path.join(home, "AppData", "Local"))
        roots.append((os.path.join(local, "RoboForm", "Profiles"),
                      "RoboForm desktop"))
        roots.append((os.path.join(local, "Siber Systems", "AI RoboForm"),
                      "RoboForm desktop (legacy root)"))
    elif system == "Darwin":
        roots.append((os.path.join(home, "Library", "Application Support",
                                   "RoboForm", "Profiles"),
                      "RoboForm desktop"))
    return [(r, label) for r, label in roots if os.path.isdir(r)]


def legacy_data_dirs():
    """Legacy v7-era per-passcard folders (unsupported format, note only)."""
    home = os.path.expanduser("~")
    cands = [os.path.join(home, "Documents", "My RoboForm Data")]
    return [c for c in cands if os.path.isdir(c)]


# ------------------------------------------------------------- generic dir

def scan_raw_file(path, expect=False):
    """A picked file of unknown type: direct parse when it starts with the
    magic, otherwise a raw magic scan."""
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE_SCAN + 1)
    except OSError:
        return {"hashes": [], "note": "%s: could not read the file" % path}
    if data[:8] == ONEFILE_MAGIC:
        return scan_rfo_blob(data, path, expect=expect)
    notes = []
    found = _scan_bytes_for_onefile(data, path, notes)
    uniq, seen = [], set()
    for mode, line, label in found:
        if line in seen:
            continue
        seen.add(line)
        uniq.append({"hash": line, "mode": mode, "where": label,
                     "path": path})
    note = None
    for n in notes[:8]:
        note = _merge_note(note, n)
    if not uniq and note is None:
        note = "%s: no RoboForm vault found in this file" % path
    return {"hashes": uniq, "note": note}


def scan_generic_dir(root):
    """A picked folder of unknown type: .rfo files, IndexedDB leveldb dirs,
    and a raw magic scan of plausible binary stores (covers Firefox
    profiles' IndexedDB sqlite best-effort)."""
    entries = []
    notes = []
    seen_lines = set()
    for dirpath, dirs, files in os.walk(root):
        low_parts = [p.lower() for p in path_parts(dirpath)]
        low_name = os.path.basename(dirpath).lower()
        if low_name in (SKIP_DIRS_BROWSER - {"temp", "tmp"}):
            dirs[:] = []
            continue
        for name in files:
            path = os.path.join(dirpath, name)
            low = name.lower()
            if _is_rfo_name(low):
                res = scan_rfo_file(path)
            elif low.endswith((".log", ".ldb", ".sst", ".sqlite",
                               ".sqlite3", ".blob")) or \
                    any(p.endswith(".blob") for p in low_parts):
                res = scan_raw_file(path)
            elif low.endswith(".rfo"):
                res = scan_rfo_file(path)
            else:
                continue
            if res["note"]:
                notes.append(res["note"])
            for e in res["hashes"]:
                if e["hash"] in seen_lines:
                    continue
                seen_lines.add(e["hash"])
                e = dict(e, path=path)
                entries.append(e)
        for d in list(dirs):
            if d.endswith(".indexeddb.leveldb"):
                blob_dir = os.path.join(
                    dirpath, d[:-len(".leveldb")] + ".blob")
                res = scan_indexeddb_dir(os.path.join(dirpath, d),
                                         blob_dir if os.path.isdir(blob_dir)
                                         else None)
                if res["note"]:
                    notes.append(res["note"])
                for e in res["hashes"]:
                    if e["hash"] in seen_lines:
                        continue
                    seen_lines.add(e["hash"])
                    entries.append(e)
                dirs.remove(d)
    note = None
    for n in notes[:8]:
        note = _merge_note(note, n)
    if not entries:
        note = _merge_note(
            "%s: no RoboForm vault found in this folder" % root, note)
    return {"hashes": entries, "note": note}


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


def path_parts(path):
    return [p for p in re.split(r"[\\/]+", path) if p]


def browser_label_for(store_path):
    parts = path_parts(store_path)
    lowered = [p.lower() for p in parts]
    for p in lowered:
        if p in BROWSER_LABELS:
            return BROWSER_LABELS[p]
    if "user data" in lowered:
        i = lowered.index("user data")
        if i > 0:
            return parts[i - 1]
    return parts[-2] if len(parts) >= 2 else store_path


def _probe_indexeddb(db_dir, blob_dir=None):
    """Light direct read: does this IndexedDB hold a RoboForm vault?
    Three signals, cheapest first: the user-data.rfo name in a record
    key, the onefile1 container magic in a record value, and the magic
    in the external .blob sibling — Chromium stores Blob values OUTSIDE
    the leveldb, so a vault held as a Blob leaves no magic in the
    leveldb itself. Best effort — locked files simply yield False."""
    try:
        for key, value in leveldb_payloads(db_dir):
            if key and b"user-data.rfo" in key:
                return True
            if ONEFILE_MAGIC in value:
                return True
    except Exception:
        pass
    if blob_dir and os.path.isdir(blob_dir):
        for root, _dirs, files in os.walk(blob_dir):
            for name in files:
                p = os.path.join(root, name)
                try:
                    if os.path.getsize(p) > 64 * 1024 * 1024:
                        continue
                    with open(p, "rb") as f:
                        if ONEFILE_MAGIC in f.read(16 * 1024 * 1024):
                            return True
                except OSError:
                    continue
    return False


def find_stores(roots=None):
    """-> [{'path', 'where', 'kind'}] every RoboForm storage location on
    this machine: desktop profile roots and browser-extension IndexedDB
    dirs. IndexedDB dirs are PROBED and only become menu entries when a
    onefile1 container actually turns up."""
    found = []
    seen = set()
    for root, label in roboform_desktop_roots():
        if root not in seen:
            seen.add(root)
            found.append({"path": root, "where": label, "kind": "profiles"})
    # fast path: build the IndexedDB candidates directly instead of a
    # depth-8 full-tree walk — browser profile dirs are few and the two
    # RoboForm extension ids are known (glob-first, shallow fallback walk
    # only when the glob finds nothing)

    import glob as _glob

    candidates = []
    # browser profile shapes seen in the wild, relative to a scan root:
    #   <V>/User Data/<profile>/IndexedDB           (Vivaldi)
    #   <V>/<B>/User Data/<profile>/IndexedDB       (Google\Chrome,
    #                                              Microsoft\Edge — Windows)
    #   <V>/<V2>/<B>/User Data/<profile>/IndexedDB  (BraveSoftware\Brave-Browser)
    #   <V>/<B>/<profile>/IndexedDB                 (chromium, Opera Stable)
    shapes = (
        os.path.join("*", "User Data", "*", "IndexedDB"),
        os.path.join("*", "*", "User Data", "*", "IndexedDB"),
        os.path.join("*", "*", "*", "User Data", "*", "IndexedDB"),
        os.path.join("*", "*", "IndexedDB"),
    )
    names = tuple(
        "chrome-extension_%s_0.indexeddb.leveldb" % ext_id
        for ext_id in ROBOFORM_EXTENSION_IDS) + (
        # the roboform.com WEB APP in the browser (no extension install):
        # its IndexedDB lives under the https origin dirs
        "https_*.roboform.com_0.indexeddb.leveldb",)
    for root in roots or scan_roots():
        for shape in shapes:
            for name in names:
                for cand in _glob.glob(os.path.join(root, shape, name)):
                    if os.path.isdir(cand):
                        candidates.append(cand)

    if not candidates:
        # fallback: shallow walk for non-standard layouts (portable
        # browsers, app-sandboxed profiles). Depth must reach the
        # CHILDREN of <profile>/IndexedDB: on Windows Chrome that is
        # root/<V>/<B>/User Data/<profile>/IndexedDB/<db> — 6 levels.
        for root in roots or scan_roots():
            stack = [(root, 0)]
            while stack:
                path, depth = stack.pop()
                if depth >= 6:
                    continue
                try:
                    with os.scandir(path) as it:
                        for entry in it:
                            try:
                                is_dir = entry.is_dir(follow_symlinks=False)
                            except OSError:
                                continue
                            if not is_dir:
                                continue
                            name = entry.name
                            if name.endswith(".indexeddb.leveldb"):
                                if any(name.startswith(
                                        "chrome-extension_%s_0" % ext_id)
                                        for ext_id in ROBOFORM_EXTENSION_IDS):
                                    candidates.append(entry.path)
                                elif name.startswith("https_") and \
                                        ".roboform.com_0." in name:
                                    candidates.append(entry.path)
                                continue
                            if name.lower() not in SKIP_DIRS_BROWSER:
                                stack.append((entry.path, depth + 1))
                except OSError:
                    continue

    for cand in sorted(set(candidates)):
        if cand in seen:
            continue
        blob_dir = cand[:-len(".leveldb")] + ".blob"
        if _probe_indexeddb(cand, blob_dir):
            seen.add(cand)
            parent = os.path.basename(os.path.dirname(
                os.path.dirname(cand)))
            found.append({
                "path": cand,
                "where": "RoboForm extension (%s, %s)" % (
                    browser_label_for(cand), parent),
                "kind": "idb",
                "blob_dir": blob_dir})

    return sorted(found, key=lambda s: s["path"])


def targets_from_path(path):
    """--dir / Manual: figure out what the picked artifact is."""
    if os.path.isfile(path):
        low = path.lower()
        base = os.path.basename(path)
        if _is_rfo_name(low) or low.endswith(".rfo"):
            return [{"path": path, "where": "selected vault file",
                     "kind": "rfo-file"}]
        try:
            with open(path, "rb") as f:
                head = f.read(65536)
        except OSError:
            head = b""
        if head[:8] == ONEFILE_MAGIC or ONEFILE_MAGIC in head:
            return [{"path": path, "where": "selected file",
                     "kind": "raw-file"}]
        return [{"path": path, "where": "selected file", "kind": "raw-file"}]
    if os.path.isdir(path):
        base = os.path.basename(path)
        if base.endswith(".indexeddb.leveldb"):
            blob_dir = path[:-len(".leveldb")] + ".blob"
            return [{"path": path, "where": "browser extension IndexedDB",
                     "kind": "idb",
                     "blob_dir": blob_dir if os.path.isdir(blob_dir)
                     else None}]
        if base == "Profiles" or base == "AI RoboForm":
            return [{"path": path, "where": "RoboForm desktop data",
                     "kind": "profiles"}]
        # everything else gets the generic sweep
        return [{"path": path, "where": "selected folder",
                 "kind": "generic-dir"}]
    return None


def route_scan(target, include_backups=False):
    """Dispatch one target to its scanner."""
    kind = target.get("kind")
    path = target["path"]
    if kind == "rfo-file":
        return scan_rfo_file(path)
    if kind == "raw-file":
        return scan_raw_file(path, expect=True)
    if kind == "profiles":
        return scan_profiles_root(path, include_backups=include_backups)
    if kind == "firefox-idb":
        return scan_generic_dir(path, source_hint="Firefox extension")
    if kind == "idb":
        return scan_indexeddb_dir(path, target.get("blob_dir"),
                                  browser_label_for(path),
                                  include_backups=include_backups)
    return scan_generic_dir(path)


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
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # VT processing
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
            title, [t + ((" " + h) if h else "") for t, h in options],
            default)
    _enable_console_features()
    sel = default

    hint_text = "(up/down, Enter)"
    inner = max([len(title) + 1 + len(hint_text)] +
                [2 + len(text) + (1 + len(hint) if hint else 0)
                 for text, hint in options])
    use_box = inner <= shutil.get_terminal_size().columns - 2

    def display_rows():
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
    """Native file-picker dialog (tkinter); typed-input fallback
    (a folder path is accepted too)."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select a RoboForm vault (_user-data.rfo) or cancel and "
                  "type a folder",
            filetypes=[("RoboForm vaults", "*.rfo"),
                       ("All files", "*.*")])
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter a RoboForm vault file path (or a folder "
                        "with RoboForm data): ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

def _st_container(gs, flags=7, method=1, frame_size=8192):
    """Wrap a gsencst1 stream in the onefile1 container (framing included)."""
    out = bytearray(ONEFILE_MAGIC)
    out.append(flags)
    if flags & 1:
        out.append(method)
        csum_len = {0: 4, 1: 16, 3: 32}[method]
        for off in range(0, len(gs), frame_size):
            chunk = gs[off:off + frame_size]
            out += struct.pack("<I", len(chunk))
            if method == 1:
                out += hashlib.md5(chunk).digest()
            elif method == 0:
                import zlib
                out += struct.pack("<I", zlib.crc32(chunk) & 0xFFFFFFFF)
            elif method == 3:
                out += hashlib.sha256(chunk).digest()
            out += chunk
        out += struct.pack("<I", 0)
    else:
        out += gs
    return bytes(out)


def _st_gs(alg, iters, salt, options, ct, extra_len=1):
    """A gsencst1 header + ciphertext, exactly the desktop layout."""
    out = bytearray(GS_MAGIC)
    out.append(extra_len)
    out.append(alg)
    out += struct.pack("<I", iters)
    out.append(len(salt))
    out += salt
    if extra_len:
        out.append(options)
    out += ct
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


ST_LIVE_LINE = (
    "$roboform$*2*1000000*12c3321e72a702d37d92e7cc5c25de4b*ea79f5fb907d1a8c0327fa"
    "c75fac07ed85565fb52c9e6ef3688dd7e15964ecc8aaa8f21fdef599f1fbb375a1689b15dd88"
    "c41e3f0ce501d2063c92a611581f6187f1bd1467f6d64e61b7bedcc09e83898c5cdc93741ffe"
    "3de9e17f9272c1285ae536686f4c78419812ddda244e7a8be71056e769108db616faec193c80"
    "6dba84343617b31d19a3c4819f349c2a48d7e0c2161f14930d0d69df10728a2c6dd7932ab141"
    "e85aa479faaad8ddb5cefa50f40dcf4b7240dbab788d3dd270f242d21e365f77900d2d332452"
    "a1f3d944de9940f437f82edcc8650a5cc56684487c0bc7465372ec5b0b242f242be1f9d48120"
    "9ba9908123bdaf3c29d5ab08395db6c75af15f5b5947327d37d638d27cdb770b481ebc8facdd"
    "5ac6649627a224f918f00a2e4d09b0c9942358ed8f7b1e030a19dcb512a7f96c9db3a034212a"
    "84dbe2f0ab"
)

ST_V1_GCM_SHA512_1M_BLOB_HEX = (
    "6f6e6566696c65310701b00100000b0b45b58fd5246c83a5978ac3e6d6a66773656e63737431"
    "010440420f002062d1da218bc50c65a1abb8f2d33319a918e2cbe8d4b2e3279ea28204109614"
    "420390e15dab4923c437d8a2875790d8f3a9a88decada21e03cedb07d5651bdec097605e5bed"
    "a7305de5e421fd8d8df9315fd057a64cc04d1d19d6da92f4be69073261753fd432c742ec0b62"
    "373f9e712770730b41599f84785c557960b709b58f01af23d8ff441e762f5caac9dc7f09681e"
    "21c8cb88f2ad4b84a73aee5d43bfbddf2d00cab1e4120b39ffdb9b4b644815b52679aae2f1a3"
    "91648604094d9cdd557a8567bc52253d04a8165500910ba2736c09dbce40bc80b774f2715298"
    "21c5bbe78e7b811a86b508b529b94ae1f8a0a6d1876b1e3ac671402de5d3e49e60ef17a2ce8c"
    "f4860a12bdb05b271cac119046347234ae1832784a13ed5309046ca183d0c33b4428c10e1f02"
    "405a95be829014fa6f538879511417ea2b3e70640aa8abed3be99401d4c2046a702fb5887b2e"
    "8ff70ff51d7ecb19c4f93cb488ed8ce33d36ecc048513099f4065254eed27ad86df7234feb29"
    "b74a2ca6167dd29672405ebf7d7ad87a4d9d057343f1e7f77a02f4e5393bdfa6cf40eba9ed7b"
    "a016c4148fc100000000"
)
ST_V1_GCM_SHA512_1M_LINE = (
    "$roboform$*4*1000000*62d1da218bc50c65a1abb8f2d33319a918e2cbe8d4b2e3279ea2820"
    "410961442*90e15dab4923c437d8a2875790d8f3a9a88decada21e03cedb07d5651bdec09760"
    "5e5beda7305de5e421fd8d8df9315fd057a64cc04d1d19d6da92f4be69073261753fd432c742"
    "ec0b62373f9e712770730b41599f84785c557960b709b58f01af23d8ff441e762f5caac9dc7f"
    "09681e21c8cb88f2ad4b84a73aee5d43bfbddf2d00cab1e4120b39ffdb9b4b644815b52679aa"
    "e2f1a391648604094d9cdd557a8567bc52253d04a8165500910ba2736c09dbce40bc80b774f2"
    "71529821c5bbe78e7b811a86b508b529b94ae1f8a0a6d1876b1e3ac671402de5d3e49e60ef17"
    "a2ce8cf4860a12bdb05b271cac119046347234ae1832784a13ed5309046ca183d0c33b4428c1"
    "0e1f02405a95be829014fa6f538879511417ea2b3e70640aa8abed3be99401d4c2046a702fb5"
    "887b2e8ff70ff51d7ecb19c4f93cb488ed8ce33d36"
)

ST_V2_GCM_SHA512_4096_BLOB_HEX = (
    "6f6e6566696c65310701b001000008cc1c6eaf914c6e3f694abff1b5e7896773656e63737431"
    "01040010000020bc2e68d67da4f8c6d071763bdb2a788d83651416e9966cb51c2d3a48ec7390"
    "db036322c634883f3cc504509dc7cba32bea8edcd1c5379711ca60d121d7eae0989608b680ee"
    "a938bf42875c216e5b0946988f33a5d3490d2b8ddec1db88d0b008c28c19c883c4047d46f099"
    "45e5485a86c4c71a6ca2a9320e196277284f1da8e0670b818793f939843c39de5e65b6a7c8d7"
    "5302c093a4f238c5d1ae7315a83907dd6e54f79d9650269742f0adb8d524d3fad097e356dccf"
    "9fb74dc70523493fd96abef34f7ad8d742f90543e08eebd7af513ce17f3b73ad85a2fb826faa"
    "5b5f337402bb23ecc14ce8c8f6dda0d321f7f2bdf85688c1cba3a67c2f4cd924cdc44229b6dd"
    "8bc29207112bc1aae18864ecb78f0823ca6a6386098f37bfed978dab6ad1892fad9f7b53a02f"
    "4c41ec6e649c6029166e9a652bc031d2aa6ca62248c69f5e7c7367246f425d399a139e79f2e7"
    "c22a1654e2ab4330ad692bf9e9f36b93d219e83e63ef42b7ab608235e3ce82693e641e369c6d"
    "2dfcde53c7c31c47efb2550ea4c7c835c4504e36b4f7e83eb616231e7d8e9d861e4012f64446"
    "a7687a2379a700000000"
)
ST_V2_GCM_SHA512_4096_LINE = (
    "$roboform$*4*4096*bc2e68d67da4f8c6d071763bdb2a788d83651416e9966cb51c2d3a48ec"
    "7390db*6322c634883f3cc504509dc7cba32bea8edcd1c5379711ca60d121d7eae0989608b68"
    "0eea938bf42875c216e5b0946988f33a5d3490d2b8ddec1db88d0b008c28c19c883c4047d46f"
    "09945e5485a86c4c71a6ca2a9320e196277284f1da8e0670b818793f939843c39de5e65b6a7c"
    "8d75302c093a4f238c5d1ae7315a83907dd6e54f79d9650269742f0adb8d524d3fad097e356d"
    "ccf9fb74dc70523493fd96abef34f7ad8d742f90543e08eebd7af513ce17f3b73ad85a2fb826"
    "faa5b5f337402bb23ecc14ce8c8f6dda0d321f7f2bdf85688c1cba3a67c2f4cd924cdc44229b"
    "6dd8bc29207112bc1aae18864ecb78f0823ca6a6386098f37bfed978dab6ad1892fad9f7b53a"
    "02f4c41ec6e649c6029166e9a652bc031d2aa6ca62248c69f5e7c7367246f425d399a139e79f"
    "2e7c22a1654e2ab4330ad692bf9e9f36b93d219"
)

ST_V3_CBC_SHA512_1M_BLOB_HEX = (
    "6f6e6566696c6531070181010000fb98d4af8c349f55f7beec1a3eb55f5b6773656e63737431"
    "010340420f002101d6eff633eef44d82a02340f9b0938281c9f17cad37f0c7c0918112da21fb"
    "f80303850b39bdc6ee5358a1d2aee5449021747a387b304659f5bdc927f186bf71dbf840e277"
    "19a24fd4050fffe066343ef406de983cd19de264349e2b13270c742a71da05b565c85e4fb39d"
    "5de4aa69d90b3b742402fde05e1ece7b57774514dc0841a927f1f2df7c630e989c8ed901a1c6"
    "5d1ff4518f87b23d3b25bbaa77a6ebebd1700367f015691bfae788d0b3d6291bc473a9af21fa"
    "cdcf0e986cb7e7b5c3639d7234fe8ab4ce51dc60e54ad64ce0b8b010ada0a173a1c6cf0b5265"
    "93c7c1562f400a24df3f5e11b19c9b188ea00347bff269d96fe4a93ef4ad8cb374b4ebec0814"
    "19d1ae3a2eaa14cc4fc25c1f742f047c3716c98124e10bfc493e6580bba0c811cc2996f6a8de"
    "ebca6e3a9453095ef4ed04b2f067df39d2c261925abd10b1f68e01ef66089908b999fdce3324"
    "bb4d20dbf75150cd34982e895f1566c200cffa0c16a9534f5da29c2d6a324f9e07ccc8000000"
    "00"
)
ST_V3_CBC_SHA512_1M_LINE = (
    "$roboform$*3*1000000*01d6eff633eef44d82a02340f9b0938281c9f17cad37f0c7c091811"
    "2da21fbf803*850b39bdc6ee5358a1d2aee5449021747a387b304659f5bdc927f186bf71dbf8"
    "40e27719a24fd4050fffe066343ef406de983cd19de264349e2b13270c742a71da05b565c85e"
    "4fb39d5de4aa69d90b3b742402fde05e1ece7b57774514dc0841a927f1f2df7c630e989c8ed9"
    "01a1c65d1ff4518f87b23d3b25bbaa77a6ebebd1700367f015691bfae788d0b3d6291bc473a9"
    "af21facdcf0e986cb7e7b5c3639d7234fe8ab4ce51dc60e54ad64ce0b8b010ada0a173a1c6cf"
    "0b526593c7c1562f400a24df3f5e11b19c9b188ea00347bff269d96fe4a93ef4ad8cb374b4eb"
    "ec081419d1ae3a2eaa14cc4fc25c1f742f047c3716c98124e10bfc493e6580bba0c811cc2996"
    "f6a8deebca6e3a9453095ef4ed04b2f067df39d2c261925abd10b1f68e01ef66089908b999fd"
    "ce3324bb4d20dbf75150cd34982e895f1566c200cffa"
)

ST_V4_CBC_SHA256_1M_BLOB_HEX = (
    "6f6e6566696c65310701410100005fd27f80f0ec946b68b2c092ed6dfcce6773656e63737431"
    "010240420f00110133bdb362002003b0a191b22482daa903032dc41ec7f5c9cf62b34b5aa993"
    "b97517513d3ae2f11a0fe88b22a8fc7403b50cb315f29f8eed14f4fb94df356ac5e9532aec90"
    "482d75bcea08cbca64f6a501e46f75913e2b983d2faea8123f7d91a45dd9ee71ae9717f44f69"
    "b716dd23eebe8392538340456afc39398c14835f3450169637212e6fa0dc3b3e49f8433b29e6"
    "3d99bdde6606b78884a39dd1127aa49240e4630aa031702d430d859f716c15a9ff839d4d9179"
    "13755b9fce2a120e10152c5e4c62b7b11571c9f7130776e21a01d77049ff569a1ca1ac4e6498"
    "3194155e0ccfd16f006ce12feee4c251edd616ebfd8f9e30f42c2c308260b75e7e66df995e13"
    "e3b3430e153ec7cc1b80ee0827a4e560520161960555fca3205793bf855ade1ca5aea64624e7"
    "19906cdf345502e41d00000000"
)
ST_V4_CBC_SHA256_1M_LINE = (
    "$roboform$*2*1000000*0133bdb362002003b0a191b22482daa903*2dc41ec7f5c9cf62b34b"
    "5aa993b97517513d3ae2f11a0fe88b22a8fc7403b50cb315f29f8eed14f4fb94df356ac5e953"
    "2aec90482d75bcea08cbca64f6a501e46f75913e2b983d2faea8123f7d91a45dd9ee71ae9717"
    "f44f69b716dd23eebe8392538340456afc39398c14835f3450169637212e6fa0dc3b3e49f843"
    "3b29e63d99bdde6606b78884a39dd1127aa49240e4630aa031702d430d859f716c15a9ff839d"
    "4d917913755b9fce2a120e10152c5e4c62b7b11571c9f7130776e21a01d77049ff569a1ca1ac"
    "4e64983194155e0ccfd16f006ce12feee4c251edd616ebfd8f9e30f42c2c308260b75e7e66df"
    "995e13e3b3430e153ec7cc1b80ee0827a4e560520161960555fca3205793bf855ade1ca5aea6"
    "4624e719906cdf345502e41d"
)

ST_V5_CBC_SHA256_NOOPT_BLOB_HEX = (
    "6f6e6566696c65310701af000000d67e32bf9c951c95723b4ba6ca0bdb7a6773656e63737431"
    "00028813000010859c17c3626ccffec53d8bc1452f880a3476fd0c80eb667cbb36c6b9a581c9"
    "5fd743f3a032b4571027a279bf65cf4082f9244d8b017c6cf2a30a3b5aede045802646180b52"
    "ad3b2406884fe93ff83e698f04b7569b561bf22e4a81d07afcc16c20e5c1132b7a44b716d65a"
    "36666fff34def6d2016a6aced6b24670b1487da08d2a755507718d9c3298b6e2c4ff267d242f"
    "0891a4fb9011190ae57330876931d900000000"
)
ST_V5_CBC_SHA256_NOOPT_LINE = (
    "$roboform$*2*5000*859c17c3626ccffec53d8bc1452f880a*3476fd0c80eb667cbb36c6b9a"
    "581c95fd743f3a032b4571027a279bf65cf4082f9244d8b017c6cf2a30a3b5aede0458026461"
    "80b52ad3b2406884fe93ff83e698f04b7569b561bf22e4a81d07afcc16c20e5c1132b7a44b71"
    "6d65a36666fff34def6d2016a6aced6b24670b1487da08d2a755507718d9c3298b6e2c4ff267"
    "d242f0891a4fb9011190ae57330876931d9"
)

ST_V6_CBC_SHA512_MIN10_BLOB_HEX = (
    "6f6e6566696c653107014101000001cc70f5fc9464d4df2cac71ca16bb976773656e63737431"
    "01030a0000002185f1e41e65a040b2809296fdf60eef3390d3df76f7501b773d362e0949356e"
    "700303700a5844ab32a1ed035047c3539d55200e93c35e251286b3b9e2877ab52f12e453c09a"
    "9241099e682937f8825926287feba5149d9965a48cd3e77ec6e6417b758a1dd3bf5229a6941d"
    "6981d1028809d1b9a84b4435dde211a17f4468a2ee10e3e509616cf52d794065e75b9de97a69"
    "3ea246799a84de902520ac43f0065f34ed8e8317a7f4262b891e2fb993b23fcb66fc9e7879dd"
    "170364bbaa08ad1a1f6d3f81429cf3641291f8b05db9ad1c91831d03b4eb03cd21cc1613e13c"
    "0c905085b2dbfa460835f8ff9648399e4ecd4ec9a18d890b45bf451a970d3c43ebc865242cf2"
    "7627778a12123631fe88390f6dc3100d920a34f583df76a664f1f4e2c82bb502dfcb2dbed1e1"
    "0f82f85346f3a6588000000000"
)
ST_V6_CBC_SHA512_MIN10_LINE = (
    "$roboform$*3*10*85f1e41e65a040b2809296fdf60eef3390d3df76f7501b773d362e094935"
    "6e7003*700a5844ab32a1ed035047c3539d55200e93c35e251286b3b9e2877ab52f12e453c09"
    "a9241099e682937f8825926287feba5149d9965a48cd3e77ec6e6417b758a1dd3bf5229a6941"
    "d6981d1028809d1b9a84b4435dde211a17f4468a2ee10e3e509616cf52d794065e75b9de97a6"
    "93ea246799a84de902520ac43f0065f34ed8e8317a7f4262b891e2fb993b23fcb66fc9e7879d"
    "d170364bbaa08ad1a1f6d3f81429cf3641291f8b05db9ad1c91831d03b4eb03cd21cc1613e13"
    "c0c905085b2dbfa460835f8ff9648399e4ecd4ec9a18d890b45bf451a970d3c43ebc865242cf"
    "27627778a12123631fe88390f6dc3100d920a34f583df76a664f1f4e2c82bb502dfcb2dbed1e"
    "10f82f85346f3a65880"
)

ST_V7_CBC_SHA256_DESKTOP_BLOB_HEX = (
    "6f6e6566696c65310701e00000002a8202ac54dee3efdf40137f511a4d516773656e63737431"
    "010240420f001001529e9ec2e2365d108210787965b3ab01affb9c4915a006c051d97b384c5d"
    "df900e94a20e09ae7c79380b63a4d2396f671d266a08845fca079284e33d170f00365d765667"
    "149d5e49efc0c0df2e9c411de1471285ba930813e100ed1504be8c84e24d1b61b25b3c7daf47"
    "59105834d1b929dd2f8a172f695a76c861c0aba3297fa30dfc1e6d6a80e2f546c868fac85592"
    "a235c9e7256064d21890c07cd2e251af9ec7f946d060254bcb3362bfc5241c613528543878ec"
    "9b6f9eb89dd6e9f813b4afdb23f4b00116a0518e11f93a6f3cd900000000"
)
ST_V7_CBC_SHA256_DESKTOP_LINE = (
    "$roboform$*2*1000000*01529e9ec2e2365d108210787965b3ab*affb9c4915a006c051d97b"
    "384c5ddf900e94a20e09ae7c79380b63a4d2396f671d266a08845fca079284e33d170f00365d"
    "765667149d5e49efc0c0df2e9c411de1471285ba930813e100ed1504be8c84e24d1b61b25b3c"
    "7daf4759105834d1b929dd2f8a172f695a76c861c0aba3297fa30dfc1e6d6a80e2f546c868fa"
    "c85592a235c9e7256064d21890c07cd2e251af9ec7f946d060254bcb3362bfc5241c61352854"
    "3878ec9b6f9eb89dd6e9f813b4afdb23f4b00116a0518e11f93a6f3cd9"
)


def self_test():
    import tempfile  # noqa: F811  (local import mirrors legacy style)

    # ---------------- the LIVE sample's exact layout (desktop v10):
    # alg 2, iters 1M, salt 16, extra_len=1, options 0x01, MD5 framing.
    # The gs stream is rebuilt from the expected line's own fields, so the
    # parser must reproduce the line byte-for-byte.
    parts = ST_LIVE_LINE.split("*")
    live_alg = int(parts[1])
    live_iters = int(parts[2])
    live_salt = bytes.fromhex(parts[3])
    live_ct = bytes.fromhex(parts[4])
    gs = _st_gs(live_alg, live_iters, live_salt, 0x01, live_ct, extra_len=1)
    blob = _st_container(gs, flags=7, method=1)
    one = parse_onefile(blob, "synthetic-live", [])
    assert one and one[0] == MODE_RF_ALG2 and one[1] == ST_LIVE_LINE, one

    # ... and through a synthetic desktop Profiles tree (with backup
    # duplicates that must dedupe away)
    with tempfile.TemporaryDirectory() as td:
        root = os.path.join(td, "RoboForm", "Profiles")
        prof = os.path.join(root, "Default Profile")
        os.makedirs(prof)
        with open(os.path.join(prof, "_user-data.rfo"), "wb") as f:
            f.write(blob)
        with open(os.path.join(prof, "_user-data-backup.rfo"), "wb") as f:
            f.write(blob)
        bak = os.path.join(prof, "_gsdata_", "_backup_", "Default Profile")
        os.makedirs(bak)
        with open(os.path.join(bak, "_user-data.rfo"), "wb") as f:
            f.write(blob)
        res = scan_profiles_root(root)
    assert len(res["hashes"]) == 1, res
    assert res["hashes"][0]["hash"] == ST_LIVE_LINE, res
    assert res["hashes"][0]["mode"] == MODE_RF_ALG2, res
    assert "Default Profile" in res["hashes"][0]["where"], res

    # ---------------- the producer vectors through the parser
    # (every era: alg 2/3/4, salts 16/17/32/33, options 0/1/3)
    for blob_hex, mode, line in (
            (ST_V1_GCM_SHA512_1M_BLOB_HEX, MODE_RF_ALG34,
             ST_V1_GCM_SHA512_1M_LINE),
            (ST_V2_GCM_SHA512_4096_BLOB_HEX, MODE_RF_ALG34,
             ST_V2_GCM_SHA512_4096_LINE),
            (ST_V3_CBC_SHA512_1M_BLOB_HEX, MODE_RF_ALG34,
             ST_V3_CBC_SHA512_1M_LINE),
            (ST_V4_CBC_SHA256_1M_BLOB_HEX, MODE_RF_ALG2,
             ST_V4_CBC_SHA256_1M_LINE),
            (ST_V5_CBC_SHA256_NOOPT_BLOB_HEX, MODE_RF_ALG2,
             ST_V5_CBC_SHA256_NOOPT_LINE),
            (ST_V7_CBC_SHA256_DESKTOP_BLOB_HEX, MODE_RF_ALG2,
             ST_V7_CBC_SHA256_DESKTOP_LINE)):
        one = parse_onefile(bytes.fromhex(blob_hex), "vector", [])
        assert one and one[0] == mode and one[1] == line, (mode, one)

    # v6 (iters=10) is below the extractor's [100, 67108864] contract ->
    # skip with a note, never a line the operator wasn't warned about
    notes = []
    one = parse_onefile(bytes.fromhex(ST_V6_CBC_SHA512_MIN10_BLOB_HEX),
                        "v6", notes)
    assert one is None and any("iteration count" in n for n in notes), \
        (one, notes)

    # ---------------- skip-with-note cases (never a crash, never a line)
    ct48 = live_ct[:48]
    cases = []
    # no master password (flags&2 clear)
    cases.append((_st_container(gs, flags=5, method=1),
                  "master password"))
    # wrong outer magic
    cases.append((b"onefile2" + blob[8:], "not a RoboForm OneFile"))
    # inner magic missing
    cases.append((_st_container(b"notags!!" + bytes(100)),
                  "gsencst1 magic missing"))
    # unsupported algorithm
    cases.append((_st_container(_st_gs(5, live_iters, live_salt, 0x01,
                                       ct48)), "algorithm 5"))
    # iterations outside [100, 67108864]
    cases.append((_st_container(_st_gs(2, 99, live_salt, 0x01, ct48)),
                  "iteration count"))
    cases.append((_st_container(_st_gs(2, 67108865, live_salt, 0x01, ct48)),
                  "iteration count"))
    # empty salt
    cases.append((_st_container(_st_gs(2, live_iters, b"", 0x01, ct48)),
                  "empty KDF salt"))
    # salt outside the module contract (alg 3 with a 16-byte salt)
    cases.append((_st_container(_st_gs(3, live_iters, live_salt, 0x01,
                                       ct48)), "salt length"))
    # truncated frame (declared length beyond the data)
    bad_frame = bytearray(blob[:14]) + struct.pack("<I", 999999)
    cases.append((bytes(bad_frame), "malformed frame"))
    # unsupported checksum method
    cases.append((ONEFILE_MAGIC + bytes([7, 2]) + bytes(64), "checksum method"))
    # frame checksum corrupted
    corrupt = bytearray(blob)
    corrupt[14] ^= 0xFF
    cases.append((bytes(corrupt), "checksum mismatch"))
    # ciphertext prefix too short
    cases.append((_st_container(_st_gs(2, live_iters, live_salt, 0x01,
                                       live_ct[:32])), "too short"))
    for data, frag in cases:
        notes = []
        one = parse_onefile(data, "case", notes, expect=True)
        assert one is None and any(frag in n for n in notes), \
            (frag, one, notes)

    # foreign bytes stay silent when not expected
    notes = []
    assert parse_onefile(b"total junk", "junk", notes) is None
    assert not notes

    # ---------------- same-salt dedupe (gotcha #47)
    line2 = ST_V4_CBC_SHA256_1M_LINE
    parts2 = line2.split("*")
    assert _verifier_key(ST_LIVE_LINE, MODE_RF_ALG2) != \
        _verifier_key(line2, MODE_RF_ALG2)  # different salt -> both kept
    dup = "*".join(parts2[:4]) + "*" + parts[4]  # v4 params, live ct
    assert _verifier_key(line2, MODE_RF_ALG2) == \
        _verifier_key(dup, MODE_RF_ALG2)  # same salt -> dedupes

    # ---------------- extension storage through a synthetic IndexedDB
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(
            td, "chrome-extension_%s_0.indexeddb.leveldb"
                % ROBOFORM_EXTENSION_IDS[0])
        os.makedirs(db)
        # value = fake structured-clone header + the container (magic scan
        # must find it mid-record), plus a foreign record that stays quiet
        _write_log(os.path.join(db, "000003.log"), [
            (b'\x01\x30profiles\x00\x00\x08user-data.rfo',
             b"\xff\x0d\x42\x80\x04" + blob),
            (b"preferences", b"\x01{}"),
        ])
        blob_dir = os.path.join(
            td, "chrome-extension_%s_0.indexeddb.blob"
                % ROBOFORM_EXTENSION_IDS[0])
        os.makedirs(os.path.join(blob_dir, "1"))
        with open(os.path.join(blob_dir, "1", "00"), "wb") as f:
            f.write(b"\x00" * 40 + blob)  # external blob, offset magic
        res = scan_indexeddb_dir(db, blob_dir)
    assert len(res["hashes"]) == 1, res
    assert res["hashes"][0]["hash"] == ST_LIVE_LINE, res

    # ------------- blob-only vault: the leveldb holds just a blob
    # reference (real Chromium stores Blob values OUTSIDE the leveldb),
    # so both the probe and the scan must follow the .blob sibling
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(
            td, "chrome-extension_%s_0.indexeddb.leveldb"
                % ROBOFORM_EXTENSION_IDS[0])
        os.makedirs(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b'\x01\x30profiles\x00\x00\x08user-data.rfo',
             b"\xff\x0d\x62\x18blob-reference-without-magic"),
        ])
        blob_dir = os.path.join(
            td, "chrome-extension_%s_0.indexeddb.blob"
                % ROBOFORM_EXTENSION_IDS[0])
        os.makedirs(os.path.join(blob_dir, "1"))
        with open(os.path.join(blob_dir, "1", "00"), "wb") as f:
            f.write(blob)
        assert _probe_indexeddb(db), "user-data.rfo key alone must probe"
        assert _probe_indexeddb(db, blob_dir)
        res = scan_indexeddb_dir(db, blob_dir)
        assert len(res["hashes"]) == 1, res
        assert res["hashes"][0]["hash"] == ST_LIVE_LINE, res

    # ------------- server mirror: one account, three containers in the
    # extension IndexedDB (user-data.rfo body + sync-state + app-data.rfo
    # body). Default must emit ONLY the current user-data.rfo vault body;
    # --include-backups emits all three. Blob references are paired to
    # record keys by exact byte size (real Chromium .blob files are
    # named by blob number, not uuid — e.g. <db>/2/00/11).
    def _st_ssv_blob_ref(size):
        return (b"\xff\x0d\x62\x22\x20"
                + b"0123456789abcdef0123456789abcdef"
                + b"\x22\x18application/octet-stream"
                + struct.pack("<Q", size))
    v1 = bytes.fromhex(ST_V1_GCM_SHA512_1M_BLOB_HEX) + b"\x00" * 13
    v7 = bytes.fromhex(ST_V7_CBC_SHA256_DESKTOP_BLOB_HEX) + b"\x00" * 7
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(
            td, "chrome-extension_%s_0.indexeddb.leveldb"
                % ROBOFORM_EXTENSION_IDS[0])
        os.makedirs(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b'\x01\x30profiles\x00\x00\x08user-data.rfo\x00body',
             _st_ssv_blob_ref(len(blob))),
            (b'\x01\x30profiles\x00\x00\x08user-data.rfo\x00etag',
             b'"B20F000000000000EE100F6B"'),
            (b'\x01\x30profiles\x00\x00\x08user-data.rfo\x00sync-state',
             _st_ssv_blob_ref(len(v7))),
            (b'\x01\x30profiles\x00\x00\x08app-data.rfo\x00body',
             _st_ssv_blob_ref(len(v1))),
        ])
        blob_dir = os.path.join(
            td, "chrome-extension_%s_0.indexeddb.blob"
                % ROBOFORM_EXTENSION_IDS[0])
        os.makedirs(os.path.join(blob_dir, "2", "00"))
        for name, data in (("11", blob), ("12", v7), ("13", v1)):
            with open(os.path.join(blob_dir, "2", "00", name), "wb") as f:
                f.write(data)
        res = scan_indexeddb_dir(db, blob_dir)
        assert [h["hash"] for h in res["hashes"]] == [ST_LIVE_LINE], res
        assert res["note"] and "skipped" in res["note"], res
        res_all = scan_indexeddb_dir(db, blob_dir, include_backups=True)
        got = sorted(h["hash"] for h in res_all["hashes"])
        assert got == sorted([ST_LIVE_LINE, ST_V1_GCM_SHA512_1M_LINE,
                              ST_V7_CBC_SHA256_DESKTOP_LINE]), res_all

    # ------------- probe via the .blob sibling alone: generic keys and
    # no magic in the leveldb at all — only the blob files carry it
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "x.indexeddb.leveldb")
        os.makedirs(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"preferences", b"\x01{}"),
        ])
        blob_dir = os.path.join(td, "x.indexeddb.blob")
        os.makedirs(blob_dir)
        with open(os.path.join(blob_dir, "00"), "wb") as f:
            f.write(blob)
        assert not _probe_indexeddb(db)
        assert _probe_indexeddb(db, blob_dir)

    # ------------- vault chunked across several blob files: the magic
    # sits in chunk 1, the container spans both — the concatenation pass
    # must still extract it
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "x.indexeddb.leveldb")
        os.makedirs(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"profiles", b"\x01{}"),
        ])
        blob_dir = os.path.join(td, "x.indexeddb.blob")
        os.makedirs(blob_dir)
        half = len(blob) // 2
        with open(os.path.join(blob_dir, "00"), "wb") as f:
            f.write(blob[:half])
        with open(os.path.join(blob_dir, "01"), "wb") as f:
            f.write(blob[half:])
        res = scan_indexeddb_dir(db, blob_dir)
        assert len(res["hashes"]) == 1, res
        assert res["hashes"][0]["hash"] == ST_LIVE_LINE, res

    # ------------- Windows browser depth: root/<Vendor>/<Browser>/
    # User Data/<profile>/IndexedDB must be reached by the glob AND by
    # the fallback walk (both used to miss it on Windows Chrome)
    import glob as _glob_mod
    with tempfile.TemporaryDirectory() as td:
        for rel in (os.path.join("Google", "Chrome"),
                    os.path.join("BraveSoftware", "Brave-Browser")):
            db = os.path.join(
                td, rel, "User Data", "Default", "IndexedDB",
                "chrome-extension_%s_0.indexeddb.leveldb"
                % ROBOFORM_EXTENSION_IDS[0])
            os.makedirs(db)
            _write_log(os.path.join(db, "000003.log"), [
                (b'\x01\x30profiles\x00\x00\x08user-data.rfo',
                 b"\xff\x0d\x42\x80\x04" + blob)])
            hit = [s for s in find_stores(roots=[td]) if s["path"] == db]
            assert hit, (rel, "glob missed the store")
            res = route_scan(hit[0])
            assert res["hashes"][0]["hash"] == ST_LIVE_LINE, res
            real_glob = _glob_mod.glob
            _glob_mod.glob = lambda pat: []
            try:
                hit2 = [s for s in find_stores(roots=[td])
                        if s["path"] == db]
            finally:
                _glob_mod.glob = real_glob
            assert hit2, (rel, "fallback walk missed the store")

    # ---------------- generic folder sweep: .rfo + raw sqlite (Firefox-ish)
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "_user-data.rfo"), "wb") as f:
            f.write(bytes.fromhex(ST_V1_GCM_SHA512_1M_BLOB_HEX))
        with open(os.path.join(td, "roboform.sqlite"), "wb") as f:
            f.write(b"SQLite format 3\x00" + bytes(200)
                    + bytes.fromhex(ST_V7_CBC_SHA256_DESKTOP_BLOB_HEX))
        res = scan_generic_dir(td)
    got = sorted(h["hash"] for h in res["hashes"])
    assert got == sorted([ST_V1_GCM_SHA512_1M_LINE,
                          ST_V7_CBC_SHA256_DESKTOP_LINE]), res

    # ---------------- empty directory
    with tempfile.TemporaryDirectory() as td:
        res = scan_profiles_root(td)
    assert res["hashes"] == [] and res["note"]
    with tempfile.TemporaryDirectory() as td:
        res = scan_generic_dir(td)
    assert res["hashes"] == [] and res["note"]

    print("self-test OK")
    return 0


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract RoboForm master-password hashes from the "
                    "local OneFile vault (modes 90066/90067). "
                    "Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific vault FILE (_user-data.rfo) "
                             "or a folder instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected installation "
                             "without prompting")
    parser.add_argument("--output", metavar="FILE", default=None,
                        help="where to save the result (default: "
                             + OUTPUT_NAME + " next to the script)")
    parser.add_argument("--include-backups", action="store_true",
                        help="also extract backup copies of the vault "
                             "(default: one line per account — only the "
                             "current file)")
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
            print("error: nothing to scan at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores() + find_firefox_targets()
        if not targets:
            print("No RoboForm storage detected on this machine.")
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
            targets = targets_from_path(path)
            if targets is None:
                print("error: nothing to scan at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores() + find_firefox_targets()
            if not targets:
                print("No RoboForm storage detected on this machine (no "
                      "desktop profile data, no browser extension data).")
                print("If RoboForm IS installed here, close the browser "
                      "completely and run again — locked files can hide "
                      "it. If your RoboForm data lives on another "
                      "machine, copy the relevant folder over and run "
                      "again with Manual — or contact us and we will "
                      "guide you.")
                return 1
            options = [("All locations found", None)] + \
                      [("%s (%s)" % (s["where"], s["path"]), None)
                       for s in targets]
            choice = arrow_select("Select storage:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    for legacy in legacy_data_dirs():
        print("note: legacy RoboForm 7-era data folder found at %s — this "
              "is an older, unsupported format (per-passcard files, not "
              "the OneFile vault); contact us if you need it processed"
              % legacy, file=sys.stderr)

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            result = route_scan(t, include_backups=args.include_backups)
        for e in result["hashes"]:
            all_hashes.append((e.get("path", t["path"]), e["where"],
                               e["hash"], e["mode"]))
        if result["note"]:
            notes.append(result["note"])

    if sys.stdout.isatty():
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in notes:
        print("note: %s" % n, file=sys.stderr)

    if not all_hashes:
        print("\nNo crackable hash could be extracted from the scanned "
              "storage.")
        print("A RoboForm profile without a master password stores the "
              "vault unencrypted (there is nothing to crack). Otherwise, "
              "contact us — we will guide you through a manual "
              "extraction.")
        return 1

    lines = []
    box = ["Successfully extracted!", ""]
    seen = set()
    seen_verifiers = set()
    dropped_verifier_dupes = 0
    for path, where, h, mode in all_hashes:
        if h in seen:
            continue
        seen.add(h)
        vkey = _verifier_key(h, mode)
        if vkey in seen_verifiers:
            dropped_verifier_dupes += 1
            continue
        seen_verifiers.add(vkey)
        box.append("[File] %s (%s)" % (path, where))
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
    if dropped_verifier_dupes:
        print("note: skipped %d additional vault record(s) for account(s) "
              "already covered above — one verifier per account is enough "
              "(and hashcat refuses same-salt duplicates)"
              % dropped_verifier_dupes, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
