#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""MyTonWallet extractor — emits $tonwallet$ hashes (mode 90040).

Three eras (covers MyTonWallet and the official TON Foundation "Gram
Wallet", which is the same product):

  era C (current, "Enclave"): IndexedDB "enclave" store holds
      PasscodeAuth:salt / PasscodeAuth:verifierSalt (base64) and
      PasscodeAuth:verifier = hex(PBKDF2-SHA256(passcode, verifierSalt,
      100000, 32)) in the clear - a pure KDF verifier.

  era B (bulk of installs): chrome.storage.local record `accounts`;
      accounts[id].mnemonicEncrypted = "saltHex:ivHex:ctBase64",
      PBKDF2-SHA256(pass, salt 16B, 100000, 32) + AES-256-GCM (iv 12B),
      plaintext = BIP39 words joined by commas.

  era A (oldest): same field, no colons - ivHex24 glued to the base64
      blob; key = bare SHA256(password), AES-256-GCM.

Hash grammar (our module 90040):

    $tonwallet$c$<verifierSalt hex>$<verifier hex>
    $tonwallet$b$<salt hex>$<iv hex>$<blob b64>
    $tonwallet$a$<iv hex>$<blob b64>

Blobs of 32 bytes or less are emitted whole (the module verifies the full
GCM tag); larger ones are truncated to a 32-byte sample (comma-joined
word shape). No seed material ever leaves the machine.

Firefox is supported too (eras A/B): there chrome.storage.local lives in
the extension's IndexedDB (sqlite) inside the Firefox profile.

The Electron desktop app ("My Wallet", the 2026 rebrand of MyTonWallet)
stores the same records in %APPDATA%\MyTonWallet\IndexedDB\
*.indexeddb.leveldb (userData is keyed by the PACKAGED name MyTonWallet,
not the visible rebrand) — every origin folder is scanned, because the
app's origin migration does not move the enclave DB. Era C verifier
records carrying a "<rounds>:" prefix other than 100000 (e.g. 600000)
are skipped honestly: mode 90040 cracks 100000 only, and a silently
uncrackable line is worse than none.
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

MODE = 90040
OUTPUT_NAME = "tonwallet-hash.txt"

EXTENSION_IDS = {
    "fldfpgipfncgndfolcbkdeeknbbbnhcc": "MyTonWallet",
    "nphplpgoakhhjchkkhmiggakijnkhfnd": "Gram Wallet",
}
LES_NAME = "Local Extension Settings"
IDB_DIR_NAME = "IndexedDB"
DEFAULT_ROUNDS = 100000
MAX_BLOB = 32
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

B64_RE = re.compile(rb"[A-Za-z0-9+/]{20,}={0,2}")
HEX64_RE = re.compile(rb"[0-9a-fA-F]{64}")
B64_24_RE = re.compile(rb"[A-Za-z0-9+/]{22}==")


# ------------------------------------------------------------------ hashing

def format_hash_c(verifier_salt, verifier_hex):
    return "$tonwallet$c$%s$%s" % (verifier_salt.hex(), verifier_hex)


def format_hash_b(salt_hex, iv_hex, blob):
    return "$tonwallet$b$%s$%s$%s" % (
        salt_hex, iv_hex, base64.b64encode(blob).decode("ascii"))


def format_hash_a(iv_hex, blob):
    return "$tonwallet$a$%s$%s" % (iv_hex, base64.b64encode(blob).decode("ascii"))


def derive_key(password, salt, rounds=DEFAULT_ROUNDS):
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", password, salt, rounds, 32)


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
    for _ in range(4):  # unwrap JSON-encoded JSON strings AND the modern
        # Chrome envelope {"__json__": true, "value": ...}
        if isinstance(obj, dict) and obj.get("__json__") is True \
                and "value" in obj:
            obj = obj["value"]
            continue
        if isinstance(obj, str):
            try:
                obj = json.loads(obj)
            except ValueError:
                break  # a plain string value, keep it
            continue
        break
    return obj


def parse_mnemonic_encrypted(s):
    """accounts[].mnemonicEncrypted -> ("b", salt_hex, iv_hex, blob) or
    ("a", None, iv_hex, blob) or None."""
    if not isinstance(s, str):
        return None
    parts = s.split(":")
    if len(parts) == 3:
        salt_hex, iv_hex, ct_b64 = parts
        if len(salt_hex) != 32 or len(iv_hex) != 24:
            return None
        try:
            bytes.fromhex(salt_hex)
            bytes.fromhex(iv_hex)
            blob = base64.b64decode(ct_b64, validate=True)
        except ValueError:
            return None
        if len(blob) < 26:
            return None
        return ("b", salt_hex.lower(), iv_hex.lower(), blob)
    if len(parts) == 1:
        if len(s) < 24 + 36:
            return None
        iv_hex = s[:24]
        try:
            bytes.fromhex(iv_hex)
            blob = base64.b64decode(s[24:], validate=True)
        except ValueError:
            return None
        if len(blob) < 26:
            return None
        return ("a", None, iv_hex.lower(), blob)
    return None


def parse_accounts_record(value):
    """`accounts` record -> list of parsed mnemonicEncrypted values."""
    obj = _json_layers(value)
    if not isinstance(obj, dict):
        return []
    out = []
    for item in obj.values():
        if not isinstance(item, dict):
            continue
        parsed = parse_mnemonic_encrypted(item.get("mnemonicEncrypted"))
        if parsed is not None:
            out.append(parsed)
    return out


_VERIFIER_RE = re.compile(rb"(?:(\d{5,7}):)?([0-9a-fA-F]{64})")


def _key_endswith(key, suffix):
    """IDB record keys may be plain bytes (UTF-8) or UTF-16 code units —
    real Chromium IndexedDB string-key encoding is 0x15 + UTF-16BE
    (big-endian code units, for key-sort order; reproduced live in
    headless Chrome 2026-12-07), so an ASCII-only suffix match misses
    every real record."""
    if not isinstance(key, bytes):
        return False
    return key.endswith(suffix) or key.endswith(
        suffix.decode("ascii").encode("utf-16-be"))


def _key_contains(key, needle):
    """Substring variant of _key_endswith (both encodings, case-folded
    on the ASCII needle)."""
    if not isinstance(key, bytes):
        return False
    low = needle.decode("ascii").lower()
    return low.encode() in key.lower() or \
        low.encode("utf-16-be") in key.lower()


def _string_views(value):
    """Views of a structured-clone value for text regexing: the raw
    bytes (one-byte strings) and the two UTF-16LE-flattened phases
    (V8 two-byte strings — current wallets sometimes serialize the
    verifier pair as two-byte strings; an ASCII-only regex then sees
    nothing and a stale one-byte version wins by default)."""
    return (value, value[0::2], value[1::2])


def parse_enclave_payloads(key, value):
    """IndexedDB enclave records -> ("salt", salt_bytes, None) or
    ("verifier", verifier_hex, rounds). The verifier record is bare
    64-hex for 100000 iterations, or "<rounds>:<64hex>" (the desktop
    app can write 600000) — rounds travel with the record so callers
    never silently emit a line the module cannot crack."""
    if not isinstance(key, bytes) or not isinstance(value, (bytes, bytearray)):
        return None
    value = bytes(value)
    if _key_endswith(key, b"PasscodeAuth:verifier"):
        for view in _string_views(value):
            m = _VERIFIER_RE.search(view)
            if m:
                rounds = int(m.group(1)) if m.group(1) else 100000
                return ("verifier", m.group(2).decode().lower(), rounds)
    if _key_endswith(key, b"PasscodeAuth:verifierSalt"):
        for view in _string_views(value):
            m = B64_24_RE.search(view)
            if m:
                try:
                    salt = base64.b64decode(m.group(0), validate=True)
                except ValueError:
                    return None
                if len(salt) == 16:
                    return ("salt", salt, None)
    return None


def _json_embedded(value):
    """First decodable JSON object text inside a structured-clone value
    (desktop keyval-store records wrap JSON in serialization bytes)."""
    dec = json.JSONDecoder()
    start = 0
    while True:
        i = value.find(b"{", start)
        if i < 0:
            return None
        start = i + 1
        try:
            obj, _end = dec.raw_decode(value[i:].decode("utf-8", "strict"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(obj, dict):
            return obj
    return None


_ERA_B_RE = re.compile(
    rb"[0-9a-fA-F]{32}:[0-9a-fA-F]{24}:[A-Za-z0-9+/]{16,400}={0,2}")
_ERA_A_RE = re.compile(rb"[0-9a-fA-F]{24}[A-Za-z0-9+/]{20,400}={0,2}")


def _desktop_keyval_blobs(key, value):
    """Desktop keyval-store record (IndexedDB structured-clone) -> parsed
    mnemonicEncrypted tuples (eras A/B). Strings live verbatim inside
    the serialized value; `accounts` may be an embedded JSON object."""
    if not isinstance(value, (bytes, bytearray)):
        return []
    value = bytes(value)
    out = []
    obj = _json_embedded(value)
    if obj is not None:
        for item in obj.values():
            if isinstance(item, dict):
                parsed = parse_mnemonic_encrypted(
                    item.get("mnemonicEncrypted"))
            elif isinstance(item, str):
                parsed = parse_mnemonic_encrypted(item)
            else:
                continue
            if parsed is not None:
                out.append(parsed)
    for m in _ERA_B_RE.finditer(value):
        parsed = parse_mnemonic_encrypted(
            m.group(0).decode("ascii", "replace"))
        if parsed is not None:
            out.append(parsed)
    if _key_contains(key, b"mnemonicEncrypted"):
        for m in _ERA_A_RE.finditer(value):
            if b":" in m.group(0):
                continue
            parsed = parse_mnemonic_encrypted(
                m.group(0).decode("ascii", "replace"))
            if parsed is not None:
                out.append(parsed)
    return out


def _build_cands(blobs, verifier_salts, verifiers):
    """(ordinal, era, ...) tuples -> ranked (era c<b<a, ordinal, hash,
    where) candidate list."""
    cands = []
    for o, era, salt_hex, iv_hex, blob in blobs:
        blob = blob[:MAX_BLOB]
        if era == "b":
            cands.append((1, o, format_hash_b(salt_hex, iv_hex, blob),
                          "mnemonicEncrypted (era b)"))
        else:
            cands.append((2, o, format_hash_a(iv_hex, blob),
                          "mnemonicEncrypted (era a)"))
    # setup writes salt/verifierSalt/verifier in one batch (consecutive
    # seqs): pair each verifier with its CLOSEST-sequence verifierSalt —
    # a salt x verifier cartesian would invent cross-version pairs that
    # never existed and never crack (live: passcode change left two
    # pairs in one store)
    for vo, ver in verifiers:
        if verifier_salts:
            so, salt = min(verifier_salts, key=lambda s: abs(s[0] - vo))
            cands.append((0, vo, format_hash_c(salt, ver),
                          "PasscodeAuth verifier (era c)"))
    return cands


def _rank_select(cands, all_records):
    """Candidates -> (entries, skipped): dedupe by hash (best era rank /
    ordinal wins), sort current-era-first then newest, keep one line
    unless all_records."""
    best = {}
    for rank, o, h, where in cands:
        cur = best.get(h)
        if cur is None or (rank, -o) < (cur[0], -cur[1]):
            best[h] = (rank, o, where)
    cands = sorted(((r, o, h, w) for h, (r, o, w) in best.items()),
                   key=lambda c: (c[0], -c[1], c[2]))
    skipped = 0
    if not all_records and len(cands) > 1:
        skipped = len(cands) - 1
        cands = cands[:1]
    entries = [{"hash": h, "mode": MODE, "where": w}
               for _r, _o, h, w in cands]
    return entries, skipped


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
    """Scan a MyTonWallet extension LevelDB directory (era A/B records),
    plus the profile's IndexedDB enclave store (era C) next to it.

    One profile can hold many verifier candidates: several accounts in
    one `accounts` record, and STALE VERSIONS of that record left in
    LevelDB after a passcode change (old salts never crack with the
    current passcode — seen live 2026-12-06). Default emission is ONE
    line per profile: the current era (C > B > A) and within it the
    newest record version by LevelDB SEQUENCE NUMBER (the only true
    write order — file-type ordering is not chronological);
    all_records=True emits every candidate."""
    blobs = []           # (seq, era, salt_hex, iv_hex, blob)
    verifier_salts = []  # (seq, salt)
    verifiers = []       # (seq, verifier_hex)
    unsupported = set()
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for seq, key, value in leveldb_payloads_seq(tmp):
            if not isinstance(key, bytes):
                continue
            name = key.split(b"\x00\x01")[-1]
            if name == b"accounts":
                for era, salt_hex, iv_hex, blob in parse_accounts_record(
                        value):
                    blobs.append((seq, era, salt_hex, iv_hex, blob))
    # era C: the EXTENSION's own IndexedDB LevelDB only (origin
    # chrome-extension_<id>) — sweeping every origin in the profile
    # copies and parses hundreds of MB of unrelated storage (the
    # enclave DB lives under the extension's own origin). When the
    # target is a specific extension's Local Extension Settings dir,
    # restrict to THAT extension's IDB: pooling both wallet ids lets
    # the OTHER wallet's verifier outrank this target's own (live bug
    # 2026-12-07: scanning My Wallet emitted Gram Wallet's pair).
    idb_dir = os.path.join(os.path.dirname(os.path.dirname(db_dir)),
                           "IndexedDB")
    if os.path.isdir(idb_dir):
        ext_id = os.path.basename(db_dir)
        pool = [ext_id] if ext_id in EXTENSION_IDS \
            else list(EXTENSION_IDS)
        want_idb = {"chrome-extension_%s_0.indexeddb.leveldb" % eid
                    for eid in pool}
        try:
            idb_children = [os.path.join(idb_dir, d)
                            for d in os.listdir(idb_dir)
                            if d in want_idb
                            and os.path.isdir(os.path.join(idb_dir, d))]
        except OSError:
            idb_children = []
        for cidx, child in enumerate(idb_children):
            with tempfile.TemporaryDirectory() as tmp:
                failures += ["IndexedDB/" + f
                             for f in copy_to_temp(child, tmp)]
                for seq, key, value in leveldb_payloads_seq(tmp):
                    rec = parse_enclave_payloads(key, value)
                    if rec is None:
                        continue
                    kind, first, second = rec
                    # seq is per-leveldb; namespace it per origin dir so
                    # candidates from different origins stay comparable
                    oseq = (cidx + 1) * 10 ** 18 + seq
                    if kind == "salt":
                        verifier_salts.append((oseq, first))
                    elif second != DEFAULT_ROUNDS:
                        unsupported.add(second)
                    else:
                        verifiers.append((oseq, first))
    entries, skipped = _rank_select(
        _build_cands(blobs, verifier_salts, verifiers), all_records)
    warns = []
    for rounds in sorted(unsupported):
        warns.append("PasscodeAuth verifier uses %d PBKDF2 iterations "
                     "(mode %d supports %d) — skipped, contact us"
                     % (rounds, MODE, DEFAULT_ROUNDS))
    if verifier_salts and not verifiers and not unsupported:
        warns.append("verifierSalt found but no PasscodeAuth:verifier")
    if verifiers and not verifier_salts:
        warns.append("PasscodeAuth:verifier found but no verifierSalt")
    note = None
    if skipped:
        note = ("kept one verifier (current era, newest record version — "
                "older versions can carry a stale passcode); %d skipped "
                "— rerun with --all-records to emit them all" % skipped)
    if not entries:
        note = ("%s: no MyTonWallet vault records found (the wallet may "
                "be empty or never set up)" % db_dir)
    if warns:
        w = "%s: %s" % (db_dir, "; ".join(warns))
        note = "%s; %s" % (note, w) if note else w
    if failures:
        warn = ("%s: could not copy %s — close the browser and run again"
                % (db_dir, ", ".join(failures)))
        note = "%s; %s" % (note, warn) if note else warn
    return {"hashes": entries, "note": note}


def scan_desktop_idb(app_root, all_records=False):
    """My Wallet (MyTonWallet) Electron desktop app -> hash lines.

    userData lives at %APPDATA%\\MyTonWallet (the packaged app name —
    the "My Wallet" rebrand never reaches disk; verified in the
    official repo's electron-builder config, v26.11.13). The enclave
    IndexedDB (era C) and the legacy keyval-store records (eras A/B)
    live under IndexedDB\\*.indexeddb.leveldb — EVERY origin folder is
    scanned, because the app's origin migration does not move the
    enclave DB (https_web.mywallet.io / file__ / https_mytonwallet.app
    / https_beta.mywallet.io)."""
    blobs = []           # (ordinal, era, salt_hex, iv_hex, blob)
    verifier_salts = []  # (ordinal, salt)
    verifiers = []       # (ordinal, verifier_hex)
    unsupported = set()
    failures = []
    idb_root = os.path.join(app_root, IDB_DIR_NAME)
    children = []
    if os.path.isdir(idb_root):
        try:
            children = sorted(
                os.path.join(idb_root, d) for d in os.listdir(idb_root)
                if d.endswith(".indexeddb.leveldb")
                and os.path.isdir(os.path.join(idb_root, d)))
        except OSError:
            children = []
    for cidx, child in enumerate(children):
        with tempfile.TemporaryDirectory() as tmp:
            failures += ["IndexedDB/" + f for f in copy_to_temp(child, tmp)]
            for seq, key, value in leveldb_payloads_seq(tmp):
                if not isinstance(key, bytes):
                    continue
                oseq = (cidx + 1) * 10 ** 18 + seq
                rec = parse_enclave_payloads(key, value)
                if rec is not None:
                    kind, first, second = rec
                    if kind == "salt":
                        verifier_salts.append((oseq, first))
                    elif second != DEFAULT_ROUNDS:
                        unsupported.add(second)
                    else:
                        verifiers.append((oseq, first))
                if _key_contains(key, b"accounts") or \
                        _key_contains(key, b"mnemonicEncrypted"):
                    for era, salt_hex, iv_hex, blob in \
                            _desktop_keyval_blobs(key, value):
                        blobs.append((oseq, era, salt_hex, iv_hex,
                                      blob))
    entries, skipped = _rank_select(
        _build_cands(blobs, verifier_salts, verifiers), all_records)
    note = None
    if skipped:
        note = ("kept one verifier (current era, newest record version); "
                "%d skipped — rerun with --all-records to emit them all"
                % skipped)
    if not entries:
        note = ("%s: no My Wallet vault records found (the wallet may "
                "be empty, or the passcode was never set)" % app_root)
    warns = []
    for rounds in sorted(unsupported):
        warns.append("PasscodeAuth verifier uses %d PBKDF2 iterations "
                     "(mode %d supports %d) — skipped, contact us"
                     % (rounds, MODE, DEFAULT_ROUNDS))
    if warns:
        w = "%s: %s" % (app_root, "; ".join(warns))
        note = "%s; %s" % (note, w) if note else w
    if failures:
        warn = ("%s: could not copy %s — close the app and run again"
                % (app_root, ", ".join(failures)))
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


def find_stores(roots=None):
    """-> [{'path', 'where'}] extension LevelDB directories (both ids),
    plus the My Wallet desktop app's Electron data root."""
    found = []
    seen = set()
    for root in roots or scan_roots():
        # desktop Electron app: userData <root>/MyTonWallet (the packaged
        # app name — the visible "My Wallet" rebrand never reaches disk)
        desk = os.path.join(root, "MyTonWallet")
        if os.path.isdir(os.path.join(desk, IDB_DIR_NAME)) \
                and desk not in seen:
            seen.add(desk)
            found.append({"path": desk, "where": "My Wallet desktop app",
                          "desktop": True})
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
                        if entry.name in EXTENSION_IDS \
                                and os.path.basename(path) == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                found.append({
                                    "path": entry.path,
                                    "where": "%s, %s, %s" % (
                                        EXTENSION_IDS[entry.name],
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
    chronological (a live .log can hold newer writes than a
    higher-numbered compacted .ldb)."""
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
    """One Firefox chrome.storage record -> hash entries (eras A/B)."""
    if obj is None or key != "accounts":
        return []
    out = []
    for era, salt_hex, iv_hex, blob in parse_accounts_record(
            obj if isinstance(obj, str) else json.dumps(obj)):
        blob = blob[:MAX_BLOB]
        if era == "b":
            h = format_hash_b(salt_hex, iv_hex, blob)
        else:
            h = format_hash_a(iv_hex, blob)
        out.append({"hash": h, "mode": MODE,
                    "where": "Firefox, %s, mnemonicEncrypted (era %s)"
                             % (os.path.basename(profile), era)})
    return out


def scan_firefox(profile, all_records=False):
    """Firefox profile -> entries from its extension IndexedDB storage.
    Covers the `accounts` record (eras A/B); the era C enclave records are
    not chrome.storage.local and are Chromium-only. Firefox sqlite keeps
    only the current record version, but one record can still hold
    several accounts — default emission is one line per profile."""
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
        entries.sort(key=lambda e: e["hash"])
        note = ("kept one account verifier (all accounts share the same "
                "passcode); %d skipped — rerun with --all-records to "
                "emit them all" % (len(entries) - 1))
        entries = entries[:1]
    if matched and not entries:
        note = ("%s: MyTonWallet records found but no encrypted mnemonic "
                "(the wallet may be empty or never set up)" % profile)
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
            title="Select the MyTonWallet extension storage folder")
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
    return b"_" + b"fldfpgipfncgndfolcbkdeeknbbbnhcc" + b"\x00\x01" + name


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

# GPU-verified fixtures (mode 90040, password "tonwallet-test-1"); the
# blobs were produced by the wallet's own WebCrypto code (mytonwallet
# v26.11.8).
ST_PASSWORD = "tonwallet-test-1"

# era C: PasscodeAuth verifier (pure PBKDF2 compare)
ST_C_SALT = "EBESExQVFhcYGRobHB0eHw=="
ST_C_VERIFIER = "d5376da6a08eff2b8a422e595ec317a26469df3714fe90130c603aea7b7ad1ca"
ST_LINE_C = "$tonwallet$c$101112131415161718191a1b1c1d1e1f$d5376da6a08eff2b8a422e595ec317a26469df3714fe90130c603aea7b7ad1ca"
ST_C_SALT_R = "3IZHQM7c7x0ezHdg/hH2mg=="
ST_C_VERIFIER_R = "d8817c872c6055fe30362318ceb5cec77d93753c1dfeac240172098ca75d1fd8"
ST_LINE_C_R = "$tonwallet$c$dc864740cedcef1d1ecc7760fe11f69a$d8817c872c6055fe30362318ceb5cec77d93753c1dfeac240172098ca75d1fd8"

# era B deterministic (small blob -> full tag check)
ST_B_FIELD = "000102030405060708090a0b0c0d0e0f:000102030405060708090a0b:pw6Wiq2xkl+ZtrWkhzUK4bOVWsCsjgF8m91Bca0n"
ST_LINE_B = "$tonwallet$b$000102030405060708090a0b0c0d0e0f$000102030405060708090a0b$pw6Wiq2xkl+ZtrWkhzUK4bOVWsCsjgF8m91Bca0n"
ST_PT_SMALL = b"angry,calm,sad"

# era B random (large blob -> sample + shape witness)
ST_BR_FIELD = "293bd967da1e6e44a04a0954d3db4cca:a740335ef065092cc65a12a1:+wsu6ciFdYJ7qJvLBY1gm+LVQ0/tqh2OOHgrGRNtcL3Ci/snSF+l+tEq3N/CmlkthBy3BL7/J2wbed/ui0IFzaBedZHDz8xNZyzJUJonBFiXdq3QMXSznJ9nClN6t2hYVsEtRoEdRPGkwz7JSa/rZek2SUdjz24YaNn9Nrn08cy9ggwaNKD9i2KDhVWkjVyCJ0yk9xtfeUPXAJ8guBOY2ITtUa/V82aIkA/0GNvuTl75jiWBoQhRDUZ2H2dWLZhXYII6jhGRmhLT6qY="
ST_BR_CT32 = "+wsu6ciFdYJ7qJvLBY1gm+LVQ0/tqh2OOHgrGRNtcL0="
ST_LINE_BR = "$tonwallet$b$293bd967da1e6e44a04a0954d3db4cca$a740335ef065092cc65a12a1$+wsu6ciFdYJ7qJvLBY1gm+LVQ0/tqh2OOHgrGRNtcL0="
ST_PT_BR = b"abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,art"

# era A deterministic (bare sha256 key)
ST_A_FIELD = "000102030405060708090a0bj+LKzL6CWxIoKlptbuY8GN5xtJShhS4qjE1UtHaJ"
ST_LINE_A = "$tonwallet$a$000102030405060708090a0b$j+LKzL6CWxIoKlptbuY8GN5xtJShhS4qjE1UtHaJ"


def self_test():
    # --- pure-python AES sanity: FIPS-197 AES-256 vector
    assert _AES_SBOX[0] == 0x63 and _AES_SBOX[1] == 0x7C
    assert _AES_SBOX[255] == 0x16
    rk = _aes256_key_expand(bytes(range(32)))
    assert _aes_encrypt_block(rk, bytes.fromhex("00112233445566778899aabbccddeeff")) \
        == bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")

    # --- 1. mnemonicEncrypted parsing (both eras)
    era, salt_hex, iv_hex, blob = parse_mnemonic_encrypted(ST_B_FIELD)
    assert era == "b" and salt_hex == "000102030405060708090a0b0c0d0e0f"
    assert iv_hex == "000102030405060708090a0b"
    assert len(blob) == 30
    era_a, _, iv_a, blob_a = parse_mnemonic_encrypted(ST_A_FIELD)
    assert era_a == "a" and iv_a == "000102030405060708090a0b"
    assert len(blob_a) == 30
    # rejections
    assert parse_mnemonic_encrypted("aabb:ccdd") is None
    assert parse_mnemonic_encrypted("zz0102030405060708090a0b0c0d0e0f:000102030405060708090a0b:eWV5") is None
    assert parse_mnemonic_encrypted("000102030405060708090a0b0c0d0e0f:000102030405060708090a0b:eQ==") is None
    assert parse_mnemonic_encrypted("short") is None
    assert parse_mnemonic_encrypted(None) is None

    # accounts record: dict of account dicts
    accounts = json.dumps({"0-ton-mainnet": {"mnemonicEncrypted": ST_B_FIELD,
                                             "type": "mnemonic"},
                           "1-ton-mainnet": {"mnemonicEncrypted": ST_A_FIELD},
                           "2-ton-testnet": {"type": "watchonly"}})
    parsed = parse_accounts_record(b"\x01" + accounts.encode())
    assert len(parsed) == 2, parsed
    # modern Chrome envelope: {"__json__": true, "value": <json string>}
    env = b"\x01" + json.dumps({"__json__": True,
                                "value": accounts}).encode()
    assert len(parse_accounts_record(env)) == 2, parse_accounts_record(env)
    assert parse_accounts_record(b"\x01not json") == []
    assert parse_accounts_record(None) == []

    # --- 2. full crypto chains
    # era C: PBKDF2 compare
    import base64 as b64m
    c_salt = b64m.b64decode(ST_C_SALT)
    assert derive_key(ST_PASSWORD, c_salt, 100000).hex() == ST_C_VERIFIER
    assert derive_key("wrong-password", c_salt, 100000).hex() != ST_C_VERIFIER
    # era B small blob: full tag check
    key = derive_key(ST_PASSWORD, bytes.fromhex(salt_hex), 100000)
    pt = _gcm_open(key, bytes.fromhex(iv_hex), blob)
    assert pt == ST_PT_SMALL, pt
    # era B random: full blob chain
    era_b2, salt_b2, iv_b2, blob_b2 = parse_mnemonic_encrypted(ST_BR_FIELD)
    pt = _gcm_open(derive_key(ST_PASSWORD, bytes.fromhex(salt_b2), 100000),
                   bytes.fromhex(iv_b2), blob_b2)
    assert pt == ST_PT_BR, pt
    # era A: bare sha256 key
    import hashlib as hl
    pt = _gcm_open(hl.sha256(ST_PASSWORD.encode()).digest(),
                   bytes.fromhex(iv_a), blob_a)
    assert pt == ST_PT_SMALL, pt
    # wrong passwords fail the tag
    assert _gcm_open(derive_key("wrong-password", bytes.fromhex(salt_hex), 100000),
                     bytes.fromhex(iv_hex), blob) is None
    assert _gcm_open(hl.sha256(b"wrong").digest(), bytes.fromhex(iv_a), blob_a) is None

    # --- 3. hash lines match the GPU-cracked lines
    assert format_hash_c(c_salt, ST_C_VERIFIER) == ST_LINE_C
    c_salt_r = b64m.b64decode(ST_C_SALT_R)
    assert format_hash_c(c_salt_r, ST_C_VERIFIER_R) == ST_LINE_C_R
    assert format_hash_b(salt_hex, iv_hex, blob) == ST_LINE_B
    assert format_hash_b(salt_b2, iv_b2, blob_b2[:32]) == ST_LINE_BR
    assert format_hash_a(iv_a, blob_a) == ST_LINE_A

    # --- grammar
    for line in (ST_LINE_C, ST_LINE_B, ST_LINE_A):
        parts = line.split("$")
        assert parts[0] == "" and parts[1] == "tonwallet"
        assert parts[2] in ("a", "b", "c")
    p = ST_LINE_C.split("$")
    assert len(p) == 5 and len(p[3]) == 32 and len(p[4]) == 64
    bytes.fromhex(p[3]); bytes.fromhex(p[4])
    p = ST_LINE_B.split("$")
    assert len(p) == 6 and len(p[3]) == 32 and len(p[4]) == 24
    assert len(b64m.b64decode(p[5], validate=True)) == 30

    # --- 4. enclave record parsing (IndexedDB value shapes)
    assert parse_enclave_payloads(b"xxPasscodeAuth:verifierSalt",
                                  b"\x01" + ST_C_SALT.encode()) == ("salt", c_salt, None)
    assert parse_enclave_payloads(b"xxPasscodeAuth:verifier",
                                  b"\x01" + ST_C_VERIFIER.encode()) == ("verifier", ST_C_VERIFIER, 100000)
    # real Chromium IDB string keys are 0x15 + UTF-16BE code units
    # (reproduced in headless Chrome 2026-12-07): the suffix match must
    # hold in UTF-16BE too
    _u16 = lambda s: s.encode("utf-16-be")
    assert parse_enclave_payloads(b"idx" + _u16("PasscodeAuth:verifierSalt"),
                                  b"\x01" + ST_C_SALT.encode()) == ("salt", c_salt, None)
    assert parse_enclave_payloads(b"idx" + _u16("PasscodeAuth:verifier"),
                                  b"\x01" + ST_C_VERIFIER.encode()) == ("verifier", ST_C_VERIFIER, 100000)
    # two-byte (V8 0x63, UTF-16LE) VALUES: current wallets serialize the
    # pair this way — an ASCII-only regex sees nothing (live 2026-12-07)
    u16v = lambda s: b"\x63" + s.encode("utf-16-le")
    assert parse_enclave_payloads(b"idx" + _u16("PasscodeAuth:verifierSalt"),
                                  b"\xff\x10" + u16v(ST_C_SALT)) == ("salt", c_salt, None)
    assert parse_enclave_payloads(b"idx" + _u16("PasscodeAuth:verifier"),
                                  b"\xff\x10" + u16v(ST_C_VERIFIER)) == ("verifier", ST_C_VERIFIER, 100000)
    # the "<rounds>:" prefix form (desktop can write 600000): parsed, and
    # the scan must skip it honestly instead of emitting a bad line
    assert parse_enclave_payloads(
        b"xxPasscodeAuth:verifier",
        b'\x01"600000:' + ST_C_VERIFIER.encode() + b'"') == (
            "verifier", ST_C_VERIFIER, 600000)
    assert parse_enclave_payloads(b"PasscodeAuth:salt", b"\x01abc") is None
    assert parse_enclave_payloads(b"PasscodeAuth:verifier", b"\x01zz") is None
    assert parse_enclave_payloads("not-bytes", b"\x01abc") is None

    # --- 5. end-to-end: LES (accounts) + IndexedDB (enclave)
    with tempfile.TemporaryDirectory() as td:
        les = os.path.join(td, "Default", LES_NAME,
                           "fldfpgipfncgndfolcbkdeeknbbbnhcc")
        idb = os.path.join(td, "Default", "IndexedDB",
                           "chrome-extension_fldfpgipfncgndfolcbkdeeknbbbnhcc_0.indexeddb.leveldb")
        os.makedirs(les)
        os.makedirs(idb)
        _write_log(os.path.join(les, "000003.log"), [
            (_key(b"accounts"), b"\x01" + accounts.encode()),
        ])
        _write_log(os.path.join(idb, "000003.log"), [
            (b"idx" + "PasscodeAuth:verifierSalt".encode("utf-16-be"),
             b"\x01" + ST_C_SALT.encode()),
            (b"idx" + "PasscodeAuth:verifier".encode("utf-16-be"),
             b"\x01" + ST_C_VERIFIER.encode()),
        ])
        res = scan_dir(les)
        res_all = scan_dir(les, all_records=True)
    # default: ONE line per profile — the current era (C) wins
    assert [e["hash"] for e in res["hashes"]] == [ST_LINE_C], res
    assert res["note"] and "skipped" in res["note"], res
    hashes = sorted(e["hash"] for e in res_all["hashes"])
    assert hashes == sorted([ST_LINE_A, ST_LINE_B, ST_LINE_C]), res_all

    # --- 5c. stale record versions: the newest `accounts` version wins,
    #         the pre-passcode-change version must NOT be emitted
    accounts_old = json.dumps({"0-ton-mainnet": {
        "mnemonicEncrypted": ST_B_FIELD}})
    accounts_new = json.dumps({"0-ton-mainnet": {
        "mnemonicEncrypted": ST_BR_FIELD}})
    with tempfile.TemporaryDirectory() as td:
        les = os.path.join(td, "Default", LES_NAME,
                           "fldfpgipfncgndfolcbkdeeknbbbnhcc")
        os.makedirs(les)
        _write_log(os.path.join(les, "000003.log"), [
            (_key(b"accounts"), b"\x01" + accounts_old.encode()),
            (_key(b"accounts"), b"\x01" + accounts_new.encode()),
        ])
        res = scan_dir(les)
        assert [e["hash"] for e in res["hashes"]] == [ST_LINE_BR], res
        res_all = scan_dir(les, all_records=True)
        assert sorted(e["hash"] for e in res_all["hashes"]) == \
            sorted([ST_LINE_B, ST_LINE_BR]), res_all

    # --- 5b. Firefox path: synthetic IndexedDB sqlite -> the same
    #         GPU-verified era A/B lines
    with tempfile.TemporaryDirectory() as td:
        idb = os.path.join(
            td, "profile", "storage", "default",
            "moz-extension+++00000000-0000-0000-0000-000000000000", "idb")
        os.makedirs(idb)
        _write_ff_idb_fixture(os.path.join(idb, "storage.sqlite"),
                              "accounts", json.loads(accounts))
        rows = list(_read_idb_dir(idb))
    assert len(rows) == 1 and rows[0][0] == "accounts", rows
    ff_entries = _firefox_entries(rows[0][0], extract_json_value(rows[0][1]),
                                  os.path.join(td, "profile"))
    assert sorted(e["hash"] for e in ff_entries) \
        == sorted([ST_LINE_A, ST_LINE_B]), ff_entries
    assert all(e["mode"] == MODE for e in ff_entries)
    assert all(e["where"].startswith("Firefox, ") for e in ff_entries)

    # no MyTonWallet records at all -> no hash, note
    with tempfile.TemporaryDirectory() as td:
        les = os.path.join(td, "Default", LES_NAME,
                           "fldfpgipfncgndfolcbkdeeknbbbnhcc")
        os.makedirs(les)
        _write_log(os.path.join(les, "000003.log"),
                   [(b"other-app", b'\x01{"data":{"foo":1}}')])
        res = scan_dir(les)
    assert res["hashes"] == [] and res["note"], res

    # --- 5d. desktop Electron app: enclave in one origin's IndexedDB,
    #         legacy keyval accounts in another (enclave is NOT
    #         origin-migrated — every origin folder must be scanned)
    with tempfile.TemporaryDirectory() as td:
        root = os.path.join(td, "MyTonWallet")
        o1 = os.path.join(root, IDB_DIR_NAME,
                          "https_web.mywallet.io_0.indexeddb.leveldb")
        o2 = os.path.join(root, IDB_DIR_NAME,
                          "file__0.indexeddb.leveldb")
        os.makedirs(o1)
        os.makedirs(o2)
        _write_log(os.path.join(o1, "000003.log"), [
            (b"enclavePasscodeAuth:verifierSalt",
             b"\x01" + ST_C_SALT.encode()),
            (b"enclavePasscodeAuth:verifier",
             b"\x01" + ST_C_VERIFIER.encode()),
        ])
        _write_log(os.path.join(o2, "000003.log"), [
            (b"keyvalaccounts",
             b"\xff\x0f\x22" + accounts.encode()),
        ])
        res = scan_desktop_idb(root)
        res_all = scan_desktop_idb(root, all_records=True)
    assert [e["hash"] for e in res["hashes"]] == [ST_LINE_C], res
    assert res["note"] and "skipped" in res["note"], res
    assert sorted(e["hash"] for e in res_all["hashes"]) == \
        sorted([ST_LINE_A, ST_LINE_B, ST_LINE_C]), res_all

    # --- 5e. desktop: 600000-iteration verifier -> honest skip, no line
    with tempfile.TemporaryDirectory() as td:
        root = os.path.join(td, "MyTonWallet")
        o1 = os.path.join(root, IDB_DIR_NAME,
                          "https_web.mywallet.io_0.indexeddb.leveldb")
        os.makedirs(o1)
        _write_log(os.path.join(o1, "000003.log"), [
            (b"enclavePasscodeAuth:verifierSalt",
             b"\x01" + ST_C_SALT.encode()),
            (b"enclavePasscodeAuth:verifier",
             b'\x01"600000:' + ST_C_VERIFIER.encode() + b'"'),
        ])
        res = scan_desktop_idb(root)
    assert res["hashes"] == [] and res["note"] \
        and "600000" in res["note"], res

    # --- 5f. discovery: the desktop Electron root is found
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "MyTonWallet", IDB_DIR_NAME))
        hit = [s for s in find_stores(roots=[td])
               if s["path"].endswith("MyTonWallet")]
        assert hit and hit[0].get("desktop"), hit

    # --- 5g. stale enclave versions (live case 2026-12-07): a passcode
    #         change left TWO salt+verifier pairs in one store — the
    #         newer sequence must win, and no cross-version pairs
    with tempfile.TemporaryDirectory() as td:
        les = os.path.join(td, "Default", LES_NAME,
                           "fldfpgipfncgndfolcbkdeeknbbbnhcc")
        idb = os.path.join(td, "Default", "IndexedDB",
                           "chrome-extension_fldfpgipfncgndfolcbkdeeknbbbnhcc"
                           "_0.indexeddb.leveldb")
        os.makedirs(les)
        os.makedirs(idb)
        _u16b = lambda s: s.encode("utf-16-be")
        _write_log(os.path.join(idb, "000003.log"), [
            (b"idx" + _u16b("PasscodeAuth:verifierSalt"),
             b"\x01" + ST_C_SALT.encode()),     # old pair, seq 0
            (b"idx" + _u16b("PasscodeAuth:verifier"),
             b"\x01" + ST_C_VERIFIER.encode()),  # seq 1
            (b"idx" + _u16b("PasscodeAuth:verifierSalt"),
             b"\x01" + ST_C_SALT_R.encode()),   # new pair, seq 2
            (b"idx" + _u16b("PasscodeAuth:verifier"),
             b"\x01" + ST_C_VERIFIER_R.encode()),  # seq 3
        ])
        res = scan_dir(les)
        res_all = scan_dir(les, all_records=True)
    assert [e["hash"] for e in res["hashes"]] == [ST_LINE_C_R], res
    assert sorted(e["hash"] for e in res_all["hashes"]) == \
        sorted([ST_LINE_C, ST_LINE_C_R]), res_all  # pairs, never crosses

    # --- 5h. two wallet extensions side by side: a target must never
    #         emit the OTHER wallet's verifier (live bug 2026-12-07:
    #         scanning My Wallet emitted Gram Wallet's pair)
    with tempfile.TemporaryDirectory() as td:
        _u16b = lambda s: s.encode("utf-16-be")
        for eid, salt, ver in (
                ("fldfpgipfncgndfolcbkdeeknbbbnhcc", ST_C_SALT, ST_C_VERIFIER),
                ("nphplpgoakhhjchkkhmiggakijnkhfnd", ST_C_SALT_R,
                 ST_C_VERIFIER_R)):
            les = os.path.join(td, "Default", LES_NAME, eid)
            idb = os.path.join(td, "Default", "IndexedDB",
                               "chrome-extension_%s_0.indexeddb.leveldb"
                               % eid)
            os.makedirs(les)
            os.makedirs(idb)
            _write_log(os.path.join(idb, "000003.log"), [
                (b"idx" + _u16b("PasscodeAuth:verifierSalt"),
                 b"\x01" + salt.encode()),
                (b"idx" + _u16b("PasscodeAuth:verifier"),
                 b"\x01" + ver.encode()),
            ])
        res_a = scan_dir(os.path.join(td, "Default", LES_NAME,
                                      "fldfpgipfncgndfolcbkdeeknbbbnhcc"))
        res_b = scan_dir(os.path.join(td, "Default", LES_NAME,
                                      "nphplpgoakhhjchkkhmiggakijnkhfnd"))
    assert [e["hash"] for e in res_a["hashes"]] == [ST_LINE_C], res_a
    assert [e["hash"] for e in res_b["hashes"]] == [ST_LINE_C_R], res_b

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isdir(path):
        if os.path.isdir(os.path.join(path, "storage", "default")):
            return [{"path": path, "where": "Firefox, %s"
                     % os.path.basename(path), "firefox": True}]
        if os.path.basename(path) == IDB_DIR_NAME:
            return [{"path": os.path.dirname(path),
                     "where": "My Wallet desktop app", "desktop": True}]
        if os.path.isdir(os.path.join(path, IDB_DIR_NAME)):
            return [{"path": path, "where": "My Wallet desktop app",
                     "desktop": True}]
        return [{"path": path, "where": "MyTonWallet"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $tonwallet$ hashes from MyTonWallet and Gram "
                    "Wallet browser extensions. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific extension storage directory "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected installation "
                             "without prompting")
    parser.add_argument("--all-records", action="store_true",
                        help="emit every verifier candidate (all "
                             "accounts, all record versions) instead of "
                             "one line per profile")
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
            print("error: no MyTonWallet storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No MyTonWallet installations detected on this machine.")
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
                print("error: no MyTonWallet storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No MyTonWallet installations detected on this "
                      "machine.")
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
                result = scan_firefox(t["path"],
                                      all_records=args.all_records)
            elif t.get("desktop"):
                result = scan_desktop_idb(t["path"],
                                          all_records=args.all_records)
            else:
                result = scan_dir(t["path"], all_records=args.all_records)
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
              "fails, contact us - we will guide you through a manual "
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
