#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NordPass extractor — emits $nordpass$ hashes (mode 90068).

NordPass caches the account's IdentityKey record (salt + master-password-
wrapped identity private key + public key) in IndexedDB:

  - Browser extension: <profile>/IndexedDB/
    chrome-extension_<id>_0.indexeddb.leveldb, Dexie DB "NordPass",
    table "userInfo" (key = account email), value.identity.keys[0].
    Current extension id eiaeiblijfjekdanodkjadfinkhbfgcd (7.13.x);
    legacy id fooolghllnmhmmndgjiamiiodkpenpbb ("NordPass (legacy)").
  - Desktop app (Electron): <NordPass>/IndexedDB/*.indexeddb.leveldb,
    DB "NordPassSync", table "export", row name == "userInfo"
    (same identity object inside row.data[]).

The wrap is Argon2id(utf8(password), salt16, t=4, m=64MiB, p=1) ->
XChaCha20-Poly1305-IETF over the base64 of the 64-byte Ed25519 secret key
(seed || public key). The emitted line carries only the salt, the nonce, 24
ciphertext bytes that cover PUBLIC-key bytes (plaintext chars 48..71 =
base64(pk[4:22])), and the public key itself — no secret material at all.

Records with dekInfo "XChaCha20-Poly1305-HKDF-AppSecret" belong to
passwordless/SSO (application-key) accounts and cannot verify a password —
they are skipped with a note.

  $nordpass$*<t>*<m_kib>*<p>*<salt hex>*<nonce hex48>*<ct24 hex48>*<pk hex64>

Offline, read-only (storage is copied to a temp dir first), stdlib only.
"""

import argparse
import base64
import binascii
import os
import platform
import re
import shutil
import sqlite3
import sys
import tempfile
import threading

MODE_NORDPASS = 90068
OUTPUT_NAME = "nordpass-hash.txt"

NORDPASS_EXTENSION_IDS = {
    "eiaeiblijfjekdanodkjadfinkhbfgcd": "Chrome/Brave/Vivaldi",
    "fooolghllnmhmmndgjiamiiodkpenpbb": "Chrome/Brave/Vivaldi (legacy)",
    "oakginmjipboeflcgnbipnjojnpchnpd": "Edge",
}
IDB_SUFFIX = ".indexeddb.leveldb"
IDB_DIR_NAME = "IndexedDB"
DESKTOP_DIR_NAME = "NordPass"
MAX_DEPTH = 7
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

# Argon2id parameters are NOT stored in the IdentityKey record — the clients
# hardcode them (verified 2026-11-30 in extension 7.13.7, desktop 7.13.7 and
# legacy extension 7.12.15: libsodium crypto_pwhash opslimit 4, memlimit
# 67108864, single lane). Any record the current client can unlock was
# wrapped with these constants (password changes re-wrap the key).
ARGON_T = 4
ARGON_M_KIB = 65536
ARGON_P = 1

DEKINFO_MASTER_PASSWORD = "XSalsa20-Poly1305-X25519"
DEKINFO_APPLICATION_KEY = "XChaCha20-Poly1305-HKDF-AppSecret"
DEKINFO_VAULT_ITEM = "XChaCha20-Poly1305-IETF"  # vault items, not identity

# ------------------------------------------------------------------ hashing

def format_nordpass(t, m_kib, p, salt, nonce, ct_window, pubkey):
    """$nordpass$*<t>*<m_kib>*<p>*<salt hex32>*<nonce hex48>*<ct24 hex48>*<pk hex64>."""
    return "$nordpass$*%d*%d*%d*%s*%s*%s*%s" % (
        t, m_kib, p, salt.hex(), nonce.hex(), ct_window.hex(), pubkey.hex())


def _dedupe_key(line):
    """One verifier per (mode, kdf params, salt) — gotcha #47."""
    parts = line.split("*")
    return "*".join(parts[:5])


# ------------------------------------------------------------- v8 strings
# Chromium IndexedDB stores Dexie records as V8 structured-clone binary
# (0xFF <version> header, then single-byte tags). Plain-data objects hold
# their property names and string values verbatim; only the string tags
# are needed to recover the IdentityKey fields:
#   0x22 one-byte string, 0x53 utf-8 string (varint byte length),
#   0x63 two-byte string (varint char length, utf-16-le content),
#   0x52 reference to an earlier string (varint table index).

def _v8_strings(buf):
    """Ordered (offset, bytes) string tokens inside a V8 structured-clone
    payload. Tolerant of leading wrappers and non-string data; never
    raises."""
    start = 0
    i = buf.find(b"\xff")
    while 0 <= i < len(buf) - 1:
        if 0x0A <= buf[i + 1] <= 0x30:
            start = i + 2
            break
        i = buf.find(b"\xff", i + 1)
    tokens = []
    table = []
    pos = start
    while pos < len(buf):
        tag = buf[pos]
        if tag in (0x22, 0x53, 0x63):
            try:
                n, p2 = _varint(buf, pos + 1)
            except ValueError:
                pos += 1
                continue
            nbytes = n * 2 if tag == 0x63 else n
            end = p2 + nbytes
            if nbytes < 1 or end > len(buf):
                pos += 1
                continue
            raw = bytes(buf[p2:end])
            if tag == 0x63:
                try:
                    raw = raw.decode("utf-16-le").encode("utf-8")
                except (UnicodeDecodeError, ValueError):
                    pos += 1
                    continue
            try:
                raw.decode("utf-8", "strict")
            except UnicodeDecodeError:
                pos += 1
                continue
            if b"\x00" in raw:
                pos += 1
                continue
            tokens.append((pos, raw))
            table.append(raw)
            pos = end
        elif tag == 0x52:
            try:
                idx, p2 = _varint(buf, pos + 1)
            except ValueError:
                pos += 1
                continue
            if idx < len(table):
                tokens.append((pos, table[idx]))
                pos = p2
            else:
                pos += 1
        else:
            pos += 1
    return tokens


_KEY_FIELDS = (b"salt", b"publicKey", b"encryptedPrivateKey",
               b"identityKeyId")

_B64_RUN = re.compile(rb"^[A-Za-z0-9+/]+={0,2}$")


def _joined_value(toks, j):
    """Field value at toks[j+1], joining NordPass's split long strings:
    consecutive base64-charset tokens of >= 40 chars are one value (the
    wrapped blob is written as 80+80+12-char chunks)."""
    if j + 1 >= len(toks):
        return None
    value = toks[j + 1]
    k = j + 2
    while k < len(toks) and len(toks[k]) >= 40 and _B64_RUN.match(toks[k]):
        value += toks[k]
        k += 1
    return value


def _candidates_from_tokens(toks):
    """Ordered string-token list -> identity-key field dicts (one per
    dekInfo found). Field names pair with the immediately following
    string token (both V8 and Firefox structured-clone write object
    key,value adjacently); sibling fields are the nearest preceding
    pairs."""
    out = []
    for idx, t in enumerate(toks):
        if t != b"dekInfo" or idx + 1 >= len(toks):
            continue
        ctx = {}
        for j in range(max(0, idx - 28), idx):
            if toks[j] in _KEY_FIELDS and toks[j] not in ctx:
                ctx[toks[j].decode("ascii")] = _joined_value(toks, j)
        ctx["dekInfo"] = toks[idx + 1]
        # cosmetic account label: nearest preceding userEmail/email
        for j in range(idx - 1, max(-1, idx - 61), -1):
            if toks[j] in (b"userEmail", b"email") and j + 1 < len(toks):
                ctx["userEmail"] = toks[j + 1]
                break
        out.append(ctx)
    return out


def _identity_candidates(payload):
    """V8 payload -> list of identity-key field dicts."""
    return _candidates_from_tokens([t for _off, t in _v8_strings(payload)])


# ------------------------------------------------- Firefox structured-clone
# Firefox IndexedDB snappy-compresses object_data values, and the
# decompressed buffer is Firefox's own structured-clone (NOT V8):
# strings serialize as u32 (nchars | 0x80000000 when latin1), u32 tag
# 0xFFFF0004, then content (verified on a live Firefox 145 profile
# 2026-12-02: master identity record recovered byte-exact).

def _snappy_decompress(buf, out_limit=64 * 1024 * 1024):
    """Raw snappy block (varint uncompressed-length preamble, then
    literal/copy elements) -> bytes, or None on any inconsistency.
    Pure python — stdlib has no snappy and extractors stay stdlib-only."""
    n = len(buf)
    pos = 0
    total = 0
    shift = 0
    while True:
        if pos >= n or shift > 28:
            return None
        b = buf[pos]
        pos += 1
        total |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    if total > out_limit:
        return None
    out = bytearray()
    while pos < n:
        tag = buf[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:  # literal
            ln = tag >> 2
            if ln < 60:
                ln += 1
            else:
                nb = ln - 59
                if pos + nb > n:
                    return None
                ln = int.from_bytes(buf[pos:pos + nb], "little") + 1
                pos += nb
            if pos + ln > n:
                return None
            out += buf[pos:pos + ln]
            pos += ln
            continue
        if kind == 1:
            ln = ((tag >> 2) & 7) + 4
            if pos >= n:
                return None
            off = ((tag & 0xE0) << 3) | buf[pos]
            pos += 1
        elif kind == 2:
            ln = (tag >> 2) + 1
            if pos + 2 > n:
                return None
            off = int.from_bytes(buf[pos:pos + 2], "little")
            pos += 2
        else:
            ln = (tag >> 2) + 1
            if pos + 4 > n:
                return None
            off = int.from_bytes(buf[pos:pos + 4], "little")
            pos += 4
        if off == 0 or off > len(out):
            return None
        for _ in range(ln):
            out.append(out[-off])
    if len(out) != total:
        return None
    return bytes(out)


def _ff_sc_strings(buf):
    """(offset, bytes) string tokens in a Firefox structured-clone
    buffer: u32 nchars|0x80000000-latin1-flag, u32 tag 0xFFFF0004,
    content. Tolerant — yields whatever parses, never raises."""
    toks = []
    i = 0
    while True:
        i = buf.find(b"\x04\x00\xff\xff", i)
        if i < 4:
            return toks
        hdr = int.from_bytes(buf[i - 4:i], "little")
        nchars = hdr & 0x7FFFFFFF
        start = i + 4
        consumed = False
        if hdr & 0x80000000:
            end = start + nchars
            if 0 < nchars <= len(buf) - start:
                toks.append((i - 4, buf[start:end]))
                i = end
                consumed = True
        else:
            end = start + nchars * 2
            if 0 < nchars <= (len(buf) - start) // 2:
                try:
                    toks.append((i - 4, buf[start:end]
                                 .decode("utf-16-le").encode("utf-8")))
                    i = end
                    consumed = True
                except UnicodeDecodeError:
                    pass
        if not consumed:
            i = start
    return toks


def _b64(value):
    """base64 decode, None on any failure."""
    if not isinstance(value, (bytes, str)):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def _line_from_candidate(ctx, notes, where):
    """One identity-key field dict -> hash line, or None with a note."""
    dek = ctx.get("dekInfo")
    try:
        dek = dek.decode("ascii") if isinstance(dek, bytes) else dek
    except UnicodeDecodeError:
        dek = None
    label = ctx.get("userEmail")
    try:
        label = label.decode("utf-8", "replace") if label else "account"
    except Exception:
        label = "account"
    if dek == DEKINFO_APPLICATION_KEY:
        notes.append("%s (%s): passwordless/SSO account (application-key "
                     "wrapped identity key) — no password to crack, skipped"
                     % (where, label))
        return None
    if dek == DEKINFO_VAULT_ITEM:
        return None  # vault item record, not an identity key — expected
    if dek != DEKINFO_MASTER_PASSWORD:
        notes.append("%s (%s): unknown identity-key format (dekInfo %r) "
                     "— skipped" % (where, label, dek))
        return None
    salt = _b64(ctx.get("salt"))
    pubkey = _b64(ctx.get("publicKey"))
    blob = _b64(ctx.get("encryptedPrivateKey"))
    if salt is None or pubkey is None or blob is None:
        notes.append("%s (%s): malformed identity-key record (bad base64)"
                     % (where, label))
        return None
    if len(salt) != 16 or len(pubkey) != 32:
        notes.append("%s (%s): malformed identity-key record (salt %d B, "
                     "public key %d B)" % (where, label, len(salt),
                                           len(pubkey)))
        return None
    if len(blob) != 128:
        notes.append("%s (%s): unexpected wrapped-key length %d B "
                     "(expected 128) — skipped" % (where, label, len(blob)))
        return None
    nonce = blob[0:24]
    ct_window = blob[72:96]  # ct bytes 48..71: plaintext = base64(pk[4:22])
    line = format_nordpass(ARGON_T, ARGON_M_KIB, ARGON_P, salt, nonce,
                           ct_window, pubkey)
    return line, label


def extract_from_payload(payload, notes, where):
    """One LevelDB value -> [(line, label)] (usually 0 or 1)."""
    out = []
    seen = set()
    for ctx in _identity_candidates(payload):
        r = _line_from_candidate(ctx, notes, where)
        if r and r[0] not in seen:
            seen.add(r[0])
            out.append(r)
    return out


# ---------------------------------------------------------------- scanning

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


def scan_leveldb(db_dir, where="storage"):
    """Scan an IndexedDB LevelDB directory for IdentityKey records.
    The folder is copied to a temporary directory first so a running
    browser's or app's file locks cannot break the read."""
    entries = []
    notes = []
    seen = set()
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        saw_profile = False   # userEmail/userInfo tokens (any cache record)
        saw_dek = False       # any dekInfo token (an identity record exists)
        saw_fields = False    # encryptedPrivateKey token (full key material)
        for _key, value in leveldb_payloads(tmp):
            if not isinstance(value, (bytes, bytearray)):
                continue
            v = bytes(value)
            if b"dekInfo" in v:
                saw_dek = True
            if b"encryptedPrivateKey" in v:
                saw_fields = True
            if b"userEmail" in v or b"userInfo" in v:
                saw_profile = True
            for line, label in extract_from_payload(v, notes, where):
                if line not in seen:
                    seen.add(line)
                    entries.append({"hash": line, "mode": MODE_NORDPASS,
                                    "where": "%s, %s" % (where, label)})
    note = None
    if not entries:
        if saw_dek and saw_fields:
            detail = ("the identity record IS present but could not be "
                      "parsed — please send us this exact message")
        elif saw_dek:
            detail = ("identity records were seen but without the full "
                      "key material — unlock the vault in the extension "
                      "once and run again")
        elif saw_profile:
            detail = ("the extension cached only the basic account "
                      "profile (no identity key yet) — open the "
                      "extension, unlock the vault once, then run again")
        else:
            detail = ("no NordPass cache records at all — the extension "
                      "was probably never logged in on this browser "
                      "profile, or the account is passwordless/SSO")
        note = "%s: no NordPass identity key found (%s)" % (db_dir, detail)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    if failures:
        warn = ("%s: could not copy %s — close the browser or app and run "
                "again" % (db_dir, ", ".join(failures)))
        note = "%s; %s" % (note, warn) if note else warn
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
    return parts[-2] if len(parts) >= 2 else idb_path


# ---------------------------------------------------------------- discovery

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


def _ff_idb_rows(path):
    """(key, value-bytes) from a Firefox IndexedDB .sqlite, copy-first so
    a running browser's locks/WAL cannot break the read. Yields nothing
    on any failure."""
    with tempfile.TemporaryDirectory() as tmp:
        main = os.path.basename(path)
        for suffix in ("", "-wal", "-shm"):
            try:
                shutil.copy2(path + suffix, os.path.join(tmp, main + suffix))
            except OSError:
                pass
        try:
            con = sqlite3.connect(
                "file:%s?mode=ro" % os.path.join(tmp, main)
                .replace("\\", "/"), uri=True)
        except sqlite3.Error:
            return
        try:
            for key, data in con.execute(
                    "SELECT key, data FROM object_data"):
                yield key, data
        except sqlite3.Error:
            return
        finally:
            con.close()


def scan_firefox_idb_file(path):
    """One Firefox IndexedDB .sqlite -> identity-key hash lines.
    Firefox snappy-compresses object_data values and serializes records
    in its own structured-clone — both layers are decoded here (the raw
    file sweep remains as a last resort for pre-sqlite oddities)."""
    notes = []
    entries = []
    seen = set()
    rows = 0
    for _key, data in _ff_idb_rows(path):
        if not isinstance(data, (bytes, bytearray)):
            continue
        rows += 1
        raw = bytes(data)
        for buf in (_snappy_decompress(raw), raw):
            if not buf:
                continue
            toks = [t for _o, t in _ff_sc_strings(buf)]
            for ctx in _candidates_from_tokens(toks):
                one = _line_from_candidate(ctx, notes,
                                           "Firefox extension")
                if one and one[0] not in seen:
                    seen.add(one[0])
                    entries.append({
                        "hash": one[0], "mode": MODE_NORDPASS,
                        "where": "Firefox extension, %s" % one[1]})
    if not entries and not rows:
        try:
            blob = open(path, "rb").read()
        except OSError:
            return {"hashes": [], "note": None}
        for ctx in _identity_candidates(blob):
            one = _line_from_candidate(ctx, notes, "Firefox extension")
            if one and one[0] not in seen:
                seen.add(one[0])
                entries.append({
                    "hash": one[0], "mode": MODE_NORDPASS,
                    "where": "Firefox extension, %s" % one[1]})
    note = notes[0] if notes else None
    if not entries and not note:
        note = ("%s: no NordPass identity key found (the extension is "
                "probably logged out here, or the account is "
                "passwordless/SSO)" % path)
    return {"hashes": entries, "note": note}


def find_firefox_targets():
    """-> [{'path', 'where', 'kind'}] Firefox extension IndexedDB files
    that mention an identity-key record (dekInfo present)."""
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
            if not os.path.isdir(idb):
                continue
            try:
                names = os.listdir(idb)
            except OSError:
                continue
            for name in names:
                if not name.endswith(".sqlite"):
                    continue
                path = os.path.join(idb, name)
                if path in seen:
                    continue
                try:
                    blob = open(path, "rb").read()
                except OSError:
                    continue
                hit = b"dekInfo" in blob
                if not hit:
                    # the token can hide behind snappy back-references —
                    # probe the decompressed rows too
                    for _k, data in _ff_idb_rows(path):
                        if not isinstance(data, (bytes, bytearray)):
                            continue
                        raw = bytes(data)
                        dec = _snappy_decompress(raw)
                        if b"dekInfo" in raw or (dec and b"dekInfo" in dec):
                            hit = True
                            break
                if hit:
                    seen.add(path)
                    found.append({"path": path,
                                  "where": "Firefox extension, profile %s"
                                           % os.path.basename(profile),
                                  "kind": "firefox-idb"})
    return found


def find_stores():
    """-> [{'kind', 'path', 'where'}] NordPass IndexedDB dirs: Chromium
    extension profiles and the desktop Electron app."""
    found = []
    seen = set()
    want_ext = {"chrome-extension_%s_0%s" % (eid, IDB_SUFFIX): label
                for eid, label in NORDPASS_EXTENSION_IDS.items()}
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
                        if entry.name.lower() in SKIP_DIRS \
                                or entry.name.startswith("."):
                            continue
                        if os.path.basename(path) == IDB_DIR_NAME:
                            # browser extension storage
                            if entry.name in want_ext:
                                if entry.path not in seen:
                                    seen.add(entry.path)
                                    found.append({
                                        "kind": "leveldb",
                                        "path": entry.path,
                                        "where": "%s extension (%s)" % (
                                            browser_label_for(entry.path),
                                            want_ext[entry.name])})
                                continue
                            # desktop app storage (any origin dir)
                            parts = path_parts(path)
                            if len(parts) >= 2 \
                                    and parts[-2] == DESKTOP_DIR_NAME \
                                    and entry.name.endswith(IDB_SUFFIX):
                                if entry.path not in seen:
                                    seen.add(entry.path)
                                    found.append({
                                        "kind": "leveldb",
                                        "path": entry.path,
                                        "where": "NordPass desktop app"})
                                continue
                        stack.append((entry.path, depth + 1))
            except OSError:
                continue
    return sorted(found, key=lambda s: s["path"])


def find_all_targets():
    """All NordPass storage present on this machine."""
    return find_stores() + find_firefox_targets()


def scan_target(target):
    if target.get("kind") == "firefox-idb":
        return scan_firefox_idb_file(target["path"])
    return scan_leveldb(target["path"], target["where"])


def targets_from_path(path):
    """--dir / Manual: accept a Firefox IndexedDB .sqlite file, an
    IndexedDB LevelDB folder, or a folder containing either (browser
    profile, NordPass app-data root)."""
    if os.path.isfile(path):
        if path.lower().endswith(".sqlite"):
            return [{"kind": "firefox-idb", "path": path,
                     "where": "Firefox extension"}]
        return None
    if not os.path.isdir(path):
        return None
    try:
        names = {e.name for e in os.scandir(path)}
    except OSError:
        return None
    if any(n.lower().endswith((".log", ".ldb", ".sst")) for n in names):
        return [{"kind": "leveldb", "path": path, "where": "storage"}]
    # an idb folder holding Firefox .sqlite databases (picked manually)
    if any(n.endswith(".sqlite") for n in names):
        out = [{"kind": "firefox-idb", "path": os.path.join(path, n),
                "where": "Firefox extension"}
               for n in sorted(names) if n.endswith(".sqlite")]
        if out:
            return out
    # a parent of one or more IndexedDB origin dirs (e.g. an "IndexedDB"
    # folder itself, picked manually)
    try:
        out = [{"kind": "leveldb", "path": e.path, "where": "storage"}
               for e in os.scandir(path)
               if e.is_dir() and e.name.endswith(IDB_SUFFIX)]
        if out:
            return sorted(out, key=lambda s: s["path"])
    except OSError:
        pass
    idb = os.path.join(path, IDB_DIR_NAME)
    if os.path.isdir(idb):
        out = []
        try:
            for e in os.scandir(idb):
                if e.is_dir() and e.name.endswith(IDB_SUFFIX):
                    out.append({"kind": "leveldb", "path": e.path,
                                "where": "storage"})
        except OSError:
            pass
        if out:
            return sorted(out, key=lambda s: s["path"])
    return None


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


GRAY = "\x1b[90m"
CYAN = "\x1b[36m"
RESET = "\x1b[0m"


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
            title="Select the NordPass storage folder")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the NordPass storage folder path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test
# Fixtures are the three GPU-cracked producer vectors (module 90068,
# RTX 4090 cracked; chains independently re-verified in Python and against
# libsodium). The record strings below are exactly what a real client
# stores (base64 fields of the IdentityKey record).

ST_UUID = "11111111-2222-3333-4444-555555555555"
ST_EMAIL = "nord.user@example.com"

# (name, salt_b64, publicKey_b64, encryptedPrivateKey_b64, expected line)
ST_VECTORS = [
    ("v1-current-params",
     "ABEiM0RVZneImaq7zN3u/w==",
     "0wpZGCb3EZTqw253igKAG+8aokz3NT/lo8Rt1SZVS5o=",
     "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYB260Q9EK5NYdAwZoCXQ4y1mX906qgsCm/wC0bAj0LiAfoa9Mu3LIIb4yMO4PT11Miy4RR/YYm9hRyxLtntQXPgU7+jLHRGUrJ4oMu8tQZJNPzdyP4uYcABWIHrguxlWbK3A/HHcixHA=",
     "$nordpass$*4*65536*1*00112233445566778899aabbccddeeff*0102030405060708090a0b0c0d0e0f101112131415161718*8b2e1147f6189bd851cb12ed9ed4173e053bfa32c744652b*d30a591826f71194eac36e778a02801bef1aa24cf7353fe5a3c46dd526554b9a"),
    ("v2-fast-selftest",
     "/+7dzLuqmYh3ZlVEMyIRAA==",
     "G82ZLlSs+sZRgZYKCY7fKP6ks/Def2s5/Ii1ZkAMQPc=",
     "GBcWFRQTEhEQDw4NDAsKCQgHBgUEAwIBMjJKk8ZdKKaRcuHBATLIoqgnLwEL/Uo3HYtWCWV1+dWTD/z4PDiQqCu49LwFVMEnvOe1LFJgcMgYlzH0bArI1dvExAtqHlMrT0LAiOPjFNqOCPaRdFPiaQGoc7l6jyd6YlxJAfo+g4s=",
     "$nordpass$*1*1024*1*ffeeddccbbaa99887766554433221100*1817161514131211100f0e0d0c0b0a090807060504030201*bce7b52c526070c8189731f46c0ac8d5dbc4c40b6a1e532b*1bcd992e54acfac65181960a098edf28fea4b3f0de7f6b39fc88b566400c40f7"),
    ("v3-utf8-password",
     "ChssPU5fYHGCk6S1xtfo+Q==",
     "dmW8CzafzFoaDYhz0O+0t5WU3TEQKYOrHTIj1ZvErLI=",
     "+ejXxrWkk4JxYF9OPSwbCgkIBwYFBAMCsaY2aBh/F/6CHebgWFmUdFua5sAQczEJVH+2vRCkui7Ff7PO6f1WRWB1x9pgf0IYvJAUezW0c46L6qrhdOp93Jbv9UP3AC2F+PbAzg13Q3BrXs/ofda4+ylnXnRDkZHwFg5tuhzxpYc=",
     "$nordpass$*2*8192*1*0a1b2c3d4e5f60718293a4b5c6d7e8f9*f9e8d7c6b5a4938271605f4e3d2c1b0a0908070605040302*bc90147b35b4738e8beaaae174ea7ddc96eff543f7002d85*7665bc0b369fcc5a1a0d8873d0efb4b79594dd31102983ab1d3223d59bc4acb2"),
]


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


def _fx_str(s):
    b = s.encode("utf-8")
    return b"\x22" + _varint_bytes(len(b)) + b


def _fx_ff_str(s):
    """Firefox structured-clone string: u32 nchars|latin1-flag, u32 tag
    0xFFFF0004, content."""
    b = s.encode("utf-8") if isinstance(s, str) else s
    return ((len(b) | 0x80000000).to_bytes(4, "little")
            + b"\x04\x00\xff\xff" + b)


def _snappy_literal_wrap(data):
    """Literal-only snappy stream (self-test fixture builder)."""
    out = bytearray()
    total = len(data)
    while True:
        b = total & 0x7F
        total >>= 7
        out.append(b | 0x80 if total else b)
        if not total:
            break
    for i in range(0, len(data), 60):
        chunk = data[i:i + 60]
        out.append((len(chunk) - 1) << 2)
        out += chunk
    return bytes(out)


def _fx_int(n):
    # kInt32, zigzag varint (non-negative here)
    return b"\x49" + _varint_bytes(n << 1)


def _fx_key_obj(salt_b64, pk_b64, epk_b64, dekinfo):
    """The identity.keys[i] object, fields in real client order."""
    return (b"o"
            + _fx_str("identityKeyId") + _fx_str(ST_UUID)
            + _fx_str("salt") + _fx_str(salt_b64)
            + _fx_str("publicKey") + _fx_str(pk_b64)
            + _fx_str("encryptedPrivateKey") + _fx_str(epk_b64)
            + _fx_str("encryptedRecoveryKey") + _fx_str(epk_b64)
            + _fx_str("privateSignature") + _fx_str(pk_b64 + pk_b64)
            + _fx_str("recoverySignature") + _fx_str(pk_b64 + pk_b64)
            + _fx_str("dekInfo") + _fx_str(dekinfo)
            + _fx_str("version") + _fx_str("1.0.0")
            + _fx_str("recoveryUpdatedCount") + _fx_int(0)
            + b"{" + _varint_bytes(10))


def _fx_userinfo_obj(email, key_objs):
    """The userInfo value object (no version header — only the root has one)."""
    return (b"o"
            + _fx_str("userEmail") + _fx_str(email)
            + _fx_str("identity") + b"o"
            + _fx_str("identityId") + _fx_str(ST_UUID)
            + _fx_str("keys") + b"A" + _varint_bytes(len(key_objs))
            + b"".join(key_objs)
            + b"$" + _varint_bytes(len(key_objs))
            + b"{" + _varint_bytes(2)
            + b"{" + _varint_bytes(2))


def _fx_extension_record(email, key_objs):
    """Extension userInfo record: 0xFF <v15> + userInfo object."""
    return b"\xff\x0f" + _fx_userinfo_obj(email, key_objs)


def _fx_desktop_record(email, key_objs):
    """Desktop NordPassSync export row: {name, schema, data:[userInfo]}."""
    return (b"\xff\x0f" + b"o"
            + _fx_str("name") + _fx_str("userInfo")
            + _fx_str("schema") + b"o"
            + _fx_str("primKey") + b"o"
            + _fx_str("name") + _fx_str("userEmail")
            + _fx_str("keyPath") + _fx_str("userEmail")
            + b"{" + _varint_bytes(2)
            + b"{" + _varint_bytes(1)
            + _fx_str("data") + b"A" + _varint_bytes(1)
            + _fx_userinfo_obj(email, key_objs)
            + b"$" + _varint_bytes(1)
            + b"{" + _varint_bytes(3))


def _fields(line):
    """hash line -> (t, m, p, salt_hex, nonce_hex, window_hex, pk_hex)."""
    parts = line.split("*")
    assert parts[0] == "$nordpass$" and len(parts) == 8, line
    return parts[1:8]


def self_test():
    # --- line assembly is byte-exact against the GPU-cracked vectors
    # (v2/v3 carry synthetic low-cost KDF params for the module self-test
    # and the UTF-8 case; real records carry no params, so the extractor
    # always emits the verified client constants 4/65536/1)
    for _name, salt_b64, pk_b64, epk_b64, line in ST_VECTORS:
        salt = base64.b64decode(salt_b64)
        pubkey = base64.b64decode(pk_b64)
        blob = base64.b64decode(epk_b64)
        assert len(salt) == 16 and len(pubkey) == 32 and len(blob) == 128
        t, m, p, s_hex, n_hex, w_hex, pk_hex = _fields(line)
        got = format_nordpass(int(t), int(m), int(p), salt,
                              blob[0:24], blob[72:96], pubkey)
        assert got == line, (_name, got)
        assert s_hex == salt.hex() and n_hex == blob[0:24].hex()
        assert w_hex == blob[72:96].hex() and pk_hex == pubkey.hex()
        # the witness window really covers only public-key bytes:
        # plaintext chars 48..71 == base64(pk[4:22]) == base64 of the
        # zero-seed plaintext at the same offsets
        exp1 = base64.b64encode(pubkey[4:22]).decode()
        exp2 = base64.b64encode(b"\x00" * 32 + pubkey).decode()[48:72]
        assert exp1 == exp2 and len(exp1) == 24

    # --- payload parsing: every vector round-trips through its record;
    # params are always the client constants, everything else byte-exact
    for _name, salt_b64, pk_b64, epk_b64, line in ST_VECTORS:
        rec = _fx_extension_record(ST_EMAIL, [
            _fx_key_obj(salt_b64, pk_b64, epk_b64, DEKINFO_MASTER_PASSWORD)])
        out = extract_from_payload(rec, [], "test")
        assert len(out) == 1, (_name, out)
        got = out[0][0]
        want = _fields(line)
        have = _fields(got)
        assert have[:3] == [str(ARGON_T), str(ARGON_M_KIB), str(ARGON_P)], got
        assert have[3:] == want[3:], (_name, got)

    # --- v1 uses the production params: its real-client line is byte-exact
    v1 = ST_VECTORS[0]
    rec = _fx_extension_record(ST_EMAIL, [
        _fx_key_obj(v1[1], v1[2], v1[3], DEKINFO_MASTER_PASSWORD)])
    out = extract_from_payload(rec, [], "test")
    assert [l for l, _label in out] == [v1[4]], out
    assert out[0][1] == ST_EMAIL, out  # account label recovered

    # --- desktop NordPassSync export-row shape parses identically
    _n, salt_b64, pk_b64, epk_b64, line = ST_VECTORS[2]
    rec = _fx_desktop_record(ST_EMAIL, [
        _fx_key_obj(salt_b64, pk_b64, epk_b64, DEKINFO_MASTER_PASSWORD)])
    out = extract_from_payload(rec, [], "desktop")
    assert len(out) == 1 and _fields(out[0][0])[3:] == _fields(line)[3:], out

    # --- passwordless/SSO record (application-key wrap): note, no line
    notes = []
    rec = _fx_extension_record(ST_EMAIL, [
        _fx_key_obj(salt_b64, pk_b64, epk_b64, DEKINFO_APPLICATION_KEY)])
    assert extract_from_payload(rec, notes, "test") == []
    assert any("passwordless" in n or "SSO" in n for n in notes), notes

    # --- junk payloads: no line, no crash
    for junk in (b"", b"\x00\x01garbage\xff", b"\xff\x0f\x22\x05sa",
                 b'{"salt":"not","the":"droid"}',
                 b"\xff\x0f" + _fx_str("dekInfo") + _fx_str("bogus")):
        assert extract_from_payload(junk, [], "test") == [], junk[:20]

    # --- same-salt dedupe key: two records, one salt -> one verifier
    rec = _fx_extension_record(ST_EMAIL, [
        _fx_key_obj(salt_b64, pk_b64, epk_b64, DEKINFO_MASTER_PASSWORD),
        _fx_key_obj(salt_b64, pk_b64, epk_b64, DEKINFO_MASTER_PASSWORD)])
    out = extract_from_payload(rec, [], "test")
    assert len(out) == 1 and _fields(out[0][0])[3:] == _fields(line)[3:], out
    # same salt, different window/pubkey -> SAME dedupe key; other salt ->
    # different key (gotcha #47: one verifier per (params, salt))
    other_window = bytes(24) + bytes(range(24))
    line_b = format_nordpass(ARGON_T, ARGON_M_KIB, ARGON_P,
                             base64.b64decode(salt_b64), bytes(24),
                             other_window, base64.b64decode(pk_b64))
    assert _dedupe_key(line_b) == _dedupe_key(out[0][0])
    v1 = ST_VECTORS[0]
    line_c = format_nordpass(ARGON_T, ARGON_M_KIB, ARGON_P,
                             base64.b64decode(v1[1]), bytes(24),
                             other_window, base64.b64decode(v1[2]))
    assert _dedupe_key(line_c) != _dedupe_key(out[0][0])

    # --- snappy: pure-python decoder round-trips literal streams and
    # copy elements, rejects garbage
    assert _snappy_decompress(_snappy_literal_wrap(b"")) == b""
    payload = bytes(range(256)) * 5
    assert _snappy_decompress(_snappy_literal_wrap(payload)) == payload
    # literal "abcd" + copy-1 (len 4, offset 4) -> "abcdabcd"
    assert _snappy_decompress(b"\x08\x0cabcd\x01\x04") == b"abcdabcd"
    assert _snappy_decompress(b"\x08\x0cabcd\x01\x05") is None  # bad offset
    assert _snappy_decompress(b"\xff\xff\xff\xff\xff") is None  # junk

    # --- Firefox end-to-end: FF structured-clone record, snappy-wrapped
    # and raw, inside a synthetic object_data sqlite
    v1 = ST_VECTORS[0]
    ff_rec = (b"\x00\x00\x08\x00\xff\xff"
              + _fx_ff_str("userEmail") + _fx_ff_str(ST_EMAIL)
              + _fx_ff_str("identity") + b"\x00\x00\x08\x00\xff\xff"
              + _fx_ff_str("salt") + _fx_ff_str(v1[1])
              + _fx_ff_str("publicKey") + _fx_ff_str(v1[2])
              + _fx_ff_str("encryptedPrivateKey") + _fx_ff_str(v1[3])
              + _fx_ff_str("dekInfo") + _fx_ff_str(DEKINFO_MASTER_PASSWORD)
              + _fx_ff_str("version") + _fx_ff_str("1.0.0"))
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "124639221NsosradP.sqlite")
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE object_data (key BLOB, data BLOB)")
        con.execute("INSERT INTO object_data VALUES (?, ?)",
                    (b"\x30key1", _snappy_literal_wrap(ff_rec)))
        con.execute("INSERT INTO object_data VALUES (?, ?)",
                    (b"\x30key2", ff_rec))  # uncompressed row parses too
        con.execute("INSERT INTO object_data VALUES (?, ?)",
                    (b"\x30key3", b"\x00\x01junk"))
        con.commit()
        con.close()
        res = scan_firefox_idb_file(db)
    assert [h["hash"] for h in res["hashes"]] == [v1[4]], res
    assert res["hashes"][0]["where"].endswith(ST_EMAIL), res

    # --- end-to-end: synthetic extension IndexedDB (two accounts)
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "chrome-extension_x_0.indexeddb.leveldb")
        os.mkdir(db)
        v1 = ST_VECTORS[0]
        v2 = ST_VECTORS[1]
        _write_log(os.path.join(db, "000003.log"), [
            (b"\x01\x08NordPass\x01\x01\x01k1",
             _fx_extension_record("one@example.com", [
                 _fx_key_obj(v1[1], v1[2], v1[3], DEKINFO_MASTER_PASSWORD)])),
            (b"\x01\x08NordPass\x01\x01\x01k2",
             _fx_extension_record("two@example.com", [
                 _fx_key_obj(v2[1], v2[2], v2[3], DEKINFO_MASTER_PASSWORD)])),
            (b"\x01\x08NordPass\x01\x01\x01k3", b"\x00\x01junk"),
        ])
        res = scan_leveldb(db)
        hashes = sorted(h["hash"] for h in res["hashes"])
        assert len(hashes) == 2, res
        assert v1[4] in hashes, res  # v1 (production params) byte-exact
        assert any(_fields(h)[3:] == _fields(v2[4])[3:] for h in hashes), res

    # --- end-to-end: synthetic desktop IndexedDB dir
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "NordPass", "IndexedDB",
                          "file__0.indexeddb.leveldb")
        os.makedirs(db)
        _write_log(os.path.join(db, "000007.log"), [
            (b"\x01\x0cNordPassSync\x01\x01\x01r1",
             _fx_desktop_record(ST_EMAIL, [
                 _fx_key_obj(salt_b64, pk_b64, epk_b64,
                             DEKINFO_MASTER_PASSWORD)])),
        ])
        res = scan_leveldb(db)
        assert len(res["hashes"]) == 1, res
        assert _fields(res["hashes"][0]["hash"])[3:] == _fields(line)[3:], res

    # --- empty LevelDB directory -> note, no crash
    with tempfile.TemporaryDirectory() as td:
        res = scan_leveldb(td)
    assert res["hashes"] == [] and res["note"]

    # --- discovery: extension + desktop dirs are found under fake roots
    with tempfile.TemporaryDirectory() as td:
        ext = os.path.join(
            td, "Google", "Chrome", "User Data", "Default", "IndexedDB",
            "chrome-extension_eiaeiblijfjekdanodkjadfinkhbfgcd_0"
            ".indexeddb.leveldb")
        desk = os.path.join(td, "NordPass", "IndexedDB",
                            "file__0.indexeddb.leveldb")
        os.makedirs(ext)
        os.makedirs(desk)
        open(os.path.join(ext, "000003.log"), "wb").close()
        open(os.path.join(desk, "000003.log"), "wb").close()
        assert targets_from_path(os.path.dirname(ext)) is not None
        got = targets_from_path(os.path.join(td, "NordPass"))
        assert got and got[0]["path"].endswith(IDB_SUFFIX), got

    print("self-test OK")


# ---------------------------------------------------------------- main

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract the custom hashcat line (mode 90068) from "
                    "NordPass browser-extension and desktop storage. "
                    "Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific IndexedDB folder (or a "
                             "profile/app-data folder containing one) "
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
        targets = targets_from_path(args.dir)
        if targets is None:
            print("error: no NordPass storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_all_targets()
        if not targets:
            print("No NordPass installations detected on this machine.")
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
                print("error: no NordPass storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_all_targets()
            if not targets:
                print("No NordPass installations detected on this machine.")
                print("If NordPass lives in a portable app or unusual "
                      "browser, run again and choose Manual — or contact "
                      "us.")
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
        print("If the vault is password-protected and extraction still "
              "fails, contact us — we will guide you through a manual "
              "extraction.")
        return 1

    lines = []
    box = ["Successfully extracted!", ""]
    seen = set()
    dupes = 0
    for path, where, h, mode in all_hashes:
        key = _dedupe_key(h)
        if key in seen:
            dupes += 1
            continue
        seen.add(key)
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
    if dupes:
        print("note: skipped %d duplicate same-account verifier(s) — one "
              "per account is enough" % dupes, file=sys.stderr)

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
