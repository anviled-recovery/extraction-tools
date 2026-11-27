#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LastPass extractor — emits the stock hashcat mode-6800 line.

LastPass derives the vault key with PBKDF2-HMAC-SHA256(password,
salt = account email, per-account iterations) and stores an *offline
login record* locally so the vault can unlock without the server: the
account email, AES-256-CBC encrypted under the vault key. The first
ciphertext block plus the IV verify a password guess — that is exactly
the stock hashcat mode-6800 contract:

  <hex(ct[0:16])>:<iterations>:<email>:<hex(iv)>

Fallback (custom mode 90062): when a profile has NO modern "_offline"
record, the extractor instead hunts the persisted vault state cache —
the extension's local, AES-256-CBC-encrypted copy of the vault's JSON
state (IndexedDB database "sha256(email)-state", store "state", rows
{slice, data = "!b64(iv)|b64(ct)"}, or the localforage fallback key of
the same name) — and emits, per account:

  $lastpass-redux$<email>*<iter>*<hex iv>*<hex ct_last>*<hex ct_prev>*<hex ct_first>

the CBC IV plus three encrypted blocks of the vault's JSON state (the
first block and the last two). The legacy "accts"/ECB-era artifacts are
NOT redux-compatible: ECB has no IV, and the legacy blob is the
encrypted username, not the vault JSON.

Sources (all generations):
  modern   localforage record  sha256(email) + "_offline"  =
           {iterations, offlineProvider, encryptedUsername
            = "!b64(iv)|b64(ct)"}  — Chromium extension IndexedDB
           LevelDB, Firefox extension IndexedDB (sqlite)
  legacy   "accts" blob (ENCU chunk): CBC "!" form, or raw ECB bytes
           (emitted with iv = 0) — localStorage LevelDB
           ("LastPassData#<sha256(email)>_accts") and the old IDB db
Edge cases (reported, never emitted as mode 6800):
  - iterations == 1 accounts (pre-2011 SHA256 KDF) cannot be cracked
    by mode 6800 — a clear note is printed instead of a useless line.
  - "$"-wrapped records (MFA offline login: yubikey/sesame) are
    encrypted under a hardware-token key that is not on disk — skipped
    with a note.
  - chrome.storage.local "persistedSession" can hold the live vault
    key in base64. It is NEVER written to the hash file; a prominent
    notice is printed instead (the vault may need no cracking at all).
"""

import argparse
import base64
import binascii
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

MODE_LASTPASS = 6800
MODE_LASTPASS_REDUX = 90062
OUTPUT_NAME = "lastpass-hash.txt"

LASTPASS_EXTENSION_ID = "hdokiejnpimakedhajhdlcegeplioahd"
IDB_DIRNAME = ("chrome-extension_%s_0.indexeddb.leveldb"
               % LASTPASS_EXTENSION_ID)
LES_NAME = "Local Extension Settings"
IDB_PARENT = "IndexedDB"
LS_PARENT = "Local Storage"
LS_DIRNAME = "leveldb"
FF_GUID = "support@lastpass.com"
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

ZERO_IV = b"\x00" * 16
MAX_SALT_LEN = 32  # module_06800 salt (email) limit


# ------------------------------------------------------------------ hashing

def format_6800(email, iterations, ct16, iv):
    """<hex ct16>:<iterations>:<email>:<hex iv>  (stock mode 6800)."""
    return "%s:%d:%s:%s" % (ct16.hex(), iterations, email, iv.hex())


def format_redux(email, iterations, iv, ct):
    """$lastpass-redux$<email>*<iter>*<iv>*<ct_last>*<ct_prev>*<ct_first>
    (custom mode 90062). The vault key is PBKDF2-HMAC-SHA256(password,
    email, iterations); ct is the AES-256-CBC-encrypted persisted vault
    state (LastPass's JSON). Witnesses: PKCS7 padding of the last block
    (dec(ct_last) XOR ct_prev) and a '{"<letter>' plaintext start
    (dec(ct_first) XOR iv)."""
    return "$lastpass-redux$%s*%d*%s*%s*%s*%s" % (
        email, iterations, iv.hex(),
        ct[-16:].hex(), ct[-32:-16].hex(), ct[:16].hex())


# ------------------------------------------------------- record parsing

EMAIL_RE = re.compile(
    rb"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,63}\.[A-Za-z]{2,24}")

_OFFLINE_BLOB_RE = re.compile(
    rb"(\$?)!([A-Za-z0-9+/]{16,}={0,2})\|([A-Za-z0-9+/]{8,}={0,2})")

_KEY_RES = [
    (re.compile(r"([0-9a-f]{64})_offline$"), "offline"),
    (re.compile(r"([0-9a-f]{64})_accts$"), "accts"),
    (re.compile(r"([0-9a-f]{64})_iter$"), "iter"),
]

_MFA_RE = re.compile(rb"YUBIKEY|SESAME", re.IGNORECASE)


def _emails_in(raw):
    return {m.group(0).decode("ascii") for m in EMAIL_RE.finditer(raw)}


def _byte_variants(raw):
    """Tolerant views of a stored value: as-is; zero-stripped (recovers
    ASCII text stored as UTF-16); and UTF-16-LE decoded to latin-1 —
    with and without a leading 0x00/0x01 localStorage type byte (binary
    content with real 0x00 bytes only survives the proper UTF-16 decode,
    not zero-stripping)."""
    raw = bytes(raw)
    seen = set()
    cands = [raw]
    stripped = raw.replace(b"\x00", b"")
    if stripped != raw:
        cands.append(stripped)
    bodies = [raw]
    if raw[:1] in (b"\x00", b"\x01"):
        bodies.append(raw[1:])
    for body in bodies:
        try:
            cands.append(body.decode("utf-16-le", "ignore")
                         .encode("latin-1", "ignore"))
        except (UnicodeDecodeError, UnicodeEncodeError):
            pass
    for cand in cands:
        if cand and cand not in seen:
            seen.add(cand)
            yield cand


def _extract_iterations(raw):
    """Iteration count near an 'iterations' field in a stored record:
    JSON text, a V8-serialized int (tags 'I' zigzag-varint / 'U' varint /
    'N' double), or a Firefox structured-clone LE uint32."""
    m = re.search(rb'"iterations"\s*:\s*(\d{1,9})', raw)
    if m:
        return int(m.group(1))
    pos = 0
    while True:
        i = raw.find(b"iterations", pos)
        if i < 0:
            return None
        pos = i + 1
        j = i + len(b"iterations")
        if j < len(raw):
            tag = raw[j:j + 1]
            try:
                if tag == b"I":  # V8 int32, zigzag varint
                    v, _end = _varint(raw, j + 1)
                    n = (v >> 1) ^ -(v & 1)
                    if 0 < n <= 10000000:
                        return n
                elif tag == b"U":  # V8 uint32, varint
                    v, _end = _varint(raw, j + 1)
                    if 0 < v <= 10000000:
                        return v
                elif tag == b"N" and j + 9 <= len(raw):  # V8 double
                    n = struct.unpack("<d", raw[j + 1:j + 9])[0]
                    if n == int(n) and 0 < n <= 10000000:
                        return int(n)
            except (ValueError, IndexError, struct.error):
                pass
        # structured-clone / generic: plausible LE uint32 nearby
        for s in range(j, min(j + 16, len(raw) - 3)):
            v = int.from_bytes(raw[s:s + 4], "little")
            if 1 <= v <= 10000000:
                return v
    return None


def _extract_int_any(raw):
    """Best-effort integer from a bare stored number (JSON text, a V8
    single-int serialization, or a LE uint32). Used for '_iter' records."""
    try:
        text = bytes(raw).replace(b"\x00", b"").decode("utf-8", "strict")
        v = json.loads(text)
        if isinstance(v, int) and 0 < v <= 10000000:
            return v
    except (ValueError, UnicodeDecodeError):
        pass
    raw = bytes(raw)
    i = raw.find(b"\xff\x0f")
    base = i + 2 if i >= 0 else 0
    if base < len(raw):
        try:
            if raw[base:base + 1] == b"I":
                v, _end = _varint(raw, base + 1)
                n = (v >> 1) ^ -(v & 1)
                if 0 < n <= 10000000:
                    return n
            if raw[base:base + 1] == b"U":
                v, _end = _varint(raw, base + 1)
                if 0 < v <= 10000000:
                    return v
        except (ValueError, IndexError):
            pass
    for s in range(0, min(len(raw) - 3, 24)):
        v = int.from_bytes(raw[s:s + 4], "little")
        if 1 <= v <= 10000000:
            return v
    return None


def parse_offline_value(raw, where, path):
    """A localforage '_offline' record value (any serialization)
    -> account dict, or None when no encrypted-username blob is present."""
    for cand in _byte_variants(raw):
        m = _OFFLINE_BLOB_RE.search(cand)
        if not m:
            continue
        try:
            iv = base64.b64decode(m.group(2), validate=True)
            ct = base64.b64decode(m.group(3), validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(iv) != 16 or len(ct) < 16 or len(ct) % 16:
            continue
        mfa = m.group(1) == b"$" or bool(_MFA_RE.search(cand))
        return {"src": "offline login record", "hash": None,
                "iterations": _extract_iterations(cand), "mfa": mfa,
                "ct": ct, "iv": iv, "where": where, "path": path}
    return None


def parse_accts_value(raw, where, path):
    """A legacy 'accts' value ('iterations=N;[type=...]data=<chunked
    blob>') -> account dict, or None. The ENCU chunk holds the encrypted
    username: '!b64(iv)|b64(ct)' (CBC) or raw ECB bytes (iv = 0)."""
    for cand in _byte_variants(raw):
        m_iter = re.search(rb"iterations=(\d{1,9})", cand)
        i_data = cand.find(b"data=")
        if i_data < 0:
            continue
        data = cand[i_data + 5:]
        # chunk container: 4-char name + BE32 length + payload
        pos = 0
        encu = None
        while pos + 8 <= len(data):
            name = data[pos:pos + 4]
            ln = int.from_bytes(data[pos + 4:pos + 8], "big")
            if ln < 0 or pos + 8 + ln > len(data):
                break
            if name == b"ENCU":
                encu = data[pos + 8:pos + 8 + ln]
                break
            pos += 8 + ln
        if encu is None or len(encu) < 16:
            continue
        m_type = re.search(rb"type=(\w+)", cand[:i_data])
        mfa = bool(m_type and m_type.group(1).lower()
                   in (b"yubikeyoffline", b"sesameoffline"))
        iterations = int(m_iter.group(1)) if m_iter else None
        if encu[:1] == b"!":
            m = _OFFLINE_BLOB_RE.match(encu) or _OFFLINE_BLOB_RE.search(encu)
            if not m:
                continue
            try:
                iv = base64.b64decode(m.group(2), validate=True)
                ct = base64.b64decode(m.group(3), validate=True)
            except (binascii.Error, ValueError):
                continue
            if len(iv) != 16 or len(ct) < 16 or len(ct) % 16:
                continue
            mfa = mfa or m.group(1) == b"$"
        else:  # legacy ECB form: no IV (CBC with iv=0 degenerates to ECB)
            if len(encu) % 16:
                continue
            iv, ct = ZERO_IV, encu
        return {"src": "legacy accts record", "hash": None,
                "iterations": iterations, "mfa": mfa,
                "ct": ct, "iv": iv, "where": where, "path": path}
    return None


# ------------------------------------------- redux fallback (mode 90062)
# The persisted vault state cache: IndexedDB database
# "sha256(email)-state" (store "state", rows {slice, data}) with a
# localforage fallback key of the same name. Each row's data is the
# module-3440 CBC form "!b64(iv)|b64(ct)" of one JSON state slice
# ('{"user":...', '{"language":...', '{"passwords":...'). A "$" prefix
# means the row is wrapped under the MFA storage key (not on disk), a
# "#" prefix the new AES-GCM form — neither is redux-compatible.

_STATE_DB_RE = re.compile(r"([0-9a-f]{64})-state")

_GCM_BLOB_RE = re.compile(
    rb"#([A-Za-z0-9+/]{16,}={0,2})\|([A-Za-z0-9+/]{8,}={0,2})")


def hunt_vault_cache_blobs(raw, bound=None):
    """CBC vault-state blobs in a stored value: a persisted redux state
    row ('{slice, data}' where data = '!b64(iv)|b64(ct)') or the
    localforage fallback whole-state record. Only ciphertext of at
    least two blocks qualifies — the 90062 witnesses need the first
    block and the last two. 'bound' is the account hash when the key
    names it (the '<hash>-state' fallback key), else None."""
    out = []
    for cand in _byte_variants(raw):
        if b"!" not in cand:
            continue
        for m in _OFFLINE_BLOB_RE.finditer(cand):
            try:
                iv = base64.b64decode(m.group(2), validate=True)
                ct = base64.b64decode(m.group(3), validate=True)
            except (binascii.Error, ValueError):
                continue
            if len(iv) != 16 or len(ct) < 32 or len(ct) % 16:
                continue
            blob = {"iv": iv, "ct": ct, "mfa": m.group(1) == b"$",
                    "bound": bound}
            if blob not in out:  # byte variants can find one blob twice
                out.append(blob)
    return out


def _looks_like_state_row(raw):
    """A persisted redux state row carries a 'slice' field plus the
    encrypted 'data' ('!' = CBC, '#' = GCM). This distinguishes it from
    the '_offline' record (encryptedUsername) and the persistedSession
    record (encryptedVaultKey), whose '!' blobs are not vault state."""
    for cand in _byte_variants(raw):
        if b"slice" in cand and (b"!" in cand or b"#" in cand):
            return True
    return False


def _has_gcm_blob(raw):
    return any(_GCM_BLOB_RE.search(cand) for cand in _byte_variants(raw))


# ---------------------------------------------------------------- extraction

def _json_layers(value):
    """Decode a storage record value: an optional 0x01 type byte, then
    JSON — possibly a JSON string inside JSON. -> object or None."""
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


def _new_ctx():
    return {"emails": set(), "iters": {}, "accounts": [],
            "notices": [], "notes": [], "redux": {}}


def _redux_dir(ctx, path, where):
    """Per-storage redux fallback state: account markers (the sha256
    email hash of every '<hash>-state' database name / fallback key
    seen) and the CBC vault-state blobs found."""
    d = ctx["redux"].get(path)
    if d is None:
        d = ctx["redux"][path] = {"where": where, "hashes": set(),
                                  "blobs": []}
    return d


def _handle_decoded_kv(key_text, raw, where, path, ctx):
    """One decoded (key, raw value) pair from any LastPass store."""
    khash = None
    kind = None
    for rx, k in _KEY_RES:
        m = rx.search(key_text)
        if m:
            khash = m.group(1).lower()
            kind = k
            break
    if kind == "offline":
        acc = parse_offline_value(raw, where, path)
        if acc:
            acc["hash"] = khash
            ctx["accounts"].append(acc)
        else:
            ctx["notes"].append(
                "%s: an offline login record was found but could not be "
                "parsed - skipped" % where)
    elif kind == "accts":
        acc = parse_accts_value(raw, where, path)
        if acc:
            acc["hash"] = khash
            ctx["accounts"].append(acc)
        else:
            ctx["notes"].append(
                "%s: a legacy accts record was found but could not be "
                "parsed - skipped" % where)
    elif kind == "iter":
        n = _extract_int_any(raw)
        if n:
            ctx["iters"][khash] = n
    elif key_text.endswith("lastLoggedInUsername"):
        ctx["emails"] |= _emails_in(raw)
        stripped = raw.replace(b"\x00", b"")
        if stripped != raw:
            ctx["emails"] |= _emails_in(stripped)
    elif key_text == "persistedSession" or key_text.endswith(
            "\x00\x01persistedSession"):
        obj = _json_layers(raw)
        if obj:
            ctx["notices"].append(where)
        ctx["emails"] |= _emails_in(raw)
    elif key_text == "user":  # legacy chrome.storage.local session record
        ctx["emails"] |= _emails_in(raw)


def _key_text_candidates(raw):
    """Possible text decodings of a LevelDB key (Chromium IndexedDB keys
    carry binary prefixes and may be UTF-16 encoded)."""
    out = []
    for cand in _byte_variants(raw):
        try:
            out.append(cand.decode("latin-1"))
        except UnicodeDecodeError:
            pass
    return out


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


def scan_leveldb(db_dir, where, ctx, shared=False):
    """Scan one LastPass LevelDB directory (extension IndexedDB, Local
    Extension Settings, or the shared Local Storage leveldb). The folder
    is copied to a temporary directory first so a running browser's
    locks cannot break the read."""
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for key, value in leveldb_payloads(tmp):
            if not isinstance(value, (bytes, bytearray)):
                continue
            value = bytes(value)
            if not shared and _looks_like_state_row(value):
                # redux fallback: a persisted vault state row
                # ({slice, data = !b64(iv)|b64(ct)}) in the extension's
                # IndexedDB — feed the mode-90062 branch
                d = _redux_dir(ctx, db_dir, where)
                before = len(d["blobs"])
                d["blobs"].extend(hunt_vault_cache_blobs(value))
                if len(d["blobs"]) == before and _has_gcm_blob(value):
                    ctx["notes"].append(
                        "%s: vault state rows use the new AES-GCM "
                        "wrapping - mode 90062 needs the CBC form; "
                        "contact us" % where)
            if not isinstance(key, (bytes, bytearray)):
                continue
            for text in _key_text_candidates(key):
                if shared:
                    # the Local Storage leveldb holds every origin — only
                    # LastPass keys are relevant here
                    low = text.lower()
                    if "lastpass" not in low \
                            and LASTPASS_EXTENSION_ID not in text:
                        break
                if ("_offline" in text or "_accts" in text
                        or "_iter" in text
                        or "lastLoggedInUsername" in text
                        or "persistedSession" in text
                        or text == "user"):
                    _handle_decoded_kv(text, value, where, db_dir, ctx)
                    break
                if not shared:
                    # '<sha256(email)>-state': the localforage fallback
                    # key of the persisted vault state, or the state
                    # database's name in the IndexedDB metadata
                    m = _STATE_DB_RE.search(text)
                    if m:
                        d = _redux_dir(ctx, db_dir, where)
                        d["hashes"].add(m.group(1))
                        d["blobs"].extend(hunt_vault_cache_blobs(
                            value, bound=m.group(1)))
                        break
    if failures:
        ctx["notes"].append(
            "%s: could not copy %s — close the browser and run again"
            % (db_dir, ", ".join(failures)))


def _bind_email(acc_hash, emails):
    """The record key is sha256(email): test every cleartext email
    candidate found in storage (as-is and lowercased — historical
    clients lowercased, modern ones do not; the hash match decides)."""
    if not acc_hash:
        return None
    for cand in sorted(emails):
        for variant in dict.fromkeys((cand, cand.lower())):
            try:
                digest = hashlib.sha256(variant.encode("utf-8")).hexdigest()
            except UnicodeEncodeError:
                continue
            if digest == acc_hash:
                return variant
    return None


def finalize(ctx):
    """Bind accounts to emails, apply the edge-case rules, and build the
    output rows: (path, where, hash_line, mode)."""
    rows = []
    notes = []
    seen_lines = set()
    emitted = set()  # emails (lowercased) that got a mode-6800 line
    for acc in ctx["accounts"]:
        where = acc["where"]
        email = _bind_email(acc.get("hash"), ctx["emails"])
        who = "account %s" % email if email else "an account"
        if acc["mfa"]:
            notes.append(
                "%s: %s has MFA-protected offline login (yubikey/sesame) "
                "— the offline record is encrypted under a hardware-token "
                "key that is not stored on disk, so it cannot be "
                "cracked; skipped" % (where, who))
            continue
        iterations = acc["iterations"] or ctx["iters"].get(acc.get("hash"))
        if not iterations:
            notes.append(
                "%s: an offline login record (%s) has no readable "
                "iteration count - skipped" % (where, acc["src"]))
            continue
        if iterations == 1:
            notes.append(
                "%s: %s uses the pre-2011 legacy KDF (iterations=1) — "
                "stock hashcat mode 6800 cannot verify it, so no line was "
                "emitted. Contact us: a custom module can cover it"
                % (where, who))
            continue
        if email is None:
            notes.append(
                "%s: found an offline login record (%s) but the account "
                "email is not recoverable from this storage (it is the "
                "KDF salt — the line is useless without it). Contact us "
                "for a guided manual extraction" % (where, acc["src"]))
            continue
        if len(email) > MAX_SALT_LEN:
            notes.append(
                "%s: account %s — emails longer than %d characters "
                "cannot be loaded by hashcat mode 6800; contact us"
                % (where, email, MAX_SALT_LEN))
            continue
        line = format_6800(email, iterations, acc["ct"][:16], acc["iv"])
        if line in seen_lines:
            continue
        seen_lines.add(line)
        emitted.add(email.lower())
        rows.append((acc["path"],
                     "%s, account %s (%d iterations, %s)"
                     % (where, email, iterations, acc["src"]),
                     line, MODE_LASTPASS))

    # --- Redux fallback (mode 90062): accounts whose storage holds a
    # persisted vault state cache but yielded no mode-6800 line
    for path in sorted(ctx["redux"]):
        d = ctx["redux"][path]
        where = d["where"]
        uniq = {}
        for b in d["blobs"]:  # identical blob via several serializations
            k = (b["iv"], b["ct"])
            if k not in uniq or (uniq[k]["bound"] is None
                                 and b["bound"] is not None):
                uniq[k] = b
        blobs = list(uniq.values())
        if not blobs:
            if d["hashes"]:
                notes.append(
                    "%s: a persisted vault state cache exists but no "
                    "readable encrypted state rows were found - skipped"
                    % where)
            continue
        accounts = []
        for h in sorted(d["hashes"]):
            email = _bind_email(h, ctx["emails"])
            if email is None:
                notes.append(
                    "%s: a persisted vault state cache was found for an "
                    "account whose email is not recoverable from this "
                    "storage (it is the KDF salt — the line is useless "
                    "without it). Contact us for a guided manual "
                    "extraction" % where)
                continue
            iterations = ctx["iters"].get(h)
            if not iterations:
                notes.append(
                    "%s: account %s has a persisted vault state cache "
                    "but no readable iteration count - skipped"
                    % (where, email))
                continue
            accounts.append((h, email, iterations))
        if not accounts and not d["hashes"]:
            # no account marker readable (e.g. a Firefox state database
            # whose obfuscated file name did not decode): bind the only
            # account this machine knows about, if there is exactly one
            if len(ctx["emails"]) == 1:
                email = sorted(ctx["emails"])[0]
                for variant in dict.fromkeys((email, email.lower())):
                    h = hashlib.sha256(variant.encode("utf-8")).hexdigest()
                    if h in ctx["iters"]:
                        accounts.append((h, variant, ctx["iters"][h]))
                        break
            if not accounts:
                notes.append(
                    "%s: encrypted vault state rows were found but the "
                    "account they belong to could not be determined "
                    "from this storage. Contact us for a guided manual "
                    "extraction" % where)
        if len(accounts) > 1:
            notes.append(
                "%s: several accounts share this profile's vault state "
                "cache — one line was emitted per account from the same "
                "cache rows; at most one will match" % where)
        for h, email, iterations in accounts:
            who = "account %s" % email
            if email.lower() in emitted:
                continue  # mode 6800 already covers this account
            if iterations == 1:
                notes.append(
                    "%s: %s uses the pre-2011 legacy KDF (iterations=1) "
                    "— mode 90062 cannot verify it, so no line was "
                    "emitted. Contact us: a custom module can cover it"
                    % (where, who))
                continue
            cands = [b for b in blobs
                     if not b["mfa"] and b["bound"] in (None, h)]
            if not cands:
                if any(b["mfa"] and b["bound"] in (None, h)
                       for b in blobs):
                    notes.append(
                        "%s: %s has MFA-protected offline login "
                        "(yubikey/sesame) — the persisted vault state "
                        "cache is encrypted under a hardware-token key "
                        "that is not stored on disk, so it cannot be "
                        "cracked; skipped" % (where, who))
                else:
                    notes.append(
                        "%s: %s — no readable vault state rows could be "
                        "attributed to this account - skipped"
                        % (where, who))
                continue
            best = max(cands, key=lambda b: len(b["ct"]))
            line = format_redux(email, iterations, best["iv"], best["ct"])
            if line in seen_lines:
                continue
            seen_lines.add(line)
            rows.append((path,
                         "%s, account %s (%d iterations, persisted vault "
                         "state cache)" % (where, email, iterations),
                         line, MODE_LASTPASS_REDUX))
    deduped = []
    for n in ctx["notes"] + notes:
        if n and n not in deduped:
            deduped.append(n)
    notices = []
    for n in ctx["notices"]:
        if n and n not in notices:
            notices.append(n)
    return {"rows": rows, "notes": deduped, "notices": notices}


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
# Canonical Firefox extension IndexedDB reader (validated 2026-11-25
# against a live Firefox 145 profile; keys and JSON values recovered
# byte-exact). Firefox stores each IndexedDB database as a SQLite file:
#   <profile>/storage/default/moz-extension+++<internal-uuid>/idb/<db>.sqlite
# object_data rows: key = 0x30 marker + (each byte of the key name +1),
# data = structured-clone blob. LastPass keeps several databases here
# (localforage -> object store "keyvaluepairs", the legacy "lp" db ->
# "LastPassData"), so every .sqlite in the idb directory is read.

IDB_STORES = {"keyvaluepairs", "LastPassData", "store",
              "storage-local-data", "keyval", "state"}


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
    <name>.sqlite[/-shm/-wal] files (one per IndexedDB database)."""
    try:
        names = os.listdir(db_dir)
    except OSError:
        return
    for main in sorted(n for n in names if n.endswith(".sqlite")):
        src = os.path.join(db_dir, main)
        rows = []
        with tempfile.TemporaryDirectory() as tmp:
            # copy sqlite + wal + shm so a running browser's lock/WAL is
            # no issue
            for suffix in ("", "-wal", "-shm"):
                try:
                    shutil.copy2(src + suffix, os.path.join(tmp, main + suffix))
                except OSError:
                    pass
            path = os.path.join(tmp, main)
            try:
                con = sqlite3.connect(
                    "file:%s?mode=ro" % path.replace("\\", "/"), uri=True)
            except sqlite3.Error:
                continue
            try:
                cur = con.cursor()
                try:
                    stores = [r[0] for r in cur.execute(
                        "SELECT name FROM object_store")]
                except sqlite3.Error:
                    continue
                if not any(s in IDB_STORES for s in stores):
                    continue
                try:
                    rows = list(cur.execute(
                        "SELECT key, data FROM object_data"))
                except sqlite3.Error:
                    rows = []
            finally:
                con.close()
        for raw_key, data in rows:
            key = _decode_idb_key(raw_key)
            if key is None:
                continue
            yield key, data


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


def _ff_origins(profile):
    default = os.path.join(profile, "storage", "default")
    try:
        return [e.path for e in os.scandir(default)
                if e.is_dir(follow_symlinks=False)
                and e.name.startswith("moz-extension+++")]
    except OSError:
        return []


def _looks_like_lp_key(key):
    if key == "lastLoggedInUsername":
        return True
    return any(rx.search(key) for rx, _k in _KEY_RES)


def _rot_decode(text):
    """Reverse Firefox's IndexedDB file-name obfuscation (letters rot13,
    digits rot5)."""
    out = []
    for ch in text:
        o = ord(ch)
        if "a" <= ch <= "z":
            out.append(chr((o - 97 + 13) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((o - 65 + 13) % 26 + 65))
        elif "0" <= ch <= "9":
            out.append(chr((o - 48 + 5) % 10 + 48))
        else:
            out.append(ch)
    return "".join(out)


def _ff_state_db_names(idb_dir):
    """Best-effort account markers from Firefox's obfuscated IndexedDB
    file names: '<id>-<obfuscated name>.sqlite' decodes to
    '<sha256(email)>-state' for the persisted vault state database."""
    try:
        names = os.listdir(idb_dir)
    except OSError:
        return
    for name in names:
        if not name.endswith(".sqlite"):
            continue
        base = name[:-len(".sqlite")]
        if "-" in base:
            base = base.split("-", 1)[1]
        m = re.fullmatch(r"([0-9a-f]{64})-state", _rot_decode(base))
        if m:
            yield m.group(1)


def _scan_idb_rows(idb_dir, where, path, ctx):
    """Rows of every Firefox IndexedDB database in one idb directory:
    LastPass records for the 6800 path plus redux-fallback state rows
    (mode 90062) and account markers."""
    for h in _ff_state_db_names(idb_dir):
        _redux_dir(ctx, path, where)["hashes"].add(h)
    for key, data in _read_idb_dir(idb_dir):
        if _looks_like_lp_key(key) and isinstance(data, (bytes, bytearray)):
            _handle_decoded_kv(key, bytes(data), where, path, ctx)
        if not isinstance(data, (bytes, bytearray)):
            continue
        m = _STATE_DB_RE.search(key)
        if m:  # localforage fallback key '<sha256(email)>-state'
            d = _redux_dir(ctx, path, where)
            d["hashes"].add(m.group(1))
            d["blobs"].extend(hunt_vault_cache_blobs(bytes(data),
                                                     bound=m.group(1)))
        elif _looks_like_state_row(data):
            d = _redux_dir(ctx, path, where)
            d["blobs"].extend(hunt_vault_cache_blobs(bytes(data)))


def scan_storage_js(path, where, ctx):
    """Firefox chrome.storage.local: plain JSON in storage.js. Holds the
    persisted session (live-key notice) and possibly legacy records."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return
    ctx["emails"] |= _emails_in(raw)
    obj = _json_layers(raw)
    if not isinstance(obj, dict):
        return
    if obj.get("persistedSession"):
        ctx["notices"].append(where)
    for key, value in obj.items():
        if not isinstance(key, str):
            continue
        if any(rx.search(key) for rx, _k in _KEY_RES):
            vraw = value.encode("utf-8", "replace") \
                if isinstance(value, str) else json.dumps(value).encode()
            _handle_decoded_kv(key, vraw, where, path, ctx)


def scan_firefox_profile(profile, ctx):
    """Scan one Firefox profile for LastPass records across all
    moz-extension+++ origins, plus the extension's storage.js."""
    where = "Firefox extension (%s)" % os.path.basename(profile)
    for origin in _ff_origins(profile):
        _scan_idb_rows(os.path.join(origin, "idb"), where, profile, ctx)
    storage_js = os.path.join(profile, "browser-extension-data",
                              FF_GUID, "storage.js")
    if os.path.isfile(storage_js):
        scan_storage_js(storage_js, where, ctx)


def find_firefox_targets():
    """-> [{'kind': 'firefox', 'path', 'where'}] Firefox profiles that
    hold LastPass extension records."""
    out = []
    for profile in firefox_profile_dirs():
        has = os.path.isfile(os.path.join(
            profile, "browser-extension-data", FF_GUID, "storage.js"))
        if not has:
            for origin in _ff_origins(profile):
                idb = os.path.join(origin, "idb")
                if any(_looks_like_lp_key(k)
                       for k, _d in _read_idb_dir(idb)):
                    has = True
                    break
        if has:
            out.append({"kind": "firefox", "path": profile,
                        "where": "Firefox extension, profile %s"
                                 % os.path.basename(profile)})
    return out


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


def find_stores():
    """-> [{'kind', 'path', 'where', 'shared'}] LastPass storage on this
    machine: the extension IndexedDB LevelDB, Local Extension Settings,
    and the profile's shared Local Storage leveldb (legacy records)."""
    found = []
    seen = set()
    profiles = set()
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
                        if entry.name == IDB_DIRNAME and base == IDB_PARENT:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                profile = os.path.dirname(path)
                                profiles.add(profile)
                                found.append({
                                    "kind": "leveldb", "path": entry.path,
                                    "shared": False,
                                    "where": "%s extension, profile %s, "
                                             "IndexedDB" % (
                                                 browser_label_for(
                                                     entry.path),
                                                 os.path.basename(profile))})
                            continue
                        if entry.name == LASTPASS_EXTENSION_ID \
                                and base == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                profile = os.path.dirname(os.path.dirname(path))
                                profiles.add(profile)
                                found.append({
                                    "kind": "leveldb", "path": entry.path,
                                    "shared": False,
                                    "where": "%s extension, profile %s, "
                                             "extension settings" % (
                                                 browser_label_for(
                                                     entry.path),
                                                 os.path.basename(profile))})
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
    for profile in sorted(profiles):
        ls = os.path.join(profile, LS_PARENT, LS_DIRNAME)
        if os.path.isdir(ls) and ls not in seen:
            seen.add(ls)
            found.append({
                "kind": "leveldb", "path": ls, "shared": True,
                "where": "%s, profile %s, local storage (legacy records)"
                         % (browser_label_for(ls), os.path.basename(profile))})
    return sorted(found, key=lambda s: s["path"])


def find_all_targets():
    """Chromium + Firefox storage present on this machine."""
    return find_stores() + find_firefox_targets()


def scan_target(target, ctx):
    kind = target["kind"]
    if kind == "leveldb":
        scan_leveldb(target["path"], target["where"], ctx,
                     shared=target.get("shared", False))
    elif kind == "firefox":
        scan_firefox_profile(target["path"], ctx)
    elif kind == "firefox-idb":
        _scan_idb_rows(target["path"], target["where"], target["path"],
                       ctx)
    elif kind == "storagejs":
        scan_storage_js(target["path"], target["where"], ctx)


def process_targets(targets):
    """Scan every target into one context and finalize the rows."""
    ctx = _new_ctx()
    for t in targets:
        scan_target(t, ctx)
    return finalize(ctx)


def targets_from_path(path):
    """--dir / Manual: accept a LevelDB folder, a Firefox idb folder or
    .sqlite file, a storage.js file, a Firefox profile, or a folder
    containing any of those."""
    if os.path.isfile(path):
        low = path.lower()
        if low.endswith(".sqlite"):
            return [{"kind": "firefox-idb", "path": os.path.dirname(path),
                     "where": "Firefox extension"}]
        if os.path.basename(low) == "storage.js":
            return [{"kind": "storagejs", "path": path,
                     "where": "Firefox extension storage.js"}]
        return None
    if not os.path.isdir(path):
        return None
    names = set()
    try:
        names = {e.name for e in os.scandir(path)}
    except OSError:
        return None
    if any(n.lower().endswith((".log", ".ldb", ".sst")) for n in names):
        shared = os.path.basename(path).lower() == LS_DIRNAME \
            and os.path.basename(os.path.dirname(path)) == LS_PARENT
        return [{"kind": "leveldb", "path": path, "shared": shared,
                 "where": "extension storage"}]
    if any(n.endswith(".sqlite") for n in names):  # an idb directory
        return [{"kind": "firefox-idb", "path": path,
                 "where": "Firefox extension"}]
    if "storage.js" in names:
        return [{"kind": "storagejs",
                 "path": os.path.join(path, "storage.js"),
                 "where": "Firefox extension storage.js"}]
    if os.path.isdir(os.path.join(path, "storage", "default")):
        return [{"kind": "firefox", "path": path,
                 "where": "Firefox extension"}]
    return None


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
            title="Select the LastPass extension storage folder")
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

# Producer vectors (_research/lastpass/producer/vectors.json). Passwords
# are not needed by the extractor; the asserted lines are the vectors'
# expected hex(ct16):iterations:email:hex(iv) outputs.
V1_EMAIL = "jane.doe@example.com"
V1_ITER = 600000
V1_BLOB = "!G/0NLhXFyUG0vC8C7KPpEg==|QhTKxTw7ddqnFwbUwClg0UK/Cz2k9mTvXqxiXIm/9LE="
V1_LINE = "4214cac53c3b75daa71706d4c02960d1:600000:" \
          "jane.doe@example.com:1bfd0d2e15c5c941b4bc2f02eca3e912"

V2_EMAIL = "bob@mail.io"
V2_ITER = 100100
V2_BLOB = "!788xs0ClP9UVbvG4TRRJTQ==|d6gIx4ACmdpMombsondWZA=="
V2_LINE = "77a808c7800299da4ca266eca2775664:100100:" \
          "bob@mail.io:efcf31b340a53fd5156ef1b84d14494d"

V3_EMAIL = "exactly16@mail.io"
V3_ITER = 5000
V3_BLOB = "!6d+2z8LhqZALC1s7m18sLQ==|Hl7g2aev/4IEdiEKNd+u8DjgLoRVM61rBH2EDX3JcEk="
V3_LINE = "1e5ee0d9a7afff820476210a35dfaef0:5000:" \
          "exactly16@mail.io:e9dfb6cfc2e1a9900b0b5b3b9b5f2c2d"

V4_EMAIL = "old.user@example.org"
V4_ITER = 100100
V4_ECB = '4\xa1\x14\x9d\x88\xe1\xadpmF\xa8\x88D\x10\t\x8bYf\x1b[\x95' \
         '\xee\xdeDJ\xdeO+\xcf\xfd\x99\xa5'.encode("latin-1")
V4_LINE = "34a1149d88e1ad706d46a8884410098b:100100:" \
          "old.user@example.org:00000000000000000000000000000000"

V5_EMAIL = "ancient@example.net"
V5_ITER = 1
V5_ECB = '\x9fB\x94\x06\xc4k\xd3r\x1a\xbd\xfe\x11\xf6\xe5%\x7f\xe3\xa2 ' \
         '\xf6\x97\xdbxb\x97\x13\xe7\x95\xde\xea\xae\\'.encode("latin-1")

V6_EMAIL = "mfa.user@example.com"
V6_ITER = 600000
V6_BLOB = "$!T3t3CO1WhgdcKAct7Kmm8A==|064cPMSB+7OR+rOSr3QN+yldq52Z7myCPx" \
          "h5szwAwxF3FxKgaUhejGiaZETTjxpbjj0V1rqtpAIlZ2sN3nSJfX4sQVT9lVUR" \
          "q49RDDQeS2M="

# --- redux fallback (mode 90062) fixtures. R1_CT is AES-256-CBC of the
# JSON state plaintext R1_PT (valid PKCS7) under the vault key
# PBKDF2-HMAC-SHA256(R1_PASS, salt=R1_EMAIL, R1_ITER) with R1_IV —
# built and cross-checked with pycryptodome, embedded so the format
# self-test also runs on machines without it.
R1_EMAIL = "redux.user@example.com"
R1_PASS = b"correct horse battery"
R1_ITER = 100100
R1_IV = bytes.fromhex("00112233445566778899aabbccddeeff")
R1_PT = b'{"user":{"username":"redux.user@example.com",' \
        b'"iterations":100100},"passwords":[]}'
R1_CT = bytes.fromhex(
    "76d694683e911a241bd8bf9ea8f3e31bbe339872380cb5c88387d041f8e62aff"
    "9c5d9a016483af121f202e4b0f4837058b206a6c20eaaee0e0b71290f67868be"
    "39cc1de3e0f7b3bc91150cc657126a6f23426c1bcee2801abadf7a93ed5cd5fb")
R1_LINE = "$lastpass-redux$redux.user@example.com*100100*" \
          "00112233445566778899aabbccddeeff*" \
          "23426c1bcee2801abadf7a93ed5cd5fb*" \
          "39cc1de3e0f7b3bc91150cc657126a6f*" \
          "76d694683e911a241bd8bf9ea8f3e31b"
R1_BLOB = "!" + base64.b64encode(R1_IV).decode() + "|" \
          + base64.b64encode(R1_CT).decode()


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


def _sha(email):
    return hashlib.sha256(email.encode("utf-8")).hexdigest()


def _v8_str(s):
    b = s.encode("utf-8")
    return b"\x22" + _varint_bytes(len(b)) + b


def _v8_val(v):
    if v is None:
        return b"0"  # kNull
    if isinstance(v, int):
        return b"I" + _varint_bytes(v << 1)  # kInt32, zigzag varint
    return _v8_str(v)


def _v8_obj(d):
    """Minimal V8 value-serializer (version 15) for a flat object — the
    shape localforage records have inside Chromium IndexedDB."""
    out = b"\xff\x0f" + b"o"
    for k, v in d.items():
        out += _v8_str(k) + _v8_val(v)
    return out + b"{" + _varint_bytes(len(d))


FF_IDB_HEADER = bytes.fromhex(
    "f021040300010104f1ff0106540800ff"
    "ff050000800400ffff7661756c740000"
    "00b9100910f4c710")


def _write_idb_db(path, store_name, records):
    """Synthetic Firefox IndexedDB sqlite holding the given
    {key_name: json_value} records in one object store."""
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE object_store "
                    "(id INTEGER PRIMARY KEY, name TEXT)")
        con.execute("CREATE TABLE object_data (key BLOB PRIMARY KEY, "
                    "data BLOB)")
        con.execute("INSERT INTO object_store (name) VALUES (?)",
                    (store_name,))
        for name, value in records.items():
            key = b"0" + bytes(b + 1 for b in name.encode())
            blob = FF_IDB_HEADER + json.dumps(value).encode() \
                + b"\x00" * 8 + b"\x13\x00\xff\xff"
            con.execute("INSERT INTO object_data (key, data) "
                        "VALUES (?, ?)", (key, blob))
        con.commit()
    finally:
        con.close()


def _accts_text(iterations, payload, type_field=None):
    """Legacy accts value: 'iterations=N;[type=...\n]data=' + chunks."""
    chunks = b"ENCU" + len(payload).to_bytes(4, "big") + payload
    head = "iterations=%d;" % iterations
    if type_field:
        head += "type=%s\n" % type_field
    return head + "data=" + chunks.decode("latin-1")


def _pkcs7_ok(block):
    pad = block[-1]
    return 1 <= pad <= 16 and block[-pad:] == bytes([pad]) * pad


def _self_test_redux():
    """Redux fallback (mode 90062): fixture crypto (pycryptodome, for
    fixture building/witness checks only — the extractor itself stays
    stdlib), blob hunting, and end-to-end through synthetic LevelDB."""
    try:
        from Crypto.Cipher import AES
    except ImportError:
        AES = None

    # --- line assembly is byte-exact and has the 90062 shape
    assert format_redux(R1_EMAIL, R1_ITER, R1_IV, R1_CT) == R1_LINE
    assert re.match(
        r"^\$lastpass-redux\$[^*]+\*\d+\*[0-9a-f]{32}(\*[0-9a-f]{32}){3}$",
        R1_LINE)

    if AES is not None:
        # the embedded fixture really is AES-256-CBC(R1_PT) under the
        # PBKDF2 key with valid PKCS7 (guards against fixture drift)
        key = hashlib.pbkdf2_hmac("sha256", R1_PASS, R1_EMAIL.encode(),
                                  R1_ITER, 32)
        pad = 16 - (len(R1_PT) % 16)
        ct = AES.new(key, AES.MODE_CBC, R1_IV).encrypt(
            R1_PT + bytes([pad]) * pad)
        assert ct == R1_CT

        # --- witnesses: the right password passes both, a wrong
        # password fails both (the module's two checks, run locally)
        def _witnesses_ok(k):
            dec_last = AES.new(k, AES.MODE_ECB).decrypt(R1_CT[-16:])
            tail = bytes(a ^ b for a, b in zip(dec_last, R1_CT[-32:-16]))
            dec_first = AES.new(k, AES.MODE_ECB).decrypt(R1_CT[:16])
            head = bytes(a ^ b for a, b in zip(dec_first, R1_IV))
            return _pkcs7_ok(tail) and bool(re.match(rb'\{"[a-z]', head))
        assert _witnesses_ok(key)
        wrong = hashlib.pbkdf2_hmac("sha256", b"wrong password",
                                    R1_EMAIL.encode(), R1_ITER, 32)
        assert not _witnesses_ok(wrong)
    else:
        print("note: pycryptodome not available - redux crypto checks "
              "skipped (format and end-to-end checks still run)")

    # --- blob hunting over the serializations a state row can have
    for raw in (_v8_obj({"slice": "user", "data": R1_BLOB}),
                json.dumps({"slice": "user", "data": R1_BLOB}).encode(),
                b"junk " + R1_BLOB.encode() + b" junk"):
        blobs = hunt_vault_cache_blobs(raw)
        assert len(blobs) == 1 and blobs[0]["ct"] == R1_CT \
            and blobs[0]["iv"] == R1_IV and not blobs[0]["mfa"], raw
    # a one-block ciphertext (the _offline email blob) is not redux
    # material — the witnesses need the last TWO blocks
    assert hunt_vault_cache_blobs(V2_BLOB.encode()) == []
    assert hunt_vault_cache_blobs(b"\x00\xff garbage !!!!") == []
    assert not _looks_like_state_row(b'{"slice": "encrypted junk"}')
    assert _looks_like_state_row(_v8_obj({"slice": "user",
                                          "data": R1_BLOB}))
    assert not _looks_like_state_row(json.dumps(
        {"user": "x", "encryptedVaultKey": "!aaaa|bbbb"}).encode())

    # --- end-to-end: a synthetic Chromium IndexedDB holding ONLY a
    # persisted vault state cache (state-database name in the metadata
    # + one {slice, data} row; no _offline record) -> one 90062 line
    sha = _sha(R1_EMAIL)
    marker_key = (b"\x00\xc9chrome-extension://"
                  + LASTPASS_EXTENSION_ID.encode()
                  + b"\x00" + (sha + "-state").encode())
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (marker_key, b"\x02"),
            (b"\x03\x01\x01\x18row1",
             _v8_obj({"slice": "user", "data": R1_BLOB})),
            ((sha + "_iter").encode(), b"\xff\x0f" + _v8_val(R1_ITER)),
            (b"lastLoggedInUsername", b"\xff\x0f" + _v8_str(R1_EMAIL)),
        ])
        res = process_targets([{"kind": "leveldb", "path": db,
                                "where": "test idb"}])
    assert [r[2] for r in res["rows"]] == [R1_LINE], res
    assert res["rows"][0][3] == MODE_LASTPASS_REDUX

    # --- precedence: an account with a working _offline record gets the
    # 6800 line; the redux branch stays silent for it
    sha1 = _sha(V1_EMAIL)
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"\x00\xc9x" + (sha1 + "-state").encode(), b"\x02"),
            (b"\x03\x01\x01\x18row1",
             _v8_obj({"slice": "user", "data": R1_BLOB})),
            ((sha1 + "_offline").encode(),
             _v8_obj({"iterations": V1_ITER, "offlineProvider": None,
                      "encryptedUsername": V1_BLOB})),
            ((sha1 + "_iter").encode(), b"\xff\x0f" + _v8_val(V1_ITER)),
            (b"lastLoggedInUsername", b"\xff\x0f" + _v8_str(V1_EMAIL)),
        ])
        res = process_targets([{"kind": "leveldb", "path": db,
                                "where": "test idb"}])
    assert [r[2] for r in res["rows"]] == [V1_LINE], res

    # --- "$"-wrapped (MFA) state rows -> no line, clear note
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (b"\x00\xc9x" + (sha + "-state").encode(), b"\x02"),
            (b"\x03\x01\x01\x18row1",
             _v8_obj({"slice": "user", "data": "$" + R1_BLOB})),
            ((sha + "_iter").encode(), b"\xff\x0f" + _v8_val(R1_ITER)),
            (b"lastLoggedInUsername", b"\xff\x0f" + _v8_str(R1_EMAIL)),
        ])
        res = process_targets([{"kind": "leveldb", "path": db,
                                "where": "test idb"}])
    assert res["rows"] == [], res
    assert any("MFA" in n for n in res["notes"]), res


def self_test():
    # --- line assembly matches the producer vectors byte-exactly
    for blob, email, iterations, line in (
            (V1_BLOB, V1_EMAIL, V1_ITER, V1_LINE),
            (V2_BLOB, V2_EMAIL, V2_ITER, V2_LINE),
            (V3_BLOB, V3_EMAIL, V3_ITER, V3_LINE)):
        m = _OFFLINE_BLOB_RE.match(blob.encode())
        iv = base64.b64decode(m.group(2))
        ct = base64.b64decode(m.group(3))
        assert format_6800(email, iterations, ct[:16], iv) == line
    assert format_6800(V4_EMAIL, V4_ITER, V4_ECB[:16], ZERO_IV) == V4_LINE
    # hashcat's own ST_HASH shape: hex32 : int : email : hex32
    assert re.match(r"^[0-9a-f]{32}:\d+:[^:]+:[0-9a-f]{32}$", V1_LINE)

    # --- record parsers over every serialization shape
    for raw in (V1_BLOB.encode(),
                json.dumps({"iterations": V1_ITER, "offlineProvider": None,
                            "encryptedUsername": V1_BLOB}).encode(),
                _v8_obj({"iterations": V1_ITER, "offlineProvider": None,
                         "encryptedUsername": V1_BLOB})):
        acc = parse_offline_value(raw, "t", "t")
        assert acc and not acc["mfa"] and acc["ct"][:4].hex() == "4214cac5", acc
        assert acc["iv"].hex() == "1bfd0d2e15c5c941b4bc2f02eca3e912"
    acc = parse_offline_value(json.dumps(
        {"iterations": V1_ITER, "offlineProvider": None,
         "encryptedUsername": V1_BLOB}).encode(), "t", "t")
    assert acc["iterations"] == V1_ITER
    acc = parse_offline_value(_v8_obj(
        {"iterations": V1_ITER, "offlineProvider": None,
         "encryptedUsername": V1_BLOB}), "t", "t")
    assert acc["iterations"] == V1_ITER, acc

    # --- accts parser: ECB and CBC forms
    acc = parse_accts_value(_accts_text(V4_ITER, V4_ECB).encode("latin-1"),
                            "t", "t")
    assert acc and acc["iv"] == ZERO_IV and acc["ct"] == V4_ECB, acc
    assert acc["iterations"] == V4_ITER and not acc["mfa"]
    cbc_payload = V1_BLOB.encode()
    acc = parse_accts_value(
        _accts_text(V1_ITER, cbc_payload).encode("latin-1"), "t", "t")
    assert acc and acc["iv"].hex() == "1bfd0d2e15c5c941b4bc2f02eca3e912", acc
    acc = parse_accts_value(
        _accts_text(V4_ITER, V4_ECB, "yubikeyoffline").encode("latin-1"),
        "t", "t")
    assert acc and acc["mfa"]

    # --- junk inputs: no crash, no account
    assert parse_offline_value(b"\x00\xff garbage", "t", "t") is None
    assert parse_offline_value(b"!" + b"A" * 24 + b"|short", "t", "t") is None
    assert parse_accts_value(b"iterations=abc;data=nothing", "t", "t") is None

    # --- V1 end-to-end: synthetic Chromium IndexedDB LevelDB
    # (V8-serialized localforage record, UTF-16-BE-encoded key for
    # lastLoggedInUsername to exercise key normalization)
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            ((_sha(V1_EMAIL) + "_offline").encode(),
             _v8_obj({"iterations": V1_ITER, "offlineProvider": None,
                      "encryptedUsername": V1_BLOB})),
            ("lastLoggedInUsername".encode("utf-16-be"),
             b"\xff\x0f" + _v8_str(V1_EMAIL)),
            (b"state", b"\xff\x0f" + _v8_str("junk")),
        ])
        res = process_targets([{"kind": "leveldb", "path": db,
                                "where": "test idb"}])
    assert [r[2] for r in res["rows"]] == [V1_LINE], res
    assert res["rows"][0][3] == MODE_LASTPASS

    # --- V2 end-to-end: synthetic Firefox profile (localforage sqlite),
    # plus a "state" database that must be ignored
    with tempfile.TemporaryDirectory() as td:
        profile = os.path.join(td, "profile.default")
        idb = os.path.join(profile, "storage", "default",
                           "moz-extension+++fake-uuid^userContextId=1",
                           "idb")
        os.makedirs(idb)
        _write_idb_db(os.path.join(idb, "1234567-localforage.sqlite"),
                      "keyvaluepairs", {
                          _sha(V2_EMAIL) + "_offline": {
                              "iterations": V2_ITER, "offlineProvider": None,
                              "encryptedUsername": V2_BLOB},
                          "lastLoggedInUsername": V2_EMAIL})
        _write_idb_db(os.path.join(idb, "9999999-state.sqlite"),
                      "state", {"slice": "encrypted junk"})
        res = process_targets([{"kind": "firefox", "path": profile,
                                "where": "test firefox"}])
    assert [r[2] for r in res["rows"]] == [V2_LINE], res

    # --- V3 end-to-end: JSON-shaped localforage fallback value + email
    # recovered from chrome.storage.local persistedSession (which must
    # ALSO raise the live-session notice — and never reach the hash file)
    fake_key = base64.b64encode(b"k" * 32).decode()
    with tempfile.TemporaryDirectory() as td:
        idb_db = os.path.join(td, "idb")
        les_db = os.path.join(td, "les")
        os.mkdir(idb_db)
        os.mkdir(les_db)
        _write_log(os.path.join(idb_db, "000003.log"), [
            ((_sha(V3_EMAIL) + "_offline").encode(),
             json.dumps({"iterations": V3_ITER, "offlineProvider": None,
                         "encryptedUsername": V3_BLOB}).encode()),
        ])
        _write_log(os.path.join(les_db, "000005.log"), [
            (b"persistedSession",
             b"\x01" + json.dumps({
                 "user": json.dumps({"username": V3_EMAIL, "key": fake_key}),
                 "encryptedVaultKey": "!aaaa|bbbb"}).encode()),
        ])
        res = process_targets([
            {"kind": "leveldb", "path": idb_db, "where": "test idb"},
            {"kind": "leveldb", "path": les_db, "where": "test les"}])
    assert [r[2] for r in res["rows"]] == [V3_LINE], res
    assert res["notices"], res  # live-session notice fired
    assert all(fake_key not in r[2] for r in res["rows"])

    # --- V4 end-to-end: legacy accts (ECB) in the shared Local Storage
    # leveldb, email bound from the extension IndexedDB (cross-store)
    with tempfile.TemporaryDirectory() as td:
        ls_db = os.path.join(td, "Local Storage", "leveldb")
        idb_db = os.path.join(td, "idb")
        os.makedirs(ls_db)
        os.mkdir(idb_db)
        ls_key = ("_chrome-extension://%s\x00\x01LastPassData#%s_accts"
                  % (LASTPASS_EXTENSION_ID, _sha(V4_EMAIL)))
        _write_log(os.path.join(ls_db, "000003.log"), [
            (ls_key.encode("latin-1"),
             b"\x00" + _accts_text(V4_ITER, V4_ECB).encode("utf-16-le")),
            (b"_https://example.com\x00\x01persistedSession",
             b"\x01" + json.dumps({"unrelated": True}).encode()),
        ])
        _write_log(os.path.join(idb_db, "000003.log"), [
            (b"lastLoggedInUsername", b"\xff\x0f" + _v8_str(V4_EMAIL)),
        ])
        res = process_targets([
            {"kind": "leveldb", "path": ls_db, "shared": True,
             "where": "test local storage"},
            {"kind": "leveldb", "path": idb_db, "where": "test idb"}])
    assert [r[2] for r in res["rows"]] == [V4_LINE], res
    # the unrelated origin's persistedSession must NOT raise a notice
    assert not res["notices"], res

    # --- V5: iterations=1 legacy account -> NO line, clear note
    with tempfile.TemporaryDirectory() as td:
        ls_db = os.path.join(td, "ls")
        os.mkdir(ls_db)
        ls_key = ("_chrome-extension://%s\x00\x01LastPassData#%s_accts"
                  % (LASTPASS_EXTENSION_ID, _sha(V5_EMAIL)))
        _write_log(os.path.join(ls_db, "000003.log"), [
            (ls_key.encode("latin-1"),
             b"\x01" + _accts_text(V5_ITER, V5_ECB).encode("latin-1")),
            (b"lastLoggedInUsername", b"\x01" + json.dumps(V5_EMAIL).encode()),
        ])
        res = process_targets([{"kind": "leveldb", "path": ls_db,
                                "where": "test local storage"}])
    assert res["rows"] == [], res
    assert any("iterations=1" in n and "6800" in n for n in res["notes"]), res

    # --- V6: "$"-wrapped MFA record -> NO line, clear note
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            ((_sha(V6_EMAIL) + "_offline").encode(),
             _v8_obj({"iterations": V6_ITER, "offlineProvider": "YUBIKEY",
                      "encryptedUsername": V6_BLOB})),
            (b"lastLoggedInUsername", b"\xff\x0f" + _v8_str(V6_EMAIL)),
        ])
        res = process_targets([{"kind": "leveldb", "path": db,
                                "where": "test idb"}])
    assert res["rows"] == [], res
    assert any("MFA" in n for n in res["notes"]), res

    # --- email binding: exact case and lowercased both resolve
    assert _bind_email(_sha("Mixed.Case@Example.com"),
                       {"Mixed.Case@Example.com"}) == "Mixed.Case@Example.com"
    assert _bind_email(_sha(V1_EMAIL), {"JANE.DOE@EXAMPLE.COM"}) == V1_EMAIL
    assert _bind_email(_sha(V1_EMAIL), {"someone@else.io"}) is None

    # --- unbound account -> note, no line
    ctx = _new_ctx()
    ctx["accounts"].append({"src": "offline login record",
                            "hash": _sha("ghost@example.com"),
                            "iterations": 5000, "mfa": False,
                            "ct": b"\x11" * 16, "iv": b"\x22" * 16,
                            "where": "t", "path": "t"})
    res = finalize(ctx)
    assert res["rows"] == [] and any("email" in n for n in res["notes"])

    # --- empty directory -> no rows, no crash
    with tempfile.TemporaryDirectory() as td:
        res = process_targets([{"kind": "leveldb", "path": td,
                                "where": "empty"}])
    assert res["rows"] == []

    # --- redux fallback (mode 90062)
    _self_test_redux()

    print("self-test OK")


# ---------------------------------------------------------------- main

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract hashcat lines (stock mode 6800; custom "
                    "mode 90062 redux fallback) from LastPass browser "
                    "extension storage. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific extension storage folder / "
                             "Firefox profile instead of the interactive "
                             "menu")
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
            print("error: no LastPass storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_all_targets()
        if not targets:
            print("No LastPass installations detected on this machine.")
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
                print("error: no LastPass storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_all_targets()
            if not targets:
                print("No LastPass installations detected on this machine.")
                print("If LastPass lives in a portable or unusual browser, "
                      "run again and choose Manual — or contact us.")
                return 1
            options = [("All storage found", None)] + \
                      [("%s (%s)" % (s["where"], s["path"]), None)
                       for s in targets]
            choice = arrow_select("Select storage:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    print()
    ctx = _new_ctx()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            scan_target(t, ctx)
    result = finalize(ctx)

    if sys.stdout.isatty():
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in result["notes"]:
        print("note: %s" % n, file=sys.stderr)

    if result["notices"]:
        box = ["IMPORTANT — LIVE SESSION DATA FOUND", ""]
        for where in result["notices"]:
            box.append("[Session] %s" % where)
        box += ["",
                "A LastPass session is (or was recently) active on this "
                "machine and a copy of the vault key may still be "
                "recoverable from the browser storage listed above.",
                "That would unlock the vault WITHOUT cracking the master "
                "password. The key material is never written to the hash "
                "file. Contact us before starting a cracking job — this "
                "is the fast path."]
        print_box(box)
        for where in result["notices"]:
            print("note: live LastPass session data found at %s — the "
                  "vault may be recoverable without cracking; contact us"
                  % where, file=sys.stderr)

    if not result["rows"]:
        print("\nNo crackable hash could be extracted from the scanned "
              "storage.")
        print("If the vault is password-protected and extraction still "
              "fails, contact us — we will guide you through a manual "
              "extraction.")
        return 1

    lines = []
    box = ["Successfully extracted!", ""]
    seen = set()
    for path, where, h, mode in result["rows"]:
        if h in seen:
            continue
        seen.add(h)
        box.append("[Directory] %s" % path)
        box.append("[Account] %s" % where)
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
