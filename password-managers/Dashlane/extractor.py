#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dashlane extractor — legacy local files (stock mode 34900) and modern
Dashlane 6+ / web-extension records (custom modes 90063 and 90064).

LEGACY (Dashlane 4-era desktop apps): the .aes record databases and .dash
secure archives under
  Windows:  %APPDATA%\\Dashlane\\profiles\\
  macOS:    ~/Library/Application Support/Dashlane/profiles/
File handling mirrors john's dashlane2john.py exactly (first 256 bytes;
salt 0..32, optional "KWC3" marker at 32..36):
  $dashlane$<version>*<salt hex64>*<payload byte length>*<payload hex>

MODERN (Dashlane 6+, web extension, macOS app, dashlane-cli): every client
that supports master-password accounts keeps a local offline verifier — the
encrypted per-device LocalKey, sealed with a key derived from the master
password (Argon2d, or PBKDF2-HMAC-SHA256 on older "flexible" accounts),
with an HMAC-SHA256 witness over the ciphertext:
  blob = "$1$argon2d$<saltLen>$<t>$<m KiB>$<p>$aes256$cbchmac$<ivLen>$"
         or "$1$pbkdf2$<saltLen>$<iters>$sha256$aes256$cbchmac$<ivLen>$"
         || salt || iv || tag(32) || ct
Emitted lines:
  90063  $dashlane6$*argon2d*<t>*<m>*<p>*<salt hex>*<iv hex>*<hmac hex>*<ct hex>
  90064  $dashlane6$*pbkdf2-sha256*<iters>*0*0*<salt hex>*<iv hex>*<hmac hex>*<ct hex>
The KDF parameters are parsed from the blob's marker, never hardcoded.
The ciphertext is a random per-device key, not vault content.

Modern storage probed (offline, read-only, copy-first):
  (a) Chromium/Edge/Brave extension storage, key "<email>.localKey.v1"
      (base64 blob): BOTH the shared "Local Storage/leveldb" (extension
      origin localStorage) and "Local Extension Settings/<id>"
      (chrome.storage.local); Firefox profiles (IndexedDB chrome.storage
      plus the DOM localStorage "ls" store, best effort).
  (b) macOS app: ~/Library/Group Containers/
      group.dashlane.sharedContainer/FiberSessions/<hex-email>/localKey
      (raw binary blob).
  (c) dashlane-cli: <user data>/dashlane-cli/userdata.db, table "device",
      column "localKeyEncrypted" (base64 blob).

Skipped honestly (a note is printed, never a useless line): OTP2 accounts
(TOTP at every login — part of the key is held by the server), SSO /
passwordless / security-key accounts (no human master password), and
legacy KWC3-marker records found inside modern storage.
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

MODE_DASHLANE = 34900          # legacy .aes/.dash (stock hashcat)
MODE_DL6_ARGON2D = 90063       # modern flexible-Argon2d localKey
MODE_DL6_PBKDF2 = 90064        # modern flexible-PBKDF2-SHA256 localKey
OUTPUT_NAME = "dashlane-hash.txt"

BLOB_LEN = 256          # dashlane2john keeps the first 256 bytes
MIN_PAYLOAD = 16        # module data field: 32..1024 hex chars
MAX_FILES = 64          # safety cap on scanned candidate files
SKIP_DIRS = {"cache", "caches", "temp", "tmp", "logs", "log"}

# --- modern-store discovery -------------------------------------------------

DASHLANE_EXTENSION_ID = "fdjamakpfbbddfjaooikfcpapjohcfmg"  # Chrome Web Store
LS_LEVELDB_NAME = "leveldb"
LS_PARENT_NAME = "Local Storage"
LES_NAME = "Local Extension Settings"
FIBER_CONTAINER = os.path.join("Group Containers",
                               "group.dashlane.sharedContainer",
                               "FiberSessions")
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


# ------------------------------------------------------------------ hashing

def format_dashlane(version, salt, payload):
    """$dashlane$<version>*<salt hex>*<payload len>*<payload hex>."""
    return "$dashlane$%d*%s*%d*%s" % (version, salt.hex(), len(payload),
                                      payload.hex())


def format_dashlane6_argon2d(t, m_kib, p, salt, iv, tag, ct):
    """90063: $dashlane6$*argon2d*<t>*<m KiB>*<p>*<salt>*<iv>*<hmac>*<ct>."""
    return "$dashlane6$*argon2d*%d*%d*%d*%s*%s*%s*%s" % (
        t, m_kib, p, salt.hex(), iv.hex(), tag.hex(), ct.hex())


def format_dashlane6_pbkdf2(iters, salt, iv, tag, ct):
    """90064: $dashlane6$*pbkdf2-sha256*<iters>*0*0*<salt>*<iv>*<hmac>*<ct>."""
    return "$dashlane6$*pbkdf2-sha256*%d*0*0*%s*%s*%s*%s" % (
        iters, salt.hex(), iv.hex(), tag.hex(), ct.hex())


def _verifier_key(hash_line, mode):
    """One offline verifier per (mode, KDF params, salt) cracks the whole
    account: every client of the SAME account seals its localKey under the
    same derivation salt (the per-account CryptoFixedSalt), so a second
    record from another device adds nothing — and hashcat refuses a run
    whose hashes share a salt. Key = mode + the line through the salt field."""
    return (mode, "*".join(hash_line.split("*")[:6]))


# ---------------------------------------------------------------- extraction
# --- modern localKey blob parsing ------------------------------------------

# Marker grammar (travels inside the blob — parse it, never hardcode):
#   $1$argon2d$<saltLen>$<t>$<m KiB>$<p>$<cipher>$<mode>$<ivLen>$
#   $1$pbkdf2$<saltLen>$<iters>$<hash>$<cipher>$<mode>$<ivLen>$
_MARKER_ARGON2D_RE = re.compile(
    rb"^\$1\$argon2d\$(\d+)\$(\d+)\$(\d+)\$(\d+)\$"
    rb"([A-Za-z0-9]+)\$([A-Za-z0-9]+)\$(\d+)\$")
_MARKER_PBKDF2_RE = re.compile(
    rb"^\$1\$pbkdf2\$(\d+)\$(\d+)\$([A-Za-z0-9]+)\$"
    rb"([A-Za-z0-9]+)\$([A-Za-z0-9]+)\$(\d+)\$")


def parse_localkey_blob(blob, where, notes):
    """Raw flexible-format localKey blob -> (mode, hash_line, label) or
    None. Skipped records (OTP2/SSO/KWC3/junk) only append a note."""
    if blob is None:
        return None
    blob = bytes(blob)
    if blob.startswith(b"$1$noderivation"):
        notes.append("%s: SSO / passwordless / security-key account (no "
                     "master password to crack) - skipped" % where)
        return None
    kdf = None
    m = _MARKER_ARGON2D_RE.match(blob)
    if m:
        kdf = "argon2d"
        salt_len = int(m.group(1))
        t, m_kib, p = int(m.group(2)), int(m.group(3)), int(m.group(4))
        cipher, enc_mode, iv_len = m.group(5), m.group(6), int(m.group(7))
        iters = None
    else:
        m = _MARKER_PBKDF2_RE.match(blob)
        if m:
            kdf = "pbkdf2"
            salt_len, iters = int(m.group(1)), int(m.group(2))
            hash_name = m.group(3)
            cipher, enc_mode, iv_len = m.group(4), m.group(5), int(m.group(6))
            t = m_kib = p = None
            if hash_name != b"sha256":
                notes.append("%s: pbkdf2-%s record - no module for this "
                             "variant, skipped"
                             % (where, hash_name.decode("ascii", "replace")))
                return None
    if kdf is None:
        if len(blob) >= 36 and blob[32:36] == b"KWC3":
            notes.append("%s: legacy KWC3 record inside modern storage - "
                         "not supported by the modern modules (and not a "
                         "34900 file), skipped" % where)
        elif blob.startswith(b"$"):
            head = blob[:60].split(b"\x00")[0]
            notes.append("%s: unsupported encryption marker %r - skipped"
                         % (where, head.decode("ascii", "replace")))
        return None
    if cipher != b"aes256" or enc_mode != b"cbchmac":
        notes.append("%s: unsupported cipher/mode %s/%s - skipped" % (
            where, cipher.decode("ascii", "replace"),
            enc_mode.decode("ascii", "replace")))
        return None
    if not (8 <= salt_len <= 64) or not (8 <= iv_len <= 32):
        notes.append("%s: implausible salt/iv length in marker (%d/%d) - "
                     "skipped" % (where, salt_len, iv_len))
        return None
    if iv_len != 16:
        # AES-CBC needs a one-block iv; any other ivLen is a variant the
        # modules (and the real clients) cannot work with - skip honestly
        # rather than emit a line hashcat would reject.
        notes.append("%s: ivLen %d in marker (AES-CBC iv is one 16-byte "
                     "block) - no module for this variant, skipped"
                     % (where, iv_len))
        return None
    rest = blob[m.end():]
    if len(rest) < salt_len + iv_len + 32 + 16:
        notes.append("%s: localKey blob too short (%d bytes) - skipped"
                     % (where, len(blob)))
        return None
    salt = rest[:salt_len]
    iv = rest[salt_len:salt_len + iv_len]
    tag = rest[salt_len + iv_len:salt_len + iv_len + 32]
    ct = rest[salt_len + iv_len + 32:]
    if len(ct) % 16:
        notes.append("%s: ciphertext is not a whole number of AES blocks - "
                     "skipped" % where)
        return None
    if len(ct) > 192:
        notes.append("%s: ciphertext too long for the modules (%d bytes, "
                     "max 192) - skipped" % (where, len(ct)))
        return None
    if kdf == "argon2d":
        if not (1 <= t <= 64 and 8 <= m_kib <= 1048576 and 1 <= p <= 32):
            notes.append("%s: Argon2 parameters outside module support "
                         "(t=%d m=%dKiB p=%d) - skipped"
                         % (where, t, m_kib, p))
            return None
        return (MODE_DL6_ARGON2D,
                format_dashlane6_argon2d(t, m_kib, p, salt, iv, tag, ct),
                "localKey for %s (Argon2d t=%d m=%dKiB p=%d)"
                % (where, t, m_kib, p))
    if not (1000 <= iters <= 100000000):
        notes.append("%s: implausible PBKDF2 iteration count (%d) - skipped"
                     % (where, iters))
        return None
    return (MODE_DL6_PBKDF2,
            format_dashlane6_pbkdf2(iters, salt, iv, tag, ct),
            "localKey for %s (PBKDF2-SHA256 x%d)" % (where, iters))


_LOCALKEY_SUFFIXES = (".localkey.v1", ".localkey")


def _login_from_key(name):
    """'<login>.localKey.v1' (or the older '.localKey') -> the login when it
    looks like an account id, else None."""
    if not isinstance(name, str):
        return None
    low = name.lower()
    for suffix in _LOCALKEY_SUFFIXES:
        if low.endswith(suffix):
            login = name[:-len(suffix)]
            if login and "@" in login and " " not in login:
                return login
    return None


def _storage_text(value):
    """localStorage / chrome.storage LevelDB value -> the stored string:
    optional 0x01 (utf8) or 0x00 (utf16-le) prefix, else raw utf8."""
    if isinstance(value, str):
        return value
    value = bytes(value)
    if value[:1] == b"\x01":
        try:
            return value[1:].decode("utf-8", "strict")
        except UnicodeDecodeError:
            return None
    if value[:1] == b"\x00":
        try:
            return value[1:].decode("utf-16-le", "strict")
        except UnicodeDecodeError:
            return None
    try:
        return value.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None


def _unwrap_json_string(text):
    """chrome.storage values are JSON (a base64 string arrives as
    '"..."'); real localStorage values are bare strings. -> bare string."""
    for _ in range(3):
        if not isinstance(text, str) or not text.startswith('"'):
            break
        try:
            text = json.loads(text)
        except ValueError:
            break
    return text if isinstance(text, str) else None


def _b64_to_blob(text, where, notes):
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        notes.append("%s: bad base64 in localKey value - skipped" % where)
        return None


def _storage_key_name(key):
    """LevelDB user key -> (record_name, origin): chrome.storage keys are
    plain names; localStorage keys are '_<origin>\\x00\\x01<name>'."""
    if not isinstance(key, bytes):
        return None, None
    k = key.rstrip(b"\x00")
    origin = None
    if k.startswith(b"_") and b"\x00\x01" in k:
        pre, k = k.split(b"\x00\x01", 1)
        origin = pre[1:]
    try:
        name = k.decode("utf-8")
    except UnicodeDecodeError:
        return None, None
    return name, (origin.decode("utf-8", "replace")
                  if origin is not None else None)


def _merge_note(note, extra):
    return "%s; %s" % (note, extra) if note else extra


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


def scan_leveldb_dir(db_dir, source_hint=None):
    """Scan one extension-storage LevelDB (either the shared 'Local
    Storage/leveldb' or one 'Local Extension Settings/<id>' dir) for
    '<login>.localKey[.v1]' records."""
    entries = []
    notes = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for key, value in leveldb_payloads(tmp):
            name, origin = _storage_key_name(key)
            if name is None:
                continue
            login = _login_from_key(name)
            if login is None:
                continue
            text = _unwrap_json_string(_storage_text(value))
            if text is None:
                notes.append("%s: unreadable localKey value - skipped"
                             % login)
                continue
            blob = _b64_to_blob(text.strip(), login, notes)
            one = parse_localkey_blob(blob, login, notes)
            if one:
                mode, line, label = one
                hint = source_hint or origin
                if hint:
                    label = "%s (%s)" % (label, hint)
                entries.append({"hash": line, "mode": mode, "where": label})
    uniq, seen = [], set()
    for e in entries:
        if e["hash"] in seen:
            continue
        seen.add(e["hash"])
        uniq.append(e)
    warn = None
    for n2 in notes[:8]:
        warn = _merge_note(warn, n2)
    if failures:
        warn = _merge_note(warn, "%s: could not copy %s — close the "
                                 "browser and run again"
                                 % (db_dir, ", ".join(failures)))
    note = warn
    if not uniq:
        note = _merge_note(
            "%s: no Dashlane localKey record found (no Dashlane account "
            "uses this profile, or the account is SSO / passwordless)"
            % db_dir, note)
    return {"hashes": uniq, "note": note, "warn": warn}


def probe_leveldb_dir(db_dir):
    """Light DIRECT read (no copy) of an extension-storage LevelDB during
    discovery: the first (login, origin) record passing the localKey key
    gate, or None. Keeps the Auto menu limited to real Dashlane
    candidates — the full copy-first read happens later, for the
    selected target only. Best effort: a dir that cannot be read (locked
    files) simply yields no candidate."""
    try:
        for key, value in leveldb_payloads(db_dir):
            name, origin = _storage_key_name(key)
            if name is None:
                continue
            login = _login_from_key(name)
            if login is None:
                continue
            # cheap marker check where the value decodes cleanly; a key
            # hit with an unreadable value still counts (extraction will
            # report the precise problem)
            text = _unwrap_json_string(_storage_text(value))
            if text is not None:
                try:
                    blob = base64.b64decode(text.strip(), validate=True)
                except (ValueError, TypeError):
                    blob = None
                if blob is not None and not (
                        blob.startswith(b"$1$")
                        or (len(blob) >= 36 and blob[32:36] == b"KWC3")):
                    continue
            return login, origin
    except Exception:
        pass
    return None


def scan_les_parent(les_dir):
    """A 'Local Extension Settings' directory: every extension id inside
    (the Dashlane id plus any unknown ones — the record key and the blob
    marker are the real gate, so Edge and forks are covered)."""
    entries = []
    notes = []
    children = []
    try:
        for entry in sorted(os.scandir(les_dir), key=lambda e: e.name):
            if entry.is_dir(follow_symlinks=False):
                children.append(entry)
    except OSError:
        pass
    # the known Dashlane id first, then everything else
    children.sort(key=lambda e: e.name != DASHLANE_EXTENSION_ID)
    for child in children:
        res = scan_leveldb_dir(child.path, "extension %s" % child.name)
        entries.extend(res["hashes"])
        # per-extension "nothing found" notes are noise; record-level and
        # copy-failure warnings are always kept
        if res.get("warn"):
            notes.append(res["warn"])
    uniq, seen = [], set()
    for e in entries:
        if e["hash"] in seen:
            continue
        seen.add(e["hash"])
        uniq.append(e)
    note = None
    if not uniq:
        note = ("%s: no Dashlane localKey record found in browser "
                "extension storage" % les_dir)
    for n2 in notes[:8]:
        note = _merge_note(note, n2)
    return {"hashes": uniq, "note": note}


# ------------------------------------------------------ firefox indexeddb
# Canonical reader (validated on a live Firefox profile): Firefox stores
# chrome.storage.local as an IndexedDB database (SQLite) per extension:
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
    """(key, data_blob) pairs from one idb directory holding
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


def _ff_origins(profile):
    """moz-extension+++<uuid> origin dirs of one Firefox profile."""
    default = os.path.join(profile, "storage", "default")
    try:
        return [e.path for e in os.scandir(default)
                if e.is_dir(follow_symlinks=False)
                and e.name.startswith("moz-extension+++")]
    except OSError:
        return []


def _profile_records(profile, wanted):
    """(key, data_blob) pairs for wanted keys from one Firefox profile
    (all extension IndexedDB databases under storage/default)."""
    for origin in _ff_origins(profile):
        for key, data in _read_idb_dir(os.path.join(origin, "idb")):
            ok = wanted(key) if callable(wanted) else key in wanted
            if ok:
                yield key, data


def _firefox_profiles_with_records(wanted):
    """Firefox profiles holding at least one wanted storage record."""
    seen = set()
    for profile in firefox_profile_dirs():
        for _key, _data in _profile_records(profile, wanted):
            seen.add(profile)
            break
    return sorted(seen)


def _to_text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        for enc in ("utf-8", "utf-16-le"):
            try:
                return raw.decode(enc, "strict")
            except UnicodeDecodeError:
                continue
    return None


def _ff_ls_records(origin_dir):
    """Best-effort probe of a Firefox extension origin's DOM localStorage
    ('ls' store, LocalStorage-NextGen sqlite). The Dashlane extension's
    physical backend is unconfirmed, so we look here too; anything that
    does not decode cleanly is ignored."""
    ls_dir = os.path.join(origin_dir, "ls")
    try:
        names = [n for n in os.listdir(ls_dir) if n.endswith(".sqlite")]
    except OSError:
        return
    for name in names:
        src = os.path.join(ls_dir, name)
        with tempfile.TemporaryDirectory() as tmp:
            for suffix in ("", "-wal", "-shm"):
                try:
                    shutil.copy2(src + suffix,
                                 os.path.join(tmp, name + suffix))
                except OSError:
                    pass
            path = os.path.join(tmp, name)
            try:
                con = sqlite3.connect(
                    "file:%s?mode=ro" % path.replace("\\", "/"), uri=True)
            except sqlite3.Error:
                continue
            try:
                cur = con.cursor()
                tables = [r[0] for r in cur.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")]
                for table in tables:
                    safe = table.replace('"', "")
                    try:
                        cols = [r[1] for r in cur.execute(
                            'PRAGMA table_info("%s")' % safe)]
                        if "key" not in cols or "value" not in cols:
                            continue
                        rows = cur.execute(
                            'SELECT key, value FROM "%s"' % safe)
                        for k, v in rows:
                            kt, vt = _to_text(k), _to_text(v)
                            if kt is not None:
                                yield kt, vt
                    except sqlite3.Error:
                        continue
            except sqlite3.Error:
                continue
            finally:
                con.close()


def _localkey_key(key):
    return _login_from_key(key) is not None



_B64_RUN_RE = re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}")


def _sc_string_value(data):
    """Structured-clone blob holding ONE long string (e.g. a base64
    localKey record): return the embedded base64 text. sc_fields cannot
    parse these (the long string's content fakes field pairs), so take
    the longest base64-charset run and decode it as text."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return None
    best = None
    for m in _B64_RUN_RE.finditer(bytes(data)):
        if best is None or len(m.group(0)) > len(best):
            best = m.group(0)
    if best is None:
        return None
    try:
        return best.decode("ascii")
    except UnicodeDecodeError:
        return None

def scan_firefox_profile(profile):
    """Dashlane localKey records from one Firefox profile (IndexedDB
    chrome.storage.local plus the DOM localStorage 'ls' store)."""
    entries = []
    notes = []
    for key, data in _profile_records(profile, _localkey_key):
        login = _login_from_key(key) or key
        value = extract_json_value(data)
        if not isinstance(value, str):
            value = _sc_string_value(data)  # single-string sc blob
        if not isinstance(value, str):
            notes.append("%s: unreadable localKey value - skipped" % login)
            continue
        blob = _b64_to_blob(value.strip(), login, notes)
        one = parse_localkey_blob(blob, login, notes)
        if one:
            mode, line, label = one
            entries.append({"hash": line, "mode": mode,
                            "where": "%s (Firefox extension storage)"
                                     % label})
    for origin in _ff_origins(profile):
        for ktext, vtext in _ff_ls_records(origin):
            login = _login_from_key(ktext)
            if login is None or not vtext:
                continue
            text = _unwrap_json_string(vtext)
            if text is None:
                continue
            blob = _b64_to_blob(text.strip(), login, notes)
            one = parse_localkey_blob(blob, login, notes)
            if one:
                mode, line, label = one
                entries.append({"hash": line, "mode": mode,
                                "where": "%s (Firefox local storage)"
                                         % label})
    uniq, seen = [], set()
    for e in entries:
        if e["hash"] in seen:
            continue
        seen.add(e["hash"])
        uniq.append(e)
    note = None
    if not uniq:
        note = ("%s: no Dashlane localKey record found (no Dashlane "
                "account uses this profile, or the account is SSO / "
                "passwordless)" % profile)
    for n2 in notes[:8]:
        note = _merge_note(note, n2)
    return {"hashes": uniq, "note": note}


# ------------------------------------------------- macOS app / dashlane-cli

def scan_fiber_dir(fiber_dir):
    """macOS app group container: FiberSessions/<hex-email>/localKey —
    the localKey file is the RAW binary flexible blob (no base64)."""
    entries = []
    notes = []
    try:
        children = sorted(os.scandir(fiber_dir), key=lambda e: e.name)
    except OSError:
        children = []
    for child in children:
        if not child.is_dir(follow_symlinks=False):
            continue
        lk = os.path.join(child.path, "localKey")
        if not os.path.isfile(lk):
            continue
        email = _session_email(child.name) or child.name
        try:
            with open(lk, "rb") as f:
                blob = f.read()
        except OSError:
            notes.append("%s: could not read localKey - skipped" % lk)
            continue
        one = parse_localkey_blob(blob, email, notes)
        if one:
            mode, line, label = one
            entries.append({"hash": line, "mode": mode,
                            "where": "%s (macOS app session)" % label,
                            "path": lk})
    note = None
    if not entries:
        note = ("%s: no Dashlane session with a localKey found" % fiber_dir)
    for n2 in notes[:8]:
        note = _merge_note(note, n2)
    return {"hashes": entries, "note": note}


def scan_localkey_file(path):
    """A single localKey artifact picked manually: raw blob bytes, or a
    text file holding the base64 blob."""
    if not os.path.isfile(path):
        return {"hashes": [], "note": "%s: could not read the file" % path}
    notes = []
    blob = _localkey_blob_from_file(path)
    if blob is None:
        return {"hashes": [], "note": "%s: not a Dashlane localKey "
                                      "record" % path}
    one = parse_localkey_blob(blob, os.path.basename(path), notes)
    note = None
    for n2 in notes[:8]:
        note = _merge_note(note, n2)
    if not one:
        note = _merge_note(note, "%s: no crackable localKey record" % path)
        return {"hashes": [], "note": note}
    mode, line, label = one
    return {"hashes": [{"hash": line, "mode": mode,
                        "where": "%s (%s)" % (label, path), "path": path}],
            "note": note}


def dashlane_cli_dbs():
    """Existing dashlane-cli userdata.db files on this machine."""
    system = platform.system()
    home = os.path.expanduser("~")
    if system == "Windows":
        base = os.environ.get("APPDATA", os.path.join(home, "AppData",
                                                      "Roaming"))
    elif system == "Darwin":
        base = os.path.join(home, "Library", "Application Support")
    else:
        base = os.path.join(home, ".local", "share")
    path = os.path.join(base, "dashlane-cli", "userdata.db")
    return [path] if os.path.isfile(path) else []


def scan_cli_db(db_path):
    """dashlane-cli userdata.db: table 'device', column
    'localKeyEncrypted' (base64 flexible blob). authenticationMode tells
    us which accounts can never be cracked offline."""
    with tempfile.TemporaryDirectory() as tmp:
        main = os.path.basename(db_path)
        for suffix in ("", "-wal", "-shm"):
            try:
                shutil.copy2(db_path + suffix,
                             os.path.join(tmp, main + suffix))
            except OSError:
                pass
        path = os.path.join(tmp, main)
        try:
            con = sqlite3.connect("file:%s?mode=ro" % path.replace("\\", "/"),
                                  uri=True)
        except sqlite3.Error:
            return {"hashes": [], "note": "%s: could not open the "
                                          "database" % db_path}
        entries = []
        notes = []
        try:
            cur = con.cursor()
            tables = [r[0] for r in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")]
            if "device" not in tables:
                return {"hashes": [], "note": "%s: not a dashlane-cli "
                                              "database (no device table)"
                                              % db_path}
            cols = [r[1] for r in cur.execute('PRAGMA table_info("device")')]
            wanted = [c for c in ("login", "localKeyEncrypted",
                                  "authenticationMode") if c in cols]
            if "localKeyEncrypted" not in wanted:
                return {"hashes": [], "note": "%s: device table has no "
                                              "localKeyEncrypted column"
                                              % db_path}
            for row in cur.execute("SELECT %s FROM device"
                                   % ", ".join('"%s"' % c for c in wanted)):
                rec = dict(zip(wanted, row))
                login = rec.get("login") or "<unknown account>"
                mode_name = rec.get("authenticationMode")
                if mode_name == "sso":
                    notes.append("%s: SSO account (no master password to "
                                 "crack) - skipped" % login)
                    continue
                if mode_name == "totp_login":
                    notes.append("%s: OTP2 account (TOTP at every login — "
                                 "part of the encryption key is held by "
                                 "Dashlane's server, so the password alone "
                                 "cannot be checked offline) - skipped"
                                 % login)
                    continue
                value = rec.get("localKeyEncrypted")
                if not isinstance(value, str):
                    notes.append("%s: empty localKeyEncrypted - skipped"
                                 % login)
                    continue
                blob = _b64_to_blob(value.strip(), login, notes)
                one = parse_localkey_blob(blob, login, notes)
                if one:
                    mode, line, label = one
                    entries.append({"hash": line, "mode": mode,
                                    "where": "%s (dashlane-cli)" % label})
        except sqlite3.Error:
            return {"hashes": [], "note": "%s: could not read the "
                                          "database" % db_path}
        finally:
            con.close()
    note = None
    if not entries:
        note = "%s: no crackable Dashlane record in the CLI database" \
               % db_path
    for n2 in notes[:8]:
        note = _merge_note(note, n2)
    return {"hashes": entries, "note": note}


# ------------------------------------------------------ legacy extraction

def _blob_from_archive(path):
    """.dash secure archive: base64 line after the 'Data BEGIN' marker ->
    first 256 decoded bytes (only the first 384 base64 chars are needed;
    base64 is prefix-preserving in 4-char quanta)."""
    try:
        with open(path, "rb") as f:
            marked = False
            for line in f:
                if not marked:
                    if b"Data BEGIN" in line:
                        marked = True
                    continue
                payload = line.strip()
                if not payload:
                    return None  # immediate next line is the data line
                return base64.b64decode(payload[:384])[:BLOB_LEN]
    except (OSError, ValueError):
        return None
    return None


def _blob_from_file(path):
    """Candidate file -> the 256-byte working blob, or None."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return None
    if b"Data BEGIN" in head:
        return _blob_from_archive(path)
    return head[:BLOB_LEN]


def parse_dashlane_blob(blob):
    """256-byte blob -> (hash_line, detail). Raises ValueError."""
    if blob is None or len(blob) < 32 + MIN_PAYLOAD:
        raise ValueError("too short to be a valid database")
    salt = blob[:32]
    if blob[32:36] == b"KWC3":  # compressed record marker
        version, payload = 1, blob[36:BLOB_LEN]
    else:
        version, payload = 0, blob[32:BLOB_LEN]
    if len(payload) < MIN_PAYLOAD:
        raise ValueError("record payload too short to verify a password")
    detail = "Dashlane legacy record (%s)" % (
        "KWC3 compressed" if version else "AES")
    return format_dashlane(version, salt, payload), detail


def scan_file(path):
    try:
        blob = _blob_from_file(path)
        line, detail = parse_dashlane_blob(blob)
    except (ValueError, TypeError) as e:
        return {"hashes": [], "note": "%s: %s" % (path, e)}
    return {"hashes": [{"hash": line, "mode": MODE_DASHLANE,
                        "where": detail, "path": path}], "note": None}


def scan_dir(root):
    """A Dashlane data directory (or any folder): every .aes/.dash file."""
    found = []
    notes = []
    files = []
    _walk_candidates(root, _is_candidate, 6, files, cap=MAX_FILES)
    if not files and os.path.isfile(root):
        files = [root]
    for path in sorted(files):
        res = scan_file(path)
        found.extend(res["hashes"])
        if res["note"]:
            notes.append(res["note"])
    note = None
    if not found:
        note = "%s: no legacy (.aes/.dash) Dashlane records found" % root
    for n in notes[:8]:
        note = "%s; %s" % (note, n) if note else n
    return {"hashes": found, "note": note}


def _localkey_blob_from_file(path):
    """localKey artifact file -> blob bytes: raw blob, or text holding the
    base64 blob. None when neither parses."""
    try:
        with open(path, "rb") as f:
            data = f.read(1024 * 1024)
    except OSError:
        return None
    if data.lstrip().startswith(b"$1$") or \
            (len(data) >= 36 and data[32:36] == b"KWC3"):
        return data.rstrip(b"\r\n")
    try:
        text = data.decode("utf-8", "strict").strip()
        return base64.b64decode(text, validate=True)
    except (UnicodeDecodeError, ValueError):
        return None


def _session_email(dir_name):
    """FiberSessions session dirs are named hex(utf8 email)."""
    try:
        email = bytes.fromhex(dir_name).decode("utf-8", "strict")
    except (ValueError, UnicodeDecodeError):
        return None
    return email if "@" in email else None


def scan_generic_dir(root):
    """A manually picked folder of unknown layout: legacy .aes/.dash sweep
    plus a shallow modern sweep (localKey files, extension-storage LevelDB
    dirs, CLI databases)."""
    sub_results = [scan_dir(root)]
    stack = [(root, 0)]
    leveldb_dirs = []
    localkey_files = []
    cli_dbs = []
    while stack:
        path, depth = stack.pop()
        try:
            with os.scandir(path) as it:
                for entry in it:
                    try:
                        if entry.is_file(follow_symlinks=False):
                            low = entry.name.lower()
                            if entry.name == "localKey":
                                localkey_files.append(entry.path)
                            elif low == "userdata.db":
                                cli_dbs.append(entry.path)
                            elif low.endswith((".log", ".ldb", ".sst")):
                                if path not in leveldb_dirs:
                                    leveldb_dirs.append(path)
                        elif entry.is_dir(follow_symlinks=False) \
                                and depth < 5 \
                                and entry.name.lower() not in \
                                SKIP_DIRS_BROWSER \
                                and not entry.name.startswith("."):
                            stack.append((entry.path, depth + 1))
                    except OSError:
                        continue
        except OSError:
            continue
    for db_dir in sorted(leveldb_dirs):
        sub_results.append(scan_leveldb_dir(db_dir))
    for path in sorted(localkey_files):
        email = _session_email(os.path.basename(os.path.dirname(path)))
        if email:
            notes2 = []
            one = parse_localkey_blob(_localkey_blob_from_file(path),
                                      email, notes2)
            res = {"hashes": [], "note": None}
            if one:
                mode, line, label = one
                res["hashes"] = [{"hash": line, "mode": mode,
                                  "where": label, "path": path}]
            for n2 in notes2[:8]:
                res["note"] = _merge_note(res["note"], n2)
            sub_results.append(res)
        else:
            sub_results.append(scan_localkey_file(path))
    for path in sorted(cli_dbs):
        sub_results.append(scan_cli_db(path))

    hashes = []
    seen = set()
    for res in sub_results:
        for e in res["hashes"]:
            if e["hash"] in seen:
                continue
            seen.add(e["hash"])
            hashes.append(e)
    notes = []
    for res in sub_results:
        # record-level / copy-failure warnings always survive; once
        # something was found, per-scan "nothing found" notes are noise
        if res.get("warn"):
            notes.append(res["warn"])
        elif res["note"] and (not hashes or res["hashes"]):
            notes.append(res["note"])
    note = None
    if not hashes:
        note = "%s: no Dashlane records found in this folder" % root
    for n2 in notes[:8]:
        note = _merge_note(note, n2)
    return {"hashes": hashes, "note": note}


def _is_candidate(name):
    return name.lower().endswith((".aes", ".dash"))


def _walk_candidates(base, predicate, max_depth, hits, cap=200):
    stack = [(base, 0)]
    while stack and len(hits) < cap:
        path, depth = stack.pop()
        try:
            with os.scandir(path) as it:
                for entry in it:
                    try:
                        if entry.is_file(follow_symlinks=False) \
                                and predicate(entry.name):
                            hits.append(entry.path)
                        elif entry.is_dir(follow_symlinks=False) \
                                and depth < max_depth \
                                and entry.name.lower() not in SKIP_DIRS \
                                and not entry.name.startswith("."):
                            stack.append((entry.path, depth + 1))
                    except OSError:
                        continue
        except OSError:
            continue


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


# ---------------------------------------------------------------- discovery

def dashlane_roots():
    """Existing legacy Dashlane data directories on this machine."""
    system = platform.system()
    home = os.path.expanduser("~")
    roots = []
    if system == "Windows":
        appdata = os.environ.get("APPDATA", os.path.join(home, "AppData",
                                                         "Roaming"))
        roots.append(os.path.join(appdata, "Dashlane"))
    elif system == "Darwin":
        roots.append(os.path.join(home, "Library", "Application Support",
                                  "Dashlane"))
    else:
        roots.append(os.path.join(home, ".config", "Dashlane"))
    return [r for r in roots if os.path.isdir(r)]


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


def find_stores(roots=None):
    """-> [{'path', 'where', 'kind'}] every Dashlane storage location on
    this machine: browser extension storage (Chromium + Firefox), the
    macOS app container, the dashlane-cli database, and legacy folders.
    Browser LevelDB dirs are PROBED with a light direct read and only
    become menu entries when a localKey record actually turns up — the
    menu shows real Dashlane candidates, not every app on the system."""
    found = []
    seen = set()
    for root in roots or scan_roots():
        stack = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            if depth >= MAX_DEPTH:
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
                        if entry.name == LS_LEVELDB_NAME \
                                and os.path.basename(path) == LS_PARENT_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                hit = probe_leveldb_dir(entry.path)
                                if hit:
                                    found.append({
                                        "path": entry.path,
                                        "where": "localKey for %s "
                                                 "(%s, %s)" % (
                                                     hit[0],
                                                     browser_label_for(
                                                         entry.path),
                                                     os.path.basename(
                                                         os.path.dirname(
                                                             path))),
                                        "kind": "leveldb"})
                            continue
                        if entry.name == LES_NAME:
                            children = []
                            try:
                                children = [
                                    e for e in os.scandir(entry.path)
                                    if e.is_dir(follow_symlinks=False)]
                            except OSError:
                                pass
                            # the known Dashlane id gets the first slot
                            children.sort(key=lambda e:
                                          e.name != DASHLANE_EXTENSION_ID)
                            for child in children:
                                if child.path in seen:
                                    continue
                                seen.add(child.path)
                                hit = probe_leveldb_dir(child.path)
                                if hit:
                                    found.append({
                                        "path": child.path,
                                        "where": "localKey for %s "
                                                 "(%s, %s)" % (
                                                     hit[0],
                                                     browser_label_for(
                                                         entry.path),
                                                     os.path.basename(
                                                         path)),
                                        "kind": "leveldb"})
                            continue
                        if entry.name.lower() not in SKIP_DIRS_BROWSER:
                            stack.append((entry.path, depth + 1))
            except OSError:
                continue
    for profile in _firefox_profiles_with_records(_localkey_key):
        found.append({"path": profile,
                      "where": "Firefox, %s" % os.path.basename(profile),
                      "kind": "firefox"})
    if platform.system() == "Darwin":
        fiber = os.path.join(os.path.expanduser("~"), "Library",
                             FIBER_CONTAINER)
        if os.path.isdir(fiber):
            found.append({"path": fiber,
                          "where": "Dashlane macOS app container",
                          "kind": "fiber"})
    for db in dashlane_cli_dbs():
        found.append({"path": db,
                      "where": "dashlane-cli database",
                      "kind": "cli"})
    for r in dashlane_roots():
        found.append({"path": r, "where": "Dashlane legacy data",
                      "kind": "legacy-dir"})
    return sorted(found, key=lambda s: s["path"])


def targets_from_path(path):
    """--dir / Manual: figure out what the picked artifact is."""
    if os.path.isfile(path):
        low = path.lower()
        if low.endswith((".aes", ".dash")):
            return [{"path": path, "where": "selected file",
                     "kind": "legacy-file"}]
        if os.path.basename(path) == "localKey":
            return [{"path": path, "where": "selected localKey file",
                     "kind": "localkey-file"}]
        if low.endswith((".db", ".sqlite", ".sqlite3")):
            return [{"path": path, "where": "selected database",
                     "kind": "cli"}]
        try:
            with open(path, "rb") as f:
                head = f.read(4096)
        except OSError:
            head = b""
        if head.lstrip().startswith(b"$1$"):
            return [{"path": path, "where": "selected localKey file",
                     "kind": "localkey-file"}]
        try:
            text = head.decode("utf-8", "strict").strip()
            if base64.b64decode(text, validate=True).startswith(b"$1$"):
                return [{"path": path, "where": "selected localKey file",
                         "kind": "localkey-file"}]
        except (UnicodeDecodeError, ValueError):
            pass
        return [{"path": path, "where": "selected file",
                 "kind": "legacy-file"}]
    if os.path.isdir(path):
        base = os.path.basename(path)
        parent = os.path.basename(os.path.dirname(path))
        if base == LS_LEVELDB_NAME and parent == LS_PARENT_NAME:
            return [{"path": path, "where": "extension local storage",
                     "kind": "leveldb"}]
        if base == LES_NAME:
            return [{"path": path, "where": "browser extension storage",
                     "kind": "les-parent"}]
        if parent == LES_NAME:
            return [{"path": path, "where": "browser extension storage",
                     "kind": "leveldb"}]
        if os.path.isdir(os.path.join(path, "storage", "default")):
            return [{"path": path, "where": "Firefox profile",
                     "kind": "firefox"}]
        if base == "FiberSessions":
            return [{"path": path, "where": "Dashlane app sessions",
                     "kind": "fiber"}]
        # everything else (including a folder holding a userdata.db or a
        # session dir with a localKey) gets the generic sweep
        return [{"path": path, "where": "selected folder",
                 "kind": "generic-dir"}]
    return None


def route_scan(target):
    """Dispatch one target to its scanner."""
    kind = target.get("kind")
    path = target["path"]
    if kind == "legacy-file":
        return scan_file(path)
    if kind == "legacy-dir":
        return scan_dir(path)
    if kind == "leveldb":
        return scan_leveldb_dir(path)
    if kind == "les-parent":
        return scan_les_parent(path)
    if kind == "firefox":
        return scan_firefox_profile(path)
    if kind == "fiber":
        return scan_fiber_dir(path)
    if kind == "cli":
        return scan_cli_db(path)
    if kind == "localkey-file":
        return scan_localkey_file(path)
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
            title="Select a Dashlane record (.aes / .dash / localKey / "
                  "userdata.db) or cancel and type a folder",
            filetypes=[("Dashlane records",
                        "*.aes *.dash localKey *.db *.sqlite"),
                       ("All files", "*.*")])
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter a Dashlane record file path (or a folder "
                        "with Dashlane data): ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# Fixture 1: an .aes record — 32-byte salt 0x00..0x1f + 224 payload bytes
# (0x41 = 'A'). The expected line is hand-computed from these constants.
ST_AES_SALT_HEX = ("000102030405060708090a0b0c0d0e0f"
                   "101112131415161718191a1b1c1d1e1f")
ST_AES_BLOB = bytes.fromhex(ST_AES_SALT_HEX) + b"\x41" * 224
ST_AES_LINE = ("$dashlane$0*" + ST_AES_SALT_HEX + "*224*" + "41" * 224)

# Fixture 2: a .dash secure archive — salt 0x00..0x1f + "KWC3" + 220
# payload bytes (0x42 = 'B'), base64-encoded after a "Data BEGIN" marker,
# with extra decoded tail bytes that must NOT enter the hash.
ST_DASH_SALT_HEX = ST_AES_SALT_HEX
ST_DASH_CLEAR = (bytes.fromhex(ST_DASH_SALT_HEX) + b"KWC3" + b"\x42" * 220
                 + b"\x99" * 100)
ST_DASH_TEXT = (b"junk header line\r\nData BEGIN\r\n"
                + base64.b64encode(ST_DASH_CLEAR) + b"\r\nData END\r\n")
ST_DASH_LINE = ("$dashlane$1*" + ST_DASH_SALT_HEX + "*220*" + "42" * 220)

# Modern fixtures: the 4 GPU-validated producer vectors
# (_research/dashlane-modern/producer/vectors.json), each embedded in the
# real storage shape of its source client.
ST_EXT_ARGON2D_B64 = ("JDEkYXJnb24yZCQxNiQzJDMyNzY4JDIkYWVzMjU2JGNiY2htYWMkMTYk"
                      "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+4LCPDqwXJtpIx"
                      "pxQ1ucb6z9CQJ34UFcaSOMRvna6+pipTye5q01uH3DoZ0llbhlrtcbA0"
                      "X1PJJHdAkBeSzjoDhDPKiZhDUq2YV1Kg2IdkOkaz2DAtjLW3xgIH8+C9"
                      "pQ5xnMCbYzz8A26adVXsAIl5X+WPutU6Kr/vjsfShFH3x9nJlnFsGvuW"
                      "mjkO8M3p8E8=")
ST_EXT_ARGON2D_LINE = (
    "$dashlane6$*argon2d*3*32768*2*000102030405060708090a0b0c0d0e0f"
    "*101112131415161718191a1b1c1d1e1f"
    "*b82c23c3ab05c9b69231a71435b9c6facfd090277e1415c69238c46f9daebea6"
    "*2a53c9ee6ad35b87dc3a19d2595b865aed71b0345f53c9247740901792ce3a03"
    "8433ca89984352ad985752a0d887643a46b3d8302d8cb5b7c60207f3e0bda50e"
    "719cc09b633cfc036e9a7555ec0089795fe58fbad53a2abfef8ec7d28451f7c7"
    "d9c996716c1afb969a390ef0cde9f04f")
ST_EXT_PBKDF2_B64 = ("JDEkcGJrZGYyJDE2JDIwMDAwMCRzaGEyNTYkYWVzMjU2JGNiY2htYW"
                     "MkMTYkAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+Ytbv1tVmU"
                     "s3lprQGLi0mhSUY4u+bRtSIruceflAeFN6pFZCFtFbY4FKTE0mEmB2SO"
                     "80QiFo4Bio81JOjQVRayEe+ym/+zWhnEM177chle+kipgJNLd9lZlLla"
                     "Oz6aWcHlOmklnyt+fF7i3vs/ThZb9JdMar+z6E4qNJDjgYWdif4JqynL"
                     "7VP3JgniWaTfPCc=")
ST_EXT_PBKDF2_LINE = (
    "$dashlane6$*pbkdf2-sha256*200000*0*0*000102030405060708090a0b0c0d0e0f"
    "*101112131415161718191a1b1c1d1e1f"
    "*98b5bbf5b55994b37969ad018b8b49a1494638bbe6d1b5222bb9c79f94078537"
    "*aa4564216d15b63814a4c4d2612607648ef34422168e018a8f3524e8d05516b2"
    "11efb29bffb35a19c4335efb72195efa48a980934b77d95994b95a3b3e9a59c1"
    "e53a69259f2b7e7c5ee2defb3f4e165bf4974c6abfb3e84e2a3490e381859d89"
    "fe09ab29cbed53f72609e259a4df3c27")
ST_APPLE_RAW_HEX = (
    "2431246172676f6e32642431362433243332373638243224616573323536246362"
    "63686d616324313624000102030405060708090a0b0c0d0e0f1011121314151617"
    "18191a1b1c1d1e1f8c573ce374898a6aa1af7b2aee63f939b9687b75a158bfee3c"
    "a44feca5b95f669cfd9f294b2ed60083a309fef835104dd21841fbd41f97c75cf9"
    "a97b64b19582120b15c36ae9b32001fa63d7dbd95b4d958f1de92313379bb90d9b"
    "efd97a46e64e40efdacfb946081cae9bc34fb4359e")
ST_APPLE_RAW_LINE = (
    "$dashlane6$*argon2d*3*32768*2*000102030405060708090a0b0c0d0e0f"
    "*101112131415161718191a1b1c1d1e1f"
    "*8c573ce374898a6aa1af7b2aee63f939b9687b75a158bfee3ca44feca5b95f66"
    "*9cfd9f294b2ed60083a309fef835104dd21841fbd41f97c75cf9a97b64b19582"
    "120b15c36ae9b32001fa63d7dbd95b4d958f1de92313379bb90d9befd97a46e6"
    "4e40efdacfb946081cae9bc34fb4359e")
ST_CLI_B64 = ("JDEkYXJnb24yZCQxNiQzJDMyNzY4JDIkYWVzMjU2JGNiY2htYWMkMTYk4+Ig"
              "1YPtkB6lXpLR9+s84BAREhMUFRYXGBkaGxwdHh/Cjv8o+MF8dh7eJkoB1nEg"
              "ozDvavD7kBo2lEYTmRgQxPOtRN/igVa32x1rgmcFgHiNsnR8JU0aMVfU+33w"
              "Qw48KbOPSt6PktBfOvMm1alnvw==")
ST_CLI_LINE = (
    "$dashlane6$*argon2d*3*32768*2*e3e220d583ed901ea55e92d1f7eb3ce0"
    "*101112131415161718191a1b1c1d1e1f"
    "*c28eff28f8c17c761ede264a01d67120a330ef6af0fb901a36944613991810c4"
    "*f3ad44dfe28156b7db1d6b82670580788db2747c254d1a3157d4fb7df0430e3c"
    "29b38f4ade8f92d05f3af326d5a967bf")

# Audit fixtures (GPU-validated on the server): non-default KDF params,
# non-16 salt, maximum ct (192 bytes). Same chain as the producer vectors,
# built with argon2-cffi / hashlib / pycryptodome (_scratch/dl6audit).
ST_A2_T5_M65536_P4_B64 = ("JDEkYXJnb24yZCQxNiQ1JDY1NTM2JDQkYWVzMjU2JGNiY2htYWMkMTYk"
                        "nXNR1ZIC2w9XfogHUV+nmRenHwAJ7GfCl/z1xM2uvDzlFharVB7kNeZlh"
                        "u3olO29bHjlN22i6+uiovLAD1rZylBmh+z6263ztzuXSkS6rYXudQyT"
                        "GO5dNWbOmbwS1yNtlSyK6e69uaBuif3RVumx3cBMUip7F/PKv+RXtJN"
                        "ot3/RvwsO143tZtx8DxNf3nt7eVDL88sg46rnMH5VNWnd+w==")
ST_A2_T5_M65536_P4_LINE = (
    "$dashlane6$*argon2d*5*65536*4*9d7351d59202db0f577e8807515fa799*17a71f0009ec6"
    "7c297fcf5c4cdaebc3c*e51616ab541ee435e66586ede894edbd6c78e5376da2ebeba2a2f2c0"
    "0f5ad9ca*506687ecfadbadf3b73b974a44baad85ee750c9318ee5d3566ce99bc12d7236d952"
    "c8ae9eebdb9a06e89fdd156e9b1ddc04c522a7b17f3cabfe457b49368b77fd1bf0b0ed78ded6"
    "6dc7c0f135fde7b7b7950cbf3cb20e3aae7307e553569ddfb")
ST_A3_T2_M1024_P1_B64 = ("JDEkYXJnb24yZCQxNiQyJDEwMjQkMSRhZXMyNTYkY2JjaG1hYyQxNiR"
                        "zejAlbTZwoAEdKXwJxJQE0LASykYr9SO7W2e7PxXEjiSBQawjf4OsTM/H"
                        "2I9RyD93XdH/QtizjfqClSHrBcPnugq/AZLcYIYUDg2lBy07sK7W1+HbC"
                        "mn0nfnfkktz29p3hNiyCnViSgJgPI5esOtqsQJwv2RSHwWgptP0lvuxmQ"
                        "RAgLnluJ7wQYCUsMieHJqGLFFXZvyNSjzds8Ta940MPRwI8b8qHW012OU"
                        "I4LQPTdJyUE2UmAoY6kE7x6XgZ7f901/MjHQEiepKVXuqH6+5m8cx4Rc9"
                        "ZzvWxf31VIZRTmLOMNSTsFFFctuOpFoe23giFy1oZH0XW4gx8u+0Q6kW")
ST_A3_T2_M1024_P1_LINE = (
    "$dashlane6$*argon2d*2*1024*1*737a30256d3670a0011d297c09c49404*d0b012ca462bf5"
    "23bb5b67bb3f15c48e*248141ac237f83ac4ccfc7d88f51c83f775dd1ff42d8b38dfa829521e"
    "b05c3e7*ba0abf0192dc6086140e0da5072d3bb0aed6d7e1db0a69f49df9df924b73dbda7784"
    "d8b20a75624a02603c8e5eb0eb6ab10270bf64521f05a0a6d3f496fbb199044080b9e5b89ef0"
    "418094b0c89e1c9a862c515766fc8d4a3cddb3c4daf78d0c3d1c08f1bf2a1d6d35d8e508e0b4"
    "0f4dd272504d94980a18ea413bc7a5e067b7fdd35fcc8c740489ea4a557baa1fafb99bc731e1"
    "173d673bd6c5fdf55486514e62ce30d493b0514572db8ea45a1edb7822172d68647d175b8831"
    "f2efb443a916")
ST_A6_T3_SALT32_B64 = ("JDEkYXJnb24yZCQzMiQzJDMyNzY4JDIkYWVzMjU2JGNiY2htYWMkMTYk"
                       "9H5pErB5tKfTn+70Dbk5DMhVA1Yq0rlb8s8nKKW/WtYOnEUQpSP7WcqbG"
                       "f3KxdNi76sNeqjcpCoiKazluSX4OC9IRBqJxOy6xp8OSGII8nyPbCgglC"
                       "/AMZLN2sM55Ssuyhkg/cSFK5+9HbVHWniXWXDyi80LwjkCf7lRck5wQa5p"
                       "2UDbgazLh2DxOi39It4UWBp2fvgCHt+0L60XqHJQiw==")
ST_A6_T3_SALT32_LINE = (
    "$dashlane6$*argon2d*3*32768*2*f47e6912b079b4a7d39feef40db9390cc85503562ad2b9"
    "5bf2cf2728a5bf5ad6*0e9c4510a523fb59ca9b19fdcac5d362*efab0d7aa8dca42a2229ace5"
    "b925f8382f48441a89c4ecbac69f0e486208f27c*8f6c2820942fc03192cddac339e52b2eca1"
    "920fdc4852b9fbd1db5475a78975970f28bcd0bc239027fb951724e7041ae69d940db81accb8"
    "760f13a2dfd22de14581a767ef8021edfb42fad17a872508b")
ST_P2_150000_B64 = ("JDEkcGJrZGYyJDE2JDE1MDAwMCRzaGEyNTYkYWVzMjU2JGNiY2htYWMkMTYk"
                    "lYQ5V9EoUZE2pxLZlVkDgAMeCIx4B1/uNldgJ7ZyDLd4TWLrLHNkVvzmk"
                    "qX5bCUeJxft00rdq66xDsyXgNvDAo2xy73vSmv6QkL/+JIQ6xqa/nJFbD"
                    "qqK5I6Ds0VKGmkjvUSibcAlKfC67kEzmA0+lmqp8TxUie2+km+ftJPZAY"
                    "BFQsJ0BXxzH+q4yUQ8QCM")
ST_P2_150000_LINE = (
    "$dashlane6$*pbkdf2-sha256*150000*0*0*95843957d128519136a712d995590380*031e08"
    "8c78075fee36576027b6720cb7*784d62eb2c736456fce692a5f96c251e2717edd34addabaeb"
    "10ecc9780dbc302*8db1cbbdef4a6bfa4242fff89210eb1a9afe72456c3aaa2b923a0ecd1528"
    "69a48ef51289b70094a7c2ebb904ce6034fa59aaa7c4f15227b6fa49be7ed24f640601150b09"
    "d015f1cc7faae32510f1008c")
ST_P4_SALT24_B64 = ("JDEkcGJrZGYyJDI0JDIwMDAwMCRzaGEyNTYkYWVzMjU2JGNiY2htYWMkMTYk"
                    "TT1WmljV8Cb/7qL93Zi83XeCi8a4CrbtxlpTH83XAqZbRNjtGMKU25uVT"
                    "/i73VFQiWSV4WdWOVzOqrW/xXckmiLDdSQU2hiaU7yvnVnPEUaqvjfNsK"
                    "63ZF2t5st6nHYczk+VLpcnPiB8cWnwq4PhugrL9HBWIh+0K1afBaJxD4b"
                    "Kw8pkbyZV2A==")
ST_P4_SALT24_LINE = (
    "$dashlane6$*pbkdf2-sha256*200000*0*0*4d3d569a58d5f026ffeea2fddd98bcdd77828bc"
    "6b80ab6ed*c65a531fcdd702a65b44d8ed18c294db*9b954ff8bbdd5150896495e16756395cc"
    "eaab5bfc577249a22c3752414da189a*53bcaf9d59cf1146aabe37cdb0aeb7645dade6cb7a9c"
    "761cce4f952e97273e207c7169f0ab83e1ba0acbf47056221fb42b569f05a2710f86cac3ca64"
    "6f2655d8")

# 40-byte structured-clone blob header from a live Firefox profile sample
# (extract_json_value finds the JSON positionally)
FF_IDB_HEADER = bytes.fromhex(
    "f021040300010104f1ff0106540800ff"
    "ff050000800400ffff7661756c740000"
    "00b9100910f4c710")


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


def _write_idb_db(path, records, raw=False):
    """Synthetic Firefox IndexedDB sqlite (object_store 'store') holding
    the given {key_name: json_value} records — Firefox-path fixture. With
    raw=True the value is stored as a bare string (the structured-clone
    single-string shape of the live Firefox localKey capture, which only
    _sc_string_value can read) instead of a JSON-encoded string."""
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE object_store "
                    "(id INTEGER PRIMARY KEY, name TEXT)")
        con.execute("CREATE TABLE object_data (key BLOB PRIMARY KEY, "
                    "data BLOB)")
        con.execute("INSERT INTO object_store (name) VALUES ('store')")
        for name, value in records.items():
            key = b"0" + bytes(b + 1 for b in name.encode())
            payload = value.encode() if raw else json.dumps(value).encode()
            blob = FF_IDB_HEADER + payload + b"\x00" * 8 + b"\x13\x00\xff\xff"
            con.execute("INSERT INTO object_data (key, data) "
                        "VALUES (?, ?)", (key, blob))
        con.commit()
    finally:
        con.close()


def _write_cli_db(path, rows):
    """Synthetic dashlane-cli userdata.db with the real 'device' schema;
    rows = (login, localKeyEncrypted, authenticationMode)."""
    con = sqlite3.connect(path)
    try:
        con.execute(
            "CREATE TABLE device ("
            "login VARCHAR(255) PRIMARY KEY, version VARCHAR(255) NOT NULL,"
            "accessKey VARCHAR(255) NOT NULL,"
            "secretKeyEncrypted VARCHAR(255) NOT NULL,"
            "masterPasswordEncrypted VARCHAR(255),"
            "shouldNotSaveMasterPassword BIT NOT NULL,"
            "localKeyEncrypted VARCHAR(255) NOT NULL,"
            "autoSync BIT NOT NULL,"
            "userPresenceVerification VARCHAR(255) NOT NULL,"
            "authenticationMode VARCHAR(255), serverKeyEncrypted VARCHAR(255))")
        for login, local_key, auth_mode in rows:
            con.execute(
                "INSERT INTO device VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (login, "6.2500.0", "ak", "sk", None, 1, local_key, 1,
                 "none", auth_mode, None))
        con.commit()
    finally:
        con.close()


def self_test():
    import tempfile  # noqa: F811  (local import mirrors legacy style)

    # ------------------------------------------------ legacy (34900) block
    line, detail = parse_dashlane_blob(ST_AES_BLOB)
    assert line == ST_AES_LINE, line
    assert "AES" in detail
    line, detail = parse_dashlane_blob(
        bytes.fromhex(ST_DASH_SALT_HEX) + b"KWC3" + b"\x42" * 220)
    assert line == ST_DASH_LINE, line
    assert "KWC3" in detail

    for bad in (b"", b"\x00" * 31, b"\x00" * 40):
        try:
            parse_dashlane_blob(bad)
            raise AssertionError("short blob accepted")
        except ValueError:
            pass

    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "settings.aes"), "wb") as f:
            f.write(ST_AES_BLOB + b"\x77" * 300)  # tail beyond 256 ignored
        with open(os.path.join(td, "backup.dash"), "wb") as f:
            f.write(ST_DASH_TEXT)
        with open(os.path.join(td, "tiny.aes"), "wb") as f:
            f.write(b"\x00" * 20)  # too short -> note, not a line
        res = scan_dir(td)
    hashes = sorted(h["hash"] for h in res["hashes"])
    assert hashes == sorted([ST_AES_LINE, ST_DASH_LINE]), res
    assert all(h["mode"] == MODE_DASHLANE for h in res["hashes"])

    with tempfile.TemporaryDirectory() as td:
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"]

    # --------------------------------- modern: blob parsing + prefix params
    one = parse_localkey_blob(base64.b64decode(ST_EXT_ARGON2D_B64),
                              "user@example.com", [])
    assert one and one[0] == MODE_DL6_ARGON2D and one[1] == ST_EXT_ARGON2D_LINE, one
    one = parse_localkey_blob(base64.b64decode(ST_EXT_PBKDF2_B64),
                              "user@example.com", [])
    assert one and one[0] == MODE_DL6_PBKDF2 and one[1] == ST_EXT_PBKDF2_LINE, one
    one = parse_localkey_blob(bytes.fromhex(ST_APPLE_RAW_HEX),
                              "user@example.com", [])
    assert one and one[0] == MODE_DL6_ARGON2D and one[1] == ST_APPLE_RAW_LINE, one
    one = parse_localkey_blob(base64.b64decode(ST_CLI_B64),
                              "research@example.com", [])
    assert one and one[0] == MODE_DL6_ARGON2D and one[1] == ST_CLI_LINE, one

    # params travel in the marker: a non-default argon2d set must land in
    # the line exactly as written (no hardcoding)
    body = bytes(16) + bytes(16) + bytes(32) + bytes(32)
    blob = b"$1$argon2d$16$2$1024$1$aes256$cbchmac$16$" + body
    one = parse_localkey_blob(blob, "user@example.com", [])
    exp = ("$dashlane6$*argon2d*2*1024*1*" + "00" * 16 + "*" + "00" * 16
           + "*" + "00" * 32 + "*" + "00" * 32)
    assert one and one[0] == MODE_DL6_ARGON2D and one[1] == exp, one
    blob = b"$1$pbkdf2$16$150000$sha256$aes256$cbchmac$16$" + body
    one = parse_localkey_blob(blob, "user@example.com", [])
    exp = ("$dashlane6$*pbkdf2-sha256*150000*0*0*" + "00" * 16 + "*"
           + "00" * 16 + "*" + "00" * 32 + "*" + "00" * 32)
    assert one and one[0] == MODE_DL6_PBKDF2 and one[1] == exp, one

    # audit vectors: non-default t/m/p, max ct (192), salt != 16, pbkdf2
    # iteration variants — all GPU-cracked on the server
    for b64, mode, line in (
            (ST_A2_T5_M65536_P4_B64, MODE_DL6_ARGON2D, ST_A2_T5_M65536_P4_LINE),
            (ST_A3_T2_M1024_P1_B64, MODE_DL6_ARGON2D, ST_A3_T2_M1024_P1_LINE),
            (ST_A6_T3_SALT32_B64, MODE_DL6_ARGON2D, ST_A6_T3_SALT32_LINE),
            (ST_P2_150000_B64, MODE_DL6_PBKDF2, ST_P2_150000_LINE),
            (ST_P4_SALT24_B64, MODE_DL6_PBKDF2, ST_P4_SALT24_LINE)):
        one = parse_localkey_blob(base64.b64decode(b64), "user@example.com", [])
        assert one and one[0] == mode and one[1] == line, (b64, one)

    # module-contract guards: these must skip with a note, never emit a
    # line the modules would reject
    body48 = bytes(16) + bytes(16) + bytes(32) + bytes(48)
    for bad_blob, frag in (
            (b"$1$argon2d$16$3$32768$33$aes256$cbchmac$16$" + body48, "p=33"),
            (b"$1$argon2d$16$0$32768$2$aes256$cbchmac$16$" + body48, "t=0"),
            (b"$1$argon2d$16$3$32768$2$aes256$cbchmac$12$"
             + bytes(16) + bytes(12) + bytes(32) + bytes(48), "ivLen 12"),
            (b"$1$argon2d$4$3$32768$2$aes256$cbchmac$16$"
             + bytes(4) + bytes(16) + bytes(32) + bytes(48), "salt/iv length"),
            (b"$1$argon2d$16$3$32768$2$aes256$cbchmac$16$"
             + bytes(16) + bytes(16) + bytes(32) + bytes(208), "too long"),
            (b"$1$pbkdf2$16$500$sha256$aes256$cbchmac$16$" + body48, "500")):
        notes = []
        one = parse_localkey_blob(bad_blob, "x@y.z", notes)
        assert one is None and notes and any(frag in n for n in notes), \
            (frag, one, notes)

    # one verifier per (mode, params, salt): the extension and macOS
    # records of one account share the derivation salt
    assert _verifier_key(ST_EXT_ARGON2D_LINE, MODE_DL6_ARGON2D) == \
        _verifier_key(ST_APPLE_RAW_LINE, MODE_DL6_ARGON2D)
    assert _verifier_key(ST_CLI_LINE, MODE_DL6_ARGON2D) != \
        _verifier_key(ST_EXT_ARGON2D_LINE, MODE_DL6_ARGON2D)
    assert _verifier_key(ST_EXT_PBKDF2_LINE, MODE_DL6_PBKDF2) != \
        _verifier_key(ST_EXT_ARGON2D_LINE, MODE_DL6_ARGON2D)

    # skip-with-note cases
    notes = []
    blob = b"$1$pbkdf2$16$200000$sha512$aes256$cbchmac$16$" + body
    assert parse_localkey_blob(blob, "x@y.z", notes) is None and notes
    notes = []
    assert parse_localkey_blob(
        b"$1$noderivation$aes256$cbchmac64$16$" + bytes(96), "x@y.z",
        notes) is None and notes
    notes = []
    assert parse_localkey_blob(bytes(32) + b"KWC3" + bytes(64), "x@y.z",
                               notes) is None and notes  # legacy KWC3
    notes = []
    assert parse_localkey_blob(b"$1$argon2d$16$3$32768$2$aes256$cbchmac$16$"
                               + bytes(20), "x@y.z", notes) is None and notes
    notes = []
    assert parse_localkey_blob(b"total junk", "x@y.z", notes) is None
    assert not notes  # unrecognized non-Dashlane bytes stay silent

    # ----------------- modern: extension storage through a synthetic .log
    # localStorage shape: '_<origin>\x00\x01<name>' + 0x01-prefixed utf8
    ls_key = (b"_chrome-extension://" + DASHLANE_EXTENSION_ID.encode()
              + b"\x00\x01user@gmail.com.localKey.v1")
    # a second account with non-default KDF params (audit vector)
    ls_key2 = (b"_chrome-extension://" + DASHLANE_EXTENSION_ID.encode()
               + b"\x00\x01audit2@gmail.com.localKey.v1")
    # chrome.storage.local shape: plain name + 0x01-prefixed JSON string
    les_key = b"user@gmail.com.localKey.v1"
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (ls_key, b"\x01" + ST_EXT_ARGON2D_B64.encode()),
            (ls_key2, b"\x01" + ST_A2_T5_M65536_P4_B64.encode()),
            (les_key, b"\x01" + json.dumps(ST_EXT_PBKDF2_B64).encode()),
            (b"user@gmail.com.localSettings.v1",
             b"\x01not-a-localkey-record"),
            (b"user@gmail.com.localKey.v1.clear",
             b"\x01" + ST_EXT_ARGON2D_B64.encode()),  # test-account twin
            (b"broken@gmail.com.localKey.v1", b"\x01!!!not-base64!!!"),
            (b"device.localKeyEncrypted", b"\x01" + ST_CLI_B64.encode()),
        ])
        res = scan_leveldb_dir(db)
    hashes = {e["hash"]: e["mode"] for e in res["hashes"]}
    assert hashes == {ST_EXT_ARGON2D_LINE: MODE_DL6_ARGON2D,
                      ST_EXT_PBKDF2_LINE: MODE_DL6_PBKDF2,
                      ST_A2_T5_M65536_P4_LINE: MODE_DL6_ARGON2D}, res
    assert "bad base64" in (res["note"] or ""), res["note"]

    # les-parent wrapper over two extension-id dirs
    with tempfile.TemporaryDirectory() as td:
        les = os.path.join(td, LES_NAME)
        d1 = os.path.join(les, DASHLANE_EXTENSION_ID)
        d2 = os.path.join(les, "someotherextensionid12345678")
        os.makedirs(d1)
        os.makedirs(d2)
        _write_log(os.path.join(d1, "000003.log"), [
            (les_key, b"\x01" + json.dumps(ST_EXT_PBKDF2_B64).encode()),
        ])
        _write_log(os.path.join(d2, "000003.log"), [
            (b"unrelated", b"\x01" + json.dumps({"a": 1}).encode()),
        ])
        res = scan_les_parent(les)
    assert [e["hash"] for e in res["hashes"]] == [ST_EXT_PBKDF2_LINE], res

    # ------------- discovery probe: only real candidates reach the menu
    with tempfile.TemporaryDirectory() as td:
        # a browser-profile Local Storage dir WITH a localKey record
        good_ls = os.path.join(td, "Google", "Chrome", "User Data",
                               "Default", "Local Storage", "leveldb")
        os.makedirs(good_ls)
        _write_log(os.path.join(good_ls, "000003.log"), [
            (ls_key, b"\x01" + ST_EXT_ARGON2D_B64.encode()),
        ])
        # an unrelated app's Local Storage dir WITHOUT any localKey record
        bad_ls = os.path.join(td, "SomeOtherApp", "Local Storage",
                              "leveldb")
        os.makedirs(bad_ls)
        _write_log(os.path.join(bad_ls, "000003.log"), [
            (b"_https://example.com\x00\x01settings", b"\x01{}"),
        ])
        # Local Extension Settings: the Dashlane id (hit) + an unrelated
        # extension id (miss)
        les = os.path.join(td, "Google", "Chrome", "User Data", "Default",
                           LES_NAME)
        d_hit = os.path.join(les, DASHLANE_EXTENSION_ID)
        d_miss = os.path.join(les, "someotherextensionid12345678")
        os.makedirs(d_hit)
        os.makedirs(d_miss)
        _write_log(os.path.join(d_hit, "000003.log"), [
            (les_key, b"\x01" + json.dumps(ST_EXT_PBKDF2_B64).encode()),
        ])
        _write_log(os.path.join(d_miss, "000003.log"), [
            (b"unrelated", b"\x01" + json.dumps({"a": 1}).encode()),
        ])
        assert probe_leveldb_dir(good_ls)[0] == "user@gmail.com"
        assert probe_leveldb_dir(bad_ls) is None
        assert probe_leveldb_dir(d_hit)[0] == "user@gmail.com"
        assert probe_leveldb_dir(d_miss) is None
        # a dir without localKey records must NOT appear among candidates
        stores = [s for s in find_stores(roots=[td])
                  if s["path"].startswith(td)]
        paths = {s["path"] for s in stores}
        assert paths == {good_ls, d_hit}, stores
        assert all("user@gmail.com" in s["where"] for s in stores), stores

    # ----------------- modern: macOS FiberSessions raw localKey file
    with tempfile.TemporaryDirectory() as td:
        fiber = os.path.join(td, "FiberSessions")
        session = os.path.join(fiber,
                               "user@example.com".encode().hex())
        os.makedirs(session)
        with open(os.path.join(session, "localKey"), "wb") as f:
            f.write(bytes.fromhex(ST_APPLE_RAW_HEX))
        with open(os.path.join(session, "info.json"), "w") as f:
            f.write("{}")
        # second session: non-default params + max-size ct (audit vector)
        session2 = os.path.join(fiber,
                                "audit3@example.com".encode().hex())
        os.makedirs(session2)
        with open(os.path.join(session2, "localKey"), "wb") as f:
            f.write(base64.b64decode(ST_A3_T2_M1024_P1_B64))
        res = scan_fiber_dir(fiber)
    hashes = sorted(e["hash"] for e in res["hashes"])
    assert hashes == sorted([ST_APPLE_RAW_LINE, ST_A3_T2_M1024_P1_LINE]), res
    assert all(e["mode"] == MODE_DL6_ARGON2D for e in res["hashes"])

    # ----------------- modern: dashlane-cli sqlite (stdlib sqlite3)
    with tempfile.TemporaryDirectory() as td:
        db_path = os.path.join(td, "userdata.db")
        _write_cli_db(db_path, [
            ("research@example.com", ST_CLI_B64, "email_token"),
            ("audit-p2@example.com", ST_P2_150000_B64, "email_token"),
            ("otp2@example.com", ST_CLI_B64, "totp_login"),
            ("sso@example.com", ST_CLI_B64, "sso"),
        ])
        res = scan_cli_db(db_path)
    hashes = sorted(e["hash"] for e in res["hashes"])
    assert hashes == sorted([ST_CLI_LINE, ST_P2_150000_LINE]), res
    modes = {e["hash"]: e["mode"] for e in res["hashes"]}
    assert modes[ST_CLI_LINE] == MODE_DL6_ARGON2D
    assert modes[ST_P2_150000_LINE] == MODE_DL6_PBKDF2
    assert "otp2@example.com" in (res["note"] or ""), res["note"]
    assert "sso@example.com" in (res["note"] or ""), res["note"]

    # ----------------- modern: Firefox IndexedDB chrome.storage path
    with tempfile.TemporaryDirectory() as td:
        profile = os.path.join(td, "profile.default")
        idb = os.path.join(profile, "storage", "default",
                           "moz-extension+++fake-uuid", "idb")
        os.makedirs(idb)
        _write_idb_db(os.path.join(idb, "store.sqlite"), {
            "user@gmail.com.localKey.v1": ST_EXT_ARGON2D_B64,
        })
        res = scan_firefox_profile(profile)
    assert [e["hash"] for e in res["hashes"]] == [ST_EXT_ARGON2D_LINE], res

    # Firefox structured-clone SINGLE-STRING shape (the live capture's
    # shape): the value is a bare string, not JSON — only _sc_string_value
    # can read it
    with tempfile.TemporaryDirectory() as td:
        profile = os.path.join(td, "profile.default")
        idb = os.path.join(profile, "storage", "default",
                           "moz-extension+++fake-uuid2", "idb")
        os.makedirs(idb)
        _write_idb_db(os.path.join(idb, "store.sqlite"), {
            "audit3@gmail.com.localKey.v1": ST_A3_T2_M1024_P1_B64,
        }, raw=True)
        res = scan_firefox_profile(profile)
    assert [e["hash"] for e in res["hashes"]] == [ST_A3_T2_M1024_P1_LINE], res

    # ----------------- modern: manual localKey file (raw + base64 text)
    with tempfile.TemporaryDirectory() as td:
        raw = os.path.join(td, "localKey")
        with open(raw, "wb") as f:
            f.write(bytes.fromhex(ST_APPLE_RAW_HEX))
        res = scan_localkey_file(raw)
        assert [e["hash"] for e in res["hashes"]] == [ST_APPLE_RAW_LINE], res
        txt = os.path.join(td, "record.txt")
        with open(txt, "w") as f:
            f.write(ST_CLI_B64 + "\n")
        res = scan_localkey_file(txt)
        assert [e["hash"] for e in res["hashes"]] == [ST_CLI_LINE], res
        # non-16 salt (audit vector) through the base64-text shape
        txt2 = os.path.join(td, "record2.txt")
        with open(txt2, "w") as f:
            f.write(ST_A6_T3_SALT32_B64 + "\n")
        res = scan_localkey_file(txt2)
        assert [e["hash"] for e in res["hashes"]] == [ST_A6_T3_SALT32_LINE], res

    # ----------------- modern: generic folder + empty dirs, no crashes
    with tempfile.TemporaryDirectory() as td:
        res = scan_generic_dir(td)
    assert res["hashes"] == [] and res["note"]
    with tempfile.TemporaryDirectory() as td:
        res = scan_leveldb_dir(td)
    assert res["hashes"] == [] and res["note"]

    with tempfile.TemporaryDirectory() as td:
        session = os.path.join(td, "FiberSessions",
                               "user@example.com".encode().hex())
        os.makedirs(session)
        with open(os.path.join(session, "localKey"), "wb") as f:
            f.write(bytes.fromhex(ST_APPLE_RAW_HEX))
        with open(os.path.join(td, "settings.aes"), "wb") as f:
            f.write(ST_AES_BLOB)
        res = scan_generic_dir(td)
    hashes = {e["hash"] for e in res["hashes"]}
    assert hashes == {ST_APPLE_RAW_LINE, ST_AES_LINE}, res

    # ----------------- path sniffing for --dir / Manual
    with tempfile.TemporaryDirectory() as td:
        aes = os.path.join(td, "x.aes")
        with open(aes, "wb") as f:
            f.write(ST_AES_BLOB)
        assert targets_from_path(aes)[0]["kind"] == "legacy-file"
        db_path = os.path.join(td, "userdata.db")
        _write_cli_db(db_path, [])
        assert targets_from_path(db_path)[0]["kind"] == "cli"
        raw = os.path.join(td, "localKey")
        with open(raw, "wb") as f:
            f.write(bytes.fromhex(ST_APPLE_RAW_HEX))
        assert targets_from_path(raw)[0]["kind"] == "localkey-file"

    print("self-test OK")


# ---------------------------------------------------------------- main

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract Dashlane master-password hashes: modern "
                    "Dashlane 6+ records (modes 90063/90064) and legacy "
                    "Dashlane 4-era files (mode 34900). Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific record FILE (localKey, "
                             "userdata.db, .aes/.dash) or a folder instead "
                             "of the interactive menu")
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
            print("error: nothing to scan at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No Dashlane storage detected on this machine.")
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
            targets = find_stores()
            if not targets:
                print("No Dashlane storage detected on this machine (no "
                      "browser extension data, no app container, no "
                      "dashlane-cli database, no legacy files).")
                print("If Dashlane IS installed here, close the browser "
                      "completely and run again — locked files can hide "
                      "it. If your Dashlane data lives on another "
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

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            result = route_scan(t)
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
        print("Accounts that log in with SSO, a security key, or a "
              "one-time code at every login (OTP2) keep part of the key "
              "on Dashlane's server — there is nothing offline to crack. "
              "Otherwise, contact us — we will guide you through a manual "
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
        print("note: skipped %d additional localKey record(s) for account(s) "
              "already covered above — every client of one account seals its "
              "localKey under the same derivation salt, so one verifier per "
              "account is enough (and hashcat refuses same-salt duplicates)"
              % dropped_verifier_dupes, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
