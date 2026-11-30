#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bitwarden desktop-app extractor.

Reads the Bitwarden desktop app's data.json and emits master-password
verifier lines: stock mode 23400 (masterKeyHash, clients up to 2026.8)
and mode 90065 (master-key-wrapped user key, 2026.9+). Offline,
read-only. For the browser extension use the Extension extractor
instead.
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

MODE_BITWARDEN = 23400
MODE_BITWARDEN2 = 90065
BW2_CT_MAX = 192
OUTPUT_NAME = "bitwarden-desktop-hash.txt"

SKIP_DIRS = {
    "cache", "caches", "cache2", "cachestorage", "code cache", "gpucache",
    "shadercache", "dawngraphitecache", "dawnwebglcache", "service worker",
    "temp", "tmp", "crashpad",
}

# ------------------------------------------------------------------ hashing

def _valid_keyhash(keyhash_b64):
    """The mode-23400 verifier: base64 of exactly 32 bytes."""
    if not isinstance(keyhash_b64, str):
        return False
    try:
        return len(base64.b64decode(keyhash_b64, validate=True)) == 32
    except (binascii.Error, ValueError):
        return False


def format_bitwarden(email, iterations, keyhash_b64):
    """$bitwarden$2*<iterations>*2*<b64 email>*<b64 keyHash> (mode 23400).
    The second iteration count is the fixed client-side stretch (2)."""
    return "$bitwarden$2*%d*2*%s*%s" % (
        iterations, base64.b64encode(email.encode("ascii")).decode("ascii"),
        keyhash_b64)


def _parse_wrapped_key(encstring):
    """Parse a master-key-wrapped user key EncString
    "2.<b64 iv16>|<b64 ct>|<b64 mac32>" (standard base64 WITH padding).
    -> ((iv, mac, data), None) or (None, reason). Never raises."""
    if not isinstance(encstring, str):
        return None, "the wrapped key is not a string"
    header = encstring.split(".")
    if len(header) != 2 or not header[0].isdigit():
        return None, "missing EncString type header"
    enc_type = int(header[0])
    if enc_type == 0:
        return None, "legacy type 0 (AES-CBC without a MAC) - cannot " \
                     "verify a password against it"
    if enc_type != 2:
        return None, "unsupported EncString type %d" % enc_type
    parts = header[1].split("|")
    if len(parts) != 3:
        return None, "expected 3 fields (iv|data|mac), found %d" \
                     % len(parts)
    try:
        iv = base64.b64decode(parts[0], validate=True)
        data = base64.b64decode(parts[1], validate=True)
        mac = base64.b64decode(parts[2], validate=True)
    except (binascii.Error, ValueError):
        return None, "bad base64"
    if len(iv) != 16:
        return None, "iv is %d bytes, expected 16" % len(iv)
    if len(mac) != 32:
        return None, "mac is %d bytes, expected 32" % len(mac)
    if not data or len(data) % 16:
        return None, "ciphertext length %d is not a multiple of 16" \
                     % len(data)
    if len(data) > BW2_CT_MAX:
        return None, "ciphertext is %d bytes, over the %d-byte module " \
                     "limit" % (len(data), BW2_CT_MAX)
    return (iv, mac, data), None


def format_bitwarden2(email, iterations, iv, mac, data):
    """$bitwarden2$*<iters>*<b64 email>*<iv hex>*<mac hex>*<ct hex>
    (mode 90065). `email` must already be normalized (trim + lowercase),
    matching the SDK's master-key derivation."""
    return "$bitwarden2$*%d*%s*%s*%s*%s" % (
        iterations, base64.b64encode(email.encode("ascii")).decode("ascii"),
        iv.hex(), mac.hex(), data.hex())


def _dedupe_key(line):
    """One verifier per (mode, KDF params, email). Every client of the
    SAME account wraps the same user key under the same derivation but
    with its own random IV, so the browser + desktop extractions of one
    account yield DIFFERENT mode-90065 lines with the SAME salt — and
    hashcat refuses multiple same-salt hashes in one run. Key those
    lines on (mode, iterations, email); everything else dedupes by the
    full line."""
    if line.startswith("$bitwarden2$*"):
        fields = line.split("*")
        if len(fields) >= 3:
            return ("90065", fields[1], fields[2])
    return ("line", line)


# ---------------------------------------------------------------- extraction

def _emit(email, iterations, keyhash_b64, label, out, notes):
    """Validate one (email, iterations, keyHash) triple and append a line."""
    if not isinstance(email, str) or not email:
        notes.append("%s: no account email - skipped" % label)
        return
    try:
        email.encode("ascii")
    except UnicodeEncodeError:
        notes.append("%s: the account email is not ASCII - skipped" % label)
        return
    if not isinstance(iterations, int) or iterations < 1:
        notes.append("%s: no usable iteration count - skipped" % label)
        return
    if not _valid_keyhash(keyhash_b64):
        notes.append("%s: the stored verifier is missing or malformed "
                     "(user is probably logged out) - skipped" % label)
        return
    out.append((format_bitwarden(email, iterations, keyhash_b64),
                "account %s (%d iterations)" % (email, iterations),
                MODE_BITWARDEN))


def _emit_unlock(email, iterations, encstring, label, out, notes):
    """Validate one 2026.9+ unlock record (the master-key-wrapped user
    key EncString) and append a mode-90065 line. The PBKDF2 salt is the
    account email, trimmed and lowercased exactly as the SDK does before
    deriving the master key (KdfDerivedKeyMaterial::derive)."""
    if not isinstance(email, str) or not email.strip():
        notes.append("%s: no account email - skipped" % label)
        return
    email = email.strip().lower()
    try:
        email.encode("ascii")
    except UnicodeEncodeError:
        notes.append("%s: the account email is not ASCII - skipped" % label)
        return
    if not isinstance(iterations, int) or iterations < 1:
        notes.append("%s: no usable iteration count - skipped" % label)
        return
    parsed, reason = _parse_wrapped_key(encstring)
    if parsed is None:
        notes.append("%s: the master-key-wrapped user key is malformed "
                     "(%s) - skipped" % (label, reason))
        return
    iv, mac, data = parsed
    out.append((format_bitwarden2(email, iterations, iv, mac, data),
                "account %s (%d iterations)" % (email, iterations),
                MODE_BITWARDEN2))


_USER_STATE_SUFFIXES = (
    "_masterPassword_masterKeyHash",             # the 23400 verifier, ≤2026.8
    "_kdfConfig_kdfConfig",                      # kdfType + iterations
    "_masterPasswordUnlock_masterPasswordUnlockKey",  # 2025-10+: wrapped user key
    "_masterPassword_masterKeyEncryptedUserKey",      # 2024-04–2026.9: same
)


def _user_state_accounts(data):
    """Group the state-provider `user_<id>_*` keys by account id.
    -> {uid: {suffix_kind: storage_key}} with kinds "hash", "kdf",
    "unlock" (the 2025-10+ {salt, kdf, masterKeyWrappedUserKey} record)
    and "wrapped" (the 2024-04–2026.9 bare masterKeyEncryptedUserKey
    EncString, same wrapped-key material without the wrapper object)."""
    accounts = {}
    for key in data:
        if not isinstance(key, str) or not key.startswith("user_"):
            continue
        for suffix in _USER_STATE_SUFFIXES:
            if key.endswith(suffix):
                uid = key[len("user_"):-len(suffix)]
                if uid:
                    kind = ("hash" if "masterKeyHash" in suffix
                            else "kdf" if "kdfConfig" in suffix
                            else "unlock" if "masterPasswordUnlock" in suffix
                            else "wrapped")
                    accounts.setdefault(uid, {})[kind] = key
                break
    return accounts


def _account_email(data, uid):
    """Email for one account id: global_account_accounts record first,
    then the mid-generation <id>.profile.email shape."""
    accounts = data.get("global_account_accounts")
    if isinstance(accounts, dict):
        info = accounts.get(uid)
        if isinstance(info, dict) and info.get("email"):
            return info["email"]
    acc = data.get(uid)
    if isinstance(acc, dict):
        prof = acc.get("profile")
        if isinstance(prof, dict):
            return prof.get("email")
    return None


def extract_from_mapping(data, notes):
    """Bitwarden storage (all generations) as a flat {key: value} mapping
    -> [(hash_line, label, mode)]. Generations (verified against
    bitwarden/clients master, see _research/bitwarden/notes.md):
    current (2024-04+, state provider): global_account_activeAccountId /
                  global_account_accounts + per-account
                  user_<id>_masterPassword_masterKeyHash (the mode-23400
                  verifier, written ≤ client 2026.8) and
                  user_<id>_kdfConfig_kdfConfig.
                  Client 2026.9+ stores only
                  user_<id>_masterPasswordUnlock_masterPasswordUnlockKey
                  (the master-key-wrapped user key — the mode-90065
                  verifier, emitted from the EncString's iv/mac/ct).
    mid  (account switch): authenticatedAccounts -> <id>.profile.{email,
                  kdfIterations, keyHash}
    old  (single account): rememberedEmail/userEmail + keyHash +
                  kdfIterations"""
    if not isinstance(data, dict):
        return []
    out = []

    # --- current generation (state-provider layout): scan EVERY account,
    # not just global_account_activeAccountId — orphaned masterKeyHash
    # values from pre-2026.9 logins can sit on any account id.
    accounts = _user_state_accounts(data)
    if accounts:
        active = data.get("global_account_activeAccountId")
        ordered = ([active] if isinstance(active, str) else []) \
            + sorted(accounts)
        seen = set()
        for uid in ordered:
            if uid in seen or uid not in accounts:
                continue
            seen.add(uid)
            keys = accounts[uid]
            email = _account_email(data, uid)
            label = "account %s" % (email or uid)
            keyhash = data.get(keys["hash"]) if "hash" in keys else None
            kdf = data.get(keys["kdf"]) if "kdf" in keys else None
            iterations = kdf.get("iterations") if isinstance(kdf, dict) \
                else None
            kdf_type = kdf.get("kdfType") if isinstance(kdf, dict) else None
            if _valid_keyhash(keyhash):
                if kdf_type == 1:
                    notes.append(
                        "account %s uses Argon2id — hashcat mode 23400 "
                        "only cracks PBKDF2 accounts, skipped"
                        % (email or uid))
                    continue
                _emit(email, iterations, keyhash, label, out, notes)
                continue
            # no usable masterKeyHash -> the 2026.9+ wrapped-key verifier
            unlock = data.get(keys["unlock"]) if "unlock" in keys else None
            wrapped = data.get(keys["wrapped"]) \
                if "wrapped" in keys else None
            if unlock is not None or wrapped is not None:
                if kdf_type == 1:
                    notes.append(
                        "account %s uses Argon2id — hashcat mode 90065 "
                        "only cracks PBKDF2 accounts, skipped"
                        % (email or uid))
                    continue
                if isinstance(unlock, dict):
                    encstring = unlock.get("masterKeyWrappedUserKey")
                    ukdf = unlock.get("kdf")
                    if not isinstance(ukdf, dict):
                        ukdf = unlock  # flattened (structured-clone) shape
                    if iterations is None:
                        iterations = ukdf.get("iterations")
                    if kdf_type is None:
                        kdf_type = ukdf.get("kdfType")
                        if kdf_type == 1:
                            notes.append(
                                "account %s uses Argon2id — hashcat mode "
                                "90065 only cracks PBKDF2 accounts, skipped"
                                % (email or uid))
                            continue
                    _emit_unlock(email, iterations, encstring, label,
                                 out, notes)
                elif unlock is not None:
                    notes.append(
                        "%s: the master-password-unlock record has an "
                        "unexpected shape - skipped" % label)
                else:
                    _emit_unlock(email, iterations, wrapped, label,
                                 out, notes)
            elif keyhash is not None:
                _emit(email, iterations, keyhash, label, out, notes)
            else:
                notes.append(
                    "%s: this Bitwarden version (2026.9+) no longer "
                    "stores the master password hash locally, and no "
                    "master-key-wrapped user key record was found "
                    "(the user is probably logged out) — skipped" % label)
        if out:
            return out

    # --- mid generation (account switch)
    acc_ids = data.get("authenticatedAccounts")
    if isinstance(acc_ids, list):
        for raw_id in acc_ids:
            if not isinstance(raw_id, str):
                continue
            uid = raw_id.strip('"')
            acc = data.get(uid)
            if not isinstance(acc, dict):
                continue
            prof = acc.get("profile")
            if not isinstance(prof, dict):
                continue
            _emit(prof.get("email"), prof.get("kdfIterations"),
                  prof.get("keyHash"), "account %s" % uid, out, notes)
        if out:
            return out

    # --- old generation (single account)
    email = data.get("rememberedEmail") or data.get("userEmail")
    if isinstance(email, str):
        email = email.strip('"')
    keyhash = data.get("keyHash")
    if isinstance(keyhash, str):
        keyhash = keyhash.strip('"')
    iterations = data.get("kdfIterations")
    if isinstance(iterations, str) and iterations.strip().isdigit():
        iterations = int(iterations.strip())
    if email or keyhash or iterations:
        _emit(email, iterations, keyhash, "single-account storage",
              out, notes)
    return out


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
    for _ in range(4):  # unwrap JSON-encoded JSON strings
        # modern Chrome serializes primitives type-tagged:
        # {"__json__": true, "value": <primitive>} — unwrap the envelope
        if isinstance(obj, dict) and obj.get("__json__") is True                 and set(obj.keys()) <= {"__json__", "value"}:
            obj = obj.get("value")
            continue
        if not isinstance(obj, str):
            break
        try:
            obj = json.loads(obj)
        except ValueError:
            break
    return obj


def _scan_records(records, where):
    """records: {key: decoded object} -> scan result dict."""
    notes = []
    found = []
    for line, label, mode in extract_from_mapping(records, notes):
        found.append({"hash": line, "mode": mode,
                      "where": "%s, %s" % (where, label)})
    note = None
    if not found and not notes:
        note = ("%s: no Bitwarden login data found (the user is probably "
                "logged out, or never logged in here)" % where)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    return {"hashes": found, "note": note}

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


def desktop_data_paths():
    """Known Bitwarden desktop data.json locations for this platform."""
    system = platform.system()
    home = os.path.expanduser("~")
    paths = []
    env_dir = os.environ.get("BITWARDEN_APPDATA_DIR")
    if env_dir:
        paths.append(os.path.join(env_dir, "data.json"))
    if system == "Windows":
        ra = os.environ.get("APPDATA",
                            os.path.join(home, "AppData", "Roaming"))
        la = os.environ.get("LOCALAPPDATA",
                            os.path.join(home, "AppData", "Local"))
        paths.append(os.path.join(ra, "Bitwarden", "data.json"))
        paths.append(os.path.join(
            la, "Packages",
            "8bitSolutionsLLC.bitwardendesktop_h4e712dmw3xyy",
            "LocalCache", "Roaming", "Bitwarden", "data.json"))
    elif system == "Darwin":
        paths.append(os.path.join(
            home, "Library", "Application Support", "Bitwarden",
            "data.json"))
        paths.append(os.path.join(
            home, "Library", "Containers", "com.bitwarden.desktop",
            "Data", "Library", "Application Support", "Bitwarden",
            "data.json"))
    else:
        paths.append(os.path.join(home, ".config", "Bitwarden",
                                  "data.json"))
        paths.append(os.path.join(home, ".var", "app",
                                  "com.bitwarden.desktop", "config",
                                  "Bitwarden", "data.json"))
        paths.append(os.path.join(home, "snap", "bitwarden", "current",
                                  ".config", "Bitwarden", "data.json"))
    out, seen = [], set()
    for p in paths:
        p = os.path.normpath(p)
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def scan_data_json(path):
    """Scan a desktop data.json. The file is only read."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {"hashes": [],
                "note": "%s: data.json is not readable JSON" % path}
    return _scan_records(data, "desktop app")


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

# ---------------------------------------------------------------- discovery

def find_stores():
    """-> [{'kind', 'path', 'where'}] Bitwarden desktop data.json files."""
    found = []
    seen = set()
    for path in desktop_data_paths():
        if os.path.isfile(path) and path not in seen:
            seen.add(path)
            found.append({"kind": "json", "path": path,
                          "where": "Bitwarden desktop app"})
    return sorted(found, key=lambda s: s["path"])


def find_all_targets():
    """Desktop storage present on this machine."""
    return find_stores()


def scan_target(target):
    return scan_data_json(target["path"])


def targets_from_path(path):
    """--dir / Manual: a data.json file, or a folder containing one."""
    if os.path.isfile(path):
        if path.lower().endswith(".json"):
            return [{"kind": "json", "path": path, "where": "data.json"}]
        return None
    if not os.path.isdir(path):
        return None
    try:
        names = {e.name for e in os.scandir(path)}
    except OSError:
        return None
    if "data.json" in names:
        return [{"kind": "json", "path": os.path.join(path, "data.json"),
                 "where": "desktop app"}]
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
            title="Select the Bitwarden storage folder")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the Bitwarden storage folder path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


ST_EMAIL = "tester@example.com"
ST_EMAIL_B64 = "dGVzdGVyQGV4YW1wbGUuY29t"
ST_KEYHASH = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="  # bytes 0..31
ST_ITER = 600000
ST_LINE = "$bitwarden$2*600000*2*dGVzdGVyQGV4YW1wbGUuY29t*" \
          "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

ST_USER_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
ST_EMAIL2 = "second@example.com"
ST_EMAIL2_B64 = "c2Vjb25kQGV4YW1wbGUuY29t"
ST_ITER2 = 100000
ST_LINE2 = "$bitwarden$2*100000*2*c2Vjb25kQGV4YW1wbGUuY29t*" \
           "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="


def _fixture_new():
    return {
        "global_account_activeAccountId": ST_USER_ID,
        "global_account_accounts": {ST_USER_ID: {"email": ST_EMAIL}},
        "user_%s_masterPassword_masterKeyHash" % ST_USER_ID: ST_KEYHASH,
        "user_%s_kdfConfig_kdfConfig" % ST_USER_ID: {
            "kdfType": 0, "iterations": ST_ITER},
    }


def _fixture_mid():
    return {
        "authenticatedAccounts": ['"%s"' % ST_USER_ID],
        ST_USER_ID: {"profile": {"email": ST_EMAIL,
                                 "kdfIterations": ST_ITER,
                                 "keyHash": ST_KEYHASH}},
    }


def _fixture_old():
    return {"rememberedEmail": ST_EMAIL, "keyHash": ST_KEYHASH,
            "kdfIterations": ST_ITER}


def _fixture_multi():
    """Current-generation keys for TWO accounts, no activeAccountId —
    the extractor must harvest both, not just the active one."""
    uid2 = "ffffffff-1111-2222-3333-444444444444"
    return {
        "global_account_accounts": {
            ST_USER_ID: {"email": ST_EMAIL},
            uid2: {"email": ST_EMAIL2}},
        "user_%s_masterPassword_masterKeyHash" % ST_USER_ID: ST_KEYHASH,
        "user_%s_kdfConfig_kdfConfig" % ST_USER_ID: {
            "kdfType": 0, "iterations": ST_ITER},
        "user_%s_masterPassword_masterKeyHash" % uid2: ST_KEYHASH,
        "user_%s_kdfConfig_kdfConfig" % uid2: {
            "kdfType": 0, "iterations": ST_ITER2},
    }


# Mode-90065 fixture constants: the realistic "alice" producer vector from
# _research/bitwarden/producer/vectors.json (selftest entry, 600000
# iterations, 80-byte ct). If the producer checkout is present, the
# self-test asserts these constants match the file byte-exact.
BW2_ST_EMAIL_RAW = "Alice.BW2Test@Example.com "  # as stored in the account record
BW2_ST_EMAIL = "alice.bw2test@example.com"       # normalized (trim+lower)
BW2_ST_ITER = 600000
BW2_ST_IV_HEX = "b85f95c4d9c88d41bef3b573cab457c6"
BW2_ST_MAC_HEX = "5b5d07b9c79107ea66fec3740bddf22877174b3b23228607ee4c7359aaaf85c3"
BW2_ST_CT_HEX = "5740fe12824be5d5304eb4582966d5a4d7216e8c1eb8b7dcdd27822bcd7cafa5fec6d86578e3eead4089523c08666d7befaf02d5139ddbe8a40143501b13ea906cf434d68e7641c44272b19fd7eda048"
BW2_ST_ENCSTRING = "2.uF+VxNnIjUG+87VzyrRXxg==|V0D+EoJL5dUwTrRYKWbVpNchboweuLfc3SeCK818r6X+xthleOPurUCJUjwIZm17768C1ROd2+ikAUNQGxPqkGz0NNaOdkHEQnKxn9ftoEg=|W10HuceRB+pm/sN0C93yKHcXSzsjIoYH7kxzWaqvhcM="
BW2_ST_LINE = "$bitwarden2$*600000*YWxpY2UuYncydGVzdEBleGFtcGxlLmNvbQ==*" \
              "b85f95c4d9c88d41bef3b573cab457c6*" \
              "5b5d07b9c79107ea66fec3740bddf22877174b3b23228607ee4c7359aaaf85c3*" \
              "5740fe12824be5d5304eb4582966d5a4d7216e8c1eb8b7dcdd27822bcd7cafa5fec6d86578e3eead4089523c08666d7befaf02d5139ddbe8a40143501b13ea906cf434d68e7641c44272b19fd7eda048"


def _check_producer_vector():
    """If the producer vectors are checked out next to the extractor repo,
    the embedded 90065 fixture constants must match them byte-exact."""
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.normpath(os.path.join(
        here, "..", "..", "_research", "bitwarden", "producer",
        "vectors.json"))
    if not os.path.isfile(path):
        return
    with open(path, "r", encoding="utf-8") as f:
        st = json.load(f)["selftest"]
    assert st["email_raw"] == BW2_ST_EMAIL_RAW, "producer email_raw drift"
    assert st["email_salt"] == BW2_ST_EMAIL, "producer email_salt drift"
    assert st["iterations"] == BW2_ST_ITER, "producer iterations drift"
    assert st["iv_hex"] == BW2_ST_IV_HEX, "producer iv drift"
    assert st["mac_hex"] == BW2_ST_MAC_HEX, "producer mac drift"
    assert st["ct_hex"] == BW2_ST_CT_HEX, "producer ct drift"
    assert st["encstring"] == BW2_ST_ENCSTRING, "producer encstring drift"
    assert st["hashline"] == BW2_ST_LINE, "producer hashline drift"


def _fixture_current():
    """2026.9+ shape: no masterKeyHash anywhere, only the
    master-key-wrapped user key — emits the mode-90065 line. The account
    record holds the RAW email (mixed case, trailing space); the line
    must carry the normalized form."""
    return {
        "global_account_activeAccountId": ST_USER_ID,
        "global_account_accounts": {ST_USER_ID: {"email": BW2_ST_EMAIL_RAW}},
        "user_%s_kdfConfig_kdfConfig" % ST_USER_ID: {
            "kdfType": 0, "iterations": BW2_ST_ITER},
        "user_%s_masterPasswordUnlock_masterPasswordUnlockKey"
        % ST_USER_ID: {
            "salt": BW2_ST_EMAIL,
            "kdf": {"kdfType": 0, "iterations": BW2_ST_ITER},
            "masterKeyWrappedUserKey": BW2_ST_ENCSTRING},
    }


def _fixture_current_variant(encstring="KEEP", kdf="KEEP",
                             drop_unlock=False, wrapped="KEEP"):
    """_fixture_current with one aspect altered (EncString edge cases,
    Argon2, missing unlock record, legacy wrapped-key fallback)."""
    base = _fixture_current()
    ukey = ("user_%s_masterPasswordUnlock_masterPasswordUnlockKey"
            % ST_USER_ID)
    if encstring != "KEEP":
        base[ukey]["masterKeyWrappedUserKey"] = encstring
    if kdf != "KEEP":
        base["user_%s_kdfConfig_kdfConfig" % ST_USER_ID] = kdf
    if drop_unlock:
        del base[ukey]
    if wrapped != "KEEP":
        base["user_%s_masterPassword_masterKeyEncryptedUserKey"
             % ST_USER_ID] = wrapped
    return base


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


FF_IDB_HEADER = bytes.fromhex(
    "f021040300010104f1ff0106540800ff"
    "ff050000800400ffff7661756c740000"
    "00b9100910f4c710")


def _write_idb_db(path, records):
    """Synthetic Firefox IndexedDB sqlite (object_store 'store') holding
    the given {key_name: json_value} records — Firefox-path fixture."""
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE object_store "
                    "(id INTEGER PRIMARY KEY, name TEXT)")
        con.execute("CREATE TABLE object_data (key BLOB PRIMARY KEY, "
                    "data BLOB)")
        con.execute("INSERT INTO object_store (name) VALUES ('store')")
        for name, value in records.items():
            key = b"0" + bytes(b + 1 for b in name.encode())
            blob = FF_IDB_HEADER + json.dumps(value).encode() \
                + b"\x00" * 8 + b"\x13\x00\xff\xff"
            con.execute("INSERT INTO object_data (key, data) "
                        "VALUES (?, ?)", (key, blob))
        con.commit()
    finally:
        con.close()


def _snappy_compress_literal(data):
    """Raw snappy stream holding `data` as one literal (test fixture)."""
    out = bytearray(_varint_bytes(len(data)))
    n = len(data)
    if n - 1 < 60:
        out.append((n - 1) << 2)
    else:
        nbytes = max(1, (n - 1).bit_length() + 7 >> 3)
        out.append((59 + nbytes) << 2)
        out += (n - 1).to_bytes(nbytes, "little")
    out += data
    return bytes(out)


ST_BW2_IV = bytes(range(16))
ST_BW2_CT = bytes(range(16, 48))
ST_BW2_MAC = bytes(range(48, 80))
import base64 as _b64mod
ST_BW2_ENCSTRING = "2.%s|%s|%s" % (
    _b64mod.b64encode(ST_BW2_IV).decode(),
    _b64mod.b64encode(ST_BW2_CT).decode(),
    _b64mod.b64encode(ST_BW2_MAC).decode())
ST_BW2_LINE = ("$bitwarden2$*600000*YnJpamVzaEBicmlqZXNoLmNv*"
               + ST_BW2_IV.hex() + "*" + ST_BW2_MAC.hex() + "*"
               + ST_BW2_CT.hex())


def self_test():
    # --- line assembly matches the hand-computed contract line
    assert format_bitwarden(ST_EMAIL, ST_ITER, ST_KEYHASH) == ST_LINE
    assert base64.b64encode(ST_EMAIL.encode("ascii")).decode() \
        == ST_EMAIL_B64
    assert base64.b64decode(ST_KEYHASH) == bytes(range(32))

    # --- 90065 line assembly matches the producer vector byte-exact
    _check_producer_vector()
    assert format_bitwarden2(BW2_ST_EMAIL, BW2_ST_ITER,
                             bytes.fromhex(BW2_ST_IV_HEX),
                             bytes.fromhex(BW2_ST_MAC_HEX),
                             bytes.fromhex(BW2_ST_CT_HEX)) == BW2_ST_LINE

    # --- every storage generation parses to the same line
    for fixture in (_fixture_new(), _fixture_mid(), _fixture_old()):
        out = extract_from_mapping(fixture, [])
        assert out and out[0][0] == ST_LINE, out

    # --- current-generation keys: every account is harvested, byte-exact
    assert base64.b64encode(ST_EMAIL2.encode("ascii")).decode() \
        == ST_EMAIL2_B64
    multi = extract_from_mapping(_fixture_multi(), [])
    assert {line for line, _label, _mode in multi} \
        == {ST_LINE, ST_LINE2}, multi

    # --- 2026.9+ shape (unlock record only): mode-90065 line, byte-exact,
    # email normalized from the account record
    out = extract_from_mapping(_fixture_current(), [])
    assert [(line, mode) for line, _label, mode in out] \
        == [(BW2_ST_LINE, MODE_BITWARDEN2)], out

    # --- legacy bare wrapped key (masterKeyEncryptedUserKey) also yields
    # the 90065 line when no unlock record/hash exists
    out = extract_from_mapping(
        _fixture_current_variant(drop_unlock=True,
                                 wrapped=BW2_ST_ENCSTRING), [])
    assert [(line, mode) for line, _label, mode in out] \
        == [(BW2_ST_LINE, MODE_BITWARDEN2)], out

    # --- EncString edge cases: note, never emit, never crash
    b64_16 = base64.b64encode(b"\x00" * 16).decode()
    b64_20 = base64.b64encode(b"\x00" * 20).decode()
    b64_32 = base64.b64encode(b"\x00" * 32).decode()
    for bad_enc, why in (
            ("0.%s|%s" % (b64_16, b64_32), "type 0"),       # no MAC
            ("7.%s" % b64_32, "type"),                     # COSE
            ("2.%s|%s" % (b64_16, b64_32), "fields"),      # mac missing
            ("2.@@@|@@@|@@@", "base64"),                   # bad base64
            ("2.%s|%s|%s" % (b64_16, b64_20, b64_32),
             "multiple of 16"),                            # ct not block-aligned
            ("2.%s|%s|%s" % (b64_32, b64_32, b64_32),
             "iv"),                                        # iv 32 bytes
            ("2.%s|%s|%s" % (b64_16, b64_32, b64_16),
             "mac"),                                       # mac 16 bytes
            ("2.%s|%s|%s" % (b64_16,
                             base64.b64encode(b"\x00" * 208).decode(),
                             b64_32), "limit"),            # ct over module cap
            (None, "not a string")):
        notes = []
        assert extract_from_mapping(
            _fixture_current_variant(encstring=bad_enc), notes) == [], why
        assert any("malformed" in n for n in notes), (why, notes)

    # --- neither masterKeyHash nor unlock/wrapped key: explicit note
    notes = []
    assert extract_from_mapping(
        _fixture_current_variant(drop_unlock=True), notes) == []
    assert any("no longer stores the master password hash" in n
               for n in notes), notes

    # --- Argon2 + unlock record: note, never emitted (90065 is PBKDF2-only)
    notes = []
    assert extract_from_mapping(_fixture_current_variant(
        kdf={"kdfType": 1, "iterations": 3, "memory": 64,
             "parallelism": 4}), notes) == []
    assert any("Argon2" in n for n in notes), notes

    # --- same-account dedupe (gotcha #47): one verifier per
    # (mode, params, email) — per-device IVs must not multiply lines
    other = BW2_ST_LINE.replace(BW2_ST_IV_HEX, "00" + BW2_ST_IV_HEX[2:])
    assert _dedupe_key(BW2_ST_LINE) == _dedupe_key(other)
    assert _dedupe_key(BW2_ST_LINE) != _dedupe_key(
        BW2_ST_LINE.replace("600000", "100000", 1))
    assert _dedupe_key(BW2_ST_LINE) != _dedupe_key(
        BW2_ST_LINE.replace("YWxpY2UuYncydGVzdEBleGFtcGxlLmNvbQ==",
                            "c2Vjb25kQGV4YW1wbGUuY29t"))
    assert _dedupe_key(ST_LINE) != _dedupe_key(ST_LINE2)
    assert _dedupe_key(ST_LINE) == _dedupe_key(ST_LINE)

    # --- Argon2 accounts are skipped with a note, never emitted
    argon = _fixture_new()
    argon["user_%s_kdfConfig_kdfConfig" % ST_USER_ID] = {
        "kdfType": 1, "iterations": 3, "memory": 64, "parallelism": 4}
    notes = []
    assert extract_from_mapping(argon, notes) == []
    assert any("Argon2" in n for n in notes), notes

    # --- junk: bad verifier length, missing iteration count
    bad = _fixture_old()
    bad["keyHash"] = base64.b64encode(b"short").decode()
    notes = []
    assert extract_from_mapping(bad, notes) == [] and notes
    bad2 = _fixture_old()
    del bad2["kdfIterations"]
    notes = []
    assert extract_from_mapping(bad2, notes) == [] and notes
    assert extract_from_mapping({"unrelated": 1}, []) == []

    # --- end-to-end: synthetic desktop data.json
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "data.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(_fixture_new(), f)
        res = scan_data_json(p)
    assert [h["hash"] for h in res["hashes"]] == [ST_LINE], res
    assert res["hashes"][0]["mode"] == MODE_BITWARDEN

    # --- end-to-end: synthetic desktop data.json, 2026.9+ unlock record
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "data.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(_fixture_current(), f)
        res = scan_data_json(p)
    assert [(h["hash"], h["mode"]) for h in res["hashes"]] \
        == [(BW2_ST_LINE, MODE_BITWARDEN2)], res

    print("self-test OK")

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract the stock hashcat line (mode 23400) from "
                    "Bitwarden desktop and browser storage. Offline, "
                    "read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific data.json / extension "
                             "storage folder instead of the interactive "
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
            print("error: no Bitwarden storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_all_targets()
        if not targets:
            print("No Bitwarden installations detected on this machine.")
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
                print("error: no Bitwarden storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_all_targets()
            if not targets:
                print("No Bitwarden installations detected on this machine.")
                print("If Bitwarden lives in a portable app or unusual "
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
