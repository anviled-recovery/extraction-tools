#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""1Password extractor — emits stock hashcat lines for legacy local vaults.

AgileKeychain (*.agilekeychain, mode 6600): the master key lives in
data/default/encryptionKeys.js; each entry's "data" is base64 of an
OpenSSL blob "Salted__" + 8-byte salt + 1040-byte ciphertext, encrypted
with PBKDF2-HMAC-SHA1 (entry "iterations") -> AES-128-CBC. Emitted line
(module_06600 decode contract):

  <iterations>:<salt hex16>:<ciphertext hex2080>

OPVault (*.opvault, mode 8200): default/profile.js holds "salt" (base64,
16 bytes), "iterations" (PBKDF2-HMAC-SHA512) and "masterKey", a base64
opdata01 blob whose last 32 bytes are an HMAC-SHA256 over the rest — the
blob alone verifies the password. Emitted line (module_08200 contract):

  <hmac hex64>:<salt hex32>:<iterations>:<opdata01-without-hmac hex>

1Password 8 keeps no crackable local vault (cloud-first) — nothing to
extract there; this tool covers legacy local vaults only.
"""

import argparse
import base64
import binascii
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import threading

MODE_AGILEKEYCHAIN = 6600
MODE_OPVAULT = 8200
OUTPUT_NAME = "1password-hash.txt"

MAX_DEPTH = 5
SKIP_DIRS = {
    "cache", "caches", "cache2", "cachestorage", "code cache", "gpucache",
    "shadercache", "dawngraphitecache", "dawnwebglcache", "service worker",
    "temp", "tmp", "crashpad", "node_modules", "$recycle.bin",
    "system volume information",
}

AGILE_MAGIC = b"Salted__"
AGILE_BLOB_LEN = 8 + 8 + 1040          # magic + salt + ciphertext
OPDATA_MAGIC = b"opdata01"
OPDATA_LEN_MIN = 8 + 8 + 16 + 16 + 32  # magic + plen + iv + 1 block + hmac
OPDATA_DATA_MAX = 1024                 # module_08200: data token <= 2048 hex


# ------------------------------------------------------------------ hashing

def format_agilekeychain(iterations, salt, ciphertext):
    """<iterations>:<salt hex16>:<cipher hex2080> (hashcat mode 6600)."""
    return "%d:%s:%s" % (iterations, salt.hex(), ciphertext.hex())


def format_opvault(hmac_part, salt, iterations, data):
    """<hmac hex64>:<salt hex32>:<iterations>:<data hex> (mode 8200)."""
    return "%s:%s:%d:%s" % (hmac_part.hex(), salt.hex(), iterations,
                            data.hex())


# ---------------------------------------------------------------- extraction

def _json_object(text):
    """Parse a .js file that holds a JSON object, tolerating a leading
    'var name =' wrapper. -> dict or None."""
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        return None
    try:
        obj = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def parse_agilekeychain(keys_obj, notes):
    """encryptionKeys.js object -> [(hash_line, label)]."""
    entries = keys_obj.get("list")
    if not isinstance(entries, list):
        notes.append("encryptionKeys.js has no key list")
        return []
    out = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        level = entry.get("level") or entry.get("identifier") or "key"
        data_b64 = entry.get("data")
        iterations = entry.get("iterations")
        if not isinstance(data_b64, str) or not isinstance(iterations, int):
            notes.append("key entry %s misses data/iterations - skipped"
                         % level)
            continue
        if iterations < 1:
            notes.append("key entry %s has no usable iteration count - "
                         "skipped" % level)
            continue
        try:
            blob = base64.b64decode(data_b64, validate=True)
        except (binascii.Error, ValueError):
            notes.append("key entry %s: data is not valid base64 - skipped"
                         % level)
            continue
        if len(blob) != AGILE_BLOB_LEN or blob[:8] != AGILE_MAGIC:
            notes.append("key entry %s: unexpected blob (%d bytes, no "
                         "Salted__ header) - skipped" % (level, len(blob)))
            continue
        salt, ciphertext = blob[8:16], blob[16:]
        out.append((format_agilekeychain(iterations, salt, ciphertext),
                    "AgileKeychain master key (%s, %d iterations)"
                    % (level, iterations)))
    return out


def parse_opvault_profile(profile, notes):
    """profile.js object -> [(hash_line, label)]."""
    missing = [k for k in ("salt", "masterKey", "iterations")
               if k not in profile]
    if missing:
        notes.append("profile.js misses %s" % ", ".join(missing))
        return []
    try:
        salt = base64.b64decode(profile["salt"], validate=True)
        blob = base64.b64decode(profile["masterKey"], validate=True)
        iterations = int(profile["iterations"])
    except (binascii.Error, ValueError, TypeError):
        notes.append("profile.js fields are malformed (bad base64 or "
                     "iteration count)")
        return []
    if len(salt) != 16:
        notes.append("the salt is %d bytes, mode 8200 needs 16"
                     % len(salt))
        return []
    if iterations < 1:
        notes.append("the iteration count is unusable")
        return []
    if blob[:8] != OPDATA_MAGIC:
        notes.append("the master key does not start with opdata01 - "
                     "unknown vault format")
        return []
    if len(blob) < OPDATA_LEN_MIN or (len(blob) - 32) % 16 != 0:
        notes.append("the master key blob has an unexpected size (%d "
                     "bytes)" % len(blob))
        return []
    data = blob[:-32]
    if len(data) > OPDATA_DATA_MAX:
        notes.append("the master key blob is too large for hashcat mode "
                     "8200 (%d bytes)" % len(blob))
        return []
    label = "OPVault master key (%s, %d iterations)" % (
        profile.get("profileName") or profile.get("uuid") or "profile",
        iterations)
    return [(format_opvault(blob[-32:], salt, iterations, data), label)]


def vault_kind(path):
    """-> 'agile' | 'opvault' | None for a vault folder (or loose file)."""
    if os.path.isfile(path):
        name = os.path.basename(path)
        if name == "encryptionKeys.js":
            return "agile"
        if name == "profile.js":
            return "opvault"
        return None
    if not os.path.isdir(path):
        return None
    if os.path.isfile(os.path.join(path, "data", "default",
                                   "encryptionKeys.js")) \
            or os.path.isfile(os.path.join(path, "encryptionKeys.js")):
        return "agile"
    if os.path.isfile(os.path.join(path, "default", "profile.js")) \
            or os.path.isfile(os.path.join(path, "profile.js")):
        return "opvault"
    return None


def _first_existing(path, candidates):
    for rel in candidates:
        c = os.path.join(path, rel)
        if os.path.isfile(c):
            return c
    return None


def scan_vault(path):
    """Scan one vault folder (or a direct .js file). -> {'hashes', 'note'}.
    Read-only: the small .js files are only read, never written."""
    kind = vault_kind(path)
    found, notes = [], []
    if kind == "agile":
        f = path if os.path.isfile(path) else _first_existing(path, [
            os.path.join("data", "default", "encryptionKeys.js"),
            "encryptionKeys.js"])
        obj = _json_object(_read_text(f) or "")
        if obj is None:
            notes.append("%s: encryptionKeys.js is not readable JSON" % f)
        else:
            for line, label in parse_agilekeychain(obj, notes):
                found.append({"hash": line, "mode": MODE_AGILEKEYCHAIN,
                              "where": label})
    elif kind == "opvault":
        f = path if os.path.isfile(path) else _first_existing(path, [
            os.path.join("default", "profile.js"), "profile.js"])
        obj = _json_object(_read_text(f) or "")
        if obj is None:
            notes.append("%s: profile.js is not readable JSON" % f)
        else:
            for line, label in parse_opvault_profile(obj, notes):
                found.append({"hash": line, "mode": MODE_OPVAULT,
                              "where": label})
    note = None
    if not found and not notes:
        note = ("%s: no 1Password vault found (no .agilekeychain or "
                ".opvault structure here)" % path)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    return {"hashes": found, "note": note}


# ---------------------------------------------------------------- discovery

def _candidate_roots():
    """Directories worth walking for *.agilekeychain / *.opvault folders."""
    system = platform.system()
    home = os.path.expanduser("~")
    roots = [home,
             os.path.join(home, "Documents"),
             os.path.join(home, "Desktop"),
             os.path.join(home, "Dropbox")]
    for env in ("OneDrive", "OneDriveCommercial", "OneDriveConsumer"):
        if os.environ.get(env):
            roots.append(os.environ[env])
    try:
        for e in os.scandir(home):
            if e.is_dir(follow_symlinks=False) \
                    and e.name.lower().startswith(("onedrive", "dropbox")):
                roots.append(e.path)
    except OSError:
        pass
    if system == "Windows":
        la = os.environ.get("LOCALAPPDATA",
                            os.path.join(home, "AppData", "Local"))
        ra = os.environ.get("APPDATA",
                            os.path.join(home, "AppData", "Roaming"))
        roots += [os.path.join(la, "1Password"), os.path.join(ra, "1Password")]
    elif system == "Darwin":
        lib = os.path.join(home, "Library")
        asup = os.path.join(lib, "Application Support")
        try:
            for e in os.scandir(asup):
                if e.is_dir(follow_symlinks=False) \
                        and e.name.lower().startswith("1password"):
                    roots.append(e.path)
        except OSError:
            pass
        gc = os.path.join(lib, "Group Containers")
        try:
            for e in os.scandir(gc):
                if e.is_dir(follow_symlinks=False) \
                        and ("1password" in e.name.lower()
                             or "agilebits" in e.name.lower()):
                    roots.append(e.path)
        except OSError:
            pass
        roots.append(os.path.join(lib, "Mobile Documents"))
    else:
        roots.append(os.path.join(home, ".1password"))
    out, seen = [], set()
    for r in roots:
        r = os.path.normpath(r)
        if r not in seen and os.path.isdir(r):
            seen.add(r)
            out.append(r)
    return out


def _trace_paths():
    """Vault paths referenced from 1Password settings files (recent-file
    traces). Any JSON string ending in .agilekeychain/.opvault counts."""
    out = []
    for root in _candidate_roots():
        if os.path.basename(root).lower() != "1password":
            continue
        for dirpath, _dirs, files in os.walk(root):
            if dirpath.count(os.sep) - root.count(os.sep) > 3:
                continue
            for name in files:
                if not name.endswith(".json"):
                    continue
                obj = _json_object(_read_text(os.path.join(dirpath, name))
                                   or "")
                if obj is None:
                    continue
                stack = [obj]
                while stack:
                    cur = stack.pop()
                    if isinstance(cur, dict):
                        stack.extend(cur.values())
                    elif isinstance(cur, list):
                        stack.extend(cur)
                    elif isinstance(cur, str) and cur.lower().endswith(
                            (".agilekeychain", ".opvault")) \
                            and os.path.isdir(cur):
                        out.append(cur)
    return out


def find_vaults():
    """-> [{'path', 'where'}] vault folders detected on this machine."""
    found, seen = [], set()

    def add(path, where):
        path = os.path.normpath(path)
        if path in seen:
            return
        kind = vault_kind(path)
        if kind is None:
            return
        seen.add(path)
        found.append({"path": path,
                      "where": "%s (%s)" % (
                          "AgileKeychain" if kind == "agile" else "OPVault",
                          where)})

    for path in _trace_paths():
        add(path, "referenced by 1Password settings")
    for root in _candidate_roots():
        stack = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            if depth > MAX_DEPTH:
                continue
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        low = entry.name.lower()
                        if low.endswith((".agilekeychain", ".opvault")):
                            add(entry.path, entry.name)
                            continue
                        try:
                            if not entry.is_dir(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        if low not in SKIP_DIRS and not low.startswith("."):
                            stack.append((entry.path, depth + 1))
            except OSError:
                continue
    return sorted(found, key=lambda s: s["path"])


def vaults_under(path):
    """Manual/--dir target: the path itself if it is a vault, else vaults
    nested inside it (shallow)."""
    if vault_kind(path) is not None:
        return [{"path": path, "where": os.path.basename(path)}]
    if not os.path.isdir(path):
        return None
    found = []
    stack = [(path, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth >= 4:
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    low = entry.name.lower()
                    if low.endswith((".agilekeychain", ".opvault")) \
                            and vault_kind(entry.path) is not None:
                        found.append({"path": entry.path, "where": low})
                    else:
                        try:
                            if entry.is_dir(follow_symlinks=False) \
                                    and low not in SKIP_DIRS \
                                    and not low.startswith("."):
                                stack.append((entry.path, depth + 1))
                        except OSError:
                            continue
        except OSError:
            continue
    return found or None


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
            title="Select the 1Password vault folder "
                  "(.agilekeychain or .opvault)")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the vault folder path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# Synthetic fixtures, hand-computed against the module decode contracts:
#   6600: <iterations>:<salt 16 hex>:<cipher 2080 hex>
#   8200: <hmac 64 hex>:<salt 32 hex>:<iterations>:<data hex, <= 2048>
ST_A_ITER = 25000
ST_A_SALT = bytes.fromhex("d61a54f1efdfcf57")
ST_A_CT = bytes((i * 7 + 3) & 0xFF for i in range(1040))
ST_A_LINE = "25000:d61a54f1efdfcf57:" + ST_A_CT.hex()

ST_O_ITER = 40000
ST_O_SALT = bytes.fromhex("30b952120ca9a190ac673a5e12a358e4")
ST_O_BLOB = (b"opdata01" + (256).to_bytes(8, "little")
             + bytes(range(16))                  # IV
             + bytes((i * 5 + 1) & 0xFF for i in range(48))   # 3 blocks
             + bytes((i * 11 + 7) & 0xFF for i in range(32)))  # HMAC
ST_O_LINE = (ST_O_BLOB[-32:].hex() + ":"
             + "30b952120ca9a190ac673a5e12a358e4:40000:"
             + ST_O_BLOB[:-32].hex())


def self_test():
    # --- AgileKeychain record parsing -> the hand-computed mode-6600 line
    blob = AGILE_MAGIC + ST_A_SALT + ST_A_CT
    keys = {"list": [
        {"data": base64.b64encode(blob).decode(), "identifier": "A" * 32,
         "iterations": ST_A_ITER, "level": "SL5", "validation": "x"},
        {"data": "!!!not-base64!!!", "iterations": 1000, "level": "SL3"},
    ], "version": 3}
    notes = []
    out = parse_agilekeychain(keys, notes)
    assert len(out) == 1 and out[0][0] == ST_A_LINE, out
    assert notes  # the malformed SL3 entry produced a note
    assert len(ST_A_LINE.split(":")) == 3
    assert len(ST_A_LINE.split(":")[1]) == 16
    assert len(ST_A_LINE.split(":")[2]) == 2080

    # junk: missing list, wrong blob size, zero iterations
    assert parse_agilekeychain({}, []) == []
    bad = {"list": [{"data": base64.b64encode(blob[:-16]).decode(),
                     "iterations": 1000}]}
    assert parse_agilekeychain(bad, []) == []
    bad2 = {"list": [{"data": base64.b64encode(blob).decode(),
                      "iterations": 0}]}
    assert parse_agilekeychain(bad2, []) == []

    # --- OPVault record parsing -> the hand-computed mode-8200 line
    profile = {"salt": base64.b64encode(ST_O_SALT).decode(),
               "iterations": ST_O_ITER,
               "masterKey": base64.b64encode(ST_O_BLOB).decode(),
               "overviewKey": "e30=", "uuid": "UUID", "profileName": "T"}
    notes = []
    out = parse_opvault_profile(profile, notes)
    assert len(out) == 1 and out[0][0] == ST_O_LINE, out
    parts = ST_O_LINE.split(":")
    assert len(parts) == 4 and len(parts[0]) == 64 and len(parts[1]) == 32
    assert 2 <= len(parts[3]) <= 2048

    # junk: missing fields, wrong magic, odd block count
    assert parse_opvault_profile({"salt": "e30="}, []) == []
    badblob = b"notmagic" + ST_O_BLOB[8:]
    badp = dict(profile, masterKey=base64.b64encode(badblob).decode())
    assert parse_opvault_profile(badp, []) == []
    badblob2 = ST_O_BLOB[:-33]  # (len-32) not a multiple of 16
    badp2 = dict(profile, masterKey=base64.b64encode(badblob2).decode())
    assert parse_opvault_profile(badp2, []) == []

    # --- end-to-end through synthetic vault folders on disk
    with tempfile.TemporaryDirectory() as td:
        agile = os.path.join(td, "Old Backup.agilekeychain")
        os.makedirs(os.path.join(agile, "data", "default"))
        with open(os.path.join(agile, "data", "default",
                               "encryptionKeys.js"), "w") as f:
            f.write(json.dumps(keys))
        res = scan_vault(agile)
        assert [h["hash"] for h in res["hashes"]] == [ST_A_LINE], res
        assert res["hashes"][0]["mode"] == MODE_AGILEKEYCHAIN

        opv = os.path.join(td, "Primary.opvault")
        os.makedirs(os.path.join(opv, "default"))
        with open(os.path.join(opv, "default", "profile.js"), "w") as f:
            f.write("var profile=" + json.dumps(profile) + ";")
        res = scan_vault(opv)
        assert [h["hash"] for h in res["hashes"]] == [ST_O_LINE], res
        assert res["hashes"][0]["mode"] == MODE_OPVAULT

        # vaults_under finds both from the parent
        nested = vaults_under(td)
        assert nested and len(nested) == 2, nested

        # empty directory -> note, no crash
        empty = os.path.join(td, "empty")
        os.mkdir(empty)
        res = scan_vault(empty)
        assert res["hashes"] == [] and res["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract stock hashcat lines (modes 6600/8200) from "
                    "legacy local 1Password vaults. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific vault folder (or a folder "
                             "containing vaults) instead of the "
                             "interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected vault without "
                             "prompting")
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
        targets = vaults_under(args.dir)
        if targets is None:
            print("error: no 1Password vault found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_vaults()
        if not targets:
            print("No 1Password vaults detected on this machine.")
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
            targets = vaults_under(path)
            if targets is None:
                print("error: no 1Password vault found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_vaults()
            if not targets:
                print("No 1Password vaults detected on this machine.")
                print("1Password 8 keeps its vault in the cloud — only "
                      "legacy .agilekeychain/.opvault folders can be "
                      "extracted. If you have such a vault elsewhere "
                      "(backup, NAS), run again and choose Manual.")
                return 1
            options = [("All vaults found", None)] + \
                      [("%s — %s" % (s["where"], s["path"]), None)
                       for s in targets]
            choice = arrow_select("Select vault:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            result = scan_vault(t["path"])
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
              "vault(s).")
        print("If the vault is password-protected and extraction still "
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
