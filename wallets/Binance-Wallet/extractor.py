#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Binance Wallet extractor — emits $binance$ hashes (mode 90038).

Two wallet generations, both MetaMask browser-passworder containers
(PBKDF2-SHA256 + AES-256-GCM, salt 32 bytes, iv 16 bytes):

  era B (current "Binance Wallet", id cadiboklkpojfamcoggejbbdjcoiljjk):
      chrome.storage.local record `keyring-vault` — a JSON STRING
      {"data","iv","salt","keyMetadata":{"algorithm":"PBKDF2",
       "params":{"iterations":600000}}}
      (600000 iterations in current versions; the value is read from
      keyMetadata, default 10000 when absent)
  era A (legacy "Binance Chain Wallet", id fhbohimaelbohpjbbldcngcnapndodjp):
      records `new-vault` / `vault` — the container as a plain OBJECT,
      always 10000 iterations

The era-B plaintext is a keyring array ([{"type":"hd",...}]), the era-A
plaintext starts {"accounts":[{"id":" — those shapes are the witness; no
seed material in the hash line.

Hash grammar (our module 90038):

    $binance$[rounds=N$]<salt b64>$<iv b64>$<first 32 ct bytes b64>
"""

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import threading

MODE = 90038
OUTPUT_NAME = "binance-hash.txt"

EXTENSION_IDS = {
    "cadiboklkpojfamcoggejbbdjcoiljjk": "Binance Wallet",
    "fhbohimaelbohpjbbldcngcnapndodjp": "Binance Chain Wallet (legacy)",
}
LES_NAME = "Local Extension Settings"
DEFAULT_ROUNDS = 10000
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

RECORD_LABELS = {
    b"keyring-vault": "Binance keyring-vault (era B)",
    b"new-vault": "Binance Chain Wallet new-vault (era A)",
    b"vault": "Binance Chain Wallet vault (era A legacy)",
}


# ------------------------------------------------------------------ hashing

def format_hash(rounds, salt_b64, iv_b64, ct_bytes):
    r = "rounds=%d$" % rounds if rounds != DEFAULT_ROUNDS else ""
    return "$binance$%s%s$%s$%s" % (
        r, salt_b64, iv_b64, base64.b64encode(ct_bytes).decode("ascii"))


def derive_key(password, salt, rounds):
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", password, salt, rounds, 32)


# ---------------------------------------------------------------- extraction

def _json_layers(value):
    """Decode a chrome.storage record value: an optional 0x01 type byte,
    then JSON — possibly a JSON string inside JSON. -> object or None."""
    if isinstance(value, (dict, list)):
        return value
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
    for _ in range(2):  # unwrap a JSON-encoded JSON string
        if isinstance(obj, str):
            try:
                obj = json.loads(obj)
            except ValueError:
                break  # a plain string value, keep it
    return obj


def parse_passworder_payload(value):
    """A passworder container (JSON string or object) ->
    {data, iv, salt, data_bytes, rounds}, or None."""
    obj = _json_layers(value)
    if not isinstance(obj, dict):
        return None
    data = obj.get("data")
    iv = obj.get("iv")
    salt = obj.get("salt")
    if not (isinstance(data, str) and isinstance(iv, str)
            and isinstance(salt, str)):
        return None
    try:
        data_bytes = base64.b64decode(data, validate=True)
        iv_bytes = base64.b64decode(iv, validate=True)
        salt_bytes = base64.b64decode(salt, validate=True)
    except ValueError:
        return None
    if len(salt_bytes) != 32 or len(iv_bytes) != 16 or len(data_bytes) < 32:
        return None
    rounds = DEFAULT_ROUNDS
    km = obj.get("keyMetadata")
    if km is not None:
        if not isinstance(km, dict):
            return None
        params = km.get("params")
        if not isinstance(params, dict):
            return None
        it = params.get("iterations")
        if not isinstance(it, int) or isinstance(it, bool) or it < 1:
            return None
        rounds = it
    return {"data": data, "iv": iv, "salt": salt,
            "data_bytes": data_bytes, "rounds": rounds}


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
    """Scan a Binance extension LevelDB directory for the vault records.
    The folder is copied to a temporary directory first so a running
    browser's file locks cannot break the read."""
    pairs = []
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for key, value in leveldb_payloads(tmp):
            if not isinstance(key, bytes):
                continue
            name = key.split(b"\x00\x01")[-1]
            if name not in RECORD_LABELS:
                continue
            payload = parse_passworder_payload(value)
            if payload is not None:
                pairs.append((RECORD_LABELS[name], payload))
    entries = []
    seen = set()
    for label, payload in pairs:
        h = format_hash(payload["rounds"], payload["salt"], payload["iv"],
                        payload["data_bytes"][:32])
        if h in seen:
            continue
        seen.add(h)
        entries.append({"hash": h, "mode": MODE, "where": label})
    note = None
    if not entries:
        note = ("%s: no Binance vault records found (the wallet may be "
                "empty or never set up)" % db_dir)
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
    """-> [{'path', 'where'}] Binance extension LevelDB directories."""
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
            title="Select the Binance extension storage folder")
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
    return b"_" + b"cadiboklkpojfamcoggejbbdjcoiljjk" + b"\x00\x01" + name


# ---------------------------------------------------------------- fixtures

# GPU-verified fixtures (mode 90038, password "binance-test-1"); the blobs
# were produced by the wallets' own passworder code (module 44953 of the
# 1.28.0 crx / bncr-passworder of BEW lite 3.3.3).
ST_PASSWORD = "binance-test-1"
ST_SALT_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
ST_IV_B64 = "AAECAwQFBgcICQoLDA0ODw=="

# era B (600000 iters, keyring-vault JSON string container)
ST_CONTAINER_B = ('{"data":"vq2/A7BD3PbfktSO2nqRZPXNysVoTIp5T3sNOg6pJbj+Yql'
    'KwV9bh7iS9QmiCCZ7u+cxND8Mead725U7XpYVtVod4zZMPE2mui77A6e/4f2QDfz4SK'
    'rjkg+gfwSxEadDFYC9b9ipB9yfneWD6X2d87gh9OK8w+l+Ql4XAdjux4XX6HnLqrWh37'
    'wSZu7Splo8p+T81TuaVMMQizXo0WyR4JogPQFzeaOxgeAK9NmAL8tkuA1Z/zMJmm9jD+'
    'LThCKQRwhXleFmrbIltovE74s1Td+QN1Be/8DCKSjhXP3cjfuxpmicjQNvvH5OwrGNMd'
    'U/ZlLA71QcCMmMb3vUDcDVsFkW","iv":"AAECAwQFBgcICQoLDA0ODw==","salt":"'
    'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","keyMetadata":{"algorithm'
    '":"PBKDF2","params":{"iterations":600000}}}')
ST_LINE_B = ("$binance$rounds=600000$" + ST_SALT_B64 + "$" + ST_IV_B64
             + "$vq2/A7BD3PbfktSO2nqRZPXNysVoTIp5T3sNOg6pJbg=")

# era A (10000 iters, object container)
ST_OBJECT_A1 = {"data": "QI+hHsiAGUoBlkSenjoOG4H8zi17tx0GqZBJhITzPsOIFmj1h"
    "XcTJ2oJhKPCTNJMFmdVH67Z5NYWKBse0o5OHnLrkxJK8TJxwxBkcr9KYfGlMUblV7eOW"
    "xVEIq+G185pLDLGktbUYRUnPueihRFy5C3tzu748Tz2m029JWtob8f189CQxSmo3hHHa"
    "XQZlJZ2KwNLSHOZZEvF26FMeNcYX5QiwOkxZ+X8bUivWnOLZ2MxeQrIK/6POcqPRVv3t"
    "11BoTfua0nCOghK3xmQA6OJAK3HbWlU2V6yJY+N3GIlpO7DgxfYwihQMFo2tTJzGtUnt"
    "qsn9uAwXTCzHk04pr62LeGoGJ54Gm61xgjpV4z3mTRsjyo/UzhXSeU4d4UbVLwqvyT0I"
    "KtUYHR18xoFUsbC3O603FrVucMdjCgEr9Traxh9yW3eruxafwzvjIjqFYfLj71iUt2u4"
    "d7D+ie2OHhXN1TBi8swGWk=",
    "iv": ST_IV_B64, "salt": ST_SALT_B64}
ST_LINE_A1 = ("$binance$" + ST_SALT_B64 + "$" + ST_IV_B64
              + "$QI+hHsiAGUoBlkSenjoOG4H8zi17tx0GqZBJhITzPsM=")

# random-salt era A (GPU-cracked as well)
ST_OBJECT_A2 = {"data": "KBD5+MYatuvUwvkipohMO+q2LhjDhfjFXHFOS+emH5PZMT49u"
    "oMteph+RJzif6PdZqfXJ9hxLl0S9SXqRSHk0LGjFxVMTKICrvz2ZycegikXufc/Qua3z"
    "HIDMwjTVDCVTB7R5UniBlhLvHBftXZiIe8Gh0j1zURaFUnOo8WAX0cAoNnXC+7ILyRcs"
    "rEmipU/zPKstKWAbOeAtHuVXjCFyJFS2E4/jhZ83cqKnc+b7q6pxmdZlR9ikb9zP04rd"
    "35urGgTZ5NxDZLWaNJWbcsACfwa0e51+Htp9kEWfij41rRmof5zg+ovRhoIlDO6SyvuM"
    "5LPMQx5YBWf59zGD2HEPCkP9otKUCnVXH31Xb146HSnSV4luV3/SZhuIzurL/SnBQr0T"
    "b6CcLeQMPCEOshpdsebnzj7C2ZxmNWf96b+n57JCSAyMy5EMo9diCAnPcnFMsiWXEvrL"
    "zL1WbNGmOyzR2BGbtO2hSE=",
    "iv": "P9V4WFoD1y49k5cVtG00qw==",
    "salt": "GCKiZzsVry1I3i+WXRWlxVwDIfvO9w2FcT23xEqGUUk="}
ST_LINE_A2 = ("$binance$" + ST_OBJECT_A2["salt"] + "$" + ST_OBJECT_A2["iv"]
              + "$KBD5+MYatuvUwvkipohMO+q2LhjDhfjFXHFOS+emH5M=")

ST_PT_B_PREFIX = b'[{"type":"hd","data":{"mnemonic":"'
ST_PT_A_PREFIX = b'{"accounts":[{"id":"'


def self_test():
    # --- pure-python AES sanity: FIPS-197 AES-256 vector
    assert _AES_SBOX[0] == 0x63 and _AES_SBOX[1] == 0x7C
    assert _AES_SBOX[255] == 0x16
    rk = _aes256_key_expand(bytes(range(32)))
    assert _aes_encrypt_block(rk, bytes.fromhex("00112233445566778899aabbccddeeff")) \
        == bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")

    salt = base64.b64decode(ST_SALT_B64)
    iv = base64.b64decode(ST_IV_B64)

    # --- 1. payload parsing (both container shapes)
    pb = parse_passworder_payload(ST_CONTAINER_B)
    assert pb is not None and pb["rounds"] == 600000
    pa = parse_passworder_payload(ST_OBJECT_A1)
    assert pa is not None and pa["rounds"] == DEFAULT_ROUNDS
    # keyMetadata as JSON-string container also parses
    pb2 = parse_passworder_payload(b"\x01" + ST_CONTAINER_B.encode())
    assert pb2 is not None and pb2["rounds"] == 600000
    # rejections: missing field, bad b64, wrong salt/iv size, small data,
    # keyMetadata with bad iterations
    assert parse_passworder_payload('{"data":"%s"}' % ST_OBJECT_A1["data"]) is None
    assert parse_passworder_payload(json.dumps(
        {"data": "!!!", "iv": ST_IV_B64, "salt": ST_SALT_B64})) is None
    assert parse_passworder_payload(json.dumps(
        {"data": ST_OBJECT_A1["data"], "iv": ST_IV_B64,
         "salt": base64.b64encode(bytes(16)).decode()})) is None
    assert parse_passworder_payload(json.dumps(
        {"data": base64.b64encode(bytes(31)).decode(),
         "iv": ST_IV_B64, "salt": ST_SALT_B64})) is None
    assert parse_passworder_payload(json.dumps(
        {"data": ST_OBJECT_A1["data"], "iv": ST_IV_B64, "salt": ST_SALT_B64,
         "keyMetadata": {"algorithm": "PBKDF2",
                         "params": {"iterations": "600000"}}})) is None
    assert parse_passworder_payload("not json") is None
    assert parse_passworder_payload(None) is None

    # --- 2. full crypto chains (both deterministic fixtures)
    pt = _gcm_open(derive_key(ST_PASSWORD, salt, 600000), iv,
                   base64.b64decode(pb["data"]))
    assert pt is not None and pt.startswith(ST_PT_B_PREFIX), pt
    pt = _gcm_open(derive_key(ST_PASSWORD, salt, 10000), iv,
                   base64.b64decode(pa["data"]))
    assert pt is not None and pt.startswith(ST_PT_A_PREFIX), pt
    # wrong password / wrong round count fail the GCM tag
    assert _gcm_open(derive_key("wrong-password", salt, 600000), iv,
                     base64.b64decode(pb["data"])) is None
    assert _gcm_open(derive_key(ST_PASSWORD, salt, 10000), iv,
                     base64.b64decode(pb["data"])) is None

    # --- 3. hash lines from the fixture blobs match the GPU-cracked lines
    assert format_hash(pb["rounds"], pb["salt"], pb["iv"],
                       pb["data_bytes"][:32]) == ST_LINE_B
    assert format_hash(pa["rounds"], pa["salt"], pa["iv"],
                       pa["data_bytes"][:32]) == ST_LINE_A1
    pa2 = parse_passworder_payload(ST_OBJECT_A2)
    assert format_hash(pa2["rounds"], pa2["salt"], pa2["iv"],
                       pa2["data_bytes"][:32]) == ST_LINE_A2

    # --- grammar: $binance$[rounds=N$]salt44$iv24$ct44
    parts = ST_LINE_B.split("$")
    assert parts[0] == "" and parts[1] == "binance" and len(parts) == 6
    assert parts[2] == "rounds=600000"
    s, i, c = (base64.b64decode(f, validate=True) for f in parts[3:])
    assert len(s) == 32 and len(i) == 16 and len(c) == 32
    parts = ST_LINE_A1.split("$")
    assert len(parts) == 5
    s, i, c = (base64.b64decode(f, validate=True) for f in parts[2:])
    assert len(s) == 32 and len(i) == 16 and len(c) == 32

    # --- 4. end-to-end through a synthetic LevelDB .log
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"), [
            (_key(b"keyring-vault"), b"\x01" + ST_CONTAINER_B.encode()),
            (_key(b"new-vault"),
             b"\x01" + json.dumps(ST_OBJECT_A1).encode()),
            (_key(b"vault"), b"\x01" + json.dumps(ST_OBJECT_A2).encode()),
            (_key(b"other"), b'\x01{"foo": 1}'),
        ])
        res = scan_dir(td)
    assert res["note"] is None, res
    hashes = sorted(e["hash"] for e in res["hashes"])
    assert hashes == sorted([ST_LINE_B, ST_LINE_A1, ST_LINE_A2]), res
    assert all(e["mode"] == MODE for e in res["hashes"])

    # bare record names (no extension-id prefix) work as well
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"),
                   [(b"keyring-vault", b"\x01" + ST_CONTAINER_B.encode())])
        res = scan_dir(td)
    assert len(res["hashes"]) == 1, res

    # no Binance records at all -> no hash, note
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"),
                   [(b"other-app", b'\x01{"data":{"foo":1}}')])
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"], res

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isdir(path):
        return [{"path": path, "where": "Binance Wallet"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $binance$ hashes from the Binance Wallet and "
                    "legacy Binance Chain Wallet browser extensions. "
                    "Offline, read-only.")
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
            print("error: no Binance Wallet storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No Binance Wallet installations detected on this machine.")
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
                print("error: no Binance Wallet storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No Binance Wallet installations detected on this "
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
