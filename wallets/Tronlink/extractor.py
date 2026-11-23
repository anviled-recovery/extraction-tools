#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TronLink Wallet extractor — emits $tronlink1$ (mode 90026) and
$tronlink2$ (mode 90027) hashes.

TronLink (browser extension, id ibnejdfjmmkpcnlpebklmnkoeoihofec) keeps its
encrypted accounts in chrome.storage.local. Two storage eras, both
crackable, and a migrated install can hold BOTH records:

  * era A — TronLink v2/v3 (2018-2019), record `accounts`: a lowercase hex
    string = AES-256-CTR(JSON) under an unsalted EVP_BytesToKey-MD5 key/iv
    (MD5(pw) || MD5(d1||pw) is the key, MD5(d2||pw) the IV);
  * era B — TronLink 4.x, record `data_accounts`: a MetaMask-passworder
    blob {"data","iv","salt"} (PBKDF2-HMAC-SHA256, 10000 iterations,
    AES-256-GCM), base64 fields.

Everything else (`common`, `compressed`, `accounts_backup`, settings
records) is skipped. The legacy v1 localStorage record `TronLink_WALLET`
(2018) is a different, unsupported scheme and is never parsed.

Hash grammars (only a 32-byte verification fragment leaves the machine):

    $tronlink1$<first 32 ciphertext bytes, hex>
    $tronlink2$<salt b64>$<iv b64>$<first 32 data bytes b64>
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

MODE_ERA_A = 90026
MODE_ERA_B = 90027
OUTPUT_NAME = "tronlink-hash.txt"

TRONLINK_EXTENSION_IDS = {
    "ibnejdfjmmkpcnlpebklmnkoeoihofec": "Chrome/Brave/Edge",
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

def format_hash_era_a(hex_value):
    """$tronlink1$<first 64 hex chars of the `accounts` value>."""
    return "$tronlink1$%s" % hex_value[:64]


def format_hash_era_b(salt_b64, iv_b64, data_bytes):
    """$tronlink2$<salt_b64>$<iv_b64>$<first 32 data bytes b64>."""
    return "$tronlink2$%s$%s$%s" % (
        salt_b64, iv_b64, base64.b64encode(data_bytes[:32]).decode())


def derive_key_era_b(password, salt):
    """TronLink 4.x chain: sha256(pw + "<trlk>") as lowercase hex is the
    passworder password (PBKDF2-HMAC-SHA256, 10000 iterations)."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    trlk = hashlib.sha256(password + b"<trlk>").hexdigest().encode("ascii")
    return hashlib.pbkdf2_hmac("sha256", trlk, salt, 10000, 32)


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


def parse_accounts_record(value):
    """Era A `accounts` record: a long lowercase hex string (possibly
    JSON-quoted) -> the hex string, or None."""
    obj = _json_layers(value)
    if isinstance(obj, int):  # a digits-only hex string decodes as JSON int
        obj = str(obj)
    if not isinstance(obj, str):
        return None
    if len(obj) < 64 or not re.fullmatch(r"[0-9a-f]+", obj):
        return None
    return obj


def parse_passworder_blob(obj):
    """A passworder blob dict {'data','iv','salt'} (b64 strings) -> the same
    dict plus decoded bytes, or None."""
    if isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except ValueError:
            return None
    if not isinstance(obj, dict):
        return None
    out = {}
    for name in ("data", "iv", "salt"):
        raw = obj.get(name)
        if not isinstance(raw, str):
            return None
        try:
            dec = base64.b64decode(raw, validate=True)
        except ValueError:
            return None
        out[name] = raw
        out[name + "_bytes"] = dec
    if len(out["data_bytes"]) < 32:   # needs at least the 32-byte sample
        return None
    if len(out["iv_bytes"]) != 16:
        return None
    if len(out["salt_bytes"]) != 32:
        return None
    return out


def parse_data_accounts_record(value):
    """Era B `data_accounts` record -> passworder blob, or None."""
    return parse_passworder_blob(_json_layers(value))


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


def _entries_from_records(era_a_hex, era_b_blob, db_dir):
    """Build hash entries from the newest era-A and era-B records."""
    entries = []
    seen = set()
    for h, mode, where in (
            (format_hash_era_b(era_b_blob["salt"], era_b_blob["iv"],
                               era_b_blob["data_bytes"]),
             MODE_ERA_B, "TronLink 4.x (data_accounts)")
            if era_b_blob is not None else (None, None, None),
            (format_hash_era_a(era_a_hex), MODE_ERA_A,
             "TronLink v2/v3 (accounts)")
            if era_a_hex is not None else (None, None, None)):
        if h is None or h in seen:
            continue
        seen.add(h)
        entries.append({"hash": h, "mode": mode, "where": where})
    note = None
    if not entries:
        note = ("%s: no TronLink vault records found (the wallet may be "
                "empty or never set up)" % db_dir)
    return entries, note


def scan_dir(db_dir):
    """Scan a TronLink extension LevelDB directory for `accounts` (era A)
    and `data_accounts` (era B) records. The folder is copied to a
    temporary directory first so a running browser's file locks cannot
    break the read."""
    era_a = None
    era_b = None
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for key, value in leveldb_payloads(tmp):
            if not isinstance(key, bytes):
                continue
            if key.endswith(b"data_accounts"):
                parsed = parse_data_accounts_record(value)
                if parsed is not None:
                    era_b = parsed
            elif key.endswith(b"accounts"):  # but not `accounts_backup`
                parsed = parse_accounts_record(value)
                if parsed is not None:
                    era_a = parsed
    entries, note = _entries_from_records(era_a, era_b, db_dir)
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
    """-> [{'path', 'where'}] TronLink extension LevelDB directories."""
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
                        if entry.name in TRONLINK_EXTENSION_IDS \
                                and os.path.basename(path) == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                found.append({
                                    "path": entry.path,
                                    "where": "%s, %s" % (
                                        TRONLINK_EXTENSION_IDS[entry.name],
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
            title="Select the TronLink extension storage folder")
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
    return b"_" + b"ibnejdfjmmkpcnlpebklmnkoeoihofec" + b"\x00\x01" + name


# ---------------------------------------------------------------- fixtures
# Both fixtures verified on GPU (modes 90026 / 90027, password "hashcat1").

# Era A: the `accounts` record value — a hex string (32 ct bytes + padding).
ST_A_VALUE_HEX = ("dffa009a6bf1635512a4b84dd0bccd91c51954887e471f02ea6ae"
                  "c5686d70510" + "00" * 64)
ST_A_LINE = ("$tronlink1$dffa009a6bf1635512a4b84dd0bccd91"
             "c51954887e471f02ea6aec5686d70510")
ST_A_KEY_HEX = "a13b856f261e2a517ed184e777a6128aa0c16124a92e8d4e7c3428fa5f676654"
ST_A_IV_HEX = "d15ba860b991e391c3941e2b7847d28a"
ST_A_PT_PREFIX = b'{"T9yD14Nj9j7xAB4dbGeiX9h8unkKHx'

# Era B: the `data_accounts` passworder blob (salt = bytes 00 11 22 .. ee ff
# x2, iv = bytes 01..10, data = ct || tag).
ST_B_SALT_B64 = "ABEiM0RVZneImaq7zN3u/wARIjNEVWZ3iJmqu8zd7v8="
ST_B_IV_B64 = "AQIDBAUGBwgJCgsMDQ4PEA=="
ST_B_DATA_B64 = ("vLBu6ev3iRAt/djBnIjprqFDweCMrMDGmU06KB0HgzozsMbB7dkNySMIcwO"
                 "8TDyn359MTqgG8UvP/ExHrwGrR8goBV8A3gbcLtba/2YUjbRlR1ShdD/6s3"
                 "bpoc7TzqGrDZTV0BLkuvYrKRhoPpgz5eI5cLX7WtHdSfYmrUlEibLBUhaid"
                 "XCZ7nIbm0daMz7Nz5a6XVZ5B6o1hgQXXnWoP/3PH4Eihl9EUqs49HXfy2zZ"
                 "On+VcsVcFafaPmsgQ/4xyWU2AmTl8q1If6SloUrjk2y1MHvJJOnRslHY0glJ")
ST_B_LINE = ("$tronlink2$" + ST_B_SALT_B64 + "$" + ST_B_IV_B64
             + "$vLBu6ev3iRAt/djBnIjprqFDweCMrMDGmU06KB0Hgzo=")
ST_B_PT_PREFIX = b'{"6ba7b810-9dad-41d1-80b4-00c04fd4'


def self_test():
    # --- pure-python AES sanity: S-box edges + FIPS-197 AES-256 vector
    assert _AES_SBOX[0] == 0x63 and _AES_SBOX[1] == 0x7C
    assert _AES_SBOX[255] == 0x16
    rk = _aes256_key_expand(bytes(range(32)))
    assert _aes_encrypt_block(rk, bytes.fromhex("00112233445566778899aabbccddeeff")) \
        == bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")

    # --- 1. hash lines built from the embedded fixtures
    h_a = format_hash_era_a(ST_A_VALUE_HEX)
    blob_b = base64.b64decode(ST_B_DATA_B64)
    h_b = format_hash_era_b(ST_B_SALT_B64, ST_B_IV_B64, blob_b)
    assert h_a == ST_A_LINE, h_a
    assert h_b == ST_B_LINE, h_b

    # --- grammar: era A is $tronlink1$ + exactly 64 lowercase hex chars;
    #     era B is $tronlink2$ + 3 b64 fields, ct sample exactly 32 bytes
    parts = h_a.split("$")
    assert parts[0] == "" and parts[1] == "tronlink1" and len(parts) == 3, h_a
    assert re.fullmatch(r"[0-9a-f]{64}", parts[2]), h_a
    parts = h_b.split("$")
    assert parts[0] == "" and parts[1] == "tronlink2" and len(parts) == 5, h_b
    s, i, c = (base64.b64decode(f, validate=True) for f in parts[2:])
    assert len(s) == 32 and len(i) == 16 and len(c) == 32

    # --- 2a. era A full crypto chain against the fixture password:
    #         unsalted EVP_BytesToKey-MD5 -> AES-256-CTR
    key_a, iv_a = evp_bytes_to_key_md5(ST_PASSWORD)
    assert key_a.hex() == ST_A_KEY_HEX
    assert iv_a.hex() == ST_A_IV_HEX
    pt_a = _aes256_ctr_crypt(key_a, iv_a, bytes.fromhex(ST_A_VALUE_HEX)[:32])
    assert pt_a == ST_A_PT_PREFIX, pt_a
    wrong_a, wrong_iv_a = evp_bytes_to_key_md5("wrong-password")
    assert (wrong_a, wrong_iv_a) != (key_a, iv_a)
    assert not _aes256_ctr_crypt(wrong_a, wrong_iv_a,
                                 bytes.fromhex(ST_A_VALUE_HEX)[:32]
                                 ).startswith(b'{"')

    # --- 2b. era B full crypto chain: PBKDF2-HMAC-SHA256 10000 + AES-256-GCM
    key_b = derive_key_era_b(ST_PASSWORD, base64.b64decode(ST_B_SALT_B64))
    pt_b = _gcm_open(key_b, base64.b64decode(ST_B_IV_B64), blob_b)
    assert pt_b is not None and pt_b.startswith(ST_B_PT_PREFIX), pt_b
    assert _gcm_open(derive_key_era_b("wrong-password",
                                      base64.b64decode(ST_B_SALT_B64)),
                     base64.b64decode(ST_B_IV_B64), blob_b) is None

    # --- 3. record routing and parsing
    # era A: 0x01-prefixed JSON-quoted (real chrome.storage string), raw,
    # and un-prefixed JSON-quoted
    for value in (b"\x01" + json.dumps(ST_A_VALUE_HEX).encode(),
                  b"\x01" + ST_A_VALUE_HEX.encode(),
                  json.dumps(ST_A_VALUE_HEX).encode()):
        parsed = parse_accounts_record(value)
        assert parsed == ST_A_VALUE_HEX, value
    # era B: single- and double-JSON-encoded blob
    blob_b_obj = {"data": ST_B_DATA_B64, "iv": ST_B_IV_B64,
                  "salt": ST_B_SALT_B64}
    blob_b_inner = json.dumps(blob_b_obj)
    for value in (b"\x01" + blob_b_inner.encode(),
                  b"\x01" + json.dumps(blob_b_inner).encode(),
                  blob_b_inner.encode()):
        parsed = parse_data_accounts_record(value)
        assert parsed is not None and parsed["data"] == ST_B_DATA_B64, value
    # junk is rejected
    assert parse_accounts_record(b"\x01not json") is None
    assert parse_accounts_record(b"\x01" + b"ab" * 16) is None  # too short
    assert parse_accounts_record(
        b"\x01" + json.dumps(ST_A_VALUE_HEX.upper()).encode()) is None
    assert parse_data_accounts_record(b"\x01not json") is None
    assert parse_data_accounts_record(b'\x01{"data": 5}') is None
    assert parse_passworder_blob({"data": "eA==" * 4, "iv": ST_B_IV_B64,
                                  "salt": ST_B_SALT_B64}) is None

    # --- 4. end-to-end through a synthetic LevelDB .log: both eras present,
    #        `common` / `accounts_backup` / junk ignored
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (_key(b"accounts"), b"\x01" + json.dumps(ST_A_VALUE_HEX).encode()),
            (_key(b"data_accounts"), b"\x01" + blob_b_inner.encode()),
            (_key(b"common"), b'\x01{"lastActiveAccountIndex":0}'),
            (_key(b"accounts_backup"), b"\x01" + b"ff" * 40),
            (_key(b"junk"), b"\x01not json"),
        ])
        res = scan_dir(db)
    assert res["note"] is None and len(res["hashes"]) == 2, res
    got = {e["hash"]: e["mode"] for e in res["hashes"]}
    assert got == {h_a: MODE_ERA_A, h_b: MODE_ERA_B}, res

    # era A only / era B only
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"),
                   [(_key(b"accounts"), b"\x01" + ST_A_VALUE_HEX.encode())])
        res = scan_dir(td)
    assert [e["hash"] for e in res["hashes"]] == [h_a] \
        and res["hashes"][0]["mode"] == MODE_ERA_A, res
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"),
                   [(_key(b"data_accounts"), b"\x01" + blob_b_inner.encode())])
        res = scan_dir(td)
    assert [e["hash"] for e in res["hashes"]] == [h_b] \
        and res["hashes"][0]["mode"] == MODE_ERA_B, res

    # no tronlink records at all -> no hash, note
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"),
                   [(_key(b"common"), b'\x01{"foo":1}')])
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"], res

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isdir(path):
        return [{"path": path, "where": "TronLink"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $tronlink1$/$tronlink2$ hashes from the "
                    "TronLink Wallet browser extension. Offline, read-only.")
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
            print("error: no TronLink storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No TronLink Wallet installations detected on this machine.")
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
                print("error: no TronLink storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No TronLink Wallet installations detected on this machine.")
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
