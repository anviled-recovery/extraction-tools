#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Martian extractor — emits $martian$ hashes (mode 90050).

Martian (Aptos & Sui browser extension, abandoned ~2025 but ~200K
installs) stores its vault in chrome.storage.local under "locked":
either a wrapped object {passwordNonce: hex, "<id>": record, ...} or a
flat record. Crypto: PBKDF2-HMAC-SHA256 (100k, 16-byte salt) -> NaCl
secretbox XSalsa20-Poly1305 over '{"mnemonic":"...'. The PBKDF2
password is base64(SHA256(prefix || password)) — prefix = the vault's
passwordNonce (era 2) or the hardcoded legacy string "lTWLBilOrB"
(era 1). The prefix travels in the hash line and selects the era.

  $martian$<prefix>$<salt hex>$<nonce hex>$<first 32 ct bytes hex>
"""

import argparse
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import threading

MODE_MARTIAN = 90050
OUTPUT_NAME = "martian-hash.txt"

MARTIAN_EXTENSION_ID = "efbglgofoippbgcjepnhiblaibcnclgk"
MARTIAN_EXTENSION_IDS = {
    MARTIAN_EXTENSION_ID: "Chrome/Brave/Edge",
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

LEGACY_PREFIX = "lTWLBilOrB"

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + _B58.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(s) - len(s.lstrip("1"))) + b


def b58encode(b):
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = _B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


# ------------------------------------------------------------------ hashing

def format_hash(prefix, salt, nonce, ct32):
    """$martian$<prefix>$<salt hex>$<nonce hex>$<32 ct bytes hex>."""
    return "$martian$%s$%s$%s$%s" % (prefix, salt.hex(), nonce.hex(), ct32.hex())


# ---------------------------------------------------------------- extraction

def _decode_value(value):
    """chrome.storage record value -> python object (str/dict) or None."""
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


def _b58_field(s, length, notes, what):
    if not isinstance(s, str):
        notes.append("%s: not a string" % what)
        return None
    try:
        raw = b58decode(s)
    except (ValueError, IndexError):
        notes.append("%s: bad base58" % what)
        return None
    if length is not None and len(raw) != length:
        notes.append("%s: decoded %d bytes, expected %d" % (what, len(raw), length))
        return None
    return raw


def parse_record(prefix, rec, notes):
    """One martian vault record {salt, nonce, encrypted} -> hash line."""
    if not isinstance(rec, dict):
        return None
    salt = _b58_field(rec.get("salt"), 16, notes, "salt")
    nonce = _b58_field(rec.get("nonce"), 24, notes, "nonce")
    box = _b58_field(rec.get("encrypted"), None, notes, "encrypted")
    if salt is None or nonce is None or box is None:
        return None
    if len(box) < 16 + 32:
        notes.append("encrypted: too short (%d bytes)" % len(box))
        return None
    ct32 = box[16:48]  # after the 16-byte secretbox MAC
    return format_hash(prefix, salt, nonce, ct32)


def parse_locked(value, notes):
    """'locked' record (wrapped or flat) -> list of hash lines."""
    obj = _decode_value(value)
    if not isinstance(obj, dict):
        return None
    out = []
    nonce_pw = obj.get("passwordNonce")
    if isinstance(nonce_pw, str) and re.fullmatch(r"[0-9a-fA-F]{32}", nonce_pw):
        for k, v in obj.items():
            if k == "passwordNonce":
                continue
            h = parse_record(nonce_pw.lower(), v, notes)
            if h:
                out.append(h)
        if not out:
            notes.append("wrapped locked record: no valid vault entries")
        return out or None
    # flat record (legacy era)
    h = parse_record(LEGACY_PREFIX, obj, notes)
    return [h] if h else None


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
    """Scan a Martian extension LevelDB directory for the locked record.
    The folder is copied to a temporary directory first so a running
    browser's file locks cannot break the read.

    One profile can hold several locked-vault records (multiple vaults,
    or stale versions after a password change — all under the same
    password). Default emission is ONE line per profile: the newest
    record by LevelDB sequence number; all_records=True emits all."""
    entries = []  # (seq, order, hash)
    notes = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for seq, key, value in leveldb_payloads_seq(tmp):
            if not isinstance(key, bytes):
                continue
            if key.split(b"\x01")[-1] != b"locked":
                continue
            hs = parse_locked(value, notes)
            if hs:
                for order, h in enumerate(hs):
                    entries.append((seq, order, h))

    skipped = 0
    if not all_records and len(entries) > 1:
        newest = max(e[0] for e in entries)
        same = sorted((e for e in entries if e[0] == newest),
                      key=lambda e: e[1])
        skipped = len(entries) - 1
        entries = same[:1]

    seen = set()
    uniq = []
    for _s, _o, h in entries:
        if h in seen:
            continue
        seen.add(h)
        uniq.append({"hash": h, "mode": MODE_MARTIAN,
                     "where": "locked vault"})

    note = None
    if skipped:
        note = ("kept the newest locked-vault record (all vault records "
                "share one password, older versions can carry a stale "
                "one); %d skipped — rerun with --all-records to emit "
                "them all" % skipped)
    if not uniq:
        note = ("%s: no Martian locked record found (the wallet may "
                "be empty or never set up)" % db_dir)
    for n2 in notes:
        note = "%s; %s" % (note, n2) if note else n2
    if failures:
        warn = ("%s: could not copy %s — close the browser and run again"
                % (db_dir, ", ".join(failures)))
        note = "%s; %s" % (note, warn) if note else warn
    return {"hashes": uniq, "note": note}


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
    """-> [{'path', 'where'}] Martian extension LevelDB directories."""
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
                        if entry.name in MARTIAN_EXTENSION_IDS \
                                and os.path.basename(path) == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                found.append({
                                    "path": entry.path,
                                    "where": "%s, %s" % (
                                        MARTIAN_EXTENSION_IDS[entry.name],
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
    chronological."""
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
            title="Select the Martian extension storage folder")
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
    return b"_" + MARTIAN_EXTENSION_ID.encode() + b"\x00\x01" + name


# ---------------------------------------------------------------- self-test
# Pure-python XSalsa20 (stdlib only) — used ONLY by --self-test to verify
# both era crypto chains against the GPU-verified fixtures below (mode
# 90050, RTX 4090 cracked; producer vectors from the wallet's own bundle
# security module, independently re-verified).

SIGMA = b"expand 32-byte k"


def _rotl32(x, c):
    return ((x << c) | (x >> (32 - c))) & 0xFFFFFFFF


def _salsa20_core(inp16, k32, c16, h):
    ld = lambda b, i: int.from_bytes(b[i:i + 4], "little")
    x = [0] * 16
    for i in range(4):
        x[5 * i] = ld(c16, 4 * i)
        x[1 + i] = ld(k32, 4 * i)
        x[6 + i] = ld(inp16, 4 * i)
        x[11 + i] = ld(k32, 16 + 4 * i)
    y = x[:]
    for _ in range(20):
        w = [0] * 16
        for j in range(4):
            t = [x[(5 * j + 4 * m) % 16] for m in range(4)]
            t[1] ^= _rotl32((t[0] + t[3]) & 0xFFFFFFFF, 7)
            t[2] ^= _rotl32((t[1] + t[0]) & 0xFFFFFFFF, 9)
            t[3] ^= _rotl32((t[2] + t[1]) & 0xFFFFFFFF, 13)
            t[0] ^= _rotl32((t[3] + t[2]) & 0xFFFFFFFF, 18)
            for m in range(4):
                w[4 * j + (j + m) % 4] = t[m]
        x = w
    if h:
        x = [(a + b) & 0xFFFFFFFF for a, b in zip(x, y)]
        out = bytearray(32)
        for i in range(4):
            out[4 * i:4 * i + 4] = ((x[5 * i] - ld(c16, 4 * i))
                                    & 0xFFFFFFFF).to_bytes(4, "little")
            out[16 + 4 * i:16 + 4 * i + 4] = (
                (x[6 + i] - ld(inp16, 4 * i)) & 0xFFFFFFFF).to_bytes(4, "little")
        return bytes(out)
    out = bytearray(64)
    for i in range(16):
        out[4 * i:4 * i + 4] = ((x[i] + y[i]) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out)


def _xsalsa20_keystream(key32, nonce24, nbytes, offset=0):
    sub = _salsa20_core(nonce24[:16], key32, SIGMA, True)
    z = bytearray(16)
    z[:8] = nonce24[16:24]
    ctr = offset // 64
    for i in range(8, 16):
        z[i] = ctr & 0xFF
        ctr >>= 8
    out = bytearray()
    skip = offset % 64
    while len(out) < nbytes + skip:
        out += _salsa20_core(bytes(z), sub, SIGMA, False)
        u = 1
        for i in range(8, 16):
            u = (u + z[i]) & 0xFFFFFFFF
            z[i] = u & 0xFF
            u >>= 8
    return bytes(out[skip:skip + nbytes])


# ---------------------------------------------------------------- fixtures
# era 2 (passwordNonce prefix), password "Tr0ub4dor&3"
ST_E2_PASSWORD = "Tr0ub4dor&3"
ST_E2_PREFIX = "00112233445566778899aabbccddeeff"
ST_E2_SALT = "4971ea311039c0277a66051a14862a66"
ST_E2_NONCE = "18d5784b0935f73bfd796feb618c6ef36567db06afc87738"
ST_E2_CT32 = "f11fcb35e1ea898961abea05dbc247032a29e2a46b93565ce10020ecdeb2365b"
ST_E2_LINE = "$martian$" + ST_E2_PREFIX + "$" + ST_E2_SALT + "$" \
    + ST_E2_NONCE + "$" + ST_E2_CT32

# era 1 (legacy prefix), password "password123"
ST_E1_PASSWORD = "password123"
ST_E1_SALT = "6c56908f4dab765ca6806a5bf98e9430"
ST_E1_NONCE = "1e12e74359f85977cdc423462a74796620ce3af375ad2326"
ST_E1_CT32 = "250abfdc791728a3dfb5affd4d254cbc088226a67ebdb63af687e92f74a5988f"
ST_E1_LINE = "$martian$" + LEGACY_PREFIX + "$" + ST_E1_SALT + "$" \
    + ST_E1_NONCE + "$" + ST_E1_CT32

WITNESS = b'{"mnemonic":"'


def _prehash(prefix, pw):
    import base64 as b64
    import hashlib
    return b64.b64encode(hashlib.sha256((prefix + pw).encode()).digest())


def _check_chain(prefix, pw, salt_hex, nonce_hex, ct32_hex):
    import hashlib
    ph = _prehash(prefix, pw)
    key = hashlib.pbkdf2_hmac("sha256", ph, bytes.fromhex(salt_hex), 100000, 32)
    ks = _xsalsa20_keystream(key, bytes.fromhex(nonce_hex), 16, offset=32)
    pt = bytes(a ^ b for a, b in zip(bytes.fromhex(ct32_hex), ks))
    return pt[:len(WITNESS)] == WITNESS


def self_test():
    # --- 0. b58 roundtrip
    assert b58encode(b58decode("3GJwkdbKzRU3mTXAGUAtPfaTSfrBHVoDh")) == "3GJwkdbKzRU3mTXAGUAtPfaTSfrBHVoDh"

    # --- 1. era 2 chain
    assert _check_chain(ST_E2_PREFIX, ST_E2_PASSWORD,
                        ST_E2_SALT, ST_E2_NONCE, ST_E2_CT32)
    assert not _check_chain(ST_E2_PREFIX, "wrong-password",
                            ST_E2_SALT, ST_E2_NONCE, ST_E2_CT32)
    assert format_hash(ST_E2_PREFIX, bytes.fromhex(ST_E2_SALT),
                       bytes.fromhex(ST_E2_NONCE),
                       bytes.fromhex(ST_E2_CT32)) == ST_E2_LINE

    # --- 2. era 1 chain
    assert _check_chain(LEGACY_PREFIX, ST_E1_PASSWORD,
                        ST_E1_SALT, ST_E1_NONCE, ST_E1_CT32)
    assert not _check_chain(LEGACY_PREFIX, "wrong-password",
                            ST_E1_SALT, ST_E1_NONCE, ST_E1_CT32)

    # --- 3. routing: wrapped dict, flat dict, junk
    rec_e2 = {"salt": b58encode(bytes.fromhex(ST_E2_SALT)),
              "nonce": b58encode(bytes.fromhex(ST_E2_NONCE)),
              "encrypted": b58encode(b"\x00" * 16 + bytes.fromhex(ST_E2_CT32) + b"\x00" * 40)}
    wrapped = {"passwordNonce": ST_E2_PREFIX, "main": rec_e2}
    hs = parse_locked(json.dumps(wrapped), [])
    assert hs == [ST_E2_LINE], hs

    rec_e1 = {"salt": b58encode(bytes.fromhex(ST_E1_SALT)),
              "nonce": b58encode(bytes.fromhex(ST_E1_NONCE)),
              "encrypted": b58encode(b"\x00" * 16 + bytes.fromhex(ST_E1_CT32) + b"\x00" * 40)}
    hs1 = parse_locked(json.dumps(rec_e1), [])
    assert hs1 == [ST_E1_LINE], hs1

    notes = []
    assert parse_locked(json.dumps(42), notes) is None
    # bad passwordNonce (not 32-char hex) -> wrapped form rejected,
    # flat form also fails -> None
    assert parse_locked(json.dumps({"passwordNonce": "zz" + ST_E2_PREFIX[2:],
                                    "main": rec_e2}), notes) is None
    assert parse_locked(json.dumps({"foo": "bar"}), notes) is None

    # --- 4. end-to-end through a synthetic LevelDB .log
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (_key(b"locked"), b"\x01" + json.dumps(wrapped).encode()),
            (_key(b"aptos-bc"), b"\x01" + json.dumps({"0x1": "junk"}).encode()),
        ])
        res = scan_dir(db)
    assert res["note"] is None and len(res["hashes"]) == 1, res
    assert res["hashes"][0]["hash"] == ST_E2_LINE, res

    # --- 4b. stale locked records: newest sequence wins
    rec_stale = dict(rec_e2, salt=b58encode(bytes([0xAA] * 16)))
    stale_line = ST_E2_LINE.replace(ST_E2_SALT, bytes([0xAA] * 16).hex())
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "db")
        os.mkdir(db)
        _write_log(os.path.join(db, "000003.log"), [
            (_key(b"locked"), b"\x01" + json.dumps(
                {"passwordNonce": ST_E2_PREFIX, "main": rec_stale}).encode()),
            (_key(b"locked"), b"\x01" + json.dumps(wrapped).encode()),
        ])
        res = scan_dir(db)
        res_all = scan_dir(db, all_records=True)
    assert [h["hash"] for h in res["hashes"]] == [ST_E2_LINE], res
    assert res["note"] and "skipped" in res["note"], res
    assert sorted(h["hash"] for h in res_all["hashes"]) == \
        sorted([ST_E2_LINE, stale_line]), res_all

    # --- 5. empty directory -> note, no crash
    with tempfile.TemporaryDirectory() as td:
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isdir(path):
        return [{"path": path, "where": "Martian"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $martian$ hashes from the Martian browser "
                    "extension. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific extension storage directory "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected installation "
                             "without prompting")
    parser.add_argument("--all-records", action="store_true",
                        help="emit every locked-vault record version "
                             "instead of one line per profile")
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
            print("error: no Martian storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No Martian Wallet installations detected on this machine.")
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
                print("error: no Martian storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No Martian Wallet installations detected on this machine.")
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
