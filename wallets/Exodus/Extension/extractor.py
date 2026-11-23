#!/usr/bin/env python3
"""
Anviled Exodus Web3 (browser extension) extractor — EXODUS:... hashes.

Reads the Exodus Web3 extension's LevelDB storage in Chromium-based browsers
(Chrome, Edge, Brave, Opera, Vivaldi, ...) and emits crackable hashes
compatible with hashcat mode 28200 ("Exodus Desktop Wallet (scrypt)").

The extension stores its password-protected seed under the `!wallet!seed`
key as a base64 SECO container — the same secure-container format Exodus
uses on desktop: scrypt (N=16384, r=8, p=1) unwraps an AES-256-GCM blob key.
The hash contains ONLY that wrapped blob key + its GCM tag — the encrypted
seed blob itself never leaves the machine.

- Reads wallet files read-only; never modifies them
- Works fully offline, nothing is transmitted anywhere
- Interactive menu by default; no command-line knowledge needed
- No third-party dependencies, Python 3.8+

Usage:
    python extractor.py                 interactive menu (recommended)
    python extractor.py --all           extract from everything found
    python extractor.py --dir PATH      scan an extension storage directory
    python extractor.py --self-test     verify the output format
"""

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import sys
import tempfile
import threading

MODE = 28200
OUTPUT_NAME = "exodusweb3-hash.txt"

# Exodus Web3 Chrome extension id (Chrome Web Store build)
EXODUS_EXTENSION_IDS = [
    ("aholpfdialjgjfhomihkjbmgjidlcdno", "Exodus Web3"),
]

LES_NAME = "Local Extension Settings"
MAX_DEPTH = 5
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

# ------------------------------------------------------------- seco container

HEADER_SIZE = 224
CHECKSUM_SIZE = 32
METADATA_SIZE = 256
METADATA_OFF = HEADER_SIZE + CHECKSUM_SIZE  # 256
BLOB_LEN_OFF = METADATA_OFF + METADATA_SIZE  # 512

MAGIC = b"SECO"
VERSION_TAG = b"seco-v0-scrypt-aes"
CIPHER = b"aes-256-gcm"


def parse_seco(raw):
    """Parse+validate a .seco container. -> {'hash', 'mode', 'where'}.

    Raises ValueError with a human-readable reason on any inconsistency."""
    if len(raw) < BLOB_LEN_OFF + 4:
        raise ValueError("data too small for a .seco container")
    if raw[:4] != MAGIC:
        raise ValueError("not a .seco container (bad magic)")
    version = struct.unpack(">L", raw[4:8])[0]
    if version != 0:
        raise ValueError("unsupported .seco version %d" % version)
    pos = 12
    fields = []
    for _ in range(3):
        if pos >= HEADER_SIZE:
            raise ValueError("truncated header")
        n = raw[pos]
        fields.append(raw[pos + 1:pos + 1 + n])
        pos += 1 + n
    if fields[0] != VERSION_TAG:
        raise ValueError("unsupported container type %r" % fields[0])

    metadata = raw[METADATA_OFF:METADATA_OFF + METADATA_SIZE]
    if len(metadata) != METADATA_SIZE:
        raise ValueError("truncated metadata")

    salt = metadata[0:32]
    n, r, p = struct.unpack(">LLL", metadata[32:44])
    cipher = metadata[44:76].rstrip(b"\x00")
    if cipher != CIPHER:
        raise ValueError("unsupported cipher %r" % cipher)
    bk_iv = metadata[76:88]
    bk_tag = metadata[88:104]
    bk_key = metadata[104:136]

    blob_len = struct.unpack(">L", raw[BLOB_LEN_OFF:BLOB_LEN_OFF + 4])[0]
    blob = raw[BLOB_LEN_OFF + 4:BLOB_LEN_OFF + 4 + blob_len]
    if len(blob) != blob_len:
        raise ValueError("truncated blob")

    checksum = hashlib.sha256(
        metadata + raw[BLOB_LEN_OFF:BLOB_LEN_OFF + 4] + blob).digest()
    if checksum != raw[HEADER_SIZE:HEADER_SIZE + CHECKSUM_SIZE]:
        raise ValueError("container corrupted — checksum validation failed")

    b64 = lambda b: base64.b64encode(b).decode()
    return {"hash": "EXODUS:%d:%d:%d:%s:%s:%s:%s"
                    % (n, r, p, b64(salt), b64(bk_iv), b64(bk_key),
                       b64(bk_tag)),
            "mode": MODE, "where": "Exodus Web3"}


# ----------------------------------------------------------------- leveldb

LOG_BLOCK_SIZE = 32768
SSTABLE_MAGIC = 0xDB4775248B80FB57


def _varint(data, pos):
    """Read a base-128 varint; returns (value, new_pos)."""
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
    _, pos = _varint(data, 0)  # preamble: uncompressed length (informational)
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
            for _ in range(length):  # byte-wise: handles overlapping copies
                out.append(out[-offset])
    return bytes(out)


def _read_block(data, offset, size):
    """Read and (if needed) decompress one SSTable block."""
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
            _, pos = _varint(block, pos)      # shared key prefix length
            non_shared, pos = _varint(block, pos)
            vlen, pos = _varint(block, pos)
            pos += non_shared                  # skip key delta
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
        return  # not a (or a truncated) sstable — skip silently
    try:
        footer = data[-48:-8]
        _, p = _varint(footer, 0)            # metaindex handle: offset
        _, p = _varint(footer, p)            # metaindex handle: size
        idx_off, p = _varint(footer, p)      # index handle: offset
        idx_size, p = _varint(footer, p)     # index handle: size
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
            # record header: CRC32C (4 bytes) + length (2) + type (1)
            length = int.from_bytes(block[pos + 4:pos + 6], "little")
            rtype = block[pos + 6]
            pos += 7
            if rtype == 0 and length == 0:
                break  # zero padding at the end of a block
            if pos + length > len(block):
                break  # truncated record
            payload = block[pos:pos + length]
            pos += length
            if rtype == 1:      # FULL
                yield bytes(payload)
                fragments = []
            elif rtype == 2:    # FIRST
                fragments = [payload]
            elif rtype == 3:    # MIDDLE
                if fragments:
                    fragments.append(payload)
            elif rtype == 4:    # LAST
                if fragments:
                    fragments.append(payload)
                    yield b"".join(fragments)
                    fragments = []


def writebatch_values(record):
    """All values stored by a WriteBatch log record."""
    if len(record) < 12:
        return
    pos = 12  # skip 8-byte sequence number + 4-byte record count
    try:
        while pos < len(record):
            rtype = record[pos]
            pos += 1
            klen, pos = _varint(record, pos)
            pos += klen
            if rtype == 1:      # kTypeValue
                vlen, pos = _varint(record, pos)
                yield bytes(record[pos:pos + vlen])
                pos += vlen
            elif rtype == 0:    # kTypeDeletion
                continue
            else:
                break
    except (ValueError, IndexError):
        return


def leveldb_payloads(db_dir):
    """Every payload we can read from a LevelDB directory."""
    try:
        names = os.listdir(db_dir)
    except OSError:
        return
    for name in sorted(names):
        low = name.lower()
        path = os.path.join(db_dir, name)
        if low.endswith((".ldb", ".sst")):
            for payload in sstable_payloads(path):
                yield payload
    for name in sorted(names):
        if name.lower().endswith(".log"):
            for record in log_record_payloads(os.path.join(db_dir, name)):
                for value in writebatch_values(record):
                    yield value


# ---------------------------------------------------------------- extraction

B64_SECO_PREFIX = b"U0VDTw"  # base64 of "SECO"
B64_RUN_RE = re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}")


def extract_from_payload(payload):
    """Find SECO containers (base64 or raw) inside one LevelDB payload."""
    out = []
    # raw container, unencoded
    start = 0
    while True:
        i = payload.find(MAGIC, start)
        if i == -1:
            break
        try:
            out.append(parse_seco(payload[i:]))
        except ValueError:
            pass
        start = i + 4
    # base64-encoded container
    start = 0
    while True:
        i = payload.find(B64_SECO_PREFIX, start)
        if i == -1:
            break
        m = B64_RUN_RE.match(payload, i)
        if m:
            b64 = m.group(0)
            b64 = b64[:len(b64) - (len(b64) % 4)]
            try:
                raw = base64.b64decode(b64)
                if raw.startswith(MAGIC):
                    out.append(parse_seco(raw))
            except (ValueError, base64.binascii.Error):
                pass
        start = i + 6
    return out


def scan_dir(db_dir):
    """Scan one extension storage dir. -> {'hashes', 'note'}."""
    entries = []
    seen = set()
    found_any = False
    for payload in leveldb_payloads(db_dir):
        for entry in extract_from_payload(payload):
            if entry["hash"] not in seen:
                seen.add(entry["hash"])
                entries.append(entry)
        if payload.find(b"!wallet!seed") != -1 or payload.find(B64_SECO_PREFIX) != -1:
            found_any = True
    note = None
    if not entries and not found_any:
        note = ("%s: no password-protected seed found (the wallet may be "
                "unencrypted)" % db_dir)
    return {"hashes": entries, "note": note}


# ---------------------------------------------------------------- discovery

def path_parts(path):
    """Split a path into components, accepting both / and \\ separators."""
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


def find_les_dirs():
    """Breadth-first search for every directory named 'Local Extension
    Settings' (one per browser profile), up to MAX_DEPTH levels deep."""
    found = []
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
                        name = entry.name
                        if name == LES_NAME:
                            found.append(entry.path)
                        elif name.lower() not in SKIP_DIRS:
                            stack.append((entry.path, depth + 1))
            except OSError:
                continue
    return sorted(set(found))


def browser_label_for(les_path):
    """Human-readable browser name for a 'Local Extension Settings' path."""
    parts = path_parts(les_path)
    lowered = [p.lower() for p in parts]
    for p in lowered:
        if p in BROWSER_LABELS:
            return BROWSER_LABELS[p]
    if "user data" in lowered:
        i = lowered.index("user data")
        if i > 0:
            return parts[i - 1]
    if len(parts) >= 2 and lowered[-1] == LES_NAME.lower():
        return parts[-2]
    return parts[-1] if parts else les_path


def read_profile_names(profile_dir):
    """Map profile folder names ('Profile 1') to display names ('Work')
    using the browser's 'Local State' JSON, if readable."""
    for base in (profile_dir, os.path.dirname(profile_dir)):
        local_state = os.path.join(base, "Local State")
        if not os.path.isfile(local_state):
            continue
        try:
            with open(local_state, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        cache = data.get("profile", {}).get("info_cache", {})
        names = {}
        for folder, info in cache.items():
            if isinstance(info, dict):
                name = info.get("name") or info.get("gaia_name")
                if name:
                    names[folder] = name
        if names:
            return names
    return {}


def find_installations():
    """Every Exodus Web3 installation on this machine:
    {path, browser, profile_folder, profile_name, extension}."""
    installs = []
    for les in find_les_dirs():
        profile_dir = os.path.dirname(les)
        profile_folder = os.path.basename(profile_dir)
        names = None
        try:
            subdirs = [e.name for e in os.scandir(les) if e.is_dir()]
        except OSError:
            continue
        for ext_id, ext_name in EXODUS_EXTENSION_IDS:
            matched = [ext_id] if ext_id in subdirs else []
            # fallback: renamed/copied dirs that still contain the id or name
            if not matched:
                matched = [d for d in subdirs
                           if "exodusweb3" in d.lower()
                           or d.lower().startswith(ext_id[:12])]
            for d in matched:
                path = os.path.join(les, d)
                if names is None:
                    names = read_profile_names(profile_dir)
                installs.append({
                    "path": path,
                    "browser": browser_label_for(les),
                    "profile_folder": profile_folder,
                    "profile_name": names.get(profile_folder),
                    "extension": ext_name,
                })
    return installs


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
        kernel32.SetConsoleOutputCP(65001)
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        kernel32.GetConsoleMode(handle, ctypes.byref(mode))
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)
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
        if ch in ("\x00", "\xe0"):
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


def format_installation_option(inst):
    label = "%s, %s" % (inst["browser"], inst["profile_folder"])
    if inst["profile_name"]:
        label += ' ("%s")' % inst["profile_name"]
    return label


def interactive_auto(installs):
    """Picker: installation(s) to extract from. Returns the chosen entries."""
    options = [("All installations found", None)] + \
              [(format_installation_option(i), None) for i in installs]
    choice = arrow_select("Select installation:", options, default=0)
    if choice == 0:
        return installs
    return [installs[choice - 1]]


def manual_pick_path():
    """Native file-picker dialog (tkinter); falls back to typed input.
    Accepts an extension storage directory."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askdirectory(
            title="Select the Exodus Web3 extension storage folder")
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

def _build_synthetic_seco():
    """A valid synthetic SECO container (checksum-correct)."""
    salt = bytes(range(32))
    n, r, p = 16384, 8, 1
    cipher = CIPHER + b"\x00" * (32 - len(CIPHER))
    bk_iv = b"\xaa" * 12
    bk_tag = b"\xbb" * 16
    bk_key = b"\xcc" * 32
    blob_iv = b"\xdd" * 12
    blob_tag = b"\xee" * 16
    metadata = (salt + struct.pack(">LLL", n, r, p) + cipher
                + bk_iv + bk_tag + bk_key + blob_iv + blob_tag)
    metadata += b"\x00" * (METADATA_SIZE - len(metadata))
    blob = b"\x99" * 100
    blob_len = struct.pack(">L", len(blob))
    checksum = hashlib.sha256(metadata + blob_len + blob).digest()
    header = (MAGIC + struct.pack(">L", 0) + b"\x00" * 4
              + bytes([len(VERSION_TAG)]) + VERSION_TAG
              + bytes([6]) + b"Exodus" + bytes([7]) + b"25.13.2")
    header += b"\x00" * (HEADER_SIZE - len(header))
    container = header + checksum + metadata + blob_len + blob

    b64 = lambda b: base64.b64encode(b).decode()
    expect = "EXODUS:16384:8:1:%s:%s:%s:%s" % (
        b64(salt), b64(bk_iv), b64(bk_key), b64(bk_tag))
    return container, expect


def _write_log(path, entries):
    """Write a minimal LevelDB .log with FULL records for (key, value) pairs."""
    out = bytearray()
    pos_block = 0
    for key, value in entries:
        batch = (struct.pack("<Q", 1) + struct.pack("<I", 1)
                 + b"\x01" + _varint_bytes(len(key)) + key
                 + _varint_bytes(len(value)) + value)
        # record header: crc(4, unchecked) + len u16 + type u8 (FULL)
        if pos_block + 7 + len(batch) > LOG_BLOCK_SIZE:
            pad = LOG_BLOCK_SIZE - pos_block
            out += b"\x00" * pad
            pos_block = 0
        out += b"\x00\x00\x00\x00" + struct.pack("<H", len(batch)) + b"\x01" + batch
        pos_block += 7 + len(batch)
    with open(path, "wb") as f:
        f.write(bytes(out))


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


def self_test():
    container, expect = _build_synthetic_seco()

    # direct container parse
    e = parse_seco(container)
    assert e["hash"] == expect and e["mode"] == 28200
    assert re.fullmatch(
        r"EXODUS:\d+:\d+:\d+:[A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{16}"
        r":[A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{22}==", e["hash"]), e["hash"]

    # corrupted container -> rejected
    bad = bytearray(container)
    bad[-1] ^= 0xFF
    try:
        parse_seco(bytes(bad))
        assert False, "corrupted container must be rejected"
    except ValueError as ex:
        assert "checksum" in str(ex)

    # payload hunting: base64 + raw + quoted
    for variant in (base64.b64encode(container),
                    b'"' + base64.b64encode(container) + b'"',
                    b"\x00\x01" + container):
        hits = extract_from_payload(variant)
        assert len(hits) == 1 and hits[0]["hash"] == expect

    # junk payload -> nothing
    assert extract_from_payload(b"\x99" * 500) == []

    # end-to-end: synthetic LevelDB .log with the !wallet!seed entry
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"),
                   [(b"!wallet!seed", base64.b64encode(container))])
        res = scan_dir(td)
        assert res["note"] is None
        assert res["hashes"][0]["hash"] == expect

        # empty db dir -> clean note
        empty = os.path.join(td, "emptydb")
        os.mkdir(empty)
        res2 = scan_dir(empty)
        assert res2["hashes"] == [] and "unencrypted" in res2["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    """--dir PATH: one extension storage directory."""
    if os.path.isdir(path):
        return [{"path": path, "browser": None, "profile_folder": None,
                 "profile_name": None, "extension": "Exodus Web3"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract EXODUS:... hashes from Exodus Web3 browser "
                    "extension storage. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific extension storage directory "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected installation "
                             "without prompting")
    parser.add_argument("--output", metavar="FILE", default=None,
                        help="where to save the result (default: "
                             "exodusweb3-hash.txt next to the script)")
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
            print("error: %s is not a directory" % args.dir, file=sys.stderr)
            return 1
    elif args.all:
        targets = find_installations()
        if not targets:
            print("No Exodus Web3 installations detected on this machine.")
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
                print("error: %s is not a directory" % path, file=sys.stderr)
                return 1
        else:
            targets = find_installations()
            if not targets:
                print("No Exodus Web3 installations detected on this machine.")
                print("If the extension lives in a portable or unusual "
                      "browser, run again and choose Manual — or contact us.")
                return 1
            targets = interactive_auto(targets)

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            result = scan_dir(t["path"])
        if t.get("browser"):
            where = "%s, %s" % (t["browser"], t["profile_folder"])
            if t.get("profile_name"):
                where += ' ("%s")' % t["profile_name"]
        else:
            where = "Exodus Web3"
        all_hashes.extend((t["path"], where, e["hash"], e["mode"])
                          for e in result["hashes"])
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
    for label, where, h, mode in all_hashes:
        if h in seen:
            continue
        seen.add(h)
        box.append("[Directory] %s (%s)" % (label, where))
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
        with open(output, "w") as f:
            f.write("\n".join(lines) + "\n")
    except OSError:
        output = os.path.abspath(OUTPUT_NAME)
        with open(output, "w") as f:
            f.write("\n".join(lines) + "\n")

    box.append("Saved to %s" % output)
    print_box(box)
    return 0


if __name__ == "__main__":
    sys.exit(main())
