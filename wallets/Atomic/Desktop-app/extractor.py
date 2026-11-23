#!/usr/bin/env python3
"""
Anviled Atomic Wallet extractor — $atomicx$ / $openssl$ hashes.

Reads Atomic Wallet's LevelDB storage (%APPDATA%\\atomic\\Local Storage\\leveldb)
and emits crackable hashes:

- DEFAULT: $atomicx$<salt>$<prefix> for our custom hashcat mode 90015
  (seedless: only the salt + the FIRST 32 BYTES of the ciphertext; after the
  password is found that prefix decrypts to at most 2-3 mnemonic words,
  never the whole phrase)
- --stock: $openssl$... for the official hashcat mode 2300
  ("OpenSSL enc (AES-CBC, EVP_BytesToKey)", hashcat v8.0+); that format
  carries the first 256 + last 32 bytes of the encrypted mnemonic

How Atomic Wallet protects the seed: the mnemonic is encrypted with
AES-256-CBC using an EVP_BytesToKey (MD5) key derived from the password
(OpenSSL "Salted__" format: 8-byte salt + ciphertext).

- Reads wallet files read-only; never modifies them
- Works fully offline, nothing is transmitted anywhere
- Interactive menu by default; no command-line knowledge needed
- No third-party dependencies, Python 3.8+

Usage:
    python extractor.py                 interactive menu (recommended)
    python extractor.py --all           extract from everything found
    python extractor.py --dir PATH      scan a wallet storage directory
    python extractor.py --stock         emit the official 2300 format
    python extractor.py --self-test     verify the output format
"""

import argparse
import base64
import hashlib
import os
import platform
import re
import shutil
import struct
import sys
import tempfile
import threading

MODE_PREFIX = 90015
MODE_STOCK = 2300
OUTPUT_NAME = "atomic-hash.txt"

SALTED_MAGIC = b"Salted__"
B64_SALTED_PREFIX = b"U2FsdGVkX1"  # base64 of "Salted__" (first 10 chars; the 11th depends on salt[0])
B64_RUN_RE = re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}")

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
        if low.endswith((".ldb", ".sst")):
            for payload in sstable_payloads(os.path.join(db_dir, name)):
                yield payload
    for name in sorted(names):
        if name.lower().endswith(".log"):
            for record in log_record_payloads(os.path.join(db_dir, name)):
                for value in writebatch_values(record):
                    yield value


# ---------------------------------------------------------------- extraction

def parse_salted(raw):
    """Validate an openssl enc container. -> (salt, ciphertext)."""
    if len(raw) < 32 or raw[:8] != SALTED_MAGIC:
        raise ValueError("not an openssl Salted__ container")
    salt, ct = raw[8:16], raw[16:]
    if len(ct) == 0 or len(ct) % 16:
        raise ValueError("ciphertext length is not a multiple of 16")
    if len(ct) < 32:
        raise ValueError("ciphertext too short for a verification prefix")
    return salt, ct


def format_prefix(salt, ct):
    """$atomicx$ for our custom mode 90015: salt + FIRST 32 ct bytes."""
    return "$atomicx$%s$%s" % (salt.hex(), ct[:32].hex())


def format_stock(salt, ct):
    """$openssl$ for official hashcat 2300: salt + last 32 + first 256 ct."""
    data = ct[:256]
    return "$openssl$0$0$8$%s$%s$0$%d$%s$2$100" % (
        salt.hex(), ct[-32:].hex(), len(data), data.hex())


def extract_from_payload(payload, stock=False):
    """Find Salted__ containers (base64 or raw) inside one LevelDB payload."""
    out = []
    fmt = format_stock if stock else format_prefix
    # raw container, unencoded
    start = 0
    while True:
        i = payload.find(SALTED_MAGIC, start)
        if i == -1:
            break
        try:
            salt, ct = parse_salted(payload[i:])
            out.append({"hash": fmt(salt, ct)})
        except ValueError:
            pass
        start = i + 8
    # base64-encoded container
    start = 0
    while True:
        i = payload.find(B64_SALTED_PREFIX, start)
        if i == -1:
            break
        m = B64_RUN_RE.match(payload, i)
        if m:
            b64 = m.group(0)
            b64 = b64[:len(b64) - (len(b64) % 4)]
            try:
                salt, ct = parse_salted(base64.b64decode(b64))
                out.append({"hash": fmt(salt, ct)})
            except (ValueError, base64.binascii.Error):
                pass
        start = i + 10
    return out


def scan_dir(db_dir, stock=False):
    """Scan one wallet storage dir. -> {'hashes', 'note'}."""
    entries = []
    seen = set()
    mode = MODE_STOCK if stock else MODE_PREFIX
    for payload in leveldb_payloads(db_dir):
        for entry in extract_from_payload(payload, stock=stock):
            entry["mode"] = mode
            entry["where"] = "Atomic Wallet"
            if entry["hash"] not in seen:
                seen.add(entry["hash"])
                entries.append(entry)
    note = None
    if not entries:
        note = ("%s: no password-protected mnemonic found (the wallet may "
                "be unencrypted)" % db_dir)
    return {"hashes": entries, "note": note}


# ---------------------------------------------------------------- discovery

def candidate_wallet_dirs():
    """Existing Atomic Wallet storage dirs (both casings seen in the wild)."""
    out = []
    system = platform.system()
    if system == "Windows":
        bases = [os.environ.get("APPDATA"), os.environ.get("LOCALAPPDATA")]
    elif system == "Darwin":
        bases = [os.path.expanduser("~/Library/Application Support")]
    else:
        bases = [os.path.expanduser("~/.config")]
    for base in bases:
        if not base:
            continue
        for name in ("atomic", "Atomic"):
            d = os.path.join(base, name, "Local Storage", "leveldb")
            if os.path.isdir(d):
                out.append(d)
    return out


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


def interactive_auto(dirs):
    """Picker: storage dir(s) to extract from. Returns the chosen entries."""
    options = [("All wallets found", None)] + [(d, None) for d in dirs]
    choice = arrow_select("Select wallet:", options, default=0)
    if choice == 0:
        return dirs
    return [dirs[choice - 1]]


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
            title="Select the Atomic Wallet storage folder")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the wallet storage folder path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test
# Pure-python MD5 EVP_BytesToKey + AES-256-CBC encrypt, used ONLY by
# --self-test to build a known-password container end-to-end.

_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _aes_expand_key(key):
    """Rijndael key schedule -> (nr+1) round keys of 16 bytes."""
    nk, nr = len(key) // 4, len(key) // 4 + 6
    w = [list(key[i * 4:(i + 1) * 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // nk - 1], _SBOX[t[2]],
                 _SBOX[t[3]], _SBOX[t[0]]]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[t[0]], _SBOX[t[1]], _SBOX[t[2]], _SBOX[t[3]]]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def _xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def _aes_encrypt_block(round_keys, block):
    nr = len(round_keys) - 1
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, nr):
        s = [_SBOX[x] for x in s]
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
        c = []
        for col in range(4):
            a0, a1, a2, a3 = (s[col * 4 + k] for k in range(4))
            c += [_xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3,
                  a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3,
                  a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3),
                  (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)]
        s = [c[i] ^ round_keys[rnd][i] for i in range(16)]
    s = [_SBOX[x] for x in s]
    s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
         s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
    return [s[i] ^ round_keys[nr][i] for i in range(16)]


def _evp_bytes_to_key_md5(password, salt):
    d1 = hashlib.md5(password + salt).digest()
    d2 = hashlib.md5(d1 + password + salt).digest()
    d3 = hashlib.md5(d2 + password + salt).digest()
    keyiv = d1 + d2 + d3
    return keyiv[:32], keyiv[32:48]


def _aes256_cbc_encrypt(key, iv, plaintext):
    rk = _aes_expand_key(key)
    pad = 16 - len(plaintext) % 16
    plaintext = plaintext + bytes([pad]) * pad
    out, prev = bytearray(), iv
    for off in range(0, len(plaintext), 16):
        blk = bytes(a ^ b for a, b in zip(plaintext[off:off + 16], prev))
        enc = bytes(_aes_encrypt_block(rk, blk))
        out += enc
        prev = enc
    return bytes(out)


def _make_salted_container(password, salt, plaintext):
    key, iv = _evp_bytes_to_key_md5(password, salt)
    return SALTED_MAGIC + salt + _aes256_cbc_encrypt(key, iv, plaintext)


_ST_SALT = bytes.fromhex("5404e34cbaf60bb2")
_ST_MNEMONIC = (b"number fiscal surface devote build scene bless tumble "
                b"shield express gold distance")
_ST_PW = b"hashcat"


def _write_log(path, entries):
    out = bytearray()
    pos_block = 0
    for key, value in entries:
        batch = (struct.pack("<Q", 1) + struct.pack("<I", 1)
                 + b"\x01" + _varint_bytes(len(key)) + key
                 + _varint_bytes(len(value)) + value)
        if pos_block + 7 + len(batch) > LOG_BLOCK_SIZE:
            out += b"\x00" * (LOG_BLOCK_SIZE - pos_block)
            pos_block = 0
        out += b"\x00\x00\x00\x00" + struct.pack("<H", len(batch)) + b"\x01" + batch
        pos_block += 7 + len(batch)
    with open(path, "wb") as f:
        f.write(bytes(out))


def self_test():
    # build a real openssl enc container with a known password
    container = _make_salted_container(_ST_PW, _ST_SALT, _ST_MNEMONIC)
    salt, ct = parse_salted(container)
    assert salt == _ST_SALT and len(ct) == 96

    # the crypto chain used by mode 90015's kernel check
    key, iv = _evp_bytes_to_key_md5(_ST_PW, salt)
    assert key.hex() and iv.hex()

    hp = format_prefix(salt, ct)
    hs = format_stock(salt, ct)
    assert hp == "$atomicx$%s$%s" % (salt.hex(), ct[:32].hex())
    assert re.fullmatch(r"\$atomicx\$[0-9a-f]{16}\$[0-9a-f]{64}", hp)
    assert re.fullmatch(
        r"\$openssl\$0\$0\$8\$[0-9a-f]{16}\$[0-9a-f]{64}\$0\$\d{2,3}"
        r"\$[0-9a-f]{32,512}\$2\$100", hs)

    # payload hunting: base64 + raw + wrapped base64
    b64 = base64.b64encode(container)
    for variant in (b64, b"\x01" + b64, b"\x00\x03" + container):
        hits = extract_from_payload(variant)
        assert len(hits) == 1 and hits[0]["hash"] == hp
        hits_s = extract_from_payload(variant, stock=True)
        assert len(hits_s) == 1 and hits_s[0]["hash"] == hs
    assert extract_from_payload(b"\x99" * 500) == []

    # end-to-end through a synthetic LevelDB .log
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"),
                   [(b"general_mnemonic", b"\x01" + b64)])
        res = scan_dir(td)
        assert res["note"] is None
        assert res["hashes"][0]["hash"] == hp
        assert res["hashes"][0]["mode"] == 90015
        res_s = scan_dir(td, stock=True)
        assert res_s["hashes"][0]["hash"] == hs
        assert res_s["hashes"][0]["mode"] == 2300

        empty = os.path.join(td, "emptydb")
        os.mkdir(empty)
        res2 = scan_dir(empty)
        assert res2["hashes"] == [] and "unencrypted" in res2["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    """--dir PATH: one wallet storage directory."""
    if os.path.isdir(path):
        return [path]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $atomicx$ / $openssl$ hashes from local Atomic "
                    "Wallet storage. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific storage directory instead of "
                             "the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected wallet without "
                             "prompting")
    parser.add_argument("--stock", action="store_true",
                        help="emit the official hashcat 2300 ($openssl$) "
                             "format instead of the seedless $atomicx$ "
                             "(mode 90015)")
    parser.add_argument("--output", metavar="FILE", default=None,
                        help="where to save the result (default: "
                             "atomic-hash.txt next to the script)")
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
        targets = candidate_wallet_dirs()
        if not targets:
            print("No Atomic Wallet installations detected on this machine.")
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
            targets = candidate_wallet_dirs()
            if not targets:
                print("No Atomic Wallet installations detected on this machine.")
                print("If Atomic is installed portable or in an unusual "
                      "location, run again and choose Manual — or contact us.")
                return 1
            targets = interactive_auto(targets)

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t) as sp:
            scan_rows += sp.rows
            result = scan_dir(t, stock=args.stock)
        all_hashes.extend((t, e["where"], e["hash"], e["mode"])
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
