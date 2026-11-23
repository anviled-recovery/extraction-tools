#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bitget Wallet extractor (ex-BitKeep) — emits $bitget$ hashes (mode 90041).

Three vault eras, all in the current decrypt path:

  era 3 (current, kdfVersion 2): token = "v2:b64(iv16):b64(ct)";
      key = PBKDF2-SHA256(utf8 password, hex(app.crypto.kdfSalt) 32B,
      900000, 32) + AES-256-CBC/Pkcs7.
  era 2 (v2 container, legacy KDF): same container;
      key = PBKDF2-SHA256(utf8 password, utf8("%^&*(qlwemrqiwe" +
      extensionId), 100000, 32) + AES-256-CBC.
  era 1 (BitKeep original): OpenSSL "Salted__" base64;
      passphrase = md5hex(password + "%^&*(qlwemrqiwe" + extensionId),
      key/iv from EVP_BytesToKey(MD5, 1) + AES-256-CBC.

Secrets live in chrome.storage.local: record `app` (kdf metadata:
crypto.kdfVersion / kdfIterations / kdfSalt) and record `accounts`
(accounts[].token, .id, .tokenType — only tokenType 1 is
password-protected).

The plaintext is a mnemonic, a hex private key or wallet JSON — the
32-byte sample shape is the witness; the line carries no secret.

Hash grammar (our module 90041):

    $bitget$3$<salt hex>$<iv b64>$<first 32 ct bytes b64>
    $bitget$2$<iv b64>$<first 32 ct bytes b64>
    $bitget$1$<salt hex, 16>$<first 32 ct bytes b64>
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

MODE = 90041
OUTPUT_NAME = "bitget-hash.txt"

BITGET_EXTENSION_ID = "jiidiaalihmmhddjgbnbgdfflelocpak"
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

LEGACY_SALT = ("%^&*(qlwemrqiwe" + BITGET_EXTENSION_ID).encode("utf-8")
OPENSSL_MAGIC = b"Salted__"


# ------------------------------------------------------------------ hashing

def format_hash(era, salt, iv, ct32):
    if era == 3:
        return "$bitget$3$%s$%s$%s" % (
            salt.hex(), base64.b64encode(iv).decode("ascii"),
            base64.b64encode(ct32).decode("ascii"))
    if era == 2:
        return "$bitget$2$%s$%s" % (
            base64.b64encode(iv).decode("ascii"),
            base64.b64encode(ct32).decode("ascii"))
    return "$bitget$1$%s$%s" % (
        salt.hex(), base64.b64encode(ct32).decode("ascii"))


def derive_key_pbkdf2(password, salt, rounds):
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", password, salt, rounds, 32)


def evp_passphrase(password):
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.md5(password + LEGACY_SALT).hexdigest().encode("ascii")


def evp_bytes_to_key(passphrase_ascii, salt8):
    """OpenSSL EVP_BytesToKey with MD5, count 1 -> (key 32, iv 16)."""
    d = b""
    out = b""
    while len(out) < 48:
        d = hashlib.md5(d + passphrase_ascii + salt8).digest()
        out += d
    return out[:32], out[32:48]


# ---------------------------------------------------------------- extraction

def _json_layers(value):
    """Decode a chrome.storage record value: an optional 0x01 type byte,
    then JSON — possibly a JSON string inside JSON. -> object or None."""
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


def parse_app_record(value):
    """`app` record -> {kdfVersion, kdfSalt} (kdfSalt = 32 bytes or None)."""
    obj = _json_layers(value)
    if not isinstance(obj, dict):
        return None
    crypto = obj.get("crypto")
    if not isinstance(crypto, dict):
        return None
    kdf_version = crypto.get("kdfVersion")
    kdf_salt = crypto.get("kdfSalt")
    if not isinstance(kdf_version, int) or isinstance(kdf_version, bool):
        return None
    salt_bytes = None
    if isinstance(kdf_salt, str) and re.fullmatch(r"[0-9a-fA-F]{64}", kdf_salt):
        salt_bytes = bytes.fromhex(kdf_salt)
    return {"kdfVersion": kdf_version, "kdfSalt": salt_bytes}


def parse_token(token, app):
    """accounts[].token + app kdf metadata ->
    (era, salt, iv, ct32), or None."""
    if not isinstance(token, str) or len(token) < 24:
        return None
    if token.startswith("v2:"):
        parts = token.split(":")
        if len(parts) != 3:
            return None
        try:
            iv = base64.b64decode(parts[1], validate=True)
            ct = base64.b64decode(parts[2], validate=True)
        except ValueError:
            return None
        if len(iv) != 16 or len(ct) < 32:
            return None
        if app is not None and app.get("kdfVersion") == 2 \
                and app.get("kdfSalt") is not None:
            return (3, app["kdfSalt"], iv, ct[:32])
        return (2, None, iv, ct[:32])
    # era 1: OpenSSL "Salted__" base64
    try:
        blob = base64.b64decode(token, validate=True)
    except ValueError:
        return None
    if len(blob) < 16 + 32 or blob[:8] != OPENSSL_MAGIC:
        return None
    salt = blob[8:16]
    ct = blob[16:]
    if len(ct) < 32:
        return None
    return (1, salt, None, ct[:32])


def parse_accounts_record(value, app):
    """`accounts` record -> list of (era, salt, iv, ct32) for
    password-protected accounts."""
    obj = _json_layers(value)
    if not isinstance(obj, dict):
        return []
    accounts = obj.get("accounts")
    if not isinstance(accounts, list):
        return []
    out = []
    for item in accounts:
        if not isinstance(item, dict):
            continue
        if item.get("tokenType") != 1:
            continue  # not password-protected (empty-password encryption)
        parsed = parse_token(item.get("token"), app)
        if parsed is not None:
            out.append(parsed)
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


def scan_dir(db_dir):
    """Scan a Bitget extension LevelDB directory for the app/accounts
    records. The folder is copied to a temporary directory first so a
    running browser's file locks cannot break the read. The `accounts`
    parse needs the `app` kdf metadata, so the copy is walked twice."""
    failures = []
    app = None
    parsed_tokens = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for key, value in leveldb_payloads(tmp):
            if not isinstance(key, bytes):
                continue
            name = key.split(b"\x00\x01")[-1]
            if name == b"app":
                if app is None:
                    app = parse_app_record(value)
        for key, value in leveldb_payloads(tmp):
            if not isinstance(key, bytes):
                continue
            name = key.split(b"\x00\x01")[-1]
            if name == b"accounts":
                parsed_tokens.extend(parse_accounts_record(value, app))
    entries = []
    seen = set()
    warns = []
    if app is None:
        warns.append("no app record found (kdf metadata missing)")
    for era, salt, iv, ct32 in parsed_tokens:
        h = format_hash(era, salt, iv, ct32)
        if h in seen:
            continue
        seen.add(h)
        entries.append({"hash": h, "mode": MODE,
                        "where": "accounts token (era %d)" % era})
    note = None
    if not entries:
        note = ("%s: no Bitget vault tokens found (the wallet may be "
                "empty or never set up)" % db_dir)
    if warns:
        w = "%s: %s" % (db_dir, "; ".join(warns))
        note = "%s; %s" % (note, w) if note else w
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
    """-> [{'path', 'where'}] Bitget extension LevelDB directories."""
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
                        if entry.name == BITGET_EXTENSION_ID \
                                and os.path.basename(path) == LES_NAME:
                            if entry.path not in seen:
                                seen.add(entry.path)
                                found.append({
                                    "path": entry.path,
                                    "where": "%s, %s" % (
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
            title="Select the Bitget extension storage folder")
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
    return b"_" + BITGET_EXTENSION_ID.encode() + b"\x00\x01" + name


# ---------------------------------------------------------------- fixtures

# GPU-verified fixtures (mode 90041, password "bitget-test-1"); the keys
# were cross-checked against the wallet's own PBKDF2/EVP output, and the
# ciphertexts produced with the same code.
ST_PASSWORD = "bitget-test-1"
ST_PT_MNEM = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
ST_PT_PRIV = b"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"

ST_LINE_V3 = "$bitget$3$000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f$AAECAwQFBgcICQoLDA0ODw==$3sxG9JlZO4qYgI4iKa+JDIY/g7ltD+jXMBlVqBpIKn4="
ST_KEY_V3 = "3032ed5c79510f63dfae00b64dba5122b55e6308788d51305c978a892645fdde"
ST_LINE_V3R = "$bitget$3$ce062aab2dc0362c205cb779cef3b257fe1cd2398ebef987fdd00fb0b04f4973$+YC6JrGXr2HGEdFx4Llz7w==$12zzlzQTR+EL2EOMFJUjWZHDtLEIPMGUC/GmvBULxQE="
ST_KEY_V3R = "40a3d078fd1708485f9d4fb6d41ab28b28c9cd9ebf6ec93c0572eacefd84131c"
ST_LINE_V2 = "$bitget$2$AAECAwQFBgcICQoLDA0ODw==$/TK+stvnEDGLK/YtAF+SUvtuE/cVcOqi+3t+T8vySjo="
ST_KEY_V2 = "78f7c2d35f6c969751a02746501b132a323ba901d44d3c4885c9b4263091c6d3"
ST_LINE_V1 = "$bitget$1$0001020304050607$HGPjKq1UC6iqVn0CiP4DugzyuST7KrxY2W9Y4QzXgeY="
ST_PP_V1 = "6c1729a7fa13ec1e40a39e1839804c3c"
ST_LINE_V1R = "$bitget$1$484fe706c69d726b$UnIsFyZqnV+TRNt7aQz/0kQA6vqyKILG1zkS/uP/6QI="


def _cbc_encrypt(key, iv, pt):
    """AES-256-CBC encrypt with PKCS7 padding (pure python, self-test)."""
    rk = _aes256_key_expand(key)
    pad = 16 - len(pt) % 16
    pt = pt + bytes([pad]) * pad
    out = bytearray()
    prev = iv
    for off in range(0, len(pt), 16):
        block = bytes(a ^ b for a, b in zip(pt[off:off + 16], prev))
        enc = _aes_encrypt_block(rk, block)
        out += enc
        prev = enc
    return bytes(out)


def _fields(line):
    p = line.split("$")
    return p[2], p[3:]


def self_test():
    # --- pure-python AES sanity: FIPS-197 AES-256 vector
    assert _AES_SBOX[0] == 0x63 and _AES_SBOX[1] == 0x7C
    assert _AES_SBOX[255] == 0x16
    rk = _aes256_key_expand(bytes(range(32)))
    assert _aes_encrypt_block(rk, bytes.fromhex("00112233445566778899aabbccddeeff")) \
        == bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")

    import base64 as b64m

    # --- 1. app record parsing
    salt_v3 = bytes.fromhex(ST_LINE_V3.split("$")[3])
    app_obj = json.dumps({"crypto": {"kdfVersion": 2,
                                     "kdfIterations": 900000,
                                     "kdfSalt": salt_v3.hex()}})
    app = parse_app_record(b"\x01" + app_obj.encode())
    assert app == {"kdfVersion": 2, "kdfSalt": salt_v3}, app
    assert parse_app_record(b"\x01" + json.dumps(
        {"crypto": {"kdfVersion": 1}}).encode()) == {"kdfVersion": 1,
                                                     "kdfSalt": None}
    assert parse_app_record(b"\x01not json") is None
    assert parse_app_record(None) is None

    # --- 2. token parsing (all eras)
    v3f = ST_LINE_V3.split("$")
    token_v3 = "v2:%s:%s" % (v3f[4], v3f[5])
    era, salt, iv, ct32 = parse_token(token_v3, app)
    assert era == 3 and salt == salt_v3
    assert b64m.b64encode(iv).decode() == v3f[4]
    assert b64m.b64encode(ct32).decode() == v3f[5]
    era2, salt2, iv2, ct32_2 = parse_token(token_v3, None)
    assert era2 == 2 and salt2 is None
    v2f = ST_LINE_V2.split("$")
    token_v2 = "v2:%s:%s" % (v2f[3], v2f[4])
    era2b, _, _, ct32_2 = parse_token(token_v2, {"kdfVersion": 1, "kdfSalt": None})
    assert era2b == 2
    # era 1: openssl blob
    v1f = ST_LINE_V1.split("$")
    raw1 = b"Salted__" + bytes.fromhex(v1f[3]) + b64m.b64decode(v1f[4])
    era1, salt1, iv1, ct32_1 = parse_token(b64m.b64encode(raw1).decode(), app)
    assert era1 == 1 and salt1 == bytes.fromhex(v1f[3]) and iv1 is None
    # rejections
    assert parse_token("v2:short", app) is None
    assert parse_token("v3:AAA:BBB", app) is None
    assert parse_token(b64m.b64encode(b"NotSalted" + bytes(40)).decode(), app) is None
    assert parse_token("x", app) is None

    # --- 3. accounts record: only tokenType 1
    acc_obj = json.dumps({"accounts": [
        {"token": token_v3, "id": "a", "tokenType": 1},
        {"token": token_v2, "id": "b", "tokenType": 1},
        {"token": token_v3, "id": "c", "tokenType": 2},
        {"id": "d", "tokenType": 1},
        "junk"]})
    parsed = parse_accounts_record(b"\x01" + acc_obj.encode(), app)
    assert len(parsed) == 2, parsed
    assert parse_accounts_record(b"\x01not json", app) == []
    assert parse_accounts_record(None, app) == []

    # --- 4. full crypto chains (encrypt-side)
    key3 = derive_key_pbkdf2(ST_PASSWORD, salt_v3, 900000)
    assert key3.hex() == ST_KEY_V3
    iv3 = b64m.b64decode(v3f[4])
    assert _cbc_encrypt(key3, iv3, ST_PT_MNEM)[:32].hex() \
        == b64m.b64decode(v3f[5]).hex()
    # v3 random
    v3rf = ST_LINE_V3R.split("$")
    key3r = derive_key_pbkdf2(ST_PASSWORD, bytes.fromhex(v3rf[3]), 900000)
    assert key3r.hex() == ST_KEY_V3R
    # v2 legacy fixed salt
    key2 = derive_key_pbkdf2(ST_PASSWORD, LEGACY_SALT, 100000)
    assert key2.hex() == ST_KEY_V2
    iv2d = b64m.b64decode(v2f[3])
    assert _cbc_encrypt(key2, iv2d, ST_PT_PRIV)[:32].hex() \
        == b64m.b64decode(v2f[4]).hex()
    # v1: md5hex passphrase + EVP
    pp = evp_passphrase(ST_PASSWORD)
    assert pp.decode() == ST_PP_V1
    key1, iv1k = evp_bytes_to_key(pp, bytes.fromhex(v1f[3]))
    assert _cbc_encrypt(key1, iv1k, ST_PT_PRIV)[:32].hex() \
        == b64m.b64decode(v1f[4]).hex()
    # wrong password -> different key -> different ciphertext
    assert derive_key_pbkdf2("wrong-password", salt_v3, 900000) != key3

    # --- 5. format_hash reproduces the lines
    assert format_hash(3, salt_v3, iv3, ct32) == ST_LINE_V3
    assert format_hash(2, None, iv2d, ct32_2) == ST_LINE_V2
    assert format_hash(1, salt1, None, ct32_1) == ST_LINE_V1

    # --- grammar
    for line in (ST_LINE_V3, ST_LINE_V2, ST_LINE_V1):
        parts = line.split("$")
        assert parts[0] == "" and parts[1] == "bitget"
        assert parts[2] in ("1", "2", "3")
        assert len(b64m.b64decode(parts[-1], validate=True)) == 32

    # --- 6. end-to-end through a synthetic LevelDB .log
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"), [
            (_key(b"app"), b"\x01" + app_obj.encode()),
            (_key(b"accounts"), b"\x01" + acc_obj.encode()),
            (_key(b"other"), b'\x01{"foo": 1}'),
        ])
        res = scan_dir(td)
    hashes = sorted(e["hash"] for e in res["hashes"])
    # era is per-profile: a kdfVersion-2 profile emits era-3 lines for
    # every v2: token, including one that was legacy-KDF elsewhere
    assert hashes == sorted([ST_LINE_V3, ST_LINE_V2.replace(
        "$bitget$2$", "$bitget$3$" + salt_v3.hex() + "$")]), res

    # legacy profile (kdfVersion 1): the same v2 token -> era 2
    app_v1 = json.dumps({"crypto": {"kdfVersion": 1}})
    acc_v1 = json.dumps({"accounts": [
        {"token": token_v2, "id": "b", "tokenType": 1}]})
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"), [
            (_key(b"app"), b"\x01" + app_v1.encode()),
            (_key(b"accounts"), b"\x01" + acc_v1.encode()),
        ])
        res = scan_dir(td)
    assert [e["hash"] for e in res["hashes"]] == [ST_LINE_V2], res

    # no Bitget records at all -> no hash, note
    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"),
                   [(b"other-app", b'\x01{"data":{"foo":1}}')])
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"], res

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isdir(path):
        return [{"path": path, "where": "Bitget Wallet"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $bitget$ hashes from the Bitget Wallet "
                    "(ex-BitKeep) browser extension. Offline, read-only.")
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
            print("error: no Bitget Wallet storage found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No Bitget Wallet installations detected on this machine.")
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
                print("error: no Bitget Wallet storage found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No Bitget Wallet installations detected on this "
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
              "fails, contact us - we will guide you through a manual "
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
