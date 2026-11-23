#!/usr/bin/env python3
"""
Anviled Backpack extractor — $backpack$ hashes for the Backpack browser
extension (Solana wallet by Coral, Chrome extension id
aflkmfhebedbjioipglgcbcmnbpgliof).

Reads the extension's LevelDB storage in Chromium-based browsers and emits
crackable hashes for our custom hashcat mode 90016.

How Backpack protects the vault: PBKDF2-HMAC-SHA256 (iterations stored per
record: 100000 in 2022-2023 vaults, 600000 in 2024+ extension vaults) ->
tweetnacl secretbox (XSalsa20-Poly1305, 24-byte nonce) of the whole vault
JSON (mnemonic + BIP39 seed + private keys). Since production v0.10.125
the PBKDF2 input is additionally pre-hashed: "bp_sha256_" + base64(sha256
(password)).

- DEFAULT (seedless): the hash carries salt+nonce+only the FIRST 48 BYTES
  of the secretbox blob (16-byte tag + 32 stream bytes) — the vault's seed
  sits deeper in the JSON and is never part of the hash.
- --stock: the full secretbox blob, verified by the Poly1305 tag.

- Reads wallet files read-only; never modifies them
- Works fully offline, nothing is transmitted anywhere
- Interactive menu by default; no command-line knowledge needed
- No third-party dependencies, Python 3.8+

Usage:
    python extractor.py                 interactive menu (recommended)
    python extractor.py --all           extract from everything found
    python extractor.py --dir PATH      scan an extension storage directory
    python extractor.py --stock         emit the full-blob AEAD-tag format
    python extractor.py --self-test     verify the output format
"""

import argparse
import base64
import json
import os
import platform
import re
import shutil
import struct
import sys
import tempfile
import threading

MODE = 90016
OUTPUT_NAME = "backpack-hash.txt"

BACKPACK_EXTENSION_ID = "aflkmfhebedbjioipglgcbcmnbpgliof"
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


# ------------------------------------------------------------------- base58

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {c: i for i, c in enumerate(_B58_ALPHABET)}


def b58decode(s):
    """Decode a base58 (Bitcoin alphabet) string into bytes."""
    num = 0
    for c in s:
        num = num * 58 + _B58_MAP[c]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58encode(b):
    """Encode bytes into a base58 (Bitcoin alphabet) string."""
    num = int.from_bytes(b, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = _B58_ALPHABET[rem] + out
    pad = len(b) - len(b.lstrip(b"\x00"))
    return "1" * pad + (out or "")


# ---------------------------------------------------------------- extraction

# SecretPayload JSON keys for the vault / backup records
PAYLOAD_KEY_RES = (
    re.compile(rb'"ciphertext"\s*:\s*"'),
)

PAYLOAD_VERSION_RES = (
    re.compile(rb'"version"\s*:\s*(\d+)'),
    re.compile(rb'"version"\s*:\s*"([^"]+)"'),
)

# Known SecretPayload record names in the extension LevelDB. Backpack
# re-encrypts and rewrites records on wallet events; LevelDB keeps every
# historical version until compaction, so one record can appear many times.
RECORD_KEY_RES = (
    re.compile(rb"keyring-store-v\d+"),
    re.compile(rb"mnemonic-backup_[0-9A-Za-z-]+"),
)


def _record_key(payload, brace):
    """LevelDB record name a SecretPayload JSON belongs to, or None."""
    window = payload[max(0, brace - 256):brace]
    best = None
    for rx in RECORD_KEY_RES:
        for m in rx.finditer(window):
            if best is None or m.start() > best[0]:
                best = (m.start(), m.group().decode("ascii", "replace"))
    return best[1] if best else None


def _json_object_end(payload, start):
    """Index just past the closing } of the JSON object starting at start."""
    depth = 0
    i = start
    in_str = False
    esc = False
    while i < len(payload):
        c = payload[i]
        if in_str:
            if esc:
                esc = False
            elif c == 0x5C:
                esc = True
            elif c == 0x22:
                in_str = False
        else:
            if c == 0x22:
                in_str = True
            elif c == 0x7B:
                depth += 1
            elif c == 0x7D:
                depth -= 1
                if depth == 0:
                    return i + 1
        i += 1
    return -1


def _extract_payload_json(payload):
    """Find SecretPayload JSON objects inside a LevelDB payload."""
    start = 0
    while True:
        m = PAYLOAD_KEY_RES[0].search(payload, start)
        if not m:
            break
        # back up to the opening brace of the enclosing object
        brace = payload.rfind(b"{", 0, m.start())
        if brace != -1:
            end = _json_object_end(payload, brace)
            if end != -1:
                try:
                    obj = json.loads(payload[brace:end].decode("utf-8", "replace"))
                except ValueError:
                    obj = None
                if isinstance(obj, dict) and "ciphertext" in obj:
                    yield obj, _record_key(payload, brace)
        start = m.end()


def _decode_field(obj, key, ver):
    raw = obj[key]
    if not isinstance(raw, str):
        raise ValueError("field %s is not a string" % key)
    if ver == 1:
        return b58decode(raw)
    return base64.b64decode(raw)


def parse_secret_payload(obj):
    """-> {'blob', 'salt', 'nonce', 'iterations', 'ver', 'where'} or ValueError."""
    ver_field = obj.get("version")
    if isinstance(ver_field, int) and ver_field >= 3:
        ver = 3
    elif isinstance(ver_field, str) and ver_field == "base64":
        ver = 2
    elif ver_field is None:
        ver = 1
    else:
        raise ValueError("unsupported SecretPayload version %r" % (ver_field,))

    if obj.get("kdf") != "pbkdf2" or obj.get("digest") != "sha256":
        raise ValueError("unsupported kdf/digest %r/%r"
                         % (obj.get("kdf"), obj.get("digest")))

    iterations = obj.get("iterations")
    if not isinstance(iterations, int) or iterations < 1:
        raise ValueError("bad iterations field")

    blob = _decode_field(obj, "ciphertext", ver)
    nonce = _decode_field(obj, "nonce", ver)
    salt = _decode_field(obj, "salt", ver)

    if len(blob) < 48:
        raise ValueError("ciphertext blob too short (%d bytes)" % len(blob))
    if len(nonce) != 24:
        raise ValueError("nonce length %d != 24" % len(nonce))
    if len(salt) != 16:
        raise ValueError("salt length %d != 16" % len(salt))

    return {"blob": blob, "salt": salt, "nonce": nonce,
            "iterations": iterations, "ver": ver}


def format_hash(sp, blob, stock):
    """$backpack$<ver>$<iter>$<salt_b64>$<nonce_b64>$<blob_b64>."""
    if not stock:
        blob = blob[:48]  # tag(16) + first 32 stream bytes, seedless prefix
    return "$backpack$%d$%d$%s$%s$%s" % (
        sp["ver"], sp["iterations"],
        base64.b64encode(sp["salt"]).decode(),
        base64.b64encode(sp["nonce"]).decode(),
        base64.b64encode(blob).decode())


def _classify_key(key):
    """Match a raw LevelDB user key against known SecretPayload record names."""
    if not key:
        return None
    best = None
    for rx in RECORD_KEY_RES:
        for m in rx.finditer(key):
            if best is None or m.start() > best[0]:
                best = (m.start(), m.group().decode("ascii", "replace"))
    return best[1] if best else None


def extract_from_payload(payload, stock=False, record=None):
    out = []
    for obj, ctx_record in _extract_payload_json(payload):
        rec = record or ctx_record
        try:
            sp = parse_secret_payload(obj)
        except ValueError:
            continue
        if rec and rec.startswith("keyring-store"):
            what = "keyring store"
        elif rec and rec.startswith("mnemonic-backup"):
            what = "mnemonic backup"
        else:
            what = "vault"
        out.append({"hash": format_hash(sp, sp["blob"], stock), "mode": MODE,
                    "record": rec,
                    "where": "Backpack %s v%d" % (what, sp["ver"])})
    return out


def _select_entries(entries):
    """One hash per logical record; the keyring store wins over backups.

    The keyring store is a single blob holding every wallet of the profile
    (and its prefix decrypts to vault JSON, never seed words), so when it
    exists it is the only hash worth cracking. Without it, keep the newest
    version of each distinct record: different mnemonic-backup_<uuid> are
    different wallets and must all survive.
    """
    keyrings = [e for e in entries
                if e["record"] and e["record"].startswith("keyring-store")]
    if keyrings:
        return keyrings[-1:]
    latest = {}
    order = []
    for e in entries:
        key = e["record"] if e["record"] is not None else e["hash"]
        if key not in latest:
            order.append(key)
        latest[key] = e
    return [latest[k] for k in order]


def scan_dir(db_dir, stock=False):
    entries = []
    seen = set()
    for key, payload in leveldb_payloads(db_dir):
        record = _classify_key(key)
        for entry in extract_from_payload(payload, stock=stock, record=record):
            if entry["hash"] not in seen:
                seen.add(entry["hash"])
                entries.append(entry)
    entries = _select_entries(entries)
    note = None
    if not entries:
        note = ("%s: no password-protected Backpack vault found (the wallet "
                "may be unencrypted)" % db_dir)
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


def find_les_dirs():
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
    installs = []
    for les in find_les_dirs():
        profile_dir = os.path.dirname(les)
        profile_folder = os.path.basename(profile_dir)
        names = None
        try:
            subdirs = [e.name for e in os.scandir(les) if e.is_dir()]
        except OSError:
            continue
        matched = [BACKPACK_EXTENSION_ID] if BACKPACK_EXTENSION_ID in subdirs else []
        if not matched:
            matched = [d for d in subdirs if "backpack" in d.lower()]
        for d in matched:
            path = os.path.join(les, d)
            if names is None:
                names = read_profile_names(profile_dir)
            installs.append({
                "path": path,
                "browser": browser_label_for(les),
                "profile_folder": profile_folder,
                "profile_name": names.get(profile_folder),
                "extension": "Backpack",
            })
    return installs


# ---------------------------------------------------------------- interaction

GRAY = "\x1b[90m"
CYAN = "\x1b[36m"
RESET = "\x1b[0m"


def _enable_console_features():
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
    options = [("All installations found", None)] + \
              [(format_installation_option(i), None) for i in installs]
    choice = arrow_select("Select installation:", options, default=0)
    if choice == 0:
        return installs
    return [installs[choice - 1]]


def manual_pick_path():
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askdirectory(
            title="Select the Backpack extension storage folder")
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
# Pure-python XSalsa20-Poly1305 secretbox (stdlib only) — used ONLY by
# --self-test to build known-password vault blobs end-to-end.

_SIGMA = (0x61707865, 0x3320646e, 0x79622d32, 0x6b206574)


def _rotl32(v, n):
    v &= 0xFFFFFFFF  # C's u32 wrap: discard bits >= 2^32 before rotating
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _salsa20_rounds(state):
    x = list(state)
    for _ in range(10):
        x[4] ^= _rotl32(x[0] + x[12], 7)
        x[8] ^= _rotl32(x[4] + x[0], 9)
        x[12] ^= _rotl32(x[8] + x[4], 13)
        x[0] ^= _rotl32(x[12] + x[8], 18)
        x[9] ^= _rotl32(x[5] + x[1], 7)
        x[13] ^= _rotl32(x[9] + x[5], 9)
        x[1] ^= _rotl32(x[13] + x[9], 13)
        x[5] ^= _rotl32(x[1] + x[13], 18)
        x[14] ^= _rotl32(x[10] + x[6], 7)
        x[2] ^= _rotl32(x[14] + x[10], 9)
        x[6] ^= _rotl32(x[2] + x[14], 13)
        x[10] ^= _rotl32(x[6] + x[2], 18)
        x[3] ^= _rotl32(x[15] + x[11], 7)
        x[7] ^= _rotl32(x[3] + x[15], 9)
        x[11] ^= _rotl32(x[7] + x[3], 13)
        x[15] ^= _rotl32(x[11] + x[7], 18)
        x[1] ^= _rotl32(x[0] + x[3], 7)
        x[2] ^= _rotl32(x[1] + x[0], 9)
        x[3] ^= _rotl32(x[2] + x[1], 13)
        x[0] ^= _rotl32(x[3] + x[2], 18)
        x[6] ^= _rotl32(x[5] + x[4], 7)
        x[7] ^= _rotl32(x[6] + x[5], 9)
        x[4] ^= _rotl32(x[7] + x[6], 13)
        x[5] ^= _rotl32(x[4] + x[7], 18)
        x[11] ^= _rotl32(x[10] + x[9], 7)
        x[8] ^= _rotl32(x[11] + x[10], 9)
        x[9] ^= _rotl32(x[8] + x[11], 13)
        x[10] ^= _rotl32(x[9] + x[8], 18)
        x[12] ^= _rotl32(x[15] + x[14], 7)
        x[13] ^= _rotl32(x[12] + x[15], 9)
        x[14] ^= _rotl32(x[13] + x[12], 13)
        x[15] ^= _rotl32(x[14] + x[13], 18)
    return x


def _hsalsa20(key, nonce16):
    s = (_SIGMA[0],
         int.from_bytes(key[0:4], "little"),
         int.from_bytes(key[4:8], "little"),
         int.from_bytes(key[8:12], "little"),
         int.from_bytes(key[12:16], "little"),
         _SIGMA[1],
         int.from_bytes(nonce16[0:4], "little"),
         int.from_bytes(nonce16[4:8], "little"),
         int.from_bytes(nonce16[8:12], "little"),
         int.from_bytes(nonce16[12:16], "little"),
         _SIGMA[2],
         int.from_bytes(key[16:20], "little"),
         int.from_bytes(key[20:24], "little"),
         int.from_bytes(key[24:28], "little"),
         int.from_bytes(key[28:32], "little"),
         _SIGMA[3])
    out = _salsa20_rounds(s)
    return b"".join(out[i].to_bytes(4, "little") for i in (0, 5, 10, 15, 6, 7, 8, 9))


def _salsa20_block(key, nonce8, counter):
    s = (_SIGMA[0],
         int.from_bytes(key[0:4], "little"),
         int.from_bytes(key[4:8], "little"),
         int.from_bytes(key[8:12], "little"),
         int.from_bytes(key[12:16], "little"),
         _SIGMA[1],
         int.from_bytes(nonce8[0:4], "little"),
         int.from_bytes(nonce8[4:8], "little"),
         counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF,
         _SIGMA[2],
         int.from_bytes(key[16:20], "little"),
         int.from_bytes(key[20:24], "little"),
         int.from_bytes(key[24:28], "little"),
         int.from_bytes(key[28:32], "little"),
         _SIGMA[3])
    out = _salsa20_rounds(s)
    return b"".join(((out[i] + s[i]) & 0xFFFFFFFF).to_bytes(4, "little")
                    for i in range(16))


def _xsalsa20_stream(key, nonce, length):
    sub = _hsalsa20(key, nonce[:16])
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += _salsa20_block(sub, nonce[16:24], counter)
        counter += 1
    return bytes(out[:length])


def _poly1305_mac(msg, key):
    r0 = int.from_bytes(key[0:4], "little") & 0x0fffffff
    r1 = int.from_bytes(key[4:8], "little") & 0x0ffffffc
    r2 = int.from_bytes(key[8:12], "little") & 0x0ffffffc
    r3 = int.from_bytes(key[12:16], "little") & 0x0ffffffc
    s1, s2, s3 = r1 + (r1 >> 2), r2 + (r2 >> 2), r3 + (r3 >> 2)
    h0 = h1 = h2 = h3 = h4 = 0
    for off in range(0, len(msg), 16):
        block = msg[off:off + 16]
        n = int.from_bytes(block, "little") + (1 << (8 * len(block)))
        # block add with inter-limb carry (h0 -> h1 -> h2 -> h3), then padbit
        d0 = h0 + (n & 0xffffffff)
        h0 = d0 & 0xffffffff
        d1 = h1 + (d0 >> 32) + ((n >> 32) & 0xffffffff)
        h1 = d1 & 0xffffffff
        d2 = h2 + (d1 >> 32) + ((n >> 64) & 0xffffffff)
        h2 = d2 & 0xffffffff
        d3 = h3 + (d2 >> 32) + ((n >> 96) & 0xffffffff)
        h3 = d3 & 0xffffffff
        h4 += (d3 >> 32) + (n >> 128)
        # h *= r mod 2^130-5
        d0 = h0 * r0 + h1 * s3 + h2 * s2 + h3 * s1
        d1 = h0 * r1 + h1 * r0 + h2 * s3 + h3 * s2 + h4 * s1
        d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s3 + h4 * s2
        d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s3
        h4 = h4 * r0
        h0 = d0 & 0xffffffff
        d1 += d0 >> 32
        h1 = d1 & 0xffffffff
        d2 += d1 >> 32
        h2 = d2 & 0xffffffff
        d3 += d2 >> 32
        h3 = d3 & 0xffffffff
        h4 += d3 >> 32
        c = (h4 >> 2) + (h4 & ~3)
        h4 &= 3
        t = h0 + c
        h0 = t & 0xffffffff
        t = h1 + (t >> 32)
        h1 = t & 0xffffffff
        t = h2 + (t >> 32)
        h2 = t & 0xffffffff
        t = h3 + (t >> 32)
        h3 = t & 0xffffffff
        h4 += t >> 32
    # final: h = min(h, p) conditionally via g = h + 5 (carry from unmasked sums)
    t64 = h0 + 5
    g0 = t64 & 0xffffffff
    t64 = h1 + (t64 >> 32)
    g1 = t64 & 0xffffffff
    t64 = h2 + (t64 >> 32)
    g2 = t64 & 0xffffffff
    t64 = h3 + (t64 >> 32)
    g3 = t64 & 0xffffffff
    g4 = h4 + (t64 >> 32)
    mask = (0 - (g4 >> 2)) & 0xFFFFFFFF
    h0 = (h0 & ~mask) | (g0 & mask)
    h1 = (h1 & ~mask) | (g1 & mask)
    h2 = (h2 & ~mask) | (g2 & mask)
    h3 = (h3 & ~mask) | (g3 & mask)
    mac = (h0 + int.from_bytes(key[16:20], "little")
           + (h1 + int.from_bytes(key[20:24], "little")) * (1 << 32)
           + (h2 + int.from_bytes(key[24:28], "little")) * (1 << 64)
           + (h3 + int.from_bytes(key[28:32], "little")) * (1 << 96))
    return (mac & ((1 << 128) - 1)).to_bytes(16, "little")


def _secretbox_seal(key, nonce, plaintext):
    stream = _xsalsa20_stream(key, nonce, len(plaintext) + 32)
    ct = bytes(a ^ b for a, b in zip(plaintext, stream[32:32 + len(plaintext)]))
    tag = _poly1305_mac(ct, stream[:32])
    return tag + ct


def _secretbox_open(key, nonce, blob):
    tag, ct = blob[:16], blob[16:]
    stream = _xsalsa20_stream(key, nonce, len(ct) + 32)
    if _poly1305_mac(ct, stream[:32]) != tag:
        return None
    return bytes(a ^ b for a, b in zip(ct, stream[32:32 + len(ct)]))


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


def _pbkdf2_input(password, ver):
    if ver == 3:
        import hashlib
        return ("bp_sha256_" + base64.b64encode(
            hashlib.sha256(password).digest()).decode()).encode()
    return password


def _make_secret_payload(password, ver, iterations, vault_json,
                         salt=None, nonce=None):
    import hashlib
    kdf_input = _pbkdf2_input(password, ver)
    salt = bytes(range(16)) if salt is None else salt
    nonce = bytes(range(24)) if nonce is None else nonce
    key = hashlib.pbkdf2_hmac("sha256", kdf_input, salt, iterations, 32)
    blob = _secretbox_seal(key, nonce, vault_json.encode())
    if ver == 1:
        fields = {"ciphertext": b58encode(blob),
                  "nonce": b58encode(nonce),
                  "salt": b58encode(salt),
                  "kdf": "pbkdf2", "iterations": iterations,
                  "digest": "sha256"}
    else:
        fields = {"ciphertext": base64.b64encode(blob).decode(),
                  "nonce": base64.b64encode(nonce).decode(),
                  "salt": base64.b64encode(salt).decode(),
                  "kdf": "pbkdf2", "iterations": iterations,
                  "digest": "sha256"}
        if ver == 3:
            fields["version"] = 3
        elif ver == 2:
            fields["version"] = "base64"
    return json.dumps(fields, separators=(",", ":")).encode()


def self_test():
    import hashlib

    # base58 codec round-trip
    assert b58decode(b58encode(b"\x00\x01\x02hello")) == b"\x00\x01\x02hello"
    assert b58decode("1") == b"\x00"

    vault_json = '{"users":{"9f3a2b1c-0000-4000-8000-111111111111":{' \
                 '"uuid":"9f3a2b1c-0000-4000-8000-111111111111",' \
                 '"username":"alice","mnemonic":"' + \
                 " ".join(["abandon"] * 11) + ' ability",' + \
                 '"blockchains":{}},"lastUsedTs":1700000000000}'

    for ver, iters in ((1, 100000), (3, 600000)):
        raw = _make_secret_payload(b"backpack-test-pw", ver, iters, vault_json)

        # parse back through the extraction path
        objs = list(_extract_payload_json(b"\x01" + raw))
        assert len(objs) == 1, ver
        sp = parse_secret_payload(objs[0][0])
        assert sp["ver"] == ver and sp["iterations"] == iters

        h_prefix = format_hash(sp, sp["blob"], stock=False)
        h_stock = format_hash(sp, sp["blob"], stock=True)
        assert h_prefix == "$backpack$%d$%d$%s$%s$%s" % (
            ver, iters, base64.b64encode(sp["salt"]).decode(),
            base64.b64encode(sp["nonce"]).decode(),
            base64.b64encode(sp["blob"][:48]).decode()), h_prefix
        assert h_stock.endswith(base64.b64encode(sp["blob"]).decode())
        assert re.fullmatch(
            r"\$backpack\$\d\$\d+\$[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{32}"
            r"\$[A-Za-z0-9+/]+={0,2}", h_prefix), h_prefix

        # wrong-password tag failure + right-password open
        key = hashlib.pbkdf2_hmac("sha256", _pbkdf2_input(b"backpack-test-pw", ver),
                                  sp["salt"], iters, 32)
        assert _secretbox_open(key, sp["nonce"], sp["blob"]).decode() == vault_json
        bad = hashlib.pbkdf2_hmac("sha256", _pbkdf2_input(b"nope", ver),
                                  sp["salt"], iters, 32)
        assert _secretbox_open(bad, sp["nonce"], sp["blob"]) is None

        # the 90016 prefix check sees only the vault-JSON start (no seed words)
        stream = _xsalsa20_stream(key, sp["nonce"], 64)
        prefix_pt = bytes(a ^ b for a, b in zip(sp["blob"][16:48], stream[32:64]))
        assert prefix_pt.startswith(b'{"users":{"'), prefix_pt
        assert b"abandon" not in prefix_pt

        # end-to-end through a synthetic LevelDB .log
        with tempfile.TemporaryDirectory() as td:
            _write_log(os.path.join(td, "000003.log"),
                   [(b"_keyring-store-v2" if ver == 3 else b"_keyring-store",
                     b"\x01" + raw)])
            res = scan_dir(td)
            assert res["note"] is None and len(res["hashes"]) == 1, (ver, res)
            assert res["hashes"][0]["hash"] == h_prefix
            res_s = scan_dir(td, stock=True)
            assert res_s["hashes"][0]["hash"] == h_stock

    # record selection: keyring store beats backup versions; one hash per
    # logical record (historical rewrites of the same record collapse to
    # the newest one; different backup uuids are different wallets)
    raw_kr = _make_secret_payload(b"backpack-test-pw", 3, 600000, vault_json)
    raw_b1 = _make_secret_payload(b"backpack-test-pw", 3, 600000, vault_json,
                                  salt=bytes(range(16, 32)))
    raw_b2 = _make_secret_payload(b"backpack-test-pw", 3, 600000, vault_json,
                                  salt=bytes(range(32, 48)))
    raw_b3 = _make_secret_payload(b"backpack-test-pw", 3, 600000, vault_json,
                                  salt=bytes(range(48, 64)))
    uuid_a = b"mnemonic-backup_11111111-2222-3333-4444-555555555555"
    uuid_b = b"mnemonic-backup_66666666-7777-8888-9999-aaaaaaaaaaaa"

    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"), [
            (uuid_a, b"\x01" + raw_b1),
            (b"keyring-store-v2", b"\x01" + raw_kr),
            (uuid_a, b"\x01" + raw_b2),
        ])
        res = scan_dir(td)
        assert len(res["hashes"]) == 1, res
        assert res["hashes"][0]["record"] == "keyring-store-v2"

    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"), [
            (uuid_a, b"\x01" + raw_b1),
            (uuid_a, b"\x01" + raw_b2),
        ])
        res = scan_dir(td)
        assert len(res["hashes"]) == 1, res
        assert res["hashes"][0]["record"] == uuid_a.decode()
        assert base64.b64encode(bytes(range(32, 48))).decode() \
            in res["hashes"][0]["hash"]  # newest version kept

    with tempfile.TemporaryDirectory() as td:
        _write_log(os.path.join(td, "000003.log"), [
            (uuid_a, b"\x01" + raw_b2),
            (uuid_b, b"\x01" + raw_b3),
        ])
        res = scan_dir(td)
        assert len(res["hashes"]) == 2, res

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isdir(path):
        return [{"path": path, "browser": None, "profile_folder": None,
                 "profile_name": None, "extension": "Backpack"}]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $backpack$ hashes from the Backpack browser "
                    "extension. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific extension storage directory "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected installation "
                             "without prompting")
    parser.add_argument("--stock", action="store_true",
                        help="emit the full secretbox blob (AEAD-tag check) "
                             "instead of the seedless 48-byte prefix")
    parser.add_argument("--output", metavar="FILE", default=None,
                        help="where to save the result (default: "
                             "backpack-hash.txt next to the script)")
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
            print("No Backpack installations detected on this machine.")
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
                print("No Backpack installations detected on this machine.")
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
            result = scan_dir(t["path"], stock=args.stock)
        if t.get("browser"):
            where = "%s, %s" % (t["browser"], t["profile_folder"])
            if t.get("profile_name"):
                where += ' ("%s")' % t["profile_name"]
        else:
            where = "Backpack"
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
