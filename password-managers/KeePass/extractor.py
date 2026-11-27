#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""KeePass extractor — emits $keepass$ hashes (stock hashcat modes
13400 / 34300 / 34301).

The extractor parses the KDBX container header itself (stdlib only):

  KDBX 2/3.1 (AES-KDF)     -> mode 13400
    $keepass$*2*<rounds>*0*<master seed>*<transform seed>*<encryption IV>*
    <stream start bytes>*<first 32 encrypted payload bytes>
    The last field is a 32-byte ciphertext sample: the decrypted stream must
    begin with the 32 stream-start bytes, which verifies the password.

  KDBX 4.x + Argon2d/id    -> mode 34300
  KDBX 4.x + AES-KDF       -> mode 34301
    $keepass$*4*<iterations>*<kdf-uuid 4B hex>*<memory>*<argon version>*
    <parallelism>*<master seed>*<kdf salt>*<whole outer header hex>*
    <header HMAC-SHA256>
    The header hex covers the file from offset 0 through the end-of-header
    field — exactly the bytes the stored HMAC authenticates.

Layout per the KDBX spec (https://keepass.info/help/kb/kdbx.html); line
formats per the hashcat stock modules 13400/34300/34301 (module_hash_decode).
Only KDF parameters, seeds, the header and verifiers are emitted — never
entry data. Key-file usage is not recorded inside a .kdbx, so lines are
password-only; key-file-only databases (mode 29700) and KeePass 1.x (.kdb)
are out of scope.
"""

import argparse
import hashlib
import os
import platform
import re
import shutil
import sys
import threading

MODE_KDBX3 = 13400    # KeePass KDBX 2/3.1 (AES-KDF)
MODE_KDBX4_ARGON2 = 34300  # KeePass KDBX 4, Argon2d/id
MODE_KDBX4_AESKDF = 34301  # KeePass KDBX 4, AES-KDF
OUTPUT_NAME = "keepass-hash.txt"

KDBX_SIG = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5"
KDBX1_SIG2 = b"\x65\xfb\x4b\xb5"  # KeePass 1.x .kdb (second signature word)
AES256_CIPHER_UUID = bytes.fromhex("31c1f2e6bf714350be5805216afc5aff")

# KDF UUID routing by first 4 bytes (hex) — the same strings the hashcat
# modules match against token 3 of the $keepass$*4 line.
KDF_AESKDF = "c9d9f39a"
KDF_ARGON2D = "ef636ddf"
KDF_ARGON2ID = "9e298b19"

MAX_DEPTH = 3
COMMON_DIR_NAMES = ("Documents", "Desktop", "Downloads")
SKIP_DIRS = {
    "node_modules", "$recycle.bin", "recycler", "system volume information",
    ".git", ".trash", "library", "windows", "program files",
    "program files (x86)", "programdata",
}
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


class KdbxError(Exception):
    """Raised for files that are not usable KeePass databases."""


# ------------------------------------------------------------------ hashing

def format_kdbx3(rounds, master_seed, transform_seed, enc_iv,
                 stream_start, ct32):
    """$keepass$*2*<rounds>*0*<master>*<transform>*<iv>*<start>*<ct32>."""
    return "$keepass$*2*%d*0*%s*%s*%s*%s*%s" % (
        rounds, master_seed.hex(), transform_seed.hex(), enc_iv.hex(),
        stream_start.hex(), ct32.hex())


def format_kdbx4(iterations, kdf_uuid4, memory, version, parallelism,
                 master_seed, kdf_salt, header_raw, header_hmac):
    """$keepass$*4*<iters>*<uuid4>*<mem>*<ver>*<par>*<master>*<salt>*
    <header hex>*<header hmac>."""
    return "$keepass$*4*%d*%s*%d*%d*%d*%s*%s*%s*%s" % (
        iterations, kdf_uuid4, memory, version, parallelism,
        master_seed.hex(), kdf_salt.hex(), header_raw.hex(),
        header_hmac.hex())


# ---------------------------------------------------------------- extraction

def _outer_header_v3(data, pos):
    """KDBX 2/3 header fields (u16 LE lengths) -> ({id: value}, end_pos)."""
    fields = {}
    while True:
        if pos + 3 > len(data):
            raise KdbxError("truncated header")
        fid = data[pos]
        ln = int.from_bytes(data[pos + 1:pos + 3], "little")
        pos += 3
        if pos + ln > len(data):
            raise KdbxError("truncated header field")
        if fid != 0:
            fields[fid] = data[pos:pos + ln]
        pos += ln
        if fid == 0:
            return fields, pos


def _outer_header_v4(data, pos):
    """KDBX 4 header fields (u32 LE lengths) -> ({id: value}, end_pos)."""
    fields = {}
    while True:
        if pos + 5 > len(data):
            raise KdbxError("truncated header")
        fid = data[pos]
        ln = int.from_bytes(data[pos + 1:pos + 5], "little")
        pos += 5
        if pos + ln > len(data):
            raise KdbxError("truncated header field")
        if fid != 0:
            fields[fid] = data[pos:pos + ln]
        pos += ln
        if fid == 0:
            return fields, pos


def _variant_dictionary(blob):
    """KDBX 4 KdfParameters variant dictionary -> {name: int|bytes}."""
    try:
        pos = 2  # u16 LE dictionary version
        out = {}
        while True:
            vtype = blob[pos]
            pos += 1
            if vtype == 0:
                return out
            name_len = int.from_bytes(blob[pos:pos + 4], "little")
            pos += 4
            name = bytes(blob[pos:pos + name_len]).decode("ascii", "replace")
            pos += name_len
            value_len = int.from_bytes(blob[pos:pos + 4], "little")
            pos += 4
            value = blob[pos:pos + value_len]
            pos += value_len
            if vtype in (0x04, 0x05, 0x0C, 0x0D):  # UInt32/UInt64/Int32/Int64
                out[name] = int.from_bytes(value, "little")
            else:  # ByteArray (0x42), String (0x18), Bool (0x08), ...
                out[name] = bytes(value)
    except (IndexError, ValueError):
        raise KdbxError("malformed KDF parameters")


def _need(fields, fid, size, what):
    value = fields.get(fid)
    if value is None or len(value) != size:
        raise KdbxError("missing or short %s header field" % what)
    return value


def parse_kdbx(data):
    """KDBX file bytes -> (mode, hash_line, detail). Raises KdbxError."""
    if len(data) < 12 or data[:8] != KDBX_SIG:
        raise KdbxError("not a KDBX file (bad signature)")
    version = int.from_bytes(data[8:12], "little")
    major = version >> 16

    if major in (2, 3):
        return _parse_kdbx3(data)
    if major == 4:
        return _parse_kdbx4(data, version)
    raise KdbxError("unsupported KDBX version 0x%08x (KeePass 1.x .kdb and "
                    "other formats are not covered)" % version)


def _parse_kdbx3(data):
    fields, end = _outer_header_v3(data, 12)
    cipher = _need(fields, 2, 16, "CipherID")
    if cipher != AES256_CIPHER_UUID:
        raise KdbxError("unsupported cipher (only AES-256 databases can be "
                        "cracked)")
    master = _need(fields, 4, 32, "MasterSeed")
    transform = _need(fields, 5, 32, "TransformSeed")
    rounds_raw = _need(fields, 6, 8, "TransformRounds")
    rounds = int.from_bytes(rounds_raw, "little")
    if rounds > 9999999999:  # module token limit: 10 digits
        raise KdbxError("transform rounds too large for hashcat")
    enc_iv = _need(fields, 7, 16, "EncryptionIV")
    stream_start = _need(fields, 9, 32, "StreamStartBytes")
    ct32 = data[end:end + 32]
    if len(ct32) < 32:
        raise KdbxError("encrypted payload missing or truncated")
    line = format_kdbx3(rounds, master, transform, enc_iv, stream_start,
                        ct32)
    detail = "KDBX %d, AES-KDF, %d rounds" % (3, rounds)
    return MODE_KDBX3, line, detail


def _parse_kdbx4(data, version):
    fields, end = _outer_header_v4(data, 12)
    header_raw = data[:end]
    if len(data) < end + 64:
        raise KdbxError("truncated file (header hash/HMAC missing)")
    stored_sha = data[end:end + 32]
    header_hmac = data[end + 32:end + 64]
    if hashlib.sha256(header_raw).digest() != stored_sha:
        raise KdbxError("header SHA-256 mismatch (file corrupt?)")
    if len(header_raw) < 200 or len(header_raw) > 4096:
        raise KdbxError("outer header size outside the range hashcat "
                        "accepts (200-4096 bytes)")

    master = _need(fields, 4, 32, "MasterSeed")
    kdf = _variant_dictionary(_need_raw(fields, 11))
    kdf_uuid = kdf.get("$UUID")
    if not isinstance(kdf_uuid, bytes) or len(kdf_uuid) != 16:
        raise KdbxError("KDF parameters without a $UUID")
    uuid4 = kdf_uuid[:4].hex()

    if uuid4 == KDF_AESKDF:
        rounds = kdf.get("R")
        salt = kdf.get("S")
        if not isinstance(rounds, int) or rounds < 1:
            raise KdbxError("AES-KDF without an R (rounds) parameter")
        if rounds > 9999999999:
            raise KdbxError("AES-KDF rounds too large for hashcat")
        if not isinstance(salt, bytes) or len(salt) != 32:
            raise KdbxError("AES-KDF without a 32-byte S (seed) parameter")
        line = format_kdbx4(rounds, uuid4, 0, 0, 0, master, salt,
                            header_raw, header_hmac)
        detail = "KDBX 4.%d, AES-KDF, %d rounds" % (version & 0xffff, rounds)
        return MODE_KDBX4_AESKDF, line, detail

    if uuid4 in (KDF_ARGON2D, KDF_ARGON2ID):
        iters = kdf.get("I")
        memory = kdf.get("M")
        lanes = kdf.get("P")
        aver = kdf.get("V", 0x13)
        salt = kdf.get("S")
        kind = "Argon2d" if uuid4 == KDF_ARGON2D else "Argon2id"
        if not isinstance(iters, int) or not 1 <= iters <= 99999:
            raise KdbxError("%s iterations (I) outside the range hashcat "
                            "accepts (1-99999)" % kind)
        if not isinstance(memory, int) or memory < 1 \
                or memory > 999999999999:
            raise KdbxError("%s memory (M) parameter missing or too large"
                            % kind)
        if not isinstance(lanes, int) or not 1 <= lanes <= 32:
            raise KdbxError("%s parallelism (P) outside 1-32" % kind)
        if not isinstance(aver, int) or aver > 999:
            raise KdbxError("%s version (V) parameter malformed" % kind)
        if not isinstance(salt, bytes) or len(salt) != 32:
            raise KdbxError("%s without a 32-byte S (salt) parameter" % kind)
        line = format_kdbx4(iters, uuid4, memory, aver, lanes, master, salt,
                            header_raw, header_hmac)
        detail = "KDBX 4.%d, %s, %d iterations, %d bytes memory, %d lanes" \
                 % (version & 0xffff, kind, iters, memory, lanes)
        return MODE_KDBX4_ARGON2, line, detail

    raise KdbxError("unsupported KDF (UUID %s...) — only AES-KDF and "
                    "Argon2d/id can be cracked" % uuid4)


def _need_raw(fields, fid):
    value = fields.get(fid)
    if value is None:
        raise KdbxError("missing KdfParameters header field")
    return value


def scan_file(path):
    """One .kdbx file -> {'hashes': [...], 'note': str|None}."""
    try:
        with open(path, "rb") as f:
            data = f.read(4200 + 4096 + 64)  # header cap + margin
    except OSError as e:
        return {"hashes": [], "note": "%s: could not read (%s)" % (path, e)}
    try:
        mode, line, detail = parse_kdbx(data)
    except KdbxError as e:
        return {"hashes": [], "note": "%s: %s" % (path, e)}
    return {"hashes": [{"hash": line, "mode": mode, "where": detail}],
            "note": None}


# ---------------------------------------------------------------- discovery

def path_parts(path):
    return [p for p in re.split(r"[\\/]+", path) if p]


def _existing(paths):
    out = []
    for p in paths:
        if p and os.path.isfile(p) and p not in out:
            out.append(p)
    return out


def _mru_keepass2_xml(cfg):
    """KeePass2 config -> [(db_path, uses_keyfile_or_none)]."""
    try:
        import xml.etree.ElementTree as ET
        root = ET.parse(cfg).getroot()
    except Exception:
        return []
    out = []
    for item in root.iter():
        if item.tag.split("}")[-1] != "Item":
            continue
        db = None
        keyfile = False
        for sub in item.iter():
            tag = sub.tag.split("}")[-1]
            if tag == "Database" and sub.text:
                db = sub.text.strip()
            elif tag == "Type" and sub.text \
                    and sub.text.strip() not in ("Password", ""):
                keyfile = True
        if db and db.lower().endswith(".kdbx"):
            out.append((db, keyfile))
    return out


def _mru_keepassxc_ini(cfg):
    """KeePassXC keepassxc.ini -> [db_path]."""
    try:
        with open(cfg, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        if not line.lower().startswith("lastdatabases"):
            continue
        value = line.split("=", 1)[1].strip()
        # Qt writes QStringList comma-separated, escaping commas as \,
        for part in value.replace("\\,", "\x00").split(","):
            part = part.replace("\x00", ",").strip().strip('"')
            if part.lower().endswith(".kdbx"):
                out.append(part)
    return out


def config_db_paths():
    """-> [(path, where, keyfile_hint)] from KeePass2 / KeePassXC configs."""
    system = platform.system()
    home = os.path.expanduser("~")
    appdata = os.environ.get("APPDATA", os.path.join(home, "AppData",
                                                     "Roaming"))
    kp2 = [os.path.join(appdata, "KeePass", "KeePass.config.xml"),
           os.path.join(home, ".config", "KeePass", "KeePass.config.xml")]
    xc = [os.path.join(appdata, "keepassxc", "keepassxc.ini"),
          os.path.join(home, ".config", "keepassxc", "keepassxc.ini"),
          os.path.join(home, "Library", "Application Support", "keepassxc",
                       "keepassxc.ini")]
    out = []
    for cfg in kp2:
        for db, keyfile in _mru_keepass2_xml(cfg):
            out.append((db, "KeePass recent list", keyfile))
    for cfg in xc:
        for db in _mru_keepassxc_ini(cfg):
            out.append((db, "KeePassXC recent list", False))
    return out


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


def common_folder_dbs():
    """*.kdbx in the usual document/cloud-sync folders (shallow)."""
    home = os.path.expanduser("~")
    bases = [os.path.join(home, d) for d in COMMON_DIR_NAMES]
    try:
        for entry in os.scandir(home):
            if entry.is_dir(follow_symlinks=False) and (
                    entry.name.startswith("Dropbox")
                    or entry.name.startswith("OneDrive")):
                bases.append(entry.path)
    except OSError:
        pass
    hits = []
    for base in bases:
        if os.path.isdir(base):
            _walk_candidates(base,
                             lambda n: n.lower().endswith(".kdbx"),
                             MAX_DEPTH, hits)
    return hits


def find_files():
    """-> [{'path', 'where', 'keyfile'}] candidate .kdbx files."""
    found = []
    seen = set()
    for db, where, keyfile in config_db_paths():
        real = os.path.normpath(db)
        if real not in seen and os.path.isfile(db):
            seen.add(real)
            found.append({"path": db, "where": where, "keyfile": keyfile})
    for db in common_folder_dbs():
        real = os.path.normpath(db)
        if real not in seen:
            seen.add(real)
            found.append({"path": db, "where": "file search",
                          "keyfile": False})
    return sorted(found, key=lambda s: s["path"])


def targets_from_path(path):
    """--dir / Manual: a .kdbx file, or a folder scanned (recursively)."""
    if os.path.isfile(path):
        return [{"path": path, "where": "selected file", "keyfile": False}]
    if os.path.isdir(path):
        hits = []
        _walk_candidates(path, lambda n: n.lower().endswith(".kdbx"), 4,
                         hits, cap=500)
        return [{"path": h, "where": "selected folder", "keyfile": False}
                for h in sorted(hits)] or None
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
    """Native file-picker dialog for a .kdbx (tkinter); typed-input fallback.
    A folder path is accepted too (it will be scanned for .kdbx files)."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select your KeePass database (.kdbx)",
            filetypes=[("KeePass database", "*.kdbx"),
                       ("All files", "*.*")])
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the .kdbx file path (or a folder to "
                        "scan): ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# --- Fixture 1: KDBX 3.1 (mode 13400). Header fields use u16 LE lengths;
# every byte is fixed below, so the expected line is hand-computed.
ST3_HEADER_HEX = (
    "03d9a29a67fb4bb5"          # signature
    "01000300"                  # version 3.1 (0x00030001 LE)
    "02" "1000" "31c1f2e6bf714350be5805216afc5aff"   # CipherID = AES-256
    "03" "0400" "01000000"      # CompressionFlags = gzip
    "04" "2000" "000102030405060708090a0b0c0d0e0f"  # MasterSeed
                "101112131415161718191a1b1c1d1e1f"
    "05" "2000" "202122232425262728292a2b2c2d2e2f"  # TransformSeed
                "303132333435363738393a3b3c3d3e3f"
    "06" "0800" "40420f0000000000"                  # 1,000,000 rounds
    "07" "1000" "505152535455565758595a5b5c5d5e5f"  # EncryptionIV
    "08" "2000" "606162636465666768696a6b6c6d6e6f"  # ProtectedStreamKey
                "707172737475767778797a7b7c7d7e7f"
    "09" "2000" "808182838485868788898a8b8c8d8e8f"  # StreamStartBytes
                "909192939495969798999a9b9c9d9e9f"
    "0a" "0400" "02000000"      # InnerRandomStreamID = Salsa20
    "00" "0400" "0d0a0d0a"      # EndOfHeader
)
ST3_PAYLOAD_HEX = ("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
                   "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf")  # first 32 ct bytes
ST3_LINE = (
    "$keepass$*2*1000000*0*"
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f*"
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f*"
    "505152535455565758595a5b5c5d5e5f*"
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f*"
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
)

# --- Fixture 2: KDBX 4.0 + Argon2d (mode 34300). u32 LE header lengths.
ST4_KDF_DICT_HEX = (
    "0001"                      # variant dictionary version 0x0100
    "42" "05000000" "2455554944" "10000000"
        "ef636ddf8c29444b91f7a9a403e30a0c"     # $UUID = Argon2d
    "04" "01000000" "56" "04000000" "13000000"          # V = 19
    "05" "01000000" "49" "08000000" "0300000000000000"  # I = 3
    "05" "01000000" "4d" "08000000" "0000400000000000"  # M = 4194304
    "04" "01000000" "50" "04000000" "01000000"          # P = 1
    "42" "01000000" "53" "20000000"
        "202122232425262728292a2b2c2d2e2f"
        "303132333435363738393a3b3c3d3e3f"              # S = salt
    "00"
)
ST4_HEADER_HEX = (
    "03d9a29a67fb4bb5"          # signature
    "00000400"                  # version 4.0
    "02" "10000000" "31c1f2e6bf714350be5805216afc5aff"  # CipherID AES-256
    "03" "04000000" "00000000"  # CompressionFlags = none
    "04" "20000000" "000102030405060708090a0b0c0d0e0f"  # MasterSeed
                    "101112131415161718191a1b1c1d1e1f"
    "0b" "8b000000" + ST4_KDF_DICT_HEX                  # KdfParameters
    + "07" "10000000" "404142434445464748494a4b4c4d4e4f"  # EncryptionIV
    + "00" "04000000" "0d0a0d0a"  # EndOfHeader
)
ST4_HMAC_HEX = ("aa" * 32)
ST4_LINE = (
    "$keepass$*4*3*ef636ddf*4194304*19*1*"
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f*"
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f*"
    + ST4_HEADER_HEX + "*" + ST4_HMAC_HEX
)

# --- Fixture 3: KDBX 4.1 + AES-KDF (mode 34301).
ST4C_KDF_DICT_HEX = (
    "0001"
    "42" "05000000" "2455554944" "10000000"
        "c9d9f39a628a4460bf740d08c18a4fea"              # $UUID = AES-KDF
    "05" "01000000" "52" "08000000" "80841e0000000000"  # R = 2,000,000
    "42" "01000000" "53" "20000000"
        "202122232425262728292a2b2c2d2e2f"
        "303132333435363738393a3b3c3d3e3f"              # S = seed
    "00"
)
ST4C_HEADER_HEX = (
    "03d9a29a67fb4bb5"
    "01000400"                  # version 4.1
    "02" "10000000" "31c1f2e6bf714350be5805216afc5aff"
    "03" "04000000" "01000000"
    "04" "20000000" "000102030405060708090a0b0c0d0e0f"
                    "101112131415161718191a1b1c1d1e1f"
    "0b" "5d000000" + ST4C_KDF_DICT_HEX
    + "07" "10000000" "404142434445464748494a4b4c4d4e4f"
    + "00" "04000000" "0d0a0d0a"
)
ST4C_HMAC_HEX = ("bb" * 32)
ST4C_LINE = (
    "$keepass$*4*2000000*c9d9f39a*0*0*0*"
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f*"
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f*"
    + ST4C_HEADER_HEX + "*" + ST4C_HMAC_HEX
)

# Argon2id variant of fixture 2: only the KDF UUID changes.
ST4ID_UUID_OLD = bytes.fromhex("ef636ddf8c29444b91f7a9a403e30a0c")
ST4ID_UUID_NEW = bytes.fromhex("9e298b19e4074021b8dbb5afbcac0609")


def _fixture_v4(header_hex, hmac_hex):
    """Full KDBX4 file bytes: header + SHA-256(header) + HMAC + payload."""
    header = bytes.fromhex(header_hex)
    return (header + hashlib.sha256(header).digest()
            + bytes.fromhex(hmac_hex) + b"\x00" * 64)


def self_test():
    import tempfile

    # KDBX 3.1 -> 13400
    data3 = bytes.fromhex(ST3_HEADER_HEX + ST3_PAYLOAD_HEX) + b"\xff" * 128
    mode, line, detail = parse_kdbx(data3)
    assert mode == MODE_KDBX3, mode
    assert line == ST3_LINE, line
    assert "1,000,000" in detail.replace("1000000", "1,000,000") \
        or "1000000" in detail

    # KDBX 4.0 Argon2d -> 34300
    mode, line, _ = parse_kdbx(_fixture_v4(ST4_HEADER_HEX, ST4_HMAC_HEX))
    assert mode == MODE_KDBX4_ARGON2, mode
    assert line == ST4_LINE, line

    # KDBX 4.0 Argon2id -> 34300 (routing by the UUID prefix)
    header_id = bytes.fromhex(ST4_HEADER_HEX).replace(ST4ID_UUID_OLD,
                                                      ST4ID_UUID_NEW)
    file_id = (header_id + hashlib.sha256(header_id).digest()
               + bytes.fromhex(ST4_HMAC_HEX) + b"\x00" * 64)
    mode, line, _ = parse_kdbx(file_id)
    assert mode == MODE_KDBX4_ARGON2, mode
    expected_id = ST4_LINE.replace("*ef636ddf*", "*9e298b19*").replace(
        ST4ID_UUID_OLD.hex(), ST4ID_UUID_NEW.hex())
    assert line == expected_id, line

    # KDBX 4.1 AES-KDF -> 34301
    mode, line, detail = parse_kdbx(_fixture_v4(ST4C_HEADER_HEX,
                                                ST4C_HMAC_HEX))
    assert mode == MODE_KDBX4_AESKDF, mode
    assert line == ST4C_LINE, line

    # junk / truncated / unsupported inputs -> clean errors, never a line
    for bad in (b"", b"not a keepass file at all...............",
                bytes.fromhex(ST4_HEADER_HEX),          # missing sha+hmac
                bytes.fromhex(ST3_HEADER_HEX[:80])):    # truncated v3
        try:
            parse_kdbx(bad)
            raise AssertionError("junk input accepted: %r" % bad[:16])
        except KdbxError:
            pass

    # unknown KDF UUID -> skipped with a note
    header_x = bytes.fromhex(ST4C_HEADER_HEX).replace(
        bytes.fromhex("c9d9f39a"), bytes.fromhex("deadc0de"))
    file_x = (header_x + hashlib.sha256(header_x).digest()
              + bytes.fromhex(ST4C_HMAC_HEX) + b"\x00" * 64)
    try:
        parse_kdbx(file_x)
        raise AssertionError("unknown KDF accepted")
    except KdbxError as e:
        assert "unsupported KDF" in str(e)

    # end-to-end through scan_file on a real (temp) file
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "test.kdbx")
        with open(p, "wb") as f:
            f.write(data3)
        res = scan_file(p)
        assert len(res["hashes"]) == 1 and res["note"] is None, res
        assert res["hashes"][0]["hash"] == ST3_LINE
        assert res["hashes"][0]["mode"] == MODE_KDBX3
        p4 = os.path.join(td, "test4.kdbx")
        with open(p4, "wb") as f:
            f.write(_fixture_v4(ST4_HEADER_HEX, ST4_HMAC_HEX))
        res4 = scan_file(p4)
        assert res4["hashes"][0]["hash"] == ST4_LINE, res4

        # a folder full of candidates + junk
        with open(os.path.join(td, "junk.txt"), "w") as f:
            f.write("hello")
        tg = targets_from_path(td)
        assert tg and len(tg) == 2, tg  # only the two .kdbx files

    print("self-test OK")


# ---------------------------------------------------------------- main

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $keepass$ hashes from KeePass .kdbx databases "
                    "(modes 13400/34300/34301). Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific .kdbx FILE or a folder "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected database without "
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
        targets = targets_from_path(args.dir)
        if targets is None:
            print("error: no .kdbx database found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_files()
        if not targets:
            print("No KeePass databases detected on this machine.")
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
                print("error: no .kdbx database found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_files()
            if not targets:
                print("No KeePass databases detected on this machine.")
                print("If your database lives in a portable KeePass or an "
                      "unusual folder, run again and choose Manual — or "
                      "contact us.")
                return 1
            options = [("All databases found", None)] + \
                      [("%s (%s)" % (os.path.basename(s["path"]), s["where"]),
                        s["path"]) for s in targets]
            choice = arrow_select("Select database:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    all_hashes = []
    notes = []
    keyfile_warn = False
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            result = scan_file(t["path"])
        for e in result["hashes"]:
            all_hashes.append((t["path"], e["where"], e["hash"], e["mode"]))
        if result["note"]:
            notes.append(result["note"])
        if t.get("keyfile"):
            keyfile_warn = True

    if sys.stdout.isatty():
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in notes:
        print("note: %s" % n, file=sys.stderr)
    if keyfile_warn:
        print("note: a KeePass recent-list entry references a key file — "
              "the hash is password-only; cracking needs the key file too. "
              "Tell us about it in your inquiry.", file=sys.stderr)

    if not all_hashes:
        print("\nNo crackable hash could be extracted from the scanned "
              "databases.")
        print("If the database is password-protected and extraction still "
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
    return 0


if __name__ == "__main__":
    sys.exit(main())
