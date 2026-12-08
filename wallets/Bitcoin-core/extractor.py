#!/usr/bin/env python3
"""
Anviled Bitcoin Core extractor — $bitcoin$ hashes for local wallet.dat files.

Reads Bitcoin Core wallet files (Berkeley DB and SQLite descriptor wallets)
on the local machine and emits crackable hashes compatible with hashcat
mode 11300 ("Bitcoin/Litecoin wallet.dat").

How Bitcoin Core protects the wallet: the password goes through an
EVP_BytesToKey-style SHA-512 derivation (nDeriveIterations rounds) and the
result unwraps an AES-256-CBC master key. The hash contains only that
wrapped master key (48 bytes) + its 8-byte salt — no private keys, no seed.

- Reads wallet files read-only; never modifies them
- Works fully offline, nothing is transmitted anywhere
- Interactive menu by default; no command-line knowledge needed
- No third-party dependencies, Python 3.8+

Usage:
    python extractor.py                 interactive menu (recommended)
    python extractor.py --all           extract from everything found
    python extractor.py --dir PATH      scan a wallet file or directory
    python extractor.py --self-test     verify the output format
"""

import argparse
import base64
import os
import platform
import re
import shutil
import struct
import sys
import tempfile
import threading

MODE = 11300
OUTPUT_NAME = "bitcoin-hash.txt"

# ------------------------------------------------------------------ BDB reader
# Pure-python read-only Berkeley DB (Btree & Hash), adapted for wallet.dat.

DB_BTREE_MAGIC = 0x00053162
DB_HASH_MAGIC = 0x00061561

P_IBTREE = 3
P_LBTREE = 5
P_OVERFLOW = 7
P_LDUP = 12
P_HASH = 13
P_HASH_UNSORTED = 2

DBMETA_CHKSUM = 0x01
BTM_SUBDB = 0x20

B_KEYDATA = 1
B_DUPLICATE = 2
B_OVERFLOW = 3
B_DELETE = 0x80

H_KEYDATA = 1
H_DUPLICATE = 2
H_OFFPAGE = 3
H_OFFDUP = 4

SIZEOF_PAGE = 26
PG_CHKSUM_LEN = 6
PG_CRYPTO_LEN = 38


class BerkeleyDBError(ValueError):
    pass


class _Meta:
    __slots__ = ("endian", "magic", "pagesize", "encrypt_alg", "metaflags",
                 "last_pgno", "flags", "root_pgno", "max_bucket", "spares")

    @property
    def is_btree(self):
        return self.magic == DB_BTREE_MAGIC

    @property
    def is_hash(self):
        return self.magic == DB_HASH_MAGIC

    @property
    def has_subdbs(self):
        return self.is_btree and bool(self.flags & BTM_SUBDB)

    @property
    def inp_offset(self):
        if self.encrypt_alg != 0:
            return SIZEOF_PAGE + PG_CRYPTO_LEN
        if self.metaflags & DBMETA_CHKSUM:
            return SIZEOF_PAGE + PG_CHKSUM_LEN
        return SIZEOF_PAGE


class BDBReader:
    """Read-only parser for Berkeley DB 4.x/5.x/6.x Btree and Hash files."""

    def __init__(self, data):
        self._buf = memoryview(data)
        if len(self._buf) < 512:
            raise BerkeleyDBError("file is smaller than the 512-byte BDB header")
        self.meta = self._parse_meta_at(0)
        if self.meta.encrypt_alg != 0:
            raise BerkeleyDBError("database-level encryption is not supported")

    @classmethod
    def open(cls, path):
        return cls(open(path, "rb").read())

    def _parse_meta_at(self, offset):
        hdr = self._buf[offset:offset + 512]
        if len(hdr) < 92:
            raise BerkeleyDBError("truncated metadata page")
        magic_le = struct.unpack_from("<I", hdr, 12)[0]
        magic_be = struct.unpack_from(">I", hdr, 12)[0]
        if magic_le in (DB_BTREE_MAGIC, DB_HASH_MAGIC):
            endian, magic = "<", magic_le
        elif magic_be in (DB_BTREE_MAGIC, DB_HASH_MAGIC):
            endian, magic = ">", magic_be
        else:
            raise BerkeleyDBError("not a Berkeley DB file (bad magic)")

        m = _Meta()
        m.endian = endian
        m.magic = magic
        m.pagesize = struct.unpack_from("%sI" % endian, hdr, 20)[0]
        m.encrypt_alg = hdr[24]
        m.metaflags = hdr[26]
        m.last_pgno = struct.unpack_from("%sI" % endian, hdr, 32)[0]
        m.flags = struct.unpack_from("%sI" % endian, hdr, 48)[0]
        if m.pagesize < 512 or (m.pagesize & (m.pagesize - 1)) != 0:
            raise BerkeleyDBError("invalid BDB page size %d" % m.pagesize)
        m.root_pgno = 0
        m.max_bucket = 0
        m.spares = ()
        if magic == DB_BTREE_MAGIC:
            m.root_pgno = struct.unpack_from("%sI" % endian, hdr, 88)[0]
        else:
            m.max_bucket = struct.unpack_from("%sI" % endian, hdr, 72)[0]
            if len(hdr) >= 224:
                m.spares = struct.unpack_from("%s32I" % endian, hdr, 96)
        return m

    def _get_page(self, pgno):
        ps = self.meta.pagesize
        start = pgno * ps
        if start < 0 or start + ps > len(self._buf):
            raise BerkeleyDBError("page %d out of file bounds" % pgno)
        return self._buf[start:start + ps]

    def _slots(self, page, entries):
        base = self.meta.inp_offset
        if base + entries * 2 > len(page):
            raise BerkeleyDBError("corrupt slot array")
        return struct.unpack_from("%s%dH" % (self.meta.endian, entries),
                                  page, base)

    def _read_overflow(self, start_pgno, total_len):
        out = bytearray()
        pgno = start_pgno
        seen = set()
        e = self.meta.endian
        off = self.meta.inp_offset
        while pgno != 0 and len(out) < total_len:
            if pgno in seen:
                raise BerkeleyDBError("cycle in overflow chain")
            seen.add(pgno)
            page = self._get_page(pgno)
            next_pgno = struct.unpack_from("%sI" % e, page, 16)[0]
            ov_len = struct.unpack_from("%sH" % e, page, 22)[0]
            if page[25] != P_OVERFLOW:
                raise BerkeleyDBError("bad overflow chain page type")
            out.extend(page[off:off + ov_len])
            pgno = next_pgno
        return bytes(out[:total_len])

    def _decode_leaf_item(self, page, off):
        e = self.meta.endian
        raw_type = page[off + 2]
        if raw_type & B_DELETE:
            return None
        btype = raw_type & ~B_DELETE
        if btype == B_KEYDATA:
            length = struct.unpack_from("%sH" % e, page, off)[0]
            return [bytes(page[off + 3:off + 3 + length])]
        if btype == B_OVERFLOW:
            ov_pgno, tlen = struct.unpack_from("%sII" % e, page, off + 4)
            return [self._read_overflow(ov_pgno, tlen)]
        if btype == B_DUPLICATE:
            dup_root = struct.unpack_from("%sI" % e, page, off + 4)[0]
            return list(self._iter_dup_tree(dup_root))
        raise BerkeleyDBError("unknown Btree cell type %d" % btype)

    def _iter_dup_tree(self, root_pgno):
        stack = [root_pgno]
        visited = set()
        e = self.meta.endian
        while stack:
            pgno = stack.pop()
            if pgno == 0 or pgno in visited:
                continue
            visited.add(pgno)
            page = self._get_page(pgno)
            entries = struct.unpack_from("%sH" % e, page, 20)[0]
            ptype = page[25]
            slots = self._slots(page, entries)
            if ptype == P_IBTREE:
                for off in reversed(slots):
                    stack.append(struct.unpack_from("%sI" % e, page, off + 4)[0])
            elif ptype in (P_LDUP, P_LBTREE):
                for off in slots:
                    vals = self._decode_leaf_item(page, off)
                    if vals:
                        for v in vals:
                            yield v

    def _iter_btree(self, root_pgno):
        if root_pgno == 0:
            return
        stack = [root_pgno]
        visited = set()
        e = self.meta.endian
        while stack:
            pgno = stack.pop()
            if pgno == 0 or pgno in visited:
                continue
            visited.add(pgno)
            page = self._get_page(pgno)
            entries = struct.unpack_from("%sH" % e, page, 20)[0]
            ptype = page[25]
            slots = self._slots(page, entries)
            if ptype == P_IBTREE:
                for off in reversed(slots):
                    stack.append(struct.unpack_from("%sI" % e, page, off + 4)[0])
            elif ptype == P_LBTREE:
                for i in range(0, entries - 1, 2):
                    keys = self._decode_leaf_item(page, slots[i])
                    vals = self._decode_leaf_item(page, slots[i + 1])
                    if not keys or not vals:
                        continue
                    for val in vals:
                        yield keys[0], val

    def _decode_hash_item(self, page, slots, idx):
        e = self.meta.endian
        off = slots[idx]
        prev_edge = self.meta.pagesize if idx == 0 else slots[idx - 1]
        item_len = prev_edge - off
        if page[off] & B_DELETE:
            return []
        htype = page[off] & ~B_DELETE
        if htype == H_KEYDATA:
            return [bytes(page[off + 1:off + item_len])]
        if htype == H_OFFPAGE:
            ov_pgno, tlen = struct.unpack_from("%sII" % e, page, off + 4)
            return [self._read_overflow(ov_pgno, tlen)]
        if htype == H_DUPLICATE:
            buf = page[off + 1:off + item_len]
            pos, out = 0, []
            while pos + 2 <= len(buf):
                dlen = struct.unpack_from("%sH" % e, buf, pos)[0]
                pos += 2
                out.append(bytes(buf[pos:pos + dlen]))
                pos += dlen + 2
            return out
        if htype == H_OFFDUP:
            dup_pgno = struct.unpack_from("%sI" % e, page, off + 4)[0]
            return list(self._iter_dup_tree(dup_pgno))
        raise BerkeleyDBError("unknown Hash item type %d" % htype)

    def _bucket_to_page(self, bucket):
        idx = (bucket + 1).bit_length() - 1 if bucket > 0 else 0
        return bucket + (self.meta.spares[idx]
                         if idx < len(self.meta.spares) else 1)

    def _iter_hash(self):
        visited = set()
        for bucket in range(self.meta.max_bucket + 1):
            pgno = self._bucket_to_page(bucket)
            while pgno != 0 and pgno not in visited:
                if pgno > self.meta.last_pgno:
                    break
                visited.add(pgno)
                page = self._get_page(pgno)
                next_pgno = struct.unpack_from("%sI" % self.meta.endian,
                                               page, 16)[0]
                entries = struct.unpack_from("%sH" % self.meta.endian,
                                             page, 20)[0]
                if page[25] not in (P_HASH, P_HASH_UNSORTED):
                    break
                slots = self._slots(page, entries)
                for i in range(0, entries - 1, 2):
                    keys = self._decode_hash_item(page, slots, i)
                    vals = self._decode_hash_item(page, slots, i + 1)
                    if not keys or not vals:
                        continue
                    for val in vals:
                        yield keys[0], val
                pgno = next_pgno

    def list_subdatabases(self):
        if not self.meta.has_subdbs:
            return {}
        out = {}
        for k, v in self._iter_btree(self.meta.root_pgno):
            if len(v) != 4:
                continue
            pgno_be = struct.unpack(">I", v)[0]
            pgno_le = struct.unpack("<I", v)[0]
            pgno = pgno_be if 0 < pgno_be <= self.meta.last_pgno else pgno_le
            out[k.rstrip(b"\x00").decode("utf-8", "replace")] = pgno
        return out

    def items(self, subdb=None):
        target = self.meta
        if self.meta.has_subdbs:
            subdbs = self.list_subdatabases()
            if subdb is None:
                if len(subdbs) == 1:
                    subdb = next(iter(subdbs))
                else:
                    raise BerkeleyDBError(
                        "multiple subdatabases %s; pass subdb=<name>"
                        % list(subdbs))
            if subdb not in subdbs:
                raise BerkeleyDBError("subdatabase %r not found" % subdb)
            target = self._parse_meta_at(subdbs[subdb] * self.meta.pagesize)
        if target.is_btree:
            yield from self._iter_btree(target.root_pgno)
        elif target.is_hash:
            saved, self.meta = self.meta, target
            try:
                yield from self._iter_hash()
            finally:
                self.meta = saved
        else:
            raise BerkeleyDBError(
                "unsupported access method 0x%08x" % target.magic)


# ------------------------------------------------------------- wallet parsing

MKEY_PREFIX = b"\x04mkey"
SQLITE_MAGIC = b"SQLite format 3\x00"


def _read_compact_size(buf, pos):
    ch = buf[pos]
    if ch < 253:
        return ch, pos + 1
    if ch == 253:
        return struct.unpack_from("<H", buf, pos + 1)[0], pos + 3
    if ch == 254:
        return struct.unpack_from("<I", buf, pos + 1)[0], pos + 5
    return struct.unpack_from("<Q", buf, pos + 1)[0], pos + 9


def parse_master_key(blob):
    """Parse a serialized CMasterKey value.

    -> dict(crypted_key, salt, iterations, method) or ValueError."""
    pos = 0
    klen, pos = _read_compact_size(blob, pos)
    crypted_key = bytes(blob[pos:pos + klen])
    pos += klen
    slen, pos = _read_compact_size(blob, pos)
    salt = bytes(blob[pos:pos + slen])
    pos += slen
    if len(blob) < pos + 9:
        raise ValueError("truncated master key record")
    method, iterations = struct.unpack_from("<II", blob, pos)
    pos += 8
    # vchOtherDerivationParameters (vector, may carry scrypt params)
    olen, pos = _read_compact_size(blob, pos)
    other = bytes(blob[pos:pos + olen])
    if len(crypted_key) < 32 or len(crypted_key) % 16:
        raise ValueError("odd crypted key length %d" % len(crypted_key))
    if len(salt) not in (8, 18):
        raise ValueError("odd salt length %d" % len(salt))
    return {"crypted_key": crypted_key, "salt": salt,
            "iterations": iterations, "method": method, "other": other}


def format_hash(mk):
    """$bitcoin$ grammar for hashcat 11300 (ckey/pubkey fields empty)."""
    return "$bitcoin$%d$%s$%d$%s$%d$0$$0$" % (
        len(mk["crypted_key"]) * 2, mk["crypted_key"].hex(),
        len(mk["salt"]) * 2, mk["salt"].hex(), mk["iterations"])


def extract_from_bdb(path):
    """Yield hash entries from a Berkeley DB wallet file."""
    db = BDBReader.open(path)
    entries, notes = [], []
    for key, val in db.items():
        # mkey record key = 0x04 "mkey" + uint32 id (9 bytes); accept the
        # theoretical 13-byte int64 variant too
        if len(key) in (9, 13) and key.startswith(MKEY_PREFIX):
            mk_id = struct.unpack_from("<I", key, 5)[0]
            try:
                mk = parse_master_key(val)
            except ValueError as e:
                notes.append("%s: mkey %d: %s; skipping" % (path, mk_id, e))
                continue
            if mk["method"] != 0:
                notes.append("%s: mkey %d uses derivation method %d "
                             "(hashcat 11300 handles SHA-512 only); skipping"
                             % (path, mk_id, mk["method"]))
                continue
            entries.append({"hash": format_hash(mk), "mode": MODE,
                            "where": "master key %d" % mk_id})
    if not entries and not notes:
        notes.append("%s: wallet is not encrypted — nothing to crack" % path)
    return entries, notes


def extract_from_sqlite(path):
    """Yield hash entries from a SQLite descriptor wallet (Bitcoin Core 24+)."""
    import sqlite3
    entries, notes = [], []
    con = sqlite3.connect("file:%s?mode=ro" % path.replace("\\", "/"),
                          uri=True)
    try:
        # main-table keys are length-prefixed Bitcoin serialization:
        # 0x04 "mkey" + uint32 id (9 bytes) — a SQL LIKE 'mkey%' misses
        # the leading length byte, and a 13-byte-only gate misses the
        # standard uint32 form (live case 2026-12-08)
        rows = con.execute("SELECT key, value FROM main").fetchall()
    finally:
        con.close()
    for key, val in rows:
        if isinstance(key, str):
            key = key.encode()
        if len(key) in (9, 13) and key.startswith(MKEY_PREFIX):
            mk_id = struct.unpack_from("<I", key, 5)[0]
            try:
                mk = parse_master_key(val)
            except ValueError as e:
                notes.append("%s: mkey %d: %s; skipping" % (path, mk_id, e))
                continue
            if mk["method"] != 0:
                notes.append("%s: mkey %d uses derivation method %d "
                             "(hashcat 11300 handles SHA-512 only); skipping"
                             % (path, mk_id, mk["method"]))
                continue
            entries.append({"hash": format_hash(mk), "mode": MODE,
                            "where": "master key %d" % mk_id})
    if not entries and not notes:
        notes.append("%s: wallet is not encrypted — nothing to crack" % path)
    return entries, notes


def scan_file(path):
    """Read one wallet file read-only and extract. -> {'hashes', 'note'}."""
    try:
        with open(path, "rb") as f:
            head = f.read(512)
    except OSError as e:
        return {"hashes": [], "note": "%s: cannot read: %s" % (path, e)}
    try:
        if head.startswith(SQLITE_MAGIC):
            entries, notes = extract_from_sqlite(path)
        else:
            entries, notes = extract_from_bdb(path)
    except (BerkeleyDBError, ValueError) as e:
        return {"hashes": [], "note": "%s: %s; skipping" % (path, e)}
    except Exception as e:  # corrupt DBs must not crash the scan
        return {"hashes": [], "note": "%s: cannot parse (%s); skipping"
                % (path, e)}
    note = "; ".join(notes) if notes else None
    return {"hashes": entries, "note": note}


# ---------------------------------------------------------------- discovery

def candidate_wallet_dirs(roots=None):
    """Existing dirs that may hold Bitcoin Core wallets, best-first."""
    out = []
    if roots is not None:
        out = list(roots)
    else:
        system = platform.system()
        if system == "Windows":
            for env in ("APPDATA", "LOCALAPPDATA"):
                base = os.environ.get(env)
                if base:
                    out.append(os.path.join(base, "Bitcoin"))
        elif system == "Darwin":
            out.append(os.path.expanduser(
                "~/Library/Application Support/Bitcoin"))
        else:
            out.append(os.path.expanduser("~/.bitcoin"))

    dirs = []
    for root in out:
        if not os.path.isdir(root):
            continue
        for rel in (".", "wallets", "testnet3", "signet", "regtest"):
            d = os.path.join(root, rel)
            if not os.path.isdir(d):
                continue
            if rel == "wallets":
                try:
                    subs = os.listdir(d)
                except OSError:
                    continue
                for name in subs:
                    sd = os.path.join(d, name)
                    if os.path.isdir(sd):
                        dirs.append(sd)
            else:
                dirs.append(os.path.normpath(d))
                if rel == ".":
                    # wallets can also sit directly under the datadir
                    # (<root>\<name>\wallet.dat — walletdir=/ -wallet=
                    # pointed at the root, live case 2026-12-08)
                    try:
                        subs = os.listdir(d)
                    except OSError:
                        continue
                    for name in subs:
                        sd = os.path.join(d, name)
                        if os.path.isdir(sd) and name.lower() not in (
                                "blocks", "chainstate", "wallets",
                                "testnet3", "signet", "regtest",
                                "indexes", "database", "node"):
                            dirs.append(sd)
    return dirs


def find_wallet_files(roots=None):
    """wallet.dat candidates in the discovered dirs (newest first)."""
    out = []
    for d in candidate_wallet_dirs(roots=roots):
        p = os.path.join(d, "wallet.dat")
        if os.path.isfile(p):
            out.append({"path": p, "dir": d})
    out.sort(key=lambda f: -os.path.getmtime(f["path"]))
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


def format_wallet_option(f):
    label = os.path.basename(f["path"])
    d = f["dir"].rstrip("/\\")
    parts = d.replace("\\", "/").split("/")
    if parts[-1] == "Bitcoin":
        return "%s (main)" % label
    return "%s (%s)" % (label, parts[-1])


def interactive_auto(files):
    """Picker: wallet file(s) to extract from. Returns the chosen entries."""
    options = [("All wallets found", None)] + \
              [(format_wallet_option(f), None) for f in files]
    choice = arrow_select("Select wallet:", options, default=0)
    if choice == 0:
        return files
    return [files[choice - 1]]


def manual_pick_path():
    """Native file-picker dialog (tkinter); falls back to typed input.
    Accepts either a wallet file or a directory of wallet files."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select the Bitcoin Core wallet.dat file")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the wallet file (or folder) path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

_ST_CRYPTED_KEY = bytes.fromhex(
    "c265931309b4a59307921cf054b4ec6b6e4554369be79802e94e16477645777d948"
    "ae1d375191831efc78e5acd1f0443")
_ST_SALT = bytes.fromhex("8017214013543185")
_ST_ITERATIONS = 200460
_ST_EXPECT = ("$bitcoin$96$c265931309b4a59307921cf054b4ec6b6e4554369be798"
              "02e94e16477645777d948ae1d375191831efc78e5acd1f0443$16$801721"
              "4013543185$200460$0$$0$")


def _serialize_master_key(crypted_key, salt, method, iterations, other=b""):
    def vec(b):
        assert len(b) < 253
        return bytes([len(b)]) + b
    return (vec(crypted_key) + vec(salt)
            + struct.pack("<II", method, iterations) + vec(other))


def _build_synthetic_bdb(records, pagesize=512):
    """Build a minimal valid Btree BDB file with (key, value) leaf records."""
    # page 1: leaf with items packed from the end upward
    leaf = bytearray(pagesize)
    struct.pack_into("<IIIH", leaf, 8, 1, 0, 0, len(records) * 2)
    struct.pack_into("<BB", leaf, 24, 1, 5)  # level 1, P_LBTREE
    slots = []
    cursor = pagesize
    for key, val in records:
        for blob in (key, val):
            size = 3 + len(blob)
            size += (-size) % 4  # DB_ALIGN 4
            cursor -= size
            leaf[cursor] = 0
            leaf[cursor + 1] = 0
            leaf[cursor + 2] = B_KEYDATA
            leaf[cursor + 3:cursor + 3 + len(blob)] = blob
            struct.pack_into("<H", leaf, cursor, len(blob))
            slots.append(cursor)
    struct.pack_into("<%dH" % len(slots), leaf, 26, *slots)
    hf = 26 + len(slots) * 2
    struct.pack_into("<H", leaf, 22, hf)

    # page 0: DBMETA + BTMETA
    meta = bytearray(pagesize)
    struct.pack_into("<I", meta, 12, DB_BTREE_MAGIC)
    struct.pack_into("<I", meta, 16, 9)          # version
    struct.pack_into("<I", meta, 20, pagesize)
    struct.pack_into("<B", meta, 24, 0)          # encrypt_alg
    struct.pack_into("<B", meta, 25, 9)          # P_BTREEMETA
    struct.pack_into("<I", meta, 32, 1)          # last_pgno
    struct.pack_into("<I", meta, 48, 0)          # flags
    struct.pack_into("<I", meta, 88, 1)          # root
    return bytes(meta) + bytes(leaf)


def self_test():
    # hashcat's own ST vector material (module_11300.c) in a synthetic wallet
    mk_blob = _serialize_master_key(_ST_CRYPTED_KEY, _ST_SALT, 0,
                                    _ST_ITERATIONS)
    mkey_key = MKEY_PREFIX + struct.pack("<q", 1)
    bdb = _build_synthetic_bdb([(mkey_key, mk_blob)])

    db = BDBReader(bdb)
    assert db.meta.is_btree and db.meta.root_pgno == 1
    pairs = list(db.items())
    assert len(pairs) == 1 and pairs[0][0] == mkey_key

    mk = parse_master_key(pairs[0][1])
    assert mk["method"] == 0 and mk["iterations"] == _ST_ITERATIONS
    assert mk["crypted_key"] == _ST_CRYPTED_KEY and mk["salt"] == _ST_SALT

    h = format_hash(mk)
    assert h == _ST_EXPECT, (h, _ST_EXPECT)

    # grammar conformance with the 11300 tokenizer rules
    assert re.fullmatch(
        r"\$bitcoin\$\d{2,3}\$[0-9a-f]{64,256}\$16\$[0-9a-f]{16,36}"
        r"\$\d{1,6}\$\d{0,6}\$[0-9a-f]*\$\d{0,6}\$[0-9a-f]*", h), h

    # compactSize boundaries
    buf = bytes([252]) + b"\x00" * 252
    n, pos = _read_compact_size(buf, 0)
    assert (n, pos) == (252, 1)
    buf = b"\xfd\xfd\x00" + b"\x00" * 253
    n, pos = _read_compact_size(buf, 0)
    assert (n, pos) == (253, 3)

    # end-to-end through scan_file: encrypted + unencrypted + sqlite note
    with tempfile.TemporaryDirectory() as td:
        fp = os.path.join(td, "wallet.dat")
        with open(fp, "wb") as f:
            f.write(bdb)
        res = scan_file(fp)
        assert res["note"] is None
        assert res["hashes"][0]["hash"] == _ST_EXPECT
        assert res["hashes"][0]["mode"] == 11300

        # no mkey records -> "not encrypted"
        empty_bdb = _build_synthetic_bdb([(b"\x05other", b"\x01x")])
        with open(fp, "wb") as f:
            f.write(empty_bdb)
        res2 = scan_file(fp)
        assert res2["hashes"] == [] and "not encrypted" in res2["note"]

        # sqlite magic -> routed to the sqlite path (error, not a crash)
        with open(fp, "wb") as f:
            f.write(SQLITE_MAGIC + b"\x00" * 496)
        res3 = scan_file(fp)
        assert res3["hashes"] == []

        # positive sqlite: main table, length-prefixed mkey key (the
        # real Bitcoin Core 24+ serialization — SQL LIKE misses it)
        import sqlite3 as _sq3
        fp3 = os.path.join(td, "sqlite_wallet.dat")
        con = _sq3.connect(fp3)
        con.execute("CREATE TABLE main (key BLOB, value BLOB)")
        con.execute("INSERT INTO main VALUES (?, ?)",
                    (MKEY_PREFIX + struct.pack("<I", 1), mk_blob))
        con.commit()
        con.close()
        res3b = scan_file(fp3)
        assert res3b["hashes"] and \
            res3b["hashes"][0]["hash"] == _ST_EXPECT, res3b

        # non-BDB file -> clean note
        with open(fp, "wb") as f:
            f.write(b"NOTADB" + b"\x00" * 600)
        res4 = scan_file(fp)
        assert res4["hashes"] == [] and "not a Berkeley DB" in res4["note"]

    # discovery: wallets directly under the datadir root (no wallets/ dir)
    import tempfile as _tf2
    with _tf2.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, "asd"))
        os.makedirs(os.path.join(root, "blocks"))
        open(os.path.join(root, "asd", "wallet.dat"), "wb").close()
        open(os.path.join(root, "wallet.dat"), "wb").close()
        found = {os.path.normpath(f["path"])
                 for f in find_wallet_files(roots=[root])}
    assert os.path.join(root, "asd", "wallet.dat") in found, found
    assert os.path.join(root, "wallet.dat") in found, found
    assert not any("blocks" in p for p in found), found

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    """--dir PATH: a single wallet file or a directory tree of them."""
    if os.path.isfile(path):
        return [{"path": path, "dir": os.path.dirname(os.path.abspath(path))}]
    if os.path.isdir(path):
        out = []
        for dirpath, _, files in os.walk(path):
            for name in sorted(files):
                if name == "wallet.dat":
                    out.append({"path": os.path.join(dirpath, name),
                                "dir": dirpath})
        out.sort(key=lambda f: -os.path.getmtime(f["path"]))
        return out
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $bitcoin$ hashes from local Bitcoin Core "
                    "wallets. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a wallet file or a directory instead of "
                             "the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected wallet without "
                             "prompting")
    parser.add_argument("--output", metavar="FILE", default=None,
                        help="where to save the result (default: "
                             "bitcoin-hash.txt next to the script)")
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
            print("error: %s is not a file or directory" % args.dir,
                  file=sys.stderr)
            return 1
        if not targets:
            print("No wallet.dat files found in %s." % args.dir)
            return 1
    elif args.all:
        targets = find_wallet_files()
        if not targets:
            print("No Bitcoin Core wallets detected on this machine.")
            return 1
    else:
        mode = arrow_select("Select mode:", [
            ("Auto", "(recommended)"),
            ("Manual", None),
        ])
        if mode == 1:
            path = manual_pick_path()
            if not path:
                print("No wallet file selected.")
                return 1
            targets = _targets_from_path(path)
            if not targets:
                print("No wallet.dat files found in %s." % path)
                return 1
        else:
            targets = find_wallet_files()
            if not targets:
                print("No Bitcoin Core wallets detected on this machine.")
                print("If Bitcoin Core is installed portable or in an "
                      "unusual location, run again and choose Manual — or "
                      "contact us.")
                return 1
            targets = interactive_auto(targets)

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            result = scan_file(t["path"])
        all_hashes.extend((t["path"], e["where"], e["hash"], e["mode"])
                          for e in result["hashes"])
        if result["note"]:
            notes.append(result["note"])

    if sys.stdout.isatty():
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in notes:
        print("note: %s" % n, file=sys.stderr)

    if not all_hashes:
        print("\nNo crackable hash could be extracted from the scanned "
              "wallet file(s).")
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
