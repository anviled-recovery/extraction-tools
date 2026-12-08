#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Daedalus extractor — emits $cardano$ hashes (custom hashcat module 90018).

Daedalus (Cardano, Shelley era) keeps each wallet in a SQLite database
(wallets/she.<id>.sqlite). The spending password is stored as a verifier
in the private_key table:

    private_key.hash = hex( [salt_len][salt][PBKDF2 output] )
                       = 1 + 16 + 64 bytes

with

    PBKDF2-HMAC-SHA512(password, salt, 20000 iterations, 64 bytes)

(cardano-wallet, Cardano.Wallet.Primitive.Passphrase.Current).

The verifier is a password hash only — it contains no key material: the
encrypted root private key lives in the same table and is NOT extracted.
Seedless by nature.

Mode 90018 is our renumber of the community cardano module (the original
07110 slot is too close to the official numbering range).
"""

import argparse
import base64
import binascii
import os
import platform
import re
import shutil
import sqlite3
import sys
import tempfile
import threading

MODE = 90018
MODE_STOCK = 36700
OUTPUT_NAME = "daedalus-hash.txt"

WALLET_FILE_RE = re.compile(r"^she\.[0-9a-f]+\.sqlite$")
MAX_DEPTH = 6

# Byron-era spending password check, plain ASCII inside the CBOR of
# secret.key / wallet backups: log2(N)|r|p|salt_b64|hash_b64
# (scrypt over CBOR(BLAKE2b-256(password)); format documented by hashcat's
# tools/cardano2hashcat.py for mode 36700)
BYRON_CHECK_RE = re.compile(
    rb"([0-9]{1,2})\|([0-9]{1,3})\|([0-9]{1,3})\|"
    rb"([A-Za-z0-9+/]+={0,2})\|([A-Za-z0-9+/]+={0,2})")
BYRON_HASH_LEN = 32
BYRON_SALT_MIN = 8
BYRON_SALT_MAX = 64


# ---------------------------------------------------------------- discovery

def candidate_roots():
    system = platform.system()
    home = os.path.expanduser("~")
    if system == "Windows":
        roots = [
            os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming")),
            os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local")),
        ]
    elif system == "Darwin":
        roots = [os.path.join(home, "Library", "Application Support")]
    else:
        roots = [os.path.join(home, ".local", "share"),
                 os.path.join(home, ".config")]
    return [r for r in roots if os.path.isdir(r)]


def find_wallet_files():
    """-> [paths] of she.*.sqlite wallet databases under Daedalus dirs."""
    found = []
    seen = set()
    for root in candidate_roots():
        stack = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            if depth >= MAX_DEPTH:
                continue
            try:
                entries = list(os.scandir(path))
            except OSError:
                continue
            for e in entries:
                try:
                    if e.is_dir(follow_symlinks=False):
                        stack.append((e.path, depth + 1))
                    elif (e.is_file(follow_symlinks=False)
                          and WALLET_FILE_RE.match(e.name)
                          and "daedalus" in e.path.lower()):
                        if e.path not in seen:
                            seen.add(e.path)
                            found.append(e.path)
                except OSError:
                    continue
    return sorted(found)


# --------------------------------------------------------------- extraction

def format_hash(blob):
    """$cardano$<hex of [salt_len][salt][verifier]>."""
    return "$cardano$%s" % blob.hex()


def parse_verifier(raw):
    """Validate the private_key.hash blob -> raw bytes or ValueError."""
    if isinstance(raw, str):
        raw = raw.encode()
    if isinstance(raw, memoryview):
        raw = raw.tobytes()
    if isinstance(raw, bytes):
        try:
            blob = bytes.fromhex(raw.decode().strip())
        except (ValueError, UnicodeDecodeError):
            blob = raw
    else:
        raise ValueError("unexpected private_key.hash type %r" % type(raw))
    if len(blob) < 1 + 1 + 64:
        raise ValueError("verifier too short (%d bytes)" % len(blob))
    salt_len = blob[0]
    if salt_len < 1 or salt_len > 64:
        raise ValueError("bad salt length byte %d" % salt_len)
    if len(blob) != 1 + salt_len + 64:
        raise ValueError("verifier length %d != 1 + %d + 64"
                         % (len(blob), salt_len))
    return blob


def _wallet_name(path):
    """The wallet's display name from its sqlite; None on any failure.
    Reads a COPY of db+-wal+-shm first: a running Daedalus keeps the
    newest state in the WAL, and a direct ro/immutable read would miss
    the freshly set wallet name (live case 2026-12-08). Tolerant of
    schema variants (wallet / wallets / wallet_meta / wallet_metadata)."""
    import shutil as _sh
    import tempfile as _tf
    name = os.path.basename(path)
    try:
        with _tf.TemporaryDirectory() as tmp:
            for suffix in ("", "-wal", "-shm"):
                try:
                    _sh.copy2(path + suffix,
                              os.path.join(tmp, name + suffix))
                except OSError:
                    pass
            uri = "file:%s?mode=ro" % os.path.join(tmp, name) \
                .replace("\\", "/").replace(" ", "%20")
            try:
                con = sqlite3.connect(uri, uri=True)
            except sqlite3.Error:
                return None
            try:
                tables = {r[0] for r in con.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                for cand in ("wallet", "wallets", "wallet_meta",
                             "wallet_metadata"):
                    if cand not in tables:
                        continue
                    try:
                        cols = [r[1] for r in con.execute(
                            "PRAGMA table_info(%s)" % cand)]
                        if "name" not in cols:
                            continue
                        row = con.execute(
                            "SELECT name FROM %s LIMIT 1"
                            % cand).fetchone()
                    except sqlite3.Error:
                        continue
                    if row and row[0]:
                        return row[0]
            except sqlite3.Error:
                pass
            finally:
                con.close()
    except OSError:
        pass
    return None


def _menu_label(path):
    """'<filename> (<wallet name>)' for the picker when the name reads."""
    name = _wallet_name(path)
    base = os.path.basename(path)
    return "%s (%s)" % (base, name) if name else base


def scan_file(path):
    """-> {'hashes': [...], 'note': str|None} for one she.*.sqlite DB."""
    uri = "file:%s?mode=ro&immutable=1" % path.replace("\\", "/").replace(" ", "%20")
    try:
        con = sqlite3.connect(uri, uri=True)
    except sqlite3.Error as e:
        return {"hashes": [], "note": "%s: cannot open (%s)" % (path, e)}
    try:
        row = con.execute("SELECT hash FROM private_key").fetchone()
        if row is None:
            return {"hashes": [], "note": "%s: no private_key row (empty or "
                                          "hardware wallet)" % path}
        try:
            name = con.execute("SELECT name FROM wallet").fetchone()
        except sqlite3.Error:
            name = None
    except sqlite3.Error as e:
        return {"hashes": [], "note": "%s: not a Daedalus wallet DB (%s)"
                                      % (path, e)}
    finally:
        con.close()

    try:
        blob = parse_verifier(row[0])
    except ValueError as e:
        return {"hashes": [], "note": "%s: %s" % (path, e)}

    label = (name[0] if name and name[0]
             else os.path.basename(path).split(".")[1][:8])
    return {"hashes": [{"hash": format_hash(blob), "mode": MODE,
                        "where": "Daedalus wallet (%s)" % label}],
            "note": None}


def format_hash_stock(scrypt_n, r, p, salt, stored):
    """Stock hashcat mode 36700: $cardano$2$<N>$<r>$<p>$<salt hex>$<hash hex>.
    A scrypt verifier of the spending password — no key material (seedless
    by nature, like the Shelley verifier)."""
    return "$cardano$2$%d$%d$%d$%s$%s" % (
        scrypt_n, r, p, salt.hex(), stored.hex())


def scan_file_stock(path):
    """Byron-era secret.key / wallet backup -> stock 36700 lines.
    The spending-password check string (log2(N)|r|p|salt|hash) is plain
    ASCII inside the CBOR, so it is read out by pattern."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return {"hashes": [], "note": "%s: cannot read (%s)" % (path, e)}

    lines = []
    for m in BYRON_CHECK_RE.finditer(data):
        log_n, r, p, salt_b64, hash_b64 = m.groups()
        try:
            salt = base64.b64decode(salt_b64, validate=True)
            stored = base64.b64decode(hash_b64, validate=True)
        except binascii.Error:
            continue
        if len(stored) != BYRON_HASH_LEN:
            continue
        if not (BYRON_SALT_MIN <= len(salt) <= BYRON_SALT_MAX):
            continue
        h = format_hash_stock(1 << int(log_n), int(r), int(p), salt, stored)
        if h not in lines:
            lines.append(h)

    name = os.path.splitext(os.path.basename(path))[0]
    note = None
    if not lines:
        note = ("%s: no Byron-era spending password check found (a "
                "Shelley-era wallet does not store one)" % path)
    return {"hashes": [{"hash": h, "mode": MODE_STOCK,
                        "where": "Daedalus wallet, Byron era (%s)" % name}
                       for h in lines],
            "note": note}


def find_secret_keys():
    """-> [paths] of Byron-era secret.key files under Daedalus dirs."""
    found = set()
    for root in candidate_roots():
        stack = [(root, 0)]
        while stack:
            path, depth = stack.pop()
            if depth >= MAX_DEPTH:
                continue
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        if entry.name == "secret.key" and entry.is_file():
                            found.add(entry.path)
                            continue
                        try:
                            if not entry.is_dir(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        if depth == 0 \
                                and not entry.name.lower().startswith("daedalus"):
                            continue
                        stack.append((entry.path, depth + 1))
            except OSError:
                continue
    return sorted(found)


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


def format_wallet_option(f):
    return os.path.basename(f["dir"].rstrip("/\\"))


def interactive_auto(files):
    """Picker: wallet(s) to extract from. Returns the chosen entries."""
    options = [("All wallets found", None)] + \
              [(format_wallet_option(f), None) for f in files]
    choice = arrow_select("Select wallet:", options, default=0)
    if choice == 0:
        return files
    return [files[choice - 1]]


def manual_pick_path():
    """Native file-picker dialog (tkinter); falls back to typed input.
    Accepts either a .wallet.aes file or a wallet directory."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select the Daedalus wallet database (she.*.sqlite)")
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

# the community module's ST vector: salt b417b1c2..., password "thispassword"
ST_BLOB_HEX = ("10b417b1c2992f6ecad9bea0237203d7ea"
               "fed55ff9e36853fb49564589cd0d65888b842bb6f97b1317171686b3c78"
               "b8f1cd5d117dcdf94142b52d8ff7aa4996abc01ea9a1b626b4d69dd7cf"
               "623ef95a109")


def _make_wallet_db(path, password, name="Test Wallet"):
    """A minimal she.*.sqlite with a real PBKDF2 verifier for password."""
    import hashlib
    salt = bytes.fromhex("b417b1c2992f6ecad9bea0237203d7ea")
    out = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), salt,
                              20000, 64)
    blob = bytes([len(salt)]) + salt + out
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE wallet (name TEXT)")
    con.execute("INSERT INTO wallet VALUES (?)", (name,))
    con.execute("CREATE TABLE private_key (root TEXT, hash TEXT)")
    con.execute("INSERT INTO private_key VALUES (?, ?)",
                ("deadbeef", blob.hex()))
    con.commit()
    con.close()
    return blob


def self_test():
    import hashlib

    # anchor: the community module's ST vector (password "thispassword")
    blob = parse_verifier(ST_BLOB_HEX)
    assert blob.hex() == ST_BLOB_HEX
    salt = blob[1:17]
    out = hashlib.pbkdf2_hmac("sha512", b"thispassword", salt, 20000, 64)
    assert out == blob[17:], "ST vector does not reproduce"
    h = format_hash(blob)
    assert h == "$cardano$" + ST_BLOB_HEX
    assert re.fullmatch(r"\$cardano\$[0-9a-f]{162}", h)

    # synthetic wallet DB round-trip through scan_file
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "she.%s.sqlite" % ("ab" * 20))
        want_blob = _make_wallet_db(db, "daedalus-test-pw")
        res = scan_file(db)
        assert res["note"] is None and len(res["hashes"]) == 1, res
        assert res["hashes"][0]["hash"] == "$cardano$" + want_blob.hex()
        assert "Test Wallet" in res["hashes"][0]["where"]
        # picker label: filename + the wallet's display name in parens
        assert _wallet_name(db) == "Test Wallet"
        assert _menu_label(db).endswith(" (Test Wallet)"), _menu_label(db)

        # layout validation: bad salt length byte
        con = sqlite3.connect(db)
        con.execute("UPDATE private_key SET hash = ?", ("00" + "aa" * 80,))
        con.commit()
        con.close()
        res = scan_file(db)
        assert res["hashes"] == [] and res["note"]

        # wrong-length verifier
        con = sqlite3.connect(db)
        con.execute("UPDATE private_key SET hash = ?", ("10" + "aa" * 16,))
        con.commit()
        con.close()
        res = scan_file(db)
        assert res["hashes"] == [] and res["note"]

        # empty table -> note, no crash
        con = sqlite3.connect(db)
        con.execute("DELETE FROM private_key")
        con.commit()
        con.close()
        res = scan_file(db)
        assert res["hashes"] == [] and res["note"]

    # not-a-sqlite file -> note, no crash
    with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as f:
        f.write(b"\xde\xad\xbe\xef" * 32)
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert res["hashes"] == [] and res["note"]

    # Byron-era stock path (hashcat 36700 ST vector, password "TryGu3ssMe")
    st_salt = bytes.fromhex(
        "582024d30367feda5ece6185c0b1eeb70af43746ce7c48c3a7cf09afcdf01f636df7")
    st_hash = bytes.fromhex(
        "6379785ebb2033411f194070c7a925ae367e932a9b7f1e0248c14eec7a561699")
    # chain semantics: scrypt(16384, 8, 1) over CBOR(BLAKE2b-256(pw))
    msg = b"\x58\x20" + hashlib.blake2b(b"TryGu3ssMe", digest_size=32).digest()
    out = hashlib.scrypt(msg, salt=st_salt, n=16384, r=8, p=1, dklen=32,
                         maxmem=256 * 1024 * 1024)
    assert out == st_hash, "36700 ST vector does not reproduce"

    key_blob = (b"\x00\x01\x02CBORJUNK"
                + b"14|8|1|" + base64.b64encode(st_salt) + b"|"
                + base64.b64encode(st_hash)
                + b"\x00\xffmorejunk")
    with tempfile.NamedTemporaryFile(suffix=".key", delete=False) as f:
        f.write(key_blob)
        tmp = f.name
    try:
        res = scan_file_stock(tmp)
    finally:
        os.unlink(tmp)
    assert res["note"] is None and len(res["hashes"]) == 1, res
    hs = res["hashes"][0]
    assert hs["mode"] == 36700, hs
    assert hs["hash"] == ("$cardano$2$16384$8$1$" + st_salt.hex() + "$"
                          + st_hash.hex()), hs["hash"]

    # Shelley blob without the ASCII check -> note, no crash
    with tempfile.NamedTemporaryFile(suffix=".key", delete=False) as f:
        f.write(b"\xde\xad\xbe\xef" * 32)
        tmp = f.name
    try:
        res = scan_file_stock(tmp)
    finally:
        os.unlink(tmp)
    assert res["hashes"] == [] and res["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isfile(path):
        return [path]
    if os.path.isdir(path):
        found = []
        seen = set()
        stack = [path]
        while stack:
            d = stack.pop()
            try:
                entries = list(os.scandir(d))
            except OSError:
                continue
            for e in entries:
                try:
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                    elif (e.is_file(follow_symlinks=False)
                          and WALLET_FILE_RE.match(e.name)):
                        if e.path not in seen:
                            seen.add(e.path)
                            found.append(e.path)
                except OSError:
                    continue
        return sorted(found) or None
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $cardano$ hashes from Daedalus wallets. "
                    "Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific wallet database or directory "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected wallet without "
                             "prompting")
    parser.add_argument("--output", metavar="FILE", default=None,
                        help="where to save the result (default: "
                             + OUTPUT_NAME + " next to the script)")
    parser.add_argument("--self-test", action="store_true",
                        help="verify the output format and exit")
    parser.add_argument("--stock", action="store_true",
                        help="scan for Byron-era secret.key files and emit "
                             "the stock-hashcat 36700 lines (scrypt spending "
                             "password check) instead of the Shelley-era "
                             "PBKDF2 verifier (mode 90018)")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    targets = None
    if args.stock:
        if args.dir:
            if os.path.isfile(args.dir):
                targets = [args.dir]
            elif os.path.isdir(args.dir):
                targets = []
                for dirpath, _dn, filenames in os.walk(args.dir):
                    for name in sorted(filenames):
                        if name == "secret.key":
                            targets.append(os.path.join(dirpath, name))
            if not targets:
                print("error: no Byron-era secret.key found at %s"
                      % args.dir, file=sys.stderr)
                return 1
        else:
            targets = find_secret_keys()
            if not targets:
                print("No Byron-era (pre-2020) Daedalus secret.key detected "
                      "on this machine.")
                print("If you keep a secret.key or a wallet backup "
                      "elsewhere, point at it with --dir PATH.")
                return 1
    elif args.dir:
        targets = _targets_from_path(args.dir)
        if targets is None:
            print("error: no Daedalus wallet found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_wallet_files()
        if not targets:
            print("No Daedalus installations detected on this machine.")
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
            targets = _targets_from_path(path)
            if targets is None:
                print("error: no Daedalus wallet found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_wallet_files()
            if not targets:
                print("No Daedalus installations detected on this machine.")
                print("If Daedalus lives in a custom location, run again "
                      "and choose Manual — or contact us.")
                return 1
            options = [("All wallets found", None)] + \
                      [(_menu_label(t), None) for t in targets]
            choice = arrow_select("Select wallet:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for path in targets:
        with Spinner("Scanning %s" % path) as sp:
            scan_rows += sp.rows
            result = scan_file_stock(path) if args.stock else scan_file(path)
        for e in result["hashes"]:
            all_hashes.append((path, e["where"], e["hash"], e["mode"]))
        if result["note"]:
            notes.append(result["note"])

    if sys.stdout.isatty():
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in notes:
        print("note: %s" % n, file=sys.stderr)

    if not all_hashes:
        print("\nNo crackable hash could be extracted from the scanned "
              "wallet databases.")
        print("If the wallet has a spending password and extraction still "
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

