#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Enpass extractor — emits SQLCIPHER hashes (stock hashcat mode 24600).

The Enpass 6 vault is a single SQLCipher-encrypted SQLite file
(vault.enpassdb). Enpass derives the raw SQLCipher key with
PBKDF2-HMAC-SHA512, 320,000 iterations, over the master password, using
the first 16 bytes of the file as the salt (Enpass Security Whitepaper).
Stock hashcat mode 24600 covers this exactly: the line carries the KDF
type (3 = SHA512), the iteration count and 48 bytes from the start of
the file, and the kernel verifies a candidate by decrypting the SQLite
header — which guarantees 20 zero bytes at offset 72 — so no page HMAC
or page-size knowledge is needed (see hashcat tools/sqlcipher2hashcat.pl
and src/modules/module_24600.c, module_hash_decode; this script reproduces
the perl converter natively, stdlib only).

  SQLCIPHER*<type>*<iterations>*<salt hex>*<file bytes 64-80 hex>*
  <file bytes 80-96 hex>

Enpass 6 current: type 3 (PBKDF2-HMAC-SHA512), 320,000 iterations.
Keyfile-augmented vaults also mix a user-held keyfile into the key
derivation; that is not recorded inside the vault file, so the emitted
line is password-only — a keyfile sitting next to the vault
(*.enpasskey) is detected and reported. Enpass 5 and older (SQLCipher 3,
PBKDF2-HMAC-SHA1, 64,000 iterations) and early Enpass 6 (100,000
iterations) differ and are NOT emitted — see the README.
"""

import argparse
import os
import platform
import re
import shutil
import sys
import threading

MODE_SQLCIPHER = 24600
OUTPUT_NAME = "enpass-hash.txt"

# Enpass 6 KDF parameters (Enpass Security Whitepaper / enpass.io/security:
# "256-bit AES with 320,000 rounds of PBKDF2-HMAC-SHA512").
KDF_TYPE_SHA512 = 3     # SQLCIPHER type field: 1=SHA1, 2=SHA256, 3=SHA512
ENPASS6_ITERATIONS = 320000

MIN_VAULT_SIZE = 512    # one SQLite page minimum — smaller cannot be a vault
HEADER_NEEDED = 96      # salt 16 + the two 16-byte blocks at offsets 64/80

MAX_DEPTH = 3
COMMON_DIR_NAMES = ("Documents", "Desktop", "Downloads")
SKIP_DIRS = {
    "node_modules", "$recycle.bin", "recycler", "system volume information",
    ".git", ".trash", "library", "windows", "program files",
    "program files (x86)", "programdata",
}


class EnpassError(Exception):
    """Raised for files that are not usable Enpass vaults."""


# ------------------------------------------------------------------ hashing

def format_sqlcipher(kdf_type, iterations, salt, iv, enc):
    """SQLCIPHER*<type>*<iters>*<salt hex32>*<blk1 hex32>*<blk2 hex32>.

    This is byte-for-byte the output of hashcat's sqlcipher2hashcat.pl
    (preset 3) and the token layout of module_24600.c module_hash_decode.
    """
    return "SQLCIPHER*%d*%d*%s*%s*%s" % (kdf_type, iterations, salt.hex(),
                                         iv.hex(), enc.hex())


# ---------------------------------------------------------------- extraction

def parse_enpassdb(data, size):
    """Vault file bytes (at least the first 96) + total size
    -> (mode, hash_line, detail). Raises EnpassError."""
    if size < HEADER_NEEDED or len(data) < HEADER_NEEDED:
        raise EnpassError("file too small to be an Enpass vault "
                          "(%d bytes)" % size)
    if size < MIN_VAULT_SIZE:
        raise EnpassError("file too small to be an Enpass vault "
                          "(%d bytes — a vault is at least one %d-byte "
                          "page)" % (size, MIN_VAULT_SIZE))
    salt = data[0:16]
    iv = data[64:80]    # first encrypted block of the SQLite header
    enc = data[80:96]   # second encrypted block (the verifier bytes)
    line = format_sqlcipher(KDF_TYPE_SHA512, ENPASS6_ITERATIONS,
                            salt, iv, enc)
    detail = "Enpass 6, SQLCipher, PBKDF2-HMAC-SHA512, %d iterations" \
             % ENPASS6_ITERATIONS
    return MODE_SQLCIPHER, line, detail


def keyfile_nearby(vault_path):
    """True when a .enpasskey file sits next to the vault (same folder or
    its parent — Enpass lets the user pick the keyfile location, so this
    is a best-effort hint only)."""
    vault_dir = os.path.dirname(os.path.abspath(vault_path))
    for folder in (vault_dir, os.path.dirname(vault_dir)):
        try:
            for entry in os.scandir(folder):
                if entry.is_file(follow_symlinks=False) \
                        and entry.name.lower().endswith(".enpasskey"):
                    return True
        except OSError:
            continue
    return False


def scan_file(path):
    """One .enpassdb file -> {'hashes': [...], 'note': str|None,
    'keyfile': bool}."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            data = f.read(HEADER_NEEDED)
    except OSError as e:
        return {"hashes": [], "note": "%s: could not read (%s)" % (path, e),
                "keyfile": False}
    try:
        mode, line, detail = parse_enpassdb(data, size)
    except EnpassError as e:
        return {"hashes": [], "note": "%s: %s" % (path, e), "keyfile": False}
    return {"hashes": [{"hash": line, "mode": mode, "where": detail}],
            "note": None, "keyfile": keyfile_nearby(path)}


# ---------------------------------------------------------------- discovery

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


def _is_vault(name):
    return name.lower().endswith(".enpassdb")


def _vault_label(path):
    """'primary' for .../Vaults/primary/vault.enpassdb, else the file name."""
    base = os.path.basename(path)
    if base.lower() == "vault.enpassdb":
        parent = os.path.basename(os.path.dirname(path))
        if parent:
            return "vault '%s'" % parent
    return base


def find_files():
    """-> [{'path', 'where'}] candidate vault files: the default Enpass
    data folder (Documents/Enpass, same on Windows/macOS/Linux) plus the
    usual document/cloud-sync folders."""
    home = os.path.expanduser("~")
    found = []
    seen = set()

    # Enpass 6 (Qt) keeps the vault under the vendor's app-data dir, NOT
    # Documents: <appdata>/Sinew Software Systems Pvt Ltd/Enpass/Enpass/
    # Vaults/<name>/vault.enpassdb (verified on a live Windows install)

    system = platform.system()
    if system == "Windows":
        appdatas = [os.environ.get("APPDATA", os.path.join(
                        home, "AppData", "Roaming")),
                    os.environ.get("LOCALAPPDATA", os.path.join(
                        home, "AppData", "Local"))]
    elif system == "Darwin":
        appdatas = [os.path.join(home, "Library", "Application Support")]
    else:
        appdatas = [os.path.join(home, ".local", "share")]

    for ad in appdatas:
        vendor = os.path.join(ad, "Sinew Software Systems Pvt Ltd",
                              "Enpass", "Enpass")
        hits = []
        if os.path.isdir(vendor):
            _walk_candidates(vendor, _is_vault, 4, hits)
        for p in sorted(hits):
            seen.add(os.path.normpath(p))
            found.append({"path": p,
                          "where": "Enpass data folder, %s"
                                   % _vault_label(p)})

    default_root = os.path.join(home, "Documents", "Enpass")
    hits = []
    if os.path.isdir(default_root):
        _walk_candidates(default_root, _is_vault, 4, hits)
    for p in sorted(hits):
        seen.add(os.path.normpath(p))
        found.append({"path": p,
                      "where": "Enpass data folder, %s" % _vault_label(p)})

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
            _walk_candidates(base, _is_vault, MAX_DEPTH, hits)
    for p in sorted(hits):
        real = os.path.normpath(p)
        if real not in seen:
            seen.add(real)
            found.append({"path": p,
                          "where": "file search, %s" % _vault_label(p)})
    return found


def targets_from_path(path):
    """--dir / Manual: an .enpassdb file, or a folder scanned
    (recursively) for .enpassdb files."""
    if os.path.isfile(path):
        return [{"path": path, "where": "selected file"}]
    if os.path.isdir(path):
        hits = []
        _walk_candidates(path, _is_vault, 4, hits, cap=500)
        return [{"path": h, "where": "selected folder, %s" % _vault_label(h)}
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
    """Native file-picker dialog for an .enpassdb (tkinter); typed-input
    fallback. A folder path is accepted too (it will be scanned)."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select your Enpass vault (vault.enpassdb)",
            filetypes=[("Enpass vault", "*.enpassdb"),
                       ("All files", "*.*")])
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the vault file path (or a folder to "
                        "scan): ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# --- Fixture 1: the stock module's own ST_HASH (module_24600.c), built from
# a synthetic SQLCipher first page. This pins format_sqlcipher byte-for-byte
# to the module's tokenizer contract.
ST1_SALT = bytes.fromhex("25548249195677404156261816261456")
ST1_IV = bytes.fromhex("85b5e156e1cf1e0be5e9f4217186817b")
ST1_ENC = bytes.fromhex("33435c230bbc7989bbd027630e3f47cd")
ST1_LINE = ("SQLCIPHER*1*64000*25548249195677404156261816261456*"
            "85b5e156e1cf1e0be5e9f4217186817b*"
            "33435c230bbc7989bbd027630e3f47cd")

# --- Fixture 2: an Enpass 6 vault header (type 3, 320000 iterations).
ST2_SALT = bytes(range(0x00, 0x10))
ST2_IV = bytes(range(0xa0, 0xb0))
ST2_ENC = bytes(range(0xb0, 0xc0))
ST2_LINE = ("SQLCIPHER*3*320000*"
            "000102030405060708090a0b0c0d0e0f*"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf*"
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf")


def _synthetic_page(salt, iv, enc, total=4096):
    """A SQLCipher-format first page: salt || 48 filler bytes || the two
    16-byte blocks at offsets 64/80 || padding to a full page."""
    data = salt + b"\x00" * (64 - 16) + iv + enc
    return data + b"\x00" * (total - len(data))


def self_test():
    import tempfile

    # formatter pinned to the stock module's own self-test hash
    assert format_sqlcipher(1, 64000, ST1_SALT, ST1_IV, ST1_ENC) == ST1_LINE

    # Enpass 6 fixture: synthetic first page -> hand-computed line
    data = _synthetic_page(ST2_SALT, ST2_IV, ST2_ENC)
    mode, line, detail = parse_enpassdb(data, len(data))
    assert mode == MODE_SQLCIPHER, mode
    assert line == ST2_LINE, line
    assert "320000" in detail and "SHA512" in detail

    # junk / truncated inputs -> clean errors, never a line
    for bad, size in ((b"", 0),
                      (b"\x00" * 50, 50),            # < 96 bytes
                      (b"\x00" * 100, 100),          # < one page
                      (b"not a vault", 13)):
        try:
            parse_enpassdb(bad, size)
            raise AssertionError("junk input accepted: %r" % bad[:16])
        except EnpassError as e:
            assert "too small" in str(e), e

    # end-to-end through scan_file on a real (temp) file + keyfile hint
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "vault.enpassdb")
        with open(p, "wb") as f:
            f.write(data)
        res = scan_file(p)
        assert len(res["hashes"]) == 1 and res["note"] is None, res
        assert res["hashes"][0]["hash"] == ST2_LINE
        assert res["hashes"][0]["mode"] == MODE_SQLCIPHER
        assert res["keyfile"] is False
        with open(os.path.join(td, "backup.enpasskey"), "wb") as f:
            f.write(b"\x00" * 32)
        assert scan_file(p)["keyfile"] is True
        assert keyfile_nearby(p) is True

        # a folder full of candidates + junk
        with open(os.path.join(td, "junk.txt"), "w") as f:
            f.write("hello")
        small = os.path.join(td, "tiny.enpassdb")
        with open(small, "wb") as f:
            f.write(b"\x00" * 40)
        tg = targets_from_path(td)
        assert tg and len(tg) == 2, tg  # only the two .enpassdb files
        res = scan_file(small)
        assert res["hashes"] == [] and "too small" in res["note"], res

    print("self-test OK")


# ---------------------------------------------------------------- main

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract a SQLCIPHER hash (stock hashcat mode 24600) "
                    "from Enpass 6 vaults (vault.enpassdb). Offline, "
                    "read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific .enpassdb FILE or a folder "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected vault without "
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
            print("error: no Enpass vault found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_files()
        if not targets:
            print("No Enpass vaults detected on this machine.")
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
                print("error: no Enpass vault found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_files()
            if not targets:
                print("No Enpass vaults detected on this machine.")
                print("If your vault lives in a custom folder, run again "
                      "and choose Manual — or contact us.")
                return 1
            options = [("All vaults found", None)] + \
                      [("%s (%s)" % (os.path.basename(s["path"]), s["where"]),
                        s["path"]) for s in targets]
            choice = arrow_select("Select vault:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    all_hashes = []
    notes = []
    keyfile_paths = []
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
        if result.get("keyfile"):
            keyfile_paths.append(t["path"])

    if sys.stdout.isatty():
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in notes:
        print("note: %s" % n, file=sys.stderr)
    for p in keyfile_paths:
        print("note: a .enpasskey keyfile was found next to %s — this "
              "vault also requires the keyfile; the hash is password-only "
              "and cannot be cracked without it. Tell us about the keyfile "
              "in your inquiry." % p, file=sys.stderr)

    if not all_hashes:
        print("\nNo crackable hash could be extracted from the scanned "
              "vaults.")
        print("If the vault is password-protected and extraction still "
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
