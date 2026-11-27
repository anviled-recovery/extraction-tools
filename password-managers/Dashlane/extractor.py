#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dashlane (legacy local) extractor — emits $dashlane$ hashes (stock
hashcat mode 34900).

Mode 34900 covers the LOCAL files of the Dashlane 4-era desktop apps only:
the .aes record databases and the .dash secure archives, found under
  Windows:  %APPDATA%\\Dashlane\\profiles\\
  macOS:    ~/Library/Application Support/Dashlane/profiles/
Modern Dashlane (6 and later, including the web extension) keeps the vault
cloud-side, protected by Argon2d and device keys — there is no local
crackable material, and this extractor honestly reports "nothing found"
on such installations.

File handling mirrors john's dashlane2john.py exactly (the module reads its
$dashlane$ line unchanged):
  .aes   -> first 256 raw bytes of the file
  .dash  -> text archive: the line after the "Data BEGIN" marker is
            base64-decoded; first 256 decoded bytes kept
  blob   -> salt = bytes 0..32; if bytes 32..36 == "KWC3": version 1,
            payload = bytes 36..256, else version 0, payload = bytes 32..256

  $dashlane$<version>*<salt hex64>*<payload byte length>*<payload hex>

Only the KDF salt and a short ciphertext sample are emitted — never
decrypted content (the extractor cannot decrypt anything anyway: the fixed
10204-iteration PBKDF2-HMAC-SHA1 key comes from the master password).
"""

import argparse
import base64
import os
import platform
import re
import shutil
import sys
import threading

MODE_DASHLANE = 34900
OUTPUT_NAME = "dashlane-hash.txt"

BLOB_LEN = 256          # dashlane2john keeps the first 256 bytes
MIN_PAYLOAD = 16        # module data field: 32..1024 hex chars
MAX_FILES = 64          # safety cap on scanned candidate files
SKIP_DIRS = {"cache", "caches", "temp", "tmp", "logs", "log"}


# ------------------------------------------------------------------ hashing

def format_dashlane(version, salt, payload):
    """$dashlane$<version>*<salt hex>*<payload len>*<payload hex>."""
    return "$dashlane$%d*%s*%d*%s" % (version, salt.hex(), len(payload),
                                      payload.hex())


# ---------------------------------------------------------------- extraction

def _blob_from_archive(path):
    """.dash secure archive: base64 line after the 'Data BEGIN' marker ->
    first 256 decoded bytes (only the first 384 base64 chars are needed;
    base64 is prefix-preserving in 4-char quanta)."""
    try:
        with open(path, "rb") as f:
            marked = False
            for line in f:
                if not marked:
                    if b"Data BEGIN" in line:
                        marked = True
                    continue
                payload = line.strip()
                if not payload:
                    return None  # immediate next line is the data line
                return base64.b64decode(payload[:384])[:BLOB_LEN]
    except (OSError, ValueError):
        return None
    return None


def _blob_from_file(path):
    """Candidate file -> the 256-byte working blob, or None."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return None
    if b"Data BEGIN" in head:
        return _blob_from_archive(path)
    return head[:BLOB_LEN]


def parse_dashlane_blob(blob):
    """256-byte blob -> (hash_line, detail). Raises ValueError."""
    if blob is None or len(blob) < 32 + MIN_PAYLOAD:
        raise ValueError("too short to be a valid database")
    salt = blob[:32]
    if blob[32:36] == b"KWC3":  # compressed record marker
        version, payload = 1, blob[36:BLOB_LEN]
    else:
        version, payload = 0, blob[32:BLOB_LEN]
    if len(payload) < MIN_PAYLOAD:
        raise ValueError("record payload too short to verify a password")
    detail = "Dashlane legacy record (%s)" % (
        "KWC3 compressed" if version else "AES")
    return format_dashlane(version, salt, payload), detail


def scan_file(path):
    try:
        blob = _blob_from_file(path)
        line, detail = parse_dashlane_blob(blob)
    except (ValueError, TypeError) as e:
        return {"hashes": [], "note": "%s: %s" % (path, e)}
    return {"hashes": [{"hash": line, "mode": MODE_DASHLANE,
                        "where": detail, "path": path}], "note": None}


def scan_dir(root):
    """A Dashlane data directory (or any folder): every .aes/.dash file."""
    found = []
    notes = []
    files = []
    _walk_candidates(root, _is_candidate, 6, files, cap=MAX_FILES)
    if not files and os.path.isfile(root):
        files = [root]
    for path in sorted(files):
        res = scan_file(path)
        found.extend(res["hashes"])
        if res["note"]:
            notes.append(res["note"])
    note = None
    if not found:
        note = ("%s: no legacy Dashlane records found (modern Dashlane "
                "stores the vault in the cloud — there is nothing local "
                "to extract)" % root)
    for n in notes[:8]:
        note = "%s; %s" % (note, n) if note else n
    return {"hashes": found, "note": note}


def _is_candidate(name):
    return name.lower().endswith((".aes", ".dash"))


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


# ---------------------------------------------------------------- discovery

def dashlane_roots():
    """Existing legacy Dashlane data directories on this machine."""
    system = platform.system()
    home = os.path.expanduser("~")
    roots = []
    if system == "Windows":
        appdata = os.environ.get("APPDATA", os.path.join(home, "AppData",
                                                         "Roaming"))
        roots.append(os.path.join(appdata, "Dashlane"))
    elif system == "Darwin":
        roots.append(os.path.join(home, "Library", "Application Support",
                                  "Dashlane"))
    else:
        roots.append(os.path.join(home, ".config", "Dashlane"))
    return [r for r in roots if os.path.isdir(r)]


def find_stores():
    """-> [{'path', 'where'}] legacy Dashlane data directories."""
    return [{"path": r, "where": "Dashlane legacy data"} for r in
            sorted(dashlane_roots())]


def targets_from_path(path):
    """--dir / Manual: a single .aes/.dash file or a folder."""
    if os.path.isfile(path):
        return [{"path": path, "where": "selected file", "file": True}]
    if os.path.isdir(path):
        return [{"path": path, "where": "selected folder", "file": False}]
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
    """Native file-picker dialog for a .aes/.dash file (tkinter);
    typed-input fallback (a folder path is accepted too)."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select a legacy Dashlane record (.aes / .dash) or "
                  "cancel and type a folder",
            filetypes=[("Dashlane legacy records", "*.aes *.dash"),
                       ("All files", "*.*")])
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter a .aes/.dash file path (or a Dashlane data "
                        "folder): ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# Fixture 1: an .aes record — 32-byte salt 0x00..0x1f + 224 payload bytes
# (0x41 = 'A'). The expected line is hand-computed from these constants.
ST_AES_SALT_HEX = ("000102030405060708090a0b0c0d0e0f"
                   "101112131415161718191a1b1c1d1e1f")
ST_AES_BLOB = bytes.fromhex(ST_AES_SALT_HEX) + b"\x41" * 224
ST_AES_LINE = ("$dashlane$0*" + ST_AES_SALT_HEX + "*224*" + "41" * 224)

# Fixture 2: a .dash secure archive — salt 0x00..0x1f + "KWC3" + 220
# payload bytes (0x42 = 'B'), base64-encoded after a "Data BEGIN" marker,
# with extra decoded tail bytes that must NOT enter the hash.
ST_DASH_SALT_HEX = ST_AES_SALT_HEX
ST_DASH_CLEAR = (bytes.fromhex(ST_DASH_SALT_HEX) + b"KWC3" + b"\x42" * 220
                 + b"\x99" * 100)
ST_DASH_TEXT = (b"junk header line\r\nData BEGIN\r\n"
                + base64.b64encode(ST_DASH_CLEAR) + b"\r\nData END\r\n")
ST_DASH_LINE = ("$dashlane$1*" + ST_DASH_SALT_HEX + "*220*" + "42" * 220)


def self_test():
    import tempfile

    # blob parsing -> the hand-computed lines
    line, detail = parse_dashlane_blob(ST_AES_BLOB)
    assert line == ST_AES_LINE, line
    assert "AES" in detail
    line, detail = parse_dashlane_blob(
        bytes.fromhex(ST_DASH_SALT_HEX) + b"KWC3" + b"\x42" * 220)
    assert line == ST_DASH_LINE, line
    assert "KWC3" in detail

    # too short -> clean error
    for bad in (b"", b"\x00" * 31, b"\x00" * 40):
        try:
            parse_dashlane_blob(bad)
            raise AssertionError("short blob accepted")
        except ValueError:
            pass

    # end-to-end: .aes raw file and .dash text archive through scan_dir
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "settings.aes"), "wb") as f:
            f.write(ST_AES_BLOB + b"\x77" * 300)  # tail beyond 256 ignored
        with open(os.path.join(td, "backup.dash"), "wb") as f:
            f.write(ST_DASH_TEXT)
        with open(os.path.join(td, "tiny.aes"), "wb") as f:
            f.write(b"\x00" * 20)  # too short -> note, not a line
        res = scan_dir(td)
    hashes = sorted(h["hash"] for h in res["hashes"])
    assert hashes == sorted([ST_AES_LINE, ST_DASH_LINE]), res
    assert all(h["mode"] == MODE_DASHLANE for h in res["hashes"])

    # empty directory -> note, no crash
    with tempfile.TemporaryDirectory() as td:
        res = scan_dir(td)
    assert res["hashes"] == [] and res["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $dashlane$ hashes from legacy (Dashlane 4-era) "
                    "local files. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific .aes/.dash FILE or a folder "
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
        targets = targets_from_path(args.dir)
        if targets is None:
            print("error: nothing to scan at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_stores()
        if not targets:
            print("No legacy Dashlane data detected on this machine.")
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
                print("error: nothing to scan at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_stores()
            if not targets:
                print("No legacy Dashlane data detected on this machine.")
                print("Note: modern Dashlane (6 and later) stores the vault "
                      "in the cloud — there is nothing local to extract. "
                      "For a very old (Dashlane 4-era) installation in an "
                      "unusual folder, run again and choose Manual — or "
                      "contact us.")
                return 1
            options = [("All locations found", None)] + \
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
            result = scan_file(t["path"]) if t.get("file") \
                else scan_dir(t["path"])
        for e in result["hashes"]:
            all_hashes.append((e.get("path", t["path"]), e["where"],
                               e["hash"], e["mode"]))
        if result["note"]:
            notes.append(result["note"])

    if sys.stdout.isatty():
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in notes:
        print("note: %s" % n, file=sys.stderr)

    if not all_hashes:
        print("\nNo crackable hash could be extracted from the scanned "
              "storage.")
        print("If you used Dashlane around 2013-2016 on this machine and "
              "extraction still fails, contact us — we will guide you "
              "through a manual extraction.")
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
