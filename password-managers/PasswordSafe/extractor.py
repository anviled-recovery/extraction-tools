#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Password Safe extractor — emits hashes for stock hashcat modes
40011 (Password Safe v3) and 09000 (Password Safe v2).

Both stock modes are BINARY-HASHFILE modes: hashcat is pointed at the
database file itself and module_hash_decode reads a fixed-size header
struct from offset 0 — nothing else. The extractor therefore emits the hex
of exactly the bytes the module reads, which contains the KDF salt, the
iteration count and the password verifier — and no entry data whatsoever.
The recovery side writes those bytes back to a file for hashcat.

  v3 (.psafe3, "PWS3" magic)  -> mode 40011, first 72 bytes:
      4 B "PWS3" | 32 B salt | 4 B iterations (u32 LE) | 32 B verifier H'
      (H' = SHA-256 of the iterated SHA-256 key; recipe in module 40011)
  v2 (no magic)               -> mode 09000, first 56 bytes:
      8 B salt | 20 B SHA-1 stretch verifier (1000 iterations, fixed)
      | 20 B + 8 B read-but-unused header words

Auto-detection: Password Safe recent-database traces (registry
HKCU\\Software\\Password Safe / legacy Counterpane key, and pwsafe.cfg),
then the usual document folders for *.psafe3, plus Manual. Version-2 files
have no magic bytes, so they are only accepted from an explicit path, an
MRU trace or a v2-style extension — never from a blind folder scan.
"""

import argparse
import os
import re
import shutil
import sys
import threading

MODE_PSAFE3 = 40011   # Password Safe v3
MODE_PSAFE2 = 9000    # Password Safe v2
OUTPUT_NAME = "passwordsafe-hash.txt"

PWS3_TAG = b"PWS3"
V3_HEADER_LEN = 72    # 4 tag + 32 salt + 4 iterations + 32 verifier
V2_HEADER_LEN = 56    # 8 random + 20 verifier + 20 salt2 + 8 iv
MAX_ITER_SANE = 100000000  # sanity bound for the v3 iteration count

# extensions accepted from folder scans (v2 has no magic -> no .dat there)
V3_EXTS = (".psafe3",)
V2_EXTS = (".psafe", ".psafe2", ".pwsafe", ".pwsafe2")
MAX_DEPTH = 3
SKIP_DIRS = {
    "node_modules", "$recycle.bin", "recycler", "system volume information",
    ".git", ".trash", "library", "windows", "program files",
    "program files (x86)", "programdata",
}

_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[\\/]|~?[\\/]|\\\\)[^\"'<>\n\r]*?"
    r"\.(?:psafe3|psafe2?|pwsafe2?|dat)\b", re.IGNORECASE)


# ------------------------------------------------------------------ hashing

def format_psafe(header_bytes):
    """The stock modes read the database file itself; the emitted line is
    the hex of exactly the header bytes the module reads."""
    return header_bytes.hex()


# ---------------------------------------------------------------- extraction

def parse_pwsafe(data, allow_v2=True):
    """Database file bytes -> (mode, hash_line, detail). Raises ValueError."""
    if data[:4] == PWS3_TAG:
        if len(data) < V3_HEADER_LEN:
            raise ValueError("truncated v3 header (need %d bytes)"
                             % V3_HEADER_LEN)
        iterations = int.from_bytes(data[36:40], "little")
        detail = "Password Safe v3, %d iterations" % iterations
        if not 1 <= iterations <= MAX_ITER_SANE:
            detail += " (unusual iteration count — file may be corrupt)"
        return MODE_PSAFE3, format_psafe(data[:V3_HEADER_LEN]), detail
    if not allow_v2:
        raise ValueError("not a Password Safe v3 file (no PWS3 signature)")
    if len(data) < V2_HEADER_LEN:
        raise ValueError("too short to be a Password Safe v2 database "
                         "(need %d bytes)" % V2_HEADER_LEN)
    return MODE_PSAFE2, format_psafe(data[:V2_HEADER_LEN]), \
        "Password Safe v2 (fixed 1000 iterations)"


def scan_file(path, allow_v2=True):
    try:
        with open(path, "rb") as f:
            data = f.read(V3_HEADER_LEN)
    except OSError as e:
        return {"hashes": [], "note": "%s: could not read (%s)" % (path, e)}
    try:
        mode, line, detail = parse_pwsafe(data, allow_v2=allow_v2)
    except ValueError as e:
        return {"hashes": [], "note": "%s: %s" % (path, e)}
    return {"hashes": [{"hash": line, "mode": mode, "where": detail}],
            "note": None}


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


def _paths_in_text(text):
    return [m.group(0).strip().strip('"') for m in _PATH_RE.finditer(text)]


def _registry_mru():
    """Password Safe MRU database paths from the Windows registry."""
    out = []
    if os.name != "nt":
        return out
    try:
        import winreg
    except ImportError:
        return out
    roots = (r"Software\Password Safe\Password Safe",
             r"Software\Password Safe",
             r"Software\Counterpane Systems\Password Safe")

    def walk(key, depth):
        if depth > 4:
            return
        try:
            i = 0
            while True:
                try:
                    _name, value, vtype = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                if vtype == winreg.REG_SZ and isinstance(value, str):
                    out.extend(_paths_in_text(value))
        except OSError:
            pass
        try:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(key, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(key, sub) as sk:
                        walk(sk, depth + 1)
                except OSError:
                    continue
        except OSError:
            pass

    for root in roots:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, root) as key:
                walk(key, 0)
        except OSError:
            continue
    return out


def _pwsafe_cfg_paths():
    """Candidate pwsafe.cfg locations -> database paths mentioned inside."""
    home = os.path.expanduser("~")
    appdata = os.environ.get("APPDATA", os.path.join(home, "AppData",
                                                     "Roaming"))
    candidates = [os.path.join(appdata, "Password Safe", "pwsafe.cfg"),
                  os.path.join(appdata, "PasswordSafe", "pwsafe.cfg"),
                  os.path.join(home, "pwsafe.cfg")]
    out = []
    for cfg in candidates:
        try:
            with open(cfg, "r", encoding="utf-8", errors="replace") as f:
                out.extend(_paths_in_text(f.read()))
        except OSError:
            continue
    return out


def common_folder_dbs():
    """*.psafe3 (+ v2-style extensions) in the usual document folders."""
    home = os.path.expanduser("~")
    bases = [os.path.join(home, d) for d in
             ("Documents", "Desktop", "Downloads")]
    try:
        for entry in os.scandir(home):
            if entry.is_dir(follow_symlinks=False) and (
                    entry.name.startswith("Dropbox")
                    or entry.name.startswith("OneDrive")):
                bases.append(entry.path)
    except OSError:
        pass
    exts = V3_EXTS + V2_EXTS
    hits = []
    for base in bases:
        if os.path.isdir(base):
            _walk_candidates(base,
                             lambda n: n.lower().endswith(exts),
                             MAX_DEPTH, hits)
    return hits


def find_files():
    """-> [{'path', 'where'}] candidate database files."""
    found = []
    seen = set()

    def add(path, where):
        real = os.path.normpath(path)
        if real not in seen and os.path.isfile(path):
            seen.add(real)
            found.append({"path": path, "where": where})

    for p in _registry_mru():
        add(p, "Password Safe recent list (registry)")
    for p in _pwsafe_cfg_paths():
        add(p, "Password Safe config (pwsafe.cfg)")
    for p in common_folder_dbs():
        add(p, "file search")
    return sorted(found, key=lambda s: s["path"])


def targets_from_path(path):
    """--dir / Manual: a database file, or a folder scanned for candidates."""
    if os.path.isfile(path):
        return [{"path": path, "where": "selected file", "explicit": True}]
    if os.path.isdir(path):
        exts = V3_EXTS + V2_EXTS + (".dat",)
        hits = []
        _walk_candidates(path, lambda n: n.lower().endswith(exts), 4,
                         hits, cap=500)
        return [{"path": h, "where": "selected folder", "explicit": True}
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
    """Native file-picker dialog for a database (tkinter); typed fallback.
    A folder path is accepted too (it will be scanned for databases)."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select your Password Safe database",
            filetypes=[("Password Safe databases",
                        "*.psafe3 *.psafe *.psafe2 *.dat"),
                       ("All files", "*.*")])
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the database file path (or a folder to "
                        "scan): ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# Fixture 1: v3 database — "PWS3" + salt 0x10..0x2f + 2048 iterations +
# verifier 0x30..0x4f + record junk that must NOT enter the hash.
ST3_SALT_HEX = ("101112131415161718191a1b1c1d1e1f"
                "202122232425262728292a2b2c2d2e2f")
ST3_VER_HEX = ("303132333435363738393a3b3c3d3e3f"
               "404142434445464748494a4b4c4d4e4f")
ST3_FILE = (PWS3_TAG + bytes.fromhex(ST3_SALT_HEX)
            + (2048).to_bytes(4, "little") + bytes.fromhex(ST3_VER_HEX)
            + b"\xaa" * 200)
ST3_LINE = ("50575333" + ST3_SALT_HEX + "00080000" + ST3_VER_HEX)

# Fixture 2: v2 database — 56 header bytes 0x00..0x37 + record junk.
ST2_HEADER_HEX = "".join("%02x" % b for b in range(56))
ST2_FILE = bytes(range(56)) + b"\xbb" * 200
ST2_LINE = ST2_HEADER_HEX


def self_test():
    import tempfile

    # v3 -> 40011 (hex of the first 72 bytes exactly)
    mode, line, detail = parse_pwsafe(ST3_FILE)
    assert mode == MODE_PSAFE3, mode
    assert line == ST3_LINE, line
    assert len(line) == 144
    assert "2048" in detail

    # v2 -> 9000 (hex of the first 56 bytes exactly)
    mode, line, detail = parse_pwsafe(ST2_FILE)
    assert mode == MODE_PSAFE2, mode
    assert line == ST2_LINE, line
    assert len(line) == 112

    # v2 rejected when only v3 provenance is acceptable
    try:
        parse_pwsafe(ST2_FILE, allow_v2=False)
        raise AssertionError("v2 accepted in v3-only context")
    except ValueError:
        pass

    # truncated / empty inputs -> clean errors
    for bad in (b"", b"PWS3" + b"\x00" * 40, b"\x11" * 30):
        try:
            parse_pwsafe(bad)
            raise AssertionError("short input accepted: %r" % bad[:8])
        except ValueError:
            pass

    # end-to-end through scan_file
    with tempfile.TemporaryDirectory() as td:
        p3 = os.path.join(td, "vault.psafe3")
        with open(p3, "wb") as f:
            f.write(ST3_FILE)
        res = scan_file(p3)
        assert res["hashes"][0]["hash"] == ST3_LINE
        assert res["hashes"][0]["mode"] == MODE_PSAFE3
        p2 = os.path.join(td, "old.dat")
        with open(p2, "wb") as f:
            f.write(ST2_FILE)
        res2 = scan_file(p2)
        assert res2["hashes"][0]["hash"] == ST2_LINE
        assert res2["hashes"][0]["mode"] == MODE_PSAFE2
        tg = targets_from_path(td)
        assert tg and len(tg) == 2, tg  # .psafe3 + .dat in an explicit dir

    # MRU path regex sanity
    sample = r'MRU1=C:\Users\jane\Documents\my passwords.psafe3' + "\n" \
             r'LastDB=\\NAS\safe\old.dat'
    found = _paths_in_text(sample)
    assert found == [r"C:\Users\jane\Documents\my passwords.psafe3",
                     r"\\NAS\safe\old.dat"], found

    print("self-test OK")


# ---------------------------------------------------------------- main

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract hashes from Password Safe databases "
                    "(modes 40011 v3 / 09000 v2). Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific database FILE (.psafe3/.dat) "
                             "or a folder instead of the interactive menu")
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
            print("error: no database found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_files()
        if not targets:
            print("No Password Safe databases detected on this machine.")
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
                print("error: no database found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_files()
            if not targets:
                print("No Password Safe databases detected on this machine.")
                print("If your database lives in an unusual folder, run "
                      "again and choose Manual — or contact us.")
                return 1
            options = [("All databases found", None)] + \
                      [("%s (%s)" % (os.path.basename(s["path"]),
                                    s["where"]), s["path"])
                       for s in targets]
            choice = arrow_select("Select database:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows
            # auto-detected v2 candidates come only from MRU/v2 extensions;
            # explicit targets may also be v2 .dat files
            result = scan_file(t["path"], allow_v2=True)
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
        box.append("[Hash] %s" % h)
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
