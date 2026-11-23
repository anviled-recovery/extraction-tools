#!/usr/bin/env python3
"""
Anviled Exodus extractor — EXODUS:... hashes for local Exodus wallets.

Reads Exodus .seco files (seed.seco / storage.seco) on the local machine and
emits crackable hashes compatible with hashcat mode 28200
("Exodus Desktop Wallet (scrypt)").

How Exodus protects the wallet: the password goes through scrypt
(N=16384, r=8, p=1) and the resulting key unwraps an AES-256-GCM "blob key".
The hash contains ONLY that wrapped blob key + its GCM tag — the encrypted
seed blob itself is NOT part of the hash and never leaves the machine: even
after the password is found, the hash alone cannot reconstruct the seed.

- Reads wallet files read-only; never modifies them
- Works fully offline, nothing is transmitted anywhere
- Validates the container checksum (SHA-256) before extracting
- Interactive menu by default; no command-line knowledge needed
- No third-party dependencies, Python 3.8+

Usage:
    python extractor.py                 interactive menu (recommended)
    python extractor.py --all           extract from everything found
    python extractor.py --dir PATH      scan a .seco file or directory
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
import threading

MODE = 28200
OUTPUT_NAME = "exodus-hash.txt"

HEADER_SIZE = 224
CHECKSUM_SIZE = 32
METADATA_SIZE = 256
METADATA_OFF = HEADER_SIZE + CHECKSUM_SIZE  # 256
BLOB_LEN_OFF = METADATA_OFF + METADATA_SIZE  # 512

MAGIC = b"SECO"
VERSION_TAG = b"seco-v0-scrypt-aes"
CIPHER = b"aes-256-gcm"


# ---------------------------------------------------------------- discovery

def candidate_wallet_dirs():
    """Existing directories that may hold .seco files, best-first."""
    dirs = []
    system = platform.system()
    if system == "Windows":
        for env in ("APPDATA", "LOCALAPPDATA"):
            base = os.environ.get(env)
            if base:
                dirs.append(os.path.join(base, "Exodus", "exodus.wallet"))
    elif system == "Darwin":
        dirs.append(os.path.expanduser(
            "~/Library/Application Support/Exodus/exodus.wallet"))
    else:
        dirs.append(os.path.expanduser("~/.config/Exodus/exodus.wallet"))
    return [d for d in dirs if os.path.isdir(d)]


def candidate_backup_dirs():
    """Snapshot dirs: <Exodus root>/backups/wallet/<timestamp>/exodus.wallet."""
    out = []
    for live in candidate_wallet_dirs():
        root = os.path.dirname(live)  # the Exodus app-data root
        backups = os.path.join(root, "backups", "wallet")
        if not os.path.isdir(backups):
            continue
        try:
            for snap in os.listdir(backups):
                wd = os.path.join(backups, snap, "exodus.wallet")
                if os.path.isdir(wd):
                    out.append(wd)
        except OSError:
            continue
    return out


def _seco_files_in(d):
    """.seco files in one dir that carry the SECO magic -> (files, skipped)."""
    files, skipped = [], 0
    try:
        names = os.listdir(d)
    except OSError:
        return files, skipped
    for name in names:
        # seed.seco only: storage.seco (app storage) and twofactor*.seco
        # hold no seed — their hashes test the same password, pure noise
        if name.lower() != "seed.seco":
            continue
        full = os.path.join(d, name)
        try:
            with open(full, "rb") as f:
                magic = f.read(4)
        except OSError:
            skipped += 1
            continue
        if magic == MAGIC:
            files.append({"path": full, "dir": d})
        else:
            skipped += 1
    return files, skipped


def find_seco_files():
    """Live + backup .seco files (newest first) -> (files, skipped_count).

    Old backups (before ~mid-2026) are whole-file-encrypted copies of the
    container, not plain SECO containers — counted as skipped."""
    out, skipped = [], 0
    for d in candidate_wallet_dirs() + candidate_backup_dirs():
        files, skip = _seco_files_in(d)
        out.extend(files)
        skipped += skip
    out.sort(key=lambda f: -os.path.getmtime(f["path"]))
    return out, skipped


# ---------------------------------------------------------------- extraction

def parse_seco(raw):
    """Parse+validate a .seco container. -> {'hash', 'mode', 'where'}.

    Raises ValueError with a human-readable reason on any inconsistency."""
    if len(raw) < BLOB_LEN_OFF + 4:
        raise ValueError("file too small for a .seco container")
    if raw[:4] != MAGIC:
        raise ValueError("not a .seco file (bad magic)")
    version = struct.unpack(">L", raw[4:8])[0]
    if version != 0:
        raise ValueError("unsupported .seco version %d" % version)
    # three length-prefixed header strings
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
    blob_iv = metadata[136:148]
    blob_tag = metadata[148:164]

    blob_len = struct.unpack(">L", raw[BLOB_LEN_OFF:BLOB_LEN_OFF + 4])[0]
    blob = raw[BLOB_LEN_OFF + 4:BLOB_LEN_OFF + 4 + blob_len]
    if len(blob) != blob_len:
        raise ValueError("truncated blob")

    checksum = hashlib.sha256(
        metadata + raw[BLOB_LEN_OFF:BLOB_LEN_OFF + 4] + blob).digest()
    if checksum != raw[HEADER_SIZE:HEADER_SIZE + CHECKSUM_SIZE]:
        raise ValueError("file corrupted — checksum validation failed")

    b64 = lambda b: base64.b64encode(b).decode()
    return {"hash": "EXODUS:%d:%d:%d:%s:%s:%s:%s"
                    % (n, r, p, b64(salt), b64(bk_iv), b64(bk_key),
                       b64(bk_tag)),
            "mode": MODE, "where": "Exodus wallet",
            "_blob_iv": blob_iv, "_blob_tag": blob_tag}


def scan_file(path):
    """Read one .seco file read-only and extract. -> {'hashes', 'note'}.

    A passphrase.json next to the .seco means Exodus stored the passphrase
    on disk (auto-unlock): the wallet is effectively not encrypted and
    there is nothing to crack."""
    if os.path.isfile(os.path.join(os.path.dirname(os.path.abspath(path)),
                                   "passphrase.json")):
        return {"hashes": [], "note": "%s: file is not encrypted — nothing "
                "to crack; skipping" % path}
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        return {"hashes": [], "note": "%s: cannot read: %s" % (path, e)}
    try:
        entry = parse_seco(raw)
    except ValueError as e:
        return {"hashes": [], "note": "%s: %s; skipping" % (path, e)}
    entry.pop("_blob_iv", None)
    entry.pop("_blob_tag", None)
    return {"hashes": [entry], "note": None}


def dedupe(entries):
    """Drop duplicate hash entries, keeping the order they were found."""
    seen = set()
    out = []
    for e in entries:
        if e["hash"] not in seen:
            seen.add(e["hash"])
            out.append(e)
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
    label = os.path.basename(f["path"])
    d = f["dir"]
    # backups\wallet\<timestamp>\exodus.wallet -> "seed.seco (backup dd-mm-yy)"
    parts = d.replace("\\", "/").rstrip("/").split("/")
    if len(parts) >= 4 and parts[-4:-2] == ["backups", "wallet"]:
        ts = parts[-2]  # e.g. 2026-06-17_04-09-23
        try:
            ddmmyy = "%s-%s-%s" % (ts[8:10], ts[5:7], ts[2:4])
            return '%s (backup %s)' % (label, ddmmyy)
        except IndexError:
            pass
    return '%s (main)' % label


def interactive_auto(files):
    """Picker: .seco file(s) to extract from. Returns the chosen entries."""
    options = [("All .seco files found", None)] + \
              [(format_wallet_option(f), None) for f in files]
    choice = arrow_select("Select file:", options, default=0)
    if choice == 0:
        return files
    return [files[choice - 1]]


def manual_pick_path():
    """Native file-picker dialog (tkinter); falls back to typed input.
    Accepts either a .seco file or a directory of .seco files."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select the Exodus .seco file")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the .seco file (or folder) path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

def self_test():
    import tempfile

    # build a synthetic .seco container with a correct checksum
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
              + bytes([6]) + b"Exodus" + bytes([7]) + b"24.23.3")
    header += b"\x00" * (HEADER_SIZE - len(header))
    container = header + checksum + metadata + blob_len + blob

    b64 = lambda b: base64.b64encode(b).decode()
    expect = "EXODUS:16384:8:1:%s:%s:%s:%s" % (
        b64(salt), b64(bk_iv), b64(bk_key), b64(bk_tag))

    e = parse_seco(container)
    assert e["hash"] == expect, (e["hash"], expect)
    assert e["mode"] == 28200

    # grammar conformance (hashcat 28200 field widths)
    assert re.fullmatch(
        r"EXODUS:\d+:\d+:\d+:[A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{16}"
        r":[A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{22}==", e["hash"]), e["hash"]

    # corrupted blob -> checksum must fail
    bad = bytearray(container)
    bad[-1] ^= 0xFF
    try:
        parse_seco(bytes(bad))
        assert False, "corrupted container must be rejected"
    except ValueError as ex:
        assert "checksum" in str(ex)

    # bad magic -> rejected
    try:
        parse_seco(b"XXXX" + container[4:])
        assert False, "bad magic must be rejected"
    except ValueError:
        pass

    # wrong version tag -> rejected
    badtag = bytearray(container)
    badtag[13] ^= 0xFF
    try:
        parse_seco(bytes(badtag))
        assert False, "bad version tag must be rejected"
    except ValueError as ex:
        assert "unsupported" in str(ex)

    # end-to-end through scan_file in a temp dir
    with tempfile.TemporaryDirectory() as td:
        fp = os.path.join(td, "seed.seco")
        with open(fp, "wb") as f:
            f.write(container)
        res = scan_file(fp)
        assert res["note"] is None and res["hashes"][0]["hash"] == expect

        with open(fp, "wb") as f:
            f.write(bytes(bad))
        res2 = scan_file(fp)
        assert res2["hashes"] == [] and "checksum" in res2["note"]

        # passphrase.json next to seed.seco -> "not encrypted" skip
        with open(os.path.join(td, "passphrase.json"), "w") as f:
            f.write('{"passphrase": "x", "system": true}')
        with open(fp, "wb") as f:
            f.write(container)
        res3 = scan_file(fp)
        assert res3["hashes"] == [] and "not encrypted" in res3["note"]
        os.remove(os.path.join(td, "passphrase.json"))

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    """--dir PATH: a single .seco file, a directory, or a tree of them."""
    if os.path.isfile(path):
        return [{"path": path, "dir": os.path.dirname(os.path.abspath(path))}]
    if os.path.isdir(path):
        out = []
        for dirpath, _, files in os.walk(path):
            for name in sorted(files):
                if name.lower() == "seed.seco":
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
        description="Extract EXODUS:... hashes from local Exodus .seco "
                    "files. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a .seco file or a directory of them "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected .seco file without "
                             "prompting")
    parser.add_argument("--output", metavar="FILE", default=None,
                        help="where to save the result (default: "
                             "exodus-hash.txt next to the script)")
    parser.add_argument("--self-test", action="store_true",
                        help="verify the output format and exit")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    targets = None
    skipped = 0
    if args.dir:
        targets = _targets_from_path(args.dir)
        if targets is None:
            print("error: %s is not a file or directory" % args.dir,
                  file=sys.stderr)
            return 1
        if not targets:
            print("No .seco files found in %s." % args.dir)
            return 1
    elif args.all:
        targets, skipped = find_seco_files()
        if not targets:
            print("No Exodus wallets detected on this machine.")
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
            if not targets:
                print("No .seco files found in %s." % path)
                return 1
        else:
            targets, skipped = find_seco_files()
            if not targets:
                print("No Exodus wallets detected on this machine.")
                print("If Exodus is installed portable or in an unusual "
                      "location, run again and choose Manual — or contact us.")
                return 1
            targets = interactive_auto(targets)

    all_hashes = []
    notes = []
    print()
    scan_rows = 1  # the blank separator row above the whole scanning block
    for t in targets:
        with Spinner("Scanning %s" % t["path"]) as sp:
            scan_rows += sp.rows  # boxed spinner: cursor ends below the box
            result = scan_file(t["path"])
        all_hashes.extend((t["path"], e["where"], e["hash"], e["mode"])
                          for e in result["hashes"])
        if result["note"]:
            notes.append(result["note"])

    if sys.stdout.isatty():
        # erase the whole scanning block (the cursor sits one row below it,
        # after the trailing print() of the last spinner)
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in notes:
        print("note: %s" % n, file=sys.stderr)
    if skipped:
        print("note: %d backup file(s) skipped — they are whole-file-encrypted "
              "copies, not crackable containers; only SECO containers are "
              "used" % skipped, file=sys.stderr)

    if not all_hashes:
        print("\nNo crackable hash could be extracted from the scanned "
              "file(s).")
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
        # script directory is not writable — fall back to the cwd
        output = os.path.abspath(OUTPUT_NAME)
        with open(output, "w") as f:
            f.write("\n".join(lines) + "\n")

    box.append("Saved to %s" % output)
    print_box(box)
    return 0


if __name__ == "__main__":
    sys.exit(main())
