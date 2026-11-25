#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Monero extractor — emits $monero-short$ hashes (custom hashcat module 90022).

Monero GUI and CLI wallets keep the password-protected part in a `<name>.keys`
file with a dead-simple layout:

    iv (8 bytes) || varint(ciphertext_length) || ciphertext

The varint is standard unsigned LEB128 (1-3 bytes; 2 for typical wallets).
The ciphertext is the account JSON, encrypted with chacha20 (chacha8 in
ancient wallets) under a key derived from the password by CryptoNight
(cn_slow_hash v0, 2 MiB memory-hard).

The emitted hash carries ONLY iv (8 bytes) + the first 32 bytes of the
ciphertext. Server-side verification decrypts those 32 bytes and checks for
the constant JSON prefix ("key_data" in modern wallets, "m_creation_timestamp"
in ancient ones — chacha8 fallback covers both eras automatically). The
encrypted spend key sits further into the blob and NEVER leaves the machine.
Never emit the full .keys file or a JtR-style $monero$0*<full hex> line.
"""

import argparse
import os
import platform
import re
import shutil
import sys
import tempfile
import threading

MODE = 90022
OUTPUT_NAME = "monero-hash.txt"

MIN_FILE_SIZE = 8 + 2 + 32  # iv + shortest typical varint + 32 ct bytes


# ------------------------------------------------------------------ varint

def encode_varint(value):
    """Unsigned LEB128 encoder."""
    if value < 0:
        raise ValueError("varint must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def decode_varint(data, offset=0):
    """Unsigned LEB128 decoder -> (value, bytes_consumed)."""
    value = 0
    shift = 0
    consumed = 0
    while offset + consumed < len(data) and consumed < 10:
        byte = data[offset + consumed]
        consumed += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, consumed
        shift += 7
    raise ValueError("unterminated varint")


# ------------------------------------------------------------------ hashing

MODE_STOCK = 45500


def format_hash(iv, ct):
    return "$monero-short$%s*%s" % (iv.hex(), ct.hex())


def format_hash_stock(data):
    """Stock hashcat mode 45500: the WHOLE .keys file as hex. Contains the
    full encrypted wallet — a direct-storage format, emitted only on
    explicit --stock request."""
    return "$monero$0*%s" % data.hex()


# --------------------------------------------------------------- extraction

def scan_file(path, stock=False):
    """-> {'hashes': [...], 'note': str|None} for one .keys file.

    Default (stock=False): the SEEDLESS $monero-short$ prefix sample
    (mode 90022). stock=True: the legacy stock-hashcat format $monero$0*
    (mode 45500) — the whole .keys file hex, contains wallet material."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            head = f.read(8 + 10 + 32)
    except OSError as e:
        return {"hashes": [], "note": "%s: cannot read (%s)" % (path, e)}

    if size < MIN_FILE_SIZE or len(head) < MIN_FILE_SIZE:
        return {"hashes": [], "note": "%s: too small to be a Monero .keys "
                                      "file — skipped" % path}

    if stock:
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            return {"hashes": [], "note": "%s: cannot read (%s)" % (path, e)}
        name = os.path.splitext(os.path.basename(path))[0]
        return {"hashes": [{"hash": format_hash_stock(data),
                            "mode": MODE_STOCK,
                            "where": "Monero wallet (%s, stock, full file)"
                                     % name}],
                "note": None}

    iv = head[0:8]
    note = None
    try:
        ct_len, varint_bytes = decode_varint(head, 8)
    except ValueError:
        ct_len, varint_bytes = 0, 0

    if varint_bytes and 8 + varint_bytes + ct_len == size:
        ct_off = 8 + varint_bytes
    else:
        # Size sanity failed: fall back to the typical 2-byte varint layout.
        ct_off = 8 + 2
        note = ("%s: size sanity check failed (iv + varint + length != "
                "filesize); assumed a 2-byte varint — verify the hash" % path)

    if len(head) < ct_off + 32:
        return {"hashes": [], "note": "%s: truncated ciphertext — skipped"
                                      % path}
    ct = head[ct_off:ct_off + 32]

    name = os.path.splitext(os.path.basename(path))[0]
    return {"hashes": [{"hash": format_hash(iv, ct), "mode": MODE,
                        "where": "Monero wallet (%s)" % name}],
            "note": note}


# ---------------------------------------------------------------- discovery

def candidate_roots():
    home = os.path.expanduser("~")
    if platform.system() == "Windows":
        base = os.path.join(home, "Documents", "Monero")
    else:
        base = os.path.join(home, "Monero")
    # Modern GUI: <base>/wallets/<name>/<name>.keys
    # Pre-2020 GUI and many CLI setups: <base>/<name>.keys
    return [r for r in (base, os.path.join(base, "wallets"))
            if os.path.isdir(r)]


def find_wallet_files():
    found = []
    seen = set()
    for root in candidate_roots():
        for dirpath, _dirnames, filenames in os.walk(root):
            for name in sorted(filenames):
                if not name.lower().endswith(".keys"):
                    continue
                p = os.path.join(dirpath, name)
                if os.path.isfile(p) and p not in seen:
                    seen.add(p)
                    found.append(p)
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


def manual_pick_path():
    """Native file-picker dialog (tkinter); falls back to typed input.
    Accepts either a .keys file or a wallet directory."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select the Monero wallet file (.keys)")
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

def self_test():
    # LEB128 encoder known-answer checks
    assert encode_varint(279) == bytes.fromhex("9702"), encode_varint(279).hex()
    assert encode_varint(20000) == bytes.fromhex("a09c01")
    assert decode_varint(bytes.fromhex("9702")) == (279, 2)
    assert decode_varint(bytes.fromhex("a09c01")) == (20000, 3)

    # (1)+(2)+(3): GPU-validated vector — synthetic .keys blob (password "test")
    iv = bytes.fromhex("982cc13dd90ed2e2")
    ct_prefix = bytes.fromhex(
        "94b2a67480826acaf8eeedec74acccc5929c33d6b7cf01609f0ddb72817579c4")
    ct = (ct_prefix * (279 // 32 + 1))[:279]
    blob = iv + encode_varint(279) + ct
    assert len(blob) == 8 + 2 + 279

    with tempfile.NamedTemporaryFile(suffix=".keys", delete=False) as f:
        f.write(blob)
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert res["note"] is None and len(res["hashes"]) == 1, res
    h = res["hashes"][0]["hash"]
    assert h == "$monero-short$982cc13dd90ed2e2*94b2a67480826acaf8eeedec" \
                "74acccc5929c33d6b7cf01609f0ddb72817579c4", h
    assert re.fullmatch(r"\$monero-short\$[0-9a-f]{16}\*[0-9a-f]{64}", h)

    # (3b): --stock -> the whole file as $monero$0* hex (mode 45500)
    with tempfile.NamedTemporaryFile(suffix=".keys", delete=False) as f:
        f.write(blob)
        tmp = f.name
    try:
        res_stock = scan_file(tmp, stock=True)
    finally:
        os.unlink(tmp)
    assert res_stock["note"] is None and len(res_stock["hashes"]) == 1, res_stock
    hs = res_stock["hashes"][0]
    assert hs["mode"] == 45500, hs
    assert hs["hash"] == "$monero$0*" + blob.hex(), hs["hash"][:60]

    # (4): 3-byte varint (ciphertext length 20000) parses at the right offset
    ct2_prefix = bytes.fromhex("00112233445566778899aabbccddeeff"
                               "ffeeddccbbaa99887766554433221100")
    ct2 = (ct2_prefix * (20000 // 32 + 1))[:20000]
    blob2 = iv + encode_varint(20000) + ct2
    assert len(blob2) == 8 + 3 + 20000
    with tempfile.NamedTemporaryFile(suffix=".keys", delete=False) as f:
        f.write(blob2)
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert res["note"] is None and len(res["hashes"]) == 1, res
    assert res["hashes"][0]["hash"] == \
        "$monero-short$982cc13dd90ed2e2*" + ct2_prefix.hex()

    # (5): truncated files are rejected
    for bad in (b"", b"\x00" * 10, b"\x00" * (MIN_FILE_SIZE - 1)):
        with tempfile.NamedTemporaryFile(suffix=".keys", delete=False) as f:
            f.write(bad)
            tmp = f.name
        try:
            res = scan_file(tmp)
        finally:
            os.unlink(tmp)
        assert res["hashes"] == [] and res["note"], bad

    # size-sanity fallback: wrong declared length still emits, with a note
    blob3 = iv + encode_varint(9999) + ct
    with tempfile.NamedTemporaryFile(suffix=".keys", delete=False) as f:
        f.write(blob3)
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert len(res["hashes"]) == 1 and res["note"], res
    assert res["hashes"][0]["hash"] == h  # 2-byte varint fallback, same ct_off

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isfile(path):
        return [path] if path.lower().endswith(".keys") else None
    if os.path.isdir(path):
        found = []
        for dirpath, _dirnames, filenames in os.walk(path):
            for name in sorted(filenames):
                p = os.path.join(dirpath, name)
                if os.path.isfile(p) and name.lower().endswith(".keys"):
                    found.append(p)
        return sorted(found) or None
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $monero-short$ hashes from Monero GUI/CLI "
                    ".keys wallet files. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific wallet file or directory "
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
                        help="emit the LEGACY stock-hashcat format $monero$0* "
                             "(mode 45500, whole .keys file as hex) instead of "
                             "the seedless $monero-short$ (mode 90022). "
                             "WARNING: the stock hash contains the full "
                             "encrypted wallet — direct storage.")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    targets = None
    if args.dir:
        targets = _targets_from_path(args.dir)
        if targets is None:
            print("error: no Monero wallet (.keys) found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_wallet_files()
        if not targets:
            print("No Monero wallets detected on this machine.")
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
                print("error: no Monero wallet (.keys) found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_wallet_files()
            if not targets:
                print("No Monero wallets detected on this machine.")
                print("If the wallet lives in a custom location (typical for "
                      "CLI wallets), run again and choose Manual — or "
                      "contact us.")
                return 1
            options = [("All wallets found", None)] + \
                      [(os.path.basename(t), None) for t in targets]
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
            result = scan_file(path, stock=args.stock)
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
              "wallet files.")
        print("If the wallet is password-protected and extraction still "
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
