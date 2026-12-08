#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sparrow Wallet extractor — emits hashcat mode 90060 ($sparrow$) hashes.

Sparrow (desktop Bitcoin wallet) stores wallets as H2 MVStore database
files (<name>.mv.db). When a wallet is password-protected, the whole
database is encrypted. The password goes through

    argon2id(UTF-8(password), salt16, m=256 MiB, t=10, p=4, 32)
        -> secp256k1 private key -> compressed public key
        -> lowercase hex -> UTF-16BE
    PBKDF2-HmacSHA256(utf16be, h2salt8, 10, 16)
        -> AES-128 single-key XTS over 4096-byte sectors

The .mv.db header is:

    "H2encrypt\n" (10) || h2 salt (8) || "SPRW1\n" (6) || argon2 salt (16)

and sector 0 starts at file offset 4096. The hash line carries the two
salts and 128 bytes of sector-0 ciphertext:

    $sparrow$<argon2 salt hex, 32>$<h2 salt hex, 16>$<sector0 ct hex, 256>

Verification inside hashcat: the decrypted sector prefix must parse as
the MVStore store-header (H:2,block:<hex>,blockSize:1000,chunk:<hex>,
clean:<hex>,created:<hex>,format:2,version:<hex>) — pure bookkeeping
metadata. The line carries no seed words, no private keys and no wallet
content, and cracking it reveals nothing beyond "the password is right".

Unencrypted wallets (no password set) are plain MVStore files starting
with "H:2,block:" — nothing to crack there. Pre-1.4.2 wallets (JSON era,
extensionless files starting with "SPRW1") use a different scheme that
this tool does not cover.
"""

import argparse
import os
import platform
import re
import shutil
import sys
import tempfile
import threading

MODE = 90060
OUTPUT_NAME = "sparrow-hash.txt"

ENCRYPT_MAGIC = b"H2encrypt\n"   # 10 bytes, offset 0
H2_SALT_OFF = 10                 # 8 bytes
SPRW_MAGIC = b"SPRW1\n"          # 6 bytes, offset 18
ARGON_SALT_OFF = 24              # 16 bytes
SECTOR_SIZE = 4096
CT_LEN = 128                     # bytes of sector-0 ciphertext in the line
NEED = SECTOR_SIZE + CT_LEN      # minimum file size worth scanning

PLAIN_MAGIC = b"H:2,block:"      # unencrypted MVStore store-header
LEGACY_MAGIC = b"SPRW1"          # pre-1.4.2 JSON-era encrypted wallets

WALLET_GLOB = ".mv.db"
HASH_RE = re.compile(r"\$sparrow\$[0-9a-f]{32}\$[0-9a-f]{16}\$[0-9a-f]{256}$")


# ---------------------------------------------------------------- discovery

def candidate_roots():
    """Possible Sparrow data directories, all platforms."""
    system = platform.system()
    home = os.path.expanduser("~")
    roots = []
    if system == "Windows":
        for env in ("APPDATA", "LOCALAPPDATA"):
            base = os.environ.get(env)
            if base:
                roots.append(os.path.join(base, "Sparrow"))
    else:
        roots.append(os.path.join(home, ".sparrow"))
        xdg = os.environ.get("XDG_DATA_HOME")
        if xdg:
            roots.append(os.path.join(xdg, "Sparrow"))
        roots.append(os.path.join(home, ".local", "share", "Sparrow"))
    return roots


def _scan_wallets_dir(wdir, root, found):
    """Collect *.mv.db files from a wallets dir and its backup subdir."""
    for sub in ("", "backup"):
        d = os.path.join(wdir, sub) if sub else wdir
        if not os.path.isdir(d):
            continue
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            if e.is_file(follow_symlinks=False) \
                    and e.name.endswith(WALLET_GLOB):
                found.append({"root": root, "dir": d, "file": e.path})


def scan_root(root):
    """All wallet files under one Sparrow data root (mainnet + networks)."""
    found = []
    _scan_wallets_dir(os.path.join(root, "wallets"), root, found)
    try:
        subs = sorted(os.scandir(root), key=lambda e: e.name)
    except OSError:
        subs = []
    for sub in subs:
        if not sub.is_dir(follow_symlinks=False) or sub.name == "wallets":
            continue
        _scan_wallets_dir(os.path.join(sub.path, "wallets"), root, found)
    return found


def find_wallets():
    """-> [{'root', 'dir', 'file'}] across every detected Sparrow root."""
    found = []
    for root in candidate_roots():
        if os.path.isdir(root):
            found.extend(scan_root(root))
    return found


# --------------------------------------------------------------- extraction

def format_hash(raw):
    """$sparrow$<argon salt>$<h2 salt>$<sector0 ct[0:128]> from file bytes."""
    argon = raw[ARGON_SALT_OFF:ARGON_SALT_OFF + 16]
    h2 = raw[H2_SALT_OFF:H2_SALT_OFF + 8]
    ct = raw[SECTOR_SIZE:SECTOR_SIZE + CT_LEN]
    return "$sparrow$%s$%s$%s" % (argon.hex(), h2.hex(), ct.hex())


def scan_file(path):
    """-> {'hashes': [...], 'note': str|None} for one .mv.db file."""
    try:
        with open(path, "rb") as f:
            raw = f.read(NEED)
    except OSError as e:
        return {"hashes": [], "note": "%s: cannot read (%s)" % (path, e)}

    if raw.startswith(PLAIN_MAGIC):
        return {"hashes": [], "note": "%s: wallet is not password-protected "
                                      "(plaintext database)" % path}

    if raw[:len(LEGACY_MAGIC)] == LEGACY_MAGIC \
            and raw[:len(ENCRYPT_MAGIC)] != ENCRYPT_MAGIC:
        return {"hashes": [], "note": "%s: legacy JSON-era wallet (Sparrow "
                                      "before 1.4.2) — this scheme is not "
                                      "supported, contact us" % path}

    if raw[:len(ENCRYPT_MAGIC)] == ENCRYPT_MAGIC \
            and raw[18:24] == SPRW_MAGIC:
        if len(raw) < NEED:
            return {"hashes": [], "note": "%s: file too small to hold an "
                                          "encrypted database (%d bytes)"
                                          % (path, len(raw))}
        return {"hashes": [{"hash": format_hash(raw), "mode": MODE,
                            "where": "Sparrow wallet"}],
                "note": None}

    return {"hashes": [], "note": "%s: not a Sparrow wallet database "
                                  "(unknown header)" % path}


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
    """Short label for a wallet file, relative to the Sparrow root."""
    try:
        return os.path.relpath(f["file"], f["root"])
    except ValueError:
        return f["file"]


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
    Accepts either a .mv.db file or a directory."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select the Sparrow wallet file (.mv.db)")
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

# sector-0 ciphertext of the GPU-cracked producer vector (Sparrow 2.x,
# deterministic salts, password "sparrow-test-1" — cracked on the
# validation GPU with mode 90060)
ST_ARGON = "000102030405060708090a0b0c0d0e0f"
ST_H2 = "eff7d87a2c0f1cd9"
ST_CT = ("7eb2f2be12ae74b53950bb0537bf57ab9328fe55b1ebc825ad788c079537722d"
         "cc80ad0fc06458b958fcd3716c114e873076b374cb59841a532220a02991668b8a"
         "e8bc815be828ef2bd06ccc9e1a5471a2fac79b43d17a8bbe1455d752e752c505"
         "efb700cccdcfafde36f8c7712eaec83bd2c82cdceb887be620c269e3cc749f")
ST_LINE = "$sparrow$%s$%s$%s" % (ST_ARGON, ST_H2, ST_CT)


def _make_mvdb(argon_hex, h2_hex, ct_hex):
    """Synthetic .mv.db: valid header + zeros + sector-0 ciphertext."""
    blob = ENCRYPT_MAGIC + bytes.fromhex(h2_hex) + SPRW_MAGIC \
        + bytes.fromhex(argon_hex)
    blob += bytes(SECTOR_SIZE - len(blob))
    blob += bytes.fromhex(ct_hex)
    return blob


def self_test():
    # the GPU-cracked vector must come back byte-identical through the
    # parser, sector-0 ciphertext included
    blob = _make_mvdb(ST_ARGON, ST_H2, ST_CT)
    with tempfile.NamedTemporaryFile(suffix=".mv.db", delete=False) as f:
        f.write(blob)
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert res["note"] is None and len(res["hashes"]) == 1, res
    h = res["hashes"][0]["hash"]
    assert h == ST_LINE, h
    assert HASH_RE.match(h), h
    assert res["hashes"][0]["mode"] == MODE

    # unencrypted database (plain MVStore) must NOT produce a hash
    with tempfile.NamedTemporaryFile(suffix=".mv.db", delete=False) as f:
        f.write(PLAIN_MAGIC + b"3,blockSize:1000" + bytes(NEED))
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert res["hashes"] == [] and "not password-protected" in res["note"]

    # legacy JSON-era file (extensionless, SPRW1 magic) -> note, no hash
    with tempfile.NamedTemporaryFile(suffix="", delete=False) as f:
        f.write(LEGACY_MAGIC + bytes(range(16)) + b"QUJDREVGRw==")
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert res["hashes"] == [] and "legacy" in res["note"]

    # truncated file -> note, no crash
    with tempfile.NamedTemporaryFile(suffix=".mv.db", delete=False) as f:
        f.write(ENCRYPT_MAGIC + bytes.fromhex(ST_H2) + SPRW_MAGIC)
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert res["hashes"] == [] and "too small" in res["note"]

    # random junk of full size -> note, no crash
    with tempfile.NamedTemporaryFile(suffix=".mv.db", delete=False) as f:
        f.write(os.urandom(NEED))
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert res["hashes"] == [] and "unknown header" in res["note"]

    # discovery over a synthetic root: mainnet + backup + a network subdir
    root = tempfile.mkdtemp()
    try:
        os.makedirs(os.path.join(root, "wallets", "backup"))
        os.makedirs(os.path.join(root, "testnet", "wallets"))
        with open(os.path.join(root, "wallets", "cold.mv.db"), "wb") as f:
            f.write(blob)
        with open(os.path.join(root, "wallets", "backup",
                               "cold-20260101.mv.db"), "wb") as f:
            f.write(blob)
        with open(os.path.join(root, "testnet", "wallets",
                               "play.mv.db"), "wb") as f:
            f.write(blob)
        with open(os.path.join(root, "wallets", "notes.txt"), "w") as f:
            f.write("not a wallet")
        found = scan_root(root)
        assert len(found) == 3, found
        for entry in found:
            res = scan_file(entry["file"])
            assert res["note"] is None and len(res["hashes"]) == 1
            assert res["hashes"][0]["hash"] == ST_LINE
        labels = sorted(format_wallet_option(e) for e in found)
        assert any("backup" in l for l in labels), labels
        assert any("testnet" in l for l in labels), labels
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isfile(path):
        return [{"root": os.path.dirname(os.path.dirname(path)),
                 "dir": os.path.dirname(path), "file": path}]
    if os.path.isdir(path):
        # a wallets dir, a network subdir, or the Sparrow root itself
        found = []
        _scan_wallets_dir(path, path, found)
        found.extend(scan_root(path))
        # dedupe in case path itself is named "wallets"
        seen = set()
        out = []
        for e in found:
            if e["file"] in seen:
                continue
            seen.add(e["file"])
            out.append(e)
        return out or None
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $sparrow$ hashes from Sparrow wallet files. "
                    "Offline, read-only.")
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
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    targets = None
    if args.dir:
        targets = _targets_from_path(args.dir)
        if targets is None:
            print("error: no Sparrow wallet found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_wallets()
        if not targets:
            print("No Sparrow installations detected on this machine.")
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
                print("error: no Sparrow wallet found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_wallets()
            if not targets:
                print("No Sparrow installations detected on this machine.")
                print("If the wallet lives in a custom location, run again "
                      "and choose Manual — or contact us.")
                return 1
            targets = interactive_auto(targets)

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for t in targets:
        with Spinner("Scanning %s" % t["file"]) as sp:
            scan_rows += sp.rows
            result = scan_file(t["file"])
        for e in result["hashes"]:
            all_hashes.append((t["dir"], t["file"], e["hash"], e["mode"]))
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
    for wdir, wfile, h, mode in all_hashes:
        if h in seen:
            continue
        seen.add(h)
        box.append("[Directory] %s" % wfile)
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
