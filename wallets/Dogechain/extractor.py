#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dogechain extractor — emits $dogechain$1 hashes (mode 90058, seedless).

A dogechain.info wallet backup is a JSON object with "payload" (base64),
"salt" (base64) and "pbkdf2_iterations". The stock hashcat mode 32500
carries the whole 240-byte AES-256-CBC payload (the decrypted JSON holds
the wallet's private keys — direct storage). The payload always decrypts
to '{"guid":"<36 hex>...', so the first 32 payload bytes (16-byte iv +
one ct block) are enough: ~2^-100 verification, no key material.

The newer AES-GCM wallet format is not crackable yet (hashcat issue
#3868); RSA-wrapped transport payloads cannot be unwrapped offline —
both are reported, not emitted.

  $dogechain$1*<iterations>*<b64 of payload[0:32]>*<salt b64>
"""

import argparse
import base64
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import threading

MODE_DOGECHAIN = 90058
OUTPUT_NAME = "dogechain-hash.txt"

PAYLOAD_LEN = 240      # full payload size expected by the stock mode
SAMPLE_LEN = 32        # seedless sample: iv(16) + one ct block
SALT_LEN = 16
MAX_DEPTH = 4


# ------------------------------------------------------------------ hashing

def format_hash(iterations, payload32, salt_b64):
    """$dogechain$1*<iterations>*<b64 payload[0:32]>*<salt b64>."""
    return "$dogechain$1*%d*%s*%s" % (
        iterations, base64.b64encode(payload32).decode(), salt_b64)


# ---------------------------------------------------------------- extraction

def parse_backup(value, notes, where):
    """One backup JSON object -> hash line, or None (with a note)."""
    obj = value
    if isinstance(obj, (bytes, bytearray)):
        try:
            obj = obj.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None
    if isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except ValueError:
            return None
    if not isinstance(obj, dict):
        return None
    if "payload" not in obj or "salt" not in obj \
            or "pbkdf2_iterations" not in obj:
        return None

    cipher = obj.get("cipher", "AES-CBC")
    if not isinstance(cipher, str):
        notes.append("%s: invalid cipher field" % where)
        return None
    if cipher.upper() != "AES-CBC":
        notes.append("%s: the newer AES-GCM wallet format is not "
                     "crackable yet (hashcat issue #3868) — contact us"
                     % where)
        return None

    payload_b64 = obj["payload"]
    salt_b64 = obj["salt"]
    iters = obj["pbkdf2_iterations"]
    if not isinstance(payload_b64, str) or not isinstance(salt_b64, str):
        notes.append("%s: invalid payload/salt field types" % where)
        return None
    try:
        iterations = int(iters)
    except (TypeError, ValueError):
        notes.append("%s: invalid pbkdf2_iterations" % where)
        return None
    if iterations < 1:
        notes.append("%s: invalid pbkdf2_iterations" % where)
        return None

    # RSA-wrapped transport payloads split on ';' into equal blocks
    blocks = payload_b64.split(";")
    if len(blocks) > 1 and len({len(b) for b in blocks}) == 1:
        notes.append("%s: RSA-wrapped transport payload — the wrapping "
                     "key existed only in the browser session, it cannot "
                     "be unwrapped offline" % where)
        return None

    try:
        payload = base64.b64decode(payload_b64, validate=True)
    except ValueError:
        notes.append("%s: payload is not valid base64" % where)
        return None
    try:
        salt = base64.b64decode(salt_b64, validate=True)
    except ValueError:
        notes.append("%s: salt is not valid base64" % where)
        return None
    if len(salt) != SALT_LEN:
        notes.append("%s: salt is %d bytes, expected %d"
                     % (where, len(salt), SALT_LEN))
        return None
    if len(payload) < SAMPLE_LEN:
        notes.append("%s: payload too short (%d bytes)"
                     % (where, len(payload)))
        return None
    if len(payload) > PAYLOAD_LEN:
        # the stock mode trims to 240 bytes as well; the sample is head
        pass
    return format_hash(iterations, payload[:SAMPLE_LEN], salt_b64)


def scan_file(path):
    """One backup file -> {'hashes': [...], 'note': str|None}."""
    try:
        with open(path, "rb") as f:
            value = f.read(1024 * 1024)
    except OSError as e:
        return {"hashes": [], "note": "%s: cannot read (%s)" % (path, e)}
    notes = []
    h = parse_backup(value, notes, os.path.basename(path))
    note = None
    if h is None:
        note = "; ".join(notes) if notes else \
            "%s: not a dogechain.info wallet backup" % path
    return {"hashes": [{"hash": h, "mode": MODE_DOGECHAIN,
                        "where": "Dogechain backup"}] if h else [],
            "note": note}


def copy_to_temp(src_dir, dst):
    """Copy a folder; returns the list of file paths that failed."""
    failures = []
    for root, _dirs, files in os.walk(src_dir):
        rel = os.path.relpath(root, src_dir)
        target = os.path.join(dst, rel)
        os.makedirs(target, exist_ok=True)
        for name in files:
            s = os.path.join(root, name)
            try:
                shutil.copy2(s, os.path.join(target, name))
            except OSError:
                failures.append(os.path.join(rel, name))
    return failures


def scan_dir(db_dir):
    """Scan a directory tree for backup JSON files."""
    found = []
    notes = []
    with tempfile.TemporaryDirectory() as tmp:
        failures = copy_to_temp(db_dir, tmp)
        for root, _dirs, files in os.walk(tmp):
            for name in sorted(files):
                if not name.lower().endswith((".json", ".aes", ".txt")):
                    continue
                res = scan_file(os.path.join(root, name))
                found.extend(res["hashes"])
                if res["note"] and res["hashes"] == [] \
                        and "not a dogechain" not in res["note"]:
                    notes.append(res["note"])
    entries = []
    seen = set()
    for e in found:
        if e["hash"] in seen:
            continue
        seen.add(e["hash"])
        entries.append(e)
    note = None
    if not entries:
        note = ("%s: no dogechain.info wallet backup found" % db_dir)
    for n2 in notes[:4]:
        note = "%s; %s" % (note, n2) if note else n2
    if failures:
        warn = ("%s: could not copy %s" % (db_dir, ", ".join(failures)))
        note = "%s; %s" % (note, warn) if note else warn
    return {"hashes": entries, "note": note}


# ---------------------------------------------------------------- discovery

def candidate_dirs():
    """Where backup files usually live: Downloads/Desktop/Documents."""
    home = os.path.expanduser("~")
    out = []
    for name in ("Downloads", "Desktop", "Documents"):
        p = os.path.join(home, name)
        if os.path.isdir(p):
            out.append(p)
    return out


def find_backups():
    """Shallow scan of candidate dirs for dogechain backup JSONs."""
    found = []
    for base in candidate_dirs():
        stack = [(base, 0)]
        while stack:
            path, depth = stack.pop()
            if depth >= 2:
                continue
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if depth + 1 < 2:
                                    stack.append((entry.path, depth + 1))
                                continue
                            if not entry.name.lower().endswith(
                                    (".json", ".aes", ".txt")):
                                continue
                            try:
                                with open(entry.path, "rb") as f:
                                    head = f.read(4096)
                            except OSError:
                                continue
                            if b'"payload"' not in head \
                                    or b'"salt"' not in head \
                                    or b'pbkdf2_iterations' not in head:
                                continue
                            found.append(entry.path)
                        except OSError:
                            continue
            except OSError:
                continue
    return sorted(set(found))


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
    On a non-terminal, prints as-is."""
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
    """Interactive selector in a box: up/down arrows, Enter to confirm."""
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
    """Native file-picker dialog (tkinter); falls back to typed input."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select the dogechain.info wallet backup (JSON)")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the backup file (or folder) path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

# hashcat 32500 ST vector, truncated to the seedless sample;
# password "hashcat", pt prefix '{"guid":"6b1b237d-...'
ST_PAYLOAD_B64 = ("EEmAkgiMlVrToRhu2suq91R5Frf+VQCvNzv9lj6OwRWIf/3IM31wq"
                  "hJM7gGQpinXH9kqHkuQ2DMZxspgA7QFAddsUWvZxGdNAkaeKy90EAsTL"
                  "IuDQnH3plfBQfmL6j5NPaH7Nr7kF1PdvM0pbUw6XHySBYkD/rPHNM6n5"
                  "8NRK4xfO4VVMykeX3+m2LaVyv5s269r/op38svRPT0YFGpRcanY6/U1B"
                  "eSrvG2IXii1BKXXAcVEN4GFmyEQRWKI0uZE+3M0atf7UEPD4K9tmEKos"
                  "qdsF4MFLiBtfI4eq0+926ijoezDmUPvHIiyQZ9CH2jZ")
ST_SALT_B64 = "6jOgqW/GxL9He1afQiINIg=="
ST_LINE = ("$dogechain$1*5000*EEmAkgiMlVrToRhu2suq91R5Frf+VQCvNzv9lj6OwRU="
           "*6jOgqW/GxL9He1afQiINIg==")


def self_test():
    import hashlib
    from Crypto.Cipher import AES

    payload = base64.b64decode(ST_PAYLOAD_B64)
    salt = base64.b64decode(ST_SALT_B64)
    assert len(payload) == 240 and len(salt) == 16

    # chain: PBKDF2-HMAC-SHA256(b64(sha256(pw)), salt, 5000, 32) -> CBC
    hkey = base64.b64encode(hashlib.sha256(b"hashcat").digest())
    key = hashlib.pbkdf2_hmac("sha256", hkey, salt, 5000, 32)
    pt = AES.new(key, AES.MODE_CBC, payload[:16]).decrypt(payload[16:32])
    assert pt[:9] == b'{"guid":"', pt
    assert all(c in b"0123456789abcdef" for c in pt[9:16]), pt

    # line assembly from a full backup object
    backup = {"payload": ST_PAYLOAD_B64, "salt": ST_SALT_B64,
              "pbkdf2_iterations": 5000}
    notes = []
    h = parse_backup(json.dumps(backup).encode(), notes, "backup")
    assert h == ST_LINE, h
    assert notes == []

    # AES-GCM -> refused with a note
    h2 = parse_backup(json.dumps({**backup, "cipher": "AES-GCM"}).encode(),
                      notes := [], "gcm")
    assert h2 is None and "AES-GCM" in notes[0]

    # RSA-wrapped (equal ';' blocks) -> refused with a note
    rsa = {**backup, "payload": "AAAA;AAAA;AAAA"}
    h3 = parse_backup(json.dumps(rsa).encode(), notes := [], "rsa")
    assert h3 is None and "RSA-wrapped" in notes[0]

    # end-to-end through scan_file
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                     encoding="utf-8") as f:
        json.dump(backup, f)
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert res["note"] is None and len(res["hashes"]) == 1, res
    assert res["hashes"][0]["hash"] == ST_LINE
    assert res["hashes"][0]["mode"] == MODE_DOGECHAIN

    # junk file -> note, no crash
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                     encoding="utf-8") as f:
        f.write('{"hello": 1}')
        tmp = f.name
    try:
        res = scan_file(tmp)
    finally:
        os.unlink(tmp)
    assert res["hashes"] == [] and res["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    if os.path.isfile(path):
        return [path]
    if os.path.isdir(path):
        return [path]
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $dogechain$1 hashes from dogechain.info "
                    "wallet backups. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific backup file or directory "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected backup without "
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
            print("error: no dogechain.info backup found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    elif args.all:
        targets = find_backups()
        if not targets:
            print("No dogechain.info backups detected on this machine.")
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
                print("error: no dogechain.info backup found at %s" % path,
                      file=sys.stderr)
                return 1
        else:
            targets = find_backups()
            if not targets:
                print("No dogechain.info backups detected on this machine.")
                print("The backup is a JSON file downloaded from the "
                      "dogechain.info website — choose Manual and point at it.")
                return 1
            options = [("All backups found", None)] + \
                      [(os.path.basename(t), None) for t in targets]
            choice = arrow_select("Select backup:", options, default=0)
            if choice != 0:
                targets = [targets[choice - 1]]

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for path in targets:
        with Spinner("Scanning %s" % path) as sp:
            scan_rows += sp.rows
            if os.path.isfile(path):
                result = scan_file(path)
            else:
                result = scan_dir(path)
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
              "location.")
        print("If you have a backup and extraction still fails, contact "
              "us — we will guide you through a manual extraction.")
        return 1

    lines = []
    box = ["Successfully extracted!", ""]
    seen = set()
    for path, where, h, mode in all_hashes:
        if h in seen:
            continue
        seen.add(h)
        box.append("[Directory] %s (%s)" % (path, where))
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
