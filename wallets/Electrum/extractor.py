#!/usr/bin/env python3
"""
Anviled Electrum extractor — $electrum$ hashes for local Electrum wallets.

Reads Electrum wallet files on the local machine and emits crackable hashes
compatible with hashcat (mode 16600 for standard wallets, our custom mode
90014 for fully-encrypted files) and John the Ripper (--format=electrum).
Covers every Electrum era:

- 1.x (pre-2.0, python-dict files) and upgraded "old" wallets -> $electrum$1
- 2.x bip32 keystores (xprv in master_private_keys / keystore / x1/..x15/)
  -> $electrum$2
- imported WIF keys (keystore.keypairs, 1.x accounts layout) -> $electrum$3
- 2.8+ fully-encrypted wallet files (BIE1) -> $electrum$6 (mode 90014,
  SEEDLESS: only the ephemeral pubkey + the first 32 ciphertext bytes,
  which never contain any part of the seed/keys — unlike stock modes
  21700/21800 which need (large parts of) the encrypted file itself)

Electrum's keystore secret encryption is the same in every version:
key = SHA256(SHA256(utf8(password))), AES-256-CBC + PKCS7, a random 16-byte
IV prepended to the ciphertext.

- Reads wallet files read-only; never modifies them
- Works fully offline, nothing is transmitted anywhere
- Only a 32-byte verification fragment (16-byte IV + one ciphertext block)
  is extracted for standard wallets — your seed and keys cannot be
  recovered from it; fully-encrypted files likewise yield only a 32-byte
  ciphertext prefix that provably contains no key material
- Interactive menu by default; no command-line knowledge needed
- No third-party dependencies, Python 3.8+

Usage:
    python extractor.py                 interactive menu (recommended)
    python extractor.py --all           extract from everything found
    python extractor.py --dir PATH      scan a wallet file or directory
    python extractor.py --self-test     verify the output format
"""

import argparse
import ast
import base64
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import threading

# Berkeley DB magic at offset 12 — a Bitcoin Core wallet.dat that was
# dropped into Electrum's wallets dir by mistake (never an Electrum file).
BDB_MAGICS = (b"\x62\x31\x05\x00", b"\x62\x15\x06\x00")

BIE1_MAGIC = b"BIE1"   # user-password whole-file encryption (2.8+)
BIE2_MAGIC = b"BIE2"   # xpub-derived encryption — NOT password-crackable

# Names inside an Electrum data dir that are never wallet files.
NON_WALLET_NAMES = {
    "config", "blockchain_headers", "daemon", "recent_servers",
    "cache", "forks", "certs", "blockchain_unspent",
}


# ---------------------------------------------------------------- discovery

def candidate_wallet_dirs():
    """Ordered list of existing wallets directories to scan."""
    dirs = []

    def add(d):
        w = os.path.join(d, "wallets")
        if os.path.isdir(w) and w not in dirs:
            dirs.append(w)

    env = os.environ.get("ELECTRUMDIR")
    if env and os.path.isdir(env):
        add(env)
        if os.path.basename(env.rstrip("/\\")) == "wallets":
            dirs.append(env)  # env pointed straight at the wallets dir

    home = os.path.expanduser("~")
    if platform.system() == "Windows":
        appdata = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
        add(os.path.join(appdata, "Electrum"))
        local = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
        add(os.path.join(local, "Electrum"))
    else:
        add(os.path.join(home, ".electrum"))
        add("/live/persistence/TailsData_unlocked/electrum")
    add(os.path.join(os.getcwd(), "electrum_data"))  # portable mode
    return dirs


def find_wallet_files():
    """All candidate wallet files: [{'path':..., 'dir':...}].

    Electrum's wallets dir is flat and extensionless; known non-wallet names
    and dotfiles are skipped. The legacy pre-1.9 `electrum.dat` (which lives
    in the data dir ROOT, not in wallets/) is included when it exists.
    """
    found = []
    for d in candidate_wallet_dirs():
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            p = os.path.join(d, name)
            if not os.path.isfile(p):
                continue
            if name.startswith(".") or name.lower() in NON_WALLET_NAMES:
                continue
            found.append({"path": p, "dir": d})
        # legacy pre-1.9 electrum.dat in the data dir root (parent of wallets/)
        legacy = os.path.join(os.path.dirname(d), "electrum.dat")
        if os.path.isfile(legacy):
            found.append({"path": legacy, "dir": os.path.dirname(d)})
    return found


# ------------------------------------------------------------- fingerprint

B64_WHOLE_RE = re.compile(rb"^[A-Za-z0-9+/\r\n]+={0,2}[ \t\r\n]*$")


def classify_bytes(raw):
    """Classify a wallet file's raw bytes.

    Returns one of:
    ('bie1', blob)    whole-file encryption, user password (2.8+)
    ('bie2', None)    whole-file encryption, xpub-derived (NOT crackable)
    ('bdb', None)     Bitcoin Core wallet.dat (Berkeley DB)
    ('text', text)    Electrum text wallet (JSON or python-dict repr)
    ('unknown', None)
    """
    if len(raw) >= 16 and raw[12:16] in BDB_MAGICS:
        return ("bdb", None)
    stripped = raw.strip()
    if raw.startswith(BIE1_MAGIC):
        return ("bie1", raw)
    if B64_WHOLE_RE.match(raw):
        try:
            blob = base64.b64decode(stripped, validate=True)
        except (ValueError, TypeError):
            blob = b""
        if blob.startswith(BIE1_MAGIC):
            return ("bie1", blob)
        if blob.startswith(BIE2_MAGIC):
            return ("bie2", None)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ("unknown", None)
    if text.lstrip().startswith(("{", "'{", '"{')):
        return ("text", text)
    return ("unknown", None)


def parse_wallet_text(text):
    """Parse an Electrum wallet body: JSON first, then python-dict repr
    (Electrum 1.x files). Returns the dict or None."""
    for loader in (json.loads, ast.literal_eval):
        try:
            obj = loader(text)
        except (ValueError, SyntaxError, MemoryError, TypeError):
            continue
        if isinstance(obj, dict):
            return obj
    return None


# ------------------------------------------------------------- extraction

def _b64_exact(value, length):
    """base64-decode a wallet field; return bytes only if exactly `length`
    bytes, else None. This is the plaintext defense: mnemonic phrases,
    plaintext xprv strings, and anything else never match."""
    if not isinstance(value, str):
        return None
    try:
        blob = base64.b64decode(value.strip(), validate=True)
    except (ValueError, TypeError):
        return None
    return blob if len(blob) == length else None


def _hex(b):
    return b.hex()  # lowercase hex — matches hashcat/JtR field encoding


def _hash_123(salt_type, blob):
    """Types 1-3: exactly 16 bytes IV + 16 bytes of ciphertext, per hashcat
    module_16600's fixed 32-hex-char fields."""
    if salt_type == 3:
        iv, data = blob[-32:-16], blob[-16:]   # last ct block (prev block is its CBC iv)
    else:
        iv, data = blob[:16], blob[16:32]      # first ct block
    return "$electrum$%d*%s*%s" % (salt_type, _hex(iv), _hex(data)), 16600


def extract_from_wallet(wallet):
    """-&gt; list of {'hash', 'mode', 'where'} — one entry per encrypted
    secret field found."""
    out = []

    def add(salt_type, blob, where):
        h, mode = _hash_123(salt_type, blob)
        out.append({"hash": h, "mode": mode, "where": where})

    # (a) 64-byte seed blobs — v1 files, 2.x-upgraded "old" wallets, old keystores
    blob = _b64_exact(wallet.get("seed"), 64)
    if blob:
        add(1, blob, "seed")
    ks = wallet.get("keystore")
    if isinstance(ks, dict) and ks.get("type") == "old":
        blob = _b64_exact(ks.get("seed"), 64)
        if blob:
            add(1, blob, "keystore")

    # (b) 128-byte xprv blobs — 2.0-2.6 master_private_keys, 2.7+ keystore,
    # multisig/2FA x1/..x15/
    mpk = wallet.get("master_private_keys")
    if isinstance(mpk, dict):
        for key in sorted(mpk):
            blob = _b64_exact(mpk[key], 128)
            if blob:
                add(2, blob, "master_private_keys[%s]" % key)
                break  # same password for all entries — one hash is enough
    # seed_version-11 keystores carry NO "type" field at all — gate on
    # the field's presence, not on the keystore type label
    if isinstance(ks, dict):
        blob = _b64_exact(ks.get("xprv"), 128)
        if blob:
            add(2, blob, "keystore")
    for i in range(1, 16):
        sub = wallet.get("x%d/" % i)
        if not isinstance(sub, dict):
            break
        blob = _b64_exact(sub.get("xprv"), 128)
        if blob:
            add(2, blob, "keystore x%d/" % i)

    # (c) 80-byte imported WIF blobs — 2.7+ keystore.keypairs, 1.x/2.0-2.6.4
    # accounts layout
    if isinstance(ks, dict) and ks.get("type") == "imported":
        kp = ks.get("keypairs")
        if isinstance(kp, dict):
            for pub in sorted(kp):
                blob = _b64_exact(kp[pub], 80)
                if blob:
                    add(3, blob, "keypairs")
                    break
    accounts = wallet.get("accounts")
    if isinstance(accounts, dict):
        imported = accounts.get("/x", {}).get("imported")
        if isinstance(imported, dict):
            for addr in sorted(imported):
                pair = imported[addr]
                if isinstance(pair, list) and len(pair) == 2:
                    blob = _b64_exact(pair[1], 80)
                    if blob:
                        add(3, blob, "imported")
                        break
    # hardware keystores have no password-bound secret — nothing matches by design
    return out


def extract_from_bie1(blob, stock=False):
    """Whole-file encryption (2.8+). -&gt; {'hash', 'mode', 'where'}.

    Default (stock=False): the SEEDLESS type-6 hash for our custom hashcat
    mode 90014: only the ephemeral pubkey and the FIRST 32 BYTES of the
    ciphertext leave the machine. Those 32 bytes decrypt+inflate to the JSON
    prefix of the wallet (`{\\n    "addr_histo...` / `{"seed_version": ...`)
    — the keystore/seed region sits deeper in the compressed stream and is
    never exposed (verified against every Electrum era's key layout; the
    first ~22 base64 chars of any secret field are its IV, which is public
    by design).

    stock=True: legacy stock-hashcat formats $electrum$4 (mode 21700, whole
    file) / $electrum$5 (mode 21800, first 1024 ct bytes) — these contain
    (large parts of) the encrypted wallet file itself, including the region
    with the doubly-encrypted seed/keys, so they are a fallback only."""
    pub, mac = blob[4:37], blob[-32:]
    if len(pub) != 33 or pub[0] not in (2, 3):
        raise ValueError("bad ephemeral pubkey")
    ct = blob[37:-32]
    if stock:
        if len(ct) >= 1024:
            return {"hash": "$electrum$5*%s*%s*%s"
                            % (_hex(pub), _hex(ct[:1024]), _hex(mac)),
                    "mode": 21800, "where": "encrypted file (stock, full)"}
        all_but_mac = blob[:-32]
        if len(all_but_mac) > 16384:
            raise ValueError("encrypted file too large for stock hashcat "
                             "format (needs type 5 path)")
        return {"hash": "$electrum$4*%s*%s*%s"
                        % (_hex(pub), _hex(all_but_mac), _hex(mac)),
                "mode": 21700, "where": "encrypted file (stock, full)"}
    if len(ct) < 32:
        raise ValueError("encrypted file too small — contact support")
    return {"hash": "$electrum$6*%s*%s" % (_hex(pub), _hex(ct[:32])),
            "mode": 90014, "where": "encrypted file"}


def scan_file(path, stock=False):
    """Read one wallet file read-only and classify/extract.

    stock=True -> legacy $electrum$4/$5 (contain wallet material — fallback).
    Returns {'hashes': [...], 'note': str|None}."""
    with open(path, "rb") as f:
        raw = f.read()
    kind, blob = classify_bytes(raw)
    if kind == "bdb":
        return {"hashes": [], "note": "%s: looks like a Bitcoin Core wallet.dat "
                "(Berkeley DB), not an Electrum wallet — use the Bitcoin-core "
                "extractor; skipping" % path}
    if kind == "bie2":
        return {"hashes": [], "note": "%s: encrypted to the wallet's public key "
                "(BIE2), not to a password — nothing to crack; skipping" % path}
    if kind == "unknown":
        return {"hashes": [], "note": "%s: unrecognized format — skipping" % path}
    if kind == "bie1":
        try:
            entry = extract_from_bie1(blob, stock=stock)
        except ValueError as e:
            return {"hashes": [], "note": "%s: %s" % (path, e)}
        return {"hashes": [entry], "note": None}
    # text wallet
    wallet = parse_wallet_text(blob)
    if wallet is None:
        return {"hashes": [], "note": "%s: unrecognized format — skipping" % path}
    if wallet.get("use_encryption") is False:
        return {"hashes": [], "note": "%s: wallet is not password-protected — "
                "nothing to extract; skipping" % path}
    return {"hashes": extract_from_wallet(wallet), "note": None}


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
    parent = os.path.basename(f["dir"].rstrip("/\\"))
    return '%s (%s)' % (label, parent)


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
            title="Select the Electrum wallet file")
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

# ----------------------------------------------------------- pure-python AES
# AES-256-CBC encrypt+decrypt, used ONLY by --self-test and --make-vector.
# stdlib has no AES and we ship zero third-party dependencies.
# Correctness is pinned by the FIPS-197 known-answer test in self_test().

_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)

_INV_SBOX = (
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
)

_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _aes_expand_key(key):
    """Rijndael key schedule for a 16/24/32-byte key (AES-128/192/256).
    Returns (nr+1) round keys of 16 bytes."""
    if len(key) not in (16, 24, 32):
        raise ValueError("key must be 16, 24 or 32 bytes")
    nk, nr = len(key) // 4, len(key) // 4 + 6
    w = [list(key[i * 4:(i + 1) * 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1][:]
        if i % nk == 0:
            # RotWord(t) = [t1,t2,t3,t0]; SubWord each; Rcon on first byte.
            t = [_SBOX[t[1]] ^ _RCON[i // nk - 1], _SBOX[t[2]],
                 _SBOX[t[3]], _SBOX[t[0]]]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[t[0]], _SBOX[t[1]], _SBOX[t[2]], _SBOX[t[3]]]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return [sum(w[i * 4:(i + 1) * 4], []) for i in range(nr + 1)]


def _xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF



def _aes_encrypt_block(round_keys, block):
    nr = len(round_keys) - 1
    s = [block[i] ^ round_keys[0][i] for i in range(16)]

    def sub_bytes():
        for i in range(16):
            s[i] = _SBOX[s[i]]

    def shift_rows():
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]

    def mix_columns():
        for c in range(4):
            i = c * 4
            a, b, cc, d = s[i], s[i + 1], s[i + 2], s[i + 3]
            s[i] = _xtime(a) ^ _xtime(b) ^ b ^ cc ^ d
            s[i + 1] = a ^ _xtime(b) ^ _xtime(cc) ^ cc ^ d
            s[i + 2] = a ^ b ^ _xtime(cc) ^ _xtime(d) ^ d
            s[i + 3] = _xtime(a) ^ a ^ b ^ cc ^ _xtime(d)

    for rnd in range(1, nr):
        sub_bytes()
        shift_rows()
        mix_columns()
        for i in range(16):
            s[i] ^= round_keys[rnd][i]
    sub_bytes()
    shift_rows()
    for i in range(16):
        s[i] ^= round_keys[nr][i]
    return bytes(s)


def _aes_decrypt_block(round_keys, block):
    nr = len(round_keys) - 1
    s = [block[i] ^ round_keys[nr][i] for i in range(16)]

    def inv_sub_bytes():
        for i in range(16):
            s[i] = _INV_SBOX[s[i]]

    def inv_shift_rows():
        s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]

    def inv_mix_columns():
        def mul(a, b):
            p = 0
            for _ in range(8):
                if b & 1:
                    p ^= a
                carry = a & 0x80
                a = (a << 1) & 0xFF
                if carry:
                    a ^= 0x1B
                b >>= 1
            return p
        for c in range(4):
            i = c * 4
            a, b, cc, d = s[i], s[i + 1], s[i + 2], s[i + 3]
            s[i] = mul(a, 14) ^ mul(b, 11) ^ mul(cc, 13) ^ mul(d, 9)
            s[i + 1] = mul(a, 9) ^ mul(b, 14) ^ mul(cc, 11) ^ mul(d, 13)
            s[i + 2] = mul(a, 13) ^ mul(b, 9) ^ mul(cc, 14) ^ mul(d, 11)
            s[i + 3] = mul(a, 11) ^ mul(b, 13) ^ mul(cc, 9) ^ mul(d, 14)

    for rnd in range(nr - 1, 0, -1):
        inv_shift_rows()
        inv_sub_bytes()
        for i in range(16):
            s[i] ^= round_keys[rnd][i]
        inv_mix_columns()
    inv_shift_rows()
    inv_sub_bytes()
    for i in range(16):
        s[i] ^= round_keys[0][i]
    return bytes(s)


def _pkcs7_pad(data):
    padlen = 16 - (len(data) % 16)
    return data + bytes([padlen]) * padlen


def _pkcs7_unpad(data):
    if not data or len(data) % 16:
        raise ValueError("invalid padding")
    padlen = data[-1]
    if padlen < 1 or padlen > 16 or data[-padlen:] != bytes([padlen]) * padlen:
        raise ValueError("invalid padding")
    return data[:-padlen]


def _sha256d(data):
    import hashlib
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def aes256_cbc_encrypt(key, iv, plaintext):
    """Electrum's keystore encryption: AES-256-CBC + PKCS7.
    Returns IV || ciphertext."""
    round_keys = _aes_expand_key(key)
    data = _pkcs7_pad(plaintext)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        block = bytes(x ^ y for x, y in zip(data[i:i + 16], prev))
        prev = _aes_encrypt_block(round_keys, block)
        out += prev
    return bytes(iv) + bytes(out)


def aes256_cbc_decrypt(key, blob):
    """Inverse of aes256_cbc_encrypt."""
    if len(blob) < 32 or len(blob) % 16:
        raise ValueError("bad blob length")
    iv, ct = blob[:16], blob[16:]
    round_keys = _aes_expand_key(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(ct), 16):
        block = ct[i:i + 16]
        out += bytes(x ^ y for x, y in zip(_aes_decrypt_block(round_keys, block), prev))
        prev = block
    return _pkcs7_unpad(bytes(out))


# ---------------------------------------------------------------- self-test

def self_test():
    import hashlib

    # --- AES-256 KAT (FIPS-197) ---
    key = bytes(range(32))
    block = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = _aes_encrypt_block(_aes_expand_key(key), block)
    assert ct.hex() == "8ea2b7ca516745bfeafc49904b496089", ct.hex()
    assert _aes_decrypt_block(_aes_expand_key(key), ct) == block

    # --- Electrum crypto round-trip ---
    pw = b"correct horse battery staple"
    aes_key = _sha256d(pw)
    iv = b"\xaa" * 16
    msg = b"xprv8sGKZvRwgN6b9fUzYq1J2K3L4M5N6P7Q8R9S0T1U2V3W4X5Y6Z7A8B9C0D1E2F3G4H5J6K7L8M9N0P1Q2R3S4T5U6V7W8X9Y0Z"
    blob = aes256_cbc_encrypt(aes_key, iv, msg)
    assert len(blob) % 16 == 0 and blob[:16] == iv
    assert aes256_cbc_decrypt(aes_key, blob) == msg

    # --- hashcat ST_HASH vector: decrypt with sha256d("hashcat"), first block
    # must be all-lowercase hex (Electrum 1.x seed plaintext) ---
    st_iv = bytes.fromhex("44358283104603165383613672586868")
    st_ct = bytes.fromhex("c43a6632d9f59364f74c395a03d8c2ea")
    st_key = _sha256d(b"hashcat")
    rk = _aes_expand_key(st_key)
    pt = bytes(x ^ y for x, y in zip(_aes_decrypt_block(rk, st_ct), st_iv))
    assert all(0x30 <= c <= 0x39 or 0x61 <= c <= 0x66 for c in pt), pt.hex()

    # --- _b64_exact ---
    enc = base64.b64encode
    assert _b64_exact(enc(b"\x11" * 64).decode(), 64) == b"\x11" * 64
    assert _b64_exact(enc(b"\x11" * 63).decode(), 64) is None
    assert _b64_exact("tattoo bachelor mixture talent", 64) is None  # plaintext defense
    assert _b64_exact(123, 64) is None

    # --- fingerprinting ---
    assert classify_bytes(b"\x00" * 12 + BDB_MAGICS[0] + b"\x00" * 100)[0] == "bdb"
    bie1_blob = BIE1_MAGIC + b"\x02" + b"\x11" * 32 + b"\xcc" * 2000 + b"\xdd" * 32
    assert classify_bytes(enc(bie1_blob))[0] == "bie1"
    assert classify_bytes(enc(BIE2_MAGIC + b"xxxx"))[0] == "bie2"
    assert classify_bytes(b'{"seed_version": 11}')[0] == "text"
    assert classify_bytes(b"{'seed': 'abc', 'seed_version': 4}")[0] == "text"
    assert classify_bytes(b"\xff\xfe\x00\x01 binary")[0] == "unknown"

    # --- wallet parsing (JSON + python-dict) ---
    assert parse_wallet_text('{"a": 1}') == {"a": 1}
    assert parse_wallet_text("{'seed': 'abc', 'seed_version': 4}") == \
        {"seed": "abc", "seed_version": 4}
    assert parse_wallet_text("not a wallet") is None

    # --- types 1/2/3 via every location ---
    pw2 = b"testpw1234"
    key2 = _sha256d(pw2)

    def enc_blob(pt):
        return aes256_cbc_encrypt(key2, b"\xbb" * 16, pt)

    seed_pt = b"9f86d081884c7d659a2feaa0c55ad015"  # 32 lowercase-hex chars
    seed_blob64 = enc_blob(seed_pt)
    assert len(seed_blob64) == 64

    xprv_pt = b"xprv" + b"A" * 107  # 111 chars -> padded to 112
    xprv_blob128 = enc_blob(xprv_pt)
    assert len(xprv_blob128) == 128

    wif_pt = b"L1aW4aTH3fT30mVjENCRYPTEDkEYxYz"  # 51 chars -> padded to 64
    wif_pt = wif_pt.ljust(52, b"z")
    wif_blob80 = enc_blob(wif_pt)
    assert len(wif_blob80) == 80

    def expect(salt_type, blob):
        h, mode = _hash_123(salt_type, blob)
        return h

    # type 1: top-level seed, keystore old
    w1 = {"seed": enc(seed_blob64).decode(), "seed_version": 4,
          "use_encryption": True}
    h1 = extract_from_wallet(w1)
    assert len(h1) == 1 and h1[0]["hash"] == expect(1, seed_blob64)
    assert h1[0]["mode"] == 16600

    w1b = {"keystore": {"type": "old", "seed": enc(seed_blob64).decode()},
           "use_encryption": True}
    assert extract_from_wallet(w1b)[0]["hash"] == expect(1, seed_blob64)

    # type 2: master_private_keys, keystore bip32, multisig x1/ x2/
    w2a = {"master_private_keys": {"m/0'/": enc(xprv_blob128).decode()},
           "use_encryption": True}
    assert extract_from_wallet(w2a)[0]["hash"] == expect(2, xprv_blob128)

    w2b = {"keystore": {"type": "bip32", "xprv": enc(xprv_blob128).decode()},
           "use_encryption": True}
    assert extract_from_wallet(w2b)[0]["hash"] == expect(2, xprv_blob128)

    # seed_version 11: keystore WITHOUT any "type" field (live bug —
    # the xprv check was gated on type=="bip32" and missed these)
    w2sv11 = {"keystore": {"xprv": enc(xprv_blob128).decode()},
              "seed_version": 11, "use_encryption": True}
    assert extract_from_wallet(w2sv11)[0]["hash"] == expect(2, xprv_blob128)
    w2sv11b = {"x1/": {"xprv": enc(xprv_blob128).decode()},
               "seed_version": 11, "use_encryption": True}
    assert extract_from_wallet(w2sv11b)[0]["hash"] == expect(2, xprv_blob128)

    w2c = {"x1/": {"type": "bip32", "xprv": enc(xprv_blob128).decode()},
           "x2/": {"type": "bip32", "xprv": enc(xprv_blob128).decode()},
           "use_encryption": True}
    hs = extract_from_wallet(w2c)
    assert len(hs) == 2 and {h["where"] for h in hs} == {"keystore x1/", "keystore x2/"}

    # type 3: keystore imported keypairs, accounts /x imported layout
    w3a = {"keystore": {"type": "imported",
                        "keypairs": {"02ab": enc(wif_blob80).decode()}},
           "use_encryption": True}
    assert extract_from_wallet(w3a)[0]["hash"] == expect(3, wif_blob80)

    w3b = {"accounts": {"/x": {"imported":
                        {"1Abc": ["02ab" + "00" * 31,
                                  enc(wif_blob80).decode()]}}},
           "wallet_type": "imported", "use_encryption": True}
    assert extract_from_wallet(w3b)[0]["hash"] == expect(3, wif_blob80)

    # plaintext rejection: unencrypted wallet yields ZERO hashes, no crash
    w_plain = {"seed": "tattoo bachelor mixture talent direct oxide",
               "master_private_keys": {"x/": "xprv9sGKZvRwgN6b9fUz"},
               "use_encryption": False}
    assert extract_from_wallet(w_plain) == []
    w_plain2 = dict(w_plain, use_encryption=True)
    assert extract_from_wallet(w_plain2) == []

    # --- type 6 (BIE1, seedless prefix for mode 90014) ---
    pub_ok = b"\x02" + b"\x11" * 32
    blob6 = BIE1_MAGIC + pub_ok + b"\xcc" * 2000 + b"\xdd" * 32
    e6 = extract_from_bie1(blob6)
    assert e6["mode"] == 90014
    parts = e6["hash"].split("*")
    assert parts[0] == "$electrum$6"
    assert len(parts[1]) == 66 and len(parts[2]) == 64
    assert parts[2] == "cc" * 32  # exactly the first 32 ct bytes

    # small files (ct >= 32) take the same path; identical prefix -> same hash
    e6s = extract_from_bie1(BIE1_MAGIC + pub_ok + b"\xcc" * 64 + b"\xdd" * 32)
    assert e6s["mode"] == 90014
    assert e6s["hash"] == e6["hash"]  # same pub + same first 32 ct bytes

    # ct < 32 must be refused
    try:
        extract_from_bie1(BIE1_MAGIC + pub_ok + b"\xcc" * 16 + b"\xdd" * 32)
        assert False, "tiny ct must be rejected"
    except ValueError:
        pass

    try:
        extract_from_bie1(BIE1_MAGIC + b"\x04" + b"\x11" * 32 + b"\xcc" * 64 + b"\xdd" * 32)
        assert False, "bad pubkey must be rejected"
    except ValueError:
        pass

    # --- stock fallback: type 4/5 (legacy hashcat 21700/21800) ---
    e5 = extract_from_bie1(blob6, stock=True)  # ct 2000 >= 1024 -> type 5
    assert e5["mode"] == 21800
    parts5 = e5["hash"].split("*")
    assert parts5[0] == "$electrum$5"
    assert len(parts5[1]) == 66 and len(parts5[2]) == 2048 and len(parts5[3]) == 64

    blob4 = BIE1_MAGIC + pub_ok + b"\xcc" * 200 + b"\xdd" * 32
    e4 = extract_from_bie1(blob4, stock=True)  # ct 200 < 1024 -> type 4
    assert e4["mode"] == 21700
    parts4 = e4["hash"].split("*")
    assert parts4[0] == "$electrum$4"
    assert len(parts4[1]) == 66 and len(parts4[2]) == (4 + 33 + 200) * 2 \
        and len(parts4[3]) == 64

    # --- grammar conformance ---
    assert re.fullmatch(r"\$electrum\$[123]\*[0-9a-f]{32}\*[0-9a-f]{32}",
                        expect(1, seed_blob64))
    assert re.fullmatch(r"\$electrum\$[123]\*[0-9a-f]{32}\*[0-9a-f]{32}",
                        expect(2, xprv_blob128))
    assert re.fullmatch(r"\$electrum\$[123]\*[0-9a-f]{32}\*[0-9a-f]{32}",
                        expect(3, wif_blob80))

    # --- end-to-end scan_file on synthetic files ---
    with tempfile.TemporaryDirectory() as t:
        f1 = os.path.join(t, "w_v1")
        with open(f1, "w") as f:
            f.write(str({"seed": enc(seed_blob64).decode(),
                         "seed_version": 4, "use_encryption": True}))
        r1 = scan_file(f1)
        assert r1["note"] is None and len(r1["hashes"]) == 1
        assert r1["hashes"][0]["hash"] == expect(1, seed_blob64)

        f2 = os.path.join(t, "w_enc_false")
        with open(f2, "w") as f:
            f.write(json.dumps({"seed": "tattoo bachelor mixture talent",
                                "use_encryption": False}))
        assert scan_file(f2)["hashes"] == []
        assert "not password-protected" in scan_file(f2)["note"]

        f3 = os.path.join(t, "w_bdb")
        with open(f3, "wb") as f:
            f.write(b"\x00" * 12 + BDB_MAGICS[0] + b"\x00" * 100)
        assert "Bitcoin Core" in scan_file(f3)["note"]

        f4 = os.path.join(t, "w_unknown")
        with open(f4, "wb") as f:
            f.write(b"\xff\xfe\x00\x01 binary")
        assert "unrecognized format" in scan_file(f4)["note"]

    print("self-test OK")


# ---------------------------------------------------------------- main

def _targets_from_path(path):
    """Turn a --dir argument (file or directory) into a list of wallet files."""
    if os.path.isfile(path):
        return [{"path": path, "dir": os.path.dirname(path)}]
    if os.path.isdir(path):
        entries = []
        sub = os.path.join(path, "wallets")
        scan_dir = sub if (os.path.isdir(sub) and not any(
            os.path.isfile(os.path.join(path, n)) and
            not n.startswith(".") and n.lower() not in NON_WALLET_NAMES
            for n in os.listdir(path))) else path
        try:
            names = sorted(os.listdir(scan_dir))
        except OSError:
            names = []
        for name in names:
            p = os.path.join(scan_dir, name)
            if not os.path.isfile(p):
                continue
            if name.startswith(".") or name.lower() in NON_WALLET_NAMES:
                continue
            entries.append({"path": p, "dir": scan_dir})
        legacy = os.path.join(path, "electrum.dat")
        if os.path.isfile(legacy):
            entries.append({"path": legacy, "dir": path})
        return entries
    return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Extract $electrum$ hashes from local Electrum wallets. "
                    "Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a wallet file or a directory of wallet "
                             "files instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="extract from every detected wallet without "
                             "prompting")
    parser.add_argument("--output", metavar="FILE", default=None,
                        help="where to save the result (default: "
                             "electrum-hash.txt next to the script)")
    parser.add_argument("--stock", action="store_true",
                        help="for fully-encrypted files (BIE1) emit the "
                             "LEGACY stock-hashcat formats $electrum$4/$5 "
                             "(modes 21700/21800) instead of the seedless "
                             "$electrum$6 (mode 90014). WARNING: the legacy "
                             "hashes contain (large parts of) the encrypted "
                             "wallet file itself — share them only if you "
                             "understand and accept that")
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
            print("No wallet files found in %s." % args.dir)
            return 1
    elif args.all:
        targets = find_wallet_files()
        if not targets:
            print("No Electrum wallets detected on this machine.")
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
                print("No wallet files found in %s." % path)
                return 1
        else:
            targets = find_wallet_files()
            if not targets:
                print("No Electrum wallets detected on this machine.")
                print("If Electrum is installed portable or in an unusual "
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
            result = scan_file(t["path"], stock=args.stock)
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
        os.path.dirname(os.path.abspath(__file__)), "electrum-hash.txt")
    try:
        with open(output, "w") as f:
            f.write("\n".join(lines) + "\n")
    except OSError:
        # script directory is not writable — fall back to the cwd
        output = os.path.abspath("electrum-hash.txt")
        with open(output, "w") as f:
            f.write("\n".join(lines) + "\n")
    box.append("Saved to %s" % output)
    print()
    print_box(box)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nAborted.")
        sys.exit(1)
