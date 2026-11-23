#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Trust Wallet encrypted cloud backup extractor — emits $ethmn$ hashes.

Trust Wallet mobile (iOS/Android) "Encrypted Cloud Backup" produces a
wallet-core StoredKey JSON: a Web3 Secret Storage v3 envelope whose
payload is the BIP39 mnemonic text. The file lives in the Google Drive
app-data folder (Android) or iCloud (iOS) and is downloaded by hand —
there is no fixed install path on a desktop machine.

The scheme:

    derivedkey = scrypt(password, salt, n, r, p, dklen=32)
    ciphertext = AES-128-CTR(key=derivedkey[0:16], iv).encrypt(mnemonic)

scrypt parameters are ALWAYS read from the file — wallet-core presets
seen in the wild: minimal 4096/8/6, default 16384/8/4, standard
262144/8/1. The empty-salt legacy era is supported.

Hash grammar (lowercase hex, '*'-separated), mode 90023:

    $ethmn$<n>*<r>*<p>*<salt hex>*<iv hex>*<first 32 ciphertext bytes hex>

The hash is seedless: AES-128-CTR is a stream cipher, so the first 32
ciphertext bytes decrypt independently, and the kernel verifies the
BIP39 mnemonic shape (lowercase words, single spaces) — no MAC and no
seed material beyond a harmless sample, the same class as hashcat
mode 37240.

Variants detected and reported, not extracted: kdf "pbkdf2" (the
Ethereum presale/PBKDF2 flow — out of scope), an "encodedCrypto"
second payload (unsupported StoredKey variant), and exact-32-byte
ciphertexts (a raw private key, not a mnemonic backup).
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import threading

MODE = 90023  # $ethmn$: seedless truncated mnemonic keystore
OUTPUT_NAME = "trust-wallet-backup-hash.txt"

MAX_FILE_SIZE = 1 << 20  # a StoredKey is a few KB; cap discovery reads at 1 MB


# --------------------------------------------------------------- extraction

def parse_stored_key(obj):
    """-> {'n','r','p','salt','ct','mac','mode','name'} or ValueError.

    'salt'/'ct'/'mac' are lowercase hex strings; 'salt' may be empty
    (legacy era). Every check mirrors what the hashcat module expects.
    """
    if not isinstance(obj, dict):
        raise ValueError("not a JSON object")

    if obj.get("version") != 3:
        raise ValueError("unsupported version %r (expected 3)"
                         % (obj.get("version"),))

    if obj.get("encodedCrypto"):
        raise ValueError('contains an "encodedCrypto" payload — this '
                         "StoredKey variant is not supported")

    if obj.get("type") != "mnemonic":
        raise ValueError('StoredKey type is %r, not "mnemonic" — not an '
                         "encrypted cloud backup" % (obj.get("type"),))

    crypto = obj.get("crypto")
    if not isinstance(crypto, dict):
        crypto = obj.get("Crypto")  # MEW-compatible uppercase variant
    if not isinstance(crypto, dict):
        raise ValueError("no crypto section")

    kdf = crypto.get("kdf")
    if kdf == "pbkdf2":
        raise ValueError('kdf is "pbkdf2" — this file belongs to the '
                         "Ethereum presale/PBKDF2 flow, which is out of "
                         "scope for this extractor")
    if kdf != "scrypt":
        raise ValueError("unsupported kdf %r (expected scrypt)" % (kdf,))

    if crypto.get("cipher") != "aes-128-ctr":
        raise ValueError("unsupported cipher %r (expected aes-128-ctr)"
                         % (crypto.get("cipher"),))

    kdfparams = crypto.get("kdfparams")
    if not isinstance(kdfparams, dict):
        raise ValueError("no kdfparams section")
    n, r, p = (kdfparams.get(k) for k in ("n", "r", "p"))
    if not all(isinstance(v, int) and not isinstance(v, bool) and v > 0
               for v in (n, r, p)):
        raise ValueError("bad scrypt parameters (n/r/p must be positive "
                         "integers)")
    if kdfparams.get("dklen") != 32:
        raise ValueError("unsupported dklen %r (expected 32)"
                         % (kdfparams.get("dklen"),))
    if n % 1024 != 0:
        raise ValueError("unsupported scrypt n=%d (must be a multiple "
                         "of 1024)" % n)

    salt = kdfparams.get("salt") or ""  # missing/empty: legacy era
    if not (isinstance(salt, str)
            and re.fullmatch(r"([0-9a-fA-F]{2}){0,32}", salt)):
        raise ValueError("bad salt (expected 0-32 bytes of hex)")
    salt = salt.lower()

    ct = crypto.get("ciphertext") or ""
    if not (isinstance(ct, str) and re.fullmatch(r"[0-9a-fA-F]+", ct)
            and len(ct) % 2 == 0 and 64 < len(ct) <= 512):
        raise ValueError("bad ciphertext (expected 33-256 bytes of hex; "
                         "a 32-byte ciphertext is a raw private key, not a "
                         "mnemonic backup)")
    ct = ct.lower()

    cipherparams = crypto.get("cipherparams")
    if not isinstance(cipherparams, dict):
        raise ValueError("no cipherparams section")
    iv = cipherparams.get("iv") or ""
    if not (isinstance(iv, str) and re.fullmatch(r"[0-9a-fA-F]{32}", iv)):
        raise ValueError("bad iv (expected 32 hex characters)")
    iv = iv.lower()

    name = obj.get("name")
    if not isinstance(name, str) or not name.strip():
        name = None

    return {"n": n, "r": r, "p": p, "salt": salt, "ct": ct, "iv": iv,
            "name": name}


def format_hash(w):
    """$ethmn$<n>*<r>*<p>*<salt>*<iv>*<first 32 ct bytes> — seedless."""
    return "$ethmn$%d*%d*%d*%s*%s*%s" % (
        w["n"], w["r"], w["p"], w["salt"], w["iv"], w["ct"][:64])


def scan_file(path):
    """-> {'hashes': [...], 'note': str|None} for one backup file."""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_FILE_SIZE)
    except OSError as e:
        return {"hashes": [], "note": "%s: cannot read (%s)" % (path, e)}

    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {"hashes": [], "note": "%s: not a JSON file" % path}

    try:
        w = parse_stored_key(obj)
    except ValueError as e:
        return {"hashes": [], "note": "%s: %s" % (path, e)}

    label = w["name"] or os.path.basename(path)
    return {"hashes": [{"hash": format_hash(w), "mode": MODE,
                        "where": "Trust Wallet cloud backup (%s)" % label}],
            "note": None}


def looks_like_stored_key(path):
    """Loose check for --dir scans: JSON object with a crypto section,
    so unsupported variants are listed and get an explanatory note."""
    try:
        if os.path.getsize(path) > MAX_FILE_SIZE:
            return False
        with open(path, "rb") as f:
            obj = json.loads(f.read().decode("utf-8"))
        return isinstance(obj, dict) and isinstance(
            obj.get("crypto") or obj.get("Crypto"), dict)
    except Exception:
        return False



# ---------------------------------------------------------------- interaction

GRAY = "\x1b[90m"
CYAN = "\x1b[36m"
RESET = "\x1b[0m"

_VT = None


def _enable_console_features():
    """Enable ANSI colors and UTF-8 output on the Windows console.
    Returns True when escape sequences are safe to use."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleOutputCP(65001)  # UTF-8
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def _vt_ok():
    """Compute once: may we emit cursor-control/color escapes?"""
    global _VT
    if _VT is None:
        _VT = _enable_console_features()
    return _VT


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
        if sys.stdout.isatty() and _vt_ok():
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
    Accepts either a .json backup file or a folder."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Select the Trust Wallet backup file (*.json)")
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


def manual_pick_folder():
    """Native folder-picker dialog (tkinter); falls back to typed input."""
    path = None
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askdirectory(
            title="Select the folder with Trust Wallet backups")
        root.destroy()
    except Exception:
        path = None
    if not path:
        try:
            raw = input("Enter the folder path: ").strip().strip('"')
        except EOFError:
            raw = ""
        path = raw or None
    return path


# ---------------------------------------------------------------- self-test

TEST_PASSWORD = "Test1234!"
TEST_MNEMONIC = "abandon " * 11 + "about"  # the classic 12-word BIP39 phrase
TEST_N, TEST_R, TEST_P = 16384, 8, 4       # wallet-core "default" preset


# ---------------------------------------------------------------- pure AES
# compact pure-python AES-128 (for --self-test only; extraction is stdlib)

def _gf_mul8(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return p


def _build_sbox():
    sbox = []
    for b in range(256):
        inv = 0
        if b:
            a, n, inv = b, 254, 1  # inv = b**254 in GF(2^8)
            while n:
                if n & 1:
                    inv = _gf_mul8(inv, a)
                a = _gf_mul8(a, a)
                n >>= 1
        s = inv
        for i in range(1, 5):
            s ^= ((inv << i) | (inv >> (8 - i))) & 0xFF
        sbox.append(s ^ 0x63)
    return tuple(sbox)


_AES_SBOX = _build_sbox()
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)


def _aes128_key_expand(key):
    """AES-128 key schedule -> 11 round keys (column-major bytes)."""
    assert len(key) == 16
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_AES_SBOX[b] for b in temp]
            temp[0] ^= _AES_RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [bytes(w[4 * r] + w[4 * r + 1] + w[4 * r + 2] + w[4 * r + 3])
            for r in range(11)]


def _mix_column(col):
    a, b, c, d = col
    xa, xb, xc, xd = (_gf_mul8(2, a), _gf_mul8(2, b),
                      _gf_mul8(2, c), _gf_mul8(2, d))
    return [xa ^ (xb ^ b) ^ c ^ d,
            a ^ xb ^ (xc ^ c) ^ d,
            a ^ b ^ xc ^ (xd ^ d),
            (xa ^ a) ^ b ^ c ^ xd]


def _aes_encrypt_block(round_keys, block):
    rounds = len(round_keys) - 1
    state = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, rounds + 1):
        state = [_AES_SBOX[b] for b in state]
        # ShiftRows (state index i = row i%4, column i//4)
        state = [state[r + 4 * ((c + r) % 4)]
                 for c in range(4) for r in range(4)]
        if rnd < rounds:
            mixed = []
            for c in range(4):
                mixed += _mix_column(state[4 * c:4 * c + 4])
            state = mixed
        state = [state[i] ^ round_keys[rnd][i] for i in range(16)]
    return bytes(state)


def _aes128_ctr_crypt(key, iv, data):
    """AES-128-CTR with a big-endian 128-bit counter starting at iv."""
    rk = _aes128_key_expand(key)
    out = bytearray()
    counter = int.from_bytes(iv, "big")
    for off in range(0, len(data), 16):
        ks = _aes_encrypt_block(rk, counter.to_bytes(16, "big"))
        chunk = data[off:off + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
        counter = (counter + 1) & ((1 << 128) - 1)
    return bytes(out)


def _synth_backup(password, salt, n=TEST_N, r=TEST_R, p=TEST_P):
    """A complete in-memory StoredKey doc + the values needed to verify it."""
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                        n=n, r=r, p=p, dklen=32, maxmem=1 << 30)
    iv = os.urandom(16)
    ct = _aes128_ctr_crypt(dk[:16], iv, TEST_MNEMONIC.encode("utf-8"))
    mac = "00" * 32  # not needed by the 90023 prefix witness

    doc = {
        "version": 3,
        "type": "mnemonic",
        "id": "4d2b7a2e-0000-4000-8000-000000000000",
        "name": "Self-Test Wallet",
        "crypto": {
            "cipher": "aes-128-ctr",
            "cipherparams": {"iv": iv.hex()},
            "ciphertext": ct.hex(),
            "kdf": "scrypt",
            "kdfparams": {"dklen": 32, "n": n, "r": r, "p": p,
                          "salt": salt.hex()},
            "mac": mac,
        },
        "activeAccounts": [],
    }
    return doc, dk, iv, ct, mac


def _scan_doc(doc):
    """Write a StoredKey doc to a temp file and run the real scan_file."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                     encoding="utf-8") as f:
        json.dump(doc, f)
        tmp = f.name
    try:
        return scan_file(tmp)
    finally:
        os.unlink(tmp)


def self_test():
    # everything below is stdlib + the pure-python AES-128 above —
    # no third-party packages needed

    def _ctr_dec(key, iv_hex, ct_hex):
        return _aes128_ctr_crypt(key, bytes.fromhex(iv_hex),
                                 bytes.fromhex(ct_hex))

    # FIPS-197 AES-128 known-answer: the pure-python AES must be exact
    assert _aes_encrypt_block(
        _aes128_key_expand(bytes(range(16))),
        bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == \
        "69c4e0d86a7b0430d8cdb78070b4c55a"

    def _mnemonic_shape(pt):
        return (all(c == 0x20 or 0x61 <= c <= 0x7a for c in pt)
                and pt[0] != 0x20 and b" " in pt and b"  " not in pt)

    if True:
        # --- end-to-end: synthesize a current-era backup and extract it
        doc, dk, iv, ct, mac = _synth_backup(TEST_PASSWORD, os.urandom(32))
        res = _scan_doc(doc)
        assert res["note"] is None and len(res["hashes"]) == 1, res
        h = res["hashes"][0]["hash"]
        assert res["hashes"][0]["mode"] == MODE, res
        assert re.fullmatch(
            r"\$ethmn\$16384\*8\*4\*[0-9a-f]{64}\*[0-9a-f]{32}\*"
            r"[0-9a-f]{64}", h), h
        f = h.split("*")
        assert f[3] == doc["crypto"]["kdfparams"]["salt"], h
        assert f[4] == iv.hex(), h
        # the hash must carry only the FIRST 32 ct bytes — truncated, seedless
        assert f[5] == ct[:32].hex(), h
        # the prefix witness must verify: scrypt -> AES-128-CTR -> mnemonic text
        dec32 = _ctr_dec(dk[:16], f[4], f[5])
        assert dec32 == TEST_MNEMONIC.encode("utf-8")[:32], dec32
        assert _mnemonic_shape(dec32), dec32
        # a wrong password must NOT produce mnemonic-shaped plaintext
        bad = hashlib.scrypt("WrongPass1!".encode("utf-8"),
                             salt=bytes.fromhex(f[3]),
                             n=TEST_N, r=TEST_R, p=TEST_P, dklen=32,
                             maxmem=1 << 30)
        assert not _mnemonic_shape(_ctr_dec(bad[:16], f[4], f[5]))
        print("sample [Mode %d]: %s" % (MODE, h))

        # --- legacy era: empty salt
        doc2, dk2, iv2, ct2, mac2 = _synth_backup(TEST_PASSWORD, b"")
        assert doc2["crypto"]["kdfparams"]["salt"] == ""
        res = _scan_doc(doc2)
        assert res["note"] is None and len(res["hashes"]) == 1, res
        h2 = res["hashes"][0]["hash"]
        assert res["hashes"][0]["mode"] == MODE, res
        assert re.fullmatch(
            r"\$ethmn\$16384\*8\*4\*\*[0-9a-f]{32}\*[0-9a-f]{64}", h2), h2
        print("sample [Mode %d]: %s" % (MODE, h2))

        # --- uppercase "Crypto" key variant (MEW compat) must parse
        doc3 = dict(doc)
        doc3["Crypto"] = doc3.pop("crypto")
        res = _scan_doc(doc3)
        assert res["note"] is None and len(res["hashes"]) == 1, res

        # --- rejection paths
        # pbkdf2 kdf -> the presale/PBKDF2 flow, out of scope
        bad = json.loads(json.dumps(doc))
        bad["crypto"]["kdf"] = "pbkdf2"
        res = _scan_doc(bad)
        assert res["hashes"] == [] and "presale" in res["note"], res

        # wrong version
        bad = json.loads(json.dumps(doc))
        bad["version"] = 1
        res = _scan_doc(bad)
        assert res["hashes"] == [] and "version" in res["note"], res

        # truncated ciphertext (odd hex length) must be rejected
        bad = json.loads(json.dumps(doc))
        bad["crypto"]["ciphertext"] = doc["crypto"]["ciphertext"][:33]
        res = _scan_doc(bad)
        assert res["hashes"] == [] and "ciphertext" in res["note"], res

        # a 32-byte ciphertext is a raw private key, not a mnemonic backup
        bad = json.loads(json.dumps(doc))
        bad["crypto"]["ciphertext"] = "ab" * 32
        res = _scan_doc(bad)
        assert res["hashes"] == [] and "ciphertext" in res["note"], res

        # oversized ciphertext (> 512 hex)
        bad = json.loads(json.dumps(doc))
        bad["crypto"]["ciphertext"] = "ab" * 300
        res = _scan_doc(bad)
        assert res["hashes"] == [] and "ciphertext" in res["note"], res

        # encodedCrypto second payload -> detected, reported unsupported
        bad = json.loads(json.dumps(doc))
        bad["encodedCrypto"] = {"ciphertext": "00", "mac": "0" * 64}
        res = _scan_doc(bad)
        assert res["hashes"] == [] and "encodedCrypto" in res["note"], res

        # non-mnemonic StoredKey type
        bad = json.loads(json.dumps(doc))
        bad["type"] = "private-key"
        res = _scan_doc(bad)
        assert res["hashes"] == [] and "mnemonic" in res["note"], res

    # garbage file -> note, no crash (crypto-independent)
    with tempfile.NamedTemporaryFile("wb", suffix=".json",
                                     delete=False) as f:
        f.write(b"\xde\xad\xbe\xef" * 32)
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
                          and e.name.lower().endswith(".json")
                          and e.path not in seen):
                        if looks_like_stored_key(e.path):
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
        description="Extract $ethereum$s hashes from Trust Wallet "
                    "encrypted cloud backups. Offline, read-only.")
    parser.add_argument("--dir", metavar="PATH",
                        help="scan a specific backup file or directory "
                             "instead of the interactive menu")
    parser.add_argument("--all", action="store_true",
                        help="pick a folder and extract from every backup "
                             "in it")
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
            print("error: no Trust Wallet backup found at %s" % args.dir,
                  file=sys.stderr)
            return 1
    else:
        # manual-only: on launch the picker asks for the backup .json
        # (or, with --all, for a folder to scan)

        if args.all:
            path = manual_pick_folder()
            if not path:
                print("No folder selected.")
                return 1
        else:
            path = manual_pick_path()
            if not path:
                print("No file selected.")
                return 1

        targets = _targets_from_path(path)
        if targets is None:
            print("error: no Trust Wallet backup found at %s" % path,
                  file=sys.stderr)
            return 1

    all_hashes = []
    notes = []
    print()
    scan_rows = 1
    for path in targets:
        with Spinner("Scanning %s" % path) as sp:
            scan_rows += sp.rows
            result = scan_file(path)
        for e in result["hashes"]:
            all_hashes.append((path, e["where"], e["hash"], e["mode"]))
        if result["note"]:
            notes.append(result["note"])

    if sys.stdout.isatty() and _vt_ok():
        sys.stdout.write("\x1b[%dA" % scan_rows + "\x1b[J")
    for n in notes:
        print("note: %s" % n, file=sys.stderr)

    if not all_hashes:
        print("\nNo crackable hash could be extracted from the scanned "
              "backup files.")
        print("If the backup is password-protected and extraction still "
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
