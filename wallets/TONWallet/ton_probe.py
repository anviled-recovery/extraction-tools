#!/usr/bin/env python3
# MyTonWallet storage probe — SHAPES ONLY (key names, sizes, no values).
# Put next to extractor.py and run: python ton_probe.py
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "tonx", os.path.join(HERE, "extractor.py"))
tonx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tonx)

IDS = ["fldfpgipfncgndfolcbkdeeknbbbnhcc",
       "nphplpgoakhhjchkkhmiggakijnkhfnd"]
local = os.environ.get("LOCALAPPDATA", "")
ud = os.path.join(local, "Google", "Chrome", "User Data")

for profile in sorted(os.listdir(ud)) if os.path.isdir(ud) else []:
    les_root = os.path.join(ud, profile, "Local Extension Settings")
    for ext_id in IDS:
        les = os.path.join(les_root, ext_id)
        if not os.path.isdir(les):
            continue
        print("== LES %s [%s]" % (ext_id, profile))
        print("   files:", sorted(os.listdir(les))[:10])
        with tempfile.TemporaryDirectory() as tmp:
            fails = tonx.copy_to_temp(les, tmp)
            if fails:
                print("   COPY FAILED (locked?):", fails)
            for key, value in tonx.leveldb_payloads(tmp):
                name = key.split(b"\x00\x01")[-1] if isinstance(
                    key, bytes) else key
                print("   key=%r value_len=%d" % (
                    name, len(value) if hasattr(value, "__len__") else -1))
    idb_root = os.path.join(ud, profile, "IndexedDB")
    for ext_id in IDS:
        idb = os.path.join(
            idb_root, "chrome-extension_%s_0.indexeddb.leveldb" % ext_id)
        if not os.path.isdir(idb):
            continue
        print("== IDB %s [%s]" % (ext_id, profile))
        print("   files:", sorted(os.listdir(idb))[:10])
        hits = 0
        with tempfile.TemporaryDirectory() as tmp:
            fails = tonx.copy_to_temp(idb, tmp)
            if fails:
                print("   COPY FAILED (locked?):", fails)
            for key, value in tonx.leveldb_payloads(tmp):
                if isinstance(key, bytes) and (
                        b"PasscodeAuth" in key or b"enclave" in key.lower()
                        or b"encryptedMasterKey" in key):
                    hits += 1
                    print("   key_tail=%r value_len=%d" % (
                        key[-40:], len(value)))
        if not hits:
            print("   no enclave-shaped keys found")
print("probe done")
