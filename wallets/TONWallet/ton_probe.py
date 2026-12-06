#!/usr/bin/env python3
# MyTonWallet storage probe — support diagnostic, SHAPES ONLY.
# Runs every `accounts` record through extractor.py's own parser and
# prints the verdict (no secret values). Writes ton_probe_result.txt
# next to this script. Put next to extractor.py and run:
#   python ton_probe.py
import importlib.util
import os
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "ton_probe_result.txt")
_lines = []


def p(*a):
    line = " ".join(str(x) for x in a)
    print(line)
    _lines.append(line)


spec = importlib.util.spec_from_file_location(
    "tonx", os.path.join(HERE, "extractor.py"))
tonx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tonx)

IDS = ["fldfpgipfncgndfolcbkdeeknbbbnhcc",
       "nphplpgoakhhjchkkhmiggakijnkhfnd"]
ud = os.path.join(os.environ.get("LOCALAPPDATA", ""),
                  "Google", "Chrome", "User Data")

for profile in sorted(os.listdir(ud)) if os.path.isdir(ud) else []:
    for ext_id in IDS:
        les = os.path.join(ud, profile, "Local Extension Settings", ext_id)
        if not os.path.isdir(les):
            continue
        p("== LES %s [%s]" % (ext_id, profile))
        with tempfile.TemporaryDirectory() as tmp:
            fails = tonx.copy_to_temp(les, tmp)
            p("   locked:", bool(fails), fails if fails else "")
            i = 0
            for key, value in tonx.leveldb_payloads(tmp):
                if not isinstance(key, bytes):
                    continue
                if key.split(b"\x00\x01")[-1] != b"accounts":
                    continue
                i += 1
                head = repr(bytes(value[:48]))
                obj = tonx._json_layers(value)
                shape = type(obj).__name__
                keys = list(obj.keys())[:6] if isinstance(obj, dict) else None
                parsed = tonx.parse_accounts_record(value)
                eras = [x[0] for x in parsed]
                p("   rec%d len=%d head=%s" % (i, len(value), head))
                p("        json=%s keys=%s parsed_eras=%s"
                  % (shape, keys, eras))

p("probe done")
with open(OUT, "w", encoding="utf-8") as f:
    f.write("\n".join(_lines))
print("saved to", OUT)
