#!/usr/bin/env python3
"""Parse, verify, and generate single-copy 128 KiB G100 U-Boot environments."""
import struct, sys, zlib

ENV_SIZE = 0x20000

def parse_env(blob: bytes):
    if len(blob) != ENV_SIZE:
        raise ValueError(f"expected {ENV_SIZE} bytes, got {len(blob)}")
    stored_crc = struct.unpack("<I", blob[:4])[0]
    calc_crc = zlib.crc32(blob[4:]) & 0xffffffff
    if stored_crc != calc_crc:
        raise ValueError("U-Boot environment CRC mismatch")
    data = blob[4:]
    end = data.find(b"\x00\x00")
    if end < 0:
        raise ValueError("unterminated env")
    items = []
    for entry in data[:end].split(b"\x00"):
        if not entry:
            continue
        k, v = entry.split(b"=", 1)
        items.append((k.decode("ascii"), v.decode("ascii")))
    return stored_crc, items

def build_env(base_items, updates: dict, deletes=()):
    d = dict(base_items)
    for k in deletes:
        d.pop(k, None)
    for k, v in updates.items():
        d[k] = v
    # U-Boot sorts env keys alphabetically (ASCII) on saveenv, or preserves order
    body = b"\x00".join(f"{k}={v}".encode("ascii") for k, v in sorted(d.items())) + b"\x00\x00"
    if len(body) > ENV_SIZE - 4:
        raise ValueError("env overflow")
    payload = body + b"\x00" * (ENV_SIZE - 4 - len(body))
    crc = zlib.crc32(payload) & 0xffffffff
    blob = struct.pack("<I", crc) + payload
    # Self-verify round-trip
    rcrc, ritems = parse_env(blob)
    if rcrc != crc or dict(ritems) != d:
        raise ValueError("environment round-trip mismatch")
    return crc, blob

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "show":
        blob = open(sys.argv[2], "rb").read()
        crc, items = parse_env(blob)
        print(f"CRC32: {crc:#010x} ({len(items)} vars)")
        for k, v in items:
            print(f"  {k}={v}")
    elif cmd == "make":
        base_blob = open(sys.argv[2], "rb").read()
        out_path = sys.argv[3]
        _, items = parse_env(base_blob)
        updates = {}
        deletes = []
        for arg in sys.argv[4:]:
            if arg.startswith("-"):
                deletes.append(arg[1:])
            else:
                k, v = arg.split("=", 1)
                updates[k] = v
        crc, blob = build_env(items, updates, deletes)
        with open(out_path, "wb") as f:
            f.write(blob)
        print(f"WROTE {out_path} ({len(blob)} B, CRC32={crc:#010x})")
