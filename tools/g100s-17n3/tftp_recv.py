#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Minimal write-only TFTP server (RFC 1350 WRQ, octet mode) for receiving
stock ZTE partition backups from BusyBox `tftp -p`.

  python3 tftp_recv.py <out_dir> [port=6969] [bind=0.0.0.0]

- Accepts uploads only (RRQ is refused).
- Plain file names only (no '/', no '..'); refuses to overwrite existing files.
- Handles 16-bit block number rollover.
- Ignores retransmitted WRQs for a transfer already in progress (BusyBox
  resends its WRQ when the first ACK is slow); each transfer writes to its
  own temp file, so a duplicate can never truncate an active upload.
"""
import os
import socket
import struct
import sys
import threading

OP_RRQ, OP_WRQ, OP_DATA, OP_ACK, OP_ERROR = 1, 2, 3, 4, 5

ACTIVE = set()
ACTIVE_LOCK = threading.Lock()


def err(sock, addr, code, msg):
    sock.sendto(struct.pack("!HH", OP_ERROR, code) + msg.encode() + b"\0", addr)


def handle(out_dir, name, addr):
    try:
        _handle(out_dir, name, addr)
    finally:
        with ACTIVE_LOCK:
            ACTIVE.discard((name, addr))


def _handle(out_dir, name, addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", 0))
    s.settimeout(10)
    if "/" in name or "\\" in name or name.startswith(".") or not name:
        err(s, addr, 2, "bad filename")
        return
    path = os.path.join(out_dir, name)
    if os.path.exists(path):
        err(s, addr, 6, "file exists")
        print(f"[REFUSED] {name}: already exists", flush=True)
        return
    tmp = "%s.part.%d" % (path, addr[1])
    total = 0
    expect = 1
    with open(tmp, "xb") as f:
        s.sendto(struct.pack("!HH", OP_ACK, 0), addr)
        while True:
            try:
                pkt, peer = s.recvfrom(65536)
            except socket.timeout:
                print(f"[TIMEOUT] {name} after {total} bytes", flush=True)
                f.close()
                os.unlink(tmp)
                return
            if peer != addr or len(pkt) < 4:
                continue
            op, blk = struct.unpack("!HH", pkt[:4])
            if op != OP_DATA:
                continue
            if blk == (expect & 0xFFFF):
                data = pkt[4:]
                f.write(data)
                total += len(data)
                s.sendto(struct.pack("!HH", OP_ACK, blk), addr)
                expect += 1
                if len(data) < 512:
                    break
            else:
                # duplicate of previous block: re-ACK
                s.sendto(struct.pack("!HH", OP_ACK, blk), addr)
    os.replace(tmp, path)
    print(f"[OK] {name}: {total} bytes", flush=True)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    out_dir = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 6969
    bind = sys.argv[3] if len(sys.argv) > 3 else "0.0.0.0"
    os.makedirs(out_dir, exist_ok=True)
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind((bind, port))
    print(f"TFTP upload server: {bind}:{port} -> {os.path.abspath(out_dir)}", flush=True)
    while True:
        pkt, addr = srv.recvfrom(2048)
        if len(pkt) < 4:
            continue
        op = struct.unpack("!H", pkt[:2])[0]
        if op != OP_WRQ:
            err(srv, addr, 4, "upload only")
            continue
        parts = pkt[2:].split(b"\0")
        name = parts[0].decode(errors="replace")
        mode = parts[1].decode(errors="replace").lower() if len(parts) > 1 else ""
        if mode != "octet":
            err(srv, addr, 0, "octet mode only")
            continue
        with ACTIVE_LOCK:
            if (name, addr) in ACTIVE:
                continue  # retransmitted WRQ for an upload already in progress
            ACTIVE.add((name, addr))
        threading.Thread(target=handle, args=(out_dir, name, addr), daemon=True).start()


if __name__ == "__main__":
    main()
