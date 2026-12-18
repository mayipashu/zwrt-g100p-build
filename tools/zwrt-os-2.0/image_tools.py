#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""ZWRT-OS 2.0 offline/live image assembly, verification, and Gate 1/2 QA utilities.

Pure Python 3 standard library (zero external dependencies).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import deque
from pathlib import Path

FWIMAGE_MAGIC = 0x46577830  # "FWx0"
FWIMAGE_INFO_TYPE = 0x01000000
KERNEL_FIT_LIMIT = 15 * 1024 * 1024  # 15 MiB U-Boot read window (0xf00000)

# Board hardware specs (verified against target/linux/zte/image/pon-onus.mk & verify-dual-images.py)
# board_id -> (compat_version, env_off, kernel_off, ubi_size, dt_compat, extra_supported, compat_msg)
BOARDS = {
    "zte_g100s-17n3": {
        "compat_version": "2.0",
        "env_off": 0x300000,
        "kernel_off": 0x1C00000,
        "ubi_size": 0x1D000000,
        "dt_compat": "zte,g100s-17n3",
        "supported": ["zte,g100s-17n3", "zte,zxen-g100s-17n3"],
        "compat_message": (
            "464 MiB single-system UBI layout (mtd7 16 MiB kernel + mtd8 464 MiB ubi)"
        ),
        "has_tcf": True,
    },
    "zte_g100p-17n3-256m": {
        "compat_version": "1.0",
        "env_off": 0x280000,
        "kernel_off": 0x1700000,
        "ubi_size": 0xD500000,
        "dt_compat": "zte,g100p-17n3-256m",
        "supported": ["zte,g100p-17n3-256m"],
        "compat_message": (
            "256 MiB NAND single-system UBI layout (mtd7 16 MiB kernel @ 0x1700000 + mtd8 213 MiB ubi)"
        ),
        "has_tcf": False,
    },
}

ZWRT_20_APPLETS = (
    "zwrt-init",
    "zte-agentd",
    "zwrt-netd",
    "zwrt-dnsdhcp",
    "zwrt-fw",
    "zwrt-wifid",
    "zte-mesh",
    "zte-miniolt",
    "zte-mcp",
    "zwrt-cfg",
    "zwrt-flight",
    "zwrt-sandbox",
    "zwrt-sysupgrade",
    "zwrt-hal",
    "zwrt-cockpit",
)

LEGACY_USR_SBIN_SYMLINKS = (
    "npu-qos",
    "client-limits",
    "cpupin",
    "sqm-npu-ctl",
    "sqm-npu-autorate",
    "zte-pon-calibrate",
    "zte-pond",
    "zte-ponctl",
    "zte-pon-mgr",
    "zte-npu-status",
    "zte-mru",
    "zte-wifi7",
    "zte-fwslot",
    "zte-wlan-caldata",
    "zte-iptv-omcproxy",
    "zte-iptv-msd",
    "zte-iptv-ctl",
    "zte-pon-omci",
    "zte-sqm-ctl",
    "omcproxy",
    "msd",
)

LEGACY_USR_BIN_SYMLINKS = (
    "zte-pondctl",
    "pondctl",
    "zx-sec-ctl",
)

LEGACY_USR_LIBEXEC_SYMLINKS = (
    "zx279133-wan-ports",
)

FORBIDDEN_BINARIES = {
    "procd",
    "ubus",
    "ubusd",
    "rpcd",
    "netifd",
    "uhttpd",
    "smbd",
    "nmbd",
    "samba_multicall",
    "quickstart",
    "unishare",
    "usteer",
    "usteerd",
    "dnsmasq",
    "smartd",
    "mdadm",
    "uci",
}

FORBIDDEN_PATH_PREFIXES = (
    "www/luci-static",
    "usr/lib/lua/luci",
    "usr/share/luci",
    "usr/share/rpcd",
    "usr/share/quickstart",
    "usr/libexec/rpcd",
    "etc/init.d/rpcd",
    "etc/init.d/uhttpd",
    "etc/init.d/dnsmasq",
    "etc/init.d/usteer",
    "etc/init.d/samba4",
    "etc/init.d/quickstart",
)

REQUIRED_KMODS = (
    "zsmalloc.ko",
    "lz4_compress.ko",
    "lz4_decompress.ko",
    "lz4.ko",
    "zram.ko",
    "tcp_bbr.ko",
    "npu.ko",
    "npu-pon.ko",
    "fnoffload.ko",
    "zx279133-ge.ko",
    "zx279201.ko",
    "spi-zx279133-ssp.ko",
    "mt7996e.ko",
    "mt76.ko",
    "mt76-connac-lib.ko",
    "mac80211.ko",
    "cfg80211.ko",
    "compat.ko",
    "nf_tables.ko",
    "nf_conntrack.ko",
    "nf_nat.ko",
    "nf_flow_table.ko",
    "nf_flow_table_inet.ko",
    "nft_flow_offload.ko",
    "nft_ct.ko",
    "nft_nat.ko",
    "nft_masq.ko",
    "nft_fib_inet.ko",
    "tun.ko",
    "slhc.ko",
    "ppp_generic.ko",
    "pppox.ko",
    "pppoe.ko",
    "ksmbd.ko",
)

REQUIRED_FIRMWARE = (
    "lib/firmware/regulatory.db",
    "lib/firmware/mediatek/mt7996/mt7990_wm.bin",
    "lib/firmware/mediatek/mt7996/mt7990_rom_patch.bin",
)

EXPECTED_MT7996E_AUTOLOAD = [
    "mt7996e",
    "zte_woe_en=1",
    "zte_mld5_direct=1",
    "zte_mld5_all=1",
    "zte_mld5_mlo=1",
    "zte_mld2=1",
]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


# ---------------------------------------------------------------------------
# FDT / FIT verification (matches verify-dual-images.py byte contract)
# ---------------------------------------------------------------------------

def parse_fdt(data: bytes) -> dict[str, dict[str, bytes]]:
    require(len(data) >= 40, "FDT truncated (<40 bytes)")
    magic, size, off, strings, _, _, _, _, nstrings, nstruct = struct.unpack_from(">10I", data)
    require(
        magic == 0xD00DFEED and max(off + nstruct, strings + nstrings) <= size <= len(data),
        f"Bad FDT header (magic=0x{magic:08x}, size={size}, len={len(data)})",
    )
    nodes: dict[str, dict[str, bytes]] = {}
    stack: list[str] = []
    end = off + nstruct
    while off + 4 <= end:
        (token,) = struct.unpack_from(">I", data, off)
        off += 4
        if token == 1:  # FDT_BEGIN_NODE
            stop = data.index(b"\0", off, end)
            name = data[off:stop].decode("ascii")
            require("/" not in name and bool(stack) == bool(name), f"Invalid FDT node {name!r}")
            stack.append(name)
            path = "/".join(stack)
            require(path not in nodes, f"Duplicate FDT node {path}")
            nodes[path] = {}
            off = (stop + 4) & ~3
        elif token == 2:  # FDT_END_NODE
            require(bool(stack), "Unmatched FDT end node")
            stack.pop()
        elif token == 3:  # FDT_PROP
            length, index = struct.unpack_from(">II", data, off)
            off += 8
            require(bool(stack) and index < nstrings and off + length <= end, "Bad FDT property")
            stop = data.index(b"\0", strings + index, strings + nstrings)
            name = data[strings + index : stop].decode("ascii")
            props = nodes["/".join(stack)]
            require(name not in props, f"Duplicate FDT property {name}")
            props[name] = data[off : off + length]
            off = (off + length + 3) & ~3
        elif token == 9:  # FDT_END
            require(not stack and "" in nodes, "Incomplete FDT")
            return nodes
        elif token != 4:  # FDT_NOP
            raise ValueError(f"Unknown FDT token: {token}")
    raise ValueError("Missing FDT_END token")


def check_board_dtb(nodes: dict[str, dict[str, bytes]], board: str) -> None:
    spec = BOARDS[board]
    dt_compat = spec["dt_compat"].encode("ascii")
    actual_compat = nodes[""]["compatible"].split(b"\0")[0]
    require(actual_compat == dt_compat, f"DTB compatible mismatch: got {actual_compat!r}, expected {dt_compat!r}")

    # Partition layout
    env_off = spec["env_off"]
    kernel_off = spec["kernel_off"]
    ubi_size = spec["ubi_size"]
    for label, reg in {
        "u-boot-env": (env_off, 0x80000),
        "kernel": (kernel_off, 0x1000000),
        "ubi": (kernel_off + 0x1000000, ubi_size),
    }.items():
        matches = [v for v in nodes.values() if v.get("label") == label.encode() + b"\0"]
        require(
            len(matches) == 1 and matches[0]["reg"] == struct.pack(">II", *reg),
            f"{board} MTD partition mismatch: {label}",
        )
    attached = [
        v.get("label")
        for v in nodes.values()
        if b"linux,ubi" in v.get("compatible", b"").split(b"\0")
    ]
    require(attached == [b"ubi\0"], f"Expected UBI auto-attach on ubi, got {attached!r}")

    # Datapath + WOE + DMA coherency checks
    def find_enabled(compat: bytes) -> dict[str, bytes]:
        matches = [
            (p, v) for p, v in nodes.items() if compat in v.get("compatible", b"").split(b"\0")
        ]
        require(len(matches) == 1, f"Missing or duplicate DT node {compat!r}")
        p, v = matches[0]
        while p:
            require(
                nodes[p].get("status", b"okay\0") in (b"okay\0", b"ok\0"),
                f"Disabled hardware DT node: {p}",
            )
            p = p.rsplit("/", 1)[0]
        return v

    find_enabled(b"zte,zx279201")
    for usb_path in ("/soc/usb@15008000", "/soc/usb3@15010000"):
        node = nodes.get(usb_path)
        require(node is not None and "dma-coherent" not in node, f"USB must be noncoherent DMA: {usb_path}")
    require("dma-coherent" in nodes.get("/soc/pcie@15200000", {}), "Wi-Fi PCIe must be dma-coherent")

    woe = find_enabled(b"zte,zx279133-woe")
    if spec["has_tcf"]:
        require(woe.get("zte,g100s-tcf") == b"", "G100S TCF property missing")
    else:
        require(
            "zte,g100s-tcf" not in woe and "/reserved-memory/buffer@95000000" not in nodes,
            "Unexpected G100S TCF property on G100P",
        )

    # Fixed-rail 500..1200 MHz OPPs (1300/1400 disabled) + optical I2C1 enabled
    for hz in (500000000, 688128000, 900000000, 1000000000, 1100000000, 1200000000):
        opp = nodes.get(f"/opp-table-cpu/opp-{hz}")
        require(
            opp is not None and opp.get("status", b"okay\0") in (b"okay\0", b"ok\0"),
            f"Missing or disabled safe CPU OPP: opp-{hz}",
        )
    for hz in (1300000000, 1400000000):
        opp = nodes.get(f"/opp-table-cpu/opp-{hz}")
        require(
            opp is not None and opp.get("status") == b"disabled\0",
            f"Unsafe fixed-rail CPU OPP must be disabled: opp-{hz}",
        )
    i2c1 = nodes.get("/soc/i2c@14f04000")
    require(
        i2c1 is not None and i2c1.get("status", b"okay\0") in (b"okay\0", b"ok\0"),
        "Optical I2C1 controller must remain enabled",
    )


def verify_fit_bytes(data: bytes, board: str) -> dict[str, object]:
    require(0 < len(data) <= KERNEL_FIT_LIMIT, f"FIT kernel size {len(data)} exceeds 15 MiB or empty")
    nodes = parse_fdt(data)
    default_cfg = nodes["/configurations"]["default"].rstrip(b"\0").decode("ascii")
    cfg = nodes["/configurations/" + default_cfg]
    require("ramdisk" not in cfg, "Sysupgrade kernel FIT must not embed a ramdisk")

    parts: dict[str, bytes] = {}
    for role in ("kernel", "fdt"):
        img_path = "/images/" + cfg[role].rstrip(b"\0").decode("ascii")
        node = nodes[img_path]
        expected_type = (b"flat_dt" if role == "fdt" else b"kernel") + b"\0"
        require(
            node.get("type") == expected_type and node.get("arch") == b"arm64\0",
            f"FIT {role} type/arch mismatch",
        )
        payload = node.get("data", b"")
        hashes = [v for k, v in nodes.items() if k.startswith(img_path + "/hash")]
        require(bool(hashes) and bool(payload), f"Missing FIT {role} payload or hashes")
        for h in hashes:
            algo = h["algo"].rstrip(b"\0").decode("ascii")
            require(algo in ("crc32", "sha1", "sha256", "sha384", "sha512"), f"Unsupported FIT hash {algo}")
            digest = (
                struct.pack(">I", zlib.crc32(payload) & 0xFFFFFFFF)
                if algo == "crc32"
                else hashlib.new(algo, payload).digest()
            )
            require(h["value"] == digest, f"FIT hash mismatch on {role}/{algo}")
        parts[role] = payload

    board_nodes = parse_fdt(parts["fdt"])
    check_board_dtb(board_nodes, board)

    require(parts["kernel"].startswith(b"\x1f\x8b"), "FIT kernel payload must be gzip compressed")
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    uncompressed = dec.decompress(parts["kernel"], 128 << 20)
    require(dec.eof and not dec.unused_data, "Truncated or malformed gzipped kernel in FIT")
    return {
        "fit_size": len(data),
        "default_config": default_cfg,
        "kernel_uncompressed_size": len(uncompressed),
        "kernel_sha256": hashlib.sha256(uncompressed).hexdigest(),
        "fdt_size": len(parts["fdt"]),
        "board": board,
    }


# ---------------------------------------------------------------------------
# fwtool trailer (byte-identical to OpenWrt fwtool -I -)
# ---------------------------------------------------------------------------

def build_fwtool_metadata_json(
    board: str,
    version: str = "2.0.0",
    revision: str = "2.0.0",
    dist: str = "ZWRT-OS",
) -> str:
    spec = BOARDS[board]
    compat_ver = spec["compat_version"]
    compat_msg = spec["compat_message"]
    supported = spec["supported"]

    meta: dict[str, object] = {
        "metadata_version": "1.1",
        "compat_version": compat_ver,
        "compat_message": compat_msg,
    }
    if compat_ver != "1.0":
        joined = " ".join(supported)
        legacy_msg = (
            f"{joined} - Image version mismatch: image {compat_ver}, device 1.0. "
            f"Please wipe config during upgrade (force required) or reinstall. Reason: {compat_msg}"
        )
        meta["new_supported_devices"] = supported
        meta["supported_devices"] = [legacy_msg]
    else:
        meta["supported_devices"] = supported

    meta["version"] = {
        "dist": dist,
        "version": version,
        "revision": revision,
        "target": "zte/zx279133",
        "board": board,
    }
    return json.dumps(meta, separators=(", ", ": ")) + "\n"


def append_fwtool_metadata(tar_path: Path, meta_bytes: bytes, out_path: Path) -> int:
    """Append OpenWrt fwtool FWIMAGE_INFO metadata trailer (byte-identical to fwtool -I -)."""
    tar_data = tar_path.read_bytes()
    if not meta_bytes.endswith(b"\n"):
        meta_bytes = meta_bytes + b"\n"
    hdr = struct.pack(">2I", 0, 0)  # struct fwimage_header { version=0, flags=0 }
    body = tar_data + hdr + meta_bytes
    crc = (zlib.crc32(body) ^ 0xFFFFFFFF) & 0xFFFFFFFF
    total_trailer_len = len(hdr) + len(meta_bytes) + 16
    trailer = struct.pack(">4I", FWIMAGE_MAGIC, crc, FWIMAGE_INFO_TYPE, total_trailer_len)
    out_path.write_bytes(body + trailer)
    return total_trailer_len


def parse_fwtool_trailer(data: bytes) -> tuple[dict[str, object], int]:
    """Validate and parse fwtool FWIMAGE_INFO trailer. Returns (metadata_dict, trailer_len)."""
    require(len(data) >= 32, "Image too small for fwtool trailer")
    magic, crc, kind, length = struct.unpack(">4I", data[-16:])
    require(magic == FWIMAGE_MAGIC, f"Bad fwtool magic: 0x{magic:08x} (expected 0x{FWIMAGE_MAGIC:08x})")
    require(kind == FWIMAGE_INFO_TYPE, f"Bad fwtool trailer type: 0x{kind:08x}")
    require(24 < length <= len(data), f"Invalid fwtool trailer length: {length}")
    calc_crc = (zlib.crc32(data[:-16]) ^ 0xFFFFFFFF) & 0xFFFFFFFF
    require(calc_crc == crc, f"fwtool CRC32 mismatch: got 0x{crc:08x}, calc 0x{calc_crc:08x}")
    hdr = data[-length : -length + 8]
    require(hdr == b"\x00" * 8, f"Unexpected fwimage_header bytes: {hdr!r}")
    meta_raw = data[-length + 8 : -16]
    meta = json.loads(meta_raw.decode("utf-8"))
    return meta, length


# ---------------------------------------------------------------------------
# ELF64 inspection (uses readelf when available + pure-Python ELF64 parser)
# ---------------------------------------------------------------------------

def is_elf_file(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        with path.open("rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def elf64_header_info(path: Path) -> dict[str, int] | None:
    try:
        with path.open("rb") as f:
            ehdr = f.read(64)
    except OSError:
        return None
    if len(ehdr) < 64 or ehdr[:4] != b"\x7fELF":
        return None
    ei_class, ei_data = ehdr[4], ehdr[5]
    if ei_class != 2 or ei_data != 1:
        return {"class": ei_class, "data": ei_data, "type": -1, "machine": -1}
    e_type, e_machine = struct.unpack_from("<HH", ehdr, 16)
    return {"class": ei_class, "data": ei_data, "type": e_type, "machine": e_machine}


def inspect_elf_deps(path: Path, readelf_bin: str = "readelf") -> tuple[str | None, list[str], list[str]]:
    """Return (pt_interp, dt_needed_list, rpath_list) for an ELF binary/shared lib."""
    interp: str | None = None
    needed: list[str] = []
    rpaths: list[str] = []

    if shutil.which(readelf_bin):
        out_l = subprocess.check_output(
            [readelf_bin, "-lW", str(path)], stderr=subprocess.DEVNULL, text=True
        )
        m = re.search(r"\[Requesting program interpreter:\s*([^\]]+)\]", out_l)
        if m:
            interp = m.group(1).strip()

        out_d = subprocess.check_output(
            [readelf_bin, "-dW", str(path)], stderr=subprocess.DEVNULL, text=True
        )
        for line in out_d.splitlines():
            m_n = re.search(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", line)
            if m_n:
                needed.append(m_n.group(1).strip())
            m_r = re.search(r"\((?:RPATH|RUNPATH)\)\s+Library (?:rpath|runpath):\s+\[([^\]]+)\]", line)
            if m_r:
                for p in m_r.group(1).split(":"):
                    p = p.strip()
                    if p:
                        rpaths.append(p)
        return interp, needed, rpaths

    # Pure-Python ELF64 little-endian fallback (works on macOS without GNU binutils)
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        return None, [], []
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _p_flags, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from("<IIQQQQ", data, off)
        if p_type == 3:  # PT_INTERP
            interp = data[p_offset : p_offset + p_filesz].split(b"\0", 1)[0].decode("utf-8", "replace")

    # Find SHT_DYNAMIC (6) and its linked SHT_STRTAB
    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _flags, _addr, sh_offset, sh_size, sh_link = struct.unpack_from("<IIQQQQI", data, off)
        shdrs.append((sh_type, sh_offset, sh_size, sh_link))

    for sh_type, sh_offset, sh_size, sh_link in shdrs:
        if sh_type == 6 and 0 <= sh_link < len(shdrs):  # SHT_DYNAMIC
            _, str_off, str_sz, _ = shdrs[sh_link]
            strtab = data[str_off : str_off + str_sz]
            pos = sh_offset
            end = sh_offset + sh_size
            while pos + 16 <= end:
                d_tag, d_val = struct.unpack_from("<qQ", data, pos)
                pos += 16
                if d_tag == 0:
                    break
                if d_tag in (1, 15, 29) and d_val < len(strtab):  # DT_NEEDED, DT_RPATH, DT_RUNPATH
                    s = strtab[d_val:].split(b"\0", 1)[0].decode("utf-8", "replace")
                    if d_tag == 1:
                        needed.append(s)
                    else:
                        rpaths.extend(p for p in s.split(":") if p)
    return interp, needed, rpaths


def copy_with_symlink_chain(src: Path, dst_dir: Path, stage_root: Path) -> Path:
    """Copy a shared library and preserve its symlink chain inside dst_dir."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    cur = src
    seen: set[Path] = set()
    final_real_dst: Path | None = None

    while True:
        require(cur not in seen, f"Symlink cycle resolving {src}")
        seen.add(cur)
        dst = dst_dir / cur.name
        if cur.is_symlink():
            target = os.readlink(cur)
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            os.symlink(target, dst)
            next_path = (cur.parent / target) if not os.path.isabs(target) else Path(target)
            if not next_path.exists():
                # Target may be relative inside target rootfs (e.g. /lib/libc.so)
                if os.path.isabs(target):
                    # Try resolving relative to src's root ancestor
                    for anc in src.parents:
                        cand = anc / target.lstrip("/")
                        if cand.exists():
                            next_path = cand
                            break
            cur = next_path
            # If next_path is in a different subdir (e.g. /lib vs /usr/lib), mirror that dir
            if cur.parent.name == "lib" and cur.parent.parent.name != "usr":
                dst_dir = stage_root / "lib"
                dst_dir.mkdir(parents=True, exist_ok=True)
            elif cur.parent.name == "lib" and cur.parent.parent.name == "usr":
                dst_dir = stage_root / "usr" / "lib"
                dst_dir.mkdir(parents=True, exist_ok=True)
        else:
            require(cur.is_file(), f"Missing target file for library {src} -> {cur}")
            if not dst.exists() or dst.is_symlink():
                if dst.is_symlink():
                    dst.unlink()
                shutil.copy2(cur, dst)
                # Ensure readable, non-group/world-writable; keep +x if libc/loader
                mode = 0o755 if os.access(cur, os.X_OK) else 0o644
                os.chmod(dst, mode)
            final_real_dst = dst
            break
    assert final_real_dst is not None
    return final_real_dst


def find_lib_in_search(soname: str, search_dirs: list[Path]) -> tuple[Path, str] | None:
    """Find soname in search_dirs; returns (path, 'lib' | 'usr/lib')."""
    for d in search_dirs:
        cand = d / soname
        if cand.exists() or cand.is_symlink():
            if d.name == "lib" and d.parent.name == "usr":
                rel_dest = "usr/lib"
            elif d.name == "lib":
                rel_dest = "lib"
            else:
                rel_dest = "usr/lib"
            return cand, rel_dest
    return None


def cmd_resolve_libs(args: argparse.Namespace) -> int:
    stage = Path(args.stage_dir).resolve()
    search_dirs = [Path(p).resolve() for p in args.search_dirs.split(":") if p and Path(p).is_dir()]
    require(bool(search_dirs), "No valid library search directories provided")

    queue: deque[Path] = deque()
    scanned: set[Path] = set()
    copied_libs: set[str] = set()

    # Seed BFS with every non-relocatable ELF already in stage
    for root, _dirs, files in os.walk(stage):
        for fn in files:
            p = Path(root) / fn
            if p.is_symlink() or fn.endswith(".ko"):
                continue
            info = elf64_header_info(p)
            if info and info["type"] in (2, 3):  # ET_EXEC, ET_DYN
                queue.append(p)

    while queue:
        elf = queue.popleft()
        real_elf = elf.resolve()
        if real_elf in scanned:
            continue
        scanned.add(real_elf)

        interp, needed, rpaths = inspect_elf_deps(elf, args.readelf)

        # Ensure PT_INTERP exists in stage
        if interp:
            interp_rel = interp.lstrip("/")
            interp_dst = stage / interp_rel
            if not interp_dst.exists() and not interp_dst.is_symlink():
                found = find_lib_in_search(Path(interp).name, search_dirs)
                require(found is not None, f"Missing PT_INTERP {interp} needed by {elf.relative_to(stage)}")
                src, _ = found
                real_copied = copy_with_symlink_chain(src, interp_dst.parent, stage)
                copied_libs.add(str(interp_dst.relative_to(stage)))
                queue.append(real_copied)

        # Extra search dirs from DT_RPATH / DT_RUNPATH
        extra_dirs: list[Path] = []
        for rp in rpaths:
            rp_clean = rp.replace("$ORIGIN", str(elf.parent)).lstrip("/")
            if (stage / rp_clean).is_dir():
                extra_dirs.append(stage / rp_clean)

        for soname in needed:
            # Already present in stage?
            existing = None
            for cand_dir in [stage / "lib", stage / "usr/lib", *extra_dirs]:
                c = cand_dir / soname
                if c.exists() or c.is_symlink():
                    existing = c
                    break
            if existing is not None:
                if existing.exists():
                    queue.append(existing.resolve())
                continue

            found = find_lib_in_search(soname, search_dirs)
            require(
                found is not None,
                f"Unresolved DT_NEEDED library '{soname}' required by '{elf.relative_to(stage)}'",
            )
            src, rel_dest = found
            real_copied = copy_with_symlink_chain(src, stage / rel_dest, stage)
            copied_libs.add(f"{rel_dest}/{soname}")
            queue.append(real_copied)

    # Guarantee musl loader symlink /lib/ld-musl-aarch64.so.1 -> libc.so exists
    ld_musl = stage / "lib/ld-musl-aarch64.so.1"
    libc_so = stage / "lib/libc.so"
    if libc_so.exists() and not ld_musl.exists() and not ld_musl.is_symlink():
        os.symlink("libc.so", ld_musl)
    elif ld_musl.exists() and not libc_so.exists() and not libc_so.is_symlink():
        os.symlink("ld-musl-aarch64.so.1", libc_so)

    # Final independent audit of EVERY ELF in stage
    elf_count, missing = audit_rootfs_elf_deps(stage, args.readelf)
    require(not missing, "Unresolved ELF dependencies after closure:\n  " + "\n  ".join(missing))
    print(f"Resolved {len(copied_libs)} shared library entries; verified {elf_count}/{elf_count} ELFs (0 missing)")
    return 0


def audit_rootfs_elf_deps(rootfs: Path, readelf_bin: str = "readelf") -> tuple[int, list[str]]:
    """Audit every non-.ko ELF inside rootfs; return (elf_count, list_of_errors)."""
    errors: list[str] = []
    elf_count = 0
    for root, _dirs, files in os.walk(rootfs):
        for fn in sorted(files):
            p = Path(root) / fn
            if p.is_symlink() or fn.endswith(".ko"):
                continue
            info = elf64_header_info(p)
            if not info or info["type"] not in (2, 3):
                continue
            elf_count += 1
            rel = str(p.relative_to(rootfs))
            if info["class"] != 2 or info["data"] != 1 or info["machine"] != 183:
                errors.append(f"{rel}: not AArch64 ELF64 LSB (class={info['class']} machine={info['machine']})")
                continue
            interp, needed, rpaths = inspect_elf_deps(p, readelf_bin)
            if interp:
                interp_path = rootfs / interp.lstrip("/")
                if not interp_path.exists():
                    errors.append(f"{rel}: missing PT_INTERP {interp}")
            search = [rootfs / "lib", rootfs / "usr/lib"]
            for rp in rpaths:
                rp_path = rootfs / rp.lstrip("/")
                if rp_path.is_dir():
                    search.append(rp_path)
            for soname in needed:
                if not any((d / soname).exists() for d in search):
                    errors.append(f"{rel}: missing DT_NEEDED {soname}")
    return elf_count, errors


# ---------------------------------------------------------------------------
# Kernel module transitive dependency resolver
# ---------------------------------------------------------------------------

def parse_modinfo_fields(ko_path: Path, modinfo_bin: str = "modinfo") -> tuple[list[str], str]:
    """Return (depends_list, vermagic) from a .ko ELF file."""
    deps: list[str] = []
    vermagic = ""
    if shutil.which(modinfo_bin):
        dep_out = subprocess.check_output(
            [modinfo_bin, "-F", "depends", str(ko_path)], stderr=subprocess.DEVNULL, text=True
        ).strip()
        if dep_out:
            deps = [d.strip() for d in dep_out.split(",") if d.strip()]
        vermagic = subprocess.check_output(
            [modinfo_bin, "-F", "vermagic", str(ko_path)], stderr=subprocess.DEVNULL, text=True
        ).strip()
        return deps, vermagic

    # Fallback: scan NUL-terminated .modinfo strings directly
    raw = ko_path.read_bytes()
    for m in re.finditer(rb"depends=([^\x00]*)\x00", raw):
        s = m.group(1).decode("utf-8", "replace").strip()
        if s:
            deps.extend(d.strip() for d in s.split(",") if d.strip())
    m_v = re.search(rb"vermagic=([^\x00]+)\x00", raw)
    if m_v:
        vermagic = m_v.group(1).decode("utf-8", "replace").strip()
    return deps, vermagic


def cmd_resolve_kmods(args: argparse.Namespace) -> int:
    src_dir = Path(args.src_dir).resolve()
    dst_dir = Path(args.dst_dir).resolve()
    dst_dir.mkdir(parents=True, exist_ok=True)

    # Index available .ko files by normalized module name (- and _ interchangeable in kbuild)
    avail: dict[str, Path] = {}
    for ko in sorted(src_dir.glob("*.ko")):
        norm = ko.stem.replace("-", "_")
        avail[norm] = ko

    excludes = {x.strip().replace("-", "_") for x in args.exclude.split(",") if x.strip()}
    mandatory = [x.strip() for x in args.mandatory.split(",") if x.strip()]
    optional = [x.strip() for x in args.optional.split(",") if x.strip()]

    queue: deque[tuple[str, bool]] = deque()
    for m in mandatory:
        queue.append((m.replace("-", "_"), True))
    for o in optional:
        queue.append((o.replace("-", "_"), False))

    selected: dict[str, Path] = {}
    missing_mandatory: list[str] = []

    while queue:
        norm, is_req = queue.popleft()
        if norm in selected:
            continue
        if norm in excludes:
            if is_req:
                raise ValueError(f"Mandatory kernel module '{norm}' is in exclude list")
            continue
        ko = avail.get(norm)
        if ko is None:
            if is_req:
                missing_mandatory.append(norm)
            continue
        selected[norm] = ko
        deps, vermagic = parse_modinfo_fields(ko, args.modinfo)
        if args.kver and vermagic:
            expected_prefix = f"{args.kver} "
            require(
                vermagic.startswith(expected_prefix),
                f"Kernel module vermagic mismatch on {ko.name}: {vermagic!r} (expected {expected_prefix!r})",
            )
        for dep in deps:
            dep_norm = dep.replace("-", "_")
            if dep_norm in avail and dep_norm not in selected:
                queue.append((dep_norm, is_req))

    require(not missing_mandatory, f"Missing mandatory kernel modules: {', '.join(missing_mandatory)}")

    total_bytes = 0
    for ko in sorted(selected.values(), key=lambda p: p.name):
        dst = dst_dir / ko.name
        shutil.copy2(ko, dst)
        os.chmod(dst, 0o644)
        total_bytes += dst.stat().st_size

    print(f"Copied {len(selected)} kernel modules ({total_bytes / 1024:.1f} KiB raw) to {dst_dir}")
    return 0


# ---------------------------------------------------------------------------
# Gate 1 comprehensive sysupgrade .bin verifier
# ---------------------------------------------------------------------------

def cmd_verify_image(args: argparse.Namespace) -> int:
    img_path = Path(args.image).resolve()
    board = args.board
    require(board in BOARDS, f"Unknown board: {board}")
    spec = BOARDS[board]
    data = img_path.read_bytes()

    # 1. Size budget check
    max_bin = int(args.max_bin_mib * 1024 * 1024)
    max_root = int(args.max_root_mib * 1024 * 1024)
    if not args.legacy_v15:
        require(len(data) <= max_bin, f"{img_path.name}: {len(data)} B exceeds {args.max_bin_mib} MiB budget")

    # 2. fwtool trailer & metadata verification
    meta, trailer_len = parse_fwtool_trailer(data)
    ver = meta.get("version", {})
    require(isinstance(ver, dict), "Missing version object in fwtool metadata")
    require(
        ver.get("target") == "zte/zx279133" and ver.get("board") == board,
        f"fwtool target/board mismatch: {ver}",
    )
    require(
        meta.get("compat_version") == spec["compat_version"],
        f"fwtool compat_version mismatch: got {meta.get('compat_version')!r}, expected {spec['compat_version']!r}",
    )
    supported_key = "new_supported_devices" if spec["compat_version"] != "1.0" else "supported_devices"
    supported_list = meta.get(supported_key, [])
    require(
        spec["dt_compat"] in supported_list,
        f"fwtool {supported_key} missing {spec['dt_compat']!r}: {supported_list}",
    )

    if args.fwtool and Path(args.fwtool).is_file():
        with tempfile.NamedTemporaryFile(suffix=".json") as tf:
            subprocess.run([args.fwtool, "-q", "-i", tf.name, str(img_path)], check=True)
            cli_meta = json.loads(Path(tf.name).read_text())
            require(cli_meta == meta, "Host fwtool -i output differs from binary parser")

    # 3. Tar structure verification
    tar_bytes = data[:-trailer_len]
    base_dir = f"sysupgrade-{board}"
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        names = tf.getnames()
        require(base_dir in names, f"Tar missing directory {base_dir}/")
        dir_member = tf.getmember(base_dir)
        require(dir_member.isdir() and dir_member.uid == 0 and dir_member.gid == 0, "Bad sysupgrade dir header")

        # Verify raw tar header has trailing slash (required by v1.5.0 platform.sh grep ^sysupgrade-<board>/$)
        raw_dir_name = tar_bytes[dir_member.offset : dir_member.offset + 100].split(b"\0", 1)[0]
        require(
            raw_dir_name == f"{base_dir}/".encode("ascii"),
            f"Tar directory header lacks trailing '/': got {raw_dir_name!r}",
        )

        for member_name in ("CONTROL", "kernel", "root"):
            full = f"{base_dir}/{member_name}"
            require(names.count(full) == 1, f"Tar missing or duplicate member: {full}")
            m = tf.getmember(full)
            require(m.isfile() and m.uid == 0 and m.gid == 0, f"Bad tar member attributes: {full}")

        ctrl_text = tf.extractfile(f"{base_dir}/CONTROL").read().decode("utf-8").strip()
        ctrl_kv = dict(line.split("=", 1) for line in ctrl_text.splitlines() if "=" in line)
        ctrl_board = ctrl_kv.get("BOARD", "")
        require(
            ctrl_board in (board, spec["dt_compat"]),
            f"CONTROL BOARD mismatch: got {ctrl_board!r}, expected {board!r}",
        )

        kernel_bytes = tf.extractfile(f"{base_dir}/kernel").read()
        root_member = tf.getmember(f"{base_dir}/root")
        root_off = root_member.offset_data
        root_size = root_member.size
        require(
            data[root_off : root_off + 4] == b"hsqs" and root_off + root_size <= len(tar_bytes),
            "Invalid SquashFS magic or bounds in root member",
        )
        if not args.legacy_v15:
            require(root_size <= max_root, f"root.squashfs ({root_size} B) exceeds {args.max_root_mib} MiB budget")

    # 4. FIT kernel & embedded DTB verification
    fit_info = verify_fit_bytes(kernel_bytes, board)

    result: dict[str, object] = {
        "image": str(img_path),
        "board": board,
        "compat_version": spec["compat_version"],
        "sysupgrade_bytes": len(data),
        "kernel_fit_bytes": fit_info["fit_size"],
        "root_squashfs_bytes": root_size,
        "fwtool_trailer_bytes": trailer_len,
        "control_board": ctrl_board,
        "dist": ver.get("dist"),
        "version": ver.get("version"),
        "revision": ver.get("revision"),
    }

    if args.legacy_v15:
        print(json.dumps(result, indent=2))
        return 0

    # 5. Unpack SquashFS and inspect listing, permissions, bloat, applets, kmods, firmware, DT_NEEDED
    unsquashfs = args.unsquashfs or shutil.which("unsquashfs4") or shutil.which("unsquashfs")
    require(bool(unsquashfs), "unsquashfs / unsquashfs4 binary not found")

    listing = subprocess.check_output(
        [unsquashfs, "-processors", "1", "-offset", str(root_off), "-lln", str(img_path)],
        text=True,
    )

    entries: dict[str, tuple[str, str, str | None]] = {}
    bad_perms: list[str] = []
    bad_owners: list[str] = []
    forbidden_found: list[str] = []

    for row in listing.splitlines():
        if " squashfs-root/" not in row:
            continue
        head, rel = row.split(" squashfs-root/", 1)
        parts = head.split()
        if len(parts) < 2:
            continue
        mode, owner = parts[0], parts[1]
        if " -> " in rel:
            path_str, link_target = rel.split(" -> ", 1)
        else:
            path_str, link_target = rel, None
        entries[path_str] = (mode, owner, link_target)

        if owner != "0/0":
            bad_owners.append(f"{path_str} ({owner})")

        # Zero group-writable or world-writable files/dirs in /etc, /sbin, /usr, /bin, /lib
        top_dir = path_str.split("/", 1)[0]
        if top_dir in ("etc", "sbin", "usr", "bin", "lib") and not mode.startswith("l"):
            if len(mode) >= 10 and (mode[5] == "w" or mode[8] == "w"):
                bad_perms.append(f"{path_str} ({mode})")

        # Forbidden bloat checks
        base = Path(path_str).name
        if base in FORBIDDEN_BINARIES and not path_str.startswith(("lib/", "usr/lib/")):
            forbidden_found.append(path_str)
        for pref in FORBIDDEN_PATH_PREFIXES:
            if path_str == pref or path_str.startswith(pref + "/"):
                forbidden_found.append(path_str)

    require(not bad_owners, f"Non-root owned entries in rootfs: {bad_owners[:10]}")
    require(not bad_perms, f"Group/world-writable entries in rootfs: {bad_perms[:10]}")
    require(not forbidden_found, f"Forbidden OpenWrt/iStoreOS bloat detected: {sorted(set(forbidden_found))[:15]}")

    # Required ZWRT-OS 2.0 core binary, /dev/console & symlinks
    require(
        "dev/console" in entries and entries["dev/console"][0].startswith("c"),
        "Missing character device /dev/console in SquashFS",
    )
    require("sbin/zwrt-core" in entries and entries["sbin/zwrt-core"][0] == "-rwxr-xr-x", "Missing or non-0755 /sbin/zwrt-core")
    require(
        "sbin/init" in entries and entries["sbin/init"][2] in ("zwrt-core", "/sbin/zwrt-core"),
        "Missing /sbin/init -> zwrt-core",
    )
    require(
        "usr/sbin/zte-core" in entries and entries["usr/sbin/zte-core"][2] in ("/sbin/zwrt-core", "../../sbin/zwrt-core"),
        "Missing /usr/sbin/zte-core -> /sbin/zwrt-core",
    )
    for app in ZWRT_20_APPLETS:
        p = f"sbin/{app}"
        require(
            p in entries and entries[p][2] in ("zwrt-core", "/sbin/zwrt-core"),
            f"Missing 2.0 applet symlink: /{p}",
        )
    for leg in LEGACY_USR_SBIN_SYMLINKS:
        p = f"usr/sbin/{leg}"
        require(
            p in entries and entries[p][2] in ("zte-core", "/sbin/zwrt-core"),
            f"Missing legacy symlink: /{p}",
        )
    for leg in LEGACY_USR_BIN_SYMLINKS:
        p = f"usr/bin/{leg}"
        require(
            p in entries and entries[p][2] in ("../sbin/zte-core", "/sbin/zwrt-core"),
            f"Missing legacy symlink: /{p}",
        )
    for leg in LEGACY_USR_LIBEXEC_SYMLINKS:
        p = f"usr/libexec/{leg}"
        require(
            p in entries and entries[p][2] in ("../sbin/zte-core", "/sbin/zwrt-core"),
            f"Missing legacy symlink: /{p}",
        )

    # Extract to disk for ELF DT_NEEDED, firmware, kmod, and config verification
    tmp_ctx = None
    if args.extract_root:
        extract_dir = Path(args.extract_root).resolve()
        if extract_dir.exists():
            shutil.rmtree(extract_dir)
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="zwrt-gate1-")
        extract_dir = Path(tmp_ctx.name) / "rootfs"

    try:
        extract_cmd = [
            unsquashfs,
            "-processors",
            "1",
            "-offset",
            str(root_off),
            "-d",
            str(extract_dir),
        ]
        if os.geteuid() != 0:
            extract_cmd.extend(["-excludes", str(img_path), "dev/console"])
        else:
            extract_cmd.append(str(img_path))
        subprocess.run(extract_cmd, check=True, stdout=subprocess.DEVNULL)

        # Verify 100% DT_NEEDED shared library resolution across EVERY ELF
        elf_count, dep_errors = audit_rootfs_elf_deps(extract_dir, args.readelf)
        require(elf_count >= 5, f"Unexpectedly few ELFs in rootfs: {elf_count}")
        require(not dep_errors, "ELF/DT_NEEDED errors:\n  " + "\n  ".join(dep_errors))

        # Verify no dangling symlinks in binary/lib directories (chroot-aware multi-hop resolution)
        def resolves_in_rootfs(link_path: Path) -> bool:
            cur = link_path
            for _ in range(16):
                if cur.is_symlink():
                    tgt = os.readlink(cur)
                    if os.path.isabs(tgt):
                        cur = extract_dir / tgt.lstrip("/")
                    else:
                        cur = Path(os.path.normpath(str(cur.parent / tgt)))
                else:
                    return cur.exists()
            return False

        dangling: list[str] = []
        for subdir in ("bin", "sbin", "usr/bin", "usr/sbin", "usr/libexec", "lib", "usr/lib"):
            d = extract_dir / subdir
            if not d.is_dir():
                continue
            for item in d.iterdir():
                if item.is_symlink() and not resolves_in_rootfs(item):
                    dangling.append(f"{item.relative_to(extract_dir)} -> {os.readlink(item)}")
        require(not dangling, f"Dangling symlinks in rootfs: {dangling[:10]}")

        # Verify kernel modules & vermagic
        kver_dirs = list((extract_dir / "lib/modules").glob("*"))
        require(len(kver_dirs) == 1, f"Expected 1 kernel version dir in /lib/modules, got {kver_dirs}")
        kver_dir = kver_dirs[0]
        kver = kver_dir.name
        for ko_name in REQUIRED_KMODS:
            ko_path = kver_dir / ko_name
            require(ko_path.is_file(), f"Missing required kernel module: lib/modules/{kver}/{ko_name}")
            _, vermagic = parse_modinfo_fields(ko_path)
            if vermagic:
                require(vermagic.startswith(f"{kver} "), f"Bad vermagic on {ko_name}: {vermagic}")

        mt_mod = (extract_dir / "etc/modules.d/mt7996e").read_text().strip().split()
        require(mt_mod == EXPECTED_MT7996E_AUTOLOAD, f"Bad /etc/modules.d/mt7996e: {mt_mod}")

        for fw in REQUIRED_FIRMWARE:
            require((extract_dir / fw).is_file(), f"Missing firmware: /{fw}")

        os_rel = (extract_dir / "etc/os-release").read_text()
        require("ZWRT-OS" in os_rel and "2.0.0" in os_rel, "Invalid /etc/os-release")
        require((extract_dir / "etc/zwrt/config.toml").is_file(), "Missing /etc/zwrt/config.toml")
        require((extract_dir / "etc/passwd").is_file() and (extract_dir / "etc/group").is_file(), "Missing passwd/group")

        result.update(
            {
                "elf_verified_count": elf_count,
                "kmod_count": len(list(kver_dir.glob("*.ko"))),
                "kernel_release": kver,
                "rootfs_entries": len(entries),
                "forbidden_bloat": 0,
                "bad_permissions": 0,
                "dangling_symlinks": 0,
            }
        )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    print(json.dumps(result, indent=2))
    return 0


# ---------------------------------------------------------------------------
# Gate 2 live HTTP + SSE + MCP + transactional commit/rollback + RSS/PSS
# ---------------------------------------------------------------------------

def read_proc_memory_kib(pid: int) -> dict[str, int]:
    """Read actual Linux PSS/RSS/VmHWM in KiB for running ARM64 process."""
    mem: dict[str, int] = {}
    smaps = Path(f"/proc/{pid}/smaps_rollup")
    if smaps.is_file():
        for line in smaps.read_text().splitlines():
            for key in ("Pss", "Rss", "Private_Dirty", "Private_Clean", "Shared_Clean"):
                if line.startswith(key + ":"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        mem[key.lower() + "_kib"] = int(parts[1])
    status = Path(f"/proc/{pid}/status")
    if status.is_file():
        for line in status.read_text().splitlines():
            for key in ("VmRSS", "VmHWM", "VmSize", "Threads"):
                if line.startswith(key + ":"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        mem[key.lower()] = int(parts[1])
    return mem


def http_request(
    base_url: str,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def cmd_gate2_http_mcp(args: argparse.Namespace) -> int:
    base_url = args.base_url.rstrip("/")
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 18080
    auth_headers: dict[str, str] = {}
    if args.token:
        auth_headers["Authorization"] = f"Bearer {args.token}"

    # 1. Wait for agentd HTTP readiness and record startup latency
    deadline = time.monotonic() + args.ready_timeout
    ready_ms: float | None = None
    last_err = ""
    while time.monotonic() < deadline:
        try:
            code, _, _ = http_request(base_url, "GET", "/api/v2/health", headers=auth_headers, timeout=1.0)
            if code in (200, 404):
                # Fallback to / if /api/v2/health returned 404
                if code == 404:
                    code2, _, _ = http_request(base_url, "GET", "/", headers=auth_headers, timeout=1.0)
                    require(code2 == 200, f"GET / returned {code2}")
                now_ns = time.monotonic_ns()
                ready_ms = round((now_ns - args.start_ns) / 1_000_000.0, 2) if args.start_ns > 0 else 0.0
                break
        except Exception as exc:
            last_err = str(exc)
            time.sleep(0.02)
    require(ready_ms is not None, f"zte-agentd failed to become ready on {base_url}: {last_err}")

    report: dict[str, object] = {"base_url": base_url, "startup_latency_ms": ready_ms}

    # 2. Cockpit PWA GET / (gzipped < 150 KiB)
    code, hdrs, raw = http_request(
        base_url, "GET", "/", headers={**auth_headers, "Accept-Encoding": "gzip"}
    )
    require(code == 200, f"Cockpit GET / expected 200, got {code}")
    wire_bytes = len(raw)
    if hdrs.get("content-encoding", "").lower() == "gzip" or raw[:2] == b"\x1f\x8b":
        html = gzip.decompress(raw).decode("utf-8", "replace")
        gzip_bytes = wire_bytes
    else:
        html = raw.decode("utf-8", "replace")
        gzip_bytes = len(gzip.compress(raw))
    require(gzip_bytes < 150 * 1024, f"Cockpit / gzipped size {gzip_bytes} B >= 150 KiB")
    require("<html" in html.lower() or "<!doctype html" in html.lower(), "Cockpit / did not return HTML")
    report["cockpit_root"] = {"status": code, "wire_bytes": wire_bytes, "gzip_bytes": gzip_bytes}

    # 3. GET /api/v2/xray and /api/v2/memory
    for ep in ("/api/v2/xray", "/api/v2/memory"):
        code, _, body = http_request(base_url, "GET", ep, headers=auth_headers)
        require(code == 200, f"GET {ep} expected 200, got {code}: {body[:200]!r}")
        payload = json.loads(body.decode("utf-8"))
        require(isinstance(payload, dict), f"GET {ep} did not return JSON object")
        report[ep] = {"status": code, "keys": sorted(payload.keys())[:12]}

    # 4. SSE GET /api/v2/stream
    conn = http.client.HTTPConnection(host, port, timeout=4.0)
    try:
        sse_hdrs = {**auth_headers, "Accept": "text/event-stream"}
        conn.request("GET", "/api/v2/stream", headers=sse_hdrs)
        resp = conn.getresponse()
        require(resp.status == 200, f"SSE /api/v2/stream expected 200, got {resp.status}")
        ctype = resp.getheader("Content-Type", "")
        require("text/event-stream" in ctype.lower(), f"SSE Content-Type mismatch: {ctype!r}")
        sse_data_line = ""
        sse_deadline = time.monotonic() + 3.5
        while time.monotonic() < sse_deadline:
            line = resp.fp.readline(65536).decode("utf-8", "replace").strip()
            if line.startswith("data:"):
                sse_data_line = line
                break
        require(bool(sse_data_line), "SSE /api/v2/stream produced no data: event within 3.5s")
        report["sse_stream"] = {"status": resp.status, "content_type": ctype, "sample_bytes": len(sse_data_line)}
    finally:
        conn.close()

    # 5. MCP JSON-RPC: initialize, tools/list, tools/call (get_pipeline_xray)
    def mcp_call(req_id: int, method: str, params: dict[str, object]) -> dict[str, object]:
        payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).encode("utf-8")
        c, _, b = http_request(
            base_url,
            "POST",
            "/api/v2/mcp",
            body=payload,
            headers={**auth_headers, "Content-Type": "application/json", "Accept": "application/json"},
        )
        require(c == 200, f"MCP {method} expected HTTP 200, got {c}: {b[:300]!r}")
        obj = json.loads(b.decode("utf-8"))
        require("error" not in obj or obj["error"] is None, f"MCP {method} JSON-RPC error: {obj.get('error')}")
        require("result" in obj, f"MCP {method} missing result: {obj}")
        return obj["result"]

    init_res = mcp_call(
        1,
        "initialize",
        {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "zwrt-arm64-qa", "version": "2.0.0"},
        },
    )
    require("protocolVersion" in init_res or "capabilities" in init_res, f"Unexpected MCP initialize result: {init_res}")

    tools_res = mcp_call(2, "tools/list", {})
    tools = tools_res.get("tools", [])
    tool_names = [t.get("name") for t in tools if isinstance(t, dict)]
    require("get_pipeline_xray" in tool_names, f"MCP tools/list missing get_pipeline_xray: {tool_names}")

    xray_call_res = mcp_call(3, "tools/call", {"name": "get_pipeline_xray", "arguments": {}})
    require(
        not xray_call_res.get("isError", False) and bool(xray_call_res.get("content")),
        f"MCP tools/call get_pipeline_xray failed: {xray_call_res}",
    )
    report["mcp"] = {
        "protocolVersion": init_res.get("protocolVersion"),
        "tool_count": len(tool_names),
        "has_get_pipeline_xray": True,
    }

    # 6. Transactional commit confirmed + rollback
    code_cfg, _, cfg_raw = http_request(base_url, "GET", "/api/v2/config", headers=auth_headers)
    require(code_cfg == 200, f"GET /api/v2/config expected 200, got {code_cfg}")
    orig_cfg_text = cfg_raw.decode("utf-8", "replace")

    # Handle either raw TOML or JSON-wrapped { "config_toml": "...", "toml": "..." }
    toml_body = orig_cfg_text
    try:
        parsed_cfg = json.loads(orig_cfg_text)
        if isinstance(parsed_cfg, dict):
            toml_body = parsed_cfg.get("config_toml") or parsed_cfg.get("toml") or parsed_cfg.get("config") or orig_cfg_text
    except json.JSONDecodeError:
        pass

    if isinstance(toml_body, str) and "ZWRT-G100S" in toml_body:
        patched_toml = toml_body.replace("ZWRT-G100S", "ZWRT-TX-TEST", 1)
    elif isinstance(toml_body, str) and "zwrt-g100s" in toml_body:
        patched_toml = toml_body.replace("zwrt-g100s", "zwrt-tx-test", 1)
    else:
        patched_toml = str(toml_body) + "\n# zwrt-tx-test\n"

    commit_payload = json.dumps(
        {
            "timeout_secs": 60,
            "confirm_timeout": 60,
            "hostname": "ZWRT-TX-TEST",
            "config_toml": patched_toml,
            "toml": patched_toml,
        }
    ).encode("utf-8")
    code_commit, _, commit_raw = http_request(
        base_url,
        "POST",
        "/api/v2/config/commit",
        body=commit_payload,
        headers={**auth_headers, "Content-Type": "application/json"},
    )
    require(code_commit == 200, f"POST /api/v2/config/commit expected 200, got {code_commit}: {commit_raw[:300]!r}")
    commit_json = json.loads(commit_raw.decode("utf-8"))

    code_rb, _, rb_raw = http_request(
        base_url,
        "POST",
        "/api/v2/config/rollback",
        body=b"{}",
        headers={**auth_headers, "Content-Type": "application/json"},
    )
    require(code_rb == 200, f"POST /api/v2/config/rollback expected 200, got {code_rb}: {rb_raw[:300]!r}")
    rb_json = json.loads(rb_raw.decode("utf-8"))
    report["tx_commit_rollback"] = {"commit": commit_json, "rollback": rb_json}

    # 7. Sample live ARM64 PSS / RSS after all traffic
    if args.pid > 0:
        report["memory"] = read_proc_memory_kib(args.pid)

    out_text = json.dumps(report, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(out_text + "\n")
    print(out_text)
    return 0


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_meta = sub.add_parser("fwtool-metadata", help="Emit OpenWrt-compatible fwtool JSON metadata")
    p_meta.add_argument("--board", required=True, choices=sorted(BOARDS.keys()))
    p_meta.add_argument("--version", default="2.0.0")
    p_meta.add_argument("--revision", default="2.0.0")
    p_meta.add_argument("--dist", default="ZWRT-OS")

    p_app = sub.add_parser("fwtool-append", help="Append fwtool FWIMAGE_INFO trailer to tar image")
    p_app.add_argument("tar_path", type=Path)
    p_app.add_argument("meta_json_path", type=Path)
    p_app.add_argument("output_path", type=Path)

    p_ext = sub.add_parser("fwtool-extract", help="Verify & extract fwtool trailer metadata")
    p_ext.add_argument("bin_path", type=Path)

    p_fit = sub.add_parser("verify-fit", help="Verify FIT kernel image and embedded board DTB")
    p_fit.add_argument("fit_path", type=Path)
    p_fit.add_argument("board", choices=sorted(BOARDS.keys()))

    p_libs = sub.add_parser("resolve-libs", help="Compute & copy transitive DT_NEEDED musl libs")
    p_libs.add_argument("stage_dir")
    p_libs.add_argument("search_dirs")
    p_libs.add_argument("--readelf", default="readelf")

    p_km = sub.add_parser("resolve-kmods", help="Compute & copy transitive required kernel modules")
    p_km.add_argument("src_dir")
    p_km.add_argument("dst_dir")
    p_km.add_argument("--mandatory", required=True)
    p_km.add_argument("--optional", default="")
    p_km.add_argument("--exclude", default="")
    p_km.add_argument("--kver", default="")
    p_km.add_argument("--modinfo", default="modinfo")

    p_ver = sub.add_parser("verify-image", help="Gate 1 comprehensive sysupgrade .bin verifier")
    p_ver.add_argument("image")
    p_ver.add_argument("board", choices=sorted(BOARDS.keys()))
    p_ver.add_argument("--unsquashfs", default="")
    p_ver.add_argument("--fwtool", default="")
    p_ver.add_argument("--readelf", default="readelf")
    p_ver.add_argument("--extract-root", default="")
    p_ver.add_argument("--max-bin-mib", type=float, default=26.0)
    p_ver.add_argument("--max-root-mib", type=float, default=18.0)
    p_ver.add_argument("--legacy-v15", action="store_true")

    p_g2 = sub.add_parser("gate2-http-mcp", help="Gate 2 live HTTP/SSE/MCP/tx/memory QA runner")
    p_g2.add_argument("--base-url", required=True)
    p_g2.add_argument("--pid", type=int, default=0)
    p_g2.add_argument("--start-ns", type=int, default=0)
    p_g2.add_argument("--token", default="")
    p_g2.add_argument("--ready-timeout", type=float, default=5.0)
    p_g2.add_argument("--json-out", default="")

    args = parser.parse_args()
    if args.cmd == "fwtool-metadata":
        sys.stdout.write(build_fwtool_metadata_json(args.board, args.version, args.revision, args.dist))
        return 0
    if args.cmd == "fwtool-append":
        n = append_fwtool_metadata(args.tar_path, args.meta_json_path.read_bytes(), args.output_path)
        # Self-verify immediately
        parse_fwtool_trailer(args.output_path.read_bytes())
        print(f"Appended fwtool trailer ({n} bytes) to {args.output_path}")
        return 0
    if args.cmd == "fwtool-extract":
        meta, length = parse_fwtool_trailer(args.bin_path.read_bytes())
        print(json.dumps({"trailer_bytes": length, "metadata": meta}, indent=2))
        return 0
    if args.cmd == "verify-fit":
        info = verify_fit_bytes(args.fit_path.read_bytes(), args.board)
        print(json.dumps(info, indent=2))
        return 0
    if args.cmd == "resolve-libs":
        return cmd_resolve_libs(args)
    if args.cmd == "resolve-kmods":
        return cmd_resolve_kmods(args)
    if args.cmd == "verify-image":
        return cmd_verify_image(args)
    if args.cmd == "gate2-http-mcp":
        return cmd_gate2_http_mcp(args)
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
