#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline release checks. Requires unsquashfs and openssl. --kmods also needs apk v3."""
import argparse
import gzip
import hashlib
import io
import json
import lzma
import re
import struct
import runpy
import time
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path

LIMIT = 15 * 1024 * 1024
KEY = "etc/apk/keys/public-key.pem"
OTA_KEY = "usr/share/zte-ota/keys/release-current.pub"
SOURCE_KEY = Path(__file__).resolve().parents[2] / "package/zte/zte-core/files" / OTA_KEY
VERSION = "3.0.2"
SEQUENCE = 302
FEED_COMPAT_PACKAGES = frozenset({
    "libxtables12", "libip4tc2", "libip6tc2",
    "libiptext0", "libiptext6-0", "libiptext-nft0",
    "xtables-nft", "iptables-nft", "ip6tables-nft",
    "iptables-mod-extra", "iptables-mod-conntrack-extra",
    "iptables-mod-ipopt", "iptables-mod-filter",
})
COMPANION = "kmod-zte-zx279201"
COMPANION_MODULES = ("spi-zx279133-ssp", "zx279201")
AUTOLOAD = "etc/modules.d/29-zte-zx279201"
BOOT = "etc/modules-boot.d/29-zte-zx279201"
HELPERS = ("usr/libexec/rpcd/luci.zte-pon", "usr/libexec/rpcd/luci.zte-ota",
           "usr/libexec/rpcd/luci.zwrt-ttyd", "usr/libexec/zwrt-ttyd-reload",
           "etc/init.d/ttyd",
           "etc/init.d/zte-ota-confirm", "etc/init.d/zte-pond", "etc/init.d/cpufreq",
           "etc/init.d/g100s-lowlat", "sbin/cpuinfo")
TTYD_BIN = "usr/bin/ttyd"
CORE = "usr/sbin/zte-core"
CORE_LINKS = (
    "usr/sbin/sqm-npu-ctl", "usr/sbin/sqm-npu-autorate", "usr/sbin/npu-qos",
    "usr/sbin/cpupin", "usr/sbin/client-limits",
    "usr/sbin/zte-pond", "usr/sbin/zte-ponctl", "usr/sbin/zte-pon-calibrate",
    "usr/sbin/zte-npu-status", "usr/sbin/zte-mru", "usr/sbin/zte-wifi7",
    "usr/sbin/zte-pon-mgr", "usr/sbin/zte-iptv-ctl",
    "usr/sbin/zte-iptv-omcproxy", "usr/sbin/zte-iptv-msd",
    "usr/sbin/zte-ota", "usr/sbin/zwrt-olt",
    "usr/sbin/zte-lowlat", "usr/sbin/zte-diag",
)
CORE_REL_LINKS = (
    "usr/libexec/zx279133-wan-ports",
    "usr/bin/zte-pondctl",
    "usr/bin/pondctl",
    "usr/bin/zx-sec-ctl",
)
WORLD_DIRS = (
    "usr/share", "usr/share/hostap", "usr/share/acl.d", "usr/share/luci", "usr/share/rpcd",
    "usr/share/ucitrack",
    "etc/hotplug.d", "etc/hotplug.d/firmware", "etc/board.d", "etc/rc.d", "etc/sysctl.d",
    "etc/uci-defaults", "lib/preinit", "www", "www/luci-static",
    "www/luci-static/resources/view/zte-pon",
    "www/luci-static/resources/view/ttyd",
)
WORLD_FILES = (
    "etc/zwrt_version", "etc/zwrt_build", "etc/zwrt_sequence",
    "etc/hotplug.d/firmware/11-mt76-caldata", "lib/upgrade/platform.sh",
    "usr/sbin/zwrt-boot-main", "usr/sbin/zwrt-boot-rescue",
    "usr/sbin/zwrt-boot-stock", "usr/sbin/zwrt-env-init-cfg",
    "usr/share/ucitrack/zwrt-ttyd.json",
    "usr/share/luci/menu.d/luci-app-zte-home.json",
    "usr/share/luci/menu.d/luci-app-zte-pon.json",
    "usr/share/luci/menu.d/luci-app-zte-sqm.json",
    "usr/share/luci/menu.d/luci-app-zte-roam.json",
    "usr/share/luci/menu.d/luci-app-ttyd.json",
    "usr/share/luci/menu.d/zwrt-ttyd.json",
    "usr/share/rpcd/acl.d/luci-app-zte-home.json",
    "usr/share/rpcd/acl.d/luci-zte-ota.json",
    "usr/share/rpcd/acl.d/luci-app-zte-pon.json",
    "usr/share/rpcd/acl.d/luci-app-zte-sqm.json",
    "usr/share/rpcd/acl.d/luci-app-zte-roam.json",
    "usr/share/rpcd/acl.d/luci-app-zte-iptv.json",
    "usr/share/rpcd/acl.d/luci-app-ttyd.json",
    "usr/share/rpcd/acl.d/zwrt-ttyd.json",
    "www/luci-static/resources/view/ttyd/term.js",
    "www/luci-static/resources/view/ttyd/config.js",
    "www/luci-static/resources/view/ttyd/zwrt-term.js",
    "www/luci-static/resources/view/ttyd/zwrt-config.js",
)
WORLD_DIR_PREFIXES = ("usr/share/", "www/", "etc/hotplug.d/", "lib/preinit/")
# Device, fwtool compatibility, env offset, kernel offset, UBI size
BOARDS = {
    "zte_g100s-17n3": ("2.0", 0x300000, 0x1c00000, 0x1d000000),
    "zte_g100p-17n3-256m": ("1.0", 0x280000, 0x1700000, 0xd500000),
    "zte_g100p-17n6": ("2.0", 0x300000, 0x1c00000, 0x1d000000),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ota_signing():
    return runpy.run_path(str(Path(__file__).with_name("ota_signing.py")))


# Build profiles and sysupgrade tar members keep the OpenWrt identifiers.
RELEASE_STEMS = {board.replace(",", "_"): stem
                 for board, stem in ota_signing()["ASSET_STEMS"].items()}


def source_public_key(path=SOURCE_KEY):
    require(path.is_file() and not path.is_symlink(), f"Missing or linked release-current.pub: {path}")
    data = path.read_bytes()
    ota_signing()["validate_public_key"](data)
    return data


def check_ota_payload(read, public, expected_build=None):
    build = read("etc/zwrt_build").strip().decode("ascii")
    require(re.fullmatch("[0-9a-f]{40}", build) and build != "0" * 40, "Invalid ROM build ID")
    require(not expected_build or build == expected_build, "Stale ROM build ID")
    require(read("etc/zwrt_sequence").strip() == str(SEQUENCE).encode(), "Invalid ROM release sequence")
    if public is not None:
        actual = read(OTA_KEY)
        validate = ota_signing()["validate_public_key"]
        require(validate(actual) == validate(public), "Wrong OTA public key in ROM")
    return build


def check_signed_channel(path, directory, key, build):
    sig = path.with_name(path.name + ".sig")
    require(0 < path.stat().st_size <= 262144 and 0 < sig.stat().st_size <= 4096, "Bad OTA input length")
    data = path.read_bytes()
    signing = ota_signing()
    signing["verify_bytes"](data, sig.read_bytes(), key)
    manifest = json.loads(data, object_pairs_hook=signing["unique"])
    gen = runpy.run_path(str(Path(__file__).with_name("gen-ota-manifest.py")))
    gen["validate_manifest"](manifest, signed=True)
    require(manifest["schema"] == gen["SCHEMA_VERSION"], "Unexpected OTA manifest schema")
    stable = manifest["channels"]["stable"]
    require(stable and stable["expires_at"] > int(time.time()) and
            (stable["version"], stable["release_sequence"], stable["build_id"]) ==
            (VERSION, SEQUENCE, build), "Stale OTA release")
    require(set(stable["boards"]) == {b.replace("_", ",") for b in BOARDS}, "Wrong OTA board set")
    for board in BOARDS:
        name = RELEASE_STEMS[board] + "-sysupgrade.bin"
        file = directory / name
        row = stable["boards"][board.replace("_", ",")]
        require((row["filename"], row["size"], row["sha256"], row["compat_version"]) ==
                (name, file.stat().st_size, hashlib.sha256(file.read_bytes()).hexdigest(), BOARDS[board][0]),
                f"OTA artifact mismatch: {board}")


def checksums(directory, required):
    seen = set()
    for line in (directory / "SHA256SUMS.txt").read_text().splitlines():
        m = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](?:\./)?([A-Za-z0-9_][A-Za-z0-9_.+~-]*)", line)
        require(m, "Invalid checksum entry")
        digest, name = m.groups()
        path = directory / name
        require(name not in seen and not path.is_symlink(), f"Duplicate or linked file: {name}")
        require(not name.endswith((".pem", ".key")) or name == "public-key.pem",
                f"Unexpected key file: {name}")
        require(hashlib.sha256(path.read_bytes()).hexdigest() == digest.lower(), f"SHA256: {path}")
        seen.add(name)
    require(required <= seen, f"Missing checksums: {sorted(required - seen)}")


def tree(data):
    """Parse inline FIT/DTB nodes without extracting bytes to the filesystem."""
    magic, size, off, strings, _, _, _, _, nstrings, nstruct = struct.unpack_from(">10I", data)
    require(magic == 0xd00dfeed and max(off+nstruct, strings+nstrings) <= size <= len(data),
            "Bad FDT header")
    nodes, stack = {}, []
    end = off + nstruct
    while off + 4 <= end:
        token, = struct.unpack_from(">I", data, off)
        off += 4
        if token == 1:
            stop = data.index(b"\0", off, end)
            name = data[off:stop].decode("ascii")
            require("/" not in name and bool(stack) == bool(name), "Invalid FDT node")
            stack.append(name)
            path = "/".join(stack)
            require(path not in nodes, f"Duplicate FDT node {path}")
            nodes[path] = {}
            off = (stop + 4) & ~3
        elif token == 2:
            require(stack, "Unmatched FDT end node")
            stack.pop()
        elif token == 3:
            length, index = struct.unpack_from(">II", data, off)
            off += 8
            require(stack and index < nstrings and off + length <= end, "Bad FDT property")
            stop = data.index(b"\0", strings+index, strings+nstrings)
            name = data[strings+index:stop].decode("ascii")
            props = nodes["/".join(stack)]
            require(name not in props, "Duplicate FDT property")
            props[name] = data[off:off+length]
            off = (off+length+3) & ~3
        elif token == 9:
            require(not stack and "" in nodes, "Incomplete FDT")
            return nodes
        elif token != 4:
            raise ValueError("Unknown FDT token")
    raise ValueError("No FDT end token")


def check_layout(nodes, board, transit):
    _, env, kernel, size = BOARDS[board]
    compat = board.replace("_", ",").encode()
    require(nodes[""]["compatible"] == compat + b"\0zte,zx279133\0", "DTB board mismatch")
    for label, reg in {"u-boot-env": (env, 0x80000), "kernel": (kernel, 0x1000000),
                       "ubi": (kernel + 0x1000000, size)}.items():
        matches = [v for v in nodes.values() if v.get("label") == label.encode()+b"\0"]
        require(len(matches) == 1 and matches[0]["reg"] == struct.pack(">II", *reg),
                f"{board} partition mismatch: {label}")
    attached = [v.get("label") for v in nodes.values()
                if b"linux,ubi" in v.get("compatible", b"").split(b"\0")]
    require(attached == ([] if transit else [b"ubi\0"]), "Unexpected UBI auto-attach")
    if board == "zte_g100p-17n6":
        tail = [v for v in nodes.values() if v.get("label") == b"reserved\0"]
        if transit:
            require(len(tail) == 1 and tail[0].get("read-only") == b"" and
                    tail[0].get("reg") == struct.pack(">II", 0x1fc00000, 0x400000),
                    "N6 transit must expose the read-only NAND tail")
        else:
            require(not tail, "Unexpected N6 reserved NAND tail")


def check_datapath(nodes):
    def enabled(compatible):
        matches = [(p, v) for p, v in nodes.items()
                   if compatible in v.get("compatible", b"").split(b"\0")]
        require(len(matches) == 1, f"Missing or duplicate {compatible!r}")
        p, v = matches[0]
        while p:
            require(nodes[p].get("status", b"okay\0") in (b"okay\0", b"ok\0"),
                    f"Disabled hardware node: {p}")
            p = p.rsplit("/", 1)[0]
        return v

    enabled(b"zte,zx279201")
    for path in ("/soc/usb@15008000", "/soc/usb3@15010000"):
        node = nodes.get(path)
        require(node and "dma-coherent" not in node,
                f"USB controller must use noncoherent DMA on G100: {path}")
    require("dma-coherent" in nodes.get("/soc/pcie@15200000", {}),
            "Wi-Fi PCIe DMA coherency changed")
    woe = enabled(b"zte,zx279133-woe")
    board = nodes[""]["compatible"].split(b"\0")[0]
    expected = [(0x93000000, 0x2000000)]
    if board == b"zte,g100s-17n3":
        expected.append((0x95000000, 0x1200000))
        require(woe.get("zte,g100s-tcf") == b"", "G100S TCF not selected")
    else:
        require(board in (b"zte,g100p-17n3-256m", b"zte,g100p-17n6") and
                all("zte,g100s-tcf" not in v and "zte,tcf-queues" not in v for v in nodes.values()) and
                "/reserved-memory/buffer@95000000" not in nodes, "TCF outside G100S")
    region = woe.get("memory-region", b"")
    require(len(region) == 4*len(expected), "Wrong WOE pool count")
    seen = set()
    for i, span in enumerate(expected):
        ref = region[4*i:4*i+4]
        require(ref not in seen and int.from_bytes(ref, "big") not in (0, 0xffffffff),
                "Invalid WOE memory reference")
        seen.add(ref)
        pools = [(p,v) for p,v in nodes.items() if v.get("phandle")==ref]
        require(len(pools) == 1 and pools[0][0].startswith("/reserved-memory/") and
                pools[0][1].get("no-map") == b"" and "reusable" not in pools[0][1] and
                pools[0][1].get("reg") == struct.pack(">QQ", *span), "Invalid WOE pool")
        for other, prop in nodes.items():
            if other == pools[0][0] or not other.startswith("/reserved-memory/") or "reg" not in prop:
                continue
            require(len(prop["reg"]) % 16 == 0, "Malformed reserved memory")
            for start, length in struct.iter_unpack(">QQ", prop["reg"]):
                require(start+length <= span[0] or start >= sum(span), "WOE memory overlap")


def check_cpufreq_dt(nodes):
    """Verify fixed-rail 500..1200 MHz OPPs (1300/1400 disabled), no fake PWM DVFS, and optical I2C1 intact."""
    for hz in (500000000, 688128000, 900000000, 1000000000, 1100000000, 1200000000):
        opp = nodes.get(f"/opp-table-cpu/opp-{hz}")
        require(opp is not None, f"Missing CPU OPP node: opp-{hz}")
        require(opp.get("status", b"okay\0") in (b"okay\0", b"ok\0"),
                f"Disabled CPU OPP node: opp-{hz}")
    for hz in (1300000000, 1400000000):
        opp = nodes.get(f"/opp-table-cpu/opp-{hz}")
        require(opp is not None and opp.get("status") == b"disabled\0",
                f"Unsafe fixed-rail CPU OPP must be disabled: opp-{hz}")
    for cpu_path in ("/cpus/cpu@0", "/cpus/cpu@1"):
        cpu = nodes.get(cpu_path)
        require(cpu is not None and "operating-points-v2" in cpu,
                f"Missing operating-points-v2 on {cpu_path}")
        require("cpu-supply" not in cpu,
                f"Unexpected fake cpu-supply on fixed-rail {cpu_path}")
    for disabled_path in ("/soc/regulator-cpu", "/soc/pwm@14f10000"):
        node = nodes.get(disabled_path)
        require(node is not None and node.get("status") == b"disabled\0",
                f"Fixed-rail G100 board must disable {disabled_path}")
    i2c1 = nodes.get("/soc/i2c@14f04000")
    require(i2c1 is not None and i2c1.get("status", b"okay\0") in (b"okay\0", b"ok\0"),
            "Optical I2C1 controller must remain enabled")


def check_thermal(nodes):
    zone = "/thermal-zones/soc-thermal"
    def cell(node, prop):
        raw = nodes.get(node, {}).get(prop, b"")
        require(len(raw) == 4, f"Missing thermal cell: {node}/{prop}")
        return struct.unpack(">I", raw)[0]
    require(cell(zone, "thermal-sensors") == cell("/soc/temperature-sensor@10e70000", "phandle") and
            cell(zone, "polling-delay") == 2000 and
            cell(zone, "polling-delay-passive") == 1000, "Invalid SoC temperature sensor or polling")
    cpu = cell("/cpus/cpu@0", "phandle")
    for index in (0, 1):
        require(cell(f"/cpus/cpu@{index}", "#cooling-cells") == 2, "Missing CPU cooling cells")
    for i, (name, temp, hyst, low, high) in enumerate((
            ("warm", 75000, 5000, 1, 1), ("hot", 82000, 6000, 3, 3),
            ("very-hot", 88000, 8000, 4, 5), ("critical", 100000, 0, 0, 0))):
        trip = zone + "/trips/" + name
        require(cell(trip, "temperature") == temp and cell(trip, "hysteresis") == hyst and
                nodes[trip].get("type") == (b"passive\0" if low else b"critical\0"),
                f"Incorrect thermal threshold: {name}")
        if low:
            link = f"{zone}/cooling-maps/map{i}"
            require(cell(link, "trip") == cell(trip, "phandle") and
                    nodes[link].get("cooling-device") == struct.pack(">III", cpu, low, high),
                    f"Incorrect CPU cooling map: {name}")


def check_dtb(nodes, board, transit):
    check_layout(nodes, board, transit)
    check_datapath(nodes)
    check_cpufreq_dt(nodes)
    check_thermal(nodes)
    if board != "zte_g100p-17n6":
        return
    pon = nodes.get("/soc/ethernet@19000000/pon", {})
    require(pon.get("zte,symmetric-10g-bosa") == b"" and
            pon.get("zte,supported-pon-modes") == b"xgpon\0xgspon\0" + b"10gepon_sym\0",
            "Incorrect N6 optical mode selection")
    require(nodes.get("/aliases", {}).get("i2c0") == b"/soc/i2c@14f03000\0" and
            nodes.get("/soc/i2c@14f03000", {}).get("status") == b"okay\0",
            "N6 optical I2C0 is not enabled")
    eeprom = [v["mediatek,eeprom-file"] for v in nodes.values() if "mediatek,eeprom-file" in v]
    require(eeprom == [b"mediatek/mt7996/g100s-17n3-eeprom.bin\0"], "Wrong MT7993 EEPROM request")
    if transit:
        require(pon.get("status") == b"disabled\0" and "txp-gpios" not in pon and
                not any(p.endswith("/pon-power-hog") for p in nodes) and
                nodes.get("/gpio-leds", {}).get("status") == b"disabled\0",
                "N6 transit must leave optical power, TX and LED lines unclaimed")
    else:
        require(pon.get("status", b"okay\0") == b"okay\0", "Disabled N6 PON port")


def fit(data, board, transit):
    require(0 < len(data) <= LIMIT, "FIT exceeds 15 MiB or empty")
    nodes = tree(data)
    default = nodes["/configurations"]["default"].rstrip(b"\0").decode()
    cfg = nodes["/configurations/" + default]
    require(("ramdisk" in cfg) == transit, "Wrong FIT ramdisk mode")
    parts = {}
    for role in ("kernel", "fdt", "ramdisk") if transit else ("kernel", "fdt"):
        path = "/images/" + cfg[role].rstrip(b"\0").decode()
        node = nodes[path]
        require(node["type"] == (b"flat_dt" if role == "fdt" else role.encode()) + b"\0"
                and node["arch"] == b"arm64\0", "FIT image type/arch mismatch")
        payload = node["data"]
        hashes = [v for k, v in nodes.items() if k.startswith(path + "/hash")]
        require(hashes and payload, f"Missing {role} data/hash")
        for item in hashes:
            algo = item["algo"].rstrip(b"\0").decode()
            require(algo in ("crc32", "sha1", "sha256", "sha384", "sha512"), "Unknown FIT hash")
            digest = (struct.pack(">I", zlib.crc32(payload)) if algo == "crc32"
                      else hashlib.new(algo, payload).digest())
            require(item["value"] == digest, f"Bad FIT hash: {role}/{algo}")
        parts[role] = payload
    check_dtb(tree(parts["fdt"]), board, transit)
    require(parts["kernel"].startswith(b"\x1f\x8b"), "Expected gzip kernel")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    kernel = decoder.decompress(parts.pop("kernel"), 128 << 20)
    require(decoder.eof and not decoder.unused_data, "Truncated or oversized gzip kernel")
    parts["kernel_digest"] = hashlib.sha256(kernel).digest()
    return parts


def transit_info(data, board):
    parts = fit(data, board, True)
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 << 20)
    cpio = decoder.decompress(parts["ramdisk"], max_length=128 << 20)
    require(decoder.eof and not decoder.unused_data, "Truncated or oversized XZ initrd")
    files = {}
    off = 0
    while True:
        require(cpio[off:off+6] == b"070701", "Expected newc initrd")
        size = int(cpio[off+54:off+62], 16)
        count = int(cpio[off+94:off+102], 16)
        off += 110
        require(count and cpio[off+count-1:off+count] == b"\0", "Invalid cpio name")
        name = cpio[off:off+count-1].decode().removeprefix("./")
        off = (off + count + 3) & ~3
        require(off + size <= len(cpio), "Invalid cpio payload")
        if name == "TRAILER!!!":
            break
        if size:
            files[name] = cpio[off:off+size]
        off = (off + size + 3) & ~3
    for name in ("init", "sbin/sysupgrade", "usr/sbin/nandwrite", KEY):
        require(name in files, f"Missing transit {name}")
    return files[KEY], files, parts["kernel_digest"]


def manifest(path):
    packages = {}
    for line in path.read_text().splitlines():
        name, sep, version = line.partition(" - ")
        require(sep and name and version and name not in packages, f"Bad manifest line: {line}")
        packages[name] = version
    for name in ("kernel", COMPANION, "kmod-mt7996e", "kmod-zte-npu", "kmod-zte-npu-pon",
                 "kmod-mac80211", "kmod-nf-flow", "kmod-nft-offload", "wpad-openssl",
                 "usteer", "zte-core", "zte-miniolt",
                 "kmod-npu-tun", "luci-app-zte-home", "luci-theme-zwrt", "luci-app-zte-pon",
                 "luci-app-zte-sqm", "luci-app-zte-roam", "luci-app-zte-iptv",
                 "zte-iptv-omcproxy", "sqm-npu-policy", "zte-pon-tools",
                 "ksmbd-server", "kmod-fs-ksmbd", "luci-app-ksmbd",
                 "ttyd", "luci-app-ttyd", "luci-i18n-ttyd-zh-cn",
                 "libwebsockets-full", "luci-ssl-openssl",
                 "usign", "curl", "ca-bundle", "kmod-fs-btrfs", "btrfs-progs", "luci-app-store"):
        require(name in packages, f"Missing package {name}")
    require(re.fullmatch(r"[0-9.]+~[0-9a-f]{32}-r[0-9]+", packages["kernel"]),
            "Bad kernel ABI version in manifest")
    require("kmod-tun" not in packages, "kmod-tun conflicts with kmod-npu-tun")
    for forbidden in ("quickstart", "luci-app-quickstart", "samba4-server", "unishare",
                      "luci-theme-argon", "luci-theme-bootstrap", "luci-theme-design",
                      "luci-app-argon-config", "luci-i18n-argon-zh-cn",
                      "luci-i18n-argon-config-zh-cn"):
        require(forbidden not in packages, f"Forbidden legacy package in manifest: {forbidden}")
    for feed_only in sorted(FEED_COMPAT_PACKAGES):
        require(feed_only not in packages, f"Feed-only compat package in ROM manifest: {feed_only}")
    # Kernel and in-tree Linux kmods share LINUX_RELEASE (r19 for FerroOS v3.0.0);
    # out-of-tree kmod-mac80211 (PKG_RELEASE:=11) and kmod-mt7996e (PKG_RELEASE:=20)
    # carry their own package release counters.
    for name, minimum in (("kernel", 18), ("kmod-zte-npu", 18), ("kmod-zte-npu-pon", 18),
                          ("kmod-zte-zx279201", 18), ("kmod-nf-flow", 18),
                          ("kmod-nft-offload", 18), ("kmod-npu-tun", 18),
                          ("kmod-fs-ksmbd", 18), ("kmod-fs-btrfs", 18),
                          ("kmod-mt7996e", 20), ("kmod-mac80211", 11), ("wpad-openssl", 10),
                          ("usteer", 4), ("zte-core", 32), ("zte-miniolt", 4),
                          ("zte-pon-tools", 15), ("luci-app-zte-home", 8),
                          ("luci-theme-zwrt", 7),
                          ("luci-app-zte-pon", 11), ("luci-app-zte-sqm", 19),
                          ("luci-app-zte-roam", 5), ("luci-app-zte-iptv", 12),
                          ("zte-iptv-omcproxy", 3), ("sqm-npu-policy", 27),
                          ("zte-iptv-msd", 4)):
        suffix = re.search(r"(?:^|-r)(\d+)$", packages[name])
        require(suffix and int(suffix[1]) >= minimum, f"Stale package {name}: {packages[name]}")
    require(packages["zte-core"].startswith(VERSION + "-r") and
            packages["luci-app-zte-home"].startswith(VERSION + "-r") and
            packages["luci-theme-zwrt"].startswith(VERSION + "-r") and
            packages["luci-app-zte-sqm"].startswith(VERSION + "-r"),
            "Firmware, homepage, theme, SQM and controller are not from one release")
    return packages


def check_ui_helpers(listing, read):
    """An intact script without the executable bit cannot serve LuCI."""
    for name in (*HELPERS, CORE, TTYD_BIN):
        rows = [row.split() for row in listing.splitlines()
                if row.endswith(" squashfs-root/" + name)]
        require(len(rows) == 1 and rows[0][:2] == ["-rwxr-xr-x", "0/0"],
                f"Missing or unsafe LuCI executable: {name}")
    for name in CORE_LINKS:
        rows = [row.split() for row in listing.splitlines()
                if row.endswith(" squashfs-root/" + name + " -> zte-core")]
        require(len(rows) == 1 and rows[0][:2] == ["lrwxrwxrwx", "0/0"],
                f"Missing or incorrect zte-core symlink: {name}")
    for name in CORE_REL_LINKS:
        rows = [row.split() for row in listing.splitlines()
                if row.endswith(" squashfs-root/" + name + " -> ../sbin/zte-core")]
        require(len(rows) == 1 and rows[0][:2] == ["lrwxrwxrwx", "0/0"],
                f"Missing or incorrect zte-core relative symlink: {name}")
    core_bin = read(CORE)
    require(len(core_bin) >= 64 and core_bin[:6] == b"\x7fELF\x02\x01" and
            struct.unpack_from("<H", core_bin, 18)[0] == 183,
            "Invalid aarch64 ELF64 zte-core binary")
    require(b"ld-musl-aarch64.so.1" in core_bin, "zte-core must be dynamically linked against musl")
    require(b"migrate-lowlat.undo" in core_bin, "Missing transactional migrate-lowlat in zte-core")
    for marker in (b"ZTE_RS_ENGINE", b"alarm_loss", b"--if-active",
                   b"/var/run/sqm-npu-time-synced", b"oam_churning_cnt", b"cpupin",
                   b"zte-wifi7-v2", b"original_aps_ready", b"offload_summary", b"zcam_used", b"zte-home-stats.json"):
        require(marker in core_bin, f"Missing Rust/v1.4.4 feature in zte-core: {marker!r}")
    require(b"-MLO" not in core_bin, "Legacy -MLO suffix marker found in zte-core")
    for name in HELPERS:
        require(read(name).startswith(b"#!"), f"Bad interpreter: {name}")
    expected = [b"mt7996e", b"zte_woe_en=1", b"zte_mld5_direct=1",
                b"zte_mld5_all=1", b"zte_mld5_mlo=1", b"zte_mld2=1", b"zte_mru=1"]
    require(read("etc/modules.d/mt7996e").split() == expected,
            "Missing WOE module parameter or unexpected options")
    mesh = read("etc/uci-defaults/96-g100s-wifi-mesh")
    require(b"factory_eht160" in mesh,
            "Missing initial 5 GHz channel width guard")
    require(b"ssid=ZWRT" in mesh and b"encryption=none" in mesh and b"disabled=0" in mesh,
            "Missing fresh-flash default open ZWRT AP bootstrap")
    require(b"zte-wifi7 migrate-lowlat" in mesh and b"json_get_type kind ok" in mesh,
            "Missing managed MLO migration result check")
    require(b"network.zx201_conduit" in read("etc/uci-defaults/97-g100-zx201-conduit"),
            "Missing LAN1 transport migration")
    for path, markers in (("usr/sbin/wpad", (b"mld_link_id", b"mld_sta", b"dtim_period",
                                            b"uapsd_advertisement_enabled", b"mlo_5g_steered",
                                            b"mlo_prefer_5ghz")),
                          ("sbin/usteerd", (b"mld_band_steering", b"link_usable")),
                          ("etc/init.d/usteer", (b"mld_band_steering",))):
        content = read(path)
        require(all(s in content for s in markers), f"Missing per-link support in {path}")
    cpufreq_init = read("etc/init.d/cpufreq")
    require(b"scaling_max_freq" in cpufreq_init and b"scaling_min_freq" in cpufreq_init and
            b"1200000" in cpufreq_init and b"1400000" not in cpufreq_init,
            "CPU 688..1200 MHz policy missing or unsafe cap in cpufreq init")
    require(b"sqm-npu-time-synced" in read("etc/hotplug.d/ntp/30-sqm-npu-time-synced"),
            "Missing RTC-less NTP history hotplug script")
    sqm_cfg = read("etc/config/sqm-npu")
    require(b"114.114.114.114" in sqm_cfg and b"1.1.1.1" not in sqm_cfg,
            "Unexpected SQM default reflectors in etc/config/sqm-npu")
    lowlat_init = read("etc/init.d/g100s-lowlat")
    require(b"cpupin" in lowlat_init and b"aql_txq_limit" in lowlat_init and
            b"zx279133-pon" in lowlat_init,
            "Missing low-latency CPU0 pinning, PON IRQ, or AQL tuning in g100s-lowlat")
    fw4_hotplug = read("etc/hotplug.d/net/99-zte-wifi-fw4")
    require(b"zte-mld[0-9]*" in fw4_hotplug and b"zx279133-pon" in fw4_hotplug and
            b"g100s-lowlat" in fw4_hotplug,
            "Missing zte-mld MLO, PON IRQ, or lowlat reload hook in 99-zte-wifi-fw4")
    defaults_95 = read("etc/uci-defaults/95-g100s-17n3-defaults")
    require(b"kmods/v3.0.2/packages.adb" in defaults_95 and b"g100s-lowlat" in defaults_95,
            "Missing v3.0.2 kmod feed URL or g100s-lowlat enable in 95-g100s-17n3-defaults")
    require(b"/etc/init.d/ttyd disable" not in defaults_95,
            "95-g100s-17n3-defaults must not disable /etc/init.d/ttyd")
    require(b"zwrt-ttyd-reload" in defaults_95 and b"ucitrack" in defaults_95 and
            b"ksmbd" in defaults_95 and b"smartd" in defaults_95 and
            b"g100s_dns_init" in defaults_95,
            "Missing TTYD ucitrack, ksmbd, smartd, or DNS upgrade guard in 95-g100s-17n3-defaults")
    defaults_09 = read("etc/uci-defaults/09_istoreos")
    require(b"is_zte_g100_router" in defaults_09 and b"g100s-17n3" in defaults_09 and
            b"g100p-17n3-256m" in defaults_09 and b"g100p-17n6" in defaults_09,
            "09_istoreos must exempt G100S/G100P from destructive TTYD interface deletion")
    ttyd_bin = read(TTYD_BIN)
    require(len(ttyd_bin) >= 64 and ttyd_bin[:6] == b"\x7fELF\x02\x01" and
            struct.unpack_from("<H", ttyd_bin, 18)[0] == 183,
            "Invalid aarch64 ELF64 ttyd binary")
    require(b"ld-musl-aarch64.so.1" in ttyd_bin and b"libwebsockets.so" in ttyd_bin,
            "ttyd binary missing musl or libwebsockets runtime linkage")
    ttyd_rc = [row.split() for row in listing.splitlines()
               if row.endswith(" squashfs-root/etc/rc.d/S99ttyd -> ../init.d/ttyd")]
    require(len(ttyd_rc) == 1 and ttyd_rc[0][:2] == ["lrwxrwxrwx", "0/0"],
            "Missing or invalid /etc/rc.d/S99ttyd boot symlink")
    ttyd_init = read("etc/init.d/ttyd")
    require(b"USE_PROCD=1" in ttyd_init and b"procd_add_reload_trigger" in ttyd_init and
            b'[ -n "$interface" ] || return 1' in ttyd_init and
            b"/usr/libexec/zwrt-ttyd-reload check || exit 1" in ttyd_init,
            "Invalid or unguarded etc/init.d/ttyd procd trigger script")
    ttyd_cfg = read("etc/config/ttyd")
    require(b"config ttyd" in ttyd_cfg and b"@lan" in ttyd_cfg,
            "Missing default LAN binding in etc/config/ttyd")
    ttyd_reload = read("usr/libexec/zwrt-ttyd-reload")
    require(b"/etc/init.d/ttyd" in ttyd_reload and b"resolve_logical_device" in ttyd_reload,
            "Missing ttyd ucitrack reload helper")
    ttyd_rpcd = read("usr/libexec/rpcd/luci.zwrt-ttyd")
    require(b"apply_action" in ttyd_rpcd and b"listener_available" in ttyd_rpcd and
            b"port_conflict" in ttyd_rpcd,
            "Missing ttyd status/control RPCD helper")
    ttyd_ucitrack = json.loads(read("usr/share/ucitrack/zwrt-ttyd.json").decode("utf-8"))
    require(ttyd_ucitrack.get("config") == "ttyd" and
            ttyd_ucitrack.get("exec") == "/usr/libexec/zwrt-ttyd-reload",
            "Invalid usr/share/ucitrack/zwrt-ttyd.json trigger registration")
    ttyd_menu_stock = json.loads(read("usr/share/luci/menu.d/luci-app-ttyd.json").decode("utf-8"))
    require("admin/services/ttyd" in ttyd_menu_stock,
            "Missing stock luci-app-ttyd menu registration")
    ttyd_menu_zwrt = json.loads(read("usr/share/luci/menu.d/zwrt-ttyd.json").decode("utf-8"))
    require(ttyd_menu_zwrt.get("admin/services/ttyd/ttyd", {}).get("action") ==
            {"type": "view", "path": "ttyd/zwrt-term"} and
            ttyd_menu_zwrt.get("admin/services/ttyd/config", {}).get("action") ==
            {"type": "view", "path": "ttyd/zwrt-config"},
            "Missing or invalid zwrt-ttyd menu override")
    ttyd_acl_stock = json.loads(read("usr/share/rpcd/acl.d/luci-app-ttyd.json").decode("utf-8"))
    require("luci-app-ttyd" in ttyd_acl_stock, "Missing luci-app-ttyd RPCD ACL")
    ttyd_acl_zwrt_raw = read("usr/share/rpcd/acl.d/zwrt-ttyd.json").decode("utf-8")
    require("*" not in ttyd_acl_zwrt_raw, "zwrt-ttyd RPCD ACL must not grant wildcard permissions")
    ttyd_acl_zwrt = json.loads(ttyd_acl_zwrt_raw).get("zwrt-ttyd", {})
    require(ttyd_acl_zwrt.get("read", {}).get("ubus", {}).get("luci.zwrt-ttyd") == ["status"] and
            ttyd_acl_zwrt.get("write", {}).get("ubus", {}).get("luci.zwrt-ttyd") == ["apply_action"],
            "Invalid zwrt-ttyd least-privilege RPCD ACL")
    require(b"view.extend" in read("www/luci-static/resources/view/ttyd/term.js"),
            "Missing stock LuCI ttyd term.js view")
    require(b"form.Map" in read("www/luci-static/resources/view/ttyd/config.js"),
            "Missing stock LuCI ttyd config.js view")
    zwrt_term_js = read("www/luci-static/resources/view/ttyd/zwrt-term.js")
    require(b"luci.zwrt-ttyd" in zwrt_term_js and b"mixed_content" in zwrt_term_js,
            "Missing enhanced LuCI ttyd zwrt-term.js view")
    zwrt_cfg_js = read("www/luci-static/resources/view/ttyd/zwrt-config.js")
    require(b"luci.zwrt-ttyd" in zwrt_cfg_js and b"handleSaveApply" in zwrt_cfg_js,
            "Missing enhanced LuCI ttyd zwrt-config.js view")
    require(b"zx279133_pvt" in read("sbin/cpuinfo"),
            "Missing zx279133_pvt sensor preference in sbin/cpuinfo")
    distfeeds = read("etc/apk/repositories.d/distfeeds.list")
    require(b"/base/packages.adb" in distfeeds and b"/targets/zte/zx279133/" not in distfeeds,
            "ROM distfeeds.list contains 404 targets/zte/zx279133 entry or lacks base feed")
    require(read("etc/zwrt_version").strip() == VERSION.encode(),
            "Missing or unexpected etc/zwrt_version (expected 3.0.2)")
    home_menu = read("usr/share/luci/menu.d/luci-app-zte-home.json")
    require(b'"admin/zwrt-home"' in home_menu and b'"zte-home/index"' in home_menu,
            "Missing or invalid luci-app-zte-home menu descriptor")
    sqm_js = read("www/luci-static/resources/view/network/zte-sqm.js")
    require(b"range(1,500)" in sqm_js and b"range(1,1000)" in sqm_js,
            "Missing autorate inc/dec range guards in zte-sqm.js")
    wireless_ui = read("www/luci-static/resources/view/network/wireless.js")
    require(b"Edit radio settings" in wireless_ui and b"filterHTModesForBand" in wireless_ui and
            b"has_active_mlo_on_radio" in wireless_ui,
            "Missing radio-only edit or 2.4 GHz / MLO guard in LuCI wireless view")
    require(not any(x in listing for x in ("usr/share/quickstart/", "/zte_apps_card.lua",
                    "/zte-apps/card.", "/etc/init.d/quickstart", "/istore_backend.lua")), "Obsolete homepage backend")
    require(not any(x in listing for x in ("www/luci-static/argon/", "www/luci-static/bootstrap/",
                    "www/luci-static/design/", "usr/share/ucode/luci/template/themes/argon/",
                    "usr/share/ucode/luci/template/themes/bootstrap/")),
            "Legacy non-ZWRT theme assets must not be present in ROM")
    theme_css = read("www/luci-static/zwrt/cascade.css")
    theme_menu = read("www/luci-static/resources/menu-zwrt.js")
    require(b"--zwrt-" in theme_css or b"zwrt-sidebar" in theme_css,
            "Missing or invalid luci-theme-zwrt cascade.css")
    require(b"menu" in theme_menu and b"zwrt" in theme_menu.lower(),
            "Missing or invalid luci-theme-zwrt menu-zwrt.js")
    require(not re.search(r"squashfs-root/etc/modules(?:-boot)?\.d/\S*ksmbd", listing),
            "Unconditional ksmbd autoload")
    store = read("usr/lib/lua/luci/controller/store.lua")
    require(b"admin" in store and b"store" in store and b"quickstart/http.sock" not in store,
            "Missing independent app store route")
    home_js = read("www/luci-static/resources/view/zte-home/index.js")
    require(b"update_summary" in home_js and b"hw_flow_pct" in home_js and
            b"zte-apps/card" not in home_js and b"mac-snap" not in home_js,
            "Stale or command-based homepage")
    apps_view = read("www/luci-static/resources/view/status/apps.js")
    require(b"zte-app-icons" in apps_view, "Missing status/apps.js detail view")
    require(read("www/luci-static/resources/zte-app-icons/sprite.webp").startswith(b"RIFF"),
            "Missing or invalid official app icon sprite.webp")
    require(b'"by_name"' in read("www/luci-static/resources/zte-app-icons/apps.json"),
            "Missing or invalid official app icon apps.json")
    stub = read("www/luci-static/resources/preload/zte_home_apps.js")
    require(b"baseclass.extend" in stub and len(stub) <= 128 and b"quickstart" not in stub.lower(),
            "Cached LuCI tabs require the inert compatibility stub")
    oaf_db = read("usr/share/sqm-npu/oaf.db")
    require(oaf_db.startswith(b"ZOAF") and len(oaf_db) >= 8000, "Missing or truncated ZOAF v2 oaf.db")


def check_rootfs_permissions(listing):
    """Non-root daemons (ubusd, jailed hostapd/wpa_supplicant) need traversable system dirs."""
    entries = {}
    for row in listing.splitlines():
        if " squashfs-root/" not in row:
            continue
        head, rel = row.split(" squashfs-root/", 1)
        parts = head.split()
        if len(parts) < 2:
            continue
        path = rel.split(" -> ", 1)[0]
        entries[path] = (parts[0], parts[1])
    for path in WORLD_DIRS:
        mode, owner = entries.get(path, ("", ""))
        require(owner == "0/0" and re.fullmatch(r"dr[w-]xr[w-]xr-x", mode),
                f"Unsafe rootfs directory mode: {path} ({mode} {owner})")
    for path in WORLD_FILES:
        mode, owner = entries.get(path, ("", ""))
        require(owner == "0/0" and re.fullmatch(r"-r[w-][x-]r[w-][x-]r-[x-]", mode),
                f"Unsafe rootfs file mode: {path} ({mode} {owner})")
    for path, (mode, owner) in entries.items():
        if mode.startswith("d") and path.startswith(WORLD_DIR_PREFIXES):
            require(owner == "0/0" and re.fullmatch(r"dr[w-]xr[w-]xr-x", mode),
                    f"Unsafe rootfs subdirectory mode: {path} ({mode} {owner})")
        elif mode.startswith("-") and path.startswith(("usr/share/luci/menu.d/", "usr/share/rpcd/acl.d/")) and path.endswith(".json"):
            require(owner == "0/0" and re.fullmatch(r"-r[w-][x-]r[w-][x-]r-[x-]", mode),
                    f"Unsafe LuCI/RPCD metadata mode: {path} ({mode} {owner})")


def check_metadata(meta, board):
    require(ota_signing()["image_board"](meta) == board.replace("_", ",") and
            meta.get("version", {}).get("board") == board and
            meta["compat_version"] == BOARDS[board][0], "Wrong fwtool target/compatibility")


def sysupgrade(path, board):
    data = path.read_bytes()
    # A newly appended native ucert trailer wraps the metadata. Its CRC is not a signature.
    while len(data) >= 24:
        magic, crc, kind, length = struct.unpack(">4I", data[-16:])
        if kind:
            break
        require(magic == 0x46577830 and 16 < length <= len(data) and
                zlib.crc32(data[:-16]) ^ 0xffffffff == crc, "Bad outer fwtool record")
        data = data[:-length]
    magic, crc, kind, length = struct.unpack(">4I", data[-16:])
    require(magic == 0x46577830 and kind == 0x01000000 and 24 < length <= len(data)
            and zlib.crc32(data[:-16]) ^ 0xffffffff == crc, "Invalid fwtool trailer or CRC")
    meta = json.loads(data[-length+8:-16], object_pairs_hook=ota_signing()["unique"])
    check_metadata(meta, board)
    version = meta["version"]
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        base = "sysupgrade-" + board + "/"
        names = archive.getnames()
        require(all(name == base[:-1] or name.startswith(base) for name in names),
                "Foreign board in sysupgrade tar")
        for name in ("CONTROL", "kernel", "root"):
            require(names.count(base+name) == 1 and archive.getmember(base+name).isfile(),
                    f"Bad tar member: {name}")
        require(archive.extractfile(base+"CONTROL").read().strip() == ("BOARD=" + board).encode(),
                "Wrong sysupgrade CONTROL board")
        root = archive.getmember(base+"root")
        require(data[root.offset_data:root.offset_data+4] == b"hsqs" and
                root.offset_data + root.size <= len(data)-length, "Invalid squashfs")
        parts = fit(archive.extractfile(base+"kernel").read(), board, False)
    def read(name):
        return subprocess.check_output(["unsquashfs", "-processors", "1", "-offset",
                                        str(root.offset_data), "-cat", str(path), name])
    listing = subprocess.check_output(["unsquashfs", "-processors", "1", "-offset",
                                       str(root.offset_data), "-lln", str(path)], text=True)
    check_ui_helpers(listing, read)
    check_rootfs_permissions(listing)
    return version["revision"], read(KEY), read, parts["kernel_digest"]


# The NPU and mt7996e must agree on the generation-fenced PS interface.
MLD_LEASE_SYMBOLS = (b"zte_wifi_mld_generation", b"zte_wifi_mld_ps_set_gen")


def check_npu(module):
    for export in (b"zte_wifi_mld5_add", b"zte_wifi_mld5_remove", b"zte_nppt_wifi_peer_port",
                   b"zte_wifi_mld_add", b"zte_wifi_mld_ps_set", *MLD_LEASE_SYMBOLS):
        require(export + b"\0" in module, f"Missing NPU export: {export!r}")
    for param in (b"woe_txd_len", b"woe_desc_mode", b"woe_ring_regs"):
        require(b"parmtype=" + param + b":" not in module, f"Debug npu.ko: {param.decode()}")


def module_data(path, data):
    if path.endswith(".xz"):
        data = lzma.decompress(data, memlimit=128 << 20)
    elif path.endswith(".gz"):
        data = gzip.decompress(data)
    elif path.endswith(".zst"):
        data = subprocess.check_output(["zstd", "-dqc"], input=data)
    require(data.startswith(b"\x7fELF"), f"Invalid module: {path}")
    return data


def module_path(paths, release, name):
    prefix = f"lib/modules/{release}/{name}.ko"
    matches = [prefix + suffix for suffix in ("", ".gz", ".xz", ".zst")
               if prefix + suffix in paths]
    require(len(matches) == 1, f"Expected one module record for {prefix}")
    return matches[0]


def check_companion(read, packages):
    """Check both APK ownership and the files consumed by early boot kmodloader."""
    installed = read("lib/apk/db/installed").decode().split("\n\n")
    matches = [entry.splitlines() for entry in installed
               if "P:" + COMPANION in entry.splitlines()]
    require(len(matches) == 1, f"Missing or duplicate installed {COMPANION}")
    record = matches[0]
    require("V:" + packages[COMPANION] in record, "Companion version differs from manifest")
    require(any("kernel=" + packages["kernel"] in line[2:].split()
                for line in record if line.startswith("D:")), "Companion kernel ABI mismatch")
    owned = set()
    directory = ""
    for line in record:
        if line.startswith("F:"):
            directory = line[2:]
        elif line.startswith("R:"):
            owned.add(directory + "/" + line[2:])
    listed = {line.lstrip("/") for line in
              read(f"lib/apk/packages/{COMPANION}.list").decode().splitlines()}
    require({AUTOLOAD, BOOT} <= (owned & listed), "Missing companion autoload package records")
    # unsquashfs -cat follows the modules-boot.d symlink within the squashfs.
    for path in (AUTOLOAD, BOOT):
        entries = [s.strip() for s in read(path).decode().splitlines() if s.strip()]
        require(entries == list(COMPANION_MODULES), f"Wrong modules or order in {path}")
    release = packages["kernel"].split("~")[0]
    for name in COMPANION_MODULES:
        path = module_path(owned, release, name)
        require(module_path(listed, release, name) == path, f"APK file list mismatch: {path}")
        module = module_data(path, read(path))
        # Kbuild converts '-' in the module basename to '_' in ELF .modinfo.
        require(b"name=" + name.replace("-", "_").encode() + b"\0" in module and
                b"vermagic=" + release.encode() + b" " in module,
                f"Wrong module identity or kernel release: {path}")


def check_rescue_lan1(files, read, release):
    require(files.get(BOOT) == b"../modules.d/29-zte-zx279201",
            "Recovery image is missing the LAN1 boot link")
    require(files.get(AUTOLOAD) == read(AUTOLOAD),
            "Recovery LAN1 autoload differs from sysupgrade")
    for name in COMPANION_MODULES:
        path = module_path(files, release, name)
        require(module_data(path, files[path]) == module_data(path, read(path)),
                f"Recovery LAN1 module differs from sysupgrade: {name}")


def check_board_gates(board, read, files):
    """The shared rootfs and each rescue image must dispatch this identity."""
    identity = board.replace("_", ",").encode()
    for path in ("lib/preinit/05_zte_ubi_overlay_prepare", "lib/upgrade/platform.sh",
                 "lib/upgrade/zte-g100-image.sh"):
        require(identity in read(path) and identity in files.get(path, b""),
                f"Missing {board} normal or rescue board gate: {path}")
    caldata = read("etc/hotplug.d/firmware/11-mt76-caldata")
    require(all(s in caldata for s in (identity, b"mount_jffs2_ro", b"/caldata", b"7680", b"9379")),
            f"Missing {board} factory EEPROM extraction")
    if board == "zte_g100p-17n6":
        require(files.get("rom/" + OTA_KEY) == read(OTA_KEY) and
                files.get("usr/bin/usign", b"").startswith(b"\x7fELF"),
                "N6 transit signature verification unavailable")


def check_board(directory, board, public=None, expected_build=None, signed=False):
    base = RELEASE_STEMS[board]
    sysfile = directory / (base + "-sysupgrade.bin")
    packages = manifest(directory / (base + ".manifest"))
    revision, key, read, system_kernel = sysupgrade(sysfile, board)
    build = check_ota_payload(read, public, expected_build)
    if signed:
        desc = ota_signing()["verify_image"](sysfile, public)
        require((desc["board"], desc["version"], desc["build_id"], desc["release_sequence"]) ==
                (board.replace("_", ","), VERSION, build, SEQUENCE), "Descriptor does not match ROM")
    check_companion(read, packages)
    transit = directory / (base + "-transit.itb")
    transit_key, files, rescue_kernel = transit_info(transit.read_bytes(), board)
    require(system_kernel == rescue_kernel, "Transit kernel does not match sysupgrade")
    require(key == transit_key, "Transit key does not match sysupgrade")
    check_board_gates(board, read, files)
    # The small wired-only recovery system intentionally omits wireless.
    # Validate the installed Wi-Fi stack in the normal squashfs.
    release = packages["kernel"].split("~")[0]
    check_rescue_lan1(files, read, release)
    for name, pkg in (("mt76", "mt76-core"), ("mt76-connac-lib", "mt76-connac"),
                      ("mt7996e", "mt7996e")):
        listed = {row.lstrip("/") for row in read(f"lib/apk/packages/kmod-{pkg}.list").decode().splitlines()}
        driver = module_path(listed, release, name)
        data = module_data(driver, read(driver))
        require(b"name=" + name.replace("-", "_").encode() + b"\0" in data and
                b"vermagic=" + release.encode() + b" " in data, "Wrong Wi-Fi module: " + name)
        if name == "mt7996e":
            require(b"g100_mld_woe=direct\0" in data and b"g100_mld_woe=trial\0" not in data,
                    "Mismatched MLD direct profile in mt7996e.ko and preserved-config defaults")
            for diagnostic in (b"zte_woe_inject", b"zte_woe_dbg", b"zte_woe_rx_off", b"zte_prof"):
                require(diagnostic not in data, "Experimental RX or profiling control in driver")
            for marker in (b"zte_woe_en:", b"zte_mru:", b"zte,g100s-17n3", b"zte,g100p-17n3-256m",
                           b"zte,g100p-17n6",
                           b"mld5_ptk_ready=%u woe_vport=%u", b"zte_mld5_mlo:",
                           b"zte_mld5_direct:", b"zte_mld5_all:", b"zte_mld2:",
                           b"ps_sync_sleep=%u ps_sync_wake=%u ps_active=%u",
                           b"ps_gate: rx=", b"ps_drain: capped=", b"ps_timing: queue_max_us=",
                           b"wake_suppressed=%u", *(symbol + b"\0" for symbol in MLD_LEASE_SYMBOLS),
                           b"ieee80211_sta_ps_aql_limit\0", b"ieee80211_sta_ps_backlog\0",
                           b"zte_wifi_mld_add\0",
                           b"WOE disabled after reset, using native TX",
                           b"zte_wifi_mld5_add\0", b"zte_wifi_mld5_remove\0"):
                require(marker in data, f"Missing G100 driver feature: {marker!r}")
    module = module_path(files, packages["kernel"].split("~")[0], "npu")
    npu = module_data(module, read(module))
    require(npu == module_data(module, files[module]), "Transit NPU mismatch")
    check_npu(npu)
    require(b"ps_changes=" in npu, "No per-port WOE sleep gate counters")
    require(b"retire_stage=" in npu, "No MLD output retirement diagnostics")
    for file, name in (("mac80211", "mac80211"), ("mt76-core", "mt76")):
        paths = {row.lstrip("/") for row in read(f"lib/apk/packages/kmod-{file}.list").decode().splitlines()}
        path = module_path(paths, release, name)
        require(b"ieee80211_txq_aql_pending\0" in module_data(path, read(path)),
                f"Missing PS airtime interface: {name}")
        if name == "mac80211":
            data = module_data(path, read(path))
            for symbol in (b"ieee80211_sta_ps_aql_limit\0", b"ieee80211_sta_ps_backlog\0"):
                require(symbol in data, f"Missing PS drain interface: {symbol!r}")
    for pkg, modname in (("nf-flow", "nf_flow_table"), ("nft-offload", "nft_flow_offload")):
        listed = {row.lstrip("/") for row in read(f"lib/apk/packages/kmod-{pkg}.list").decode().splitlines()}
        path = module_path(listed, release, modname)
        mod_elf = module_data(path, read(path))
        require(b"BCM-NAT\0" in mod_elf, f"Missing 984 BCM-NAT flowtable coexistence in {modname}.ko")
    return revision, key, packages, system_kernel, build


def check_feed(directory, apk, key, packages):
    index = directory / "packages.adb"
    require(not (directory / "public-key.pem").is_symlink() and
            (directory / "public-key.pem").read_bytes() == key, "Feed key mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "public-key.pem").write_bytes(key)
        subprocess.run([apk, "verify", "--keys-dir", tmp, str(index)], check=True)
    entries = json.loads(subprocess.check_output([apk, "adbdump", "--format", "json", str(index)]))
    versions = {}
    files = {"public-key.pem", "packages.adb"}
    for row in entries["packages"]:
        name, ver = row["name"], row["version"]
        is_kmod = name == "kernel" or name.startswith("kmod-")
        is_compat = name in FEED_COMPAT_PACKAGES
        require(name not in versions and (is_kmod or is_compat)
                and "/" not in name+ver and name != "kmod-tun", "Invalid kmod index entry")
        if name.startswith("kmod-"):
            require("kernel=" + packages["kernel"] in row["depends"], f"ABI mismatch: {name}")
        elif is_compat:
            require(row.get("arch") == "aarch64_cortex-a53" and
                    not any(d.startswith("kernel=") for d in row.get("depends", ())),
                    f"Unexpected compat package metadata: {name}")
        versions[name] = ver
        filename = f"{name}-{ver}.apk"
        require((directory / filename).stat().st_size == row["file-size"], f"Bad size: {filename}")
        files.add(filename)
    for name, ver in packages.items():
        if name == "kernel" or name.startswith("kmod-"):
            require(versions.get(name) == ver, f"Feed vs manifest mismatch: {name}")
    checksums(directory, files)
    signed = sorted(str(directory / f) for f in files if f.endswith(".apk"))
    require(signed and set(signed) == {str(p) for p in directory.glob("*.apk")},
            "Unexpected APK outside the signed index")
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "public-key.pem").write_bytes(key)
        subprocess.run([apk, "verify", "--keys-dir", tmp, *signed], check=True,
                       stdout=subprocess.DEVNULL)
    require(FEED_COMPAT_PACKAGES <= versions.keys(),
            f"Missing feed compat packages: {sorted(FEED_COMPAT_PACKAGES - versions.keys())}")
    print(f"Verified {len(signed)} individual APK signatures")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path, nargs="?")
    parser.add_argument("--check-source-key", action="store_true", help="Validate the offline public key before building")
    parser.add_argument("--require-ota-pubkey", action="store_true", help="Require the pinned release key in all ROMs")
    parser.add_argument("--require-ota-signatures", action="store_true", help="Require signed sysupgrade images and pinned keys")
    parser.add_argument("--ota-manifest", type=Path, help="Verify final signed stable manifest, .sig and all signed artifacts")
    parser.add_argument("--expected-build-id", help="Require the exact source commit in all ROMs")
    parser.add_argument("--kmods", type=Path, help="Signed kmod feed with SHA256SUMS.txt")
    parser.add_argument("--apk", default="apk", help="Host apk v3 executable")
    parser.add_argument("--key-sha256", help="Trusted SHA256 of the DER-encoded APK public key")
    args = parser.parse_args()
    signed = bool(args.require_ota_signatures or args.ota_manifest)
    public = source_public_key() if args.require_ota_pubkey or args.check_source_key or signed else None
    if args.check_source_key:
        require(not args.release and not signed and not args.require_ota_pubkey,
                "--check-source-key is a separate preflight, not release verification")
        print("OTA source public key OK")
        return
    require(args.release is not None, "A release directory is required")
    required = {RELEASE_STEMS[board] + suffix for board in BOARDS
                for suffix in ("-sysupgrade.bin", ".manifest", "-transit.itb")}
    checksums(args.release, required)
    first = None
    for board in BOARDS:
        result = check_board(args.release, board, public, args.expected_build_id, signed)
        require(first is None or first == result, "Boards differ in kernel, revision, key or manifest")
        first = result
        print(f"{board}: sysupgrade, LAN1 modules and boot order, transit, manifest OK")
    _, key, packages, _, build = first
    if args.ota_manifest:
        check_signed_channel(args.ota_manifest, args.release, public, build)
        print("Signed OTA manifest, images and ROM identity OK")
    elif not signed:
        print("Pre-signing build only: OTA signatures NOT verified")
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=key)
    digest = hashlib.sha256(der).hexdigest()
    require(not args.key_sha256 or args.key_sha256.lower() == digest, "Public key pin mismatch")
    print("APK public key DER SHA256:", digest)
    if args.kmods:
        check_feed(args.kmods, args.apk, key, packages)
        print("Signed APK index, kernel dependencies, sizes and checksums OK")
    else:
        print("Feed signature not checked (no --kmods)")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, EOFError, struct.error, lzma.LZMAError,
            tarfile.TarError, subprocess.CalledProcessError) as error:
        sys.exit(f"Verification failed: {error}")
