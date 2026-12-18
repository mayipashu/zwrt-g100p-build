# SPDX-License-Identifier: GPL-2.0-only
"""Run with python3 -B -m unittest discover -s tests/release -v."""
import hashlib
import gzip
import json
import lzma
import shutil
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[2] / "tools/g100s-17n3"
VERIFY = runpy.run_path(str(TOOLS / "verify-dual-images.py"))
S, P, N6 = VERIFY["BOARDS"]


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def prepare(self, config):
        source = self.directory / "source.config"
        source.write_text(config)
        return subprocess.run([TOOLS / "prepare-dual-profile.sh", self.directory / "seed", source],
                              capture_output=True, text=True)

    def test_seed(self):
        config = 'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="/opt/custom-go"\n'
        result = self.prepare(config)
        self.assertEqual(result.returncode, 0, result.stderr)
        seed = self.directory / "seed"
        lines = seed.read_text().splitlines()
        self.assertEqual([s for s in lines if s.startswith("CONFIG_TARGET_DEVICE_")],
                         [f"CONFIG_TARGET_DEVICE_zte_zx279133_DEVICE_{b}=y" for b in (S, P, N6)])
        self.assertFalse(any(s.startswith("CONFIG_TARGET_zte_zx279133_DEVICE_") for s in lines))
        for item in (config.strip(), "CONFIG_TARGET_MULTI_PROFILE=y", "CONFIG_SIGNED_PACKAGES=y",
                     "CONFIG_USE_APK=y", "# CONFIG_BUILDBOT is not set",
                     "CONFIG_PACKAGE_kmod-zte-zx279201=y"):
            self.assertEqual(lines.count(item), 1)
        for path in (TOOLS.parents[1] / "configs").glob("g100*.defconfig"):
            for item in path.read_text().splitlines():
                if item.startswith("CONFIG_") and not item.startswith("CONFIG_TARGET_zte_zx279133_DEVICE_"):
                    self.assertIn(item, lines)
        self.assertNotEqual(self.prepare(config).returncode, 0)
        self.assertEqual(seed.read_text().splitlines(), lines)

    def test_no_go_or_unsigned(self):
        for config in ("", 'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="/go"\n# CONFIG_SIGNED_PACKAGES is not set'):
            self.assertNotEqual(self.prepare(config).returncode, 0)
            self.assertFalse((self.directory / "seed").exists())

    def test_checksums(self):
        name = "kernel-7.3.8~abc-r1.apk"
        (self.directory / name).write_bytes(b"abc")
        line = f"{hashlib.sha256(b'abc').hexdigest()}  {name}\n"
        sums = self.directory / "SHA256SUMS.txt"
        sums.write_text(line)
        VERIFY["checksums"](self.directory, {name})
        for bad in ("", line*2, line.replace(name, "../outside"), "0"*64+line[64:]):
            sums.write_text(bad)
            with self.assertRaises(ValueError):
                VERIFY["checksums"](self.directory, {name})

    def test_layout(self):
        for board, env, kernel, size in ((S, 0x300000, 0x1c00000, 0x1d000000),
                                        (P, 0x280000, 0x1700000, 0xd500000),
                                        (N6, 0x300000, 0x1c00000, 0x1d000000)):
            nodes = {"": {"compatible": board.replace("_", ",").encode()+b"\0zte,zx279133\0"}}
            for label, reg in (("kernel", (kernel, 0x1000000)), ("u-boot-env", (env, 0x80000)),
                               ("ubi", (kernel+0x1000000, size))):
                nodes[label] = {"label": label.encode()+b"\0", "reg": struct.pack(">II", *reg)}
            if board == N6:
                tail = {"label": b"reserved\0", "reg": struct.pack(">II", 0x1fc00000, 0x400000)}
                with self.assertRaises(ValueError):
                    VERIFY["check_layout"]({**nodes, "tail": tail}, board, True)
                nodes["tail"] = {**tail, "read-only": b""}
            VERIFY["check_layout"](nodes, board, True)
            nodes.pop("tail", None)
            nodes["ubi"]["compatible"] = b"linux,ubi\0"
            VERIFY["check_layout"](nodes, board, False)
            with self.assertRaises(ValueError):
                VERIFY["check_layout"](nodes, board, True)
            for other in {S, P, N6} - {board}:
                with self.subTest(board=board, other=other), self.assertRaises(ValueError):
                    VERIFY["check_layout"](nodes, other, False)
            nodes["kernel"]["reg"] = b"wrong"
            with self.assertRaises(ValueError):
                VERIFY["check_layout"](nodes, board, False)

    def test_fwtool_profile_and_aliases_are_board_specific(self):
        check = VERIFY["check_metadata"]
        for board, compat in ((S, "2.0"), (P, "1.0"), (N6, "2.0")):
            name = board.replace("_", ",")
            field = "supported_devices" if compat == "1.0" else "new_supported_devices"
            ids = [name, name] + (["zte,zxen-g100s-17n3"] if board == S else [])
            meta = {"compat_version": compat, field: ids,
                    "version": {"target": "zte/zx279133", "board": board}}
            if compat == "2.0":
                meta["supported_devices"] = [" ".join(ids) + " - Image version mismatch: image 2.0"]
            check(meta, board)
            for other in {S, P, N6} - {board}:
                with self.subTest(board=board, other=other), self.assertRaises(ValueError):
                    check(meta, other)
                foreign = other.replace("_", ",")
                for bad in ({field: ids + [foreign]}, {"supported_devices": [foreign]},
                            {"version": {**meta["version"], "board": other}}):
                    with self.subTest(board=board, bad=bad), self.assertRaises(ValueError):
                        check({**meta, **bad}, board)

    @unittest.skipUnless(shutil.which("clang") and shutil.which("dtc"), "Requires clang and dtc")
    def test_compiled_normal_and_transit_dtb(self):
        thermal = runpy.run_path(str(TOOLS.parents[1] / "tests/dataplane/test_thermal.py"))
        include = thermal["bindings"](self.directory)
        for board in (S, P, N6):
            for transit in (False, True):
                stem = "zx279133-" + board.replace("_", "-") + ("-migrate" if transit else "")
                with self.subTest(profile=stem):
                    src = subprocess.check_output(["clang", "-E", "-x", "assembler-with-cpp",
                        "-nostdinc", "-undef", "-P", "-D__DTS__", "-I", include, thermal["DTS"] / (stem + ".dts")])
                    dtb = subprocess.check_output(["dtc", "-q", "-I", "dts", "-O", "dtb", "-"], input=src)
                    nodes = VERIFY["tree"](dtb)
                    VERIFY["check_dtb"](nodes, board, transit)
                    for other in {S, P, N6} - {board}:
                        with self.assertRaises(ValueError):
                            VERIFY["check_dtb"](nodes, other, transit)
                    if board == N6 and transit:
                        with self.assertRaisesRegex(ValueError, "unclaimed"):
                            VERIFY["check_dtb"]({**nodes, "/gpio-leds": {}}, N6, True)

    def test_n6_recovery_and_caldata_gates(self):
        check = VERIFY["check_board_gates"]
        board = b"zte,g100p-17n6"
        rom = {"lib/preinit/05_zte_ubi_overlay_prepare": board, "lib/upgrade/platform.sh": board,
               "lib/upgrade/zte-g100-image.sh": board, VERIFY["OTA_KEY"]: b"pinned",
               "etc/hotplug.d/firmware/11-mt76-caldata": board + b" mount_jffs2_ro /caldata 7680 9379"}
        rescue = {k: v for k, v in rom.items() if k.startswith("lib/")}
        rescue["rom/" + VERIFY["OTA_KEY"]] = b"pinned"
        rescue["usr/bin/usign"] = b"\x7fELF"
        check(N6, rom.__getitem__, rescue)
        for files in (rom, rescue):
            for name in files:
                with self.subTest(path=name), self.assertRaises(ValueError), \
                        patch.dict(files, {name: b"invalid"}):
                    check(N6, rom.__getitem__, rescue)

    def test_datapath_dt(self):
        ph_woe = struct.pack(">I", 49)
        ph_tcf = struct.pack(">I", 50)
        base = {
            "/soc": {},
            "/soc/spi": {},
            "/soc/spi/lan1": {"compatible": b"zte,zx279201\0"},
            "/soc/usb@15008000": {"compatible": b"snps,dwc3\0"},
            "/soc/usb3@15010000": {"compatible": b"snps,dwc3\0"},
            "/soc/pcie@15200000": {"dma-coherent": b""},
            "/reserved-memory/buffer@93000000": {
                "phandle": ph_woe,
                "no-map": b"",
                "reg": struct.pack(">QQ", 0x93000000, 0x02000000),
            },
        }
        g100s = {
            **base,
            "": {"compatible": b"zte,g100s-17n3\0"},
            "/soc/woe": {
                "compatible": b"zte,zx279133-woe\0",
                "zte,g100s-tcf": b"",
                "memory-region": ph_woe + ph_tcf,
            },
            "/reserved-memory/buffer@95000000": {
                "phandle": ph_tcf,
                "no-map": b"",
                "reg": struct.pack(">QQ", 0x95000000, 0x01200000),
            },
        }
        g100p = {
            **base,
            "": {"compatible": b"zte,g100p-17n3-256m\0"},
            "/soc/woe": {
                "compatible": b"zte,zx279133-woe\0",
                "memory-region": ph_woe,
            },
        }
        VERIFY["check_datapath"](g100s)
        VERIFY["check_datapath"](g100p)
        n6 = {**g100p, "": {"compatible": b"zte,g100p-17n6\0zte,zx279133\0"}}
        VERIFY["check_datapath"](n6)
        for inherited in ({"zte,g100s-tcf": b""}, {"zte,tcf-queues": b""},
                          {"memory-region": ph_woe + ph_tcf}):
            with self.subTest(n6=inherited), self.assertRaises(ValueError):
                VERIFY["check_datapath"]({**n6, "/soc/woe": {**n6["/soc/woe"], **inherited}})
        with self.assertRaises(ValueError):
            VERIFY["check_datapath"]({**g100s, "": n6[""]})
        for path, key, bad in (
            ("/soc/spi", "status", b"disabled\0"),
            ("/soc/woe", "status", b"disabled\0"),
            ("/soc/woe", "memory-region", b""),
            ("/soc/woe", "memory-region", ph_woe),
            ("/soc/woe", "memory-region", ph_woe + ph_woe),
            ("/soc/spi/lan1", "compatible", b"wrong\0"),
            ("/soc/usb@15008000", "dma-coherent", b""),
            ("/soc/usb3@15010000", "dma-coherent", b""),
            ("/reserved-memory/buffer@93000000", "phandle", b"other"),
            ("/reserved-memory/buffer@93000000", "reg", struct.pack(">QQ", 0x91000000, 1)),
            ("/reserved-memory/buffer@93000000", "no-map", None),
            ("/reserved-memory/buffer@95000000", "reusable", b""),
            ("/reserved-memory/buffer@95000000", "reg", struct.pack(">QQ", 0x94000000, 0x01200000)),
        ):
            with self.subTest(board="g100s", path=path, key=key), self.assertRaises(ValueError):
                VERIFY["check_datapath"]({**g100s, path: {**g100s[path], key: bad}})
        with self.subTest(case="g100s_missing_tcf"), self.assertRaises(ValueError):
            woe = {k: v for k, v in g100s["/soc/woe"].items() if k != "zte,g100s-tcf"}
            VERIFY["check_datapath"]({**g100s, "/soc/woe": woe})
        with self.subTest(case="g100s_missing_pcie_coherent"), self.assertRaises(ValueError):
            VERIFY["check_datapath"]({**g100s, "/soc/pcie@15200000": {}})
        with self.subTest(case="g100p_unexpected_tcf_prop"), self.assertRaises(ValueError):
            VERIFY["check_datapath"]({**g100p, "/soc/woe": {**g100p["/soc/woe"], "zte,g100s-tcf": b""}})
        with self.subTest(case="g100p_unexpected_tcf_pool"), self.assertRaises(ValueError):
            VERIFY["check_datapath"]({**g100p, "/reserved-memory/buffer@95000000": g100s["/reserved-memory/buffer@95000000"]})
        with self.subTest(case="g100s_pool_overlap"), self.assertRaises(ValueError):
            VERIFY["check_datapath"]({**g100s, "/reserved-memory/overlap": {"reg": struct.pack(">QQ", 0x95100000, 0x1000)}})

    def test_cpufreq_dt(self):
        ph_opp = struct.pack(">I", 77)
        valid = {
            **{f"/opp-table-cpu/opp-{hz}": {"opp-hz": struct.pack(">Q", hz)}
               for hz in (500000000, 688128000, 900000000, 1000000000, 1100000000, 1200000000)},
            "/opp-table-cpu/opp-1300000000": {"status": b"disabled\0"},
            "/opp-table-cpu/opp-1400000000": {"status": b"disabled\0"},
            "/cpus/cpu@0": {"operating-points-v2": ph_opp},
            "/cpus/cpu@1": {"operating-points-v2": ph_opp},
            "/soc/regulator-cpu": {"status": b"disabled\0"},
            "/soc/pwm@14f10000": {"status": b"disabled\0"},
            "/soc/i2c@14f04000": {"status": b"okay\0"},
        }
        VERIFY["check_cpufreq_dt"](valid)
        with self.subTest(case="opp_1200_disabled"), self.assertRaises(ValueError):
            VERIFY["check_cpufreq_dt"]({**valid, "/opp-table-cpu/opp-1200000000": {"status": b"disabled\0"}})
        with self.subTest(case="opp_1300_enabled"), self.assertRaises(ValueError):
            VERIFY["check_cpufreq_dt"]({**valid, "/opp-table-cpu/opp-1300000000": {"status": b"okay\0"}})
        with self.subTest(case="fake_cpu_supply"), self.assertRaises(ValueError):
            VERIFY["check_cpufreq_dt"]({**valid, "/cpus/cpu@0": {"operating-points-v2": ph_opp, "cpu-supply": ph_opp}})
        with self.subTest(case="pwm_enabled"), self.assertRaises(ValueError):
            VERIFY["check_cpufreq_dt"]({**valid, "/soc/pwm@14f10000": {"status": b"okay\0"}})
        with self.subTest(case="i2c1_disabled"), self.assertRaises(ValueError):
            VERIFY["check_cpufreq_dt"]({**valid, "/soc/i2c@14f04000": {"status": b"disabled\0"}})

    def test_debug_npu(self):
        required = b"".join(
            s + b"\0"
            for s in (b"zte_wifi_mld5_add", b"zte_wifi_mld5_remove",
                      b"zte_nppt_wifi_peer_port", b"zte_wifi_mld_add", b"zte_wifi_mld_ps_set",
                      b"zte_wifi_mld_generation", b"zte_wifi_mld_ps_set_gen")
        )
        VERIFY["check_npu"](required + b"parmtype=woe_tx_desc_mode:int\0")
        for symbol in (b"zte_wifi_mld_generation", b"zte_wifi_mld_ps_set_gen"):
            with self.subTest(missing=symbol), self.assertRaises(ValueError):
                VERIFY["check_npu"](required.replace(symbol + b"\0", b""))
        for name in (b"woe_txd_len", b"woe_desc_mode", b"woe_ring_regs"):
            with self.assertRaises(ValueError):
                VERIFY["check_npu"](required + b"parmtype=" + name + b":uint\0")
        with self.assertRaises(ValueError):
            VERIFY["check_npu"](b"parmtype=woe_tx_desc_mode:int\0")

    def test_luci_runtime_dependencies(self):
        helpers = VERIFY["HELPERS"]
        listing = "\n".join(f"-rwxr-xr-x 0/0 100 2026-01-01 00:00 squashfs-root/{p}"
                            for p in (*helpers, VERIFY["CORE"], VERIFY["TTYD_BIN"]))
        listing += "\nlrwxrwxrwx 0/0 14 2026-01-01 00:00 squashfs-root/etc/rc.d/S99ttyd -> ../init.d/ttyd"
        for name in VERIFY["CORE_LINKS"]:
            listing += f"\nlrwxrwxrwx 0/0 8 2026-01-01 00:00 squashfs-root/{name} -> zte-core"
        for name in VERIFY["CORE_REL_LINKS"]:
            listing += f"\nlrwxrwxrwx 0/0 16 2026-01-01 00:00 squashfs-root/{name} -> ../sbin/zte-core"
        files = {name: b"#!/bin/sh\n" for name in helpers}
        elf_hdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + struct.pack("<H", 183) + b"\x00" * 44
        files[VERIFY["CORE"]] = (
            elf_hdr + b"ld-musl-aarch64.so.1 ZTE_RS_ENGINE alarm_loss --if-active "
            b"/var/run/sqm-npu-time-synced oam_churning_cnt cpupin "
            b"zte-wifi7-v2 original_aps_ready offload_summary zcam_used zte-home-stats.json migrate-lowlat.undo"
        )
        files[VERIFY["TTYD_BIN"]] = elf_hdr + b"ld-musl-aarch64.so.1 libwebsockets.so.19"
        files["etc/init.d/ttyd"] += (
            b"USE_PROCD=1\nprocd_add_reload_trigger ttyd\n"
            b'[ -n "$interface" ] || return 1\n'
            b"/usr/libexec/zwrt-ttyd-reload check || exit 1\n"
        )
        files["usr/libexec/zwrt-ttyd-reload"] += b"resolve_logical_device\n/etc/init.d/ttyd reload\n"
        files["usr/libexec/rpcd/luci.zwrt-ttyd"] += b"apply_action listener_available port_conflict\n"
        files["etc/config/ttyd"] = b"config ttyd\n\toption interface '@lan'\n\toption command '/bin/login'\n"
        files["usr/share/ucitrack/zwrt-ttyd.json"] = b'{"config":"ttyd","exec":"/usr/libexec/zwrt-ttyd-reload"}\n'
        files["usr/share/luci/menu.d/luci-app-ttyd.json"] = b'{"admin/services/ttyd":{"title":"Terminal"}}\n'
        files["usr/share/luci/menu.d/zwrt-ttyd.json"] = (
            b'{"admin/services/ttyd/ttyd":{"action":{"type":"view","path":"ttyd/zwrt-term"}},'
            b'"admin/services/ttyd/config":{"action":{"type":"view","path":"ttyd/zwrt-config"}}}\n'
        )
        files["usr/share/rpcd/acl.d/luci-app-ttyd.json"] = b'{"luci-app-ttyd":{"read":{"uci":["ttyd"]}}}\n'
        files["usr/share/rpcd/acl.d/zwrt-ttyd.json"] = (
            b'{"zwrt-ttyd":{"read":{"ubus":{"luci.zwrt-ttyd":["status"]}},'
            b'"write":{"ubus":{"luci.zwrt-ttyd":["apply_action"]}}}}\n'
        )
        files["www/luci-static/resources/view/ttyd/term.js"] = b"return view.extend({});\n"
        files["www/luci-static/resources/view/ttyd/config.js"] = b"m = new form.Map('ttyd');\n"
        files["www/luci-static/resources/view/ttyd/zwrt-term.js"] = b"luci.zwrt-ttyd mixed_content\n"
        files["www/luci-static/resources/view/ttyd/zwrt-config.js"] = b"luci.zwrt-ttyd handleSaveApply\n"
        files["etc/uci-defaults/09_istoreos"] = b"is_zte_g100_router g100s-17n3 g100p-17n3-256m g100p-17n6\n"
        files["etc/init.d/cpufreq"] += b"scaling_max_freq scaling_min_freq 1200000"
        files["etc/init.d/g100s-lowlat"] += b"cpupin aql_txq_limit zx279133-pon"
        files["sbin/cpuinfo"] += b"zx279133_pvt"
        files["etc/hotplug.d/ntp/30-sqm-npu-time-synced"] = b"date +%s > /var/run/sqm-npu-time-synced\n"
        files["etc/config/sqm-npu"] = b"option autorate_reflectors '223.5.5.5 119.29.29.29 114.114.114.114'\n"
        files["etc/hotplug.d/net/99-zte-wifi-fw4"] = b"case \"$INTERFACE\" in phy*-ap*|zte-mld[0-9]*) ;; esac\nzx279133-pon g100s-lowlat\n"
        files["etc/uci-defaults/95-g100s-17n3-defaults"] = (
            b"url=https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v3.0.2/packages.adb\n"
            b"g100s-lowlat zwrt-ttyd-reload ucitrack ksmbd smartd g100s_dns_init\n"
        )
        files["etc/apk/repositories.d/distfeeds.list"] = (
            b"https://downloads.openwrt.org/releases/25.12.6/packages/aarch64_cortex-a53/base/packages.adb\n"
        )
        files["etc/zwrt_version"] = b"3.0.2\n"
        files["usr/share/luci/menu.d/luci-app-zte-home.json"] = b'{"admin/zwrt-home":{"action":{"type":"view","path":"zte-home/index"}}}\n'
        files["www/luci-static/resources/view/network/zte-sqm.js"] = b"range(1,500) range(1,1000)"
        files["etc/modules.d/mt7996e"] = b"mt7996e zte_woe_en=1 zte_mld5_direct=1 zte_mld5_all=1 zte_mld5_mlo=1 zte_mld2=1 zte_mru=1\n"
        mesh = "etc/uci-defaults/96-g100s-wifi-mesh"
        files[mesh] = b"factory_eht160 zte-wifi7 migrate-lowlat json_get_type kind ok ssid=ZWRT encryption=none disabled=0"
        files["etc/uci-defaults/97-g100-zx201-conduit"] = b"network.zx201_conduit"
        old_wpad = b"mld_link_id mld_sta"
        capabilities = (b"dtim_period", b"uapsd_advertisement_enabled", b"mlo_5g_steered", b"mlo_prefer_5ghz")
        files["usr/sbin/wpad"] = b" ".join((old_wpad, *capabilities))
        files["sbin/usteerd"] = b"mld_band_steering link_usable"
        files["etc/init.d/usteer"] = b"mld_band_steering"
        files["www/luci-static/resources/view/network/wireless.js"] = (
            b"Edit radio settings filterHTModesForBand has_active_mlo_on_radio"
        )
        files["usr/lib/lua/luci/controller/store.lua"] = b'entry({"admin", "store"})'
        files["www/luci-static/resources/view/zte-home/index.js"] = b"update_summary hw_flow_pct"
        files["www/luci-static/zwrt/cascade.css"] = b".zwrt-sidebar { width: 222px; }"
        files["www/luci-static/resources/menu-zwrt.js"] = b"/* zwrt menu */"
        files["www/luci-static/resources/view/status/apps.js"] = b"zte-app-icons"
        files["www/luci-static/resources/zte-app-icons/sprite.webp"] = b"RIFF0000WEBP"
        files["www/luci-static/resources/zte-app-icons/apps.json"] = b'{"by_name":{}}'
        files["www/luci-static/resources/preload/zte_home_apps.js"] = b"'use strict';return baseclass.extend({});"
        files["usr/share/sqm-npu/oaf.db"] = b"ZOAF" + b"\x00" * 8192
        check = VERIFY["check_ui_helpers"]
        check(listing, files.__getitem__)
        for missing in (None, *capabilities):
            wpad = files["usr/sbin/wpad"].replace(missing, b"") if missing else old_wpad
            with self.subTest(wpad_missing=missing), self.assertRaisesRegex(ValueError, "usr/sbin/wpad"):
                check(listing, {**files, "usr/sbin/wpad": wpad}.__getitem__)
        for name, marker in ((VERIFY["CORE"], b"migrate-lowlat.undo"), (mesh, b"json_get_type kind ok")):
            stale = {**files, name: files[name].replace(marker, b"")}
            with self.subTest(stale=name), self.assertRaisesRegex(ValueError, "migrat"):
                check(listing, stale.__getitem__)
        for bad in ("usr/share/quickstart/cards.d/zte-apps.json", "etc/modules.d/40-ksmbd",
                    "usr/lib/lua/luci/controller/zte_apps_card.lua",
                    "www/luci-static/argon/css/cascade.css",
                    "www/luci-static/bootstrap/cascade.css"):
            with self.subTest(obsolete=bad), self.assertRaises(ValueError):
                check(listing + "\n-rw-r--r-- 0/0 squashfs-root/" + bad, files.__getitem__)
        for old, new in (("-rwxr-xr-x", "-rw-r--r--"), ("0/0", "1/0"),
                         ("zte-npu-status", "wrong"), ("-rwxr-xr-x", "-rwxrwxrwx"),
                         (" -> zte-core", " -> wrong"),
                         (" -> ../sbin/zte-core", " -> ../sbin/wrong")):
            with self.subTest(case=new), self.assertRaises(ValueError):
                check(listing.replace(old, new, 1), files.__getitem__)
        for name in list(files):
            with self.subTest(missing=name), self.assertRaises(ValueError):
                check(listing, {**files, name: b""}.__getitem__)
        with self.subTest(case="old_woe_only_autoload"), self.assertRaises(ValueError):
            check(listing, {**files, "etc/modules.d/mt7996e": b"mt7996e zte_woe_en=1\n"}.__getitem__)
        with self.subTest(case="wrong_zwrt_version"), self.assertRaises(ValueError):
            check(listing, {**files, "etc/zwrt_version": b"1.5.0\n"}.__getitem__)
        with self.subTest(case="stale_target_distfeeds"), self.assertRaisesRegex(ValueError, "distfeeds.list"):
            bad_distfeeds = (
                files["etc/apk/repositories.d/distfeeds.list"]
                + b"https://downloads.openwrt.org/releases/25.12.6/targets/zte/zx279133/packages/packages.adb\n"
            )
            check(listing, {**files, "etc/apk/repositories.d/distfeeds.list": bad_distfeeds}.__getitem__)
        with self.subTest(case="missing_ota_symlink"), self.assertRaises(ValueError):
            check(listing.replace("usr/sbin/zte-ota -> zte-core", "usr/sbin/zte-ota -> wrong"),
                  files.__getitem__)
        with self.subTest(case="non_exec_ota_rpcd"), self.assertRaises(ValueError):
            check(listing.replace("-rwxr-xr-x 0/0 100 2026-01-01 00:00 squashfs-root/usr/libexec/rpcd/luci.zte-ota",
                                  "-rw-r--r-- 0/0 100 2026-01-01 00:00 squashfs-root/usr/libexec/rpcd/luci.zte-ota"),
                  files.__getitem__)
        with self.subTest(case="missing_s99ttyd"), self.assertRaisesRegex(ValueError, "S99ttyd"):
            check(listing.replace("etc/rc.d/S99ttyd -> ../init.d/ttyd", "etc/rc.d/S99other -> ../init.d/other"),
                  files.__getitem__)
        with self.subTest(case="95_disables_ttyd_init"), self.assertRaisesRegex(ValueError, "must not disable /etc/init.d/ttyd"):
            check(listing, {**files, "etc/uci-defaults/95-g100s-17n3-defaults":
                            files["etc/uci-defaults/95-g100s-17n3-defaults"] + b"/etc/init.d/ttyd disable\n"}.__getitem__)
        with self.subTest(case="wildcard_zwrt_ttyd_acl"), self.assertRaisesRegex(ValueError, "wildcard"):
            check(listing, {**files, "usr/share/rpcd/acl.d/zwrt-ttyd.json":
                            b'{"zwrt-ttyd":{"read":{"ubus":{"*":["*"]}}}}'}.__getitem__)
        files[VERIFY["CORE"]] += b"\nssid=example-MLO"
        with self.assertRaises(ValueError):
            check(listing, files.__getitem__)

    def companion_fixture(self, suffix="", compress=bytes):
        pkg = "kmod-zte-zx279201"
        version = "7.3.8-r1"
        kernel = "7.3.8~" + "a"*32 + "-r1"
        files = {}
        for path in (VERIFY["AUTOLOAD"], VERIFY["BOOT"]):
            files[path] = b"spi-zx279133-ssp\nzx279201\n"
        for name in ("spi-zx279133-ssp", "zx279201"):
            module = b"\x7fELF\0name=" + name.replace("-", "_").encode() + b"\0vermagic=7.3.8 SMP\0"
            files[f"lib/modules/7.3.8/{name}.ko{suffix}"] = compress(module)
        record = f"P:{pkg}\nV:{version}\nD:kernel={kernel}\n"
        for path in files:
            directory, name = path.rsplit("/", 1)
            record += f"F:{directory}\nR:{name}\n"
        files[f"lib/apk/packages/{pkg}.list"] = "".join("/"+p+"\n" for p in files).encode()
        files["lib/apk/db/installed"] = b"P:other\n\n" + record.encode()
        return files, {pkg: version, "kernel": kernel}

    def test_lan1_modules(self):
        formats = [("", bytes), (".gz", gzip.compress), (".xz", lzma.compress)]
        if shutil.which("zstd"):
            formats.append((".zst", lambda data: subprocess.check_output(["zstd", "-qc"], input=data)))
        for suffix, compress in formats:
            with self.subTest(suffix=suffix):
                files, packages = self.companion_fixture(suffix, compress)
                VERIFY["check_companion"](files.__getitem__, packages)

    def test_recovery_lan1(self):
        system, _ = self.companion_fixture()
        ram = dict(system)
        ram[VERIFY["BOOT"]] = b"../modules.d/29-zte-zx279201"
        check = VERIFY["check_rescue_lan1"]
        check(ram, system.__getitem__, "7.3.8")
        for path in (VERIFY["BOOT"], VERIFY["AUTOLOAD"], "lib/modules/7.3.8/zx279201.ko",
                     "lib/modules/7.3.8/spi-zx279133-ssp.ko"):
            with self.subTest(missing=path), self.assertRaises(ValueError):
                check({k: v for k, v in ram.items() if k != path}, system.__getitem__, "7.3.8")
            with self.subTest(mismatch=path), self.assertRaises(ValueError):
                check({**ram, path: ram[path] + b"extra"}, system.__getitem__, "7.3.8")

    def test_lan1_missing_or_invalid(self):
        files, packages = self.companion_fixture()
        for name in files:
            partial = dict(files)
            del partial[name]
            with self.subTest(missing=name), self.assertRaises(KeyError):
                VERIFY["check_companion"](partial.__getitem__, packages)
        for path, old, new in (
            (VERIFY["BOOT"], b"spi-zx279133-ssp\nzx279201", b"zx279201\nspi-zx279133-ssp"),
            (VERIFY["AUTOLOAD"], b"spi-zx279133-ssp\n", b""),
            ("lib/apk/db/installed", b"R:zx279201.ko", b"R:other.ko"),
            ("lib/apk/db/installed", b"kernel=7.3.8", b"kernel=7.3.7"),
            ("lib/apk/packages/kmod-zte-zx279201.list", b"spi-zx279133-ssp", b"other"),
            ("lib/modules/7.3.8/spi-zx279133-ssp.ko", b"name=spi_", b"name=other_"),
        ):
            changed = dict(files)
            changed[path] = changed[path].replace(old, new)
            with self.subTest(path=path, old=old), self.assertRaises(ValueError):
                VERIFY["check_companion"](changed.__getitem__, packages)

    def test_lan1_manifest(self):
        _, packages = self.companion_fixture()
        packages["kernel"] = "7.3.8~" + "a" * 32 + "-r18"
        packages["kmod-zte-zx279201"] = "7.3.8-r18"
        for name, ver in (
            ("kmod-mt7996e", "7.3.8.2026.03.19~39c960c3-r20"),
            ("kmod-zte-npu", "7.3.8-r18"),
            ("kmod-zte-npu-pon", "7.3.8-r18"),
            ("kmod-nf-flow", "7.3.8-r18"),
            ("kmod-nft-offload", "7.3.8-r18"),
            ("kmod-mac80211", "7.3.8.6.18.55-r11"),
            ("wpad-openssl", "2025.08.26-r10"),
            ("usteer", "2025.10.04-r4"),
            ("zte-core", "3.0.2-r32"),
            ("zte-miniolt", "1.0.0-r4"),
            ("kmod-npu-tun", "7.3.8-r18"),
            ("luci-app-zte-home", "3.0.2-r8"),
            ("luci-theme-zwrt", "3.0.2-r7"),
            ("luci-app-zte-pon", "4.0.0-r11"),
            ("luci-app-zte-sqm", "3.0.2-r19"),
            ("luci-app-zte-roam", "1.0.0-r5"),
            ("luci-app-zte-iptv", "2.0.0-r12"),
            ("zte-iptv-omcproxy", "1.0.0-r3"),
            ("sqm-npu-policy", "27"),
            ("zte-pon-tools", "2.1-r15"),
            ("zte-iptv-msd", "1.0.0-r4"),
            ("luci-app-store", "1-r1"), ("usign", "1-r1"), ("curl", "8-r1"), ("ca-bundle", "1-r1"),
            ("btrfs-progs", "1-r1"), ("kmod-fs-btrfs", "7.3.8-r18"),
            ("ksmbd-server", "3.5.3-r1"),
            ("kmod-fs-ksmbd", "7.3.8-r18"),
            ("luci-app-ksmbd", "25.12-r1"),
            ("ttyd", "1.7.7-r1"),
            ("luci-app-ttyd", "25.12-r1"),
            ("luci-i18n-ttyd-zh-cn", "25.12-r1"),
            ("libwebsockets-full", "4.3.3-r1"),
            ("luci-ssl-openssl", "25.12-r1"),
        ):
            packages[name] = ver
        path = self.directory / "mock.manifest"
        path.write_text("".join(f"{n} - {v}\n" for n, v in packages.items()))
        self.assertEqual(VERIFY["manifest"](path), packages)
        for name in ("kernel", "kmod-zte-npu", "kmod-zte-npu-pon", "kmod-zte-zx279201",
                     "kmod-nf-flow", "kmod-nft-offload", "kmod-npu-tun", "kmod-fs-ksmbd",
                     "kmod-fs-btrfs", "kmod-mt7996e", "zte-core", "zte-miniolt", "zte-pon-tools",
                     "luci-app-zte-home", "luci-theme-zwrt", "luci-app-zte-pon", "luci-app-zte-sqm"):
            with self.subTest(stale=name):
                version, release = packages[name].rsplit("-r", 1)
                stale = {**packages, name: f"{version}-r{int(release) - 1}"}
                path.write_text("".join(f"{n} - {v}\n" for n, v in stale.items()))
                with self.assertRaisesRegex(ValueError, f"Stale package {name}:"):
                    VERIFY["manifest"](path)
        for required_v2 in ("luci-app-zte-home", "luci-theme-zwrt", "ksmbd-server", "kmod-fs-ksmbd",
                            "luci-app-ksmbd", "ttyd", "luci-app-ttyd", "luci-i18n-ttyd-zh-cn",
                            "libwebsockets-full", "luci-ssl-openssl"):
            with self.subTest(missing=required_v2):
                path.write_text("".join(f"{n} - {v}\n" for n, v in packages.items() if n != required_v2))
                with self.assertRaisesRegex(ValueError, f"Missing package {required_v2}"):
                    VERIFY["manifest"](path)
        for forbidden in ("quickstart", "luci-app-quickstart", "samba4-server", "unishare",
                          "luci-theme-argon", "luci-theme-bootstrap", "luci-theme-design",
                          "luci-app-argon-config"):
            with self.subTest(forbidden=forbidden):
                bloated = dict(packages, **{forbidden: "1.0.0-r1"})
                path.write_text("".join(f"{n} - {v}\n" for n, v in bloated.items()))
                with self.assertRaisesRegex(ValueError, f"Forbidden legacy package in manifest: {forbidden}"):
                    VERIFY["manifest"](path)
        for feed_only in ("iptables-nft", "ip6tables-nft", "libxtables12", "iptables-mod-extra"):
            with self.subTest(feed_only=feed_only):
                bloated = dict(packages, **{feed_only: "1.8.10-r4"})
                path.write_text("".join(f"{n} - {v}\n" for n, v in bloated.items()))
                with self.assertRaisesRegex(ValueError, f"Feed-only compat package in ROM manifest: {feed_only}"):
                    VERIFY["manifest"](path)
        path.write_text("".join(f"{n} - {v}\n" for n, v in packages.items() if n != "kmod-zte-zx279201"))
        with self.assertRaisesRegex(ValueError, "Missing package kmod-zte-zx279201"):
            VERIFY["manifest"](path)

    def test_feed_key_mismatch(self):
        (self.directory / "public-key.pem").write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "Feed key mismatch"):
            VERIFY["check_feed"](self.directory, "apk", b"expected", {})

    def test_bad_signature_fails_before_index_read(self):
        (self.directory / "public-key.pem").write_bytes(b"expected")
        with patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "apk")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                VERIFY["check_feed"](self.directory, "apk", b"expected", {})
            self.assertEqual(run.call_args.args[0][:3], ["apk", "verify", "--keys-dir"])

    def test_signed_index_does_not_permit_bad_apk(self):
        directory = self.directory
        key = b"test"
        index = directory / "packages.adb"
        package = directory / "kernel-7.apk"
        index.write_bytes(b"index")
        package.write_bytes(b"invalid")
        (directory / "public-key.pem").write_bytes(key)
        (directory / "SHA256SUMS.txt").write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in sorted(directory.iterdir())))
        with patch("subprocess.check_output", return_value=
                   b'{"packages":[{"name":"kernel","version":"7","file-size":7}]}'), \
             patch("subprocess.run", side_effect=[None, subprocess.CalledProcessError(1, "apk")]) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                VERIFY["check_feed"](directory, "apk", key, {"kernel": "7"})
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args.args[0][-1], str(package))
            self.assertNotIn("--allow-untrusted", run.call_args.args[0])

    def test_feed_compat_allowlist_and_strictness(self):
        def make_feed(rows):
            d = Path(tempfile.mkdtemp(dir=self.directory))
            key = b"testkey"
            (d / "public-key.pem").write_bytes(key)
            (d / "packages.adb").write_bytes(b"index")
            for r in rows:
                data = f"apk-{r['name']}".encode()
                r["file-size"] = len(data)
                (d / f"{r['name']}-{r['version']}.apk").write_bytes(data)
            (d / "SHA256SUMS.txt").write_text("".join(
                f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                for p in sorted(d.iterdir())))
            return d, key, json.dumps({"packages": rows}).encode()

        kver = "7.3.8~" + "a" * 32 + "-r13"
        base_rows = [
            {"name": "kernel", "version": kver, "arch": "aarch64_cortex-a53", "depends": []},
            {"name": "kmod-ipt-core", "version": "7.3.8-r13", "arch": "aarch64_cortex-a53",
             "depends": [f"kernel={kver}"]},
            *(
                {"name": pkg, "version": "1.8.10-r4", "arch": "aarch64_cortex-a53", "depends": ["libc"]}
                for pkg in sorted(VERIFY["FEED_COMPAT_PACKAGES"])
            ),
        ]
        d, key, payload = make_feed([dict(r) for r in base_rows])
        with patch("subprocess.check_output", return_value=payload), patch("subprocess.run"):
            VERIFY["check_feed"](d, "apk", key, {"kernel": kver, "kmod-ipt-core": "7.3.8-r13"})

        with self.subTest(case="reject_unlisted_userspace_apk"):
            bad = [dict(r) for r in base_rows] + [
                {"name": "dropbear", "version": "2025.89-r3", "arch": "aarch64_cortex-a53", "depends": ["libc"]}
            ]
            d2, key2, payload2 = make_feed(bad)
            with patch("subprocess.check_output", return_value=payload2), patch("subprocess.run"):
                with self.assertRaisesRegex(ValueError, "Invalid kmod index entry"):
                    VERIFY["check_feed"](d2, "apk", key2, {"kernel": kver})

        with self.subTest(case="reject_wrong_compat_arch"):
            bad = [dict(r) for r in base_rows]
            bad[2]["arch"] = "noarch"
            d3, key3, payload3 = make_feed(bad)
            with patch("subprocess.check_output", return_value=payload3), patch("subprocess.run"):
                with self.assertRaisesRegex(ValueError, "Unexpected compat package metadata"):
                    VERIFY["check_feed"](d3, "apk", key3, {"kernel": kver})

        with self.subTest(case="reject_missing_compat_pkg"):
            short = [dict(r) for r in base_rows if r["name"] != "iptables-nft"]
            d4, key4, payload4 = make_feed(short)
            with patch("subprocess.check_output", return_value=payload4), patch("subprocess.run"):
                with self.assertRaisesRegex(ValueError, "Missing feed compat packages"):
                    VERIFY["check_feed"](d4, "apk", key4, {"kernel": kver})

    def test_rootfs_permissions(self):
        rows = [f"drwxr-xr-x 0/0 0 2026-01-01 00:00 squashfs-root/{d}"
                for d in VERIFY["WORLD_DIRS"]]
        rows += [f"-rw-r--r-- 0/0 10 2026-01-01 00:00 squashfs-root/{f}"
                 for f in VERIFY["WORLD_FILES"]]
        rows.append("drwxr-xr-x 0/0 0 2026-01-01 00:00 squashfs-root/www/luci-static/resources/zte-pon")
        rows.append("-rw-r--r-- 0/0 10 2026-01-01 00:00 squashfs-root/usr/share/rpcd/acl.d/extra.json")
        listing = "\n".join(rows)
        VERIFY["check_rootfs_permissions"](listing)
        with self.subTest(case="usr_share_0700"), self.assertRaisesRegex(ValueError, "Unsafe rootfs directory mode: usr/share"):
            VERIFY["check_rootfs_permissions"](listing.replace("drwxr-xr-x 0/0 0 2026-01-01 00:00 squashfs-root/usr/share\n",
                                                               "drwx------ 0/0 0 2026-01-01 00:00 squashfs-root/usr/share\n"))
        with self.subTest(case="subdir_0700"), self.assertRaisesRegex(ValueError, "Unsafe rootfs subdirectory mode"):
            VERIFY["check_rootfs_permissions"](listing.replace("drwxr-xr-x 0/0 0 2026-01-01 00:00 squashfs-root/www/luci-static/resources/zte-pon",
                                                               "drwx------ 0/0 0 2026-01-01 00:00 squashfs-root/www/luci-static/resources/zte-pon"))
        with self.subTest(case="caldata_0600"), self.assertRaisesRegex(ValueError, "Unsafe rootfs file mode"):
            VERIFY["check_rootfs_permissions"](listing.replace("-rw-r--r-- 0/0 10 2026-01-01 00:00 squashfs-root/etc/hotplug.d/firmware/11-mt76-caldata",
                                                               "-rw------- 0/0 10 2026-01-01 00:00 squashfs-root/etc/hotplug.d/firmware/11-mt76-caldata"))
        with self.subTest(case="extra_acl_0600"), self.assertRaisesRegex(ValueError, "Unsafe LuCI/RPCD metadata mode"):
            VERIFY["check_rootfs_permissions"](listing.replace("-rw-r--r-- 0/0 10 2026-01-01 00:00 squashfs-root/usr/share/rpcd/acl.d/extra.json",
                                                               "-rw------- 0/0 10 2026-01-01 00:00 squashfs-root/usr/share/rpcd/acl.d/extra.json"))


if __name__ == "__main__":
    unittest.main()
