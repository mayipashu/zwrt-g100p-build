#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline verification for v1.4.4 gaming low-latency isolation & AQL bundle."""
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
CPUPIN_C = ROOT / "package/zte/zte-core/src/cpupin.c"
ZTE_CORE_SRC = ROOT / "package/zte/zte-core/src"
ZTE_CORE_MK = ROOT / "package/zte/zte-core/Makefile"
LOWLAT_INIT = ROOT / "target/linux/zte/zx279133/base-files/etc/init.d/g100s-lowlat"
HOTPLUG_FW4 = ROOT / "target/linux/zte/zx279133/base-files/etc/hotplug.d/net/99-zte-wifi-fw4"
HOTPLUG_IEEE80211 = ROOT / "target/linux/zte/zx279133/base-files/etc/hotplug.d/ieee80211/99-g100s-lowlat"
HOTPLUG_IFACE = ROOT / "target/linux/zte/zx279133/base-files/etc/hotplug.d/iface/99-g100s-lowlat"
DEFAULTS_95 = ROOT / "target/linux/zte/zx279133/base-files/etc/uci-defaults/95-g100s-17n3-defaults"
SQM_NPU_CFG = ROOT / "package/zte/sqm-npu-policy/files/sqm-npu.config"
CPUPIN_RS = ROOT / "package/zte/zte-rs/crates/zte-npu-ctl/src/cpupin.rs"
LOWLAT_RS = ROOT / "package/zte/zte-rs/crates/zte-npu-ctl/src/lowlat.rs"
PATCH_428 = ROOT / "target/linux/zte/patches-7.3/428-net-zx279133-wifi-woe-offload.patch"


def _mk_proc(proc_root: Path, pid: int, comm: str, cmdline: bytes, tids):
    pdir = proc_root / str(pid)
    (pdir / "task").mkdir(parents=True, exist_ok=True)
    (pdir / "comm").write_text(comm + "\n", encoding="utf-8")
    (pdir / "cmdline").write_bytes(cmdline)
    for tid in tids:
        (pdir / "task" / str(tid)).mkdir(exist_ok=True)


class LowlatBundleTest(unittest.TestCase):
    def test_cpupin_compile_and_proc_matching(self):
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        self.assertIsNotNone(cc, "Need host C compiler for cpupin.c unit test")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness = tmp_path / "harness.c"
            binary = tmp_path / "test_cpupin"
            harness.write_text(
                '#include "zte_core.h"\n'
                'int main(int argc, char **argv) { return zte_cpupin_main(argc, argv); }\n',
                encoding="utf-8",
            )
            subprocess.run(
                [
                    cc,
                    "-std=c11",
                    "-D_GNU_SOURCE",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    f"-I{ZTE_CORE_SRC}",
                    str(CPUPIN_C),
                    str(harness),
                    "-o",
                    str(binary),
                ],
                check=True,
            )

            proc = tmp_path / "proc"
            proc.mkdir()
            _mk_proc(proc, 101, "uhttpd", b"/usr/sbin/uhttpd\0-f\0", [101])
            _mk_proc(proc, 201, "odhcpd", b"/usr/sbin/odhcpd\0", [201, 202, 203, 204])
            # Linux truncates /proc/<pid>/comm to 15 chars ("sqm-npu-autorat")
            _mk_proc(
                proc,
                301,
                "sqm-npu-autorat",
                b"/usr/sbin/sqm-npu-autorate\0--daemon\0",
                [301, 302],
            )
            _mk_proc(proc, 401, "zte-pond", b"/usr/sbin/zte-pond\0", [401, 402])
            _mk_proc(proc, 501, "hostapd", b"/usr/sbin/hostapd\0-s\0", [501])
            _mk_proc(proc, 601, "ksoftirqd/1", b"", [601])

            # 1) Match by full cmdline argv[0] basename ("sqm-npu-autorate") + comm
            res = subprocess.run(
                [
                    str(binary),
                    "--proc-root",
                    str(proc),
                    "--cpu",
                    "0",
                    "--nice",
                    "5",
                    "--comm",
                    "uhttpd,odhcpd,sqm-npu-autorate,zte-pond",
                    "--dry-run",
                    "--verbose",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            lines = res.stdout.splitlines()
            matches = [ln for ln in lines if ln.startswith("match ")]
            self.assertEqual(len(matches), 9, f"Expected 9 matched tids, got: {matches}")
            self.assertIn("match pid=101 tid=101 name=uhttpd cpu=0 nice=5", matches)
            for tid in (201, 202, 203, 204):
                self.assertIn(f"match pid=201 tid={tid} name=odhcpd cpu=0 nice=5", matches)
            for tid in (301, 302):
                self.assertIn(f"match pid=301 tid={tid} name=sqm-npu-autorate cpu=0 nice=5", matches)
            for tid in (401, 402):
                self.assertIn(f"match pid=401 tid={tid} name=zte-pond cpu=0 nice=5", matches)
            self.assertFalse(any("hostapd" in m or "ksoftirqd" in m for m in matches))
            self.assertIn("cpupin: procs=4 tids=9 cpu=0 nice=5", lines[-1])

            # 2) Restore mode: --cpu all --nice 0
            res_all = subprocess.run(
                [
                    str(binary),
                    "--proc-root",
                    str(proc),
                    "--cpu",
                    "all",
                    "--nice",
                    "0",
                    "--comm",
                    "sqm-npu-autorat",
                    "--dry-run",
                    "--verbose",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("match pid=301 tid=301 name=sqm-npu-autorat cpu=all nice=0", res_all.stdout)
            self.assertIn("match pid=301 tid=302 name=sqm-npu-autorat cpu=all nice=0", res_all.stdout)
            self.assertIn("cpupin: procs=1 tids=2 cpu=all nice=0", res_all.stdout)

            # 3) Argument validation rejects bad inputs cleanly
            for bad_args in (
                ["--cpu", "0"],
                ["--comm", "uhttpd", "--cpu", "-1"],
                ["--comm", "uhttpd", "--cpu", "abc"],
                ["--comm", "uhttpd", "--nice", "20"],
                ["--comm", "uhttpd", "--nice", "-21"],
                ["--comm", "uhttpd,"],
                ["--unknown"],
            ):
                bad = subprocess.run([str(binary), *bad_args], capture_output=True, text=True)
                self.assertEqual(bad.returncode, 2, f"Expected rc=2 for {bad_args}, got {bad.returncode}")

    def test_scripts_syntax_and_permissions(self):
        for script in (LOWLAT_INIT, HOTPLUG_FW4, HOTPLUG_IEEE80211, HOTPLUG_IFACE, DEFAULTS_95):
            self.assertTrue(script.is_file(), f"Missing script: {script}")
            mode = stat.S_IMODE(script.stat().st_mode)
            self.assertEqual(mode, 0o755, f"Expected 0755 on {script}, got {oct(mode)}")
            subprocess.run(["sh", "-n", str(script)], check=True)

    def test_lowlat_aql_apply_and_restore(self):
        # FerroOS 3.0 delegates AQL profiles and adaptive hysteresis to pure-Rust zte-lowlat.
        lowlat_rs = LOWLAT_RS.read_text(encoding="utf-8")
        for expected in (
            "(0, 2000, 5000)",
            "(1, 2000, 6000)",
            "(2, 2000, 5000)",
            "(3, 1500, 3000)",
            "Self::Gaming => 12000",
            "(0, 5000, 12000)",
            "(3, 5000, 12000)",
            "Self::Throughput => 24000",
            "pub const ENTER_HYSTERESIS_SEC: u32 = 2;",
            "pub const EXIT_HYSTERESIS_SEC: u32 = 20;",
            "fn irq_plan_and_aql_sysfs_apply_and_uci_rewrite()",
            "fn adaptive_aql_hysteresis_2s_enter_20s_exit_no_flapping()",
        ):
            self.assertIn(expected, lowlat_rs)

        sqm_cfg = SQM_NPU_CFG.read_text(encoding="utf-8")
        self.assertIn("option aql_mode 'auto'", sqm_cfg)

        init_src = LOWLAT_INIT.read_text(encoding="utf-8")
        init_code = "\n".join(ln for ln in init_src.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIn("USE_PROCD=1", init_code)
        self.assertIn('procd_set_param command "$LOWLAT_BIN" daemon', init_code)
        self.assertIn('procd_add_reload_trigger "sqm-npu" "wireless"', init_code)
        self.assertNotIn("sleep ", init_code, "Pure-Rust procd wrapper must have zero shell sleep loops")

    def test_hotplug_defaults_and_hardware_wmm_invariants(self):
        def code_lines(text: str) -> str:
            return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))

        hotplug = HOTPLUG_FW4.read_text(encoding="utf-8")
        self.assertIn("zx279133-pon", hotplug)
        self.assertIn("zte-mld[0-9]*", hotplug)
        self.assertIn("g100s-lowlat", hotplug)
        self.assertIn("notify-wifi-add", hotplug)
        self.assertIn("--fw4-only", hotplug)
        self.assertNotIn("sleep ", code_lines(hotplug), "Pure-Rust hotplug wrapper must have zero shell sleep loops")

        ieee_hotplug = HOTPLUG_IEEE80211.read_text(encoding="utf-8")
        self.assertIn("add|change)", ieee_hotplug)
        self.assertIn('enabled 2>/dev/null', ieee_hotplug)
        self.assertIn('"$LOWLAT_BIN" reload', ieee_hotplug)
        self.assertIn('"$LOWLAT_STOPPED"', ieee_hotplug)
        self.assertNotIn("sleep ", code_lines(ieee_hotplug))

        lowlat_init_src = LOWLAT_INIT.read_text(encoding="utf-8")
        self.assertIn("USE_PROCD=1", lowlat_init_src)
        self.assertIn("start_service()", lowlat_init_src)
        self.assertIn("reload_service()", lowlat_init_src)
        self.assertIn("stop_service()", lowlat_init_src)
        reload_body = lowlat_init_src.split("reload_service() {", 1)[1].split("stop_service() {", 1)[0]
        self.assertNotIn("rm -f", reload_body, "reload_service() must never clear the stopped marker")
        self.assertIn('"$LOWLAT_STOPPED"', reload_body)

        iface_hotplug = HOTPLUG_IFACE.read_text(encoding="utf-8")
        self.assertIn("ifup|ifupdate|reload)", iface_hotplug)
        self.assertIn('enabled 2>/dev/null', iface_hotplug)
        self.assertIn('"$LOWLAT_BIN" reload', iface_hotplug)
        self.assertIn('"$LOWLAT_STOPPED"', iface_hotplug)
        self.assertNotIn("sleep ", code_lines(iface_hotplug))

        lowlat_rs = LOWLAT_RS.read_text(encoding="utf-8")
        for marker in (
            "zx279133-pon",
            "mt7996e",
            "zx-woe",
            "mt76-tx*",
            "FW4_DEBOUNCE_SEC",
            "POST_FW4_REPIN_SEC",
            "MLO_DEGRADED_TRIGGER_SEC",
            "stopped_guard_blocks_reload_and_fw4_only_never_clears_stopped",
        ):
            self.assertIn(marker, lowlat_rs)

        cpupin_rs = CPUPIN_RS.read_text(encoding="utf-8")
        self.assertIn("--kthread-only", cpupin_rs)
        self.assertIn("is_proc_kthread", cpupin_rs)
        self.assertIn("strip_suffix('*')", cpupin_rs)
        self.assertIn("test_prefix_wildcard_and_kthread_only_mt76_tx", cpupin_rs)

        defaults = DEFAULTS_95.read_text(encoding="utf-8")
        self.assertIn("/etc/init.d/g100s-lowlat enable", defaults)
        self.assertIn("/etc/init.d/g100s-lowlat start", defaults)
        # Keep safe performance @ 1200 MHz fixed-rail default cap intact
        self.assertIn("cpufreq.@cpufreq[0].governor='performance'", defaults)
        self.assertIn("cpufreq.@cpufreq[0].maxfreq='1200000'", defaults)

        mk = ZTE_CORE_MK.read_text(encoding="utf-8")
        m_rel = re.search(r"^PKG_RELEASE:=(\d+)$", mk, re.M)
        self.assertIsNotNone(m_rel)
        self.assertGreaterEqual(int(m_rel.group(1)), 21)
        main_c = (ZTE_CORE_SRC / "zte_core_main.c").read_text(encoding="utf-8")
        self.assertIn('{ "cpupin",', main_c)

        # Verify PPU D-17b hardware WMM QoS remains enabled in kernel patch 428
        p428 = PATCH_428.read_text(encoding="utf-8")
        self.assertIn("wifi_wmm_qos = true;", p428)
        self.assertIn("movi r25[5:0], 0x20 (q2 -> AC_VI CS4)", p428)

    def test_lowlat_procd_init_delegates_to_pure_rust_supervisor(self):
        with tempfile.TemporaryDirectory(prefix="lowlat-procd-") as tmp:
            root = Path(tmp)
            call_log = root / "lowlat.log"
            procd_log = root / "procd.log"
            stopped = root / "g100s-lowlat.stopped"
            mock_bin = root / "zte-lowlat"
            mock_bin.write_text(
                f'#!/bin/sh\nprintf "bin:%s\\n" "$*" >> "{call_log}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_bin.chmod(0o755)

            harness = (
                f'LOWLAT_BIN="{mock_bin}"\n'
                f'LOWLAT_STOPPED="{stopped}"\n'
                f'procd_open_instance() {{ printf "open:%s\\n" "$*" >> "{procd_log}"; }}\n'
                f'procd_set_param() {{ printf "param:%s\\n" "$*" >> "{procd_log}"; }}\n'
                f'procd_close_instance() {{ printf "close\\n" >> "{procd_log}"; }}\n'
                f'procd_add_reload_trigger() {{ printf "trigger:%s\\n" "$*" >> "{procd_log}"; }}\n'
                f'. "{LOWLAT_INIT}"\n'
                'is_ram_rescue() { return 1; }\n'
            )

            # 1) stop_service marks stopped and delegates restore to zte-lowlat stop
            subprocess.run(["sh", "-c", harness + "stop_service\n"], check=True, timeout=5)
            self.assertTrue(stopped.exists())
            self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["bin:stop"])

            # 2) reload_service while stopped MUST NOT clear stopped or call zte-lowlat reload
            call_log.write_text("", encoding="utf-8")
            subprocess.run(["sh", "-c", harness + "reload_service\n"], check=True, timeout=5)
            self.assertTrue(stopped.exists())
            self.assertEqual(call_log.read_text(encoding="utf-8"), "")

            # 3) start_service clears stopped and registers procd daemon instance
            subprocess.run(["sh", "-c", harness + "start_service\nservice_triggers\n"], check=True, timeout=5)
            self.assertFalse(stopped.exists())
            procd_lines = procd_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("open:lowlat", procd_lines)
            self.assertIn(f"param:command {mock_bin} daemon", procd_lines)
            self.assertIn("param:respawn 3600 5 5", procd_lines)
            self.assertIn("close", procd_lines)
            self.assertIn("trigger:sqm-npu wireless", procd_lines)

            # 4) reload_service while active delegates to zte-lowlat reload
            subprocess.run(["sh", "-c", harness + "reload_service\n"], check=True, timeout=5)
            self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["bin:reload"])

    def test_iface_hotplug_reapplies_lowlat_after_wan_reconnect(self):
        with tempfile.TemporaryDirectory(prefix="lowlat-iface-") as tmp:
            root = Path(tmp)
            call_log = root / "lowlat.log"
            stopped = root / "g100s-lowlat.stopped"
            mock_init = root / "g100s-lowlat"
            mock_init.write_text(
                '#!/bin/sh\n[ "$1" = "enabled" ] && exit "${LOWLAT_ENABLED:-0}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_init.chmod(0o755)
            mock_bin = root / "zte-lowlat"
            mock_bin.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{call_log}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_bin.chmod(0o755)

            env = dict(
                os.environ,
                LOWLAT_BIN=str(mock_bin),
                LOWLAT_INIT=str(mock_init),
                LOWLAT_STOPPED=str(stopped),
                LOWLAT_ENABLED="0",
            )

            # 1) ifup / ifupdate / reload signal pure-Rust supervisor via zte-lowlat reload
            for action in ("ifup", "ifupdate", "reload"):
                call_log.write_text("", encoding="utf-8")
                subprocess.run(
                    ["sh", str(HOTPLUG_IFACE)],
                    env=dict(env, ACTION=action, INTERFACE="wan"),
                    check=True,
                    timeout=5,
                )
                self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["reload"])

            # 2) Ignored on ifdown, when disabled, or when manually stopped
            call_log.write_text("", encoding="utf-8")
            subprocess.run(["sh", str(HOTPLUG_IFACE)], env=dict(env, ACTION="ifdown", INTERFACE="wan"), check=True, timeout=5)
            subprocess.run(["sh", str(HOTPLUG_IFACE)], env=dict(env, ACTION="ifup", INTERFACE="wan", LOWLAT_ENABLED="1"), check=True, timeout=5)
            stopped.write_text("", encoding="utf-8")
            subprocess.run(["sh", str(HOTPLUG_IFACE)], env=dict(env, ACTION="ifup", INTERFACE="wan"), check=True, timeout=5)
            self.assertEqual(call_log.read_text(encoding="utf-8"), "")

    def test_wifi_fw4_hotplug_delegates_to_pure_rust_supervisor_and_respects_stopped_guard(self):
        with tempfile.TemporaryDirectory(prefix="wifi-fw4-rust-") as tmp:
            root = Path(tmp)
            events_log = root / "events.log"
            stopped = root / "g100s-lowlat.stopped"
            mock_init = root / "g100s-lowlat"
            mock_init.write_text(
                '#!/bin/sh\n[ "$1" = "enabled" ] && exit "${LOWLAT_ENABLED:-0}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_init.chmod(0o755)
            mock_bin = root / "zte-lowlat"
            mock_bin.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{events_log}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_bin.chmod(0o755)

            env = dict(
                os.environ,
                LOWLAT_BIN=str(mock_bin),
                LOWLAT_INIT=str(mock_init),
                LOWLAT_STOPPED=str(stopped),
                LOWLAT_ENABLED="0",
            )

            # 1) Enabled + active WLAN add (including MLO zte-mld0) -> notify-wifi-add
            for iface in ("phy0-ap0", "phy1-ap0", "zte-mld0"):
                subprocess.run(
                    ["sh", str(HOTPLUG_FW4)],
                    env=dict(env, ACTION="add", INTERFACE=iface),
                    check=True,
                    timeout=5,
                )
            self.assertEqual(
                events_log.read_text(encoding="utf-8").splitlines(),
                ["notify-wifi-add", "notify-wifi-add", "notify-wifi-add"],
            )

            # 2) Disabled or manually stopped -> fw4-only (never re-enables lowlat pinning/AQL)
            events_log.write_text("", encoding="utf-8")
            subprocess.run(
                ["sh", str(HOTPLUG_FW4)],
                env=dict(env, ACTION="add", INTERFACE="phy0-ap0", LOWLAT_ENABLED="1"),
                check=True,
                timeout=5,
            )
            stopped.write_text("", encoding="utf-8")
            subprocess.run(
                ["sh", str(HOTPLUG_FW4)],
                env=dict(env, ACTION="add", INTERFACE="phy1-ap0", LOWLAT_ENABLED="0"),
                check=True,
                timeout=5,
            )
            self.assertEqual(
                events_log.read_text(encoding="utf-8").splitlines(),
                ["notify-wifi-add --fw4-only", "notify-wifi-add --fw4-only"],
            )

            # 3) Non-WiFi interfaces or ACTION!=add are ignored
            events_log.write_text("", encoding="utf-8")
            stopped.unlink()
            for action, iface in (("remove", "phy0-ap0"), ("add", "lan1"), ("add", "pon")):
                subprocess.run(
                    ["sh", str(HOTPLUG_FW4)],
                    env=dict(env, ACTION=action, INTERFACE=iface),
                    check=True,
                    timeout=5,
                )
            self.assertEqual(events_log.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
