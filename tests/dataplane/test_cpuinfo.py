# SPDX-License-Identifier: GPL-2.0-only
"""Verify /sbin/cpuinfo prefers zx279133_pvt/zx279132_pvt hwmon over thermal_zone0."""
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CPUINFO = ROOT / "target/linux/zte/zx279133/base-files/sbin/cpuinfo"

ARM64_PROC_CPUINFO = """\
processor\t: 0
BogoMIPS\t: 50.00
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd03
CPU revision\t: 4

processor\t: 1
BogoMIPS\t: 50.00
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd03
CPU revision\t: 4
"""


class CpuinfoTests(unittest.TestCase):
    def _run_cpuinfo(self, *, target="zte/zx279133", hwmons=(), tz0_temp=None, freq_khz=1200000):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            rel = base / "openwrt_release"
            rel.write_text(f"DISTRIB_TARGET='{target}'\n", encoding="utf-8")
            proc = base / "cpuinfo"
            proc.write_text(ARM64_PROC_CPUINFO, encoding="utf-8")
            cpufreq = base / "cpufreq/policy0"
            cpufreq.mkdir(parents=True)
            if freq_khz is not None:
                (cpufreq / "cpuinfo_cur_freq").write_text(f"{freq_khz}\n", encoding="utf-8")
            hwmon = base / "hwmon"
            hwmon.mkdir()
            for idx, (name, temp) in enumerate(hwmons):
                d = hwmon / f"hwmon{idx}"
                d.mkdir()
                (d / "name").write_text(f"{name}\n", encoding="utf-8")
                if temp is not None:
                    (d / "temp1_input").write_text(f"{temp}\n", encoding="utf-8")
            thermal = base / "thermal"
            thermal.mkdir()
            if tz0_temp is not None:
                tz0 = thermal / "thermal_zone0"
                tz0.mkdir()
                (tz0 / "temp").write_text(f"{tz0_temp}\n", encoding="utf-8")

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "LC_ALL": "C",
                "OPENWRT_RELEASE": str(rel),
                "CPUINFO_PATH": str(proc),
                "CPUFREQ_PATH": str(base / "cpufreq"),
                "HWMON_PATH": str(hwmon),
                "THERMAL_PATH": str(thermal),
            }
            return subprocess.run(
                ["sh", str(CPUINFO)],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )

    def test_syntax_and_mode(self):
        self.assertTrue(CPUINFO.is_file())
        mode = stat.S_IMODE(CPUINFO.stat().st_mode)
        self.assertEqual(mode, 0o755, f"Expected 0755 on {CPUINFO}, got {oct(mode)}")
        res = subprocess.run(["sh", "-n", str(CPUINFO)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_prefers_zx279133_pvt_over_thermal_zone0_and_wifi_hwmon(self):
        res = self._run_cpuinfo(
            hwmons=[("thermal_zone0", 61200), ("zx279133_pvt", 48500)],
            tz0_temp=61200,
        )
        self.assertEqual(res.stderr, "")
        self.assertEqual(res.stdout, "ARMv8 Cortex-A53 x 2 (1200MHz, 48.5°C)")

        res2 = self._run_cpuinfo(
            hwmons=[("mt7996_phy0.0", 71000), ("zx279133_pvt", 52300)],
            tz0_temp=60000,
        )
        self.assertEqual(res2.stderr, "")
        self.assertEqual(res2.stdout, "ARMv8 Cortex-A53 x 2 (1200MHz, 52.3°C)")

    def test_prefers_zx279132_pvt(self):
        res = self._run_cpuinfo(
            hwmons=[("mt7915_phy0", 69000), ("zx279132_pvt", 44200)],
            tz0_temp=55000,
        )
        self.assertEqual(res.stderr, "")
        self.assertEqual(res.stdout, "ARMv8 Cortex-A53 x 2 (1200MHz, 44.2°C)")

    def test_falls_back_to_thermal_zone0_when_pvt_missing_or_unreadable(self):
        res = self._run_cpuinfo(
            hwmons=[("zx279133_pvt", None)],
            tz0_temp=57800,
        )
        self.assertEqual(res.stderr, "")
        self.assertEqual(res.stdout, "ARMv8 Cortex-A53 x 2 (1200MHz, 57.8°C)")

        res2 = self._run_cpuinfo(hwmons=[], tz0_temp=51000)
        self.assertEqual(res2.stderr, "")
        self.assertEqual(res2.stdout, "ARMv8 Cortex-A53 x 2 (1200MHz, 51.0°C)")

    def test_no_sensor_graceful_output(self):
        res = self._run_cpuinfo(hwmons=[], tz0_temp=None, freq_khz=1200000)
        self.assertEqual(res.stderr, "")
        self.assertEqual(res.stdout, "ARMv8 Cortex-A53 x 2 (1200MHz)")


if __name__ == "__main__":
    unittest.main()
