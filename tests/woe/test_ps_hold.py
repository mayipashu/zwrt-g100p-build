# SPDX-License-Identifier: GPL-2.0-only
"""Exercise mac80211's real txq_hold.h; use --header FILE before packaging."""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
PATCHES = HERE.parents[1] / "package/kernel/mac80211/patches/subsys"


def read_header():
    if os.environ.get("PS_HOLD_HEADER"):
        return Path(os.environ["PS_HOLD_HEADER"]).read_text(encoding="utf-8")

    patches = sorted(PATCHES.glob("383-*.patch"))
    if len(patches) != 1:
        raise ValueError(f"expected one 383-*.patch under {PATCHES}: {patches}")
    lines = patches[0].read_text(encoding="utf-8").splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines)
              if re.match(r"^\+\+\+ (?:b/)?net/mac80211/txq_hold\.h(?:\s|$)", line)]
    if len(starts) != 1:
        raise ValueError(f"expected a unique txq_hold.h in {patches[0]}")
    start = starts[0] + 1
    hunk = re.match(r"^@@ -0,0 \+1(?:,(\d+))? @@", lines[start])
    if not hunk:
        raise ValueError("expected txq_hold.h to be a new file")
    count = int(hunk[1] or 1)
    end = start + 1 + count
    body = lines[start + 1:end]
    if (not count or len(body) != count or any(not s.startswith("+") for s in body)
            or (end < len(lines) and lines[end].startswith(("+", "@@")))):
        raise ValueError("malformed or incomplete txq_hold.h hunk")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'txq_hold.h'
        path.write_text("".join(s[1:] for s in body))
        follow, = PATCHES.glob('384-*.patch')
        delta = follow.read_text().split('+++ b/net/mac80211/txq_hold.h\n', 1)[1]
        change = delta.split('\n--- a/', 1)[0]
        subprocess.run(['patch', '-f', '-F', '0', '-s', 'txq_hold.h'], cwd=tmp,
                       input=change+'\n', text=True, check=True)
        return path.read_text()


class PSHoldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="txq-hold-")
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        (root / "txq_hold.h").write_text(read_header(), encoding="utf-8")
        fixture = (HERE / "ps_hold.c").read_text(encoding="utf-8")
        cls.binaries = {}
        for shift, cma in [(12, True), (16, False)]:
            binary = root / f"hold-{shift}"
            cc = shlex.split(os.environ.get("HOSTCC") or os.environ.get("CC") or "cc")
            cc += ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2",
                   f"-DPAGE_SHIFT={shift}"]
            if cma:
                cc.append("-DCONFIG_CMA=1")
            # Read the fixture on stdin in the temporary directory, so no
            # checkout-local txq_hold.h can shadow the extracted header.
            subprocess.run(cc + ["-x", "c", "-", "-o", str(binary)], cwd=root,
                           text=True, input=fixture, check=True, timeout=30)
            cls.binaries[(shift, cma)] = binary

    def run_case(self, name):
        for (shift, cma), binary in self.binaries.items():
            with self.subTest(page_shift=shift, cma=cma):
                result = subprocess.run([str(binary), name], cwd=binary.parent,
                                        timeout=10, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertTrue(result.stdout.startswith(f"PASS {name} ("), result.stdout)

    def test_fifo_multista_multitid(self):
        self.run_case("normal")

    def test_each_sta_rearms_cleanup_when_empty_to_nonempty(self):
        self.run_case("rearm")

    def test_disabled_peer_nonap_vif_and_control_bypass(self):
        self.run_case("controls")

    def test_disarmed_tid_preserves_fifo_until_empty_except_control(self):
        self.run_case("draining")

    def test_truesize_radio_cap_and_peer_reserve(self):
        self.run_case("limits")

    def test_quarter_ram_cap_and_peer_reserve(self):
        self.run_case("small")

    def test_pressure_one_wakeup_packet_per_sta_and_cma(self):
        self.run_case("pressure")

    def test_cached_pressure_per_sta_hard_caps_and_jiffy_wrap(self):
        self.run_case("cache")

    def test_periodic_pressure_sampling_and_recovery(self):
        self.run_case("sampling")

    def test_disconnect_detaches_before_releasing(self):
        self.run_case("disconnect")

    def test_expiry_wraparound_and_shared_budget(self):
        self.run_case("expiry")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--header", type=Path)
    args, rest = parser.parse_known_args()
    if args.header:
        os.environ["PS_HOLD_HEADER"] = str(args.header.resolve())
    unittest.main(argv=[sys.argv[0], *rest])
