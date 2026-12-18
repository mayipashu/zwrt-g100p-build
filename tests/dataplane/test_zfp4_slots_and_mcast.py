# SPDX-License-Identifier: GPL-2.0-only
"""Verify FerroOS 3.0.0 ZFP V4.0 PPU IRAM slot math, native multicast, #266, and #228 hardening."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ZTE_PATCHES = ROOT / "target/linux/zte/patches-7.3"
MT76_DIR = ROOT / "package/kernel/mt76"


def _apply_header(work, rel_path):
    (work / rel_path).parent.mkdir(parents=True, exist_ok=True)
    for path in sorted(ZTE_PATCHES.glob("*.patch")):
        for block in re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", path.read_bytes()):
            if f"+++ b/{rel_path}\n".encode() not in block:
                continue
            res = subprocess.run(
                ["patch", "-p1", "-f", "-F0"],
                cwd=work,
                input=block,
                capture_output=True,
            )
            if res.returncode:
                raise AssertionError(f"{path.name}: {res.stdout.decode()} {res.stderr.decode()}")
    return (work / rel_path).read_text()


class Zfp4SlotsAndHardeningTests(unittest.TestCase):
    def test_ppu_iram_four_zone_non_overlapping_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            hdr = _apply_header(Path(tmp), "drivers/net/ethernet/zte/zx279133.h")

        defs = {}
        for m in re.finditer(r"^#define\s+(ZFP_[A-Z0-9_]+)\s+(\d+)U?\b", hdr, re.M):
            defs[m.group(1)] = int(m.group(2))

        # Verify MediaTek WOE sub-slots fit cleanly inside their mutually-exclusive overlays.
        low_s, low_e = defs["ZFP_WOE_LOW_OVERLAY_PC"], defs["ZFP_WOE_LOW_OVERLAY_PC"] + defs["ZFP_WOE_LOW_OVERLAY_WORDS"]
        high_s, high_e = defs["ZFP_WOE_HIGH_OVERLAY_PC"], defs["ZFP_WOE_HIGH_OVERLAY_PC"] + defs["ZFP_WOE_HIGH_OVERLAY_WORDS"]
        self.assertEqual(defs["ZFP_WOE_MTK_TX_LOW_PC"], low_s)
        self.assertEqual(defs["ZFP_WOE_MTK_TX_LOW_PC"] + defs["ZFP_WOE_MTK_TX_LOW_WORDS"], defs["ZFP_WOE_MTK_RX_LOW_PC"])
        self.assertLessEqual(defs["ZFP_WOE_MTK_RX_LOW_PC"] + defs["ZFP_WOE_MTK_RX_LOW_WORDS"], low_e)
        self.assertEqual(defs["ZFP_WOE_MTK_TX_EXT_PC"], high_s)
        self.assertEqual(defs["ZFP_WOE_MTK_TX_EXT_PC"] + defs["ZFP_WOE_MTK_TX_EXT_WORDS"], defs["ZFP_WOE_MTK_RX_EXT_PC"])
        self.assertLessEqual(defs["ZFP_WOE_MTK_RX_EXT_PC"] + defs["ZFP_WOE_MTK_RX_EXT_WORDS"], high_e)

        sub_overlays = {
            "ZFP_WOE_MTK_TX_LOW", "ZFP_WOE_MTK_RX_LOW", "ZFP_WOE_MTK_RX_CBR_LOW",
            "ZFP_WOE_QCA_RX_LOW", "ZFP_WOE_MTK_TX_EXT", "ZFP_WOE_MTK_RX_EXT",
            "ZFP_WOE_QCA_TX", "ZFP_WOE_QCA_RX_EXT",
        }
        slots = []
        for k, start in sorted(defs.items()):
            if not k.endswith("_PC"):
                continue
            name = k[:-3]
            if name in sub_overlays:
                continue
            wk = name + "_WORDS"
            if wk in defs:
                slots.append((name, start, start + defs[wk]))
        self.assertGreaterEqual(len(slots), 20, f"Expected >=20 top-level ZFP slot ranges, got {len(slots)}")

        # Strict pairwise non-overlap across all 4 zones, bounded inside 12,208-word IRAM.
        slots.sort(key=lambda item: item[1])
        prev_name, prev_end = None, 0
        for name, start, end in slots:
            self.assertLess(start, end, f"Empty slot {name}")
            self.assertLessEqual(end, 12208, f"Slot {name} exceeds 12,208-word PPU IRAM: {end}")
            if prev_name is not None:
                self.assertGreaterEqual(
                    start, prev_end,
                    f"PPU IRAM overlap: {prev_name} ends at {prev_end} > {name} starts at {start}",
                )
            prev_name, prev_end = name, end

        # Verify Zone E1 RSS anchors match 748 idm_rx_ordered QID patching domain.
        self.assertEqual((defs["ZFP_RSS0_PC"], defs["ZFP_RSS0_WORDS"]), (8192, 268))
        self.assertEqual((defs["ZFP_RSS1_PC"], defs["ZFP_RSS1_WORDS"]), (8460, 276))
        self.assertEqual((defs["ZFP_RSS2_PC"], defs["ZFP_RSS2_WORDS"]), (8736, 172))

    def test_native_mcast_offload_and_fttr_abi_separation(self):
        p740 = ZTE_PATCHES / "740-net-zx279133-native-multicast-offload.patch"
        self.assertTrue(p740.is_file())
        txt = p740.read_text()
        self.assertIn("zx279133-mcast.o", txt)
        self.assertIn("module_param_cb(mcast_offload", txt)
        self.assertIn("zx279133-mcast", txt)
        # Upstream 739 (zte-fttrd) must stay skipped so zwrt-olt 743/744 ABI is preserved.
        self.assertEqual(list(ZTE_PATCHES.glob("739-*.patch")), [])
        self.assertTrue((ZTE_PATCHES / "743-mfd-zx279201-fttr-laser-reset-and-ioctl-allowlist.patch").is_file())
        self.assertTrue((ZTE_PATCHES / "744-net-zx279133-companion-fttr-0702-datapath.patch").is_file())

    def test_topcrm_lock_and_uapi_0x0b_non_collision_and_ipsec_bpool(self):
        p100 = (ZTE_PATCHES / "100-clk-zx279133.patch").read_text()
        self.assertIn("zx279133_topcrm_lock", p100)

        p749 = (ZTE_PATCHES / "749-net-zx279133-dual-wan-binding-and-offload-summary.patch").read_text()
        self.assertIn("static_assert(ZTE_NPU_CTL_IOC_WAN_BINDING != ZTE_NPU_CTL_IOC_MESH_ROAM);", p749)

        with tempfile.TemporaryDirectory() as tmp:
            ipsec = _apply_header(Path(tmp), "drivers/crypto/zte/zx279133-ipsec.c")
        # Every zx_bpool_alloc call must pass the 2nd may_sleep argument (no stale 1-arg calls).
        self.assertEqual(re.findall(r"\bzx_bpool_alloc\(\s*priv\s*\)", ipsec), [])
        self.assertGreaterEqual(len(re.findall(r"\bzx_bpool_alloc\(\s*priv\s*,", ipsec)), 4)

    def test_mt76_woe_228_rapid_wcid_hardening(self):
        p210 = (MT76_DIR / "woe/patches/210-zte-woe-core.patch").read_text()
        self.assertIn("dev->woe_ops->tx_add_buf(dev, q, wcid, txwi, t, &tx_info);", p210)
        self.assertIn("struct mt76_wcid *wcid, void *txwi,", p210)

        woe_c = (MT76_DIR / "woe/zte_woe.c").read_text()
        self.assertIn("idr_find(&target->pktid, pktid) == t->skb", woe_c)
        self.assertIn("cb->wcid = U16_MAX;", woe_c)

        p236 = (MT76_DIR / "woe/patches/236-mt76-harden-wcid-init-and-tx-status-flush.patch").read_text()
        self.assertIn("-\t\trcu_assign_pointer(dev->wcid[wcid->idx], wcid);\n \t\tmt76_wcid_init(wcid, phy->band_idx);\n+\t\trcu_assign_pointer(dev->wcid[wcid->idx], wcid);", p236)
        self.assertIn("+\t\tif (pktid < 0)\n+\t\t\tcb->wcid = U16_MAX;", p236)
        self.assertIn("+\t\tt->skb = NULL;", p236)

        mk = (MT76_DIR / "Makefile").read_text()
        self.assertIn("PKG_RELEASE:=$(if $(CONFIG_TARGET_zte_zx279133),21,3)", mk)

        zte_mk = (ROOT / "target/linux/zte/Makefile").read_text()
        self.assertIn("LINUX_RELEASE:=19", zte_mk)


if __name__ == "__main__":
    unittest.main()
