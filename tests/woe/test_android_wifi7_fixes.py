# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for Android Wi-Fi 6/7 flagship fixes (P1-3, P1-4, P2-2)."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
MT76 = ROOT / "package/kernel/mt76"
WOE = MT76 / "woe"
PATCH_233 = WOE / "patches/233-mt7996-woe-mlo-tx-ba-def-wcid.patch"
ZTE_WOE_C = WOE / "zte_woe.c"
ZTE_MRU_C = WOE / "zte_mru.c"
MT76_MAKEFILE = MT76 / "Makefile"
WIFI_DEVICE_SCHEMA = (
    ROOT
    / "package/network/config/wifi-scripts/files-ucode/usr/share/schema/wireless.wifi-device.json"
)
WIFI_MESH_96 = ROOT / "target/linux/zte/zx279133/base-files/etc/uci-defaults/96-g100s-wifi-mesh"
MRU_HELPER = ROOT / "package/zte/luci-app-zte-sqm/root/usr/sbin/zte-mru"
ARCHIVE = os.environ.get("MT76_ARCHIVE")


def extract_c_function(src: str, name: str) -> str:
    match = re.search(
        r"^(?:static\s+)?(?:int|bool|void)\s+" + re.escape(name) + r"\(.*?^\}",
        src,
        re.M | re.S,
    )
    if not match:
        raise AssertionError(f"Function {name} not found")
    return match.group() + "\n"


def extract_modparams_mt7996e(makefile_text: str) -> list[str]:
    match = re.search(
        r"MODPARAMS\.mt7996e:=\$\(if\s+\$\(filter\s+y,.*?\),([^)]+)\)",
        makefile_text,
        re.S,
    )
    if not match:
        raise AssertionError("MODPARAMS.mt7996e definition not found in mt76/Makefile")
    return match.group(1).strip().split()


class AndroidWifi7FixesTests(unittest.TestCase):
    def test_p1_3_patch_233_structure_and_ordering(self):
        self.assertTrue(PATCH_233.is_file(), f"Missing {PATCH_233}")
        patches = sorted(p.name for p in (WOE / "patches").glob("*.patch"))
        self.assertIn(PATCH_233.name, patches)
        self.assertIn("232-mt76-mt7996-mlo-asymmetric-ps-and-link-select.patch", patches)
        self.assertGreater(
            patches.index(PATCH_233.name),
            patches.index("232-mt76-mt7996-mlo-asymmetric-ps-and-link-select.patch"),
        )

        makefile = MT76_MAKEFILE.read_text()
        self.assertIn("$(call PatchDir,$(PKG_BUILD_DIR),$(CURDIR)/woe/patches,woe/)", makefile)

        patch_text = PATCH_233.read_text()
        self.assertIn("--- a/mt7996/mac.c", patch_text)
        self.assertIn("+++ b/mt7996/mac.c", patch_text)
        self.assertIn("+		struct mt76_wcid *def_wcid = READ_ONCE(wcid->def_wcid) ?: wcid;", patch_text)
        self.assertIn("-		if (!test_bit(0, &wcid->ampdu_state))", patch_text)
        self.assertIn("-			mt7996_zte_woe_check_tx_ba(dev, wcid, 0);", patch_text)
        self.assertIn("+		if (!test_bit(0, &def_wcid->ampdu_state))", patch_text)
        self.assertIn("+			mt7996_zte_woe_check_tx_ba(dev, def_wcid, 0);", patch_text)

    def test_p1_3_zte_woe_guardrails_static(self):
        src = ZTE_WOE_C.read_text()
        fn = extract_c_function(src, "mt7996_zte_woe_check_tx_ba")

        # Guardrail 1: def_wcid normalization across idx, ampdu_state, and rate-limit
        self.assertIn("def_wcid = READ_ONCE(wcid->def_wcid) ?: wcid;", fn)
        self.assertIn("idx = def_wcid->idx;", fn)
        self.assertIn("idx >= MT7996_ZTE_WOE_WTBL_MAX", fn)
        self.assertIn("test_bit(tid, &def_wcid->ampdu_state)", fn)
        self.assertIn("test_and_set_bit(tid, &def_wcid->ampdu_state)", fn)
        self.assertIn("clear_bit(tid, &def_wcid->ampdu_state)", fn)
        self.assertNotIn("&wcid->ampdu_state", fn)
        self.assertNotIn("idx = wcid->idx;", fn)

        # Guardrail 2: NULL-safe sta check before drv_priv and strict STR MLO gates
        sta_check_pos = fn.find("if (!sta || !sta->wme)")
        drv_priv_pos = fn.find("(void *)sta->drv_priv")
        self.assertNotEqual(sta_check_pos, -1)
        self.assertNotEqual(drv_priv_pos, -1)
        self.assertLess(sta_check_pos, drv_priv_pos)

        for marker in (
            "if (sta->mlo)",
            "!mt7996_zte_woe_mlo_target(sta)",
            "def_wcid != &msta->deflink.wcid",
            "!READ_ONCE(msta->deflink.woe_vport)",
            "!READ_ONCE(msta->deflink.woe_mld_secure)",
            "!(sta->deflink.eht_cap.has_eht || sta->deflink.he_cap.has_he)",
            "!(sta->deflink.ht_cap.ht_supported ||",
        ):
            self.assertIn(marker, fn)

    def test_p1_3_check_tx_ba_runtime_behavior(self):
        """Compile and run the real mt7996_zte_woe_check_tx_ba() against all guardrails."""
        src = ZTE_WOE_C.read_text()
        fn = extract_c_function(src, "mt7996_zte_woe_check_tx_ba")

        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;

#define MT7996_ZTE_WOE_WTBL_MAX 1024
#define HZ 100UL
#define MT7996_ZTE_WOE_BA_START_JIFFIES HZ
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define time_before(a, b) ((long)((a) - (b)) < 0)

static unsigned long jiffies = 1000UL;
static int rcu_depth;
static void rcu_read_lock(void) { rcu_depth++; }
static void rcu_read_unlock(void) { assert(rcu_depth > 0); rcu_depth--; }

static bool test_bit(u8 nr, const unsigned long *addr)
{
	return ((*addr) & (1UL << nr)) != 0;
}

static bool test_and_set_bit(u8 nr, unsigned long *addr)
{
	unsigned long mask = 1UL << nr;
	bool old = ((*addr) & mask) != 0;
	*addr |= mask;
	return old;
}

static void clear_bit(u8 nr, unsigned long *addr)
{
	*addr &= ~(1UL << nr);
}

struct mt76_wcid {
	u16 idx;
	bool sta;
	bool sta_disabled;
	unsigned long ampdu_state;
	struct mt76_wcid *def_wcid;
};

struct mt7996_sta_link {
	struct mt76_wcid wcid;
	u8 woe_vport;
	bool woe_mld_secure;
};

struct mt7996_sta {
	struct mt7996_sta_link deflink;
};

struct ieee80211_sta_ht_cap { bool ht_supported; };
struct ieee80211_sta_he_cap { bool has_he; };
struct ieee80211_sta_eht_cap { bool has_eht; };

struct ieee80211_link_sta {
	struct ieee80211_sta_ht_cap ht_cap;
	struct ieee80211_sta_he_cap he_cap;
	struct ieee80211_sta_eht_cap eht_cap;
};

struct ieee80211_sta {
	bool wme;
	bool mlo;
	struct ieee80211_link_sta deflink;
	struct mt7996_sta drv_priv[1];
};

struct mt7996_zte_woe_ctx {
	bool active;
	unsigned long ba_start_next[MT7996_ZTE_WOE_WTBL_MAX];
};

struct mt7996_dev {
	struct {
		struct mt7996_zte_woe_ctx *woe;
	} mt76;
};

static struct ieee80211_sta *mock_sta;
static bool mock_mlo_target;
static int mock_start_ret;
static int mock_start_calls;
static struct ieee80211_sta *mock_last_sta;
static u8 mock_last_tid;

static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *wcid)
{
	(void)wcid;
	return mock_sta;
}

static bool mt7996_zte_woe_mlo_target(struct ieee80211_sta *sta)
{
	return sta && sta->mlo && mock_mlo_target;
}

static int ieee80211_start_tx_ba_session(struct ieee80211_sta *sta, u8 tid, u16 timeout)
{
	assert(rcu_depth == 1);
	(void)timeout;
	mock_start_calls++;
	mock_last_sta = sta;
	mock_last_tid = tid;
	return mock_start_ret;
}

''' + fn + r'''

struct test_fixture {
	struct mt7996_zte_woe_ctx ctx;
	struct mt7996_dev dev;
	struct ieee80211_sta sta;
	struct mt76_wcid sec_wcid;
	struct mt76_wcid stray_def;
};

static void reset_fixture(struct test_fixture *f, bool mlo)
{
	memset(f, 0, sizeof(*f));
	f->ctx.active = true;
	f->dev.mt76.woe = &f->ctx;
	f->sta.wme = true;
	f->sta.mlo = mlo;
	f->sta.deflink.he_cap.has_he = true;
	f->sta.deflink.eht_cap.has_eht = mlo;
	f->sta.drv_priv[0].deflink.wcid.idx = 42;
	f->sta.drv_priv[0].deflink.wcid.sta = true;
	f->sta.drv_priv[0].deflink.wcid.def_wcid = &f->sta.drv_priv[0].deflink.wcid;
	f->sta.drv_priv[0].deflink.woe_vport = mlo ? 20 : 16;
	f->sta.drv_priv[0].deflink.woe_mld_secure = mlo;
	f->sec_wcid.idx = 77;
	f->sec_wcid.sta = true;
	f->sec_wcid.def_wcid = &f->sta.drv_priv[0].deflink.wcid;
	f->stray_def.idx = 99;
	f->stray_def.sta = true;
	f->stray_def.def_wcid = &f->stray_def;
	mock_sta = &f->sta;
	mock_mlo_target = mlo;
	mock_start_ret = 0;
	mock_start_calls = 0;
	mock_last_sta = NULL;
	mock_last_tid = 0xff;
	jiffies = 5000UL;
}

int main(void)
{
	struct test_fixture f;

	/* 1. Authorized STR MLO peer triggered via secondary link WCID */
	reset_fixture(&f, true);
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 1);
	assert(mock_last_sta == &f.sta && mock_last_tid == 0);
	assert(test_bit(0, &f.sta.drv_priv[0].deflink.wcid.ampdu_state));
	assert(!test_bit(0, &f.sec_wcid.ampdu_state));
	assert(f.ctx.ba_start_next[42] != 0);
	assert(f.ctx.ba_start_next[77] == 0);
	assert(rcu_depth == 0);

	/* Repeated secondary TX_FREE does not re-trigger once def_wcid bit is set */
	jiffies += 500;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 1);

	/* 2. Failed BA start clears def_wcid bit and honors def_wcid rate-limit */
	reset_fixture(&f, true);
	mock_start_ret = -EBUSY;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 1);
	assert(!test_bit(0, &f.sta.drv_priv[0].deflink.wcid.ampdu_state));
	assert(f.ctx.ba_start_next[42] != 0);
	/* Within backoff window: suppressed */
	jiffies += 10;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 1);
	/* After backoff window: retried and succeeds */
	jiffies += HZ;
	mock_start_ret = 0;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 2);
	assert(test_bit(0, &f.sta.drv_priv[0].deflink.wcid.ampdu_state));

	/* 3. HE-only (without EHT flag) MLO deflink still permitted when all gates pass */
	reset_fixture(&f, true);
	f.sta.deflink.eht_cap.has_eht = false;
	f.sta.deflink.he_cap.has_he = true;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 1);

	/* 4. Guardrail 2 rejections for MLO peers */
	reset_fixture(&f, true);
	mock_mlo_target = false;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sta.drv_priv[0].deflink.woe_vport = 0; /* unbound / EMLSR */
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sta.drv_priv[0].deflink.woe_mld_secure = false;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sta.deflink.eht_cap.has_eht = false;
	f.sta.deflink.he_cap.has_he = false;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sec_wcid.def_wcid = &f.stray_def; /* def_wcid != &msta->deflink.wcid */
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	/* 5. Guardrail 1 bounds & NULL safety */
	reset_fixture(&f, true);
	mock_sta = NULL;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sta.drv_priv[0].deflink.wcid.idx = MT7996_ZTE_WOE_WTBL_MAX;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sta.drv_priv[0].deflink.wcid.sta_disabled = true;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 6);
	assert(mock_start_calls == 0);

	/* 6. Non-MLO single-link HT/HE peer unaffected */
	reset_fixture(&f, false);
	f.sta.deflink.he_cap.has_he = false;
	f.sta.deflink.ht_cap.ht_supported = true;
	f.sta.drv_priv[0].deflink.wcid.def_wcid = NULL;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sta.drv_priv[0].deflink.wcid, 0);
	assert(mock_start_calls == 1);
	assert(test_bit(0, &f.sta.drv_priv[0].deflink.wcid.ampdu_state));

	/* Non-MLO legacy (non-HT, non-HE) peer rejected */
	reset_fixture(&f, false);
	f.sta.deflink.he_cap.has_he = false;
	f.sta.deflink.ht_cap.ht_supported = false;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sta.drv_priv[0].deflink.wcid, 0);
	assert(mock_start_calls == 0);

	return 0;
}
'''
        harness = "#include <errno.h>\n" + harness
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "check_tx_ba_test"
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-x",
                    "c",
                    "-",
                    "-o",
                    str(binary),
                ],
                input=harness,
                text=True,
                check=True,
            )
            subprocess.run([str(binary)], check=True)

    @unittest.skipUnless(ARCHIVE, "set MT76_ARCHIVE to validate 233 patch 0-fuzz/0-offset")
    def test_p1_3_patch_233_zero_fuzz_zero_offset(self):
        archive = sys.stdin.buffer.read() if ARCHIVE == "-" else Path(ARCHIVE).read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            raw = subprocess.check_output(["zstd", "-dc"], input=archive)
            subprocess.run(
                ["tar", "-xf", "-", "--strip-components=1"],
                cwd=tmp,
                input=raw,
                check=True,
            )
            for patch in sorted((MT76 / "patches").glob("*.patch")):
                res = subprocess.run(
                    ["patch", "-f", "-p1", "-i", str(patch)],
                    cwd=tmp,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"{patch.name}: {res.stdout} {res.stderr}")
            for patch in sorted((WOE / "patches").glob("*.patch")):
                if patch == PATCH_233:
                    dry = subprocess.run(
                        ["patch", "--dry-run", "-p1", "-F", "0", "-i", str(patch)],
                        cwd=tmp,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(dry.returncode, 0, f"dry-run {patch.name}: {dry.stdout} {dry.stderr}")
                    self.assertNotIn("fuzz", dry.stdout.lower(), dry.stdout)
                    self.assertNotIn("offset", dry.stdout.lower(), dry.stdout)
                res = subprocess.run(
                    ["patch", "-f", "-p1", "-F", "0", "-i", str(patch)],
                    cwd=tmp,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"{patch.name}: {res.stdout} {res.stderr}")
                if patch == PATCH_233:
                    self.assertNotIn("fuzz", res.stdout.lower(), res.stdout)
                    self.assertNotIn("offset", res.stdout.lower(), res.stdout)

    def test_p1_4_he_mu_edca_schema_defaults_and_bounds(self):
        data = json.loads(WIFI_DEVICE_SCHEMA.read_text())
        props = data["properties"]

        # Global schema keeps clean upstream OpenWrt defaults (zero WMM inversion).
        expected_upstream = {
            "be": {"aci": 0, "aifsn": 8, "ecwmin": 9, "ecwmax": 10, "timer": 255},
            "bk": {"aci": 1, "aifsn": 15, "ecwmin": 9, "ecwmax": 10, "timer": 255},
            "vi": {"aci": 2, "aifsn": 5, "ecwmin": 5, "ecwmax": 7, "timer": 255},
            "vo": {"aci": 3, "aifsn": 5, "ecwmin": 5, "ecwmax": 7, "timer": 255},
        }
        for ac, exp in expected_upstream.items():
            for field, exp_val in exp.items():
                key = f"he_mu_edca_ac_{ac}_{field}"
                self.assertIn(key, props, f"Missing schema key {key}")
                self.assertEqual(props[key]["type"], "number")
                self.assertEqual(props[key]["default"], exp_val, f"{key} mismatch")

            # IEEE 802.11ax §9.4.2.251 legal bounds
            timer = props[f"he_mu_edca_ac_{ac}_timer"]["default"]
            ecwmin = props[f"he_mu_edca_ac_{ac}_ecwmin"]["default"]
            ecwmax = props[f"he_mu_edca_ac_{ac}_ecwmax"]["default"]
            aifsn = props[f"he_mu_edca_ac_{ac}_aifsn"]["default"]
            self.assertGreaterEqual(timer, 1, f"{ac} timer must be >= 1 (0 disables MU-EDCA)")
            self.assertLessEqual(timer, 255)
            self.assertGreaterEqual(ecwmin, 0)
            self.assertLessEqual(ecwmin, ecwmax)
            self.assertLessEqual(ecwmax, 15)
            self.assertTrue(aifsn == 0 or (2 <= aifsn <= 15))

        for field in ("aifsn", "ecwmin", "ecwmax", "timer"):
            vals = [props[f"he_mu_edca_ac_{ac}_{field}"]["default"] for ac in ("vo", "vi", "be", "bk")]
            self.assertEqual(vals, sorted(vals), f"Global schema WMM inversion on {field}: {vals}")

        # Device-scoped G100S/G100P dynamic-radio monotonic VO <= VI <= BE <= BK tuning in 96-g100s-wifi-mesh.
        mesh_src = WIFI_MESH_96.read_text()
        expected_g100 = {
            "vo": {"aifsn": 2, "ecwmin": 3, "ecwmax": 4, "timer": 2},
            "vi": {"aifsn": 3, "ecwmin": 4, "ecwmax": 5, "timer": 2},
            "be": {"aifsn": 3, "ecwmin": 4, "ecwmax": 7, "timer": 2},
            "bk": {"aifsn": 15, "ecwmin": 6, "ecwmax": 9, "timer": 8},
        }
        for ac, exp in expected_g100.items():
            for field, exp_val in exp.items():
                self.assertRegex(
                    mesh_src,
                    rf'set_or_upgrade_wifi_opt\s+"wireless\.\$\{{_dev\}}\.he_mu_edca_ac_{ac}_{field}"\s+{exp_val}\b',
                )
            self.assertGreaterEqual(exp["timer"], 1)
            self.assertLessEqual(exp["timer"], 255)
            self.assertLessEqual(exp["ecwmin"], exp["ecwmax"])
            self.assertLessEqual(exp["ecwmax"], 15)
            self.assertTrue(2 <= exp["aifsn"] <= 15)
        for field in ("aifsn", "ecwmin", "ecwmax", "timer"):
            vals = [expected_g100[ac][field] for ac in ("vo", "vi", "be", "bk")]
            self.assertEqual(vals, sorted(vals), f"Non-monotonic {field}: {vals}")
        ecwmax_vals = [expected_g100[ac]["ecwmax"] for ac in ("vo", "vi", "be", "bk")]
        self.assertTrue(ecwmax_vals[0] < ecwmax_vals[1] < ecwmax_vals[2] < ecwmax_vals[3])
        self.assertIn('append_hostapd_option_if_absent "$_dev" he_twt_responder 0', mesh_src)
        self.assertIn('uci -q set "wireless.${_dev}.tx_burst=0"', mesh_src)
        self.assertIn('set_wifi_default "wireless.${_dev}.vht_txop_ps" 0', mesh_src)
        self.assertIn('set_wifi_default "wireless.${_iface}.dtim_period" 1', mesh_src)
        self.assertIn('uci -q set "wireless.${_iface}.uapsd=0"', mesh_src)

    def test_p2_2_modparams_zte_mru_and_driver_default_consistency(self):
        params = extract_modparams_mt7996e(MT76_MAKEFILE.read_text())
        self.assertEqual(
            params,
            [
                "zte_woe_en=1",
                "zte_mld5_direct=1",
                "zte_mld5_all=1",
                "zte_mld5_mlo=1",
                "zte_mld2=1",
                "zte_mru=1",
            ],
        )
        self.assertEqual(sum(1 for p in params if p.startswith("zte_mru=")), 1)

        # Driver module default in zte_mru.c must remain mru_boot = -1
        mru_src = ZTE_MRU_C.read_text()
        self.assertIn("static int mru_boot = -1;", mru_src)
        self.assertIn("module_param_named(zte_mru, mru_boot, int, 0444);", mru_src)

    def test_p2_2_zte_mru_helper_with_default_modparams(self):
        """Verify zte-mru status & 1->0->1 toggle works cleanly with MODPARAMS.mt7996e."""
        params = " ".join(extract_modparams_mt7996e(MT76_MAKEFILE.read_text()))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            node = root / "phy0/mt76/zte_mru"
            node.parent.mkdir(parents=True)
            node.write_text("1\n")
            conf = root / "mt7996e"
            conf.write_text(f"mt7996e {params}\n")
            exe = root / "zte-mru"
            exe.write_text(
                MRU_HELPER.read_text()
                .replace("/sys/kernel/debug/ieee80211", str(root))
                .replace("/etc/modules.d/mt7996e", str(conf))
                .replace("/var/lock/zte-mru.lock", str(root / "lock"))
                .replace("/etc/.zte-mru.", str(root / "temp."))
            )

            proc = subprocess.run(["sh", str(exe), "status"], capture_output=True, text=True, check=True)
            st = json.loads(proc.stdout)["mru"]
            self.assertTrue(st["supported"])
            self.assertTrue(st["configured"])
            self.assertTrue(st["active"])
            self.assertFalse(st["pending"])
            self.assertEqual(st["policy"], "1")

            proc = subprocess.run(["sh", str(exe), "set", "0"], capture_output=True, text=True, check=True)
            st0 = json.loads(proc.stdout)["mru"]
            self.assertFalse(st0["active"])
            self.assertFalse(st0["configured"])
            self.assertFalse(st0["pending"])
            tokens0 = conf.read_text().strip().split()
            self.assertEqual(tokens0.count("zte_mru=0"), 1)
            self.assertNotIn("zte_mru=1", tokens0)
            for keep in ("zte_woe_en=1", "zte_mld5_direct=1", "zte_mld5_all=1", "zte_mld5_mlo=1", "zte_mld2=1"):
                self.assertIn(keep, tokens0)

            proc = subprocess.run(["sh", str(exe), "set", "1"], capture_output=True, text=True, check=True)
            st1 = json.loads(proc.stdout)["mru"]
            self.assertTrue(st1["active"])
            self.assertTrue(st1["configured"])
            self.assertFalse(st1["pending"])
            tokens1 = conf.read_text().strip().split()
            self.assertEqual(tokens1.count("zte_mru=1"), 1)
            self.assertNotIn("zte_mru=0", tokens1)


if __name__ == "__main__":
    unittest.main()
