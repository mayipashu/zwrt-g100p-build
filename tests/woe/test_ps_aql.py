# SPDX-License-Identifier: GPL-2.0-only
"""Compile the mac80211 PS helpers and their actual TXQ admission check."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


PATCH_DIR = Path(__file__).resolve().parents[2] / "package/kernel/mac80211/patches/subsys"
PATCH, = PATCH_DIR.glob("381-*.patch")


def patched_functions():
    text = PATCH.read_text()
    header, source = text.split("+++ b/net/mac80211/tx.c\n")
    # Keep context and additions so the original broadcast, management and
    # disabled-AQL guards run along with the new station cap.
    postimage = "\n".join(line[1:] for line in source.splitlines()
                          if line.startswith((" ", "+")))
    for name in ("ieee80211_sta_ps_aql_limit", "ieee80211_sta_ps_backlog",
                 "ieee80211_txq_airtime_check", "ieee80211_txq_aql_pending"):
        if name != "ieee80211_txq_airtime_check":
            if name + "(" not in header or f"EXPORT_SYMBOL_GPL({name});" not in postimage:
                raise AssertionError("Missing public declaration/export for " + name)
        found = re.search(r"^(?:void|u32|bool) " + name + r"\(.*?^\}", postimage, re.S | re.M)
        if not found:
            raise AssertionError("Missing complete function " + name)
        yield found[0]


STUBS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint32_t u32;
#define IEEE80211_NUM_TIDS 16
#define IEEE80211_NUM_ACS 4
#define NL80211_EXT_FEATURE_AQL 1
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define READ_ONCE(x) (*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, val) (READ_ONCE(x) = (val))
#define atomic_read(p) (*(p))
#define unlikely(x) (x)
#define static_branch_unlikely(x) (*(x))
#define wiphy_ext_feature_isset(wiphy, feature) ((wiphy) & (feature))
#define to_txq_info(q) container_of(q, struct txq_info, txq)
#define skb_queue_len_lockless(p) READ_ONCE((p)->qlen)
#define hw_to_local(hw) container_of(hw, struct ieee80211_local, hw)
static bool aql_disable;
struct ieee80211_sta {struct ieee80211_txq *txq[IEEE80211_NUM_TIDS + 1];};
struct ieee80211_txq {struct ieee80211_sta *sta; unsigned int ac, tid;};
struct txq_info {
    struct {u32 backlog_packets;} tin;
    struct {u32 qlen;} frags;
    struct ieee80211_txq txq;
};
struct sta_info {
    struct {u32 aql_limit_low, aql_limit_high, aql_tx_pending;} airtime[IEEE80211_NUM_ACS];
    u32 ps_aql_limit;
    struct ieee80211_sta sta;
};
struct ieee80211_hw {int wiphy;};
struct ieee80211_local {
    u32 aql_bc_pending_airtime, aql_txq_limit_bc;
    u32 aql_total_pending_airtime, aql_threshold;
    struct ieee80211_hw hw;
};
"""

SETUP = r"""
int main(void)
{
    struct ieee80211_local local = {
        .hw = {NL80211_EXT_FEATURE_AQL}, .aql_threshold = 8000, .aql_txq_limit_bc = 100,
    };
    struct sta_info a = {0}, b = {0};
    struct ieee80211_txq q = {.sta = &a.sta};
    for (int i = 0; i < IEEE80211_NUM_ACS; i++) {
        a.airtime[i].aql_limit_low = 5000;
        a.airtime[i].aql_limit_high = 12000;
        a.airtime[i].aql_tx_pending = 1500;
    }
    b = a;
    (void)b;
    (void)q;
    (void)local;
    ieee80211_sta_ps_aql_limit(&a.sta, 1500);
"""


class PowerSaveAQL(unittest.TestCase):
    def run_c(self, scenario):
        source = "\n".join([STUBS, *patched_functions(), SETUP, scenario, "return 0; }"])
        with tempfile.TemporaryDirectory() as scratch:
            binary = Path(scratch) / "ps_aql"
            subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Werror", "-x", "c",
                            "-", "-o", binary], input=source, text=True, check=True)
            subprocess.run([binary], timeout=5, check=True)

    def test_all_data_acs_and_station_isolation(self):
        self.run_c(r"""
        for (int ac = 0; ac < IEEE80211_NUM_ACS; ac++) {
            q.ac = ac;
            q.sta = &a.sta;
            assert(!ieee80211_txq_airtime_check(&local.hw, &q));
            assert(ieee80211_txq_aql_pending(&local.hw, &q));
            a.airtime[ac].aql_tx_pending--;
            assert(ieee80211_txq_airtime_check(&local.hw, &q));
            q.sta = &b.sta;
            assert(ieee80211_txq_airtime_check(&local.hw, &q));
        }
        """)

    def test_cap_only_tightens_and_preserves_runtime_changes(self):
        self.run_c(r"""
        a.airtime[0].aql_limit_low = 500;
        a.airtime[0].aql_limit_high = 1000;
        a.airtime[0].aql_tx_pending = 1000;
        assert(!ieee80211_txq_airtime_check(&local.hw, &q));
        a.airtime[0].aql_tx_pending = 999;
        assert(ieee80211_txq_airtime_check(&local.hw, &q));
        local.aql_total_pending_airtime = local.aql_threshold;
        assert(!ieee80211_txq_airtime_check(&local.hw, &q));
        a.airtime[0].aql_tx_pending = 499;
        assert(ieee80211_txq_airtime_check(&local.hw, &q));
        a.airtime[0].aql_limit_low = 2000;
        a.airtime[0].aql_limit_high = 3000;
        a.airtime[0].aql_tx_pending = 1501;
        assert(!ieee80211_txq_airtime_check(&local.hw, &q));
        ieee80211_sta_ps_aql_limit(&a.sta, 0);
        assert(ieee80211_txq_airtime_check(&local.hw, &q));
        assert(a.airtime[0].aql_limit_low == 2000 && a.airtime[0].aql_limit_high == 3000);
        assert(ieee80211_txq_aql_pending(&local.hw, &q));
        """)

    def test_management_broadcast_and_disabled_aql(self):
        self.run_c(r"""
        q.tid = IEEE80211_NUM_TIDS;
        assert(ieee80211_txq_airtime_check(&local.hw, &q));
        q.tid = 0;
        q.sta = NULL;
        assert(ieee80211_txq_airtime_check(&local.hw, &q));
        local.aql_bc_pending_airtime = 100;
        assert(!ieee80211_txq_airtime_check(&local.hw, &q));
        q.sta = &a.sta;
        aql_disable = true;
        assert(ieee80211_txq_airtime_check(&local.hw, &q));
        aql_disable = false;
        local.hw.wiphy = 0;
        assert(ieee80211_txq_airtime_check(&local.hw, &q));
        """)

    def test_sparse_data_tids_and_fragments_exclude_management(self):
        self.run_c(r"""
        struct txq_info queues[IEEE80211_NUM_TIDS + 1] = {0};
        assert(ieee80211_sta_ps_backlog(&a.sta) == 0);
        for (int i = 0; i <= IEEE80211_NUM_TIDS; i++) {
            a.sta.txq[i] = &queues[i].txq;
            queues[i].tin.backlog_packets = 4000;
            queues[i].frags.qlen = 101;
        }
        assert(ieee80211_sta_ps_backlog(&a.sta) == 16 * 4101);
        a.sta.txq[5] = NULL;
        queues[15].tin.backlog_packets = 0;
        assert(ieee80211_sta_ps_backlog(&a.sta) == 14 * 4101 + 101);
        assert(ieee80211_sta_ps_backlog(&b.sta) == 0);
        """)


if __name__ == "__main__":
    unittest.main()
