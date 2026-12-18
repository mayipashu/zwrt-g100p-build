# SPDX-License-Identifier: GPL-2.0-only
"""Verify selective backports from fxfall/ZWRT 85b130b6fa for MT7993/ZX279133."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

if __package__:
    from .test_backend import body, build_sources
else:
    from test_backend import body, build_sources

ROOT = Path(__file__).resolve().parents[2]
MT76_PATCH_222 = ROOT / "package/kernel/mt76/woe/patches/222-mt7996-share-ps-accounting-across-link-completions.patch"
MT76_PATCH_234 = ROOT / "package/kernel/mt76/woe/patches/234-mt76-mt7996-unlink-poll-list-pre-rcu.patch"
ZTE_PATCHES = ROOT / "target/linux/zte/patches-7.3"
ZTE_PATCH_746 = ZTE_PATCHES / "746-net-zx279133-g100s-tcf-ps-barrier-and-rearm.patch"


def _apply_hunk_lines(patch_text, file_rel):
    marker = f"+++ b/{file_rel}\n"
    idx = patch_text.index(marker) + len(marker)
    rest = patch_text[idx:]
    nxt = rest.find("\n--- ")
    return rest if nxt == -1 else rest[:nxt]


def _build_np_and_wifi(work):
    files = {
        "drivers/net/ethernet/zte/zx279133-wifi.h",
        "drivers/net/ethernet/zte/zx279133-wifi.c",
        "drivers/net/ethernet/zte/zx279133-np.c",
    }
    for rel in files:
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
    for path in sorted(ZTE_PATCHES.glob("*.patch")):
        blocks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", path.read_bytes())
        selected = []
        for block in blocks:
            m = re.search(rb"^\+\+\+ b/(\S+)", block, re.M)
            if m and m.group(1).decode() in files:
                selected.append(block)
        if path == ZTE_PATCH_746:
            assert len(selected) == 3, "746 must touch wifi.h, wifi.c, np.c"
            dry = subprocess.run(
                ["patch", "--dry-run", "-p1", "-f", "-F", "0"],
                cwd=work,
                input=b"".join(selected),
                capture_output=True,
            )
            if dry.returncode or b"offset" in dry.stdout.lower() or b"fuzz" in dry.stdout.lower():
                raise AssertionError(f"746 dry-run failed: {dry.stdout.decode()} {dry.stderr.decode()}")
        for block in selected:
            res = subprocess.run(
                ["patch", "-p1", "-f", "-F", "0"],
                cwd=work,
                input=block,
                capture_output=True,
            )
            if res.returncode:
                raise AssertionError(f"{path.name}: {res.stdout.decode()} {res.stderr.decode()}")


class UpstreamHardeningTests(unittest.TestCase):
    def test_mt76_poll_list_pre_rcu_hardening(self):
        patch_234 = MT76_PATCH_234.read_text()
        touched = re.findall(r"^\+\+\+ b/(\S+)", patch_234, re.M)
        self.assertEqual(touched, ["mac80211.c", "mt7996/main.c", "mt7996/mac.c"])
        self.assertNotIn("mt7915", patch_234.split("--- a/", 1)[1])

        # Verify mt7996_mac_sta_poll takes rcu_read_lock() before sta_poll_lock splice.
        mac_hunk = _apply_hunk_lines(patch_234, "mt7996/mac.c")
        self.assertIn("+	rcu_read_lock();\n \tspin_lock_bh(&dev->mt76.sta_poll_lock);", mac_hunk)
        self.assertIn("-	rcu_read_lock();", mac_hunk)

        # Reconstruct patched mt76_sta_pre_rcu_remove, mt76_wcid_add_poll, and mt7996_sta_pre_rcu_remove.
        mac80211_base = """\
void mt76_sta_pre_rcu_remove(struct ieee80211_hw *hw, struct ieee80211_vif *vif,
\t\t\t     struct ieee80211_sta *sta)
{
\tstruct mt76_phy *phy = hw->priv;
\tstruct mt76_dev *dev = phy->dev;
\tstruct mt76_wcid *wcid = (struct mt76_wcid *)sta->drv_priv;

\tmutex_lock(&dev->mutex);
\tspin_lock_bh(&dev->status_lock);
\trcu_assign_pointer(dev->wcid[wcid->idx], NULL);
\tspin_unlock_bh(&dev->status_lock);
\tmutex_unlock(&dev->mutex);
}
EXPORT_SYMBOL_GPL(mt76_sta_pre_rcu_remove);

void mt76_wcid_add_poll(struct mt76_dev *dev, struct mt76_wcid *wcid)
{
\tif (test_bit(MT76_MCU_RESET, &dev->phy.state) || !wcid->sta)
\t\treturn;

\tspin_lock_bh(&dev->sta_poll_lock);
\tif (list_empty(&wcid->poll_list))
\t\tlist_add_tail(&wcid->poll_list, &dev->sta_poll_list);
\tspin_unlock_bh(&dev->sta_poll_lock);
}
EXPORT_SYMBOL_GPL(mt76_wcid_add_poll);
"""
        main_222 = MT76_PATCH_222.read_text()
        added_main = "\n".join(
            line[1:]
            for line in main_222.split("+++ b/mt7996/main.c\n", 1)[1].splitlines()
            if (line.startswith("+") and not line.startswith("+++")) or line.startswith(" ")
        )
        mt7996_fn = body(added_main, "static void\nmt7996_sta_pre_rcu_remove(")

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "mt7996").mkdir()
            (work / "mac80211.c").write_text(mac80211_base)
            (work / "mt7996/main.c").write_text(mt7996_fn)
            for rel in ("mac80211.c", "mt7996/main.c"):
                block = f"--- a/{rel}\n+++ b/{rel}\n" + _apply_hunk_lines(patch_234, rel)
                res = subprocess.run(["patch", "-p1", "-f"], cwd=work, input=block, text=True, capture_output=True)
                self.assertEqual(res.returncode, 0, f"{rel}: {res.stdout} {res.stderr}")

            patched_mac80211 = (work / "mac80211.c").read_text()
            patched_main = (work / "mt7996/main.c").read_text()

            harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint16_t u16;
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define EXPORT_SYMBOL_GPL(x)
#define MT76_MCU_RESET 0

struct list_head { struct list_head *next, *prev; };
static inline void INIT_LIST_HEAD(struct list_head *h) { h->next = h; h->prev = h; }
static inline bool list_empty(const struct list_head *h) { return h->next == h; }
static inline void list_add_tail(struct list_head *n, struct list_head *head) {
    n->next = head;
    n->prev = head->prev;
    head->prev->next = n;
    head->prev = n;
}
static inline void list_del_init(struct list_head *e) {
    e->prev->next = e->next;
    e->next->prev = e->prev;
    INIT_LIST_HEAD(e);
}

struct mt76_wcid {
    u16 idx;
    bool sta;
    struct list_head poll_list;
};
struct mt7996_sta_link { struct mt76_wcid wcid; };
struct mt7996_sta { struct mt7996_sta_link *link[4]; };
struct ieee80211_vif { int unused; };
struct ieee80211_sta { void *drv_priv; };
struct mt76_dev;
struct mt76_phy { struct mt76_dev *dev; unsigned long state; };
struct ieee80211_hw { struct mt76_phy *priv; };
struct mt76_dev {
    struct mt76_phy phy;
    struct mt76_wcid *wcid[16];
    struct list_head sta_poll_list;
    int mutex, status_lock, sta_poll_lock;
};
struct mt7996_dev { struct mt76_dev mt76; };

static struct mt7996_dev g_dev;
#define mt7996_hw_dev(hw) (&g_dev)
#define mt7996_sta_link_protected(d, s, id) (assert((d)->mt76.mutex), (s)->link[id])
#define mutex_lock(l) assert(!(*(l))++)
#define mutex_unlock(l) assert(!(--(*(l))))
#define spin_lock_bh(l) assert(!(*(l))++)
#define spin_unlock_bh(l) assert(!(--(*(l))))
#define rcu_access_pointer(p) (p)
#define rcu_assign_pointer(p, v) ((p) = (v))
#define test_bit(b, p) (!!((*(p)) & (1UL << (b))))
""" + patched_mac80211 + "\n" + patched_main + r"""
int main(void)
{
    struct mt76_dev *mdev = &g_dev.mt76;
    struct ieee80211_hw hw = { .priv = &mdev->phy };
    struct mt7996_sta_link l0 = { .wcid = { .idx = 3, .sta = true } };
    struct mt7996_sta_link l1 = { .wcid = { .idx = 7, .sta = true } };
    struct mt7996_sta_link other = { .wcid = { .idx = 9, .sta = true } };
    struct mt7996_sta msta = { .link = { &l0, &l1, NULL, NULL } };
    struct ieee80211_sta sta = { .drv_priv = &msta };

    mdev->phy.dev = mdev;
    INIT_LIST_HEAD(&mdev->sta_poll_list);
    INIT_LIST_HEAD(&l0.wcid.poll_list);
    INIT_LIST_HEAD(&l1.wcid.poll_list);
    INIT_LIST_HEAD(&other.wcid.poll_list);

    /* Unpublished WCID must be rejected by mt76_wcid_add_poll(). */
    mt76_wcid_add_poll(mdev, &l0.wcid);
    assert(list_empty(&l0.wcid.poll_list));

    /* Out-of-bounds WCID idx must be rejected cleanly without OOB read. */
    struct mt76_wcid bad = { .idx = 99, .sta = true };
    INIT_LIST_HEAD(&bad.poll_list);
    mt76_wcid_add_poll(mdev, &bad);
    assert(list_empty(&bad.poll_list));

    /* Publish all three and queue them on sta_poll_list. */
    mdev->wcid[3] = &l0.wcid;
    mdev->wcid[7] = &l1.wcid;
    mdev->wcid[9] = &other.wcid;
    mt76_wcid_add_poll(mdev, &l0.wcid);
    mt76_wcid_add_poll(mdev, &l1.wcid);
    mt76_wcid_add_poll(mdev, &other.wcid);
    assert(!list_empty(&l0.wcid.poll_list));
    assert(!list_empty(&l1.wcid.poll_list));
    assert(!list_empty(&other.wcid.poll_list));

    /* mt7996_sta_pre_rcu_remove unpublishes AND unlinks every link of msta. */
    mt7996_sta_pre_rcu_remove(&hw, NULL, &sta);
    assert(mdev->wcid[3] == NULL && mdev->wcid[7] == NULL);
    assert(mdev->wcid[9] == &other.wcid);
    assert(list_empty(&l0.wcid.poll_list) && list_empty(&l1.wcid.poll_list));
    assert(!list_empty(&other.wcid.poll_list));
    assert(!mdev->mutex && !mdev->status_lock && !mdev->sta_poll_lock);

    /* Post-unpublish race: late NAPI call must NOT re-queue l0 or l1. */
    mt76_wcid_add_poll(mdev, &l0.wcid);
    mt76_wcid_add_poll(mdev, &l1.wcid);
    assert(list_empty(&l0.wcid.poll_list) && list_empty(&l1.wcid.poll_list));

    /* Generic mt76_sta_pre_rcu_remove also unpublishes and unlinks poll_list. */
    struct ieee80211_sta generic_sta = { .drv_priv = &other.wcid };
    mt76_sta_pre_rcu_remove(&hw, NULL, &generic_sta);
    assert(mdev->wcid[9] == NULL && list_empty(&other.wcid.poll_list));
    assert(list_empty(&mdev->sta_poll_list));
    assert(!mdev->mutex && !mdev->status_lock && !mdev->sta_poll_lock);
    return 0;
}
"""
            exe = work / "test_mt76_poll"
            subprocess.run(
                ["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-Wno-unused-parameter", "-x", "c", "-", "-o", exe],
                input=harness,
                text=True,
                check=True,
            )
            subprocess.run([exe], check=True, timeout=6)

    def test_zx279133_reorder_lock_and_ba_hardening(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            _build_np_and_wifi(work)
            hdr = (work / "drivers/net/ethernet/zte/zx279133-wifi.h").read_text()
            wifi = (work / "drivers/net/ethernet/zte/zx279133-wifi.c").read_text()
            np = (work / "drivers/net/ethernet/zte/zx279133-np.c").read_text()

            # Zero spin_lock_irqsave on wifi_reorder_lock across both files.
            self.assertNotIn("spin_lock_irqsave(&eth->wifi_reorder_lock", np)
            self.assertNotIn("spin_lock_irqsave(&eth->wifi_reorder_lock", wifi)
            self.assertIn("spin_trylock_bh(&eth->wifi_reorder_lock)", np)
            self.assertIn("spin_lock_bh(&eth->wifi_reorder_lock)", wifi)

            # Extract real patched struct definitions & BA/reorder functions.
            types = "".join(body(hdr, f"struct zx279133_wifi_{k}_entry {{", "};") for k in ("sta", "ba"))
            bar_sync = body(np, "int zx279133_np_reorder_bar_ssn_sync(")
            slot_free = body(wifi, "static inline bool\nzx279133_wifi_ba_slot_free(")
            ba_alloc = body(wifi, "int zte_woe_ba_alloc_and_setup(")
            ba_del = body(wifi, "void zte_woe_ba_delete(")
            ba_bar = body(wifi, "void zte_woe_ba_bar_ssn_update(")
            worker_full = body(wifi, "static void zx279133_wifi_sta_work_fn(")
            # ZFP V4.0 OEM-ordered 4-phase worker: Phase 1 deletes invalidated
            # BAs before STA passes; Phase 4 installs valid BAs & deferred BARs.
            phase1 = worker_full[
                worker_full.index("\tfor (unsigned int b = 0; b < ZTE_WOE_REORDER_MAX_BAIDS; b++) {"):
                worker_full.index("\tfor (unsigned int pass = 0; pass < 2U; pass++) {")
            ]
            phase4 = worker_full[
                worker_full.index("\t/* Phase 4: BA Setup"):
                worker_full.index("\tzte_nppt_end(np);")
            ]
            ba_worker = (
                "static void run_ba_worker(struct zx279133_eth *eth, bool *retry_out)\n{\n"
                "\tstruct zte_nppt *np = eth->flow_offload;\n"
                "\tbool retry = false, sta_changed = false, peer_changed = false;\n"
                + phase1 + phase4
                + "\t(void)np; (void)sta_changed; (void)peer_changed;\n"
                + "\t*retry_out = retry;\n}\n"
            )

            harness = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define ETH_ALEN 6
#define ZX279133_WIFI_MAX_WCIDS 16U
#define ZX279133_WIFI_MAX_STA_SLOTS 8U
#define ZX279133_WIFI_VPORT_BASE 16U
#define ZX279133_WIFI_VPORT_MAX 31U
#define ZTE_WOE_REORDER_MAX_BAIDS 8U
#define ZX279133_WIFI_BA_DEL_MAX_RETRIES 3U
#define ZX279133_WIFI_BA_SETUP_MAX_RETRIES 5U
#define ZTE_REORDER_CMD_SETUP 0U
#define ZTE_REORDER_CMD_BAR_SSN 1U
#define ZTE_REORDER_CMD_DELETE 2U
#define EXPORT_SYMBOL_GPL(x)
#define READ_ONCE(x) (x)
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define rcu_read_lock() do {} while (0)
#define rcu_read_unlock() do {} while (0)
#define rcu_dereference(p) (p)
#define dev_warn_ratelimited(...) (warn_count++)
#define mutex_lock(l) assert(!(*(l))++)
#define mutex_unlock(l) assert(!(--(*(l))))
#define spin_lock_irqsave(l, f) do { assert(!(*(l))++); (f) = 1; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert((f) == 1 && !(--(*(l)))); } while (0)
#define spin_trylock_bh(l) ((*(l)) ? 0 : (++(*(l)), 1))
#define spin_unlock_bh(l) assert(!(--(*(l))))
#define mod_delayed_work(wq, w, d) ((void)(wq), (void)(w), (void)(d), work_queued++)
static int system_percpu_wq;
struct zte_nppt { int unused; };
""" + types + r"""
struct zx133_tcf_owner { u8 qid; };
struct zx133_tcf_book { bool enabled; struct zx133_tcf_owner owner[ZX279133_WIFI_MAX_STA_SLOTS]; };
struct zx279133_eth {
    int dev;
    int datapath_lock;
    int wifi_sta_lock;
    int wifi_reorder_lock;
    int wifi_sta_work;
    bool hardware_prepared;
    bool wifi_reorder_enabled;
    u32 wifi_reorder_max_baids;
    struct zte_nppt *flow_offload;
    struct zx133_tcf_book tcf;
    struct zx279133_wifi_sta_entry wifi_stas[ZX279133_WIFI_MAX_WCIDS];
    struct zx279133_wifi_ba_entry wifi_bas[ZTE_WOE_REORDER_MAX_BAIDS];
};

static struct zx279133_eth g_eth;
static struct zx279133_eth *zx279133_wifi_primary_eth = &g_eth;
static int work_queued, warn_count, bar_hw_calls, bar_hw_last_ssn;
static int tid_writes, tid_last_valid, tid_last_baid;
static int force_del_ret, force_setup_ret;
static bool mutate_gen_on_setup;

static bool zx279133_wifi_sta_ready(const struct zx279133_wifi_sta_entry *s) {
    return s->valid && s->hw_programmed && s->zcam_valid && !s->dirty;
}
static bool zx133_tcf_matches(const struct zx133_tcf_owner *o, const struct zx279133_wifi_sta_entry *s) {
    (void)o; (void)s; return true;
}
static u32 zx279133_reorder_gate_enter(struct zx279133_eth *eth) { (void)eth; return 1; }
static void zx279133_reorder_gate_exit(struct zx279133_eth *eth, u32 g) { (void)eth; assert(g == 1); }
static int __zx279133_np_reorder_bar_ssn_atomic(struct zx279133_eth *eth, u8 baid, u16 ssn) {
    (void)eth; (void)baid;
    bar_hw_calls++;
    bar_hw_last_ssn = ssn;
    return 0;
}
static int zx279133_np_wltbl_tid_write_locked(struct zx279133_eth *eth, u16 tid_idx,
                                              u8 band_idx, u8 baid, bool baid_valid, bool valid) {
    (void)eth; (void)tid_idx; (void)band_idx; (void)valid;
    tid_writes++;
    tid_last_valid = baid_valid ? 1 : 0;
    tid_last_baid = baid;
    return 0;
}
static int zx279133_np_wltbl_baid_update_locked(struct zx279133_eth *eth, u8 baid,
                                                u16 wcid, u8 vport, u8 tid, bool valid) {
    (void)eth; (void)baid; (void)wcid; (void)vport; (void)tid; (void)valid;
    return 0;
}
static int zx279133_np_reorder_ba_cmd_locked(struct zx279133_eth *eth, u8 baid,
                                             u8 cmd, u16 win_size, u16 ssn, u8 max_amsdu) {
    (void)win_size; (void)max_amsdu;
    if (cmd == ZTE_REORDER_CMD_DELETE)
        return force_del_ret;
    if (cmd == ZTE_REORDER_CMD_SETUP) {
        if (mutate_gen_on_setup) {
            eth->wifi_bas[baid].gen++;
            mutate_gen_on_setup = false;
        }
        return force_setup_ret;
    }
    if (cmd == ZTE_REORDER_CMD_BAR_SSN) {
        bar_hw_calls++;
        bar_hw_last_ssn = ssn;
        return 0;
    }
    return 0;
}
""" + bar_sync + "\n" + slot_free + "\n" + ba_alloc + "\n" + ba_del + "\n" + ba_bar + "\n" + ba_worker + r"""
static void reset_eth(void) {
    memset(&g_eth, 0, sizeof(g_eth));
    g_eth.hardware_prepared = true;
    g_eth.wifi_reorder_enabled = true;
    g_eth.wifi_reorder_max_baids = ZTE_WOE_REORDER_MAX_BAIDS;
    g_eth.wifi_stas[1] = (struct zx279133_wifi_sta_entry){
        .wcid = 1, .sta_slot = 0, .vport = 16, .band_idx = 1,
        .valid = true, .hw_programmed = true, .zcam_valid = true
    };
    work_queued = warn_count = bar_hw_calls = bar_hw_last_ssn = 0;
    tid_writes = tid_last_valid = tid_last_baid = 0;
    force_del_ret = force_setup_ret = 0;
    mutate_gen_on_setup = false;
}

int main(void)
{
    bool retry = false;

    /* 1. spin_trylock_bh -> -EBUSY defers BAR SSN with forward-delta guard. */
    reset_eth();
    int b = zte_woe_ba_alloc_and_setup(1, 16, 0, 64, 100, 0);
    assert(b >= 0 && g_eth.wifi_bas[b].gen == 1);
    run_ba_worker(&g_eth, &retry);
    assert(!retry && g_eth.wifi_bas[b].hw_programmed && !g_eth.wifi_bas[b].setup_pending);

    /* Fast path succeeds when wifi_reorder_lock is free. */
    zte_woe_ba_bar_ssn_update(1, 16, 0, 120);
    assert(bar_hw_calls == 1 && bar_hw_last_ssn == 120 && !g_eth.wifi_bas[b].bar_dirty);

    /* Contended lock -> spin_trylock_bh returns -EBUSY -> deferred cleanly. */
    g_eth.wifi_reorder_lock = 1;
    work_queued = 0;
    zte_woe_ba_bar_ssn_update(1, 16, 0, 150);
    assert(bar_hw_calls == 1 && g_eth.wifi_bas[b].bar_dirty && g_eth.wifi_bas[b].bar_ssn == 150);
    assert(work_queued == 1);
    /* Backward/older BAR must NOT regress bar_ssn. */
    zte_woe_ba_bar_ssn_update(1, 16, 0, 140);
    assert(g_eth.wifi_bas[b].bar_ssn == 150);
    /* Forward wraparound past 4095 -> 10 advances bar_ssn. */
    g_eth.wifi_bas[b].bar_ssn = 4090;
    zte_woe_ba_bar_ssn_update(1, 16, 0, 10);
    assert(g_eth.wifi_bas[b].bar_ssn == 10);
    g_eth.wifi_reorder_lock = 0;

    /* Run worker to flush deferred BAR SSN. */
    run_ba_worker(&g_eth, &retry);
    assert(!retry && bar_hw_calls == 2 && bar_hw_last_ssn == 10 && !g_eth.wifi_bas[b].bar_dirty);

    /* 2. Two-pass BA worker: higher-index delete must NOT clobber lower-index active TID. */
    reset_eth();
    g_eth.wifi_bas[0] = (struct zx279133_wifi_ba_entry){
        .gen = 2, .wcid = 1, .vport = 16, .tid = 0, .win_size = 64,
        .valid = true, .hw_programmed = false, .setup_pending = true, .dirty = true
    };
    g_eth.wifi_bas[5] = (struct zx279133_wifi_ba_entry){
        .gen = 1, .wcid = 1, .vport = 16, .tid = 0, .win_size = 64,
        .valid = false, .hw_programmed = true, .dirty = true
    };
    run_ba_worker(&g_eth, &retry);
    assert(!retry && !g_eth.wifi_bas[5].hw_programmed && g_eth.wifi_bas[0].hw_programmed);
    assert(tid_last_valid == 1 && tid_last_baid == 0);

    /* 3. Bounded DELETE retries (3) then clean force-release on -ETIMEDOUT. */
    reset_eth();
    g_eth.wifi_bas[2] = (struct zx279133_wifi_ba_entry){
        .gen = 1, .wcid = 1, .vport = 16, .tid = 2, .valid = false,
        .hw_programmed = true, .dual_slot = true, .dirty = true
    };
    g_eth.wifi_bas[3].companion_reserved = true;
    force_del_ret = -ETIMEDOUT;
    for (int i = 0; i < 3; i++) {
        run_ba_worker(&g_eth, &retry);
        assert(retry && g_eth.wifi_bas[2].hw_programmed && g_eth.wifi_bas[2].del_retries == i + 1);
    }
    run_ba_worker(&g_eth, &retry);
    assert(!retry && !g_eth.wifi_bas[2].hw_programmed && !g_eth.wifi_bas[2].dual_slot);
    assert(!g_eth.wifi_bas[3].companion_reserved && warn_count == 1);

    /* 4. Bounded SETUP retries (5) then drop BA on -ETIMEDOUT. */
    reset_eth();
    b = zte_woe_ba_alloc_and_setup(1, 16, 3, 256, 50, 0);
    assert(b == 0 && g_eth.wifi_bas[0].dual_slot && g_eth.wifi_bas[1].companion_reserved);
    force_setup_ret = -ETIMEDOUT;
    for (int i = 0; i < 5; i++) {
        run_ba_worker(&g_eth, &retry);
        assert(retry && g_eth.wifi_bas[0].valid && g_eth.wifi_bas[0].setup_retries == i + 1);
    }
    run_ba_worker(&g_eth, &retry);
    assert(!retry && !g_eth.wifi_bas[0].valid && !g_eth.wifi_bas[0].dual_slot);
    assert(!g_eth.wifi_bas[1].companion_reserved && warn_count == 1);

    /* 5. Concurrent ba->gen bump during SETUP forces re-sync instead of masking update. */
    reset_eth();
    b = zte_woe_ba_alloc_and_setup(1, 16, 4, 64, 10, 0);
    mutate_gen_on_setup = true;
    run_ba_worker(&g_eth, &retry);
    assert(retry && g_eth.wifi_bas[b].dirty && g_eth.wifi_bas[b].hw_programmed);
    assert(!g_eth.datapath_lock && !g_eth.wifi_sta_lock && !g_eth.wifi_reorder_lock);
    return 0;
}
"""
            exe = work / "test_ba_reorder"
            subprocess.run(
                ["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-Wno-unused-parameter", "-x", "c", "-", "-o", exe],
                input=harness,
                text=True,
                check=True,
            )
            subprocess.run([exe], check=True, timeout=6)

    def test_777_wifi_wmm_qos_gated_on_prio_explicit(self):
        patch_747 = ZTE_PATCHES / "747-net-zx279133-wifi-wmm-qos-explicit-only.patch"
        self.assertTrue(patch_747.is_file(), "Missing 747 Wi-Fi WMM explicit-only patch")
        offload_rel = "drivers/net/ethernet/zte/zx279133-offload.c"
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / offload_rel).parent.mkdir(parents=True, exist_ok=True)
            for path in sorted(ZTE_PATCHES.glob("*.patch")):
                blocks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", path.read_bytes())
                selected = []
                for block in blocks:
                    m = re.search(rb"^\+\+\+ b/(\S+)", block, re.M)
                    if m and m.group(1).decode() == offload_rel:
                        selected.append(block)
                if path == patch_747:
                    self.assertEqual(len(selected), 1, "747 must touch zx279133-offload.c only")
                    dry = subprocess.run(
                        ["patch", "--dry-run", "-p1", "-f", "-F", "0"],
                        cwd=work,
                        input=path.read_bytes(),
                        capture_output=True,
                    )
                    if dry.returncode or b"offset" in dry.stdout.lower() or b"fuzz" in dry.stdout.lower():
                        self.fail(f"747 dry-run failed: {dry.stdout.decode()} {dry.stderr.decode()}")
                for block in selected:
                    res = subprocess.run(
                        ["patch", "-p1", "-f", "-F", "0"],
                        cwd=work,
                        input=block,
                        capture_output=True,
                    )
                    if res.returncode:
                        self.fail(f"{path.name}: {res.stdout.decode()} {res.stderr.decode()}")

            src = (work / offload_rel).read_text()
            self.assertIn("zte_nppt_qos_split_enabled(offload->np) &&\n\t\t\t\t     data->prio_explicit;", src)
            recalc_cond = "if (!split || !entry->spec.data.prio_explicit) {"
            recalc_assign = "new_spec.wifi_sqm_qos = new_spec.multi_port &&\n"
            self.assertIn(recalc_cond, src)
            self.assertIn(recalc_assign, src)
            self.assertGreater(
                src.index(recalc_assign),
                src.index(recalc_cond),
                "new_spec.wifi_sqm_qos must be computed AFTER prio_explicit update",
            )
            self.assertIn("new_spec.gemport <= 46U && split &&\n\t\t\t\t\tnew_spec.data.prio_explicit;", src)


if __name__ == "__main__":
    unittest.main()
