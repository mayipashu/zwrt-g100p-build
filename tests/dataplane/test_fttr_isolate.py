# SPDX-License-Identifier: GPL-2.0-only
"""Offline regression & C datapath tests for fttr0 fttr_client_isolate (patch 766)."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
PATCHES = ROOT / 'target/linux/zte/patches-7.3'
PATCH_744 = PATCHES / '744-net-zx279133-companion-fttr-0702-datapath.patch'
FTTR_FILES = (
    'drivers/net/ethernet/zte/zx279133.h',
    'drivers/net/ethernet/zte/zx279133-main.c',
    'drivers/net/ethernet/zte/zx279133-netdev.c',
    'drivers/net/ethernet/zte/zx279133-idm.c',
)


def extract_func(src, signature_prefix):
    idx = src.index(signature_prefix)
    start = src.rindex('\n', 0, idx) + 1 if '\n' in src[:idx] else 0
    end = src.index('\n}', idx) + 2
    return src[start:end] + '\n'


def extract_struct(src, struct_prefix):
    idx = src.index(struct_prefix)
    start = src.rindex('\n', 0, idx) + 1 if '\n' in src[:idx] else 0
    end = src.index('\n};', idx) + 3
    return src[start:end] + '\n'


def apply_fttr_series(root, verify_strict_from=744):
    wanted = {f.encode() for f in FTTR_FILES}
    (root / 'drivers/net/ethernet/zte').mkdir(parents=True, exist_ok=True)
    checked = []
    for patch in sorted(PATCHES.glob('*.patch')):
        chunks = []
        for diff in re.split(rb'(?m)(?=^--- (?:a/|/dev/null))', patch.read_bytes()):
            m = re.match(rb'--- [^\n]+\n\+\+\+ b/([^\s\t\r\n]+)', diff)
            if m and m.group(1) in wanted:
                chunks.append(diff)
        if not chunks:
            continue
        payload = b''.join(chunks)
        n = int(patch.name.split('-')[0])
        if n >= verify_strict_from:
            dry = subprocess.run(
                ['patch', '--dry-run', '-p1', '-f', '-F', '0', '--verbose'],
                input=payload, cwd=root, capture_output=True, timeout=30,
            )
            out = dry.stdout.decode(errors='replace')
            err = dry.stderr.decode(errors='replace')
            if dry.returncode or 'offset' in out.lower() or 'fuzz' in out.lower():
                raise AssertionError(f'{patch.name} dry-run failed:\n{out}\n{err}')
            checked.append(patch.name)
        res = subprocess.run(
            ['patch', '-p1', '-f', '-F', '0', '-s'],
            input=payload, cwd=root, capture_output=True, timeout=30,
        )
        if res.returncode:
            raise AssertionError(
                f'{patch.name} apply failed:\n'
                f'{res.stdout.decode(errors="replace")}\n'
                f'{res.stderr.decode(errors="replace")}'
            )
    return checked


class FttrClientIsolateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.checked = apply_fttr_series(cls.root)
        cls.hdr = (cls.root / FTTR_FILES[0]).read_text()
        cls.main_c = (cls.root / FTTR_FILES[1]).read_text()
        cls.netdev_c = (cls.root / FTTR_FILES[2]).read_text()
        cls.idm_c = (cls.root / FTTR_FILES[3]).read_text()

    def test_patch_series_dry_run_zero_fuzz_zero_offset(self):
        self.assertEqual(
            [name[:3] for name in self.checked],
            ['744', '745', '746', '748', '749'],
        )
        raw = PATCH_744.read_text()
        header = raw.split('diff --git ', 1)[0]
        self.assertIn('fttr_client_isolate', header)
        self.assertIn('fttr_isolate_stats', header)
        self.assertIn('switchdev', header)
        self.assertIn('isolate_lock', header)
        for rel in FTTR_FILES:
            self.assertIn(f'--- a/{rel}\n+++ b/{rel}\n', raw)
        # Ensure zero trailing whitespace on added lines in 744
        for lineno, line in enumerate(raw.splitlines(), 1):
            if line.startswith('+') and not line.startswith('+++'):
                self.assertEqual(
                    line, line.rstrip(' \t'),
                    f'744 patch line {lineno} has trailing whitespace',
                )

    def test_sysfs_and_hotpath_invariants(self):
        # Per-netdev priv struct + compile-time offset 0 safety for miniolt_stop
        self.assertIn('struct zx279133_fttr_priv {', self.hdr)
        self.assertIn('bool client_isolate;', self.hdr)
        self.assertIn('atomic64_t isolate_tx_drops;', self.hdr)
        self.assertIn('atomic64_t isolate_rx_drops;', self.hdr)
        self.assertIn('struct mutex isolate_lock;', self.hdr)
        self.assertIn('unsigned int mac_count;', self.hdr)
        self.assertIn('#if IS_ENABLED(CONFIG_NET_SWITCHDEV)', self.hdr)
        self.assertIn('struct notifier_block switchdev_nb;', self.hdr)
        self.assertIn('bool switchdev_registered;', self.hdr)
        self.assertIn('likely(!READ_ONCE(priv->client_isolate))', self.hdr)

        stop_fn = extract_func(self.netdev_c, 'static int zx279133_fttr_stop(')
        self.assertIn('static_assert(offsetof(struct zx279133_fttr_priv, eth) == 0);', stop_fn)

        alloc_fn = extract_func(self.netdev_c, 'zx279133_alloc_fttr_ndev(')
        self.assertIn('alloc_etherdev_mqs(sizeof(*priv),', alloc_fn)
        self.assertIn('priv->client_isolate = false;', alloc_fn)
        self.assertIn('atomic64_set(&priv->isolate_tx_drops, 0);', alloc_fn)
        self.assertIn('atomic64_set(&priv->isolate_rx_drops, 0);', alloc_fn)
        self.assertIn('mutex_init(&priv->isolate_lock);', alloc_fn)
        self.assertIn('priv->mac_count = 0;', alloc_fn)

        # Sysfs attributes & permissions (0644 + CAP_NET_ADMIN on store)
        self.assertIn(
            'static DEVICE_ATTR(fttr_client_isolate, 0644, fttr_client_isolate_show,\n'
            '\t\t   fttr_client_isolate_store);',
            self.netdev_c,
        )
        self.assertIn('static DEVICE_ATTR_RO(fttr_isolate_stats);', self.netdev_c)
        attrs_block = self.netdev_c[
            self.netdev_c.index('zx279133_fttr_attrs[]'):
            self.netdev_c.index('zx279133_fttr_attr_group')
        ]
        self.assertIn('&dev_attr_fttr_client_isolate.attr', attrs_block)
        self.assertIn('&dev_attr_fttr_isolate_stats.attr', attrs_block)

        store_fn = extract_func(self.netdev_c, 'static ssize_t fttr_client_isolate_store(')
        self.assertIn('if (!capable(CAP_NET_ADMIN))', store_fn)
        self.assertIn('kstrtobool(buf, &isolate)', store_fn)
        self.assertIn('mutex_lock(&priv->isolate_lock);', store_fn)
        self.assertIn('mutex_unlock(&priv->isolate_lock);', store_fn)
        self.assertIn('WRITE_ONCE(priv->client_isolate, isolate);', store_fn)
        self.assertIn('synchronize_rcu();', store_fn)
        self.assertIn('zx279133_fttr_scrub_local_macs(eth);', store_fn)
        self.assertLess(
            store_fn.index('mutex_lock(&priv->isolate_lock);'),
            store_fn.index('WRITE_ONCE(priv->client_isolate, isolate);'),
        )
        self.assertLess(
            store_fn.index('synchronize_rcu();'),
            store_fn.index('zx279133_fttr_scrub_local_macs(eth);'),
        )
        # Scrub is in-place with zero dynamic allocations (immune to GFP_ATOMIC OOM loss)
        for forbidden in ('kmalloc', 'kzalloc', 'kmemdup', 'kvcalloc'):
            self.assertNotIn(forbidden, store_fn)

        scrub_fn = extract_func(self.netdev_c, 'static void zx279133_fttr_scrub_local_macs(')
        self.assertLess(
            scrub_fn.index('spin_lock_bh(&eth->fttr_mac_lock);'),
            scrub_fn.index('rcu_read_lock();'),
        )
        self.assertLess(
            scrub_fn.index('rcu_read_unlock();'),
            scrub_fn.index('spin_unlock_bh(&eth->fttr_mac_lock);'),
        )
        for forbidden in ('kmalloc', 'kzalloc', 'kmemdup', 'kvcalloc'):
            self.assertNotIn(forbidden, scrub_fn)

        upper_fn = extract_func(self.netdev_c, 'static bool zx279133_fttr_upper_matches_mac_rcu(')
        self.assertIn('netdev_for_each_upper_dev_rcu(dev, upper, iter)', upper_fn)
        self.assertIn('upper->addr_len == ETH_ALEN && upper->dev_addr', upper_fn)
        self.assertIn('depth > 4U', upper_fn)

        local_fn = extract_func(self.netdev_c, 'static bool zx279133_fttr_is_local_mac_rcu(')
        self.assertIn('eth->companion_lan_ndev', local_fn)

        learn_fn = extract_func(self.netdev_c, 'void zx279133_fttr_learn_sa(')
        self.assertIn('READ_ONCE(priv->client_isolate)', learn_fn)
        self.assertIn('zx279133_fttr_is_local_mac_rcu(eth, fndev, mac)', learn_fn)
        self.assertLess(
            learn_fn.index('spin_lock_bh(&eth->fttr_mac_lock);'),
            learn_fn.index('rcu_read_lock();'),
        )
        self.assertLess(
            learn_fn.index('rcu_read_lock();'),
            learn_fn.index('READ_ONCE(priv->client_isolate)'),
        )

        # Switchdev roaming/anti-spoof eviction notifier scoped to fttr0 lifecycle
        is_fttr_fn = extract_func(self.netdev_c, 'static bool zx279133_fttr_is_fttr_dev(')
        self.assertIn('is_vlan_dev(dev)', is_fttr_fn)
        self.assertIn('vlan_dev_real_dev(dev)', is_fttr_fn)

        sw_ev_fn = extract_func(self.netdev_c, 'static int zx279133_fttr_switchdev_event(')
        self.assertIn('SWITCHDEV_FDB_ADD_TO_DEVICE', sw_ev_fn)
        self.assertIn('!READ_ONCE(priv->mac_count)', sw_ev_fn)
        self.assertIn('zx279133_fttr_is_fttr_dev(dev, fndev)', sw_ev_fn)
        self.assertIn('zx279133_fttr_evict_mac(eth, priv, info->addr)', sw_ev_fn)

        set_en_fn = extract_func(self.netdev_c, 'int zx279133_companion_miniolt_set_enabled(')
        self.assertIn('zx279133_fttr_register_switchdev(eth, fttr);', set_en_fn)
        self.assertGreaterEqual(
            set_en_fn.count('zx279133_fttr_unregister_switchdev(fttr);'), 2
        )

        stats_fn = extract_func(self.netdev_c, 'static ssize_t fttr_isolate_stats_show(')
        self.assertIn('enabled=%u tx_drops=%llu rx_drops=%llu total_drops=%llu\\n', stats_fn)

        # Hot-path zero-alloc / zero-overhead invariants
        rx_fn = extract_func(self.netdev_c, 'int zx279133_fttr_rx_isolate_learn(')
        for forbidden in ('kmalloc', 'kzalloc', 'kvcalloc', 'skb_copy', 'eth_hdr('):
            self.assertNotIn(forbidden, rx_fn)

        xmit_fn = extract_func(self.netdev_c, 'static netdev_tx_t zx279133_fttr_xmit(')
        self.assertIn('isolate = READ_ONCE(priv->client_isolate);', xmit_fn)
        self.assertIn('if (unlikely(isolate)) {', xmit_fn)
        self.assertIn('if (!src_gem && !is_multicast_ether_addr(da))', xmit_fn)
        self.assertLess(
            xmit_fn.index('src_gem = zx279133_fttr_lookup_mac_locked('),
            xmit_fn.index('dst_gem = zx279133_fttr_lookup_mac_locked('),
        )
        self.assertLess(
            xmit_fn.index('atomic64_inc(&priv->isolate_tx_drops);'),
            xmit_fn.index('skb_copy(skb, GFP_ATOMIC)'),
        )

        # RX hook stays in idm.c without using eth_hdr()
        fttr_rx_win = self.idm_c[
            self.idm_c.index('ZX279133_ZX201_FTTR_TPID'):
            self.idm_c.index('ZX279133_ZX201_FTTR_TPID') + 1800
        ]
        self.assertIn('zx279133_fttr_rx_check(eth, fndev, skb, gem_id)', fttr_rx_win)
        self.assertNotIn('eth_hdr(skb)', fttr_rx_win)

    def test_real_c_sysfs_controls_and_rx_tx_isolation_datapath(self):
        cc = os.environ.get('CC') or shutil.which('clang') or shutil.which('cc')
        if not cc:
            self.skipTest('requires host C compiler (clang or cc)')

        pieces = [
            extract_struct(self.hdr, 'struct zx279133_fttr_mac_entry {'),
            extract_struct(self.hdr, 'struct zx279133_fttr_gems {'),
            extract_struct(self.hdr, 'struct zx279133_fttr_priv {'),
            'int zx279133_fttr_rx_isolate_learn(struct zx279133_eth *eth,\n'
            '\t\t\t\t   struct net_device *fndev,\n'
            '\t\t\t\t   const struct sk_buff *skb, u16 gem_id);\n',
            extract_func(self.hdr, 'static inline int zx279133_fttr_rx_check('),
            extract_func(self.netdev_c, 'static bool zx279133_fttr_upper_matches_mac_rcu('),
            extract_func(self.netdev_c, 'static bool zx279133_fttr_is_local_mac_rcu('),
            extract_func(self.netdev_c, 'static bool zx279133_fttr_learn_sa_locked('),
            extract_func(self.netdev_c, 'void zx279133_fttr_learn_sa('),
            extract_func(self.netdev_c, 'static u16 zx279133_fttr_lookup_mac_locked('),
            extract_func(self.netdev_c, 'static u16 zx279133_fttr_lookup_mac('),
            extract_func(self.netdev_c, 'static bool zx279133_fttr_gem_in_list('),
            extract_func(self.netdev_c, 'int zx279133_fttr_rx_isolate_learn('),
            extract_func(self.netdev_c, 'static void zx279133_fttr_scrub_local_macs('),
            extract_func(self.netdev_c, 'static bool zx279133_fttr_is_fttr_dev('),
            extract_func(self.netdev_c, 'static void zx279133_fttr_evict_mac('),
            extract_func(self.netdev_c, 'static int zx279133_fttr_switchdev_event('),
            extract_func(self.netdev_c, 'static void zx279133_fttr_register_switchdev('),
            extract_func(self.netdev_c, 'static void zx279133_fttr_unregister_switchdev('),
            extract_func(self.netdev_c, 'static ssize_t fttr_client_isolate_show('),
            extract_func(self.netdev_c, 'static ssize_t fttr_client_isolate_store('),
            extract_func(self.netdev_c, 'static ssize_t fttr_isolate_stats_show('),
            extract_func(self.netdev_c, 'static netdev_tx_t zx279133_fttr_xmit('),
        ]

        harness = self.root / 'test_fttr_isolate.c'
        harness.write_text(r'''
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int netdev_tx_t;

#define ETH_ALEN 6
#define ETH_HLEN 14
#define HZ 100UL
#define GFP_ATOMIC 0
#define NETDEV_TX_OK 0
#define NETDEV_TX_BUSY 1
#define CAP_NET_ADMIN 12
#define NOTIFY_DONE 0x0000
#define SWITCHDEV_FDB_ADD_TO_DEVICE 1UL
#define SWITCHDEV_FDB_DEL_TO_DEVICE 2UL
#define IS_ENABLED(cfg) 1
#define ZX279133_FTTR_MAC_BUCKETS 4096U
#define ZX279133_FTTR_MAC_PROBE_MAX 16U
#define ZX279133_FTTR_MAC_AGE_SECS 300U
#define ZX279133_FTTR_MAX_GEMS 100U
#define ZX279133_FTTR_GEM_MIN 1U
#define ZX279133_FTTR_GEM_MAX 4095U

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define time_before(a, b) time_after(b, a)
#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))
#define dev_warn(dev, fmt, ...) ((void)(dev))

struct rcu_head { int unused; };
struct mutex { int locked; };
typedef struct { long long counter; } atomic64_t;
static inline long long atomic64_read(const atomic64_t *v) { return v->counter; }
static inline void atomic64_set(atomic64_t *v, long long i) { v->counter = i; }
static inline void atomic64_inc(atomic64_t *v) { v->counter++; }

struct notifier_block;
typedef int (*notifier_fn_t)(struct notifier_block *nb, unsigned long action, void *data);
struct notifier_block {
    notifier_fn_t notifier_call;
};

struct device { void *ndev_ptr; };
struct device_attribute { int unused; };
struct list_head {
    struct list_head *next;
    struct net_device *dev;
};
struct net_device {
    struct device dev;
    u8 *dev_addr;
    u8 dev_addr_buf[ETH_ALEN];
    u8 addr_len;
    bool running;
    bool is_vlan;
    struct net_device *vlan_real_dev;
    void *priv;
    struct list_head uppers;
    unsigned long tx_dropped;
    unsigned long rx_dropped;
};
struct switchdev_notifier_info {
    struct net_device *dev;
};
struct switchdev_notifier_fdb_info {
    struct switchdev_notifier_info info;
    const unsigned char *addr;
    u16 vid;
};
struct sk_buff {
    u8 buf[128];
    u8 *data;
    unsigned int len;
    bool heap_alloc;
};

struct zx279133_fttr_mac_entry;
struct zx279133_fttr_gems;

struct zx279133_eth {
    struct device *dev;
    struct net_device *ndev;
    struct net_device *fttr_ndev;
    struct net_device *companion_lan_ndev;
    int fttr_mac_lock;
    struct zx279133_fttr_mac_entry *fttr_mac_tbl;
    struct zx279133_fttr_gems *fttr_gems;
};

static unsigned long jiffies = 1000UL;
static bool g_cap_net_admin = true;
static unsigned int g_mac_locks = 0;
static unsigned int g_active_mac_locks = 0;
static unsigned int g_isolate_locks = 0;
static unsigned int g_active_isolate_locks = 0;
static unsigned int g_rcu_depth = 0;
static unsigned int g_sync_rcu_calls = 0;
static unsigned int g_skb_copies = 0;
static bool g_require_spin_outer = false;
static struct notifier_block *g_registered_sw_nb = NULL;
static unsigned int g_sw_reg_calls = 0;
static unsigned int g_sw_unreg_calls = 0;

struct tx_record {
    u16 gem_id;
    u8 da[ETH_ALEN];
    u8 sa[ETH_ALEN];
};
static struct tx_record g_tx_log[32];
static unsigned int g_tx_count = 0;

static inline void *netdev_priv(const struct net_device *dev) { return dev->priv; }
static inline struct net_device *to_net_dev(struct device *dev) { return (struct net_device *)dev->ndev_ptr; }
static inline bool netif_running(const struct net_device *dev) { return dev && dev->running; }
static inline bool is_vlan_dev(const struct net_device *dev) { return dev && dev->is_vlan; }
static inline struct net_device *vlan_dev_real_dev(const struct net_device *dev) { return dev->vlan_real_dev; }
static inline struct net_device *switchdev_notifier_info_to_dev(const struct switchdev_notifier_info *info)
{
    return info ? info->dev : NULL;
}
static int register_switchdev_notifier(struct notifier_block *nb)
{
    assert(g_registered_sw_nb == NULL);
    g_registered_sw_nb = nb;
    g_sw_reg_calls++;
    return 0;
}
static int unregister_switchdev_notifier(struct notifier_block *nb)
{
    assert(g_registered_sw_nb == nb);
    g_registered_sw_nb = NULL;
    g_sw_unreg_calls++;
    return 0;
}
#define netdev_for_each_upper_dev_rcu(dev, up, iter) \
    for ((iter) = (assert(g_rcu_depth > 0), (dev)->uppers.next); \
         (iter) != NULL && (((up) = (iter)->dev) != NULL); \
         (iter) = (iter)->next)
static inline void dev_core_stats_tx_dropped_inc(struct net_device *dev) { dev->tx_dropped++; }
static inline void dev_core_stats_rx_dropped_inc(struct net_device *dev) { dev->rx_dropped++; }
static inline void rcu_read_lock(void) { g_rcu_depth++; }
static inline void rcu_read_unlock(void) { assert(g_rcu_depth > 0); g_rcu_depth--; }
static inline void synchronize_rcu(void) {
    assert(g_rcu_depth == 0);
    assert(g_active_mac_locks == 0);
    assert(g_active_isolate_locks == 1);
    g_sync_rcu_calls++;
}
#define rcu_dereference(p) (assert(g_rcu_depth > 0), (p))
#define rcu_access_pointer(p) (p)

static inline void mutex_lock(struct mutex *m) {
    assert(m->locked == 0);
    m->locked = 1;
    g_isolate_locks++;
    g_active_isolate_locks++;
}
static inline void mutex_unlock(struct mutex *m) {
    assert(m->locked == 1);
    m->locked = 0;
    assert(g_active_isolate_locks > 0);
    g_active_isolate_locks--;
}

static inline void spin_lock_bh(int *lock) {
    assert(*lock == 0);
    if (g_require_spin_outer)
        assert(g_rcu_depth == 0);
    *lock = 1;
    g_mac_locks++;
    g_active_mac_locks++;
}
static inline void spin_unlock_bh(int *lock) {
    assert(*lock == 1);
    if (g_require_spin_outer)
        assert(g_rcu_depth == 0);
    *lock = 0;
    assert(g_active_mac_locks > 0);
    g_active_mac_locks--;
}

static inline bool capable(int cap) {
    assert(cap == CAP_NET_ADMIN);
    return g_cap_net_admin;
}

static int kstrtobool(const char *s, bool *res)
{
    if (!s || !s[0])
        return -EINVAL;
    switch (s[0]) {
    case 'y': case 'Y': case '1':
        if (s[1] == '\0' || s[1] == '\n') { *res = true; return 0; }
        return -EINVAL;
    case 'n': case 'N': case '0':
        if (s[1] == '\0' || s[1] == '\n') { *res = false; return 0; }
        return -EINVAL;
    default:
        return -EINVAL;
    }
}

static int sysfs_emit(char *buf, const char *fmt, ...)
{
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(buf, 4096, fmt, ap);
    va_end(ap);
    return n;
}

static inline bool is_multicast_ether_addr(const u8 *m) { return (m[0] & 1U) != 0; }
static inline bool is_valid_ether_addr(const u8 *m)
{
    if (is_multicast_ether_addr(m))
        return false;
    return (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) != 0;
}
static inline bool ether_addr_equal(const u8 *a, const u8 *b) { return memcmp(a, b, ETH_ALEN) == 0; }
static inline void ether_addr_copy(u8 *d, const u8 *s) { memcpy(d, s, ETH_ALEN); }
static inline bool pskb_may_pull(struct sk_buff *skb, unsigned int len) { return skb->len >= len; }

static struct sk_buff *skb_copy(const struct sk_buff *skb, int gfp)
{
    struct sk_buff *c = calloc(1, sizeof(*c));
    (void)gfp;
    assert(c);
    memcpy(c->buf, skb->data, skb->len);
    c->data = c->buf;
    c->len = skb->len;
    c->heap_alloc = true;
    g_skb_copies++;
    return c;
}

static void dev_kfree_skb_any(struct sk_buff *skb)
{
    if (skb && skb->heap_alloc)
        free(skb);
}
static void dev_consume_skb_any(struct sk_buff *skb) { dev_kfree_skb_any(skb); }

static u32 zx279133_fttr_mac_hash(const u8 *mac)
{
    u32 h = 2166136261U;
    for (int i = 0; i < ETH_ALEN; i++)
        h = (h ^ mac[i]) * 16777619U;
    return h & (ZX279133_FTTR_MAC_BUCKETS - 1U);
}

static netdev_tx_t zx279133_start_xmit_common(struct sk_buff *skb,
                                              struct net_device *hw_ndev,
                                              struct net_device *ndev,
                                              u16 fttr_gem_id)
{
    (void)hw_ndev;
    (void)ndev;
    assert(g_tx_count < 32);
    g_tx_log[g_tx_count].gem_id = fttr_gem_id;
    ether_addr_copy(g_tx_log[g_tx_count].da, skb->data);
    ether_addr_copy(g_tx_log[g_tx_count].sa, skb->data + ETH_ALEN);
    g_tx_count++;
    dev_consume_skb_any(skb);
    return NETDEV_TX_OK;
}
''' + '\n'.join(pieces) + r'''

static unsigned int count_valid_macs(const struct zx279133_eth *eth)
{
    unsigned int n = 0;
    for (unsigned int i = 0; i < ZX279133_FTTR_MAC_BUCKETS; i++)
        if (eth->fttr_mac_tbl[i].valid)
            n++;
    return n;
}

static struct sk_buff make_frame(const u8 da[6], const u8 sa[6])
{
    struct sk_buff skb;
    memset(&skb, 0, sizeof(skb));
    memcpy(skb.buf, da, ETH_ALEN);
    memcpy(skb.buf + ETH_ALEN, sa, ETH_ALEN);
    skb.buf[12] = 0x08;
    skb.buf[13] = 0x00;
    skb.data = skb.buf;
    skb.len = 60;
    return skb;
}

static void fire_switchdev_fdb(unsigned long event, struct net_device *dev, const u8 *mac, u16 vid)
{
    struct switchdev_notifier_fdb_info info = {
        .info = { .dev = dev },
        .addr = mac,
        .vid = vid,
    };
    assert(g_registered_sw_nb && g_registered_sw_nb->notifier_call);
    assert(g_registered_sw_nb->notifier_call(g_registered_sw_nb, event, &info) == NOTIFY_DONE);
}

int main(void)
{
    struct device plat_dev = { 0 };
    struct zx279133_eth eth = { .dev = &plat_dev };
    struct net_device wan_ndev = { .running = true, .addr_len = ETH_ALEN };
    struct net_device comp_lan_ndev = { .running = true, .addr_len = ETH_ALEN };
    struct net_device br_ndev = { .running = true, .addr_len = ETH_ALEN };
    struct net_device noneth_upper = { .running = true, .addr_len = 4 };
    struct net_device nulladdr_upper = { .running = true, .addr_len = ETH_ALEN, .dev_addr = NULL };
    struct net_device vlan100_ndev = { .running = true, .addr_len = ETH_ALEN, .is_vlan = true };
    struct net_device qinq200_ndev = { .running = true, .addr_len = ETH_ALEN, .is_vlan = true };
    struct net_device br_cam_ndev = { .running = true, .addr_len = ETH_ALEN };
    struct net_device fttr_ndev = { .running = true, .addr_len = ETH_ALEN };
    struct net_device lan2_ndev = { .running = true, .addr_len = ETH_ALEN };
    struct net_device lan2_vlan100_ndev = { .running = true, .addr_len = ETH_ALEN, .is_vlan = true, .vlan_real_dev = &lan2_ndev };
    struct list_head fttr_up_nulladdr = { .next = NULL, .dev = &nulladdr_upper };
    struct list_head fttr_up_noneth = { .next = &fttr_up_nulladdr, .dev = &noneth_upper };
    struct list_head fttr_up_br = { .next = &fttr_up_noneth, .dev = &br_ndev };
    struct list_head fttr_up_vlan = { .next = &fttr_up_br, .dev = &vlan100_ndev };
    struct list_head vlan_up_brcam = { .next = NULL, .dev = &br_cam_ndev };
    struct zx279133_fttr_priv priv = { .eth = &eth, .client_isolate = false };
    struct zx279133_fttr_gems gems = { .count = 3, .gems = { 256, 257, 258 } };
    struct device_attribute attr = { 0 };
    char buf[256];

    const u8 mac_gw[6]       = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x01 };
    const u8 mac_br[6]       = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x02 };
    const u8 mac_fttr[6]     = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x03 };
    const u8 mac_comp_lan[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x04 };
    const u8 mac_vlan100[6]  = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x10 };
    const u8 mac_br_cam[6]   = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x20 };
    const u8 mac_nvr[6]      = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01 };
    const u8 mac_cam_a[6]    = { 0x02, 0xca, 0x00, 0x00, 0x00, 0x01 };
    const u8 mac_cam_b[6]    = { 0x02, 0xca, 0x00, 0x00, 0x00, 0x02 };
    const u8 mac_cam_c[6]    = { 0x02, 0xca, 0x00, 0x00, 0x00, 0x03 };
    const u8 mac_unk[6]      = { 0x02, 0xde, 0xad, 0xbe, 0xef, 0x99 };
    const u8 mac_bcast[6]    = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    const u8 mac_mcast[6]    = { 0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa };
    const u8 mac_zero[6]     = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

    wan_ndev.dev_addr = wan_ndev.dev_addr_buf;
    comp_lan_ndev.dev_addr = comp_lan_ndev.dev_addr_buf;
    br_ndev.dev_addr = br_ndev.dev_addr_buf;
    noneth_upper.dev_addr = noneth_upper.dev_addr_buf;
    vlan100_ndev.dev_addr = vlan100_ndev.dev_addr_buf;
    br_cam_ndev.dev_addr = br_cam_ndev.dev_addr_buf;
    fttr_ndev.dev_addr = fttr_ndev.dev_addr_buf;
    ether_addr_copy(wan_ndev.dev_addr, mac_gw);
    ether_addr_copy(comp_lan_ndev.dev_addr, mac_comp_lan);
    ether_addr_copy(br_ndev.dev_addr, mac_br);
    ether_addr_copy(noneth_upper.dev_addr, mac_nvr); /* non-Ethernet addr_len=4 must be ignored */
    ether_addr_copy(vlan100_ndev.dev_addr, mac_vlan100);
    ether_addr_copy(br_cam_ndev.dev_addr, mac_br_cam);
    ether_addr_copy(fttr_ndev.dev_addr, mac_fttr);
    vlan100_ndev.vlan_real_dev = &fttr_ndev;
    qinq200_ndev.vlan_real_dev = &vlan100_ndev;
    fttr_ndev.uppers.next = &fttr_up_vlan;
    vlan100_ndev.uppers.next = &vlan_up_brcam;
    fttr_ndev.dev.ndev_ptr = &fttr_ndev;
    fttr_ndev.priv = &priv;
    atomic64_set(&priv.isolate_tx_drops, 0);
    atomic64_set(&priv.isolate_rx_drops, 0);

    eth.ndev = &wan_ndev;
    eth.fttr_ndev = &fttr_ndev;
    eth.companion_lan_ndev = &comp_lan_ndev;
    eth.fttr_gems = &gems;
    eth.fttr_mac_tbl = calloc(ZX279133_FTTR_MAC_BUCKETS, sizeof(*eth.fttr_mac_tbl));
    assert(eth.fttr_mac_tbl);

    /* Register switchdev notifier scoped to fttr0 lifecycle */
    zx279133_fttr_register_switchdev(&eth, &fttr_ndev);
    assert(priv.switchdev_registered && g_sw_reg_calls == 1);

    /* 1. Default state & sysfs validation */
    assert(fttr_client_isolate_show(&fttr_ndev.dev, &attr, buf) > 0);
    assert(strcmp(buf, "0\n") == 0);
    assert(fttr_isolate_stats_show(&fttr_ndev.dev, &attr, buf) > 0);
    assert(strcmp(buf, "enabled=0 tx_drops=0 rx_drops=0 total_drops=0\n") == 0);

    g_cap_net_admin = false;
    assert(fttr_client_isolate_store(&fttr_ndev.dev, &attr, "1\n", 2) == -EPERM);
    g_cap_net_admin = true;
    assert(fttr_client_isolate_store(&fttr_ndev.dev, &attr, "2\n", 2) == -EINVAL);
    assert(fttr_client_isolate_store(&fttr_ndev.dev, &attr, "bad", 3) == -EINVAL);
    assert(fttr_client_isolate_store(&fttr_ndev.dev, &attr, "", 0) == -EINVAL);
    eth.fttr_ndev = NULL;
    assert(fttr_client_isolate_store(&fttr_ndev.dev, &attr, "1\n", 2) == -ENODEV);
    assert(g_active_isolate_locks == 0);
    eth.fttr_ndev = &fttr_ndev;

    /* Empty table: switchdev event fast-skips locklessly via mac_count == 0 */
    g_mac_locks = 0;
    fire_switchdev_fdb(SWITCHDEV_FDB_ADD_TO_DEVICE, &lan2_ndev, mac_cam_a, 0);
    assert(g_mac_locks == 0);

    /* 2. Backwards compatibility with isolate=0 (default fast path) + lock-order verification */
    g_require_spin_outer = true;
    zx279133_fttr_learn_sa(&eth, mac_cam_a, 256);
    zx279133_fttr_learn_sa(&eth, mac_cam_b, 257);
    zx279133_fttr_learn_sa(&eth, mac_cam_c, 258);
    assert(priv.mac_count == 3 && count_valid_macs(&eth) == 3);
    g_require_spin_outer = false;

    struct sk_buff skb = make_frame(mac_cam_b, mac_cam_a);
    g_mac_locks = 0;
    rcu_read_lock();
    assert(zx279133_fttr_rx_check(&eth, &fttr_ndev, &skb, 256) == 0);
    rcu_read_unlock();
    assert(g_mac_locks == 0); /* zero lock overhead when isolate==0 */

    /* TX lateral unicast & broadcast anti-reflection work when isolate==0 */
    g_tx_count = 0;
    skb = make_frame(mac_cam_b, mac_cam_a);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 1 && g_tx_log[0].gem_id == 257);

    g_tx_count = 0;
    skb = make_frame(mac_bcast, mac_cam_a);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 2 && g_tx_log[0].gem_id == 257 && g_tx_log[1].gem_id == 258);

    /* Pre-poison direct bridge, VLAN upper (fttr0.100), bridge behind VLAN upper,
     * and companion LAN netdev while isolate==0; enabling isolate=1 must serialize
     * under isolate_lock, call synchronize_rcu(), enforce spin_lock_bh->rcu_read_lock
     * order in scrub, and purge all four while preserving mac_count invariant.
     */
    zx279133_fttr_learn_sa(&eth, mac_br, 256);
    zx279133_fttr_learn_sa(&eth, mac_vlan100, 257);
    zx279133_fttr_learn_sa(&eth, mac_br_cam, 258);
    zx279133_fttr_learn_sa(&eth, mac_comp_lan, 256);
    assert(priv.mac_count == 7 && count_valid_macs(&eth) == 7);
    assert(zx279133_fttr_lookup_mac(&eth, mac_br) == 256);
    assert(zx279133_fttr_lookup_mac(&eth, mac_vlan100) == 257);
    assert(zx279133_fttr_lookup_mac(&eth, mac_br_cam) == 258);
    assert(zx279133_fttr_lookup_mac(&eth, mac_comp_lan) == 256);
    g_sync_rcu_calls = 0;
    g_isolate_locks = 0;
    g_require_spin_outer = true;
    assert(fttr_client_isolate_store(&fttr_ndev.dev, &attr, "1\n", 2) == 2);
    g_require_spin_outer = false;
    assert(g_isolate_locks == 1 && g_active_isolate_locks == 0);
    assert(g_sync_rcu_calls == 1);
    assert(zx279133_fttr_lookup_mac(&eth, mac_br) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_vlan100) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_br_cam) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_comp_lan) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_cam_a) == 256);
    assert(priv.mac_count == 3 && count_valid_macs(&eth) == 3);
    assert(fttr_client_isolate_show(&fttr_ndev.dev, &attr, buf) > 0);
    assert(strcmp(buf, "1\n") == 0);

    /* Concurrent in-flight RX race check: calling zx279133_fttr_learn_sa() after
     * isolate=1 must atomically reject local, companion LAN, VLAN upper, and
     * upper-bridge MACs under fttr_mac_lock (spin_lock_bh outer) while permitting
     * normal ONU MACs and ignoring non-Ethernet upper devices (addr_len != 6).
     */
    g_require_spin_outer = true;
    zx279133_fttr_learn_sa(&eth, mac_gw, 256);
    zx279133_fttr_learn_sa(&eth, mac_br, 256);
    zx279133_fttr_learn_sa(&eth, mac_fttr, 256);
    zx279133_fttr_learn_sa(&eth, mac_comp_lan, 256);
    zx279133_fttr_learn_sa(&eth, mac_vlan100, 256);
    zx279133_fttr_learn_sa(&eth, mac_br_cam, 256);
    assert(zx279133_fttr_lookup_mac(&eth, mac_gw) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_br) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_fttr) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_comp_lan) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_vlan100) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_br_cam) == 0);
    zx279133_fttr_learn_sa(&eth, mac_cam_c, 258);
    g_require_spin_outer = false;
    assert(zx279133_fttr_lookup_mac(&eth, mac_cam_c) == 258);
    assert(priv.mac_count == 3 && count_valid_macs(&eth) == 3);

    /* 3. RX isolation with isolate==1 */
    /* 3a. Camera A -> Main Router (gw/br/fttr/comp_lan/vlan100/br_cam), NVR, ARP bcast, mcast MUST PASS */
    const u8 *allowed_rx_das[] = {
        mac_gw, mac_br, mac_fttr, mac_comp_lan, mac_vlan100, mac_br_cam, mac_nvr, mac_bcast, mac_mcast
    };
    for (size_t i = 0; i < sizeof(allowed_rx_das) / sizeof(allowed_rx_das[0]); i++) {
        skb = make_frame(allowed_rx_das[i], mac_cam_a);
        g_mac_locks = 0;
        rcu_read_lock();
        assert(zx279133_fttr_rx_check(&eth, &fttr_ndev, &skb, 256) == 1);
        rcu_read_unlock();
        assert(g_mac_locks == 1); /* single lock hold: zero extra contention */
    }
    assert(atomic64_read(&priv.isolate_rx_drops) == 0);
    assert(fttr_ndev.rx_dropped == 0);

    /* 3b. Camera A -> Camera B (cross-GEM lateral unicast) MUST DROP */
    skb = make_frame(mac_cam_b, mac_cam_a);
    rcu_read_lock();
    assert(zx279133_fttr_rx_check(&eth, &fttr_ndev, &skb, 256) == -1);
    rcu_read_unlock();
    assert(atomic64_read(&priv.isolate_rx_drops) == 1);

    /* 3c. Camera A -> Camera A (same-GEM reflection) MUST DROP */
    skb = make_frame(mac_cam_a, mac_cam_a);
    rcu_read_lock();
    assert(zx279133_fttr_rx_check(&eth, &fttr_ndev, &skb, 256) == -1);
    rcu_read_unlock();
    assert(atomic64_read(&priv.isolate_rx_drops) == 2);

    /* 3d. Spoofed local router/bridge/comp_lan/VLAN-upper/upper-bridge/fttr0/zero/mcast SA MUST DROP locklessly */
    const u8 *spoof_sas[] = {
        mac_gw, mac_br, mac_fttr, mac_comp_lan, mac_vlan100, mac_br_cam, mac_zero, mac_mcast
    };
    for (size_t i = 0; i < sizeof(spoof_sas) / sizeof(spoof_sas[0]); i++) {
        skb = make_frame(mac_bcast, spoof_sas[i]);
        g_mac_locks = 0;
        rcu_read_lock();
        assert(zx279133_fttr_rx_check(&eth, &fttr_ndev, &skb, 256) == -1);
        rcu_read_unlock();
        assert(g_mac_locks == 0);
    }
    assert(atomic64_read(&priv.isolate_rx_drops) == 10);
    assert(zx279133_fttr_lookup_mac(&eth, mac_gw) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_br) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_fttr) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_comp_lan) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_vlan100) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_br_cam) == 0);

    /* 3e. Spoofed NVR SA attacking Camera B MUST DROP and NOT poison mac_nvr */
    skb = make_frame(mac_cam_b, mac_nvr);
    rcu_read_lock();
    assert(zx279133_fttr_rx_check(&eth, &fttr_ndev, &skb, 256) == -1);
    rcu_read_unlock();
    assert(atomic64_read(&priv.isolate_rx_drops) == 11);
    assert(zx279133_fttr_lookup_mac(&eth, mac_nvr) == 0);
    assert(fttr_ndev.rx_dropped == 11);

    /* 4. TX isolation with isolate==1 */
    /* 4a. Uplink (Router / Bridge / VLAN-upper Bridge / NVR) -> Camera unicast MUST PASS in 1 lock */
    g_tx_count = 0;
    g_mac_locks = 0;
    g_skb_copies = 0;
    skb = make_frame(mac_cam_a, mac_br);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 1 && g_tx_log[0].gem_id == 256);
    assert(g_mac_locks == 1 && g_skb_copies == 0);

    g_tx_count = 0;
    skb = make_frame(mac_cam_a, mac_br_cam);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 1 && g_tx_log[0].gem_id == 256);

    g_tx_count = 0;
    skb = make_frame(mac_cam_b, mac_nvr);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 1 && g_tx_log[0].gem_id == 257);

    /* 4b. Uplink (Router / VLAN-upper Bridge / NVR) -> Broadcast & unknown-UC MUST PASS */
    g_tx_count = 0;
    skb = make_frame(mac_bcast, mac_br);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 3 && g_tx_log[0].gem_id == 256 &&
           g_tx_log[1].gem_id == 257 && g_tx_log[2].gem_id == 258);

    g_tx_count = 0;
    skb = make_frame(mac_bcast, mac_br_cam);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 3);

    g_tx_count = 0;
    skb = make_frame(mac_unk, mac_nvr);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 3);
    assert(atomic64_read(&priv.isolate_tx_drops) == 0);
    assert(fttr_ndev.tx_dropped == 0);

    /* 4c. Camera A -> Camera B unicast, Camera A reflection, broadcast storm,
     *     multicast discovery, unknown-UC scan MUST ALL BE BLOCKED with 0 copies
     */
    const u8 *blocked_tx_das[] = { mac_cam_b, mac_cam_a, mac_bcast, mac_mcast, mac_unk };
    for (size_t i = 0; i < sizeof(blocked_tx_das) / sizeof(blocked_tx_das[0]); i++) {
        g_tx_count = 0;
        g_skb_copies = 0;
        g_mac_locks = 0;
        skb = make_frame(blocked_tx_das[i], mac_cam_a);
        assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
        assert(g_tx_count == 0);
        assert(g_skb_copies == 0);
        assert(g_mac_locks == 1);
    }
    assert(atomic64_read(&priv.isolate_tx_drops) == 5);

    /* 4d. Invalid/zero/multicast SA on TX MUST DROP locklessly */
    g_tx_count = 0;
    g_mac_locks = 0;
    skb = make_frame(mac_bcast, mac_zero);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 0 && g_mac_locks == 0);

    skb = make_frame(mac_bcast, mac_mcast);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 0 && g_mac_locks == 0);
    assert(atomic64_read(&priv.isolate_tx_drops) == 7);
    assert(fttr_ndev.tx_dropped == 7);

    /* 4e. Prove TX isolation drops before dst_gem lookup: age mac_cam_c while keeping
     *     mac_cam_a fresh; TX mac_cam_a -> mac_cam_c drops on src_gem without touching
     *     mac_cam_c's expired slot (valid stays true, mac_count unchanged).
     */
    jiffies += (ZX279133_FTTR_MAC_AGE_SECS * HZ) + 1UL;
    zx279133_fttr_learn_sa(&eth, mac_cam_a, 256);
    zx279133_fttr_learn_sa(&eth, mac_cam_b, 257);
    unsigned int valid_before_tx = count_valid_macs(&eth);
    assert(valid_before_tx == 3 && priv.mac_count == 3);
    g_tx_count = 0;
    skb = make_frame(mac_cam_c, mac_cam_a);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 0);
    assert(count_valid_macs(&eth) == valid_before_tx); /* dst_gem lookup was skipped */
    assert(atomic64_read(&priv.isolate_tx_drops) == 8);
    zx279133_fttr_learn_sa(&eth, mac_cam_c, 258); /* refresh cam_c for switchdev tests */

    /* 5. Switchdev FDB notifier hardening: roaming eviction, VLAN self-exclusion, anti-DoS */
    /* 5a. Learning on fttr0, fttr0.100 (VLAN), or fttr0.100.200 (QinQ) MUST NOT evict */
    struct net_device *self_devs[] = { &fttr_ndev, &vlan100_ndev, &qinq200_ndev };
    for (size_t i = 0; i < sizeof(self_devs) / sizeof(self_devs[0]); i++) {
        g_mac_locks = 0;
        fire_switchdev_fdb(SWITCHDEV_FDB_ADD_TO_DEVICE, self_devs[i], mac_cam_b, 100);
        assert(g_mac_locks == 0);
        assert(zx279133_fttr_lookup_mac(&eth, mac_cam_b) == 257);
    }

    /* 5b. Non-ADD events and invalid/multicast/NULL addresses are ignored locklessly */
    g_mac_locks = 0;
    fire_switchdev_fdb(SWITCHDEV_FDB_DEL_TO_DEVICE, &lan2_ndev, mac_cam_b, 0);
    fire_switchdev_fdb(SWITCHDEV_FDB_ADD_TO_DEVICE, &lan2_ndev, mac_mcast, 0);
    fire_switchdev_fdb(SWITCHDEV_FDB_ADD_TO_DEVICE, &lan2_ndev, mac_zero, 0);
    fire_switchdev_fdb(SWITCHDEV_FDB_ADD_TO_DEVICE, &lan2_ndev, NULL, 0);
    assert(g_mac_locks == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_cam_b) == 257);

    /* 5c. FTTR -> LAN/Wi-Fi roam: SWITCHDEV_FDB_ADD_TO_DEVICE on lan2 immediately evicts
     *     mac_cam_a so BOTH TX (roamed client -> cam_b) and RX (cam_b -> roamed client)
     *     succeed with zero 300s blackhole under fttr_client_isolate=1.
     */
    assert(zx279133_fttr_lookup_mac(&eth, mac_cam_a) == 256);
    fire_switchdev_fdb(SWITCHDEV_FDB_ADD_TO_DEVICE, &lan2_ndev, mac_cam_a, 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_cam_a) == 0);
    assert(priv.mac_count == 2 && count_valid_macs(&eth) == 2);

    g_tx_count = 0;
    skb = make_frame(mac_cam_b, mac_cam_a);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 1 && g_tx_log[0].gem_id == 257);

    skb = make_frame(mac_cam_a, mac_cam_b);
    rcu_read_lock();
    assert(zx279133_fttr_rx_check(&eth, &fttr_ndev, &skb, 257) == 1);
    rcu_read_unlock();

    /* 5d. VLAN upper on non-fttr0 port (lan2.100) MUST evict */
    fire_switchdev_fdb(SWITCHDEV_FDB_ADD_TO_DEVICE, &lan2_vlan100_ndev, mac_cam_c, 100);
    assert(zx279133_fttr_lookup_mac(&eth, mac_cam_c) == 0);
    assert(priv.mac_count == 1 && count_valid_macs(&eth) == 1);

    /* 5e. Anti-DoS: slave ONU spoofs NVR MAC (broadcast frame) poisoning fttr_mac_tbl;
     *     legitimate NVR FDB add on lan2 immediately evicts poisoned entry so NVR->cam_b
     *     TX succeeds again instead of suffering a 300s DoS.
     */
    skb = make_frame(mac_bcast, mac_nvr);
    rcu_read_lock();
    assert(zx279133_fttr_rx_check(&eth, &fttr_ndev, &skb, 256) == 1);
    rcu_read_unlock();
    assert(zx279133_fttr_lookup_mac(&eth, mac_nvr) == 256);
    assert(priv.mac_count == 2 && count_valid_macs(&eth) == 2);

    g_tx_count = 0;
    skb = make_frame(mac_cam_b, mac_nvr);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 0); /* temporarily poisoned */
    assert(atomic64_read(&priv.isolate_tx_drops) == 9);

    fire_switchdev_fdb(SWITCHDEV_FDB_ADD_TO_DEVICE, &lan2_ndev, mac_nvr, 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_nvr) == 0);
    assert(priv.mac_count == 1 && count_valid_macs(&eth) == 1);

    g_tx_count = 0;
    skb = make_frame(mac_cam_b, mac_nvr);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 1 && g_tx_log[0].gem_id == 257); /* DoS neutralized immediately */

    /* Re-learn cam_a on GEM 256 for telemetry & disable checks */
    zx279133_fttr_learn_sa(&eth, mac_cam_a, 256);
    assert(priv.mac_count == 2 && count_valid_macs(&eth) == 2);

    /* 6. Telemetry stats output & disable transition */
    assert(fttr_isolate_stats_show(&fttr_ndev.dev, &attr, buf) > 0);
    assert(strcmp(buf, "enabled=1 tx_drops=9 rx_drops=11 total_drops=20\n") == 0);

    assert(fttr_client_isolate_store(&fttr_ndev.dev, &attr, "0\n", 2) == 2);
    assert(fttr_isolate_stats_show(&fttr_ndev.dev, &attr, buf) > 0);
    assert(strcmp(buf, "enabled=0 tx_drops=9 rx_drops=11 total_drops=20\n") == 0);

    /* Lateral traffic resumes immediately after disabling isolation */
    g_tx_count = 0;
    skb = make_frame(mac_cam_b, mac_cam_a);
    assert(zx279133_fttr_xmit(&skb, &fttr_ndev) == NETDEV_TX_OK);
    assert(g_tx_count == 1 && g_tx_log[0].gem_id == 257);

    /* Aging check: re-enable isolation and expire mac_cam_b after 300s */
    assert(fttr_client_isolate_store(&fttr_ndev.dev, &attr, "1\n", 2) == 2);
    jiffies += (ZX279133_FTTR_MAC_AGE_SECS * HZ) + 1UL;
    skb = make_frame(mac_cam_b, mac_cam_a);
    rcu_read_lock();
    assert(zx279133_fttr_rx_check(&eth, &fttr_ndev, &skb, 256) == 1);
    rcu_read_unlock();
    assert(priv.mac_count == 1 && count_valid_macs(&eth) == 1);

    /* Teardown guard & idempotent switchdev unregister */
    eth.fttr_ndev = NULL;
    g_mac_locks = 0;
    fire_switchdev_fdb(SWITCHDEV_FDB_ADD_TO_DEVICE, &lan2_ndev, mac_cam_a, 0);
    assert(g_mac_locks == 0);
    eth.fttr_ndev = &fttr_ndev;

    zx279133_fttr_unregister_switchdev(&fttr_ndev);
    assert(!priv.switchdev_registered && g_sw_unreg_calls == 1);
    zx279133_fttr_unregister_switchdev(&fttr_ndev);
    assert(g_sw_unreg_calls == 1);

    assert(g_rcu_depth == 0);
    assert(g_active_isolate_locks == 0);
    assert(eth.fttr_mac_lock == 0);
    free(eth.fttr_mac_tbl);
    return 0;
}
''')
        exe = self.root / 'test_fttr_isolate'
        subprocess.run(
            [cc, '-std=gnu11', '-O2', '-Wall', '-Wextra',
             '-Wno-unused-parameter', '-Werror',
             str(harness), '-o', str(exe)],
            cwd=self.root, check=True, timeout=30,
        )
        subprocess.run([str(exe)], cwd=self.root, check=True, timeout=10)


if __name__ == '__main__':
    unittest.main()
