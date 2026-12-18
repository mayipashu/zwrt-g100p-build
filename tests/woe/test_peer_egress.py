# SPDX-License-Identifier: GPL-2.0-only
"""Replay egress decisions from the kernel patch series with the real link selector."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

PATCHES = Path(__file__).resolve().parents[2] / 'target/linux/zte/patches-7.3'
DRIVERS = Path('drivers/net/ethernet/zte')
HEADER = Path('include/linux/zte_nppt_offload.h')
FILES = [HEADER] + [DRIVERS / ('zx279133-' + x + '.c') for x in ('offload-api', 'offload', 'host', 'wifi')]
FILES.append(DRIVERS / 'zx279133-wifi.h')


def sources(work):
    """Include quilt's linux-7.3.8/ paths as well as the a/ and b/ patches."""
    for path in FILES:
        (work / path).parent.mkdir(parents=True, exist_ok=True)
    for patch in sorted(PATCHES.glob('*.patch')):
        blocks = re.split(r'(?m)(?=^--- (?:\S+/|/dev/null))', patch.read_text(errors='replace'))
        for block in blocks:
            target = re.search(r'^\+\+\+ [^/\s]+/(\S+)', block, re.M)
            if target and Path(target[1]) in FILES:
                p = subprocess.run(['patch', '-p1', '-f', '-F', '0'], input=block,
                                   capture_output=True, cwd=work, text=True)
                if p.returncode:
                    raise AssertionError(f'{patch.name}: {p.stdout} {p.stderr}')
    return [(work / path).read_text() for path in FILES]


def function(code, head):
    offset = code.index(head)
    return code[offset:code.index('\n}', offset) + 2] + '\n'


def provider(wifi, hdr):
    """Keep the actual 750 link lookup, policy and reverse mapping in the fixture."""
    types = function(hdr, 'struct zx279133_mld_retire {').rstrip() + ';\n'
    for tag in ('sta_entry', 'slot'):
        start = hdr.index(f'struct zx279133_wifi_{tag} {{')
        types += hdr[start:hdr.index('\n};', start) + 3] + '\n'
    lookup = (function(wifi, 'static bool zx279133_wifi_sta_ready(') +
              function(wifi, 'static inline u32\nzx279133_wifi_slot_policy_flags(') +
              function(wifi, 'static bool zx279133_mld5_policy_ready(') +
              function(wifi, 'int zx279133_wifi_peer_port(') +
              function(wifi, 'static struct net_device *\nzx279133_mtk_woe_vport_ndev_rcu('))
    return FIXTURE.replace('/* SLOT TYPES */', types).replace('/* LOOKUP */', lookup)


def driver(api, flow, hosts):
    # Exercise the real bridge aggregation loop up to the first MMIO operation.
    replay = function(hosts, 'void zx279133_hosts_l2br_sync(')
    agg = replay[replay.index('struct zx279133_l2_agg {'):replay.index('} *agg = NULL;')]
    loop = replay[replay.index('for (i = 0; i < snap_cnt; i++)'):replay.index('list_for_each_entry_safe')]
    # Only extract the LAN selector, after the original odev/VLAN classification.
    parse = flow[flow.index('zx279133_flow_parse('):flow.index('static int zx279133_flow_peer_validate(')]
    lan = parse[parse.index('if (spec->multi_port && *egress == ZX279133_FLOW_PORT_LAN &&\n'
                            '\t\t    *gemport >= 16U'):parse.index('/*\n\t\t * zfp-wmm:')]
    return (
        function(api, 'static bool zx279133_peer_bridge_ok_rcu(') +
        function(api, 'int zte_nppt_wifi_peer_port(') +
        function(hosts, 'static u8 zx279133_host_lookup_l2_mask(') +
        function(hosts, 'struct zte_nppt_host *zx279133_host_lookup_get(') +
        function(api, 'struct zte_nppt_host *zte_nppt_host_lookup_get(') +
        agg + '};\n' +
        r'''
static struct zx279133_l2_agg replay(struct zx279133_host_manager *manager,
                                    unsigned int snap_cnt)
{
    struct zx279133_l2_fdb_rec *snap = manager->l2_fdb_cache;
    struct zx279133_wifi_sta_snap wifi_snaps[] = {{{2},17}};
    struct zx279133_l2_agg agg[5] = {0};
    unsigned int i, j, agg_cnt = 0, wifi_cnt = 1;
    if (snap_cnt + wifi_cnt) {
''' + loop + r'''
    assert(agg_cnt == 1);
    return agg[0];
}
static int route(int in, int out, u16 igemport, u16 *gemport, bool push, u8 mac)
{
    struct { bool multi_port; } conf = {true}, *spec = &conf;
    struct { struct zte_nppt *np; } hw = {&np}, *offload = &hw;
    struct { struct { u8 h_dest[6]; } eth; bool vlan_push; } d = {{{mac}},push}, *data = &d;
    struct net_device *odev = &ap;
    int *ingress = &in, *egress = &out, ret;
''' + lan + '    return 0;\n}\n')


FIXTURE = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
#define ETH_ALEN 6
#define ZX279133_WIFI_VPORT_BASE 16
#define ZX279133_WIFI_DYN_VPORT_MAX 46
#define ZX279133_WIFI_DYN_VPORT_COUNT 31U
#define ZX279133_L2_FDB_CACHE_MAX 4
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define BRIDGE_VLAN_INFO_UNTAGGED 1
#define BR_STATE_FORWARDING 3
#define ZX279133_FLOW_PORT_LAN 1
#define WAN 2
#define NL_SET_ERR_MSG_MOD(...) ((void)0)
#define is_valid_ether_addr(mac) ((mac)[0] && !((mac)[0] & 1))
#define ether_addr_equal(a,b) (!memcmp(a,b,6))
#define ether_addr_copy(a,b) memcpy(a,b,6)
#define ERR_PTR(e) ((struct zte_nppt_host *)(intptr_t)(e))
#define PTR_ERR(p) ((intptr_t)(p))
#define IS_ERR(p) (PTR_ERR(p) < 0)
#define spin_lock_bh(...) ((void)0)
#define spin_unlock_bh(...) ((void)0)
#define zx279133_hosts_ready(m) 0
#define list_for_each_entry(p,h,n) for (p = *(h); p; p = NULL)
#define zx279133_host_mac_hash(m) ((void)(m), 0U)
#define host_by_mac hosts
#define hash_for_each_possible(ht, p, member, key) \
    for ((void)(key), (p) = (ht); (p); (p) = NULL)
#define netif_running(d) (!(d)->down)
#define netif_carrier_ok(d) (!(d)->down)
#define netif_is_bridge_master(d) ((d) == &bridge_dev)
#define netif_is_bridge_port(d) ((d) == &ap)
#define netdev_master_upper_dev_get_rcu(d) (&bridge_dev)
#define br_port_get_stp_state_rcu(d) ((d)->stp)
#define br_port_flag_is_set(d,f) ((d)->isolated)
#define br_vlan_enabled(d) ((d)->filtered)
#define br_vlan_get_pvid_rcu(d,p) ((*(p) = (d)->pvid),0)
#define br_vlan_get_info_rcu(d,v,i) (((i)->flags = (d)->untagged),0)
#define vlan_dev_vlan_id(d) ((d)->vid)
#define is_vlan_dev(d) ((d)->vid != 0)
#define for_each_netdev_rcu(ns,d) for (d=&bridge_dev; d; d=NULL)
#define netdev_for_each_upper_dev_rcu(b,u,i) \
    for ((i) = NULL, (u)=&vlan; (void)(i),(u); (u)=NULL)
static int locks, calls, failure;
#define rcu_read_lock() (++locks)
#define rcu_read_unlock() (--locks)
#define rcu_read_lock_bh() (++locks)
#define rcu_read_unlock_bh() (--locks)
struct list_head { int flag; };
struct bridge_vlan_info { unsigned int flags; };
struct net_device { u16 port, vid, pvid; int stp; bool isolated, down, filtered, untagged; };
typedef uint32_t u32;
typedef uint64_t atomic64_t, netdev_features_t;
#define __rcu
#define IFNAMSIZ 16
#define ZX279133_WIFI_MAX_WCIDS 4
#define ZX279133_WIFI_VPORT_F_ISOLATE (1U << 24)
#define ZX279133_WIFI_VPORT_F_HAIRPIN_CPU (1U << 23)
#define ZX279133_WIFI_VPORT_F_MC2UC (1U << 22)
#define READ_ONCE(v) (v)
#define rcu_dereference(v) (assert(locks), (v))
#define rcu_dereference_bh(v) rcu_dereference(v)
#define spin_lock_irqsave(p,f) do { (f) = 1; assert(!spinning++); } while (0)
#define spin_unlock_irqrestore(p,f) do { assert((f) && !--spinning); } while (0)
static int spinning, zx279133_mtk_woe_ops;
/* SLOT TYPES */
struct zx279133_eth {
    bool multi_port_mode, woe_ext_desc_32b, wifi_woe_hw_active, wifi_woe_ppu_armed;
    bool ppu_wifi_d17_loaded;
    struct net_device *ndev, *lan_ndev;
    int *woe_ops;
    struct zx279133_wifi_slot wifi_slots[ZX279133_WIFI_DYN_VPORT_COUNT];
    struct zx279133_wifi_sta_entry wifi_stas[ZX279133_WIFI_MAX_WCIDS];
};
struct zte_nppt { struct zx279133_eth *eth; struct zx279133_host_manager *hosts; };
struct zte_nppt_host { u8 mac[6]; int users; bool zombie; u16 port; };
struct zx279133_l2_fdb_rec {
    u8 mac[6]; bool used, is_static, aged_in_sw; int br_ifindex, port_ifindex; u16 vid;
};
struct zx279133_wifi_sta_snap { u8 mac[6]; u16 vport; };
struct zx279133_host_manager {
    struct zte_nppt *np; struct zx279133_l2_fdb_rec *l2_fdb_cache;
    struct zte_nppt_host *hosts;
};
static struct net_device ap = {.port=16, .stp=3, .pvid=1, .untagged=true};
static struct net_device bridge_dev = {.pvid=1}, vlan = {.vid=2}, lan = {.port=3};
static struct net_device *fdb[4] = {&ap}, *child = &ap;
static struct zx279133_eth eth = {
    .multi_port_mode=true, .ndev=&ap, .woe_ops=&zx279133_mtk_woe_ops,
    .wifi_woe_hw_active=true, .wifi_woe_ppu_armed=true,
    .wifi_slots={
        {.vport=16, .used=true, .up=true, .ndev=&ap, .mld5_pinned=true},
        {.mld5_parent=16, .mld5_wcid=1, .mld5_pinned=true, .mld5_reserved=true, .hw_programmed=true},
    },
    .wifi_stas={[1]={.mac={2}, .mld5=true, .mld5_parent=16, .wcid=1,
                     .vport=17, .valid=true, .hw_programmed=true, .zcam_valid=true}},
};
static struct zx279133_l2_fdb_rec records[4] = {
    {.mac={2},.used=true,.port_ifindex=16,.br_ifindex=1},
    {.mac={2},.port_ifindex=3,.br_ifindex=2},
};
static struct zx279133_host_manager manager = {.l2_fdb_cache=records};
static struct zte_nppt np = {&eth, &manager};
static struct zte_nppt_host pinned = {.mac={2}};
/* Fault injection follows the real lookup and precedes the consumer. */
#define zx279133_wifi_peer_port lookup
/* LOOKUP */
#undef zx279133_wifi_peer_port
static u16 selected = 17;

static int zx279133_wifi_peer_port(struct zx279133_eth *e, const u8 *mac, u16 *port)
{
    assert(locks > 0);
    calls++;
    int ret = lookup(e,mac,port);
    if (!ret && *port == 17)
        *port = selected;
    return failure ? failure : ret;
}
static struct net_device *zx279133_wifi_vport_ndev_rcu(struct zx279133_eth *e, u16 p)
{
    assert(locks > 0);
    struct net_device *owner = zx279133_mtk_woe_vport_ndev_rcu(e,(u8)p);
    return p == 17 && owner ? child : owner;
}
static struct net_device *zx279133_br_fdb_find_port_rcu(struct net_device *b, const u8 *m, u16 v)
{
    assert(locks > 0 && v < ARRAY_SIZE(fdb));
    return fdb[v];
}
static bool zx279133_nppt_l2br_resolve_port(struct zte_nppt *n, int bridx, u16 vid,
                                           int port, bool st, u16 *p, u8 *bit)
{
    if (vid == 3) return false;
    *p = port;
    *bit = bridx;
    return true;
}
static int zte_nppt_dev_port(struct zte_nppt *n, struct net_device *d, u16 *p)
{
    *p = d->port;
    return ZX279133_FLOW_PORT_LAN;
}
static bool zx279133_nppt_host_port_valid(struct zte_nppt *n, u16 p) { return p != 0; }
static struct zte_nppt_host *zx279133_host_get(struct zx279133_host_manager *h,
                                             const u8 *m, u16 p)
{
    assert(!locks && !spinning);
    pinned.port = p;
    return &pinned;
}
'''

CASES = r'''
int main(void)
{
    const u8 mac[6] = {2};
    const int LAN = ZX279133_FLOW_PORT_LAN;
    struct zx279133_l2_agg a;
    u16 port;
    manager.np = &np;

    /* Preserve wired, USB, WAN, multicast, non-multiport, QCA, and other STAs. */
    for (int k = 0; k < 64; k++) {
        if (k >= 16 && k <= 46) continue;
        port = k;
        assert(!route(WAN, LAN, 0, &port, false, 2) && port == k);
    }
    port = 16;
    assert(!route(LAN, WAN, 3, &port, false, 2) && port == 16);
    assert(!route(WAN, LAN, 0, &port, false, 1) && port == 16);
    eth.multi_port_mode = false;
    assert(!route(WAN, LAN, 0, &port, false, 2) && port == 16);
    eth.multi_port_mode = true;
    eth.woe_ext_desc_32b = true;
    assert(!route(WAN, LAN, 0, &port, false, 2) && port == 16);
    eth.woe_ext_desc_32b = false;
    assert(!calls);
    assert(!route(WAN, LAN, 0, &port, false, 4) && port == 16);

    /* Two independent destinations on one parent, including its last child slot. */
    struct zx279133_wifi_slot *last = &eth.wifi_slots[ZX279133_WIFI_DYN_VPORT_COUNT - 1];
    *last = eth.wifi_slots[1];
    last->mld5_wcid = 2;
    eth.wifi_stas[2] = eth.wifi_stas[1];
    eth.wifi_stas[2].mac[0] = 6;
    eth.wifi_stas[2].wcid = 2;
    eth.wifi_stas[2].vport = 46;
    assert(!route(WAN, LAN, 0, &port, false, 6) && port == 46);
    assert(zte_nppt_wifi_peer_port(&np,mac,&port) == -EAGAIN && port == 46);
    port = 16;
    eth.wifi_stas[2].mac[0] = 2;
    assert(route(WAN, LAN, 0, &port, false, 2) == -EAGAIN && port == 16);
    eth.wifi_stas[2].mac[0] = 6;
    last->mld5_draining = true;
    assert(route(WAN, LAN, 0, &port, false, 6) == -EAGAIN && port == 16);

    /* All consumers agree on one child. No original Host is required. */
    assert(!route(WAN, LAN, 0, &port, false, 2) && port == 17);
    assert(zx279133_host_lookup_l2_mask(&manager, mac, 17, NULL) == 1);
    assert(!zx279133_host_lookup_l2_mask(&manager, mac, 16, NULL));
    a = replay(&manager, 1);
    assert(a.port == 17 && a.mask == 1 && a.wifi_sta && !a.conflict);
    assert(zte_nppt_host_lookup_get(&np,mac)->port == 17);
    manager.hosts = &pinned;
    pinned.users = 1;
    pinned.port = 16;
    assert(PTR_ERR(zte_nppt_host_lookup_get(&np,mac)) == -EAGAIN && pinned.users == 1);
    pinned.port = 17;
    assert(zte_nppt_host_lookup_get(&np,mac) == &pinned && pinned.users == 2);
    manager.hosts = NULL;

    /* A failed binding must not be restored by a stale ready-STA snapshot. */
    failure = -EAGAIN;
    port = 16;
    assert(route(WAN, LAN, 0, &port, false, 2) == -EAGAIN && port == 16);
    assert(!zx279133_host_lookup_l2_mask(&manager, mac, 17, NULL));
    a = replay(&manager, 1);
    assert(!a.mask && a.conflict && !a.wifi_sta);
    assert(PTR_ERR(zte_nppt_host_lookup_get(&np,mac)) == -EAGAIN);
    failure = 0;
    eth.wifi_stas[1].dirty = true;
    assert(route(WAN, LAN, 0, &port, false, 2) == -EAGAIN && port == 16);
    assert(!replay(&manager,1).mask);
    eth.wifi_stas[1].dirty = false;
    eth.wifi_slots[1].mld5_draining = true;
    assert(route(WAN, LAN, 0, &port, false, 2) == -EAGAIN && port == 16);
    manager.hosts = &pinned;
    assert(PTR_ERR(zte_nppt_host_lookup_get(&np,mac)) == -EAGAIN && pinned.users == 2);
    manager.hosts = NULL;
    eth.wifi_slots[1].mld5_draining = false;
    eth.wifi_slots[0].mld5_pinned = false;
    assert(route(WAN, LAN, 0, &port, false, 2) == 0 && port == 16);
    eth.wifi_slots[0].mld5_pinned = true;
    selected = 47;
    assert(zte_nppt_wifi_peer_port(&np,mac,&port) == -EAGAIN && port == 16);
    selected = 17;
    child = &lan;
    assert(zte_nppt_wifi_peer_port(&np,mac,&port) == -EAGAIN && port == 16);
    child = &ap;
    ap.isolated = true;
    assert(zte_nppt_wifi_peer_port(&np,mac,&port) == -EAGAIN);
    ap.isolated = false;
    ap.stp = 2;
    assert(zte_nppt_wifi_peer_port(&np,mac,&port) == -EAGAIN);
    ap.stp = 3;
    assert(route(LAN, LAN, 17, &port, false, 2) == -EOPNOTSUPP);
    port = 16;
    assert(route(WAN, LAN, 0, &port, true, 2) == -EOPNOTSUPP);

    /* Do not grant a bridge mask for a failed admission or conflicting VID. */
    records[0].vid = 3;
    assert(!zx279133_host_lookup_l2_mask(&manager,mac,17,NULL));
    assert(!replay(&manager,1).mask);
    records[0].vid = 0;
    records[1].used = true;
    assert(!zx279133_host_lookup_l2_mask(&manager,mac,17,NULL));
    a = replay(&manager,2);
    assert(!a.mask && a.conflict);
    bridge_dev.filtered = true;
    fdb[2] = &lan;
    assert(PTR_ERR(zte_nppt_host_lookup_get(&np,mac)) == -EAGAIN);
    fdb[2] = NULL;
    ap.untagged = false;
    assert(PTR_ERR(zte_nppt_host_lookup_get(&np,mac)) == -EAGAIN);
    ap.untagged = true;
    assert(zte_nppt_host_lookup_get(&np,mac)->port == 17);
    assert(!locks);
    return 0;
}
'''


# Exercise the real topology callback with a failing first reset and no new STA.
# Lock stubs enforce access -> datapath -> reg -> station, and that the client
# replay runs after reg/sta have been dropped.
RESET = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
/* RETIRE TYPE */
#define ZX279133_WIFI_VPORT_BASE 16U
#define ZX279133_WIFI_DYN_VPORT_COUNT 31U
#define READ_ONCE(x) (x)
enum { ACCESS = 1, DATAPATH, REG, STA };
static int depth, result, drains, replays, zx279133_wifi_reg_lock = REG;
static int zx279133_mtk_woe_ops;
#define mutex_lock(p) do { assert(++depth == *(p)); if (depth == REG) drains++; } while (0)
#define mutex_unlock(p) do { assert(depth-- == *(p)); } while (0)
#define spin_lock_irqsave(p,f) do { (f) = 1; mutex_lock(p); } while (0)
#define spin_unlock_irqrestore(p,f) do { assert(f); mutex_unlock(p); } while (0)
#define lockdep_assert_held(p) assert(depth >= *(p))
#define down_read(p) assert(depth == DATAPATH)
#define up_read(p) assert(depth == DATAPATH)
struct zx279133_wifi_slot {
    bool used, mld5_pinned, mld5_draining, mld5_reserved;
    int mld5_parent, band_idx, mld5_wcid;
    u32 mld_gen;
    struct zx279133_mld_retire mld_last;
};
static int notifications;
static void zx279133_woe_mld_retired(int band, int vp, const struct zx279133_mld_retire *last)
{
    assert(depth == REG && band == 1 && vp == 46 && last->wcid == 10);
    assert(last->gen == 7 && last->error == -EIO);
    notifications++;
}
struct zx279133_eth {
    int datapath_lock, wifi_sta_lock;
    bool hardware_prepared, multi_port_mode, is_zx279132, woe_ext_desc_32b;
    struct zte_nppt *flow_offload;
    int *woe_ops;
    struct zx279133_wifi_slot wifi_slots[ZX279133_WIFI_DYN_VPORT_COUNT];
};
struct ops { void (*resync)(void *); };
struct zte_nppt { struct zx279133_eth *eth; int access; struct ops *ops; void *client; void *mcast; };
#define zx279133_mcast_schedule_sync(m) ((void)(m))
static bool tcf_pending;
static bool zx279133_tcf_reap_locked(struct zx279133_eth *eth)
{
    assert(depth==DATAPATH && eth && result==0);
    return !tcf_pending;
}
static int zx279133_flow_offload_reset(struct zx279133_eth *eth)
{
    assert(depth == DATAPATH && eth);
    return result;
}
static void zx279133_l2br_sync_locked(struct zte_nppt *np, int ret)
{
    assert(depth == DATAPATH);
    if (!ret)
        assert(!np->eth->wifi_slots[30].mld5_draining);
}
static void resync(void *priv)
{
    assert(depth == DATAPATH && priv);
    replays++;
}
'''

RESET_CASES = r'''
int main(void)
{
    struct ops ops = {.resync = resync};
    struct zx279133_eth eth = {.hardware_prepared = true, .multi_port_mode = true,
                               .datapath_lock = DATAPATH, .wifi_sta_lock = STA,
                               .woe_ops = &zx279133_mtk_woe_ops};
    struct zte_nppt np = {.eth = &eth, .access = ACCESS, .ops = &ops, .client = &eth};
    struct zx279133_wifi_slot *child = &eth.wifi_slots[30];
    eth.flow_offload = &np;
    /* No marked ports yet. Even a pre-initialization reset must not take reg. */
    assert(!zx279133_nppt_topology_reset(&np) && !drains && !depth);
    eth.wifi_slots[1].mld5_pinned = true;
    child->mld5_reserved = child->mld5_pinned = child->mld5_draining = true;
    child->mld5_parent = 16;
    child->band_idx = 1;
    child->mld5_wcid = 10;
    child->mld_gen = 7;
    child->mld_last = (struct zx279133_mld_retire){"program", -EIO, 7, 10};
    result = -EIO;
    assert(zx279133_nppt_topology_reset(&np) == -EIO);
    result = -EBUSY;
    assert(zx279133_nppt_topology_reset(&np) == -EBUSY);
    assert(!drains && !depth && replays == 1 && child->mld5_draining);
    result = 0;
    eth.hardware_prepared = false;
    assert(!zx279133_nppt_topology_reset(&np));
    eth.hardware_prepared = true;
    eth.multi_port_mode = false;
    eth.woe_ops = NULL;
    assert(!zx279133_nppt_topology_reset(&np));
    eth.woe_ops = &zx279133_mtk_woe_ops;
    eth.woe_ext_desc_32b = true;
    assert(!zx279133_nppt_topology_reset(&np));
    eth.woe_ext_desc_32b = false;
    eth.is_zx279132 = true;
    assert(!zx279133_nppt_topology_reset(&np));
    assert(!drains && !depth && child->mld5_draining);
    eth.is_zx279132 = false;
    tcf_pending=true;
    assert(!zx279133_nppt_topology_reset(&np));
    assert(!drains && !depth && child->mld5_draining && child->mld5_pinned);
    assert(!notifications);
    tcf_pending=false;
    eth.multi_port_mode = true;
    assert(!zx279133_nppt_topology_reset(&np));
    assert(drains == 1 && !depth && !child->mld5_draining && !child->mld5_pinned);
    assert(!child->mld5_parent && child->mld5_reserved && eth.wifi_slots[1].mld5_pinned);
    assert(!zx279133_nppt_topology_reset(&np) && drains == 1 && !depth);
    assert(notifications == 1);
    return 0;
}
'''


class PeerEgressTests(unittest.TestCase):
    def test_later_reset_releases_quarantine(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            _, api, _, _, wifi, hdr = sources(work)
            self.assertIn('void zx279133_mld5_drain_complete(', hdr)
            src = work / 'reset.c'
            retire = function(hdr, 'struct zx279133_mld_retire {').rstrip() + ';'
            src.write_text(RESET.replace('/* RETIRE TYPE */', retire) +
                           function(wifi, 'void zx279133_mld5_drain_complete(') +
                           function(api, 'int zx279133_nppt_topology_reset(') + RESET_CASES)
            exe = work / 'reset'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', src, '-o', exe], check=True)
            subprocess.run([exe], check=True)

    def test_shared_admission(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            header, api, flow, host, wifi, hdr = sources(work)
            self.assertIn('int zte_nppt_wifi_peer_port(', header)
            self.assertIn('EXPORT_SYMBOL_GPL(zte_nppt_wifi_peer_port);', api)
            self.assertIn('info.api_version != ZTE_NPPT_API_VERSION', flow)
            self.assertIn('put_unaligned(spec->gemport, (u16 *)(fast + 20));', flow)
            self.assertLess(flow.index('igemport == *gemport'), flow.index('zte_nppt_wifi_peer_port('))
            self.assertLess(flow.index('zte_nppt_wifi_peer_port('), flow.index('if (nat66_rewrite)'))
            src = work / 'peer.c'
            src.write_text(provider(wifi, hdr) + driver(api, flow, host) + CASES)
            exe = work / 'peer'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-Wno-unused-parameter', src, '-o', exe], check=True)
            subprocess.run([exe], check=True)


if __name__ == '__main__':
    unittest.main()
