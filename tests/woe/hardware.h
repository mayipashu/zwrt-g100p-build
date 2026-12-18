/* SPDX-License-Identifier: GPL-2.0-only */
/* Deterministic ownership and workqueue stubs. No hardware timing assumptions. */
struct net_device {
	unsigned int needed_headroom, needed_tailroom;
	int ifindex;
	bool running, carrier, bridge;
	u8 dev_addr[ETH_ALEN];
	u32 flags;
};
#define BR_ISOLATED 1U
#define BR_HAIRPIN_MODE 2U
#define BR_MULTICAST_TO_UNICAST 4U
#define ZX279133_WIFI_VPORT_F_IDM (1U << 29)
#define ZX279133_WIFI_VPORT_F_ISOLATE (1U << 24)
#define ZX279133_WIFI_VPORT_F_HAIRPIN_CPU (1U << 23)
#define ZX279133_WIFI_VPORT_F_MC2UC (1U << 22)
#define br_port_flag_is_set(d,f) (assert(reading), (d)->flags & (f))
#define SWITCHDEV_PORT_ATTR_SET 4
#define SWITCHDEV_ATTR_ID_PORT_BRIDGE_FLAGS 2
struct switchdev_attr {
	int id;
	struct { struct { u32 mask, val; } brport_flags; } u;
};
struct switchdev_notifier_port_attr_info {
	struct net_device *info;
	struct switchdev_attr *attr;
};
#define switchdev_notifier_info_to_dev(p) (*(p))
#define zx279133_mtk_slot_dev_vport(e,d,x,y) ((e)->wifi_slots[0].ndev != (d))
#define queue_work(a,b) do { assert(!spinning); } while (0)
enum { NETDEV_CHANGE, NETDEV_DOWN, NETDEV_CHANGEUPPER };
struct netdev_notifier_changeupper_info {
	bool linking;
	struct net_device *upper_dev;
};
#define netif_is_bridge_master(d) ((d)->bridge)
struct zx279133_wifi_slot {
	unsigned long dn_drop_packets, dn_xmit_packets, dn_xmit_bytes;
	u8 bss_idx, band_idx, vport;
	u8 mld5_parent;
	bool mld_ps_active;
	u32 mld_ps_changes, mld_ps_errors;
	int mld_ps_errno;
	u32 mld_gen;
	struct zx279133_mld_retire mld_last;
	bool mld5_reserved, mld5_draining, mld5_pinned, used, up, is_usb, is_wan, explicit_reg;
	bool isolate, hairpin_cpu, mc2uc, is_mesh_backhaul;
	u32 mld5_policy;
	bool hw_programmed;
	u16 mld5_wcid;
	int ifindex;
	struct net_device *ndev;
	u8 mld5_bssid[ETH_ALEN], bssid[ETH_ALEN];
};
struct zx279133_eth {
	struct { bool enabled, initializing, reap_pending; } tcf;
	bool is_zx279132, hardware_prepared, wifi_woe_hw_active, wifi_woe_ppu_armed;
	bool ppu_wifi_d17_loaded;
	int *woe_ops;
	int datapath_lock;
	struct zx279133_wifi_sta_entry wifi_stas[ZX279133_WIFI_MAX_WCIDS];
	struct zx279133_wifi_ba_entry wifi_bas[ZTE_WOE_REORDER_MAX_BAIDS];
	struct zx279133_wifi_slot wifi_slots[3];
	unsigned long wifi_sta_slot_used[1];
	unsigned long wifi_wcid_valid[1];
	unsigned int wifi_roam_stale_del_ignored;
};
struct zte_woe_dev { bool paired_ports, pair_ready; };
static struct zte_woe_dev woe_context, *g_zte_woe = &woe_context;
static struct zx279133_eth eth_context, *zx279133_wifi_primary_eth = &eth_context;
static int locked, reading, spinning, pending_work, flushes, fail_erase, individual_port;

static bool zte_woe_port_running(void) { return individual_port; }
static int retired;
static void zx279133_woe_mld_retired(u8 band, u8 port, const struct zx279133_mld_retire *last)
{
	const struct zx279133_wifi_slot *s = &eth_context.wifi_slots[port - 16];

	assert(locked && !spinning && !s->mld5_parent && !s->mld5_draining && !s->mld5_pinned);
	assert(last != &s->mld_last);
	assert(last->gen && s->mld_gen == last->gen && last->wcid == s->mld5_wcid);
	assert(last->error < 0 && last->stage && s->band_idx == band);
	retired++;
}

static void flush_work_for_test(void)
{
	assert(locked && !reading && !spinning && pending_work);
	flushes++;
	pending_work = 0;
	for (int i = 0; i < ZX279133_WIFI_MAX_WCIDS; ++i) {
		struct zx279133_wifi_sta_entry *s = &eth_context.wifi_stas[i];
		if (!s->dirty || fail_erase)
			continue;
		if (!s->valid && s->sta_slot < ZX279133_WIFI_MAX_STA_SLOTS) {
			eth_context.wifi_sta_slot_used[0] &= ~(1ul << s->sta_slot);
			s->sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
		}
		s->dirty = false;
		s->zcam_valid = s->hw_programmed = s->valid;
	}
}
static unsigned long find_first_zero_bit(unsigned long *value, unsigned long n)
{
	unsigned long i = 0;
	while (i < n && (*value & (1ul << i)))
		i++;
	return i;
}
#define set_bit(i, p) (*(p) |= 1ul << (i))
#define __set_bit(i, p) (*(p) |= 1ul << (i))
#define __clear_bit(i, p) (*(p) &= ~(1ul << (i)))
#define for_each_set_bit(bit, addr, size) \
	for ((bit) = 0; (bit) < (size); (bit)++) \
		if ((addr)[0] & (1ul << (bit)))
#define bitmap_empty(v, n) ((v)[0] == 0)
#define ether_addr_equal(a, b) (!memcmp(a, b, ETH_ALEN))
#define is_zero_ether_addr(mac) (!memcmp(mac, (u8[ETH_ALEN]){0}, ETH_ALEN))
#define is_valid_ether_addr(mac) (!((mac)[0] & 1) && memcmp(mac, (u8[ETH_ALEN]){0}, ETH_ALEN))
#define ether_addr_copy(d, s) memcpy(d, s, ETH_ALEN)
#define eth_zero_addr(d) memset(d, 0, ETH_ALEN)
#define READ_ONCE(a) (a)
#define WRITE_ONCE(a, b) ((a) = (b))
#define smp_load_acquire(p) (*(p))
#define jiffies 1
#define atomic64_inc(p) (++*(p))
#define rcu_dereference(x) (assert(reading), (x))
#define rcu_read_lock() assert(!reading++)
#define rcu_read_unlock() assert(!--reading)
#define spin_lock_irqsave(x, f) do { (f) = 1; assert(!spinning++); } while (0)
#define spin_unlock_irqrestore(x, f) do { assert((f) && !--spinning); } while (0)
static int zx279133_wifi_retire_lock, zx279133_wifi_reg_lock, zx279133_mtk_woe_ops;
static int *lock_stack[3];
static void take_lock(int *p)
{
	assert(!reading && !spinning && locked < 3);
	if (p == &zx279133_wifi_retire_lock)
		assert(!locked);
	if (p == &eth_context.datapath_lock)
		assert(!locked || lock_stack[locked - 1] != &zx279133_wifi_reg_lock);
	lock_stack[locked++] = p;
}
#define mutex_lock(p) take_lock(p)
#define mutex_unlock(p) assert(!reading && !spinning && locked && lock_stack[--locked] == (p))
#define ZX279133_WIFI_DYN_VPORT_COUNT 3U
#define net_eq(a, b) true
#define rcu_dereference_protected(x, y) (x)
#define rcu_access_pointer(x) (x)
#define rcu_dereference_bh(x) (x)
#define ZX279133_WIFI_DYN_VPORT_MAX 18U
#define netif_running(d) ((d)->running)
#define netif_carrier_ok(d) ((d)->carrier)
#define netif_is_bridge_port(d) ((d)->bridge)
#define mod_delayed_work(a, b, c) do { assert(!spinning); pending_work = 1; } while (0)
#define flush_delayed_work(a) flush_work_for_test()
#define lockdep_assert_held(p) assert(locked && lock_stack[locked - 1] == (p))
static int fail_verify, fail_restore, bss_writes, fail_setup;
static int zx279133_np_wifi_port_setup(struct zx279133_eth *eth, u8 vp, bool wan)
{
	assert(eth == &eth_context && locked == 2 && !spinning && (vp == 17 || vp == 18) && !wan);
	return fail_setup ? -EIO : 0;
}
static int zx279133_np_wltbl_bssid_write_locked(struct zx279133_eth *eth, u8 vp,
	const u8 *addr, u8 band, u8 idx, int flags, bool up)
{
	struct zx279133_wifi_slot *sl = &eth->wifi_slots[vp - 16];
	assert(!spinning && locked == 2 && (vp == 17 || vp == 18));
	bss_writes++;
	if (!up) {
		assert(!addr && !idx && !flags && !band);
		return fail_restore ? -EIO : 0;
	}
	assert(flags == (ZX279133_WIFI_VPORT_F_HAIRPIN_CPU | ZX279133_WIFI_VPORT_F_MC2UC));
	assert(band == sl->band_idx && addr == sl->mld5_bssid && idx == sl->bss_idx);
	return 0;
}
static int zx279133_np_mld_verify_locked(struct zx279133_eth *eth, u8 vp,
	const u8 *addr, u8 idx, u32 policy, u8 band)
{
	assert(policy == (ZX279133_WIFI_VPORT_F_HAIRPIN_CPU | ZX279133_WIFI_VPORT_F_MC2UC));
	assert((vp == 17 || vp == 18) && addr == eth->wifi_slots[vp-16].mld5_bssid);
	assert(band == eth->wifi_slots[vp-16].band_idx && idx == eth->wifi_slots[vp-16].bss_idx);
	return fail_verify ? -EIO : 0;
}

#define usleep_range(low,high) do { assert(!spinning && !reading); } while (0)
