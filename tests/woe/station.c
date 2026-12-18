/* SPDX-License-Identifier: GPL-2.0-only */
/* Test the driver code extracted by test_backend.py with small tables. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define ETH_ALEN 6
#define ZX279133_WIFI_MAX_WCIDS 8
#define ZX279133_WIFI_MAX_STA_SLOTS 4
#define ZX279133_WIFI_VPORT_BASE 16
#define ZX279133_WIFI_VPORT_MAX 18
#define ZTE_WOE_REORDER_MAX_BAIDS 2
#include "driver.h"

int main(void)
{
	const u8 first[ETH_ALEN] = {2, 0, 0, 0, 0, 1};
	const u8 other[ETH_ALEN] = {2, 0, 0, 0, 0, 2};
	struct zx279133_eth *eth = &eth_context;
	struct zx279133_wifi_sta_entry *old = &eth->wifi_stas[3];
	struct zx279133_wifi_sta_entry *new = &eth->wifi_stas[1];

	for (int i = 0; i < ZX279133_WIFI_MAX_WCIDS; i++)
		eth->wifi_stas[i].sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
	assert(zx279133_wifi_woe_tables_empty());
	individual_port = 1;
	assert(zte_woe_any_enabled());
	woe_context.paired_ports = true;
	assert(!zte_woe_any_enabled());
	woe_context.pair_ready = true;
	assert(zte_woe_any_enabled());

	assert(zte_wltbl_sta_update(3, 16, NULL, true) == -EINVAL);
	assert(zte_wltbl_sta_update(3, 15, first, true) == -EINVAL);
	assert(zte_wltbl_sta_update(8, 16, first, false) == -EINVAL);
	assert(!zte_wltbl_sta_update(3, 16, first, true));
	assert(!zx279133_wifi_woe_tables_empty() && pending_work);
	assert(!zx279133_wifi_sta_ready(old));
	old->dirty = false;
	old->hw_programmed = old->zcam_valid = true;
	assert(zx279133_wifi_sta_ready(old));
	assert(zte_wltbl_sta_update(3, 16, other, false) == -ESTALE);
	assert(zte_wltbl_sta_update(3, 17, first, false) == -ESTALE);
	assert(old->valid && !flushes && eth->wifi_roam_stale_del_ignored == 2);

	/* A same-MAC cross-band roam claims a different WCID. */
	eth->wifi_bas[0] = (struct zx279133_wifi_ba_entry){.valid = true, .wcid = 3, .vport = 16};
	assert(!zte_wltbl_sta_update(1, 17, first, true));
	assert(!old->valid && old->dirty && !eth->wifi_bas[0].valid);
	assert(new->valid && !zx279133_wifi_sta_ready(new));
	assert(zx279133_wifi_sta_retiring(eth, first));
	assert(!zx279133_wifi_sta_retiring(eth, other));
	fail_erase = 1;
	assert(zte_wltbl_sta_update(3, 16, first, false) == -EIO);
	for (int i = 0; i < 3; i++)
		assert(zx279133_wifi_sta_retry(old));
	assert(!zx279133_wifi_sta_retry(old));
	assert(old->dirty && old->zcam_valid && zx279133_wifi_sta_retiring(eth, first));
	fail_erase = 0;
	assert(!zte_wltbl_sta_update(3, 16, first, false));
	assert(!zx279133_wifi_sta_retiring(eth, first));
	assert(zx279133_wifi_sta_ready(new));
	assert(!zte_wltbl_sta_update(3, 16, first, false));
	assert(flushes == 2 && new->valid);
	assert(!zte_wltbl_sta_update(1, 17, first, false));
	assert(zx279133_wifi_woe_tables_empty() && flushes == 3);
	/* The shared host vport has no explicit radio owner. Its 5 GHz
	 * BSS must come from the selected link, independent of vport parity.
	 */
	struct net_device dev = {.ifindex = 7, .running = true, .carrier = true,
				 .bridge = true, .dev_addr = {2, 0, 0, 0, 0, 3}};
	struct zx279133_wifi_slot *sl = &eth->wifi_slots[0];
	*sl = (struct zx279133_wifi_slot){.used = true, .up = true, .ndev = &dev,
					   .vport = 16, .ifindex = 7};
	eth->woe_ops = &zx279133_mtk_woe_ops;
	eth->hardware_prepared = eth->wifi_woe_hw_active = eth->wifi_woe_ppu_armed = true;
	assert(zte_wifi_mld5_add(&dev, dev.dev_addr, 9, 1, first, true) == -ENODEV);
	sl->isolate = true;
	assert(zte_wifi_mld5_add(&dev, other, 9, 1, first, true) == -ENODEV);
	sl->isolate = false;
	/* This pair was observed in the bridge while the cached flags were
	 * empty. Never publish until a confirmed notification has arrived.
	 */
	dev.flags = BR_HAIRPIN_MODE | BR_MULTICAST_TO_UNICAST;
	struct switchdev_attr attr = { .id = SWITCHDEV_ATTR_ID_PORT_BRIDGE_FLAGS };
	struct switchdev_notifier_port_attr_info note = { .info = &dev, .attr = &attr };
	attr.u.brport_flags.mask = attr.u.brport_flags.val = dev.flags;
	assert(zte_wifi_mld5_add(&dev, other, 9, 1, first, true) == -ENODEV);
	zx279133_mtk_woe_switchdev_event(eth, SWITCHDEV_PORT_ATTR_SET, &note);
	assert(sl->hairpin_cpu && sl->mc2uc);
	assert(zte_wifi_mld5_add(&dev, other, 9, 1, first, true) == -ENODEV);
	eth->ppu_wifi_d17_loaded = true;
	dev.flags |= BR_ISOLATED;
	assert(zte_wifi_mld5_add(&dev, other, 9, 1, first, true) == -ENODEV);
	dev.flags &= ~BR_ISOLATED;
	eth->wifi_sta_slot_used[0] = 15;
	assert(zte_wifi_mld5_add(&dev, other, 9, 1, first, true) == -ENOSPC);
	eth->wifi_sta_slot_used[0] = 0;
	struct zx279133_wifi_slot *child = &eth->wifi_slots[1];
	eth->wifi_slots[2].used = child->used = true;
	assert(zte_wifi_mld5_add(&dev, other, 9, 1, first, true) == -ENOSPC);
	eth->wifi_slots[2].used = child->used = false;
	assert(zte_wifi_mld5_add(&dev, other, 9, 1, first, false) == 17);
	assert(!child->used && !child->mld5_pinned && !child->mld5_parent);
	assert(!sl->mld5_pinned && !new->valid && !pending_work && zx279133_wifi_woe_tables_empty());
	assert(zte_wifi_mld5_add(&dev, other, 9, 1, first, true) == 17);
	assert(child->mld5_parent == 16 && !child->used && child->mld5_pinned);
	assert(new->vport == 17 && new->mld5_parent == 16);
	assert(zx279133_mtk_woe_vport_ndev_rcu(eth, 17) == &dev);
	assert(zx279133_mtk_woe_vport_ndev_rcu(eth, 16) == &dev);
	u16 vp = 16;
	assert(zx279133_wifi_peer_port(eth, first, &vp) == -EAGAIN && vp == 16);
	assert(!zx279133_wifi_peer_port(eth, other, &vp) && vp == 16);
	new->dirty = false;
	new->hw_programmed = new->zcam_valid = true;
	assert(zx279133_wifi_peer_port(eth, first, &vp) == -EAGAIN && vp == 16);
	child->hw_programmed = true;
	assert(!zx279133_wifi_peer_port(eth, first, &vp) && vp == 17);
	assert(!zx279133_wifi_peer_port(eth, first, &vp) && vp == 17);
	assert(zx279133_wifi_peer_port(eth, other, &vp) == -EAGAIN && vp == 17);
	dev.flags |= BR_ISOLATED;
	assert(zx279133_wifi_peer_port(eth, first, &vp) == -EAGAIN);
	dev.flags &= ~BR_ISOLATED;
	vp = 2;
	assert(!zx279133_wifi_peer_port(eth, first, &vp) && vp == 2);
	new->dirty = true;
	new->hw_programmed = new->zcam_valid = child->hw_programmed = false;
	assert(sl->mld5_pinned && child->mld5_wcid == 1 && pending_work);
	assert(sl->mld5_policy == (ZX279133_WIFI_VPORT_F_HAIRPIN_CPU |
				   ZX279133_WIFI_VPORT_F_MC2UC));
	assert(new->mld5 && new->dirty && new->valid && new->band_idx == 1 && new->bss_idx == 9);
	assert(ether_addr_equal(new->mac, first) && ether_addr_equal(child->mld5_bssid, other));
	assert(zte_wifi_mld5_add(&dev, other, 9, 3, first, true) == -EBUSY);
	assert(zte_wltbl_sta_update(1, 17, other, true) == -EBUSY);
	assert(zte_wltbl_sta_update(3, 16, other, true) == -EBUSY);
	assert(zte_wltbl_sta_update(1, 16, other, false) == -ESTALE);
	assert(new->valid && new->mld5);
	/* A healthy link, a different device or a non-bridge unlink must
	 * leave the pinned owner alone. No notifier may flush its worker.
	 */
	struct net_device unrelated = { .ifindex = 8 };
	struct net_device bridge = { .bridge = true };
	struct netdev_notifier_changeupper_info info = { .upper_dev = &unrelated };
	pending_work = 0;
	new->dirty = false;
	zx279133_mld5_netdev_event(eth, &dev, NETDEV_CHANGE, NULL);
	zx279133_mld5_netdev_event(eth, &unrelated, NETDEV_CHANGE, NULL);
	zx279133_mld5_netdev_event(eth, &unrelated, NETDEV_DOWN, NULL);
	zx279133_mld5_netdev_event(eth, &dev, NETDEV_CHANGEUPPER, &info);
	info.upper_dev = &bridge;
	info.linking = true;
	zx279133_mld5_netdev_event(eth, &dev, NETDEV_CHANGEUPPER, &info);
	assert(new->valid && !new->dirty && !pending_work);
	dev.flags &= ~BR_HAIRPIN_MODE;
	assert(!zx279133_mld5_policy_ready(eth, sl));
	attr.u.brport_flags.mask = BR_HAIRPIN_MODE;
	attr.u.brport_flags.val = dev.flags;
	zx279133_mtk_woe_switchdev_event(eth, SWITCHDEV_PORT_ATTR_SET, &note);
	assert(!new->valid && new->dirty && pending_work && sl->mld5_pinned);
	dev.flags |= BR_HAIRPIN_MODE;
	attr.u.brport_flags.val = dev.flags;
	zx279133_mtk_woe_switchdev_event(eth, SWITCHDEV_PORT_ATTR_SET, &note);
	assert(zx279133_mld5_policy_ready(eth, sl));
	info.linking = false;
	const unsigned long events[] = {NETDEV_CHANGE, NETDEV_CHANGEUPPER, NETDEV_DOWN};
	for (unsigned int k = 0; k < sizeof(events) / sizeof(events[0]); k++) {
		new->valid = true;
		new->dirty = false;
		pending_work = 0;
		dev.carrier = events[k] != NETDEV_CHANGE;
		eth->wifi_bas[0] = (struct zx279133_wifi_ba_entry){
			.valid = true, .wcid = 1, .vport = 17
		};
		zx279133_mld5_netdev_event(eth, &dev, events[k], &info);
		assert(!new->valid && new->dirty && new->mld5 && sl->mld5_pinned);
		assert(!eth->wifi_bas[0].valid && eth->wifi_bas[0].dirty);
		assert(pending_work && flushes == 3 && !locked && !spinning);
	}
	/* A worker unable to acquire the powered-down NPU leaves an
	 * unpublished withdrawal dirty. No BA work can mask a missed retry.
	 */
	memset(eth->wifi_bas, 0, sizeof(eth->wifi_bas));
	pending_work = 0;
	assert(!new->hw_programmed);
	requeue_after_reset(eth);
	assert(pending_work && !new->valid && new->dirty && sl->mld5_pinned);
	pending_work = 0;
	new->valid = true;
	assert(!bss_writes);
	mutex_lock(&eth->datapath_lock);
	fail_setup = 1;
	assert(zx279133_mld5_program(eth, new) == -EIO && !bss_writes);
	fail_setup = 0;
	assert(!zx279133_mld5_program(eth, new) && child->hw_programmed);
	assert(!sl->hw_programmed && sl->bss_idx == 0 && !sl->band_idx);
	fail_verify = 1;
	assert(zx279133_mld5_program(eth, new) == -EIO && !child->hw_programmed);
	new->valid = false;
	fail_restore = 1;
	assert(zx279133_mld5_program(eth, new) == -EIO && sl->mld5_pinned);
	requeue_after_reset(eth);
	assert(pending_work && !new->valid && new->dirty && new->mld5);
	fail_restore = 0;
	assert(!zx279133_mld5_program(eth, new) && !sl->mld5_pinned);
	assert(bss_writes == 4 && !sl->hw_programmed && !child->hw_programmed);
	assert(child->mld5_pinned && child->mld5_draining);
	vp = 17;
	assert(zx279133_wifi_peer_port(eth, first, &vp) == -EAGAIN && vp == 17);
	assert(zx279133_mtk_woe_vport_ndev_rcu(eth, 17) == NULL);
	mutex_unlock(&eth->datapath_lock);
	zx279133_mld5_drain_complete(eth);
	assert(!child->mld5_pinned && !child->mld5_parent && !child->mld5_draining);
	assert(child->mld5_reserved);
	assert(zx279133_wifi_peer_port(eth, first, &vp) == -EAGAIN);
	/* Two authorized stations on one MLD must not overwrite each other.
	 * Test wrong-link removal, whole-link withdrawal and drain isolation. */
	const u8 second[ETH_ALEN] = {2, 0, 0, 0, 0, 4};
	new->mld5 = new->dirty = new->valid = false;
	new->sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
	eth->wifi_sta_slot_used[0] = 0;
	assert(zte_wifi_mld5_add(&dev, other, 9, 1, first, true) == 17);
	assert(zte_wifi_mld5_add(&dev, other, 8, 3, second, true) == -EBUSY);
	assert(zte_wifi_mld5_add(&dev, other, 9, 3, second, true) == 18);
	assert(new->vport == 17 && old->vport == 18);
	assert(new->sta_slot != old->sta_slot);
	mutex_lock(&eth->datapath_lock);
	fail_verify = 0;
	assert(!zx279133_mld5_program(eth, new) && !zx279133_mld5_program(eth, old));
	mutex_unlock(&eth->datapath_lock);
	new->dirty = old->dirty = false;
	new->hw_programmed = new->zcam_valid = old->hw_programmed = old->zcam_valid = true;
	vp = 16;
	assert(!zx279133_wifi_peer_port(eth, first, &vp) && vp == 17);
	assert(zx279133_wifi_peer_port(eth, second, &vp) == -EAGAIN);
	vp = 16;
	assert(!zx279133_wifi_peer_port(eth, second, &vp) && vp == 18);
	assert(zx279133_wifi_peer_port(eth, first, &vp) == -EAGAIN);
	zte_wifi_mld5_remove(&dev, other, 8);
	assert(new->valid && old->valid);
	zte_wifi_mld5_remove(&dev, other, 9);
	assert(!new->valid && !old->valid);
	mutex_lock(&eth->datapath_lock);
	assert(!zx279133_mld5_program(eth, old) && sl->mld5_pinned);
	assert(!zx279133_mld5_program(eth, new) && !sl->mld5_pinned);
	mutex_unlock(&eth->datapath_lock);
	assert(child->mld5_draining && eth->wifi_slots[2].mld5_draining);
	/* No retry work is pending. A failed FAST reset must still block reuse. */
	new->mld5 = old->mld5 = false;
	assert(zte_wltbl_sta_update(1, 17, first, false) == -EIO);
	assert(zte_wifi_mld5_add(&dev, other, 9, 1, first, true) == -EBUSY);
	assert(!zx279133_wifi_woe_tables_empty());
	zx279133_mld5_drain_complete(eth);
	assert(!zte_wltbl_sta_update(1, 17, first, false));
	assert(zx279133_wifi_woe_tables_empty());
	assert(zte_wltbl_sta_update(1, 17, first, true) == -EBUSY);
	assert(!child->mld5_pinned && !eth->wifi_slots[2].mld5_pinned);
	/* Same hardware BSS number on different PHYs is not an identity.
	 * Recycle the numeric slots and reverse the radio order. */
	const u8 low_bssid[ETH_ALEN] = {2, 0, 0, 0, 1, 3};
	assert(zte_wifi_mld_add(&dev, low_bssid, 9, 1, first, true, 2) == -EINVAL);
	assert(zte_wifi_mld_add(&dev, low_bssid, 9, 1, first, true, 0) == 17);
	assert(zte_wifi_mld5_add(&dev, low_bssid, 9, 3, second, true) == -EBUSY);
	assert(zte_wifi_mld5_add(&dev, other, 9, 3, second, true) == 18);
	assert(child->band_idx == 0 && eth->wifi_slots[2].band_idx == 1);
	assert(!sl->band_idx && !sl->bss_idx);
	mutex_lock(&eth->datapath_lock);
	assert(!zx279133_mld5_program(eth, new));
	assert(!zx279133_mld5_program(eth, old));
	mutex_unlock(&eth->datapath_lock);
	zte_wifi_mld5_remove(&dev, low_bssid, 9);
	assert(!new->valid && old->valid);
	zte_wifi_mld5_remove(&dev, other, 9);
	assert(!old->valid);
	zx279133_wifi_primary_eth = NULL;
	assert(zte_wltbl_sta_update(1, 17, first, false) == -ENODEV);
	assert(!zx279133_wifi_woe_tables_empty());
	assert(!locked && !reading && !spinning);
	return 0;
}
