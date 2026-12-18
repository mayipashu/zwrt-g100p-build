// SPDX-License-Identifier: GPL-2.0-only
/* G100S/G100P MT7993 host TX and WOE direct TX. RX stays with mt76. */

#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/moduleparam.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/percpu.h>
#include <linux/skbuff.h>
#include <linux/workqueue.h>
#include <linux/zte_woe.h>

#include "mt7996.h"
#include "mac.h"
#include "../dma.h"
#include "zte_woe.h"

static bool zte_woe_en;   /* 默认关闭：由 /etc/modules.d/mt7996e 传 zte_woe_en=1 才启用 */
static atomic64_t zte_woe_tx_calls;
static atomic64_t zte_woe_tx_ok;
static atomic64_t zte_woe_tx_err;

module_param(zte_woe_en, bool, 0444);
/* Selection only at probe. A queue number does not grant independent
 * PLE credits: never leave the unbounded direct path open during PS.
 */
static bool zte_tcf = true;
static bool zte_tcf_hold = true;
module_param(zte_tcf, bool, 0400);
module_param(zte_tcf_hold, bool, 0400);
MODULE_PARM_DESC(zte_tcf, "Cold-start hardware queues on a provisioned G100S");
MODULE_PARM_DESC(zte_tcf_hold, "Isolate sleeping G100S peer data from shared FQ");
MODULE_PARM_DESC(zte_woe_en,
		 "Enable ZTE WOE at probe time (default=0)");

#define MT7996_ZTE_WOE_CPU_TXD_MAX_LEN	128U
#define MT7996_ZTE_WOE_BATCH_MAX	128U
/* mt7996 WTBL 上限（MT7996_WTBL_STA 是依赖 dev 的宏，文件作用域不可用） */
#define MT7996_ZTE_WOE_WTBL_MAX			1024

#define MT7996_ZTE_WOE_SER_READY_LOOPS		500U /* 500 x 100 us = 50 ms */
#define MT7996_ZTE_WOE_STA_POLL_JIFFIES		(HZ / 4)
#define MT7996_ZTE_WOE_RX_RATE_JIFFIES		(HZ / 4)
#define MT7996_ZTE_WOE_BA_START_JIFFIES		HZ

struct mt7996_zte_woe_free_batch {
	u16 tokens[ZTE_WOE_MAX_PORTS][MT7996_ZTE_WOE_BATCH_MAX];
	u16 count[ZTE_WOE_MAX_PORTS];
	bool need_sync[ZTE_WOE_MAX_PORTS];
};

struct mt7996_woe_band {
	u32 woe_id;
	bool configured;
	bool reset_ready;
	bool enabled;
	struct mt76_queue *tx_q;
	u32 token_start;
	u32 token_end;
	atomic64_t hw_free;
	struct zte_woe_ring_info info;

	/* CPU-originated TX lockstep state */
	spinlock_t cpu_tx_lock;
	u32 pending_cpu_dmad_wr;
	bool cpu_dmad_pending;

	struct mt7996_zte_woe_ctx *parent;
};

/*
 * The WOE path cannot see mt76's per-AC queue limits. Redirect only a
 * sleeping peer's private output to IDM. RX and MCU handlers never sleep
 * or retain STA pointers. The worker also serializes against unbind, so an
 * old notification cannot be replayed after reuse of the same MAC & WCID.
 */
#define MT7996_PS_BASE		16U
#define MT7996_PS_END		47U	/* exclusive, USB owns 47 */
/* PS leave can release several thousand packets at once. Restrict the
 * outstanding data airtime while the software backlog is draining. This
 * never raises an administrator's own AQL limits. */
#define MT7996_PS_AQL_US        1200U
#define MT7996_PS_DRAIN_INFLIGHT 256U
#define MT7996_PS_HANDOFF_MAX   192U
#define MT7996_PS_RELIEF_TICKS  3U
#define MT7996_PS_LOW           8U
#define MT7996_PS_HIGH          5120U
#define MT7996_PS_DRAIN_MS      100U
#define MT7996_PS_CLEAR_MS      250U
#define MT7996_PS_WAKE_HOLD_MS  40U
#define MT7996_MLO_REARMS       2U
struct mt7996_ps_hw_snap {
	u64 idm_started, idm_done;
	u64 dmad_submitted, dmad_consumed;
	u32 idm_pending;
	bool valid;
	ktime_t wake;
	bool host_clear;
};

struct mt7996_ps_host_fence {
	ktime_t wake;
	unsigned long grace;
	int token;
	bool started, checked_frags, sealed, done;
};

struct mt7996_woe_ps_peer {
	u8 mac[ETH_ALEN];
	u16 wcid;
	u8 phy_idx;
	bool bound;
	bool wanted;
	bool applied;
	bool pending;
	bool limited;
	bool revoked;
	bool mlo, sleep_pending, drained, rearm;
	u8 rearms;
	u32 generation;
	bool holding;
	u32 tcf_cookie, hold_entries, hold_exits;
	u32 hold_free, hold_added, quiet, rolling, relief;
	u64 idm_target, dmad_target;
	struct mt7996_ps_host_fence host;
	u32 last_queued, idm_waits, dmad_waits, inflight_waits;
	unsigned long hold_seen, progress_at, due;
	u32 progress_free, progress_taken, stalls, backoffs;
	u8 relief_ticks, empty_ticks;
	bool hold_zero, last_air, slow_poll;
	bool timing;
	ktime_t queued_at;
	unsigned long wake_at;
	u8 retries;
};

struct mt7996_woe_ps {
	struct delayed_work work;
	struct mt7996_dev *dev;
	struct workqueue_struct *wq;
	struct mutex io;
	spinlock_t lock;
	DECLARE_BITMAP(retry_wait, MT7996_ZTE_WOE_WTBL_MAX);
	bool stopped;
	bool tcf;
	u32 tcf_generation;
	u32 rx, mcu, updates, stale, errors;
	u32 deferred, forced, peak, clears, expired, capped;
	u32 queue_us, apply_us, nodev, reaped;
	struct mt7996_woe_ps_peer peers[MT7996_PS_END - MT7996_PS_BASE];
};

struct mt7996_zte_woe_ctx {
	struct mt7996_woe_ps ps;
	bool active;
	bool ser_in_progress;
	u16 native_token_size;
	u16 native_token_start;
	bool red_relaxed;
	phys_addr_t bar0_pa;
	struct mt7996_zte_woe_free_batch __percpu *pcpu_free;
	spinlock_t rx_rate_lock;
	unsigned long sta_poll_next[MT7996_ZTE_WOE_WTBL_MAX];
	unsigned long rx_rate_next[MT7996_ZTE_WOE_WTBL_MAX];
	struct rate_info rx_rate_cache[MT7996_ZTE_WOE_WTBL_MAX];
	unsigned long ba_start_next[MT7996_ZTE_WOE_WTBL_MAX];
	struct mt7996_woe_band bands[ZTE_WOE_MAX_PORTS];
};

/* RX event path, same lifetime as the other WOE ops. */
bool mt7996_zte_tcf_active(struct mt7996_dev *dev)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);

	return ctx && READ_ONCE(ctx->active) && !READ_ONCE(ctx->ser_in_progress) &&
	       READ_ONCE(ctx->ps.tcf) && !READ_ONCE(ctx->ps.stopped);
}

static void mt7996_ps_hw_snapshot(struct mt7996_dev *dev, u8 band_idx,
				  struct mt7996_ps_hw_snap *hw);

/* Caller holds ps->lock and RCU. Only the original authorized MLD
 * child may change this station's transient budget. Never cache a WCID
 * or STA pointer in scheduled work. */
static struct ieee80211_sta *
mt7996_ps_station(struct mt7996_woe_ps *ps, struct mt7996_woe_ps_peer *peer)
{
	struct mt76_wcid *wcid = mt76_wcid_ptr(ps->dev, peer->wcid);
	struct ieee80211_sta *sta = wcid_to_sta(wcid);
	struct mt7996_sta_link *link;

	if (!sta || !wcid->link_valid || wcid->idx != peer->wcid ||
	    !ether_addr_equal(sta->addr, peer->mac))
		return NULL;
	link = container_of(wcid, struct mt7996_sta_link, wcid);
	if (READ_ONCE(link->woe_vport) != MT7996_PS_BASE + (peer - ps->peers))
		return NULL;
	return sta;
}

static void mt7996_ps_cap(struct mt7996_woe_ps *ps,
			  struct mt7996_woe_ps_peer *peer, bool enable,
			  u16 *kick_wcid)
{
	struct ieee80211_sta *sta;
	struct mt76_wcid *w = NULL;

	if (peer->limited == enable)
		return;
	rcu_read_lock();
	sta = mt7996_ps_station(ps, peer);
	if (sta) {
		bool hold = false;

		w = mt76_wcid_ptr(ps->dev, peer->wcid);
		if (w && (wcid_to_sta(w) != sta || !w->link_valid ||
			  w->idx != peer->wcid))
			w = NULL;

		if (enable && ps->tcf && zte_tcf_hold && !sta->mlo &&
		    w && w->phy_idx == 1) {
			struct mt7996_sta_link *link;

			/* The slot was authenticated above. Do not touch another
			 * link if a reassociation races the second lookup.
			 */
			link = container_of(w, struct mt7996_sta_link, wcid);
			hold = READ_ONCE(link->woe_pm_fallback) &&
			       !READ_ONCE(link->twt.flowid_mask) &&
			       READ_ONCE(link->woe_vport) ==
			       MT7996_PS_BASE + (peer - ps->peers);
		}
		if (!sta->mlo) {
			ieee80211_sta_ps_wake_state(sta, false);
			ieee80211_sta_ps_aql_limit(sta, enable ? MT7996_PS_AQL_US : 0);
		}
		if (w) {
			u16 inflight_lim = hold ? MT7996_PS_DRAIN_INFLIGHT : 0;

			if (mt76_wcid_set_ps_inflight_limit(&ps->dev->mt76, w,
							    inflight_lim) &&
			    kick_wcid)
				*kick_wcid = peer->wcid;
		}
		if (hold != peer->holding) {
			ieee80211_sta_ps_hold(sta, hold);
			if (hold)
				peer->hold_entries++;
			else
				peer->hold_exits++;
		}
		peer->holding = hold;
	} else {
		peer->holding = false;
	}
	if (!enable) {
		peer->hold_zero = false;
		peer->relief_ticks = 0;
		peer->empty_ticks = 0;
		peer->last_queued = 0;
	}
	peer->limited = enable && sta;
	if (peer->limited) {
		ps->capped++;
	} else if (!enable) {
		ps->clears++;
	}
	rcu_read_unlock();
}

/* Keep both ps_aql_limit and the per-STA completion-paced host_inflight cap
 * armed throughout wake-drain until the old FIFO tail hands off cleanly.
 * Decouple awake TXS probing via ieee80211_sta_ps_wake_state() so slow-rate
 * estimates still refresh on wake and re-sleep immediately restores sleep caps.
 */
static void mt7996_ps_hold_air(struct mt7996_woe_ps *ps,
			       struct mt7996_woe_ps_peer *peer, bool asleep)
{
	struct ieee80211_sta *sta;
	struct mt76_wcid *w;

	if (!peer->holding)
		return;
	rcu_read_lock();
	sta = mt7996_ps_station(ps, peer);
	if (sta) {
		w = mt76_wcid_ptr(ps->dev, peer->wcid);
		ieee80211_sta_ps_aql_limit(sta, MT7996_PS_AQL_US);
		ieee80211_sta_ps_wake_state(sta, !asleep);
		if (w && wcid_to_sta(w) == sta && w->link_valid &&
		    w->idx == peer->wcid)
			mt76_wcid_set_ps_inflight_limit(&ps->dev->mt76, w,
							MT7996_PS_DRAIN_INFLIGHT);
	}
	rcu_read_unlock();
	peer->hold_zero = false;
	peer->relief_ticks = 0;
	peer->empty_ticks = 0;
	peer->last_queued = 0;
}

/* Caller holds ps->lock. Queue every edge, including a reversal while
 * the first MMIO operation is running. The last request always wins.
 */
static void mt7996_woe_ps_request(struct mt7996_woe_ps *ps,
				  struct mt7996_woe_ps_peer *peer, bool asleep)
{
	if (ps->stopped || !peer->bound || peer->wanted == asleep)
		return;
	if (asleep) {
		if (peer->pending && peer->applied &&
		    ktime_us_delta(ktime_get(), peer->queued_at) < MT7996_PS_WAKE_HOLD_MS * 1000)
			atomic_inc(&ps->dev->woe_wake_suppressed);
		/* A wake racing an undispatched sleep must still cross IDM. */
		peer->sleep_pending = true;
	}
	if (asleep && !peer->limited)
		mt7996_ps_cap(ps, peer, true, NULL);
	else
		mt7996_ps_hold_air(ps, peer, asleep);
	if (!asleep) {
		peer->hold_zero = false;
		peer->wake_at = jiffies;
		peer->progress_at = jiffies;
		peer->slow_poll = false;
	}
	peer->due = jiffies;
	peer->queued_at = ktime_get();
	peer->timing = true;
	peer->wanted = asleep;
	peer->pending = true;
	peer->retries = 0;
	mod_delayed_work(ps->wq, &ps->work, 0);
}

/* An edge is urgent. A timer retry is per peer even though the work
 * item is shared. Otherwise one slow station can postpone another's
 * first trigger or cause a burst of premature MMIO retries.
 */
static void mt7996_ps_defer(struct mt7996_woe_ps_peer *peer,
			    unsigned long delay)
{
	peer->pending = true;
	peer->due = jiffies + delay;
}

static void mt7996_ps_reschedule(struct mt7996_woe_ps *ps)
{
	unsigned long flags, now, earliest = 0;
	bool pending = false;
	unsigned int i;

	spin_lock_irqsave(&ps->lock, flags);
	now = jiffies;
	/* WCIDs only select timers. The live setup link owns the intent and
	 * deadline, so recycling a port cannot invalidate another STA's retry.
	 */
	rcu_read_lock();
	for_each_set_bit(i, ps->retry_wait, MT7996_ZTE_WOE_WTBL_MAX) {
		struct mt76_wcid *w = mt76_wcid_ptr(ps->dev, i);
		struct ieee80211_sta *sta = wcid_to_sta(w);
		struct mt7996_sta *msta = sta ? (void *)sta->drv_priv : NULL;
		unsigned long due;

		if (!sta || !sta->mlo || &msta->deflink.wcid != w ||
		    !READ_ONCE(msta->deflink.woe_retry)) {
			__clear_bit(i, ps->retry_wait);
			continue;
		}
		due = msta->deflink.woe_retry_due;
		if (!time_after(due, now)) {
			__clear_bit(i, ps->retry_wait);
			if (!ps->stopped)
				wiphy_work_queue(mt76_hw(ps->dev)->wiphy,
						 &ps->dev->woe_rekey_work);
			continue;
		}
		if (!pending || due - now < earliest)
			earliest = due - now;
		pending = true;
	}
	rcu_read_unlock();
	for (i = 0; i < ARRAY_SIZE(ps->peers); i++) {
		struct mt7996_woe_ps_peer *p = &ps->peers[i];
		unsigned long delay;

		if ((!p->bound && !p->drained) || !p->pending)
			continue;
		delay = time_after(p->due, now) ? p->due - now : 0;
		if (!pending || delay < earliest)
			earliest = delay;
		pending = true;
	}
	if (pending && !ps->stopped)
		mod_delayed_work(ps->wq, &ps->work, earliest);
	spin_unlock_irqrestore(&ps->lock, flags);
}

static bool mt7996_ps_pending_before(struct sk_buff_head *q, codel_time_t cut)
{
	struct sk_buff *skb;
	bool pending;

	spin_lock_bh(&q->lock);
	skb = skb_peek(q);
	pending = skb && codel_time_before_eq(IEEE80211_SKB_CB(skb)->control.enqueue_time,
					      cut);
	spin_unlock_bh(&q->lock);
	return pending;
}

/* ps->io pins the binding. Never take the FQ or token lock under ps->lock.
 * mt76_txq_schedule() holds RCU from dequeue through token publication.
 * After the last such reader, every pre-wake skb is either retired or
 * represented by a token carrying its original queue timestamp.
 */
static bool mt7996_ps_host_clear(struct mt7996_dev *dev,
				 struct mt7996_woe_ps_peer *peer,
				 struct ieee80211_sta *sta, ktime_t wake)
{
	struct mt7996_ps_host_fence *f = &peer->host;
	codel_time_t cut = ktime_to_ns(wake) >> CODEL_SHIFT;
	struct mt76_txwi_cache *t;
	int n;

	if (f->wake != wake)
		*f = (struct mt7996_ps_host_fence){ .wake = wake };
	if (f->done)
		return true;
	if (!f->started) {
		if (ieee80211_sta_ps_before(sta, cut))
			return false;
		/* PS responses bypass the regular TXQs. Link pointers can
		 * appear before mt76 initializes and publishes their WCIDs.
		 */
		for (n = 0; n < IEEE80211_MLD_MAX_NUM_LINKS; n++) {
			struct mt7996_sta_link *link = mt7996_sta_link((void *)sta->drv_priv, n);

			if (!link || mt76_wcid_ptr(dev, link->wcid.idx) != &link->wcid)
				continue;
			if (mt7996_ps_pending_before(&link->wcid.tx_pending, cut) ||
			    mt7996_ps_pending_before(&link->wcid.tx_offchannel, cut))
				return false;
		}
		f->grace = start_poll_synchronize_rcu();
		f->started = true;
	}
	if (!f->checked_frags) {
		if (!poll_state_synchronize_rcu(f->grace))
			return false;
		/* A dequeued skb can have queued fragments before exiting
		 * RCU. Cover their own dequeue-to-submit interval too.
		 */
		if (ieee80211_sta_ps_before(sta, cut)) {
			f->started = false;
			return false;
		}
		f->grace = start_poll_synchronize_rcu();
		f->checked_frags = true;
	}
	if (!f->sealed) {
		if (!poll_state_synchronize_rcu(f->grace))
			return false;
		f->sealed = true;
	}

	/* TX_FREE and abort both remove the exact token. Resume at the
	 * first outstanding ID, not at the beginning of a rolling queue.
	 */
	spin_lock_bh(&dev->mt76.token_lock);
	for (n = 0; n < 64; n++) {
		t = idr_get_next(&dev->mt76.token, &f->token);
		if (!t) {
			f->done = true;
			break;
		}
		if (t->ps_owner == peer->wcid &&
		    codel_time_before_eq(t->ps_enqueued, cut))
			break;
		f->token++;
	}
	spin_unlock_bh(&dev->mt76.token_lock);
	return f->done;
}

/* For a TCF FIFO or a bound MLO link which already owns an IDM gate.
 * MLO only observes completion; it never enables a station-wide hold.
 * A work timeout, a rising queue or a large but shrinking tail is not
 * a handover. Enforce a multi-STA-safe monotonic completion barrier
 * across IDM Q11 and WOE CPU_DMAD (sampled under ps->io outside ps->lock)
 * plus per-STA host_inflight headroom before flipping r36[29] back to HW.
 * Only sustained critical memory pressure allows early escape for TCF.
 * Only post-fence MLO traffic may bypass the rolling backlog check.
 */
static bool mt7996_ps_tcf_draining(struct mt7996_woe_ps *ps,
				    struct mt7996_woe_ps_peer *peer,
				    struct ieee80211_sta *sta, u32 depth,
				    const struct mt7996_ps_hw_snap *hw)
{
	struct ieee80211_sta_ps_window snapshot;
	struct mt76_wcid *w, *owner;
	struct mt7996_sta_link *link;
	unsigned long delay = 1;
	bool non_aql, idm_clear, dmad_clear, rolling_mlo;
	u32 completed, inflight;

	if (!peer->applied)
		return false;
	/* A vanished station is not evidence of an empty queue. Unbind
	 * owns cleanup; do not restore this output on the old snapshot. */
	w = mt76_wcid_ptr(ps->dev, peer->wcid);
	if (!sta || !w || wcid_to_sta(w) != sta || !w->link_valid || w->idx != peer->wcid)
		return true;
	link = container_of(w, struct mt7996_sta_link, wcid);
	if (READ_ONCE(link->woe_vport) != MT7996_PS_BASE + (peer - ps->peers))
		return true;

	ieee80211_sta_ps_window(sta, &snapshot);
	owner = READ_ONCE(w->def_wcid);
	non_aql = atomic_read(owner ? &owner->non_aql_packets :
				      &w->non_aql_packets) > 0;
	inflight = (u32)atomic_read(owner ? &owner->host_inflight :
					    &w->host_inflight);
	completed = (u32)atomic64_read(&link->host_free);
	if (snapshot.taken != peer->progress_taken ||
	    completed != peer->progress_free) {
		peer->progress_taken = snapshot.taken;
		peer->progress_free = completed;
		peer->progress_at = jiffies;
		peer->slow_poll = false;
	}
	if (peer->mlo && (!hw || !hw->host_clear || hw->wake != peer->queued_at))
		goto wait;
	rolling_mlo = peer->mlo &&
		jiffies - peer->wake_at >= msecs_to_jiffies(MT7996_PS_DRAIN_MS);
	if (!rolling_mlo && (depth || snapshot.queued || non_aql)) {
		peer->hold_zero = false;
		peer->empty_ticks = 0;
		if (!peer->mlo && snapshot.queued && snapshot.critical_pressure) {
			if (!peer->relief_ticks ||
			    snapshot.queued >= peer->last_queued)
				peer->relief_ticks++;
			else
				peer->relief_ticks = 0;
			peer->last_queued = snapshot.queued;
			if (peer->relief_ticks >= MT7996_PS_RELIEF_TICKS) {
				peer->relief++;
				ps->forced++;
				return false;
			}
		} else {
			peer->relief_ticks = 0;
			peer->last_queued = snapshot.queued;
		}
		goto wait;
	}

	peer->relief_ticks = 0;
	peer->last_queued = 0;

	/* Never cut over without an out-of-lock HW epoch snapshot. */
	if (!hw || !hw->valid)
		goto wait;

	if (peer->hold_zero) {
		idm_clear = hw->idm_done >= peer->idm_target ||
			    (!hw->idm_pending && hw->idm_done == hw->idm_started);
		/* HW cannot advance dmad_consumed >= dmad_target until every
		 * descriptor <= dmad_target has been doorbell-flushed and
		 * consumed into WFDMA Ring 2. Never gate on another peer's
		 * newer cpu_dmad_pending descriptors.
		 */
		dmad_clear = hw->dmad_consumed >= peer->dmad_target;
		if (!idm_clear) {
			peer->idm_waits++;
			goto wait;
		}
		if (!dmad_clear) {
			peer->dmad_waits++;
			goto wait;
		}
		if (time_after(jiffies, peer->hold_seen)) {
			if (rolling_mlo) {
				peer->rolling++;
				return false;
			}
			if (!snapshot.air && !peer->last_air && !inflight &&
			    snapshot.added == peer->hold_added &&
			    completed == peer->hold_free) {
				peer->quiet++;
				return false;
			}
			if (snapshot.air || inflight || peer->empty_ticks >= 2) {
				if (inflight <= MT7996_PS_HANDOFF_MAX) {
					peer->rolling++;
					return false;
				}
				peer->inflight_waits++;
				goto wait;
			}
			/* Just-went-quiet flow: re-sample once for clean quiet
			 * cutover without livelocking sparse continuous streams.
			 */
			peer->empty_ticks++;
			peer->hold_free = completed;
			peer->hold_added = snapshot.added;
			peer->hold_seen = jiffies;
			peer->last_air = snapshot.air;
			peer->idm_target = hw->idm_started + hw->idm_pending;
			peer->dmad_target = hw->dmad_submitted;
			goto wait;
		}
		goto wait;
	}

	peer->idm_target = hw->idm_started + hw->idm_pending;
	peer->dmad_target = hw->dmad_submitted;
	peer->hold_free = completed;
	peer->hold_added = snapshot.added;
	peer->hold_seen = jiffies;
	peer->last_air = snapshot.air;
	peer->empty_ticks = 0;
	peer->hold_zero = true;
wait:
	if (jiffies - peer->progress_at >= msecs_to_jiffies(250)) {
		if (!peer->slow_poll)
			peer->stalls++;
		peer->slow_poll = true;
		delay = msecs_to_jiffies(100);
	}
	mt7996_ps_defer(peer, delay);
	ps->deferred++;
	return true;
}

/* Keep the direct path behind the queued data. Continuous traffic may
 * never leave *zero* packets in flight, so sample the software backlog,
 * not tokens or airtime. Avoid starving WOE at low link rates or letting
 * one client fill mac80211's shared FQ. Retain the cap briefly if we
 * must switch early. No MMIO, sleeps or skb traversal under this lock. */
static bool mt7996_ps_draining(struct mt7996_woe_ps *ps,
			       struct mt7996_woe_ps_peer *peer,
			       const struct mt7996_ps_hw_snap *hw)
{
	struct ieee80211_sta *sta;
	unsigned long age = jiffies - peer->wake_at;
	u32 depth;

	if (!peer->limited && !peer->mlo)
		return false;
	rcu_read_lock();
	sta = mt7996_ps_station(ps, peer);
	depth = sta ? ieee80211_sta_ps_backlog(sta) : 0;
	if (depth > ps->peak)
		ps->peak = depth;
	if (peer->holding || peer->mlo) {
		bool wait = mt7996_ps_tcf_draining(ps, peer, sta, depth, hw);

		rcu_read_unlock();
		return wait;
	}
	rcu_read_unlock();
	if (depth <= MT7996_PS_LOW)
		return false;
	if (peer->applied && (depth >= MT7996_PS_HIGH ||
	    age >= msecs_to_jiffies(MT7996_PS_DRAIN_MS))) {
		ps->forced++;
		return false;
	}
	if (age >= msecs_to_jiffies(MT7996_PS_CLEAR_MS)) {
		ps->expired++;
		return false;
	}
	mt7996_ps_defer(peer, 1);
	ps->deferred++;
	return true;
}

/* ps->lock protects these maxima. Time only the first dispatch of an
 * edge so intentional waits for TXQ drain are not counted as starvation. */
static void mt7996_ps_elapsed(ktime_t start, u32 *peak)
{
	s64 us = ktime_us_delta(ktime_get(), start);

	if (us > *peak)
		*peak = min_t(s64, us, U32_MAX);
}

/* ps->io pins the binding, ps->lock pins the requested edge. Never
 * restore direct TX from a recycled WCID or a removed setup link. */
static bool mt7996_ps_wake_ready(struct mt7996_woe_ps *ps,
				 struct mt7996_woe_ps_peer *peer)
{
	struct ieee80211_sta *sta;
	struct mt76_wcid *w;
	bool ready;
	s64 left;

	left = MT7996_PS_WAKE_HOLD_MS * 1000 -
		ktime_us_delta(ktime_get(), peer->queued_at);
	if (left > 0) {
		mt7996_ps_defer(peer, msecs_to_jiffies((left + 999) / 1000));
		return false;
	}

	rcu_read_lock();
	sta = mt7996_ps_station(ps, peer);
	w = mt76_wcid_ptr(ps->dev, peer->wcid);
	ready = sta && w && wcid_to_sta(w) == sta && !w->sta_disabled &&
		!w->offchannel && !test_bit(MT_WCID_FLAG_PS, &w->flags);
	if (ready && peer->mlo) {
		struct mt7996_sta *msta = (void *)sta->drv_priv;

		ready = sta->mlo && w == &msta->deflink.wcid &&
			READ_ONCE(msta->woe_setup_id) == READ_ONCE(msta->deflink_id) &&
			msta->woe_setup_wcid == w->idx && msta->vif &&
			READ_ONCE(msta->woe_link_gen) == READ_ONCE(msta->vif->woe_link_gen) &&
			READ_ONCE(msta->deflink.woe_ptk_ready) &&
			READ_ONCE(msta->deflink.woe_mld_secure);
	}
	rcu_read_unlock();
	return ready;
}

static void mt7996_woe_ps_work(struct work_struct *work)
{
	struct mt7996_woe_ps *ps =
		container_of(to_delayed_work(work), struct mt7996_woe_ps, work);
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(ps->peers); i++) {
		struct mt7996_woe_ps_peer *peer = &ps->peers[i];
		struct mt7996_ps_hw_snap hw = {};
		unsigned long flags;
		ktime_t begin;
		u16 kick_wcid = U16_MAX;
		bool target;
		int ret;

		if (!READ_ONCE(peer->pending))
			continue;

		mutex_lock(&ps->io);
		/* Sample NPU monotonic epochs and flush pending CPU_DMAD
		 * strictly outside ps->lock (serialized by ps->io).
		 */
		if (READ_ONCE(peer->bound) &&
		    (READ_ONCE(peer->holding) || READ_ONCE(peer->mlo)) &&
		    READ_ONCE(peer->applied) && !READ_ONCE(peer->wanted) &&
		    !time_after(READ_ONCE(peer->due), jiffies)) {
			mt7996_ps_hw_snapshot(ps->dev, READ_ONCE(peer->phy_idx),
					      &hw);
			if (peer->mlo) {
				struct ieee80211_sta *sta;

				rcu_read_lock();
				spin_lock_irqsave(&ps->lock, flags);
				sta = mt7996_ps_station(ps, peer);
				hw.wake = peer->queued_at;
				spin_unlock_irqrestore(&ps->lock, flags);
				if (sta)
					hw.host_clear = mt7996_ps_host_clear(ps->dev, peer,
									    sta, hw.wake);
				rcu_read_unlock();
			}
		}

		spin_lock_irqsave(&ps->lock, flags);
		if (!peer->pending || time_after(peer->due, jiffies))
			goto unlock;
		peer->pending = false;
		if (!ps->stopped && peer->drained)
			wiphy_work_queue(mt76_hw(ps->dev)->wiphy, &ps->dev->woe_rekey_work);
		target = peer->wanted || (peer->sleep_pending && !peer->applied);
		if (ps->stopped || !peer->bound)
			goto unlock;
		if (peer->timing) {
			peer->timing = false;
			mt7996_ps_elapsed(peer->queued_at, &ps->queue_us);
		}
		if (!target)
			peer->sleep_pending = false;
		if (!target && peer->applied && !mt7996_ps_wake_ready(ps, peer)) {
			/* A later valid wake may retry a failed identity check. */
			if (!peer->pending)
				peer->wanted = peer->applied;
			goto unlock;
		}
		if (!target && mt7996_ps_draining(ps, peer, &hw))
			goto unlock;
		if (target == peer->applied) {
			peer->sleep_pending = false;
			if (!target)
				mt7996_ps_cap(ps, peer, false, &kick_wcid);
			goto unlock;
		}
		spin_unlock_irqrestore(&ps->lock, flags);

		/* The NPU independently checks the owner, association, BSSID,
		 * bridge policy and MMIO readback. */
		begin = ktime_get();
		ret = zte_wifi_mld_ps_set_gen(peer->wcid, MT7996_PS_BASE + i,
					      peer->mac, target, peer->generation);

		spin_lock_irqsave(&ps->lock, flags);
		mt7996_ps_elapsed(begin, &ps->apply_us);
		if (ps->stopped || peer->drained)
			goto unlock;
		if (!ret) {
			peer->applied = target;
			if (target) {
				peer->sleep_pending = false;
				if (!peer->wanted)
					mt7996_ps_defer(peer, 0);
			}
			peer->retries = 0;
			ps->updates++;
			if (!target && !peer->wanted && !peer->sleep_pending &&
			    !mt7996_ps_draining(ps, peer, &hw))
				mt7996_ps_cap(ps, peer, false, &kick_wcid);
		} else if (ret == -EAGAIN && peer->pending && peer->wanted != target) {
			/* The new edge already queued the current state. */
			goto unlock;
		} else if (ret == -EAGAIN && peer->retries < 4) {
			/* Never hold up another WCID on a transient bridge or
			 * reset state. A new RX edge preempts this delayed retry.
			 */
			mt7996_ps_defer(peer, msecs_to_jiffies(5U << peer->retries));
			peer->retries++;
		} else if (ret == -EAGAIN && peer->applied && !target &&
			   (peer->holding || peer->mlo)) {
			/* The NPU still owns a verified IDM route. Do not
			 * discard its FIFO or turn a subsequent doze into a
			 * duplicate. A PM edge resets both deadline and retry.
			 */
			if (peer->retries == 4)
				peer->backoffs++;
			peer->retries = 5;
			if (peer->holding)
				peer->hold_zero = false;
			mt7996_ps_defer(peer, msecs_to_jiffies(250));
		} else if (ret == -ESTALE) {
			peer->bound = false;
			peer->revoked = true;
			ps->stale++;
			wiphy_work_queue(mt76_hw(ps->dev)->wiphy, &ps->dev->woe_rekey_work);
		} else if (ret == -ENODEV) {
			peer->bound = false;
			ps->nodev++;
		} else {
			/* Leave failed writes to the NPU retirement path. A later
			 * matching indication may retry a transient failure. */
			if (ret == -EAGAIN) {
				peer->sleep_pending = false;
				peer->wanted = peer->applied;
			} else {
				peer->bound = false;
			}
			ps->errors++;
		}
		if (!peer->bound || (ret && !peer->pending))
			mt7996_ps_cap(ps, peer, false, &kick_wcid);
unlock:
		spin_unlock_irqrestore(&ps->lock, flags);
		if (kick_wcid != U16_MAX)
			mt76_wcid_unthrottle_ps_drain(&ps->dev->mt76, kick_wcid);
		mutex_unlock(&ps->io);
	}
	mt7996_ps_reschedule(ps);
}

static void mt7996_woe_ps_init(struct mt7996_woe_ps *ps, struct mt7996_dev *dev)
{
	ps->dev = dev;
	spin_lock_init(&ps->lock);
	mutex_init(&ps->io);
	INIT_DELAYED_WORK(&ps->work, mt7996_woe_ps_work);
}

static void mt7996_woe_ps_stop(struct mt7996_woe_ps *ps)
{
	u16 kicks[MT7996_PS_END - MT7996_PS_BASE];
	unsigned int i, n = 0;
	unsigned long flags;

	spin_lock_irqsave(&ps->lock, flags);
	ps->stopped = true;
	for (i = 0; i < ARRAY_SIZE(ps->peers); i++) {
		u16 kick = U16_MAX;

		mt7996_ps_cap(ps, &ps->peers[i], false, &kick);
		if (kick != U16_MAX)
			kicks[n++] = kick;
	}
	spin_unlock_irqrestore(&ps->lock, flags);
	for (i = 0; i < n; i++)
		mt76_wcid_unthrottle_ps_drain(&ps->dev->mt76, kicks[i]);
	cancel_delayed_work_sync(&ps->work);
}

static bool mt7996_mlo_transient(int error)
{
	return error == -EIO || error == -ETIMEDOUT || error == -EAGAIN ||
	       error == -EBUSY || error == -ENOSPC;
}

/* ps->lock serializes the timer bitmap with retirement and wake events. */
static void mt7996_mlo_retry_later(struct mt7996_woe_ps *ps,
				   struct mt7996_sta *msta)
{
	struct mt7996_sta_link *link = &msta->deflink;

	link->woe_retry_due = jiffies + msecs_to_jiffies(50U << msta->woe_mlo_rearms);
	WRITE_ONCE(link->woe_retry, true);
	__set_bit(link->wcid.idx, ps->retry_wait);
	mod_delayed_work(ps->wq, &ps->work, 0);
}

/* Record the completed drain on the original association while the NPU
 * still excludes output reuse. Never retain a borrowed station pointer.
 */
static void mt7996_ps_retired(struct mt7996_woe_ps *ps,
			      struct mt7996_woe_ps_peer *peer, int error)
{
	peer->bound = false;
	peer->revoked = true;
	peer->drained = true;
	peer->rearm = mt7996_mlo_transient(error) && peer->rearms < MT7996_MLO_REARMS;
	if (peer->mlo && peer->rearm) {
		struct ieee80211_sta *sta;
		struct mt7996_sta *msta;

		rcu_read_lock();
		sta = mt7996_ps_station(ps, peer);
		msta = sta ? (void *)sta->drv_priv : NULL;
		if (sta && sta->mlo && msta->woe_setup_wcid == peer->wcid &&
		    msta->deflink.wcid.idx == peer->wcid &&
		    msta->woe_mlo_rearms == peer->rearms) {
			peer->pending = false;
			mt7996_mlo_retry_later(ps, msta);
			rcu_read_unlock();
			return;
		}
		rcu_read_unlock();
		peer->rearm = false;
	}
	mt7996_ps_defer(peer, peer->rearm ? msecs_to_jiffies(50U << peer->rearms) : 0);
	mod_delayed_work(ps->wq, &ps->work, 0);
}

/* Called under the port TX lock. Never call into the NPU or cache a
 * station pointer here. A recycled slot must not inherit this timer. */
static void mt7996_woe_mld_retired(void *priv, u16 wcid, u8 port,
				   u32 generation, int error)
{
	struct mt7996_woe_band *band = priv;
	struct mt7996_woe_ps *ps = &band->parent->ps;
	struct mt7996_woe_ps_peer *peer;
	unsigned long flags;

	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		return;
	peer = &ps->peers[port - MT7996_PS_BASE];
	spin_lock_irqsave(&ps->lock, flags);
	if (!ps->stopped && !peer->drained && generation &&
	    peer->generation == generation && peer->wcid == wcid)
		mt7996_ps_retired(ps, peer, error);
	spin_unlock_irqrestore(&ps->lock, flags);
}

/* Runs in the serialized STA/key path. Never acquire the link PS lock
 * while holding the WOE lock; MCU and RX notifications nest them in the
 * opposite order. Only MLD children are registered, never legacy VAPs. */
static void mt7996_woe_ps_owner(struct mt7996_zte_woe_ctx *ctx,
				struct mt7996_sta_link *link,
				const u8 *mac, u8 port, bool bind)
{
	struct mt7996_woe_ps_peer *peer;
	struct mt7996_woe_ps *ps;
	unsigned long flags;
	u16 kick_wcid = U16_MAX;

	if (!ctx || port < MT7996_PS_BASE || port >= MT7996_PS_END)
		return;

	ps = &ctx->ps;
	peer = &ps->peers[port - MT7996_PS_BASE];
	mutex_lock(&ps->io);
	spin_lock_irqsave(&ps->lock, flags);
	if (link->wcid.idx < MT7996_ZTE_WOE_WTBL_MAX) {
		WRITE_ONCE(link->woe_retry, false);
		__clear_bit(link->wcid.idx, ps->retry_wait);
	}
	if (bind && !ps->stopped && READ_ONCE(ctx->active)) {
		struct ieee80211_sta *sta = wcid_to_sta(&link->wcid);
		int status;

		/* A bridge change can retire a slot independently of the
		 * radio. Reconcile the old WCID under the wiphy lock. */
		if ((peer->bound || peer->revoked) &&
		    (peer->wcid != link->wcid.idx || !ether_addr_equal(peer->mac, mac)))
			wiphy_work_queue(mt76_hw(ps->dev)->wiphy, &ps->dev->woe_rekey_work);
		mt7996_ps_cap(ps, peer, false, &kick_wcid);
		peer->revoked = false;
		peer->drained = false;
		peer->rearm = false;
		peer->sleep_pending = false;
		peer->mlo = sta && sta->mlo;
		peer->host = (struct mt7996_ps_host_fence){};
		peer->rearms = peer->mlo ? link->sta->woe_mlo_rearms : 0;
		peer->timing = false;
		peer->holding = false;
		peer->hold_entries = 0;
		peer->hold_exits = 0;
		peer->quiet = 0;
		peer->rolling = 0;
		peer->relief = 0;
		peer->idm_waits = 0;
		peer->dmad_waits = 0;
		peer->inflight_waits = 0;
		peer->relief_ticks = 0;
		peer->empty_ticks = 0;
		peer->last_queued = 0;
		peer->backoffs = 0;
		peer->stalls = 0;
		peer->slow_poll = false;
		peer->hold_zero = false;
		/* Diagnostic generation only; never use a recycled WCID as
		 * evidence of a continuous association. */
		{
			u32 cookie;
			unsigned int j;

			for (;;) {
				cookie = ++ps->tcf_generation;
				if (!cookie)
					continue;
				for (j = 0; j < ARRAY_SIZE(ps->peers); j++)
					if (ps->peers[j].bound &&
					    ps->peers[j].tcf_cookie == cookie)
						break;
				if (j == ARRAY_SIZE(ps->peers))
					break;
			}
			peer->tcf_cookie = cookie;
		}
		peer->wcid = link->wcid.idx;
		peer->phy_idx = link->wcid.phy_idx;
		ether_addr_copy(peer->mac, mac);
		peer->pending = false;
		/* MLO reservations start on IDM. Only the live binding may
		 * release that gate, through the normal verified wake path.
		 */
		peer->applied = peer->mlo;
		peer->wanted = peer->mlo;
		peer->retries = 0;
		/* Atomic lookup also catches a drain completed before bind. */
		status = zte_wifi_mld_generation(peer->wcid, port, mac, &peer->generation);
		peer->bound = !status;
		if (peer->generation && status && status != -EINPROGRESS)
			mt7996_ps_retired(ps, peer, status);
		else if (status && status != -EINPROGRESS) {
			peer->revoked = true;
			wiphy_work_queue(mt76_hw(ps->dev)->wiphy, &ps->dev->woe_rekey_work);
		}
		if (peer->mlo)
			mt7996_woe_ps_request(ps, peer,
				test_bit(MT_WCID_FLAG_PS, &link->wcid.flags));
		else if (!READ_ONCE(link->twt.flowid_mask) &&
		    (test_bit(MT_WCID_FLAG_PS, &link->wcid.flags) ||
		     (READ_ONCE(link->woe_pm_fallback) &&
		      READ_ONCE(link->rx_pm) == 2 &&
		      !atomic_read(&link->woe_ps_wake) &&
		      !atomic_read(&link->woe_ps_sleep))))
			mt7996_woe_ps_request(ps, peer, true);
	} else if (!bind && peer->wcid == link->wcid.idx &&
		   ether_addr_equal(peer->mac, mac)) {
		mt7996_ps_cap(ps, peer, false, &kick_wcid);
		peer->generation = 0;
		peer->drained = false;
		peer->revoked = false;
		peer->bound = false;
		peer->pending = false;
	}
	spin_unlock_irqrestore(&ps->lock, flags);
	if (kick_wcid != U16_MAX)
		mt76_wcid_unthrottle_ps_drain(&ps->dev->mt76, kick_wcid);
	mutex_unlock(&ps->io);
}

/* PS_SYNC and validated single-link PM still choose the IDM route.
 * TCF isolates awake stations at the NPU, not sleeping cells in PLE.
 * An absent TX_FREE attempt is a loss observation, not a credit.
 */
void mt7996_zte_woe_ps_event(struct mt7996_dev *dev,
			     struct mt7996_sta_link *link, bool asleep, bool from_mcu)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_woe_ps_peer *peer;
	struct mt7996_woe_ps *ps;
	unsigned long flags;
	u8 port;
	u16 idx = link->wcid.idx;

	if (!ctx || !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress) ||
	    idx >= MT7996_ZTE_WOE_WTBL_MAX || !link->wcid.link_valid ||
	    rcu_access_pointer(dev->mt76.wcid[idx]) != &link->wcid)
		return;

	ps = &ctx->ps;
	spin_lock_irqsave(&ps->lock, flags);
	/* An event preceding bind is covered by the owner's PS snapshot;
	 * an event following it must see the newly published vport.
	 */
	port = READ_ONCE(link->woe_vport);
	if (!asleep && !ps->stopped && READ_ONCE(link->woe_retry) &&
	    !time_after(link->woe_retry_due, jiffies) &&
	    !test_bit(MT_WCID_FLAG_PS, &link->wcid.flags))
		wiphy_work_queue(mt76_hw(dev)->wiphy, &dev->woe_rekey_work);
	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		goto out;
	peer = &ps->peers[port - MT7996_PS_BASE];
	if (peer->bound && !ps->stopped && peer->wcid == idx &&
	    READ_ONCE(link->woe_vport) == port &&
	    rcu_access_pointer(dev->mt76.wcid[idx]) == &link->wcid) {
		if (from_mcu)
			ps->mcu++;
		else
			ps->rx++;
		mt7996_woe_ps_request(ps, peer, asleep);
	}
out:
	spin_unlock_irqrestore(&ps->lock, flags);
}

/* Only the live PTK0 iterator may spend an association's retry budget.
 * Recheck PS here as a new sleep can race the backoff timer. Never hold
 * ps->lock across a sleeping admission or the NPU's drain callback.
 */
static void mt7996_mlo_admit(struct mt7996_woe_ps *ps, struct ieee80211_vif *vif,
			     struct ieee80211_sta *sta)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&ps->lock, flags);
	if (ps->stopped || !msta->woe_mlo_pending || link->woe_vport)
		goto out;
	if (READ_ONCE(link->woe_retry)) {
		if (time_after(link->woe_retry_due, jiffies) ||
		    test_bit(MT_WCID_FLAG_PS, &link->wcid.flags))
			goto out;
		msta->woe_mlo_rearms++;
	}
	spin_unlock_irqrestore(&ps->lock, flags);
	ret = mt7996_zte_woe_sta_update(ps->dev, vif, sta, true);
	spin_lock_irqsave(&ps->lock, flags);
	if (!ps->stopped && !link->woe_vport && mt7996_mlo_transient(ret) &&
	    msta->woe_mlo_rearms < MT7996_MLO_REARMS) {
		mt7996_mlo_retry_later(ps, msta);
		goto out;
	}
	msta->woe_mlo_pending = false;
	/* A successful admission may already have retired again. */
	if (!link->woe_vport) {
		WRITE_ONCE(link->woe_retry, false);
		__clear_bit(link->wcid.idx, ps->retry_wait);
		spin_unlock_irqrestore(&ps->lock, flags);
		mt7996_woe_ps_binding(ps->dev, link, false);
		return;
	}
out:
	spin_unlock_irqrestore(&ps->lock, flags);
}

/* Called from the key iterator under the wiphy lock, on a live PTK0
 * station. Do not unpublish a link just because a PS request got ESTALE.
 * A matching tuple must be drained by the NPU, or already superseded,
 * before the radio can forget it. A failed drain stays fenced. */
void mt7996_zte_woe_reconcile(struct mt7996_dev *dev,
			      struct ieee80211_vif *vif, struct ieee80211_sta *sta)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	struct mt7996_woe_ps_peer *peer;
	struct mt7996_woe_ps *ps;
	unsigned long flags;
	u8 port = READ_ONCE(link->woe_vport);
	u16 idx = link->wcid.idx;
	bool stale, same, drained = false, rearm = false;
	u16 kick = U16_MAX;
	u32 generation;
	int ret;

	if (!ctx || !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress) ||
	    idx >= MT7996_ZTE_WOE_WTBL_MAX ||
	    rcu_access_pointer(dev->mt76.wcid[idx]) != &link->wcid)
		return;

	ps = &ctx->ps;
	if (!port && sta->mlo) {
		mt7996_mlo_admit(ps, vif, sta);
		return;
	}
	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		return;
	peer = &ps->peers[port - MT7996_PS_BASE];
	mutex_lock(&ps->io);
	spin_lock_irqsave(&ps->lock, flags);
	same = peer->wcid == idx && ether_addr_equal(peer->mac, sta->addr);
	stale = !ps->stopped && (peer->revoked || (peer->bound && !same) ||
				  (sta->mlo && READ_ONCE(link->woe_retry)));
	if (stale && same) {
		/* ESTALE may precede withdrawal. Only the matching completed
		 * drain can rearm; unrelated iterator runs cannot skip backoff.
		 */
		ret = zte_wifi_mld_generation(idx, port, sta->addr, &generation);
		/* A concurrent lookup can see completion before the port callback. */
		if (!peer->drained && generation && generation == peer->generation &&
		    ret && ret != -EINPROGRESS)
			mt7996_ps_retired(ps, peer, ret);
		if (ret == -EINPROGRESS || (peer->drained && peer->pending) ||
		    (generation && generation != peer->generation))
			stale = false;
		else if (peer->drained && generation && ret) {
			drained = true;
			rearm = peer->rearm && peer->rearms == msta->woe_mlo_rearms &&
				!test_bit(MT_WCID_FLAG_PS, &link->wcid.flags);
		}
	}
	if (stale && sta->mlo && READ_ONCE(link->woe_retry)) {
		/* The callback already proved completion for this association.
		 * A replacement may now own the slot; never withdraw its row.
		 */
		drained = true;
		rearm = true;
		if (time_after(link->woe_retry_due, jiffies))
			stale = false;
	}
	spin_unlock_irqrestore(&ps->lock, flags);
	if (!stale) {
		mutex_unlock(&ps->io);
		return;
	}
	/* Do not delete a second time after a confirmed drain. */
	ret = drained ? 0 : zte_wltbl_sta_update(idx, port, sta->addr, false);
	if (!ret || ret == -ESTALE) {
		spin_lock_irqsave(&ps->lock, flags);
		if (same) {
			mt7996_ps_cap(ps, peer, false, &kick);
			peer->generation = 0;
			peer->drained = false;
			peer->revoked = false;
			peer->bound = false;
			peer->pending = false;
		}
		WRITE_ONCE(link->woe_vport, 0);
		ps->reaped++;
		spin_unlock_irqrestore(&ps->lock, flags);
	}
	mutex_unlock(&ps->io);
	if (kick != U16_MAX)
		mt76_wcid_unthrottle_ps_drain(&dev->mt76, kick);
	if (READ_ONCE(link->woe_vport))
		return;
	mt7996_woe_ps_binding(dev, link, false);

	/* The caller is already iterating live uploaded PTK0s under wiphy.
	 * Reuse the complete setup/member/key/PHY checks on this same pass. */
	if (sta->mlo && READ_ONCE(link->woe_retry)) {
		msta->woe_mlo_pending = msta->vif == (void *)vif->drv_priv &&
			msta->woe_link_gen == msta->vif->woe_link_gen &&
			msta->woe_setup_wcid == idx && msta->woe_setup_id == msta->deflink_id &&
			link->woe_ptk_ready && link->woe_mld_secure && !link->wcid.hw_key_idx;
		if (msta->woe_mlo_pending)
			mt7996_mlo_admit(ps, vif, sta);
		else {
			WRITE_ONCE(link->woe_retry, false);
			mt7996_woe_ps_binding(dev, link, false);
		}
		return;
	}

	/* A second BSS starting after DFS may have retired both BSSes.
	 * A still-authorized single-link PTK0 may be rechecked once if
	 * its own BSS is unchanged. Normal admission revalidates all PHY,
	 * link, key, and NPU conditions before making it a direct target.
	 * Never allow a repeated stale response to start a work loop. */
	if (!sta->mlo && msta->woe_rekey_allowed) {
		struct mt7996_vif *mvif = (void *)vif->drv_priv;
		struct mt7996_vif_link *vl;
		struct ieee80211_bss_conf *conf;
		u8 id = msta->deflink_id;

		msta->woe_rekey_allowed = false;
		if ((drained && !rearm) || msta->woe_rearm_tried || msta->vif != mvif ||
		    id >= IEEE80211_MLD_MAX_NUM_LINKS ||
		    sta->valid_links != BIT(id) ||
		    !(vif->active_links & vif->valid_links & BIT(id)))
			return;
		msta->woe_rearm_tried = true;
		mutex_lock(&dev->mt76.mutex);
		vl = mt7996_vif_link(dev, vif, id);
		conf = link_conf_dereference_protected(vif, id);
		if (vl && conf && conf->enable_beacon && !conf->csa_active &&
		    conf->bssid && is_valid_ether_addr(msta->woe_auth_bssid) &&
		    ether_addr_equal(conf->bssid, msta->woe_auth_bssid) &&
		    vl->mt76.idx == msta->woe_auth_bss &&
		    vl->mt76.band_idx == link->wcid.phy_idx) {
			msta->woe_link_gen = mvif->woe_link_gen;
			msta->woe_rekey_allowed = true;
		}
		mutex_unlock(&dev->mt76.mutex);
	}
}

static struct mt7996_woe_band *
mt7996_woe_band_by_txq(struct mt7996_zte_woe_ctx *ctx, struct mt76_queue *q)
{
	u32 i;

	if (!ctx || !READ_ONCE(ctx->active))
		return NULL;
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		if (ctx->bands[i].configured && ctx->bands[i].tx_q == q)
			return &ctx->bands[i];
	}
	return NULL;
}

/* Kernel 428 WOE wifi_ops callbacks */
static u32 mt7996_woe_cb_read_hw_didx(void *priv, u32 woe_id)
{
	struct mt7996_woe_band *b = priv;

	(void)woe_id;
	if (!b->tx_q || !b->tx_q->regs)
		return 0;
	return readl(&b->tx_q->regs->dma_idx);
}

static void mt7996_woe_cb_notify_tx_dmad_wr(void *priv, u32 woe_id, u32 wr_idx)
{
	struct mt7996_woe_band *b = priv;

	(void)woe_id;
	if (b->tx_q && b->tx_q->regs)
		writel(wr_idx, &b->tx_q->regs->cpu_idx);
}

static void mt7996_woe_flush_pending_cpu_dmad(struct mt7996_woe_band *b)
{
	unsigned long flags;

	if (!b)
		return;

	/* Kick, NAPI and the NPU IRQ can race. ZX133 writes WR unconditionally,
	 * so serialize publication with allocation, not just the snapshot.
	 * The NPU drops p->tx_lock before invoking its completion callback.
	 */
	spin_lock_irqsave(&b->cpu_tx_lock, flags);
	if (b->cpu_dmad_pending && READ_ONCE(b->parent->active) &&
	    !zte_woe_submit_cpu_dmad(b->woe_id, b->pending_cpu_dmad_wr))
		b->cpu_dmad_pending = false;
	spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
}

static void mt7996_woe_cb_notify_cpu_dmad_done(void *priv, u32 woe_id)
{
	struct mt7996_woe_band *b = priv;

	(void)woe_id;
	mt7996_woe_flush_pending_cpu_dmad(b);
}

static void mt7996_ps_hw_snapshot(struct mt7996_dev *dev, u8 band_idx,
				  struct mt7996_ps_hw_snap *hw)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_woe_band *b;
	u64 sub = 0, cons = 0;

	memset(hw, 0, sizeof(*hw));
	if (ctx && band_idx < ZTE_WOE_MAX_PORTS &&
	    ctx->bands[band_idx].configured) {
		b = &ctx->bands[band_idx];
		mt7996_woe_flush_pending_cpu_dmad(b);
		if (!zte_woe_cpu_dmad_epoch(b->woe_id, &sub, &cons)) {
			hw->dmad_submitted = sub;
			hw->dmad_consumed = cons;
			hw->valid = true;
		}
	}
	zte_wifi_idm_q11_epoch(&hw->idm_started, &hw->idm_done,
			       &hw->idm_pending);
}

static const struct zte_woe_wifi_ops mt7996_zte_woe_hw_ops = {
	.read_hw_didx = mt7996_woe_cb_read_hw_didx,
	.notify_tx_dmad_wr = mt7996_woe_cb_notify_tx_dmad_wr,
	.notify_cpu_dmad_done = mt7996_woe_cb_notify_cpu_dmad_done,
	.mld_retired = mt7996_woe_mld_retired,
};

/* mt76_zte_woe_ops implementations (invoked from mt76.ko dma.c) */
static bool mt7996_woe_op_tx_sync_idx(struct mt76_dev *mdev,
				      struct mt76_queue *q)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	if (!b || !b->info.tx_dmad_ring_pa || !q->regs)
		return false;

	writel(lower_32_bits(b->info.tx_dmad_ring_pa), &q->regs->desc_base);
	writel(b->info.tx_ring_depth ? b->info.tx_ring_depth : q->ndesc,
	       &q->regs->ring_size);
	writel(0, &q->regs->cpu_idx);
	q->head = 0;
	q->tail = 0;
	q->queued = 0;
	return true;
}

static bool mt7996_woe_op_tx_has_space(struct mt76_dev *mdev,
				       struct mt76_queue *q)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	if (!b)
		return false;
	return woe_get_num_of_ept_cpu_txd(b->woe_id) > 0U &&
	       woe_get_num_of_ept_cpu_dmad(b->woe_id) > 0U;
}

static void mt7996_woe_release_tx_token(struct mt76_dev *mdev, void *txwi)
{
	struct mt76_connac_fw_txp *txp =
		(struct mt76_connac_fw_txp *)((u8 *)txwi + MT_TXD_SIZE);
	bool wake = false;
	u16 tok = le16_to_cpu(txp->token);

	mt76_token_release(mdev, tok, &wake);
	if (wake)
		mt76_set_tx_blocked(mdev, false);
}

static void mt7996_woe_abort_txwi(struct mt76_dev *mdev,
				  struct mt76_wcid *wcid, void *txwi,
				  struct mt76_txwi_cache *t,
				  struct mt76_tx_info *tx_info)
{
	if (txwi)
		mt7996_woe_release_tx_token(mdev, txwi);
	if (!t)
		return;

	mt76_connac_txp_skb_unmap(mdev, t);
	if (t->skb) {
		struct mt76_tx_cb *cb = mt76_tx_skb_cb(t->skb);
		u8 pktid = cb->pktid;

		if (pktid >= MT_PACKET_ID_FIRST) {
			struct mt76_wcid *target = wcid;

			rcu_read_lock();
			spin_lock_bh(&mdev->status_lock);
			if (!target && cb->wcid < ARRAY_SIZE(mdev->wcid))
				target = rcu_dereference(mdev->wcid[cb->wcid]);
			if (target &&
			    idr_find(&target->pktid, pktid) == t->skb) {
				idr_remove(&target->pktid, pktid);
				if (idr_is_empty(&target->pktid))
					list_del_init(&target->list);
			}
			cb->pktid = MT_PACKET_ID_NO_SKB;
			cb->wcid = U16_MAX;
			spin_unlock_bh(&mdev->status_lock);
			rcu_read_unlock();
		}
		if (tx_info)
			tx_info->skb = t->skb;
		t->skb = NULL;
	}
}

static int mt7996_woe_op_tx_add_buf(struct mt76_dev *mdev,
				    struct mt76_queue *q,
				    struct mt76_wcid *wcid,
				    void *txwi,
				    struct mt76_txwi_cache *t,
				    struct mt76_tx_info *tx_info)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);
	void *cpu_txd;
	struct mt76_desc *cpu_dmad;
	dma_addr_t cpu_txd_pa = 0;
	u32 txd_idx = 0, next_dmad_wr = 0, len0, len1, ctrl;
	unsigned long flags;

	atomic64_inc(&zte_woe_tx_calls);

	if (!b || !txwi || !tx_info) {
		atomic64_inc(&zte_woe_tx_err);
		mt7996_woe_abort_txwi(mdev, wcid, txwi, t, tx_info);
		return -ENODEV;
	}

	len0 = min_t(u32, tx_info->buf[0].len, MT7996_ZTE_WOE_CPU_TXD_MAX_LEN);
	len1 = (tx_info->nbuf > 1) ? tx_info->buf[1].len : 0U;

	/*
	 * Hold b->cpu_tx_lock across CPU_TXD + CPU_DMAD allocation, descriptor
	 * write, and pending_cpu_dmad_wr update so concurrent callers or IRQ
	 * notify_cpu_dmad_done() can never observe or submit an unfilled slot.
	 * Lock hierarchy: b->cpu_tx_lock -> woe p->tx_lock (leaf).
	 */
	spin_lock_irqsave(&b->cpu_tx_lock, flags);
	cpu_txd = zte_woe_alloc_cpu_txd(b->woe_id, &txd_idx, &cpu_txd_pa);
	if (!cpu_txd) {
		atomic64_inc(&zte_woe_tx_err);
		spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
		mt7996_woe_abort_txwi(mdev, wcid, txwi, t, tx_info);
		return -ENOMEM;
	}

	cpu_dmad = zte_woe_alloc_cpu_dmad(b->woe_id, &next_dmad_wr, NULL);
	if (!cpu_dmad) {
		atomic64_inc(&zte_woe_tx_err);
		zte_woe_rollback_cpu_txd(b->woe_id, txd_idx);
		spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
		mt7996_woe_abort_txwi(mdev, wcid, txwi, t, tx_info);
		return -ENOMEM;
	}

	memcpy(cpu_txd, txwi, len0);
	ctrl = FIELD_PREP(MT_DMA_CTL_SD_LEN0, len0);
	if (len1)
		ctrl |= FIELD_PREP(MT_DMA_CTL_SD_LEN1, len1) |
			MT_DMA_CTL_LAST_SEC1;
	else
		ctrl |= MT_DMA_CTL_LAST_SEC0;

	cpu_dmad->buf0 = cpu_to_le32(lower_32_bits(cpu_txd_pa));
	cpu_dmad->buf1 = cpu_to_le32(len1 ? lower_32_bits(tx_info->buf[1].addr) : 0U);
	cpu_dmad->ctrl = cpu_to_le32(ctrl);
	cpu_dmad->info = cpu_to_le32(tx_info->info);
	dma_wmb();

	b->pending_cpu_dmad_wr = next_dmad_wr;
	b->cpu_dmad_pending = true;
	spin_unlock_irqrestore(&b->cpu_tx_lock, flags);

	atomic64_inc(&zte_woe_tx_ok);
	return (int)next_dmad_wr;
}

static void mt7996_woe_op_tx_kick(struct mt76_dev *mdev, struct mt76_queue *q)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	mt7996_woe_flush_pending_cpu_dmad(b);
}

static void mt7996_woe_op_tx_cleanup(struct mt76_dev *mdev,
				     struct mt76_queue *q, bool flush)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	if (!b || !q->regs)
		return;
	/*
	 * Defer routine WFDMA TX DMA_IDX MMIO reads to once per NAPI poll in
	 * mt7996_woe_op_rx_poll_complete(), which drains TX_FREE batches.
	 */
	if (flush || READ_ONCE(b->cpu_dmad_pending)) {
		zte_woe_sync_tx_done(b->woe_id);
		if (READ_ONCE(b->cpu_dmad_pending))
			mt7996_woe_flush_pending_cpu_dmad(b);
	}
}

/* Count WA-reported hardware tokens, separately from successful NPU batches.
 * TX_FREE signals buffer ownership, not an over-the-air ACK.
 */
static void mt7996_woe_drain_free(struct mt7996_woe_band *b,
				 struct mt7996_zte_woe_free_batch *batch,
				 bool defer_sync)
{
	u32 i = b->woe_id;
	u16 cnt = batch->count[i];

	atomic64_add(cnt, &b->hw_free);
	zte_woe_tx_free_batch(i, batch->tokens[i], cnt, defer_sync);
	batch->count[i] = 0;
	batch->need_sync[i] = defer_sync;
}

static void mt7996_woe_op_rx_poll_complete(struct mt76_dev *mdev,
					   enum mt76_rxq_id qid)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_zte_woe_free_batch *batch;
	u32 i;

	(void)qid;
	if (!ctx || !READ_ONCE(ctx->active) || !ctx->pcpu_free)
		return;

	local_bh_disable();
	batch = this_cpu_ptr(ctx->pcpu_free);
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		if (!b->configured) {
			batch->count[i] = 0;
			batch->need_sync[i] = false;
			continue;
		}
		if (batch->count[i]) {
			mt7996_woe_drain_free(b, batch, false);
		} else if (batch->need_sync[i] ||
			   READ_ONCE(b->cpu_dmad_pending)) {
			batch->need_sync[i] = false;
			zte_woe_sync_tx_done(i);
		}
		if (READ_ONCE(b->cpu_dmad_pending))
			mt7996_woe_flush_pending_cpu_dmad(b);
	}
	local_bh_enable();
}

static const struct mt76_zte_woe_ops mt7996_mt76_woe_ops = {
	.tx_sync_idx = mt7996_woe_op_tx_sync_idx,
	.tx_has_space = mt7996_woe_op_tx_has_space,
	.tx_add_buf = mt7996_woe_op_tx_add_buf,
	.tx_kick = mt7996_woe_op_tx_kick,
	.tx_cleanup = mt7996_woe_op_tx_cleanup,
	.rx_poll_complete = mt7996_woe_op_rx_poll_complete,
};

static struct mt7996_dev *zte_woe_dev_ref;
static DEFINE_MUTEX(zte_woe_ref_lock);

static void mt7996_woe_clear_ref(void *data)
{
	mutex_lock(&zte_woe_ref_lock);
	if (zte_woe_dev_ref == data)
		zte_woe_dev_ref = NULL;
	mutex_unlock(&zte_woe_ref_lock);
}

/*
 * 读取 /sys/module/mt7996e/parameters/zte_qidx 时打印每条 band 的
 * Wi-Fi 芯片队列索引：cpu_idx（驱动写的）与 dma_idx（芯片读到的）。
 * hw_didx 停滞时两者会拉开差距。
 */
static int zte_qidx_read(char *buf)
{
	struct mt7996_dev *dev = READ_ONCE(zte_woe_dev_ref);
	struct mt7996_zte_woe_ctx *ctx;
	int n = 0, i;

	if (!dev)
		return scnprintf(buf, PAGE_SIZE, "dev not ready\n");
	ctx = dev->mt76.woe;
	if (!ctx)
		return scnprintf(buf, PAGE_SIZE, "woe ctx absent\n");

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		u32 c = 0xffffffffU, d = 0xffffffffU;

		if (!b->tx_q || !b->tx_q->regs)
			continue;
		c = readl(&b->tx_q->regs->cpu_idx);
		d = readl(&b->tx_q->regs->dma_idx);
		n += scnprintf(buf + n, PAGE_SIZE - n,
			       "woe%u: cpu_idx=%u dma_idx=%u %s tx_calls=%lld tx_ok=%lld tx_err=%lld hw_free=%lld\n",
			       i, c, d, (c == d) ? "CAUGHT_UP" : "LAG",
			       (long long)atomic64_read(&zte_woe_tx_calls),
			       (long long)atomic64_read(&zte_woe_tx_ok),
			       (long long)atomic64_read(&zte_woe_tx_err),
			       (long long)atomic64_read(&b->hw_free));
	}
	if (!n)
		n = scnprintf(buf, PAGE_SIZE, "no tx queue bound\n");
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "ps_gate: rx=%u mcu=%u updates=%u stale=%u errors=%u\n",
		       READ_ONCE(ctx->ps.rx), READ_ONCE(ctx->ps.mcu),
		       READ_ONCE(ctx->ps.updates), READ_ONCE(ctx->ps.stale),
		       READ_ONCE(ctx->ps.errors));
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "ps_drain: capped=%u clears=%u deferred=%u peak=%u forced=%u expired=%u\n",
		       READ_ONCE(ctx->ps.capped), READ_ONCE(ctx->ps.clears),
		       READ_ONCE(ctx->ps.deferred), READ_ONCE(ctx->ps.peak),
		       READ_ONCE(ctx->ps.forced), READ_ONCE(ctx->ps.expired));
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "ps_timing: queue_max_us=%u apply_max_us=%u nodev=%u reaped=%u\n",
		       READ_ONCE(ctx->ps.queue_us), READ_ONCE(ctx->ps.apply_us),
		       READ_ONCE(ctx->ps.nodev), READ_ONCE(ctx->ps.reaped));
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "ps_tcf: enabled=%u hold=%u\n",
		       ctx->ps.tcf, ctx->ps.tcf && zte_tcf_hold);
	if (ctx->ps.tcf) {
		for (i = 0; i < ARRAY_SIZE(ctx->ps.peers) && n < PAGE_SIZE - 1; i++) {
			struct mt7996_woe_ps_peer *p = &ctx->ps.peers[i];

			if (READ_ONCE(p->bound))
				n += scnprintf(buf + n, PAGE_SIZE - n,
					       "tcf_peer: port=%u wcid=%u cookie=%u holding=%u entries=%u exits=%u quiet=%u rolling=%u relief=%u stalls=%u backoffs=%u idm_wait=%u dmad_wait=%u inflight_wait=%u\n",
					       MT7996_PS_BASE + i, READ_ONCE(p->wcid),
					       READ_ONCE(p->tcf_cookie), READ_ONCE(p->holding),
					       READ_ONCE(p->hold_entries), READ_ONCE(p->hold_exits),
					       READ_ONCE(p->quiet), READ_ONCE(p->rolling),
					       READ_ONCE(p->relief), READ_ONCE(p->stalls),
					       READ_ONCE(p->backoffs), READ_ONCE(p->idm_waits),
					       READ_ONCE(p->dmad_waits), READ_ONCE(p->inflight_waits));
		}
	}
	return n;
}

static int zte_qidx_show(char *buf, const struct kernel_param *kp)
{
	int len;

	mutex_lock(&zte_woe_ref_lock);
	len = zte_qidx_read(buf);
	mutex_unlock(&zte_woe_ref_lock);
	return len;
}
module_param_call(zte_qidx, NULL, zte_qidx_show, NULL, 0444);


void mt7996_zte_woe_init(struct mt7996_dev *dev)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx;
	u32 num_bands, i;

	if (devm_add_action_or_reset(mdev->dev, mt7996_woe_clear_ref, dev))
		return;
	mutex_lock(&zte_woe_ref_lock);
	zte_woe_dev_ref = dev;
	mutex_unlock(&zte_woe_ref_lock);

	/* A multi-profile APK can be installed on other ZX279133 boards. */
	if (!zte_woe_en || !is_mt7990(mdev) ||
	    !(of_machine_is_compatible("zte,g100s-17n3") ||
	      of_machine_is_compatible("zte,g100p-17n3-256m") ||
	      of_machine_is_compatible("zte,g100p-17n6")) ||
	    !zte_woe_available() ||
	    mtk_wed_device_active(&mdev->mmio.wed) ||
	    mtk_wed_device_active(&mdev->mmio.wed_hif2) ||
	    mt76_npu_device_active(mdev))
		return;
	if (!dev_is_pci(mdev->dev))
		return;

	ctx = devm_kzalloc(mdev->dev, sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return;

	ctx->pcpu_free = devm_alloc_percpu(mdev->dev, struct mt7996_zte_woe_free_batch);
	if (!ctx->pcpu_free)
		return;

	mt7996_woe_ps_init(&ctx->ps, dev);
	spin_lock_init(&ctx->rx_rate_lock);
	ctx->bar0_pa = pci_resource_start(to_pci_dev(mdev->dev), 0);
	if (!ctx->bar0_pa || upper_32_bits(ctx->bar0_pa))
		return;
	ctx->native_token_start = mdev->token_start;
	ctx->native_token_size = mdev->token_size;

	num_bands = ZTE_WOE_MAX_PORTS;   /* mt7996 双频 */
	for (i = 0; i < num_bands; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		b->parent = ctx;
		b->woe_id = i;
		spin_lock_init(&b->cpu_tx_lock);

		if (!woe_init_all(i, mt76_chip(mdev), 0U) ||
		    zte_woe_get_ring_info(i, &b->info) ||
		    b->info.enabled || b->info.is_zx279132 ||
		    !b->info.tx_dmad_ring_pa || upper_32_bits(b->info.tx_dmad_ring_pa) ||
		    !b->info.tx_ring_depth || !b->info.token_count ||
		    b->info.token_start < 1024 ||
		    b->info.token_start >= MT_TXFREE_INFO_MSDU_ID ||
		    b->info.token_count > MT_TXFREE_INFO_MSDU_ID - b->info.token_start)
			goto fail;

		b->token_start = b->info.token_start;
		b->token_end = b->token_start + b->info.token_count - 1;
		if (i && b->token_start <= ctx->bands[0].token_end)
			goto fail;
		if (zte_woe_register_wifi_ops(i, &mt7996_zte_woe_hw_ops, b)) {
			/* The backend publishes wifi_priv before requesting IRQs. */
			zte_woe_unregister_wifi_ops(i);
			goto fail;
		}
		b->configured = true;
	}

	/* RX often arrives on the same core servicing the high-rate IDM
	 * queue. A per-CPU kworker could then miss the entire awake window.
	 * The managed pool outlives cancel_delayed_work_sync() on detach. */
	ctx->ps.wq = devm_alloc_workqueue(mdev->dev, "mt7996-woe-ps",
					    WQ_HIGHPRI | WQ_UNBOUND, 1);
	if (!ctx->ps.wq)
		goto fail;

	if (of_machine_is_compatible("zte,g100s-17n3")) {
		int mode = zte_woe_tcf_start(zte_tcf);

		if (mode < 0)
			goto fail;
		ctx->ps.tcf = mode == 1;
	}
	/* Reserve host tokens before queue allocation. Neither engine may
	 * submit until both physical queues exist and have been validated.
	 */
	mdev->token_start = 0;
	mdev->token_size = 1024;
	mdev->woe = ctx;
	mdev->woe_ops = &mt7996_mt76_woe_ops;
	return;

fail:
	while (i)
		zte_woe_unregister_wifi_ops(--i);
	dev_warn(mdev->dev, "WOE port setup failed, using native TX\n");
}

/* Called with no active TX worker or RX pollers during reset/removal.
 * Probe rollback has no registered AP yet. Keep the callbacks allocated
 * until PCI detach in case a poll already loaded the context pointer.
 */
void mt7996_zte_woe_ser_enter(struct mt7996_dev *dev)
{
	struct mt7996_zte_woe_ctx *ctx = dev->mt76.woe;
	unsigned int i;

	if (!ctx || ctx->ser_in_progress)
		return;
	WRITE_ONCE(ctx->ser_in_progress, true);
	WRITE_ONCE(ctx->active, false);
	mt7996_woe_ps_stop(&ctx->ps);

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (b->enabled && !woe_set_ser_mode(i, 1))
			b->reset_ready = true;
	}
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		unsigned int n;

		if (b->reset_ready) {
			for (n = 0; n < MT7996_ZTE_WOE_SER_READY_LOOPS; n++) {
				if (woe_get_ser_tx_ready(i))
					break;
				usleep_range(100, 150);
			}
			b->reset_ready = n < MT7996_ZTE_WOE_SER_READY_LOOPS;
		}
		if (b->enabled && !b->reset_ready)
			dev_warn(dev->mt76.dev, "WOE%u not idle, leaving port fenced\n", i);
		if (b->tx_q && woe_enable(i, 0U))
			b->reset_ready = false;
		WRITE_ONCE(b->enabled, false);
		if (b->configured)
			zte_woe_unregister_wifi_ops(i);
		b->configured = false;
	}
}

/* WFDMA must be stopped before retiring a live ring. A failed SER or
 * unconfirmed idle port must never be re-seeded or re-enabled.
 */
static void mt7996_woe_detach(struct mt7996_dev *dev, bool probe_rollback)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	unsigned int i;

	if (!ctx || WARN_ON_ONCE(!ctx->ser_in_progress))
		return;
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (!b->tx_q)
			continue;
		if (zte_woe_set_tx_wr_ptr_addr(i, 0))
			b->reset_ready = false;
		if (woe_set_phyaddr_of_wifi_tx_ring_rd(i, 0))
			b->reset_ready = false;
		if (b->reset_ready && !probe_rollback && !ctx->ps.tcf &&
		    (woe_ser_reset_tx(i) || woe_set_ser_mode(i, 0)))
			dev_warn(mdev->dev, "WOE%u TX reset failed\n", i);
		b->tx_q->flags &= ~MT_QFLAG_ZTE_WOE_TX;
		/* SER's native queue reset runs later in mt7996_dma_reset().
		 * Only an aborted probe needs the original descriptors now.
		 */
		if (probe_rollback)
			mt76_queue_reset(dev, b->tx_q, true);
	}
	if (ctx->ps.tcf && !probe_rollback &&
	    (!ctx->bands[0].reset_ready || !ctx->bands[1].reset_ready ||
	     zte_woe_tcf_ser_pair()))
		dev_warn(mdev->dev, "TCF pair not drained, retaining DMA fence\n");
	if (ctx->red_relaxed)
		zte_woe_tm_red_relax(false);
	mdev->token_start = ctx->native_token_start;
	mdev->token_size = ctx->native_token_size;
	WRITE_ONCE(mdev->woe, NULL);
}

/* Called once, after band 1 registration but before ieee80211_register_hw.
 * Both data queues are unused here. Never reinterpret page_pool RX rings.
 */
void mt7996_zte_woe_attach_queues(struct mt7996_dev *dev,
				  struct mt7996_phy *phy2)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt76_queue *q[2] = {
		dev->mphy.q_tx[MT_TXQ_BE],
		phy2 ? phy2->mt76->q_tx[MT_TXQ_BE] : NULL,
	};
	u32 cidx[2], didx[2];
	unsigned int i;

	if (!ctx || ctx->active)
		return;
	if (!q[0] || !q[1] || q[0] == q[1] || mdev->token_count)
		goto fail;
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		phys_addr_t base;

		if (!q[i]->regs || !q[i]->desc || q[i]->queued || !q[i]->ndesc)
			goto fail;
		base = ctx->bar0_pa + ((u8 __iomem *)q[i]->regs -
				       (u8 __iomem *)mdev->mmio.regs);
		if (upper_32_bits(base + sizeof(struct mt76_queue_regs) - 1))
			goto fail;
		cidx[i] = base + offsetof(struct mt76_queue_regs, cpu_idx);
		didx[i] = base + offsetof(struct mt76_queue_regs, dma_idx);
	}
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		ctx->bands[i].tx_q = q[i];
		if (zte_woe_set_tx_wr_ptr_addr(i, cidx[i]) ||
		    woe_set_phyaddr_of_wifi_tx_ring_rd(i, didx[i]))
			goto fail;
	}
	WRITE_ONCE(ctx->active, true);
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		if (!mt7996_woe_op_tx_sync_idx(mdev, q[i]))
			goto fail;
		q[i]->flags |= MT_QFLAG_ZTE_WOE_TX;
	}
	if (!zte_woe_tm_red_relax(true))
		ctx->red_relaxed = true;
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		if (woe_enable(i, 1U))
			goto fail;
		WRITE_ONCE(ctx->bands[i].enabled, true);
	}
	return;

fail:
	mt7996_zte_woe_ser_enter(dev);
	mt7996_woe_detach(dev, true);
	dev_warn(mdev->dev, "WOE queue setup failed, using native TX\n");
}

/* Serialized by PCI probe/remove. Keep the queue hooks and storage alive
 * through mt76_dma_cleanup(), including its final TX cleanup callbacks.
 */
void mt7996_zte_woe_quiesce(struct mt7996_dev *dev, bool probe_failed)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	int i;

	mt7996_woe_clear_ref(dev);
	if (!ctx || ctx->ser_in_progress)
		return;

	if (mdev->tx_napi.dev) {
		int irq = to_pci_dev(mdev->dev)->irq;

		dev->recovery.hw_init_done = false;
		clear_bit(MT76_STATE_INITIALIZED, &dev->mphy.state);
		mt7996_irq_disable(dev, ~0U);
		/* Failed probe releases its IRQs in pci.c. Normal remove would
		 * otherwise leave devm IRQ handlers alive past mt76_free_device.
		 */
		if (probe_failed) {
			synchronize_irq(irq);
			if (dev->hif2)
				synchronize_irq(dev->hif2->irq);
		} else {
			devm_free_irq(mdev->dev, irq, dev);
			if (dev->hif2)
				devm_free_irq(mdev->dev, dev->hif2->irq, dev);
		}
		tasklet_kill(&mdev->irq_tasklet);
		cancel_work_sync(&dev->dump_work);
		cancel_work_sync(&dev->reset_work);
		mt76_for_each_q_rx(mdev, i) {
			/* RRO queues can be allocated but not started on failure. */
			if (mdev->napi[i].dev)
				napi_disable(&mdev->napi[i]);
		}
		napi_disable(&mdev->tx_napi);
		/* A poll may re-arm the IRQ tasklet after napi_complete(). */
		synchronize_net();
		tasklet_kill(&mdev->irq_tasklet);
		cancel_work_sync(&dev->wed_rro.work);
		mt76_worker_teardown(&mdev->tx_worker);
	}

	mt7996_zte_woe_ser_enter(dev);
}

void mt7996_zte_woe_exit(struct mt7996_dev *dev)
{
	if (!dev->mt76.woe)
		return;
	mt7996_woe_detach(dev, false);
	dev->mt76.woe_ops = NULL;
}

bool mt7996_zte_woe_tx_free_collect(struct mt7996_dev *dev, u16 token_id)
{
	struct mt7996_zte_woe_ctx *ctx = dev->mt76.woe;
	struct mt7996_zte_woe_free_batch *batch;
	u32 i;

	if (!ctx || !READ_ONCE(ctx->active) || !ctx->pcpu_free)
		return false;

	local_bh_disable();
	batch = this_cpu_ptr(ctx->pcpu_free);
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (!b->configured)
			continue;
		if (token_id >= b->token_start && token_id <= b->token_end) {
			batch->tokens[i][batch->count[i]++] = token_id;
			if (batch->count[i] == MT7996_ZTE_WOE_BATCH_MAX)
				mt7996_woe_drain_free(b, batch, true);
			local_bh_enable();
			return true;
		}
	}

	if (token_id < (u16)dev->mt76.token_size) {
		for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
			if (ctx->bands[i].configured)
				batch->need_sync[i] = true;
		}
	}
	local_bh_enable();
	return false;
}

void mt7996_zte_woe_check_tx_ba(struct mt7996_dev *dev,
				struct mt76_wcid *wcid, u8 tid)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct mt76_wcid *def_wcid;
	struct ieee80211_sta *sta;
	struct mt7996_sta *msta;
	unsigned long now, next;
	u16 idx;

	if (!dev || !wcid || !wcid->sta || wcid->sta_disabled || tid >= 6U)
		return;
	def_wcid = READ_ONCE(wcid->def_wcid) ?: wcid;
	if (!def_wcid->sta || def_wcid->sta_disabled)
		return;
	ctx = dev->mt76.woe;
	idx = def_wcid->idx;
	if (!ctx || !READ_ONCE(ctx->active) || idx >= MT7996_ZTE_WOE_WTBL_MAX)
		return;
	if (test_bit(tid, &def_wcid->ampdu_state))
		return;

	sta = wcid_to_sta(def_wcid);
	if (!sta || !sta->wme)
		return;
	msta = (void *)sta->drv_priv;
	if (sta->mlo) {
		if (!mt7996_zte_woe_mlo_target(sta) ||
		    def_wcid != &msta->deflink.wcid ||
		    !READ_ONCE(msta->deflink.woe_vport) ||
		    !READ_ONCE(msta->deflink.woe_mld_secure) ||
		    !(sta->deflink.eht_cap.has_eht || sta->deflink.he_cap.has_he))
			return;
	} else if (!(sta->deflink.ht_cap.ht_supported ||
		     sta->deflink.he_cap.has_he)) {
		return;
	}

	now = jiffies;
	next = READ_ONCE(ctx->ba_start_next[idx]);
	if (next && time_before(now, next))
		return;

	WRITE_ONCE(ctx->ba_start_next[idx],
		   (now + MT7996_ZTE_WOE_BA_START_JIFFIES) ?: 1UL);
	rcu_read_lock();
	if (!test_and_set_bit(tid, &def_wcid->ampdu_state)) {
		if (ieee80211_start_tx_ba_session(sta, tid, 0))
			clear_bit(tid, &def_wcid->ampdu_state);
	}
	rcu_read_unlock();
}

bool mt7996_zte_woe_should_poll_sta(struct mt7996_dev *dev, u16 wcid)
{
	struct mt7996_zte_woe_ctx *ctx;
	unsigned long now, next;

	if (!dev)
		return true;
	ctx = dev->mt76.woe;
	if (!ctx || !READ_ONCE(ctx->active) || wcid >= MT7996_ZTE_WOE_WTBL_MAX)
		return true;

	now = jiffies;
	next = READ_ONCE(ctx->sta_poll_next[wcid]);
	if (!next || time_after_eq(now, next)) {
		WRITE_ONCE(ctx->sta_poll_next[wcid],
			   (now + MT7996_ZTE_WOE_STA_POLL_JIFFIES) ?: 1UL);
		return true;
	}
	return false;
}

bool mt7996_zte_woe_rx_rate_cached(struct mt7996_dev *dev, u16 wcid,
				   struct rate_info *rate, bool store)
{
	struct mt7996_zte_woe_ctx *ctx;
	unsigned long flags, now, exp;
	bool hit = false;

	if (!dev || !rate || wcid >= MT7996_ZTE_WOE_WTBL_MAX)
		return false;
	ctx = dev->mt76.woe;
	if (!ctx || !READ_ONCE(ctx->active))
		return false;

	now = jiffies;
	spin_lock_irqsave(&ctx->rx_rate_lock, flags);
	if (store) {
		ctx->rx_rate_cache[wcid] = *rate;
		WRITE_ONCE(ctx->rx_rate_next[wcid],
			   (now + MT7996_ZTE_WOE_RX_RATE_JIFFIES) ?: 1UL);
		hit = true;
	} else {
		exp = READ_ONCE(ctx->rx_rate_next[wcid]);
		if (exp && time_before(now, exp)) {
			*rate = ctx->rx_rate_cache[wcid];
			hit = true;
		}
	}
	spin_unlock_irqrestore(&ctx->rx_rate_lock, flags);
	return hit;
}

/* mac80211 VIF / STA / BA control-plane hooks */
static struct net_device *mt7996_woe_vif_ndev(struct ieee80211_vif *vif)
{
	struct wireless_dev *wdev;

	if (!vif)
		return NULL;
	wdev = ieee80211_vif_to_wdev(vif);
	return wdev ? wdev->netdev : NULL;
}

/* Probe-time only. Normal builds require opt-in. A named station
 * without the direct switch can check eligibility without reserving a port.
 */
static char zte_mld5_peer[18];
module_param_string(zte_mld5_peer, zte_mld5_peer, sizeof(zte_mld5_peer), 0400);
MODULE_PARM_DESC(zte_mld5_peer, "One station MAC on a verified AP MLD link");
/* A config-preserving upgrade can retain an older modules.d line
 * with only zte_woe_en and zte_mru. Keep explicit user parameters above
 * the trial defaults without touching the restored file or boot hooks.
 */
#if defined(G100_MLD_WOE_DIRECT) || defined(G100_MLD_WOE_LAB)
#define MT7996_MLD_TRIAL_DEFAULT true
MODULE_INFO(g100_mld_woe, "direct");
#else
#define MT7996_MLD_TRIAL_DEFAULT false
#endif
static bool zte_mld5_direct = MT7996_MLD_TRIAL_DEFAULT;
module_param(zte_mld5_direct, bool, 0400);
MODULE_PARM_DESC(zte_mld5_direct, "Allow the selected AP MLD peers to enter D-16");
static bool zte_mld5_all = MT7996_MLD_TRIAL_DEFAULT;
module_param(zte_mld5_all, bool, 0400);
MODULE_PARM_DESC(zte_mld5_all, "Select all eligible peers instead of a single named peer");
static bool zte_mld5_mlo = MT7996_MLD_TRIAL_DEFAULT;
module_param(zte_mld5_mlo, bool, 0400);
MODULE_PARM_DESC(zte_mld5_mlo, "Also consider dual-link peers with a verified setup WCID");
static bool zte_mld2 = MT7996_MLD_TRIAL_DEFAULT;
module_param(zte_mld2, bool, 0400);
MODULE_PARM_DESC(zte_mld2, "Also permit confirmed 2.4 GHz setup or legacy links");

static bool mt7996_mld5_target(struct ieee80211_sta *sta)
{
	u8 addr[ETH_ALEN];

	if (!sta || !sta->wme || !is_valid_ether_addr(sta->addr) ||
	    (sta->mlo && !zte_mld5_mlo))
		return false;
	if (zte_mld5_all)
		return zte_mld5_direct && !zte_mld5_peer[0];

	return strlen(zte_mld5_peer) == 17 && mac_pton(zte_mld5_peer, addr) &&
		is_valid_ether_addr(addr) && ether_addr_equal(addr, sta->addr);
}

bool mt7996_zte_woe_mlo_target(struct ieee80211_sta *sta)
{
	return sta && sta->mlo && mt7996_mld5_target(sta);
}

/* Only the setup WCID may own the MLD address. The second member is
 * checked for consistency and is never used as a substitute target.
 */
static bool mt7996_mld5_members(struct mt7996_dev *dev,
				struct ieee80211_vif *vif, struct ieee80211_sta *sta)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_vif *mvif = (void *)vif->drv_priv;
	struct mt7996_sta_link *ls;
	struct ieee80211_link_sta *peer;
	struct ieee80211_bss_conf *conf;
	struct mt7996_vif_link *vl;
	struct mt76_phy *phy;
	u8 id = msta->woe_setup_id, other = msta->seclink_id;
	u8 other_band = msta->deflink.wcid.phy_idx == 1 ? 0 : 1;

	if (!msta->woe_mlo_pending || msta->vif != mvif ||
	    msta->woe_link_gen != mvif->woe_link_gen ||
	    id >= IEEE80211_MLD_MAX_NUM_LINKS ||
	    other >= IEEE80211_MLD_MAX_NUM_LINKS || other == id ||
	    sta->valid_links != (BIT(id) | BIT(other)) ||
	    (sta->valid_links & vif->active_links) != sta->valid_links ||
	    (sta->valid_links & vif->valid_links) != sta->valid_links ||
	    id != sta->deflink.link_id || id != msta->deflink_id ||
	    link_sta_dereference_protected(sta, id) != &sta->deflink ||
	    msta->woe_setup_wcid != msta->deflink.wcid.idx ||
	    !msta->deflink.woe_mld_secure || msta->deflink.wcid.hw_key_idx ||
	    !sta->deflink.eht_cap.has_eht || sta->deflink.sta != sta ||
	    !is_valid_ether_addr(sta->deflink.addr) ||
	    (sta->eml_cap & (IEEE80211_EML_CAP_EMLSR_SUPP |
			     IEEE80211_EML_CAP_EMLMR_SUPPORT)))
		return false;

	ls = mt7996_sta_link_protected(dev, msta, other);
	vl = mt7996_vif_link(dev, vif, other);
	conf = link_conf_dereference_protected(vif, other);
	peer = link_sta_dereference_protected(sta, other);
	if (!ls || !vl || !conf || !peer || ls == &msta->deflink ||
	    !ls->woe_mld_secure || !ls->woe_ptk_ready || ls->woe_vport ||
	    ls->sta != msta || ls->wcid.idx == msta->woe_setup_wcid ||
	    ls->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX ||
	    rcu_access_pointer(dev->mt76.wcid[ls->wcid.idx]) != &ls->wcid ||
	    !ls->wcid.sta || ls->wcid.sta_disabled || ls->wcid.offchannel ||
	    !ls->wcid.link_valid || ls->wcid.link_id != other ||
	    ls->wcid.phy_idx != other_band || ls->wcid.hw_key_idx ||
	    vl->mt76.band_idx != other_band || vl->mt76.offchannel ||
	    peer->sta != sta || peer->link_id != other ||
	    !peer->eht_cap.has_eht || !is_valid_ether_addr(peer->addr) ||
	    ether_addr_equal(peer->addr, sta->deflink.addr) ||
	    conf->link_id != other || conf->csa_active || !conf->enable_beacon ||
	    !conf->bssid || !is_valid_ether_addr(conf->addr) ||
	    !ether_addr_equal(conf->addr, conf->bssid))
		return false;

	phy = mt76_vif_link_phy(&vl->mt76);
	return phy && phy->band_idx == other_band && vl->mt76.ctx->def.chan &&
	       vl->mt76.ctx->def.chan->band ==
		       (other_band ? NL80211_BAND_5GHZ : NL80211_BAND_2GHZ) &&
	       conf->chanreq.oper.chan == vl->mt76.ctx->def.chan;
}

/* Called from a serialized authorization callback or wiphy work.
 * Copy link data before touching the NPU.
 */
static int mt7996_mld5_vport(struct mt7996_dev *dev, struct ieee80211_vif *vif,
			     struct ieee80211_sta *sta, struct net_device *ndev)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_vif *mvif = (void *)vif->drv_priv;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_sta_link *ls;
	struct mt7996_vif_link *vl;
	struct ieee80211_bss_conf *conf;
	struct ieee80211_link_sta *peer;
	struct mt76_phy *phy;
	u8 bssid[ETH_ALEN], bss_idx, id, band;
	u16 wcid;
	int ret = -EOPNOTSUPP;

	if (!mt7996_mld5_target(sta) || !is_mt7990(&dev->mt76) ||
	    !ctx || !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress) ||
	    !READ_ONCE(ctx->bands[0].enabled) || !READ_ONCE(ctx->bands[1].enabled) ||
	    vif->type != NL80211_IFTYPE_AP || !ieee80211_vif_is_mld(vif) ||
	    !dev->recovery.hw_init_done || dev->recovery.hw_full_reset ||
	    dev->recovery.restart || hweight16(sta->valid_links) != (sta->mlo ? 2 : 1))
		return ret;

	mutex_lock(&dev->mt76.mutex);
	if (sta->mlo && !mt7996_mld5_members(dev, vif, sta))
		goto out;
	id = msta->deflink_id;
	band = msta->deflink.wcid.phy_idx;
	if (band > 1 || (!band && (sta->mlo || !zte_mld2)) || msta->vif != mvif ||
	    id >= IEEE80211_MLD_MAX_NUM_LINKS ||
	    (!sta->mlo && sta->valid_links != BIT(id)) ||
	    !(vif->active_links & BIT(id)) || !(vif->valid_links & BIT(id)))
		goto out;

	ls = mt7996_sta_link_protected(dev, msta, id);
	vl = mt7996_vif_link(dev, vif, id);
	conf = link_conf_dereference_protected(vif, id);
	peer = link_sta_dereference_protected(sta, id);
	if (ls != &msta->deflink || !vl || !conf || !peer ||
	    !ls->woe_ptk_ready || ls->sta != msta ||
	    ls->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX ||
	    rcu_access_pointer(dev->mt76.wcid[ls->wcid.idx]) != &ls->wcid ||
	    !ls->wcid.link_valid || ls->wcid.link_id != id ||
	    !ls->wcid.sta || ls->wcid.sta_disabled || ls->wcid.offchannel ||
	    ls->wcid.hw_key_idx || ls->woe_vport ||
	    vl->mt76.offchannel || vl->mt76.band_idx != band ||
	    peer != &sta->deflink || peer->sta != sta || peer->link_id != id ||
	    (!sta->mlo && !ether_addr_equal(peer->addr, sta->addr)) ||
	    !peer->he_cap.has_he || conf->link_id != id || conf->csa_active ||
	    !conf->enable_beacon || !conf->bssid ||
	    !ether_addr_equal(conf->addr, conf->bssid) || !is_valid_ether_addr(conf->addr) ||
	    ether_addr_equal(conf->addr, vif->addr))
		goto out;

	phy = mt76_vif_link_phy(&vl->mt76);
	if (!phy || phy->band_idx != band || !vl->mt76.ctx->def.chan ||
	    vl->mt76.ctx->def.chan->band !=
		    (band ? NL80211_BAND_5GHZ : NL80211_BAND_2GHZ) ||
	    !conf->chanreq.oper.chan ||
	    conf->chanreq.oper.chan != vl->mt76.ctx->def.chan)
		goto out;
	wcid = ls->wcid.idx;
	bss_idx = vl->mt76.idx;
	ether_addr_copy(bssid, conf->addr);
	if (is_valid_ether_addr(mvif->woe_setup_bssid[band]) &&
	    (mvif->woe_setup_bss[band] != bss_idx ||
	     !ether_addr_equal(mvif->woe_setup_bssid[band], bssid)))
		goto out;
	ret = 0;
out:
	mutex_unlock(&dev->mt76.mutex);
	if (ret)
		return ret;

	if (ctx != READ_ONCE(dev->mt76.woe) || READ_ONCE(ctx->ser_in_progress) ||
	    !READ_ONCE(ctx->active))
		return -EAGAIN;

	if (sta->mlo)
		ret = zte_wifi_mld_add_ps(ndev, bssid, bss_idx, wcid, sta->addr,
					  zte_mld5_direct, band, true);
	else if (band)
		ret = zte_wifi_mld5_add(ndev, bssid, bss_idx, wcid, sta->addr,
					zte_mld5_direct);
	else
		ret = zte_wifi_mld_add(ndev, bssid, bss_idx, wcid, sta->addr,
					zte_mld5_direct, band);
	if (ret < 0)
		return ret;
	if (zte_mld5_direct) {
		mvif->woe_setup_bss[band] = bss_idx;
		ether_addr_copy(mvif->woe_setup_bssid[band], bssid);
	}
	dev_info_ratelimited(dev->mt76.dev,
			     "MLD band %u: link %u BSS %u vport %d WCID %u %s\n",
			     band, id, bss_idx, ret, wcid,
			     zte_mld5_direct ? "queued" : "eligible only");
	return zte_mld5_direct ? ret : -EAGAIN;
}

void mt7996_zte_mld5_unpin(struct ieee80211_vif *vif, const u8 *bssid,
			    u8 bss_idx)
{
	struct net_device *ndev;

	if (!zte_mld5_direct || (!zte_mld5_all && !zte_mld5_peer[0]))
		return;
	ndev = mt7996_woe_vif_ndev(vif);
	if (ndev)
		zte_wifi_mld5_remove(ndev, bssid, bss_idx);
}

void mt7996_zte_woe_vif_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       u8 bss_idx, u8 band_idx,
			       const u8 *bssid, bool valid)
{
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int vport;

	if (!dev || !ndev)
		return;
	vport = zte_wifi_vport_register(ndev, bss_idx, band_idx);
	if (dev->mt76.woe && vport >= 16)
		zte_wltbl_bssid_update((u8)vport, bssid ? bssid : vif->addr,
				       band_idx, valid);
}

void mt7996_zte_woe_vif_remove(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif, u8 band_idx)
{
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int vport;

	if (!dev || !ndev)
		return;
	if (dev->mt76.woe) {
		vport = zte_wifi_get_vport(ndev);
		if (vport >= 16)
			zte_wltbl_bssid_update((u8)vport, vif->addr, band_idx,
					       false);
	}
	zte_wifi_vport_unregister(ndev);
}

/* STA, key and link callbacks run outside the mt76 mutex.
 * The NPU validates MAC, WCID and the vport captured on authorization.
 * A down transition cannot fail, so retain a failed withdrawal for retry.
 */
int mt7996_zte_woe_sta_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       struct ieee80211_sta *sta, bool valid)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	u16 wcid = link->wcid.idx;
	int ret, vport = READ_ONCE(link->woe_vport);

	if (valid) {
		struct net_device *ndev = mt7996_woe_vif_ndev(vif);

		if (!ndev || link->wcid.sta_disabled || !link->wcid.sta)
			return -ENODEV;
		if (ieee80211_vif_is_mld(vif)) {
			vport = mt7996_mld5_vport(dev, vif, sta, ndev);
			if (vport < 16 || vport > 47)
				return vport < 0 ? vport : -EINVAL;
			/* Revoke a reservation raced by a radio reset. Preserve
			 * ownership on error so its WCID cannot be reassigned.
			 */
			if (!ctx || ctx != READ_ONCE(dev->mt76.woe) ||
			    !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress) ||
			    dev->recovery.restart || dev->recovery.hw_full_reset ||
			    !dev->recovery.hw_init_done) {
				WRITE_ONCE(link->woe_vport, vport);
				valid = false;
				goto withdraw;
			}
			goto accepted;
		}
		vport = zte_wifi_get_vport(ndev);
		if (vport < 16 || vport > 47)
			return vport < 0 ? vport : -EINVAL;
	} else if (!vport) {
		return 0;
	}

withdraw:
	if (!valid)
		mt7996_woe_ps_owner(ctx, link, sta->addr, vport, false);
	ret = zte_wltbl_sta_update(wcid, vport, sta->addr, valid);
	if (!valid && ret == -ESTALE) {
		WRITE_ONCE(link->woe_vport, 0);
		mt7996_woe_ps_binding(dev, link, false);
		return 0;
	}
	if (ret) {
		dev_warn_ratelimited(dev->mt76.dev,
				     "WLTBL WCID %u %s failed: %d\n", wcid,
				     valid ? "publish" : "withdraw", ret);
		/* A rekey or link change may not be followed by STA removal.
		 * Keep the WCID reserved and recover using the normal DMA stop
		 * sequence. Never tear down live rings from a key callback.
		 */
		if (!valid && (sta->mlo || ieee80211_vif_is_mld(vif)) &&
		    mt76_zte_woe_active(&dev->mt76) &&
		    dev->recovery.hw_init_done && !dev->recovery.hw_full_reset) {
			dev->recovery.restart = true;
			queue_work(dev->mt76.wq, &dev->reset_work);
		}
		return ret;
	}
accepted:
	WRITE_ONCE(link->woe_vport, valid ? vport : 0);
	mt7996_woe_ps_binding(dev, link, valid && ieee80211_vif_is_mld(vif));
	if (valid && ieee80211_vif_is_mld(vif))
		mt7996_woe_ps_owner(ctx, link, sta->addr, vport, true);
	if (ctx && wcid < MT7996_ZTE_WOE_WTBL_MAX) {
		WRITE_ONCE(ctx->sta_poll_next[wcid], 0UL);
		WRITE_ONCE(ctx->rx_rate_next[wcid], 0UL);
		WRITE_ONCE(ctx->ba_start_next[wcid], 0UL);
	}
	return 0;
}

void mt7996_zte_woe_ba_start(struct mt7996_dev *dev,
			     struct ieee80211_vif *vif,
			     u16 wcid, u8 tid, u16 buf_size, u16 ssn)
{
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int vport;

	if (!dev->mt76.woe || !ndev)
		return;
	vport = zte_wifi_get_vport(ndev);
	if (vport >= 16)
		zte_woe_ba_alloc_and_setup(wcid, (u8)vport, tid, buf_size,
					   ssn, 0xb1U);
}

void mt7996_zte_woe_ba_stop(struct mt7996_dev *dev,
			    struct ieee80211_vif *vif,
			    u16 wcid, u8 tid)
{
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int vport;

	if (!dev->mt76.woe || !ndev)
		return;
	vport = zte_wifi_get_vport(ndev);
	if (vport >= 16)
		zte_woe_ba_delete(wcid, (u8)vport, tid);
}

void mt7996_zte_woe_ba_bar(struct mt7996_dev *dev,
			   struct mt7996_sta *msta,
			   u16 wcid, u8 tid, u16 ssn)
{
	struct ieee80211_vif *vif;
	struct net_device *ndev;
	int vport;

	if (!dev->mt76.woe || !msta || !msta->vif)
		return;
	vif = container_of((void *)msta->vif, struct ieee80211_vif, drv_priv);
	ndev = mt7996_woe_vif_ndev(vif);
	if (!ndev)
		return;
	vport = zte_wifi_get_vport(ndev);
	if (vport >= 16)
		zte_woe_ba_bar_ssn_update(wcid, (u8)vport, tid, ssn);
}
