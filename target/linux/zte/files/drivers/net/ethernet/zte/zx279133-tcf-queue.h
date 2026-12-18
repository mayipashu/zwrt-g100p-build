// SPDX-License-Identifier: GPL-2.0-only
/* G100S: TCF is a station queue allocator, not the PS state machine.
 * All calls including BA updates run under datapath_lock. Never use an
 * AP interface number or WCID as a queue number. A slot owns eight TIDs.
 */
#ifndef ZX279133_TCF_QUEUE_H
#define ZX279133_TCF_QUEUE_H

struct zx133_tcf_owner {
	u16 wcid;
	u8 mac[ETH_ALEN];
	u8 port;
	u8 band;
	u8 bss;
	bool mld5;
	u8 qid;  /* zero = not assigned; 24/64 are for multicast */
};

struct zx133_tcf_book {
	struct zx133_tcf_owner owner[ZX279133_WIFI_MAX_STA_SLOTS];
	bool busy[192];
	u8 retired_port[192]; /* wait for old FAST and Host owners */
	bool enabled;
	bool initializing;
	bool reap_pending;
	u8 reap_retries;
	int status;
	u32 binds, retired, waits, errors, exhausted, tid_checked;
};

static inline u8 zx133_tcf_default(u8 band)
{
	return band ? 64 : 24;
}

static inline bool
zx133_tcf_matches(const struct zx133_tcf_owner *o,
		  const struct zx279133_wifi_sta_entry *s)
{
	return o->qid && o->band == s->band_idx && o->wcid == s->wcid &&
	       o->port == s->vport && o->bss == s->bss_idx &&
	       o->mld5 == s->mld5 &&
	       ether_addr_equal(o->mac, s->mac);
}

/* First free over the OEM RR interval.  No ad hoc division by link ID.
 * Reserve queues 24 and 64 for MC/BC. Keep excess clients on the host.
 */
static inline int
zx133_tcf_pin(struct zx133_tcf_book *b, const struct zx279133_wifi_sta_entry *s)
{
	struct zx133_tcf_owner *o;
	unsigned int first, last, q;

	if (!b->enabled || s->band_idx > 1 || !s->valid ||
	    s->sta_slot >= ZX279133_WIFI_MAX_STA_SLOTS)
		return -EINVAL;
	o = &b->owner[s->sta_slot];
	if (o->qid)
		return zx133_tcf_matches(o, s) ? 0 : -ESTALE;
	first = zx133_tcf_default(s->band_idx);
	last = s->band_idx ? 191 : 63;
	for (q = first + 1; q <= last; q++)
		if (!b->busy[q])
			break;
	if (q > last) {
		b->exhausted++;
		return -ENOSPC;
	}
	b->busy[q] = true;
	o->bss = s->bss_idx;
	o->mld5 = s->mld5;
	o->wcid = s->wcid;
	o->port = s->vport;
	o->band = s->band_idx;
	ether_addr_copy(o->mac, s->mac);
	o->qid = q;
	b->binds++;
	return 0;
}

static inline int zx133_tcf_route(const struct zx133_tcf_book *b, u16 tid,
				  u8 band, u32 *qid)
{
	unsigned int slot = tid / 8U;
	const struct zx133_tcf_owner *o;
	u32 base, last;

	if (!b->enabled || band > 1 || tid >= 1200)
		return -EINVAL;
	base = zx133_tcf_default(band);
	if (slot == ZX279133_WIFI_MC_TID_SLOT(band)) {
		*qid = base;
		return 0;
	}
	if (slot >= ZX279133_WIFI_MAX_STA_SLOTS)
		return -EINVAL;

	last = band ? 191 : 63;
	o = &b->owner[slot];
	if (o->band != band || o->qid <= base || o->qid > last ||
	    !b->busy[o->qid] || b->retired_port[o->qid])
		return -ESTALE;
	*qid = o->qid;
	return 0;
}

/* Called only after deleting the old lookup(s) and reading back zero
 * TIDs. Count zero is just the TCF drain condition, not a TX status.
 */
static inline int
zx133_tcf_unpin(struct zx133_tcf_book *b, const struct zx279133_wifi_sta_entry *s,
		 bool empty)
{
	struct zx133_tcf_owner *o;
	u32 q;
	int ret;

	if (!b->enabled || s->sta_slot >= ZX279133_WIFI_MAX_STA_SLOTS)
		return -EINVAL;
	o = &b->owner[s->sta_slot];
	if (!o->qid)
		return 0;
	if (!zx133_tcf_matches(o, s))
		return -ESTALE;
	ret = zx133_tcf_route(b, s->sta_slot * 8U, s->band_idx, &q);
	if (ret)
		return ret;
	if (!empty) {
		b->waits++;
		return -EAGAIN;
	}
	if (o->mld5) {
		if (s->vport < ZX279133_WIFI_VPORT_BASE ||
		    s->vport > ZX279133_WIFI_DYN_VPORT_MAX)
			return -EINVAL;
		b->reap_retries = 0;
		b->retired_port[q] = s->vport;
	} else {
		b->busy[q] = false;
	}
	*o = (struct zx133_tcf_owner){};
	b->retired++;
	return 0;
}

/* The caller must also verify that the old vport is in its draining
 * state and all topology users have been invalidated. */
static inline int zx133_tcf_reap(struct zx133_tcf_book *b, unsigned int q,
				 u8 port, bool empty)
{
	if (!b->enabled || !port || q >= 192 || !b->busy[q] ||
	    b->retired_port[q] != port)
		return -ESTALE;
	if (!empty)
		return -EAGAIN;
	b->retired_port[q] = 0;
	b->busy[q] = false;
	return 0;
}
#endif
