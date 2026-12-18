// SPDX-License-Identifier: GPL-2.0-only
/* A queue/API fixture, not an implementation of the hold policy.
 * The test runner extracts the driver's txq_hold.h and compiles it below.
 */
#ifdef NDEBUG
#error "Assertions required for the PS hold fixture"
#endif
#include <arpa/inet.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t u32;
typedef uint32_t codel_time_t;
#define MiB (1U << 20)
#define PAGES(bytes) ((unsigned long)(bytes) >> PAGE_SHIFT)
#define HZ 100UL
#define MS2TIME(ms) (((uint64_t)(ms) * UINT64_C(1000000)) >> 10)
#define READ_ONCE(x) (x)
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define min_t(t, a, b) min((t)(a), (t)(b))
#define container_of(p, t, f) ((t *)((char *)(p) - offsetof(t, f)))
#define to_txq_info(q) container_of(q, struct txq_info, txq)
#define IEEE80211_NUM_TIDS 16
#define ETH_P_PREAUTH 0x88c7
#define cpu_to_be16(v) htons((uint16_t)(v))
#define IEEE80211_TX_CTL_INJECTED (1U << 7)
#define IEEE80211_TX_CTL_NO_PS_BUFFER (1U << 8)
#define IEEE80211_TX_INTFL_DONT_ENCRYPT (1U << 9)
#define IEEE80211_TX_CTRL_PORT_CTRL_PROTO (1U << 3)
#define IEEE80211_TX_CTRL_PS_RESPONSE (1U << 5)

enum { NL80211_IFTYPE_AP = 1, NL80211_IFTYPE_AP_VLAN, NL80211_IFTYPE_STATION };
enum { NR_FREE_PAGES, NR_FREE_CMA_PAGES };
static unsigned long jiffies, ram_pages, free_pages, cma_pages;
static long available;
static codel_time_t clock_now;
static unsigned int checks, dropped, released, freed, handed, allocated;
static int *held;
static unsigned long totalram_pages(void)
{
	return ram_pages;
}
static unsigned long global_zone_page_state(int state)
{
	assert(held);
	if (state == NR_FREE_PAGES) {
		checks++;
		return free_pages;
	}
	assert(state == NR_FREE_CMA_PAGES);
	return cma_pages;
}
static long si_mem_available(void)
{
	return available;
}
static codel_time_t codel_get_time(void)
{
	return clock_now;
}
static bool codel_time_after_eq(codel_time_t a, codel_time_t b)
{
	return (int32_t)(a - b) >= 0;
}

struct ieee80211_vif {
	int type;
};
struct ieee80211_tx_info {
	u32 flags;
	struct {
		struct ieee80211_vif *vif;
		u32 flags;
		codel_time_t enqueue_time;
	} control;
};
struct sk_buff {
	struct sk_buff *next;
	struct ieee80211_tx_info info;
	u32 truesize, len;
	uint16_t protocol;
	enum { CALLER, QUEUED, FREED, HANDED } state;
};
struct sk_buff_head {
	struct sk_buff *head, *tail;
	u32 qlen;
};
struct ieee80211_txq {
	struct ieee80211_sta *sta;
	struct ieee80211_vif *vif;
	int tid;
};
struct txq_info {
	struct sk_buff_head hold;
	u32 hold_bytes, hold_used;
	struct ieee80211_txq txq;
};
struct ieee80211_sta {
	struct ieee80211_txq *txq[IEEE80211_NUM_TIDS + 1];
};
struct ieee80211_ps_hold {
	u32 used, cur, peak, peak_bytes, added, taken, purged, expired, full, pressure;
	unsigned long checked;
	bool low;
};
struct sta_info {
	struct ieee80211_ps_hold hold;
	bool ps_hold_active;
	struct ieee80211_sta sta;
};
struct ieee80211_hw {
	int sentinel;
};
struct timer_list {
	unsigned int calls;
	unsigned long deadline;
	bool pending;
};
struct ieee80211_local {
	struct {
		int lock;
	} fq;
	u32 hold_used;
	bool quiescing;
	struct timer_list sta_cleanup;
	struct ieee80211_hw hw;
};
static struct ieee80211_local radio;
static struct ieee80211_vif ap = {NL80211_IFTYPE_AP}, other = {NL80211_IFTYPE_AP};
static struct sta_info peers[3];
static struct txq_info a, ax, b, c;
static struct sk_buff pool[160];

static void spin_lock_bh(int *p)
{
	assert(!held && p == &radio.fq.lock && !*p);
	*p = 1;
	held = p;
}
static void spin_unlock_bh(int *p)
{
	assert(p == held && *p);
	*p = 0;
	held = NULL;
}
#define lockdep_assert_held(p) assert((p) == held && *(p))
static void timer_reduce(struct timer_list *timer, unsigned long when)
{
	assert(held && timer == &radio.sta_cleanup);
	if (!timer->pending || (long)(when - timer->deadline) < 0)
		timer->deadline = when;
	timer->pending = true;
	timer->calls++;
}
#define IEEE80211_SKB_CB(s) (&(s)->info)
#define skb_list_walk_safe(list, s, n)                                                   \
	for ((s) = (list); (s) && (((n) = (s)->next), 1); (s) = (n))
static void skb_mark_not_on_list(struct sk_buff *s)
{
	s->next = NULL;
}
static codel_time_t codel_skb_time_func(const struct sk_buff *s)
{
	return s->info.control.enqueue_time;
}
static void __skb_queue_head_init(struct sk_buff_head *h)
{
	*h = (struct sk_buff_head){0};
}
static u32 skb_queue_len(const struct sk_buff_head *h)
{
	return h->qlen;
}
static struct sk_buff *skb_peek(struct sk_buff_head *h)
{
	return h->head;
}
static void __skb_queue_tail(struct sk_buff_head *h, struct sk_buff *s)
{
	assert(held && s && !s->next && s->state == CALLER);
	if (h->tail)
		h->tail->next = s;
	else
		h->head = s;
	h->tail = s;
	h->qlen++;
	s->state = QUEUED;
}
static struct sk_buff *__skb_dequeue(struct sk_buff_head *h)
{
	struct sk_buff *s = h->head;

	if (!s) {
		assert(!h->qlen && !h->tail);
		return NULL;
	}
	assert(h->qlen && s->state == QUEUED);
	h->head = s->next;
	s->next = NULL;
	if (!--h->qlen)
		h->tail = NULL;
	s->state = CALLER;
	return s;
}
static void skb_queue_splice_init(struct sk_buff_head *src, struct sk_buff_head *dst)
{
	assert(held && src->qlen && src->tail && src != dst);
	src->tail->next = dst->head;
	if (!dst->tail)
		dst->tail = src->tail;
	dst->head = src->head;
	dst->qlen += src->qlen;
	__skb_queue_head_init(src);
}
static void ieee80211_free_txskb(struct ieee80211_hw *hw, struct sk_buff *s)
{
	assert(hw == &radio.hw && s && !s->next && s->state == CALLER);
	s->state = FREED;
	freed++;
	if (held)
		dropped++;
	else
		released++;
}
static void ieee80211_purge_tx_queue(struct ieee80211_hw *hw, struct sk_buff_head *h)
{
	struct sk_buff *s;
	assert(!held && hw == &radio.hw);
	while ((s = __skb_dequeue(h)) != NULL)
		ieee80211_free_txskb(hw, s);
}

/* The only implementation under test. */
#include "txq_hold.h"

static void attach(struct txq_info *txqi, unsigned int peer, int tid)
{
	txqi->txq = (struct ieee80211_txq){&peers[peer].sta, &ap, tid};
	peers[peer].sta.txq[tid] = &txqi->txq;
}
static struct sk_buff *packet(u32 len, u32 size)
{
	struct sk_buff *s;
	assert(allocated < sizeof(pool) / sizeof(pool[0]));
	s = &pool[allocated++];
	s->len = len;
	s->truesize = size;
	s->info.control.vif = &ap;
	s->info.control.enqueue_time = clock_now;
	return s;
}
static bool submit(struct txq_info *txqi, struct sk_buff *s)
{
	bool took;
	spin_lock_bh(&radio.fq.lock);
	took = ps_hold_enqueue(&radio, txqi, s);
	spin_unlock_bh(&radio.fq.lock);
	return took;
}
static void take(struct txq_info *txqi, struct sk_buff *expected)
{
	struct sk_buff *s;
	spin_lock_bh(&radio.fq.lock);
	s = ps_hold_take(&radio, txqi, false);
	spin_unlock_bh(&radio.fq.lock);
	assert(s == expected);
	if (s) {
		assert(s->state == CALLER && !s->next);
		s->state = HANDED;
		handed++;
	}
}
static void bypass(struct txq_info *q, struct sk_buff *s)
{
	struct sk_buff *next = s->next;
	struct sk_buff_head before = q->hold;
	u32 used = radio.hold_used, drops = dropped, scans = checks;

	assert(!submit(q, s));
	assert(s->state == CALLER && s->next == next);
	assert(q->hold.qlen == before.qlen && q->hold.head == before.head &&
	       q->hold.tail == before.tail);
	assert(radio.hold_used == used && dropped == drops && checks == scans);
}

static void normal(void)
{
	struct sk_buff *x = packet(500, 1024), *y = packet(601, 2048);
	struct sk_buff *z = packet(700, 4096), *w = packet(50, 256);
	struct ieee80211_ps_hold *p = &peers[0].hold;

	assert(submit(&a, x));
	assert(submit(&b, w));
	assert(submit(&a, y));
	assert(submit(&ax, z));
	assert(radio.hold_used == 7424 && radio.sta_cleanup.calls == 2);
	assert(a.hold.qlen == 2 && a.hold_bytes == 1101 && a.hold_used == 3072);
	assert(ax.hold.qlen == 1 && ax.hold_bytes == 700 && ax.hold_used == 4096);
	assert(p->cur == 3 && p->added == 3 && p->used == 7168);
	assert(p->peak == 3 && p->peak_bytes == 7168 && peers[1].hold.cur == 1);
	peers[0].ps_hold_active = false;
	take(&a, x);
	take(&ax, z);
	take(&ax, NULL);
	assert(b.hold.head == w && b.hold.qlen == 1 && peers[1].hold.used == 256);
	take(&a, y);
	assert(p->taken == 3 && !p->cur && !p->used && !p->expired && !p->purged);
	assert(p->peak == 3 && p->peak_bytes == 7168 && radio.hold_used == 256);
	take(&b, w);
}

static void rearm(void)
{
	struct sk_buff *x = packet(100, 512), *y = packet(100, 512),
		       *z = packet(100, 512);
	struct sk_buff *w = packet(100, 512);
	struct timer_list *timer = &radio.sta_cleanup;
	unsigned int budget = 1;
	jiffies = 100;
	assert(submit(&b, x) && timer->calls == 1 && timer->pending);
	/* Timer has already scanned empty A, but B's last frame is still queued. */
	jiffies = timer->deadline;
	timer->pending = false;
	assert(!ieee80211_sta_hold_cleanup(&radio, &peers[0], &budget));
	assert(submit(&a, y) && timer->pending && timer->calls == 2);
	assert(timer->deadline == 700 && peers[1].hold.cur == 1);
	assert(submit(&ax, z) && timer->calls == 2);
	take(&a, y);
	take(&ax, z);
	jiffies++;
	assert(submit(&ax, w) && timer->calls == 3 && timer->deadline == 700);
	take(&b, x);
	take(&ax, w);
}

/* Exercise the same exceptions while asleep and while draining after wake. */
static void exempt_frames(struct sk_buff *s)
{
	s->info.flags = IEEE80211_TX_CTL_INJECTED;
	bypass(&a, s);
	s->info.flags = IEEE80211_TX_CTL_NO_PS_BUFFER;
	bypass(&a, s);
	s->info.flags = IEEE80211_TX_INTFL_DONT_ENCRYPT;
	bypass(&a, s);
	s->info.flags = 0;
	s->protocol = htons(ETH_P_PREAUTH);
	bypass(&a, s);
	s->protocol = htons(0x0800);
	s->info.control.flags = IEEE80211_TX_CTRL_PORT_CTRL_PROTO;
	bypass(&a, s);
	s->info.control.flags = IEEE80211_TX_CTRL_PS_RESPONSE;
	bypass(&a, s);
	s->info.control.flags = 0;
}

static void controls(void)
{
	struct sk_buff *s = packet(500, 1024), *t = packet(600, 1200);
	s->next = t;
	peers[0].ps_hold_active = false;
	bypass(&a, s);
	/* Peer B is asleep but A is not. Same VIF must not imply same STA. */
	assert(ps_hold_enabled(&b) && !ps_hold_enabled(&a));
	peers[0].ps_hold_active = true;
	a.txq.sta = NULL;
	bypass(&a, s);
	a.txq.sta = &peers[0].sta;
	a.txq.tid = IEEE80211_NUM_TIDS;
	bypass(&a, s);
	a.txq.tid = 0;
	ap.type = NL80211_IFTYPE_STATION;
	bypass(&a, s);
	ap.type = NL80211_IFTYPE_AP_VLAN;
	bypass(&a, s);
	ap.type = NL80211_IFTYPE_AP;
	s->info.control.vif = &other;
	bypass(&a, s);
	s->info.control.vif = NULL;
	bypass(&a, s);
	s->info.control.vif = &ap;
	exempt_frames(s);
	assert(!radio.hold_used && !dropped && !checks && !radio.sta_cleanup.calls &&
	       t->state == CALLER);
	assert(submit(&a, s));
	take(&a, s);
	take(&a, t);
}

static void draining(void)
{
	struct sk_buff *x = packet(100, 512), *y = packet(200, 1024);
	struct sk_buff *z = packet(300, 2048), *w = packet(100, 512);
	struct ieee80211_ps_hold *p = &peers[0].hold;

	assert(submit(&a, x));
	peers[0].ps_hold_active = false;
	assert(!ps_hold_enabled(&a));
	y->next = z;
	bypass(&ax, y); /* Same STA, different empty TID. */
	a.txq.sta = NULL;
	bypass(&a, y);
	a.txq.sta = &peers[0].sta;
	exempt_frames(y);
	assert(p->cur == 1 && a.hold.head == x && !x->next);
	assert(submit(&a, y) && a.hold.qlen == 3 && p->used == 3584);
	take(&a, x);
	take(&a, y);
	assert(submit(&a, w) && a.hold.qlen == 2);
	take(&a, z);
	take(&a, w);
	assert(!p->cur && p->added == 4 && p->taken == 4);
	w = packet(100, 512);
	bypass(&a, w);
	peers[0].ps_hold_active = true;
	assert(submit(&a, w) && radio.sta_cleanup.calls == 2);
	take(&a, w);
}

static void limits(bool small)
{
	/* Deliberately tiny payload and very large skb accounting. */
	u32 station = (small ? 60U : 90U) * MiB;
	u32 reserve = (small ? 4U : 6U) * MiB;
	struct sk_buff *x = packet(100, station - 1024), *y = packet(120, 1024);
	struct sk_buff *z = packet(1, 1), *r = packet(256, reserve);
	struct sk_buff *t = packet(40, 8192), *u = packet(1, 1);
	struct sk_buff *zero = packet(1, 0), *huge = packet(10, UINT32_MAX);
	struct sk_buff *too_big = packet(64, station + 1);
	struct ieee80211_ps_hold *p = &peers[0].hold;
	if (small)
		ram_pages = PAGES(256U * MiB) + 3;
	zero->next = huge;
	huge->next = too_big;
	assert(submit(&a, zero));
	assert(p->full == 3 && dropped == 3 && !p->used && !radio.sta_cleanup.calls);
	assert(submit(&a, x) && submit(&ax, y) && submit(&ax, z));
	assert(z->state == FREED && p->used == station && p->full == 4);
	assert(a.hold_bytes == 100 && ax.hold_bytes == 120);
	assert(submit(&b, r) && radio.hold_used == station + reserve);
	assert(submit(&b, u) && peers[1].hold.full == 1 && u->state == FREED);
	free_pages = 0;
	assert(submit(&c, t) && peers[2].hold.full == 1 && t->state == FREED);
	assert(!peers[2].hold.pressure && !peers[2].hold.added);
	take(&a, x);
	assert(p->peak_bytes == station && radio.hold_used == reserve + 1024);
	assert(peers[1].hold.used == reserve);
	take(&b, r);
	take(&ax, y);
	assert(!p->used && dropped == 6);
}

static void pressure(void)
{
	struct sk_buff *large = packet(700, 8193), *wake = packet(600, 8192);
	struct sk_buff *same = packet(600, 1280), *again = packet(600, 1280);
	struct sk_buff *other_sta = packet(200, 512), *ok = packet(500, 1024);
	struct ieee80211_ps_hold *p = &peers[0].hold;

	free_pages = PAGES(24U * MiB);
	assert(submit(&a, large) && large->state == FREED);
	assert(!radio.sta_cleanup.calls && !radio.hold_used && p->pressure == 1);
	assert(submit(&a, wake) && wake->state == QUEUED);
	assert(submit(&ax, same) && same->state == FREED);
	assert(submit(&a, again) && again->state == FREED);
	assert(p->pressure == 3 && p->added == 1 && p->cur == 1);
	assert(checks == 1 && p->low && p->checked == jiffies);
	assert(submit(&b, other_sta) && peers[1].hold.cur == 1);
	free_pages++;
	available = PAGES(80U * MiB);
	jiffies++;
	assert(submit(&a, packet(100, 256)) && p->pressure == 4);
	assert(checks == 2 && p->low && p->checked == jiffies);
	available++;
	jiffies++;
	assert(submit(&ax, ok) && ok->state == QUEUED);
	assert(checks == 3 && !p->low && p->checked == jiffies);
	assert(radio.hold_used == 8192 + 512 + 1024);
	take(&a, wake);
	take(&ax, ok);
	take(&b, other_sta);

	free_pages = PAGES(25U * MiB);
	cma_pages = PAGES(1U * MiB);
	large = packet(128, 8193);
	assert(submit(&a, large));
#ifdef CONFIG_CMA
	assert(large->state == FREED && p->pressure == 5);
	cma_pages = free_pages + 1;
	jiffies++;
	assert(submit(&a, packet(128, 8193)) && p->pressure == 6);
	assert(checks == 5);
#else
	assert(large->state == QUEUED && p->pressure == 4);
	take(&a, large);
#endif
}

static void pressure_cache(void)
{
	struct sk_buff *x = packet(300, 90U * MiB - 1024);
	struct sk_buff *y = packet(100, 6U * MiB + 512), *z = packet(100, 512);
	struct ieee80211_ps_hold *p = &peers[0].hold;

	jiffies = ULONG_MAX;
	assert(submit(&a, x) && checks == 1 && !p->low);
	/* Only refusals are cached. A previous success must not mask pressure. */
	available = 0;
	assert(submit(&ax, packet(100, 512)) && p->pressure == 1 && p->low);
	assert(checks == 2 && p->checked == ULONG_MAX);
	available = PAGES(180U * MiB);
	/* Same tick, same STA, new TID: no new VM walk. Peer cap wins first. */
	assert(submit(&a, packet(100, 512)) && p->pressure == 2);
	assert(submit(&ax, packet(100, 1025)) && p->full == 1 && checks == 2);
	/* B can still admit and fill the radio to within 512 bytes of its cap. */
	assert(submit(&b, y) && checks == 3 && peers[1].hold.cur == 1);
	assert(radio.hold_used == 96U * MiB - 512);
	assert(submit(&a, packet(100, 513)) && p->full == 2 && p->pressure == 2);
	assert(submit(&a, packet(100, 512)) && p->pressure == 3 && checks == 3);
	jiffies++; /* Wrap, and re-check on the very next tick. */
	assert(submit(&ax, z) && !p->low && !p->checked && checks == 4);
	assert(radio.hold_used == 96U * MiB && p->cur == 2);
	assert(submit(&ax, packet(1, 1)) && p->full == 3 && checks == 4);
	assert(p->pressure == 3 && dropped == 6);
	take(&a, x);
	take(&ax, z);
	take(&b, y);
}

static void sampling(void)
{
	unsigned int i, before;
	struct ieee80211_ps_hold *p = &peers[0].hold;
	struct sk_buff *x, *y, *z, *last;
	for (i = 0; i < 64; i++)
		assert(submit(&a, packet(200, 512)));
	before = checks;
	assert(p->added == 64 && p->cur == 64 && before == 1);
	available = PAGES(80U * MiB);
	x = packet(100, 512);
	y = packet(100, 512);
	z = packet(100, 512);
	x->next = y;
	y->next = z;
	assert(submit(&a, x));
	assert(p->pressure == 3 && p->added == 64 && p->cur == 64 &&
	       checks == before + 1);
	assert(dropped == 3 && x->state == FREED && y->state == FREED &&
	       z->state == FREED);
	available++;
	jiffies++;
	last = packet(100, 512);
	assert(submit(&a, last) && p->added == 65 && p->cur == 65);
	assert(checks == before + 2 && !p->low);
	for (i = 0; i < 64; i++)
		take(&a, &pool[i]);
	take(&a, last);
}

static void disconnect(void)
{
	struct sk_buff_head purge;
	struct sk_buff *x = packet(100, 512), *bad = packet(100, UINT32_MAX);
	struct sk_buff *y = packet(300, 1024), *z = packet(400, 2048),
		       *w = packet(64, 256);
	struct ieee80211_ps_hold *p = &peers[0].hold;
	x->next = bad;
	bad->next = y;
	assert(submit(&a, x) && submit(&ax, z) && submit(&b, w));
	assert(dropped == 1 && bad->state == FREED);
	assert(a.hold.head == x && x->next == y && !y->next);
	assert(p->cur == 3 && p->used == 3584 && radio.hold_used == 3840);
	peers[0].ps_hold_active = false;
	__skb_queue_head_init(&purge);
	spin_lock_bh(&radio.fq.lock);
	ps_hold_detach(&radio, &a, &purge);
	ps_hold_detach(&radio, &a, &purge);
	assert(!a.hold.qlen && !a.hold_used && !a.hold_bytes);
	assert(p->cur == 1 && p->purged == 2 && p->used == 2048);
	ps_hold_detach(&radio, &ax, &purge);
	assert(purge.qlen == 3 && !released && p->purged == 3 && !p->cur && !p->used);
	assert(!ax.hold_bytes && !ax.hold_used && radio.hold_used == 256);
	spin_unlock_bh(&radio.fq.lock);
	a.txq.sta = NULL;
	ax.txq.sta = NULL;
	ieee80211_purge_tx_queue(&radio.hw, &purge);
	assert(released == 3 && p->added == 3 && !p->taken && !p->expired);
	assert(b.hold.head == w && b.hold.qlen == 1);
	take(&b, w);
}

static void expiry(void)
{
	unsigned int budget = 0;
	struct sk_buff *x, *y, *z, *fresh, *w, *last;
	codel_time_t origin = UINT32_MAX - 100;
	jiffies = ULONG_MAX - 25;
	clock_now = origin;
	x = packet(101, 512);
	y = packet(102, 512);
	z = packet(103, 512);
	w = packet(104, 512);
	x->next = y;
	assert(submit(&a, x) && submit(&ax, z) && submit(&b, w));
	assert(radio.sta_cleanup.calls == 2 && radio.sta_cleanup.deadline == 274);
	clock_now += 50;
	fresh = packet(105, 512);
	assert(submit(&a, fresh));
	clock_now = origin + (u32)MS2TIME(3000) - 1;
	budget = 9;
	assert(ieee80211_sta_hold_cleanup(&radio, &peers[0], &budget));
	assert(!released && budget == 9);
	clock_now++;
	budget = 0;
	assert(ieee80211_sta_hold_cleanup(&radio, &peers[0], &budget));
	assert(!released && radio.hold_used == 2560);
	budget = 1;
	assert(ieee80211_sta_hold_cleanup(&radio, &peers[0], &budget));
	assert(x->state == FREED && !budget && released == 1);
	assert(ieee80211_sta_hold_cleanup(&radio, &peers[1], &budget));
	assert(w->state == QUEUED && radio.hold_used == 2048);
	budget = 3;
	assert(ieee80211_sta_hold_cleanup(&radio, &peers[0], &budget));
	assert(y->state == FREED && z->state == FREED && fresh->state == QUEUED);
	assert(budget == 1 && radio.hold_used == 1024 && peers[0].hold.expired == 3);
	assert(!ieee80211_sta_hold_cleanup(&radio, &peers[1], &budget));
	assert(!budget && released == 4 && peers[1].hold.expired == 1);
	assert(!peers[0].hold.taken && !peers[0].hold.purged);
	clock_now += 50;
	budget = 8;
	assert(!ieee80211_sta_hold_cleanup(&radio, &peers[0], &budget));
	assert(!ieee80211_sta_hold_cleanup(&radio, &peers[0], &budget));
	assert(released == 5 && budget == 7 && !radio.hold_used);
	assert(!a.hold_bytes && !a.hold_used && !ax.hold_bytes && !ax.hold_used);
	radio.quiescing = true;
	last = packet(100, 512);
	assert(submit(&a, last));
	assert(radio.sta_cleanup.calls == 2);
	take(&a, last);
}

int main(int argc, char **argv)
{
	assert(argc == 2);
	ram_pages = PAGES(512U * MiB);
	free_pages = PAGES(200U * MiB);
	available = PAGES(180U * MiB);
	attach(&a, 0, 0);
	attach(&ax, 0, 15);
	attach(&b, 1, 0);
	attach(&c, 2, 7);
	for (int i = 0; i < 3; i++)
		peers[i].ps_hold_active = true;
	if (!strcmp(argv[1], "normal"))
		normal();
	else if (!strcmp(argv[1], "controls"))
		controls();
	else if (!strcmp(argv[1], "draining"))
		draining();
	else if (!strcmp(argv[1], "rearm"))
		rearm();
	else if (!strcmp(argv[1], "limits"))
		limits(false);
	else if (!strcmp(argv[1], "small"))
		limits(true);
	else if (!strcmp(argv[1], "pressure"))
		pressure();
	else if (!strcmp(argv[1], "cache"))
		pressure_cache();
	else if (!strcmp(argv[1], "sampling"))
		sampling();
	else if (!strcmp(argv[1], "disconnect"))
		disconnect();
	else if (!strcmp(argv[1], "expiry"))
		expiry();
	else
		return 2;
	assert(!held && !radio.fq.lock && !radio.hold_used);
	assert(allocated == handed + freed && freed == dropped + released);
	for (int i = 0; i < 3; i++) {
		struct ieee80211_ps_hold *p = &peers[i].hold;
		assert(!p->cur && !p->used);
		assert(p->added == p->taken + p->expired + p->purged);
	}
	for (unsigned int i = 0; i < allocated; i++)
		assert(pool[i].state == HANDED || pool[i].state == FREED);
	printf("PASS %s (%u skb, %u delivered to caller, %u freed)\n", argv[1], allocated,
	       handed, freed);
	return 0;
}
