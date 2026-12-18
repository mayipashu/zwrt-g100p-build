# SPDX-License-Identifier: GPL-2.0-only
"""Exercise PS_SYNC decoding, power-save admission and TX scheduling.

The tests compile the driver functions after applying the G100 patch stack.
The fake RX descriptors, host queues and completion counters have no radio I/O.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

if __package__:
    from .test_reassoc import MT76, PATCHES, apply_patch, sources
else:
    from test_reassoc import MT76, PATCHES, apply_patch, sources


def function(code, name):
    match = re.search(r'^(?:static )?(?:inline )?(?:int|void|bool|u8|struct mt76_wcid \*)\s+' + name +
                      r'\(.*?^\}', code, re.S | re.M)
    if not match:
        raise AssertionError('Missing function ' + name)
    return match[0] + '\n'


def aql():
    patch, = (MT76.parent / 'mac80211/patches/subsys').glob('381-*.patch')
    body = patch.read_text().split('+++ b/net/mac80211/tx.c', 1)[1]
    code = '\n'.join(row[1:] for row in body.splitlines()
                     if row.startswith('+'))
    assert 'EXPORT_SYMBOL_GPL(ieee80211_txq_aql_pending);' in code
    return function(code, 'ieee80211_txq_aql_pending')


def compile_run(work, prog):
    binary = work / 'test'
    subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Werror',
                    '-Wno-unused-function', '-Wno-unused-parameter',
                    '-x', 'c', '-', '-o', binary],
                   input=prog, text=True, check=True)
    subprocess.run([binary], timeout=6, check=True)


def prepare(work):
    sources(work)
    if os.environ.get('MT76_ARCHIVE', '-') == '-':
        src = Path(os.environ['MT76_AFTER_212'])
        for name in ('mt76.h', 'mt76_connac_mcu.h', 'mt76_connac3_mac.h',
                     'tx.c', 'mac80211.c', 'mt7996/mcu.c',
                     'mt7996/mcu.h', 'mt7996/mac.c', 'mt7996/mmio.c',
                     'mt7996/debugfs.c'):
            (work / name).write_bytes((src / name).read_bytes())
    for n in (*range(215, 221), 222, 223, 224, 225, 226, 227, 228, 230, 231, 232, 233, 234, 235):
        apply_patch(next(PATCHES.glob(f'{n}-*.patch')), work)


PRE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint16_t __le16;
typedef uint32_t __le32;
#define __packed __attribute__((packed))
#define BIT(n) (1ul << (n))
#define GENMASK(h,l) ((BIT((h)+1)-1)&~(BIT(l)-1))
#define FIELD_GET(m,v) ((v)&(m))
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define le16_to_cpu(a) (a)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define unlikely(x) (x)
#define atomic_read(p) (*(p))
#define atomic_inc(p) (++*(p))
#define MT_WCID_FLAG_PS 3
#define MT_WCID_FLAG_PS_DRAIN_THROTTLED 6
#define MT_WCID_FLAG_MLO_AWAKE 7
#define MT_BAND0 0
#define MT_BAND1 1
#define MT76_N_WCIDS 32
#define IEEE80211_MLD_MAX_NUM_LINKS 4
#define IEEE80211_LINK_UNSPECIFIED 15
#define MT_TX_CB_HOST_INFLIGHT BIT(3)
#define MT76_PS_DRAIN_HYST 32
#define MT_PACKET_ID_NO_ACK 0
#define MT_PACKET_ID_NO_SKB 1
#define MT_PACKET_ID_WED 2
#define MT_PACKET_ID_FIRST 3
#define MT_PACKET_ID_MASK 0x7f
#define IEEE80211_TX_CTL_NO_ACK BIT(1)
#define IEEE80211_TX_CTL_REQ_TX_STATUS BIT(2)
#define IEEE80211_TX_CTL_RATE_CTRL_PROBE BIT(3)
#define IEEE80211_TX_CTL_HW_80211_ENCAP BIT(4)
#define GFP_ATOMIC 0
#define smp_mb() do{}while(0)
#define smp_mb__after_atomic() do{}while(0)
#define MT_DRV_HW_PS_BUFFERING BIT(7)
#define IS_ENABLED(x) (x)
#define CONFIG_MT7996_ZTE_WOE 1
#define MT_QFLAG_ZTE_WOE_TX BIT(10)
#define MT_WCID_TX_INFO_SET 1
#define MT_MAX_NON_AQL_PKT 16
#define MT76_RESET 1
#define IEEE80211_NUM_ACS 4
#define IEEE80211_NUM_TIDS 16
#define NL80211_EXT_FEATURE_AQL 1
static int aql_disable;
#define wiphy_ext_feature_isset(w,n) (*(w))
#define static_branch_unlikely(x) (*(x))
struct ieee80211_hw {int *wiphy;};
struct ieee80211_txq;
struct ieee80211_vif {u16 active_links;};
struct ieee80211_sta {void *drv_priv; bool mlo; u16 valid_links; struct ieee80211_txq *txq[4]; u8 addr[6];};
struct sta_info {struct ieee80211_sta sta; struct {int aql_tx_pending;} airtime[4];};
struct mt76_txq {struct ieee80211_txq *txq; int wcid,send_bar,aggr,agg_ssn;};
struct ieee80211_txq {
    struct ieee80211_sta *sta; struct ieee80211_vif *vif;
    int ac,tid,pending,scheduled;
    struct mt76_txq *drv_priv;
};
struct mt76_wcid {
    struct mt76_wcid *def_wcid;
    bool sta, offchannel, sta_disabled, link_valid;
    struct ieee80211_sta *peer;
    unsigned long flags;
    int idx,phy_idx,non_aql_packets,host_inflight,tx_info;
    u8 link_id;
    u16 ps_inflight_limit;
    int pktid, list, poll_list;
};
enum mt7996_ps_source { MT7996_PS_RX, MT7996_PS_MCU, MT7996_PS_BITMAP, MT7996_PS_EXPIRE };
unsigned long jiffies;
#define time_before(a,b) ((long)((a)-(b))<0)
#define msecs_to_jiffies(ms) (ms)
struct timer_list {unsigned long expires; bool pending;};
#define timer_container_of(v,t,m) container_of(t,struct mt7996_dev,m)
static void timer_reduce(struct timer_list *timer, unsigned long expires)
{
    if (!timer->pending || time_before(expires, timer->expires))
        timer->expires=expires;
    timer->pending=true;
}
struct mt7996_sta_link {
    struct mt76_wcid wcid;
    struct {u8 flowid_mask;} twt;
    int woe_ps_lock, woe_ps_sleep, woe_ps_wake;
    unsigned long woe_sync_at, rx_pm_at;
    bool woe_sync_valid, woe_rx_deferred, woe_retry;
    int rx_pm_changes;
    int woe_ps_tag[3][2], woe_ps_not_mlo, woe_ps_twt;
    u8 rx_pm,woe_vport;
    bool woe_pm_fallback, woe_rx_ps;
};
struct mt7996_sta {
    struct mt7996_sta_link deflink;
    struct mt7996_sta_link *link[4];
    u8 deflink_id, seclink_id, woe_setup_id;
    u16 woe_setup_wcid;
    int mlo_ps_lock;
};
static inline struct mt7996_sta_link *mt7996_sta_link(struct mt7996_sta *s, u8 id)
{ return id < IEEE80211_MLD_MAX_NUM_LINKS ? s->link[id] : NULL; }
struct mt76_queue {int lock,queued,ndesc,stopped,kicks,flags;struct {int wcid;}entry[1];};
struct sk_buff;
struct mt76_dev;
struct mt76_phy {
    struct mt76_dev *dev; struct ieee80211_hw *hw;
    unsigned long state; bool offchannel;
    struct mt76_queue *q_tx[4];
};
struct mt76_driver_ops {int drv_flags;};
struct mt76_queue_ops {
    int (*tx_queue_skb)(struct mt76_phy *,struct mt76_queue *,int,struct sk_buff *,
                        struct mt76_wcid *,struct ieee80211_sta *);
    void (*kick)(struct mt76_dev *, struct mt76_queue *);
    void (*tx_cleanup)(struct mt76_dev *, struct mt76_queue *, bool);
};
struct mt76_dev {
    struct mt76_wcid *wcid[32];
    struct mt76_driver_ops *drv;
    struct mt76_phy *phy[2];
    struct mt76_queue_ops *queue_ops;
    struct ieee80211_hw *hw;
    struct {int wed;} mmio;
    int tx_worker,mutex,status_lock,sta_poll_lock,wcid_list;
};
struct mt7996_dev {
    struct mt76_dev mt76;
    int woe_ps_uni[3], woe_ps_ext5, woe_ps_bad;
    struct timer_list woe_ps_timer;
};
struct mt76_tx_cb {unsigned long jiffies; u16 wcid; u8 pktid; u8 flags;};
struct ieee80211_hdr {u16 frame_control;};
struct ieee80211_tx_info {int tx_time_est; u32 flags; struct {int rates;} control; struct mt76_tx_cb cb;};
struct sk_buff {unsigned int len; u8 *data; int err; struct ieee80211_tx_info tx;};
#define mt76_tx_skb_cb(s) (&(s)->tx.cb)
#define mtk_wed_device_active(w) 0
#define ieee80211_is_data(fc) ((void)(fc), 1)
#define idr_alloc(p,s,lo,hi,g) 3
#define list_empty(p) 0
#define list_del_init(p) (*(p)=0)
#define list_add_tail(a,b) do{}while(0)
enum mt76_txq_id {AC0,AC1,AC2,AC3};
enum {MT_TXQ_FREE_THR=4};
static int in_rcu, events, awake, enter, enqueued, returned, trigger_ps;
static int kick_at[32], in_bh, rounds, ended, fail_at;
static bool automatic, replenish;
static bool last_mcu;
static struct mt7996_dev chip;
static struct mt76_dev *dev=&chip.mt76;
static struct mt7996_sta_link links[3];
static struct mt7996_sta mstas[3];
static struct sta_info stas[3];
static struct ieee80211_txq txq[3];
static struct mt76_txq mtxq[3];
static struct mt76_phy phy[2];
static struct ieee80211_hw hw;
static struct mt76_queue dma;
static struct mt76_driver_ops driver;
static struct mt76_queue_ops ops;
static struct ieee80211_txq *ready[6];
static int next, has_aql;
static bool test_bit(int n,unsigned long *p){return !!(*p&BIT(n));}
static bool test_and_set_bit(int n,unsigned long *p){bool b=test_bit(n,p);*p|=BIT(n);return b;}
static bool test_and_clear_bit(int n,unsigned long *p){bool b=test_bit(n,p);*p&=~BIT(n);return b;}
static void set_bit(int n,unsigned long *p){*p|=BIT(n);}
static void clear_bit(int n,unsigned long *p){*p&=~BIT(n);}
#define atomic_inc_return(p) (++*(p))
#define atomic_dec_return(p) (--*(p))
static int atomic_dec_if_positive(int *p){return *p>0 ? --*p : -1;}
static int atomic_cmpxchg(int *p,int old,int newval)
{int value=*p;if(value==old)*p=newval;return value;}
#define mt7996_hw_dev(h) (&chip)
#define mt7996_sta_link_protected(dev,sta,id) (assert((dev)->mt76.mutex && ((dev)->mt76.status_lock || (dev)->mt76.sta_poll_lock)),(sta)->link[id])
#define mutex_lock(l) assert(!(*(l))++)
#define mutex_unlock(l) assert(!(--(*(l))))
#define rcu_access_pointer(p) (p)
#define rcu_assign_pointer(p,v) ((p)=(v))
#define rcu_read_lock() (++in_rcu)
#define rcu_read_unlock() assert(in_rcu-- > 0)
#define local_bh_disable() assert(in_bh++ == 0)
#define local_bh_enable() assert(--in_bh == 0)
#define spin_lock_bh(l) assert(!(*(l))++)
#define spin_unlock_bh(l) assert(!(--(*(l))))
#define spin_lock(l) spin_lock_bh(l)
#define spin_unlock(l) spin_unlock_bh(l)
#define mt76_phy_hw(d,i) ((d)->phy[i]->hw)
#define mt76_dev_phy(d,i) ((d)->phy[i])
#define mt76_worker_schedule(w) (++*(w))
static void ieee80211_schedule_txq(struct ieee80211_hw *h,struct ieee80211_txq *q)
{
    assert(in_rcu && h==&hw && !dma.lock);q->scheduled++;
}
static struct mt76_wcid *__mt76_wcid_ptr(struct mt76_dev *d,u16 idx)
{
    assert(in_rcu);
    return idx<ARRAY_SIZE(d->wcid) ? d->wcid[idx]:NULL;
}
#define mt76_wcid_ptr(d,i) __mt76_wcid_ptr(&(d)->mt76,(i))
static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *w)
{ return w && w->sta ? w->peer : NULL; }
static void mt7996_zte_woe_ps_event(struct mt7996_dev *d,
                                   struct mt7996_sta_link *l,bool sleep,bool mcu)
{
    assert(in_rcu && l->woe_ps_lock && d==&chip);
    last_mcu=mcu;
    events++; if(sleep) enter++;else awake++;
}
#define skb_linearize(b) ((b)->err)
static void kick(struct mt76_dev *d, struct mt76_queue *q)
{
    assert(q->lock && d==dev && q->kicks<32);
    assert(!q->kicks || kick_at[q->kicks-1]<enqueued);
    kick_at[q->kicks++]=enqueued;
}
static void ieee80211_txq_schedule_start(struct ieee80211_hw *h,int ac)
{
    assert(in_rcu && in_bh && h==&hw && ac==AC0 && rounds==ended);
    next=0;rounds++;
}
static void ieee80211_txq_schedule_end(struct ieee80211_hw *h,int ac)
{
    assert(in_rcu && in_bh && h==&hw && ac==AC0);
    ended++;
}
static struct ieee80211_txq *ieee80211_next_txq(struct ieee80211_hw *h,int q)
{
    if (automatic)
        return !next++ && txq[0].pending ? &txq[0] : NULL;
    assert(next<6);return ready[next++];
}
static void ieee80211_return_txq(struct ieee80211_hw *h,struct ieee80211_txq *q,bool force)
{assert(!force);returned++;}
#define mt76_txq_get_qid(q) ((q)->ac)
#define mtxq_to_txq(m) ((m)->txq)
#define mt76_txq_stopped(q) ((q)->stopped)
#define IEEE80211_SKB_CB(b) (&(b)->tx)
#define ieee80211_get_tx_rates(a,b,c,d,e) ((void)(d))
#define ieee80211_send_bar(v,a,t,s) assert((v) && (a) && (t) && (s))
static struct sk_buff *mt76_txq_dequeue(struct mt76_phy *p,struct mt76_txq *m)
{
    static struct sk_buff skb;
    if (!m->txq->pending) return NULL;
    if (!replenish) m->txq->pending--;
    return &skb;
}
static int queue_stub(struct mt76_phy *p,int qid,struct sk_buff *s,
                                struct mt76_wcid *w,struct ieee80211_sta *s2,bool *stop)
{
    assert(p->q_tx[qid]->lock && s2 == w->peer);
    if (fail_at==enqueued+1) return -1;
    enqueued++;
    if (trigger_ps==enqueued) test_and_set_bit(MT_WCID_FLAG_PS,&w->flags);
    return 0;
}
static void init(void)
{
    memset(&chip,0,sizeof(chip));memset(stas,0,sizeof(stas));
    memset(txq,0,sizeof(txq));memset(links,0,sizeof(links));
    memset(mstas,0,sizeof(mstas));
    memset(ready,0,sizeof(ready));memset(&dma,0,sizeof(dma));
    memset(phy,0,sizeof(phy));memset(&ops,0,sizeof(ops));
    events=enter=awake=enqueued=returned=trigger_ps=next=in_rcu=0;
    in_bh=rounds=ended=fail_at=automatic=replenish=0;
    driver.drv_flags=MT_DRV_HW_PS_BUFFERING;
    dev->drv=&driver;dev->queue_ops=&ops;ops.kick=kick;
    hw.wiphy=&has_aql;has_aql=1;aql_disable=0;
    for(int i=0;i<2;i++){
        phy[i].dev=dev;phy[i].hw=&hw;phy[i].q_tx[0]=&dma;
        dev->phy[i]=&phy[i];
    }
    for(int i=0;i<3;i++){
        struct mt76_wcid *w=&links[i].wcid;
        dev->wcid[3+i]=w;
        w->idx=3+i;w->sta=true;w->link_valid=true;w->peer=&stas[i].sta;w->phy_idx=i%2;
        stas[i].sta.mlo=i>0;stas[i].sta.drv_priv=&mstas[i];
        mstas[i].deflink_id=IEEE80211_LINK_UNSPECIFIED;
        mstas[i].seclink_id=IEEE80211_LINK_UNSPECIFIED;
        txq[i].sta=w->peer;txq[i].drv_priv=&mtxq[i];
        txq[i].pending=5;mtxq[i].txq=&txq[i];mtxq[i].wcid=w->idx;
        stas[i].sta.txq[0]=&txq[i];
    }
}
static bool asleep(int idx){return test_bit(MT_WCID_FLAG_PS,&links[idx].wcid.flags);}
"""

PS_HELPERS = r"""
static void report(const u8 *buf,unsigned int n,int err)
{
    const unsigned int header=sizeof(struct mt7996_mcu_ps_sync_event);
    /* Deliberately odd alignment, and only the reported bytes are valid. */
    u8 packet[512]={0};
    struct sk_buff skb={.data=packet+1, .len=header+n, .err=err};
    assert(header+1+n<=sizeof(packet));
    if(buf)memcpy(packet+1+header,buf,n);else skb.len=header-1;
    mt7996_mcu_rx_ps_sync(&chip,&skb);
    assert(!in_rcu);
}
static void observation(int idx,bool ps)
{
    rcu_read_lock();
    mt7996_mac_rx_pm(&chip,&links[idx],ps);
    rcu_read_unlock();
}
"""

FRAME_CASES = PS_HELPERS + r"""
static void frame(unsigned dw, unsigned fw, unsigned tail, unsigned kind) {
    u8 pkt[144]={0};
    struct sk_buff skb={.data=pkt,.len=120+tail};
    pkt[0]=dw;pkt[32]=fw;
    pkt[48]=2;pkt[50]=72;pkt[52]=BIT(3)|BIT(4);
    if (kind==1) {pkt[120]=1;pkt[122]=8;pkt[124]=1;pkt[126]=3;pkt[127]=0x80;}
    if (kind==2) {pkt[120]=17;pkt[122]=4;}
    if (kind==3) {pkt[120]=1;pkt[122]=4;}
    if (kind==4) {pkt[120]=1;pkt[122]=8;pkt[124]=2;}
    if (kind==5) {pkt[120]=2;pkt[122]=8;}
    mt7996_mcu_rx_ps_sync(&chip,&skb);
    assert(!in_rcu);
}
int main(void) {
    _Static_assert(sizeof(struct mt7996_mcu_rxd)==44,"RXD");
    _Static_assert(offsetof(struct mt7996_mcu_rxd,len)==32,"FW len");
    _Static_assert(sizeof(struct mt7996_mcu_ps_sync_event)==48,"PS header");
    struct mt7996_ps_frame_stats *d=&chip.woe_ps_frame;
    init();
    report(NULL,0,0);report(NULL,0,1);report((const u8 *)"",0,1);
    assert(d->frames==3 && d->rx_short==2 && d->linear_err==1 && !chip.woe_ps_bad);
    frame(120,88,0,0);
    assert(d->bm_exact==1 && d->fw_exact==1 && d->dw_skb==1 && !d->tail4);
    assert(links[0].woe_ps_tag[2][1]==1 && links[0].woe_ps_not_mlo==1);
    assert(!asleep(0) && asleep(1) && !asleep(2));
    frame(120,88,4,0);frame(124,88,4,0);
    assert(d->tail4==2 && d->fw_plus4==2 && d->dw_fw==1 && d->dw_skb==2);
    assert(d->last_shape==(((u64)124<<48)|((u64)124<<32)|((u64)88<<16)|72));
    assert(!chip.woe_ps_bad && !d->bad_after2 && chip.woe_ps_uni[2]==3);
    /* Inner bytes, contradictory length or a different chip stay bad. */
    frame(124,92,4,0);frame(121,88,4,0);
    match_chip=false;frame(120,88,4,0);match_chip=true;
    assert(chip.woe_ps_bad==3 && d->bad_hdr==3 && d->dw_other==1 && d->tail4==2);
    /* A real second TLV still acts. A plausible unknown TLV stays unknown.
     * A complete header with a short body/count is not a transport tail. */
    frame(128,96,8,1);assert(asleep(0) && chip.woe_ps_uni[1]==1);
    frame(120,88,4,2);frame(120,88,4,3);frame(128,96,8,4);
    assert(d->bad_body==1 && d->bad_count==1);
    frame(124,92,4,5);
    assert(d->bad_span==1 && d->last_left==4 && d->bad_after2==6);
    assert(chip.woe_ps_bad==6 && d->tail4==2);
    frame(120,15,0,0);frame(120,89,0,0);frame(120,88,3,0);
    assert(d->fw_bad==2 && d->fw_other==1 && chip.woe_ps_bad==6);
    assert(d->fw_bad+d->fw_exact+d->fw_plus4+d->fw_other==d->frames-3);
    assert(d->bm_first==chip.woe_ps_uni[2] && d->bm_plus4==8);
    assert(d->bad_hdr+d->bad_span+d->bad_body+d->bad_count==chip.woe_ps_bad);
    return 0;
}
"""

RAW_CASES = PS_HELPERS + r"""
int main(void)
{
    const u8 down[]={1,0,8,0,1,0,3,0x80};
    const u8 up[]={1,0,8,0,1,0,3,0};
    const u8 zero[]={0,0,12,0,0,0,3,0,0,0,0,0};
    const u8 one[]={0,0,12,0,1,0,3,0,0,0,0,0};
    const u8 bitmap[]={2,0,5,0,BIT(3)|BIT(4)};
    const u8 two[]={1,0,10,0,2,0,3,0x80,4,0};
    const u8 bad[][8]={{0,0,8,0,1,0,3,0},{1,0,4,0,0,0,0,0},
                       {1,0,8,0,2,0,3,0x80},{2,0,9,0},{1,0,0,0}};
    const u8 unknown_then_valid[]={99,0,4,0,1,0,8,0,1,0,3,0x80};
    const u8 bad_then_valid[]={0,0,4,0,1,0,8,0,1,0,3,0};
    struct mt7996_mcu_rxd rxd={.eid=MCU_EVENT_EXT,.ext_eid=5};
    struct sk_buff skb={.data=(u8 *)&rxd,.len=sizeof(rxd)};
    init();
    /* EXT5 is a raw observation only, never a synthetic sleep or wake. */
    mt7996_mcu_rx_unsolicited_event(&chip,&skb);
    rxd.ext_eid=6;
    mt7996_mcu_rx_unsolicited_event(&chip,&skb);
    assert(chip.woe_ps_ext5==1 && ext_calls==2 && frees==2 && !events);
    report(NULL,0,0); report(down,8,1); report(down,3,0);
    assert(!chip.woe_ps_bad);
    for (size_t i=0;i<ARRAY_SIZE(bad);i++) report(bad[i],8,0);
    /* A short tag followed by another complete TLV header is two
     * diagnostics. The oversized TLV aborts rather than resynchronizing. */
    assert(chip.woe_ps_bad==6 && !events);
    assert(!chip.woe_ps_uni[0] && !chip.woe_ps_uni[1] && !chip.woe_ps_uni[2]);
    report(unknown_then_valid,sizeof(unknown_then_valid),0);
    report(down,8,0);
    assert(chip.woe_ps_uni[1]==2 && links[0].woe_ps_tag[1][1]==2);
    assert(asleep(0) && links[0].woe_ps_sleep==2 && events==2);
    assert(dev->tx_worker==1 && !txq[0].scheduled);
    report(bad_then_valid,sizeof(bad_then_valid),0);
    report(up,8,0);
    assert(chip.woe_ps_bad==7 && !asleep(0) && links[0].woe_ps_tag[1][0]==2);
    assert(links[0].woe_ps_wake==2 && dev->tx_worker==2 && txq[0].scheduled==1);

    /* Raw tag0 and accepted transitions are deliberately different:
     * preserve the driver's TWT agreement semantics without guessing an
     * OEM PS edge from either value. */
    report(down,8,0);
    int e=events;
    report(zero,sizeof(zero),0);
    assert(asleep(0) && events==e && links[0].woe_ps_tag[0][0]==1);
    report(one,sizeof(one),0); report(one,sizeof(one),0);
    assert(chip.woe_ps_uni[0]==3 && links[0].woe_ps_tag[0][1]==2);
    assert(!asleep(0) && links[0].woe_ps_wake==4 && txq[0].scheduled==2);
    assert(links[0].woe_ps_sleep==3 && dev->tx_worker==4);

    init();
    links[1].twt.flowid_mask=1;
    report(bitmap,sizeof(bitmap),0);
    assert(chip.woe_ps_uni[2]==1 && events==1);
    assert(links[0].woe_ps_tag[2][1]==1 && links[0].woe_ps_not_mlo==1);
    assert(links[1].woe_ps_tag[2][1]==1 && links[1].woe_ps_twt==1);
    assert(links[2].woe_ps_tag[2][0]==1 && links[2].woe_ps_wake==1);
    assert(!asleep(0) && !asleep(1) && !dev->tx_worker);
    report(two,sizeof(two),0);
    assert(chip.woe_ps_uni[1]==1 && links[0].woe_ps_tag[1][1]==1);
    assert(links[1].woe_ps_tag[1][0]==1 && links[1].woe_ps_wake==1);
    assert(links[1].woe_ps_twt==1 && asleep(0));
    links[1].twt.flowid_mask=0;
    report(bitmap,sizeof(bitmap),0);
    assert(asleep(1) && chip.woe_ps_uni[2]==2 && links[1].woe_ps_sleep==1);
    assert(links[0].woe_ps_not_mlo==2 && links[1].woe_ps_tag[2][1]==2);

    init();
    links[0].twt.flowid_mask=1;
    report(down,8,0);
    assert(links[0].woe_ps_twt==1 && links[0].woe_ps_tag[1][1]==1);
    assert(!events && !asleep(0) && !dev->tx_worker);
    /* Count valid envelopes even if the destination disappeared. */
    links[0].wcid.offchannel=true; report(down,8,0);
    links[0].wcid.offchannel=false; links[0].wcid.sta_disabled=true; report(down,8,0);
    dev->wcid[3]=NULL; report(down,8,0);
    dev->wcid[3]=&links[1].wcid; report(down,8,0);
    assert(chip.woe_ps_uni[1]==5 && !chip.woe_ps_bad && !events);
    assert(links[0].woe_ps_tag[1][1]==1 && !links[1].woe_ps_tag[1][1]);
    assert(!in_rcu && !in_bh);
    return 0;
}
"""

PS_CASES = PS_HELPERS + r"""
int main(void)
{
    const u8 enter_ps[]={1,0,8,0,1,0,3,0x80};
    const u8 leave_ps[]={1,0,8,0,1,0,3,0};
    const u8 twt_start[]={0,0,12,0,1,0,3,0,7,0,0,0};
    const u8 twt_stop[]={0,0,12,0,0,0,3,0,7,0,0,0};
    const u8 bitmap[]={2,0,5,0,0x10};
    const u8 malformed[][8]={{1,0,0,0},{1,0,3,0},{1,0,9,0},{1,0,8,0,2,0,3,0x80},
                             {1,0,8,0,1,0,0xff,0x87},{0,0,8,0,1,0,3,0}};
    const u8 multi[]={19,0,4,0,1,0,10,0,2,0,3,0xf0,4,0x80};
    init();
    report(NULL,0,0);
    report(enter_ps,8,1);
    for(size_t i=0;i<ARRAY_SIZE(malformed);i++)report(malformed[i],8,0);
    for(size_t n=0;n<8;n++)report(enter_ps,n,0);
    assert(!events && !dev->tx_worker);
    report(multi,sizeof(multi),0);
    assert(asleep(0)&&asleep(1)&&!asleep(2)&&events==2&&enter==2);
    assert(links[0].woe_ps_sleep==1&&dev->tx_worker==2);
    report(bitmap,sizeof(bitmap),0);
    assert(asleep(0)&&asleep(1)&&!asleep(2)&&events==4);
    assert(links[0].woe_ps_wake==0&&links[2].woe_ps_wake==1);
    assert(dev->tx_worker==2);
    u8 full[180]={2,0,180,0};full[4]=0x28;
    report(full,sizeof(full),0);
    assert(asleep(0)&&!asleep(1)&&asleep(2)&&events==6);
    assert(txq[1].scheduled==1&&txq[0].scheduled==0);
    report(leave_ps,8,0);assert(!asleep(0)&&txq[0].scheduled==1);
    links[0].twt.flowid_mask=2;
    int count=events;
    report(enter_ps,8,0);observation(0,true);
    assert(events==count&&!asleep(0));
    links[0].twt.flowid_mask=0;
    report(enter_ps,8,0);assert(asleep(0));
    report(twt_stop,sizeof(twt_stop),0);assert(asleep(0));
    report(twt_start,sizeof(twt_start),0);assert(!asleep(0));
    dev->wcid[3]=NULL;count=events;
    report(enter_ps,8,0);observation(0,true);
    assert(events==count);
    dev->wcid[3]=&links[0].wcid;links[0].wcid.sta_disabled=true;
    report(enter_ps,8,0);assert(events==count);
    links[0].wcid.sta_disabled=false;links[0].wcid.offchannel=true;
    report(enter_ps,8,0);assert(events==count);
    links[0].wcid.offchannel=false;links[0].wcid.sta=false;
    report(enter_ps,8,0);assert(events==count);
    links[0].wcid.sta=true;
    observation(0,true);assert(!asleep(0)&&events==count);
    links[0].woe_vport=17;links[0].rx_pm=2;
    mt7996_woe_ps_binding(&chip,&links[0],true);
    assert(asleep(0)&&links[0].woe_rx_ps);
    mt7996_woe_ps_binding(&chip,&links[0],false);
    assert(!asleep(0)&&!links[0].woe_rx_ps);
    links[0].rx_pm=1;mt7996_woe_ps_binding(&chip,&links[0],true);
    links[0].woe_vport=0;observation(0,true);
    assert(!asleep(0)&&events==count);
    links[0].woe_vport=17;observation(0,true);
    assert(asleep(0)&&links[0].woe_rx_ps&&events==count+1&&!last_mcu);
    report(enter_ps,8,0);assert(asleep(0)&&!links[0].woe_rx_ps);
    mt7996_woe_ps_binding(&chip,&links[0],false);assert(asleep(0));
    count=events;observation(0,false);assert(asleep(0)&&events==count);
    mt7996_woe_ps_binding(&chip,&links[0],true);
    observation(0,false);assert(!asleep(0)&&events==count+1&&!last_mcu);
    /* 2.4 GHz MLO link (links[2], phy_idx=0) must still reject RX-PM fallback. */
    clear_bit(MT_WCID_FLAG_PS,&links[2].wcid.flags);
    count=events;
    links[2].woe_vport=19;links[2].rx_pm=2;
    mt7996_woe_ps_binding(&chip,&links[2],true);observation(2,true);
    assert(!asleep(2)&&!links[2].woe_pm_fallback&&events==count);
    links[2].woe_pm_fallback=true; /* guard even a stale fallback flag on 2.4G MLO */
    observation(2,true);assert(!asleep(2)&&events==count);
    links[2].woe_pm_fallback=false;links[2].woe_vport=0;links[2].rx_pm=0;
    jiffies+=40; /* older setup bitmap is no longer authoritative */
    /* Bound 5 GHz MLO setup WCID (links[1], phy_idx=1) permits per-link RX-PM fast gate. */
    count=events;
    links[1].woe_vport=18;links[1].rx_pm=2;
    mt7996_woe_ps_binding(&chip,&links[1],true);
    assert(asleep(1)&&links[1].woe_pm_fallback&&links[1].woe_rx_ps);
    mt7996_woe_ps_binding(&chip,&links[1],false);
    assert(!asleep(1)&&!links[1].woe_pm_fallback&&!links[1].woe_rx_ps);
    links[1].rx_pm=1;mt7996_woe_ps_binding(&chip,&links[1],true);
    observation(1,true);
    assert(asleep(1)&&links[1].woe_rx_ps&&events==count+1&&!last_mcu);
    report(bitmap,sizeof(bitmap),0);
    assert(asleep(1)&&!links[1].woe_rx_ps&&last_mcu);
    /* A fresh tag-2 sleep beats an old PM-clear, without freezing RX fallback. */
    count=events;
    jiffies+=39; observation(1,false);
    assert(asleep(1)&&events==count);
    jiffies++; observation(1,false);
    assert(!asleep(1)&&events==count+1&&!last_mcu);
    /* The expiry racing the already accepted RX wake cannot replay it. */
    count=events;
    mt7996_mac_ps_expire(&chip.woe_ps_timer);
    assert(!asleep(1)&&events==count);
    mt7996_woe_ps_binding(&chip,&links[1],false);
    links[1].rx_pm=1;
    mt7996_woe_ps_binding(&chip,&links[1],true);
    observation(1,true);
    assert(asleep(1)&&!last_mcu);
    report(bitmap,sizeof(bitmap),0);
    mt7996_woe_ps_binding(&chip,&links[1],false);
    assert(asleep(1)); /* firmware-owned PS bit preserved on unbind */
    count=events;observation(1,false);
    assert(asleep(1)&&events==count);
    links[1].woe_vport=0;observation(1,false);
    assert(asleep(1)&&events==count);
    links[1].woe_vport=18;
    int wake_before=links[1].woe_ps_wake;
    assert(!twt_add(&chip,&links[1],-1));
    assert(asleep(1)&&!links[1].twt.flowid_mask&&events==count);
    assert(twt_add(&chip,&links[1],0));
    assert(!asleep(1)&&events==count+1&&last_mcu);
    assert(links[1].woe_ps_wake==wake_before&&!in_rcu);
    mt7996_mac_twt_ps_release(&chip,&links[1]);assert(events==count+1);
    observation(0,true);assert(asleep(0));
    count=events;
    assert(twt_add(&chip,&links[0],0));
    assert(!asleep(0)&&!links[0].woe_rx_ps&&events==count+1&&last_mcu);
    observation(0,true);assert(!asleep(0)&&events==count+1);
    links[0].twt.flowid_mask=0;
    observation(0,true);assert(asleep(0));
    mt7996_mac_reset_sta_ps(&chip);
    for(int i=0;i<3;i++)
        assert(!asleep(i)&&!links[i].woe_rx_ps&&!links[i].woe_ps_lock&&!links[i].rx_pm);
    return 0;
}
"""

ARBITRATION_CASES = PS_HELPERS + r"""
static void expire(unsigned long deadline)
{
    struct timer_list *timer = &chip.woe_ps_timer;
    assert(timer->pending && timer->expires == deadline);
    jiffies=deadline;
    timer->pending=false;
    mt7996_mac_ps_expire(timer);
    assert(!in_rcu);
}
int main(void)
{
    const u8 sleep[]={2,0,5,0,BIT(4)}, wake[]={2,0,5,0,0};
    struct mt7996_sta_link *link=&links[1];
    init();
    link->woe_vport=18;
    mt7996_woe_ps_binding(&chip,link,true);

    /* One clear at 39 ms, then silence: the timer, not a second RX, wakes it. */
    report(sleep,sizeof(sleep),0);
    int count=events;
    jiffies=39; observation(1,false);
    assert(asleep(1) && events==count && link->woe_rx_deferred);
    expire(40);
    assert(!asleep(1) && events==count+1 && !last_mcu && txq[1].scheduled==1);
    assert(!chip.woe_ps_timer.pending && !link->woe_rx_deferred);

    /* An identical PM-set after FW wake is a new sleep, even in the same tick. */
    observation(1,true);
    assert(asleep(1) && link->rx_pm==2);
    report(wake,sizeof(wake),0);
    assert(!asleep(1) && !link->rx_pm && last_mcu);
    count=events;
    observation(1,true);
    assert(asleep(1) && events==count+1 && !last_mcu);
    /* Exercise the effective-state mismatch independently of invalidation. */
    clear_bit(MT_WCID_FLAG_PS,&link->wcid.flags);
    observation(1,true);
    assert(asleep(1) && events==count+2);
    report(wake,sizeof(wake),0);
    mt7996_woe_ps_binding(&chip,link,false);
    jiffies+=50;
    mt7996_woe_ps_binding(&chip,link,true);
    assert(!asleep(1) && !link->rx_pm && !link->woe_rx_ps);

    /* A newer PM-set or firmware sleep must supersede the deferred clear. */
    report(sleep,sizeof(sleep),0);
    jiffies+=38; observation(1,false);
    jiffies++; observation(1,true);
    count=events; expire(130);
    assert(asleep(1) && events==count);
    report(sleep,sizeof(sleep),0);
    jiffies++; observation(1,false);
    jiffies++; report(sleep,sizeof(sleep),0);
    count=events; expire(170);
    assert(asleep(1) && events==count && !link->rx_pm);

    /* An earlier timer cannot shorten another bitmap's precedence window. */
    report(sleep,sizeof(sleep),0);
    jiffies++; observation(1,false);
    jiffies++; report(sleep,sizeof(sleep),0);
    jiffies++; observation(1,false);
    count=events; expire(210);
    assert(asleep(1) && events==count);
    expire(212);
    assert(!asleep(1) && events==count+1);

    /* A key transition drops the vport but not the last accepted clear. */
    report(sleep,sizeof(sleep),0);
    jiffies++; observation(1,false);
    assert(asleep(1) && link->woe_rx_deferred);
    int scheduled=txq[1].scheduled;
    link->woe_vport=0;
    mt7996_woe_ps_binding(&chip,link,false);
    assert(!asleep(1) && txq[1].scheduled==scheduled+1 && !link->woe_rx_deferred);
    link->woe_vport=18;
    mt7996_woe_ps_binding(&chip,link,true);
    assert(!asleep(1) && link->woe_pm_fallback && !link->woe_rx_ps);
    count=events; expire(252);
    assert(!asleep(1) && events==count && txq[1].scheduled==scheduled+1);

    /* No cached pointer survives WCID removal. */
    report(sleep,sizeof(sleep),0);
    jiffies++; observation(1,false);
    dev->wcid[4]=NULL;
    count=events; expire(292);
    assert(asleep(1) && events==count);

    /* Detached retries accept only the original, published 5 GHz setup WCID. */
    struct mt7996_sta *msta=&mstas[1];
    msta->deflink=*link;
    link=&msta->deflink;
    dev->wcid[4]=&link->wcid;
    stas[1].sta.valid_links=BIT(0)|BIT(1);
    link->woe_vport=0;
    link->woe_retry=true;
    msta->woe_setup_wcid=4;
    mt7996_woe_ps_binding(&chip,link,false);
    rcu_read_lock();
    mt7996_mac_ps_update(&chip,link,true,MT7996_PS_BITMAP);
    jiffies+=39; mt7996_mac_rx_pm(&chip,link,false);
    rcu_read_unlock();
    count=events; expire(332);
    assert(!test_bit(MT_WCID_FLAG_PS,&link->wcid.flags) && events==count+1);
    rcu_read_lock();
    msta->woe_setup_wcid=5;
    mt7996_mac_rx_pm(&chip,link,true);
    assert(!test_bit(MT_WCID_FLAG_PS,&link->wcid.flags));
    msta->woe_setup_wcid=4;
    link->wcid.phy_idx=MT_BAND0;
    mt7996_mac_rx_pm(&chip,link,true);
    assert(!test_bit(MT_WCID_FLAG_PS,&link->wcid.flags));
    link->wcid.phy_idx=MT_BAND1;
    mt7996_mac_rx_pm(&chip,link,true);
    assert(test_bit(MT_WCID_FLAG_PS,&link->wcid.flags));
    rcu_read_unlock();
    return 0;
}
"""


QUEUE_CASES = r"""
int main(void)
{
    int budget=256;
    init();
    rcu_read_lock();
    struct mt76_wcid *w=&links[0].wcid;
    mt76_sta_ps_transition(dev,w,true);assert(asleep(0));
    ready[0]=&txq[0];
    assert(mt76_txq_schedule_list(&phy[0],AC0,&budget)==1);
    assert(enqueued==1&&returned==1&&dma.kicks==1&&txq[0].pending==4);
    /* A sleeping STA must yield the AC to another station. */
    stas[0].airtime[0].aql_tx_pending=32;
    next=0;ready[1]=&txq[1];
    assert(mt76_txq_schedule_list(&phy[0],AC0,&budget)==5);
    assert(txq[1].pending==0&&txq[0].pending==4&&returned==2&&dma.kicks==2);
    stas[0].airtime[0].aql_tx_pending=0;
    mt76_ps_tx_complete(dev,w);assert(txq[0].scheduled==1);
    w->non_aql_packets=1;
    next=0;ready[1]=NULL;
    assert(!mt76_txq_schedule_list(&phy[0],AC0,&budget)&&returned==2);
    w->non_aql_packets=0;
    next=0;dma.stopped=true;
    assert(!mt76_txq_schedule_list(&phy[0],AC0,&budget)&&returned==3);
    next=0;dma.stopped=false;driver.drv_flags=0;
    assert(!mt76_txq_schedule_list(&phy[0],AC0,&budget)&&returned==3);
    mt76_ps_tx_complete(dev,w);assert(txq[0].scheduled==1);
    driver.drv_flags=MT_DRV_HW_PS_BUFFERING;
    mt76_sta_ps_transition(dev,w,false);assert(txq[0].scheduled==2);
    mt76_ps_tx_complete(dev,w);assert(txq[0].scheduled==2);
    next=0;assert(mt76_txq_schedule_list(&phy[0],AC0,&budget)==4);
    assert(txq[0].pending==0&&returned==4);
    assert(budget==256);
    rcu_read_unlock();
    /* Re-check when a sleep indication interrupts an active burst. */
    init();
    rcu_read_lock();ready[0]=&txq[0];trigger_ps=2;
    assert(mt76_txq_schedule_list(&phy[0],AC0,&budget)==2&&txq[0].pending==3);
    stas[0].airtime[1].aql_tx_pending=2;
    assert(!ieee80211_txq_aql_pending(&hw,&txq[0]));
    txq[0].ac=1;
    assert(ieee80211_txq_aql_pending(&hw,&txq[0]));
    has_aql=0;assert(!ieee80211_txq_aql_pending(&hw,&txq[0]));
    has_aql=1;aql_disable=1;
    assert(!ieee80211_txq_aql_pending(&hw,&txq[0]));
    aql_disable=0;txq[0].ac=IEEE80211_NUM_ACS;
    assert(!ieee80211_txq_aql_pending(&hw,&txq[0]));
    txq[0].ac=1;txq[0].tid=IEEE80211_NUM_TIDS;
    assert(!ieee80211_txq_aql_pending(&hw,&txq[0]));
    txq[0].tid=0;txq[0].sta=NULL;
    assert(!ieee80211_txq_aql_pending(&hw,&txq[0]));
    rcu_read_unlock();
    return 0;
}
"""


BATCH_CASES = r"""
static void begin(int count)
{
    init();
    automatic=true;
    dma.flags=MT_QFLAG_ZTE_WOE_TX;
    txq[0].pending=count;
}
static void run_turn(void)
{
    mt76_txq_schedule(&phy[0],AC0);
    assert(!in_rcu&&!in_bh&&!dma.lock&&rounds==ended);
}
int main(void)
{
    const int sizes[]={0,1,63,64,65,127,128,129,255,256,257,300,512,513,1024};
    for (size_t i=0;i<ARRAY_SIZE(sizes);i++) {
        int size=sizes[i],turns=0;
        begin(size);
        do {
            int before=enqueued;
            assert(++turns<20);
            dev->tx_worker=0;
            run_turn();
            assert(enqueued-before<=64);
            if (txq[0].pending) assert(dev->tx_worker==1);
        } while (dev->tx_worker);
        assert(!txq[0].pending&&enqueued==size);
        assert(dma.kicks==(size+63)/64&&returned==dma.kicks);
        for (int j=0;j<dma.kicks;j++)
            assert(kick_at[j]==min_t(int,64*(j+1),size));
    }
    /* A continuous producer plus prompt completions cannot hold BH off. */
    begin(1);replenish=true;
    run_turn();
    assert(enqueued==64&&dma.kicks==1&&dev->tx_worker==1);
    assert(rounds==1&&returned==1&&txq[0].pending==1);
    /* Another station gets the next DRR slot behind a long WOE burst. */
    begin(300);automatic=false;
    ready[0]=&txq[0];ready[1]=&txq[1];
    int budget=256;
    rcu_read_lock();
    assert(mt76_txq_schedule_list(&phy[0],AC0,&budget)==69);
    rcu_read_unlock();
    assert(kick_at[0]==64&&kick_at[1]==69&&budget==187&&returned==2);
    assert(txq[0].pending==236&&!txq[1].pending);
    /* Do not publish an empty tail on a failed or PS-interrupted send. */
    begin(300);fail_at=1;run_turn();assert(!dma.kicks&&!enqueued);
    begin(300);fail_at=65;run_turn();assert(dma.kicks==1&&enqueued==64);
    begin(300);fail_at=72;run_turn();
    assert(dma.kicks==1&&kick_at[0]==64);
    begin(300);trigger_ps=12;
    stas[0].airtime[0].aql_tx_pending=4;
    run_turn();
    assert(dma.kicks==1&&kick_at[0]==12&&txq[0].pending==288);
    /* A non-WOE queue keeps the original unconstrained burst and kick. */
    begin(300);dma.flags=0;run_turn();
    assert(enqueued==300&&dma.kicks==1&&kick_at[0]==300&&!dev->tx_worker);
    return 0;
}
"""


CROSS_CASES = r"""
static int submit(struct mt76_phy *p,struct mt76_queue *q,int id,struct sk_buff *s,
                  struct mt76_wcid *w,struct ieee80211_sta *sta)
{
    assert(in_rcu && p->q_tx[id] == q && sta == w->peer);
    return s->err;
}
int main(void)
{
    init();rcu_read_lock();
    struct mt76_wcid *a = &links[1].wcid, *b = &links[2].wcid;
    struct mt7996_sta msta = {.link={[0]=&links[1], [3]=&links[2]}};
    struct ieee80211_sta *sta = a->peer;
    struct sk_buff frame={0};
    bool stop=false;
    b->peer=sta;
    sta->drv_priv=&msta;
    a->def_wcid=b->def_wcid=a;
    dev->hw=&hw;ops.tx_queue_skb=submit;
    assert(mt76_tx_accounting_wcid(dev,b)==a);
    assert(mt76_tx_accounting_wcid(dev,&links[0].wcid)==&links[0].wcid);
    /* A host frame sent to the primary may complete on its partner.
     * Submission and completion operate exactly once on the same count. */
    for (int i=0;i<MT_MAX_NON_AQL_PKT;i++) {
        assert(!stop && !__mt76_tx_queue_skb(&phy[1],0,&frame,a,sta,&stop));
        assert(dma.entry[0].wcid==a->idx && a->non_aql_packets==i+1);
    }
    assert(stop && !b->non_aql_packets);
    mt76_tx_check_non_aql(dev,b,&frame);
    assert(a->non_aql_packets==MT_MAX_NON_AQL_PKT-1 && txq[1].scheduled==1);
    for (int i=0;i<MT_MAX_NON_AQL_PKT;i++)
        mt76_tx_check_non_aql(dev,b,&frame);
    assert(!a->non_aql_packets && !b->non_aql_packets);
    assert(txq[1].scheduled==1);
    assert(!__mt76_tx_queue_skb(&phy[0],0,&frame,b,sta,NULL));
    assert(dma.entry[0].wcid==b->idx && a->non_aql_packets==1 && !b->non_aql_packets);
    frame.tx.tx_time_est=16;
    mt76_tx_check_non_aql(dev,b,&frame);
    assert(a->non_aql_packets==1);
    frame.tx.tx_time_est=0;
    mt76_tx_check_non_aql(dev,a,&frame);
    assert(!a->non_aql_packets);
    frame.err=-1;
    assert(__mt76_tx_queue_skb(&phy[0],0,&frame,b,sta,NULL)<0);
    assert(!a->non_aql_packets);
    /* Hardware tokens never come here. A sleeping primary only needs a
     * host completion on the other link to re-arm its shared TXQ. */
    mt76_sta_ps_transition(dev,a,true);
    mt76_ps_tx_complete(dev,b);
    assert(txq[1].scheduled==2);
    msta.link[0]=NULL;
    dev->wcid[a->idx]=&links[0].wcid;
    mt76_ps_tx_complete(dev,b);
    assert(txq[1].scheduled==2);
    frame.err=0;
    assert(!__mt76_tx_queue_skb(&phy[0],0,&frame,b,sta,NULL));
    assert(a->non_aql_packets==1 && !b->non_aql_packets);
    mt76_tx_check_non_aql(dev,b,&frame);
    assert(!a->non_aql_packets && !links[0].wcid.non_aql_packets);
    /* A non-MT7996 driver retains independent counters. */
    driver.drv_flags=0;
    assert(!__mt76_tx_queue_skb(&phy[0],0,&frame,b,sta,NULL));
    assert(b->non_aql_packets==1 && !a->non_aql_packets);
    mt76_tx_check_non_aql(dev,b,&frame);
    assert(!b->non_aql_packets);
    rcu_read_unlock();
    mt7996_sta_pre_rcu_remove(&hw,NULL,sta);
    assert(dev->wcid[4]==&links[0].wcid && dev->wcid[5]==NULL);
    assert(!dev->mutex && !dev->status_lock);
    /* Same cleanup with both links remaining under current ownership. */
    msta.link[0]=&links[1];dev->wcid[4]=a;dev->wcid[5]=b;
    mt7996_sta_pre_rcu_remove(&hw,NULL,sta);
    assert(dev->wcid[4]==NULL && dev->wcid[5]==NULL && dev->wcid[3]==&links[0].wcid);
    assert(!dev->mutex && !dev->status_lock);
    return 0;
}
"""


class PowerSaveTests(unittest.TestCase):
    def test_events_and_fallback(self):
        self.run_events(PS_CASES)

    def test_mlo_rx_expiry_renewed_sleep_and_rebind(self):
        self.run_events(ARBITRATION_CASES)

    def test_raw_ps_sources_filters_and_repeats(self):
        self.run_events(RAW_CASES)

    def test_fw_rxd_bounds_and_bitmap_trailers(self):
        self.run_events(FRAME_CASES)

    def run_events(self, cases):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            prepare(work)
            tx = (work / 'tx.c').read_text()
            ops = (work / 'mt7996/mac.c').read_text()
            self.assertIn('ieee80211_is_data_present(hdr->frame_control)', ops)
            self.assertIn('link_id == IEEE80211_LINK_UNSPECIFIED', ops)
            self.assertIn('mt7996_mlo_tx_link_id(dev, vif, sta, msta, tid)', ops)
            mcu = (work / 'mt7996/mcu.c').read_text()
            header = (work / 'mt7996/mcu.h').read_text()
            connac = (work / 'mt76_connac_mcu.h').read_text()
            self.assertIn('MCU_UNI_EVENT_PS_SYNC = 0x0d,', connac)
            self.assertIn('case MCU_UNI_EVENT_PS_SYNC:', mcu)
            debug = (work / 'mt7996/debugfs.c').read_text()
            radio = (work / 'mt7996/mt7996.h').read_text()
            definitions = (work / 'mt76_connac3_mac.h').read_text()
            mask = re.search(r'^#define MT_RXD0_LENGTH\s+GENMASK\(15, 0\)', definitions, re.M)
            self.assertIsNotNone(mask)
            stats = radio[radio.index('struct mt7996_ps_frame_stats {'):
                          radio.index('struct mt7996_dev {')]
            shim = r"""
typedef uint64_t u64;
typedef int atomic_t;
typedef uint64_t atomic64_t;
#define le32_to_cpu(v) (v)
#define atomic_set(p,v) (*(p)=(v))
#define atomic64_set(p,v) (*(p)=(v))
static bool match_chip=true;
#define is_mt7990(d) match_chip
"""
            pre = PRE.replace('struct mt7996_dev {', shim + mask[0] + '\n' + stats +
                              'struct mt7996_dev { struct mt7996_ps_frame_stats woe_ps_frame;')
            self.assertIn('wake_suppressed=%u', debug)
            self.assertIn('bm69_in7=%u bm69_bad7=%u', debug)
            self.assertIn('atomic_inc(&d->bm69_zero7);', mcu)
            self.assertIn('debugfs_create_file("woe_drop", 0400', debug)
            self.assertIn('debugfs_create_file("woe_ps", 0400', debug)
            self.assertIn('memset(msta_link->woe_ps_tag, 0,', (work / 'mt7996/main.c').read_text())
            self.assertIn('mt7996_mac_rx_pm(dev, link, ieee80211_has_pm(fc));', ops)
            init = (work / 'mt7996/init.c').read_text()
            self.assertIn('timer_setup(&dev->woe_ps_timer, mt7996_mac_ps_expire, 0);', init)
            self.assertIn('timer_shutdown_sync(&dev->woe_ps_timer);',
                          function(init, 'mt7996_unregister_device'))
            wire = header[header.index('struct mt7996_mcu_rxd {'):
                          header.index('struct mt7996_mcu_uni_event {')]
            wire += connac[connac.index('struct tlv {'):].split('} __packed;', 1)[0] + '} __packed;\n'
            wire += header[header.index('struct mt7996_mcu_ps_sync_event {'):
                           header.index('struct mt7996_mcu_thermal_notify {')]
            funcs = ''.join(function(tx, n) for n in
                            ('mt76_ps_schedule_sta', 'mt76_sta_ps_transition',
                             'mt76_wcid_unthrottle_ps_drain'))
            funcs += ''.join(function(ops, n) for n in
                             ('mt7996_mlo_link_awake', 'mt7996_sta_sync_mlo_ps',
                              'mt7996_ps_sync_fresh', 'mt7996_ps_retry_link',
                              'mt7996_woe_ps_binding', 'mt7996_mac_ps_update',
                              'mt7996_mac_rx_pm', 'mt7996_mac_ps_expire',
                              'mt7996_mac_twt_ps_release', 'mt7996_mac_reset_sta_ps'))
            funcs += function(mcu, 'mt7996_mcu_ps_transition') + function(mcu, 'mt7996_mcu_rx_ps_sync')
            for name in ('MCU_EVENT_EXT', 'MCU_UNI_EVENT_THERMAL'):
                value = re.search(r'\b'+name+r'\s*=\s*(0x[\da-fA-F]+)', connac)
                self.assertIsNotNone(value)
                funcs += f'#define {name} {value[1]}\n'
            funcs += r"""
static int ext_calls, frees;
#define mt7996_mcu_rx_ext_event(d,b) ((void)++ext_calls)
#define mt7996_mcu_rx_thermal_notify(d,b) ((void)0)
#define dev_kfree_skb(b) ((void)++frees)
"""
            funcs += function(mcu, 'mt7996_mcu_rx_unsolicited_event')
            setup = function(ops, 'mt7996_mac_add_twt_setup')
            # Run both branches of the actual synchronous TWT ADD transaction.
            funcs += r"""
#define mt7996_mcu_twt_agrt_update(...) (result)
static bool twt_add(struct mt7996_dev *dev, struct mt7996_sta_link *msta_link, int result)
{
    int flowid=1;
    struct {int list;} f={1}, *flow=&f;
""" + setup[setup.index('WRITE_ONCE(msta_link->twt.flowid_mask'):
            setup.index('setup_cmd = TWT_SETUP_CMD_ACCEPT;')] + r"""
    assert(flow->list && (msta_link->twt.flowid_mask & BIT(flowid)));
    return true;
unlock:
    assert(!flow->list && !(msta_link->twt.flowid_mask & BIT(flowid)));
    return false;
}
"""
            compile_run(work, pre + wire + funcs + cases)

    def run_tx(self, scenarios):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            prepare(work)
            tx = (work / 'tx.c').read_text()
            self.assertEqual(tx.count('mt76_ps_tx_complete(dev, wcid);'), 2)
            self.assertIn('MT_DRV_HW_PS_BUFFERING,', (work / 'mt7996/mmio.c').read_text())
            funcs = function((work / 'mt76.h').read_text(), 'mt76_queue_is_zte_woe_tx')
            funcs += ''.join(function(tx, name) for name in
                            ('mt76_ps_schedule_sta', 'mt76_sta_ps_transition',
                             'mt76_tx_accounting_wcid', 'mt76_wcid_ps_throttled',
                             'mt76_ps_tx_complete',
                             'mt76_txq_send_burst', 'mt76_txq_schedule_list',
                             'mt76_txq_schedule'))
            compile_run(work, PRE + aql() + '#define __mt76_tx_queue_skb queue_stub\n' +
                        funcs + scenarios)

    def test_sleeping_airtime_and_queue_fairness(self):
        self.run_tx(QUEUE_CASES)

    def test_woe_batch_kicks_and_scheduler_budget(self):
        self.run_tx(BATCH_CASES)

    def test_ps_drain_inflight_window_and_disassoc_safety(self):
        cases = r"""
static u8 hdr_bytes[32];
static int submit_real(struct mt76_phy *p, struct mt76_queue *q, int id,
                       struct sk_buff *s, struct mt76_wcid *w,
                       struct ieee80211_sta *sta)
{
    (void)p; (void)q; (void)id; (void)sta;
    if (s->err)
        return s->err;
    mt76_tx_status_skb_add(dev, w, s);
    return 0;
}
int main(void)
{
    struct mt76_wcid *a = &links[0].wcid, *b = &links[1].wcid;
    struct sk_buff noack = {.data = hdr_bytes, .tx = {.tx_time_est = 4, .flags = IEEE80211_TX_CTL_NO_ACK}};
    struct sk_buff norm = {.data = hdr_bytes, .tx = {.tx_time_est = 4}};
    bool stop = false;
    int budget = 64;

    init();
    dev->hw = &hw;
    ops.tx_queue_skb = submit_real;
    rcu_read_lock();
    /* 1. Pre-increment + rollback on tx_queue_skb < 0. */
    norm.err = -1;
    assert(__mt76_tx_queue_skb(&phy[0], 0, &norm, a, a->peer, &stop) < 0);
    assert(a->host_inflight == 0 && !stop);
    norm.err = 0;

    /* 2. MT_TX_CB_HOST_INFLIGHT set before NO_ACK early return & survives disassoc (wcid->sta=0). */
    assert(!__mt76_tx_queue_skb(&phy[0], 0, &noack, a, a->peer, &stop));
    assert(a->host_inflight == 1 && (noack.tx.cb.flags & MT_TX_CB_HOST_INFLIGHT));
    a->sta = 0;
    mt76_tx_check_host_inflight(dev, a, &noack);
    assert(a->host_inflight == 0);
    a->sta = 1;

    /* 3. Burst *stop prevents overshoot at ps_inflight_limit=8 (not 64). */
    assert(!mt76_wcid_set_ps_inflight_limit(dev, a, 8));
    for (int i = 0; i < 8; i++) {
        stop = false;
        assert(!__mt76_tx_queue_skb(&phy[0], 0, &norm, a, a->peer, &stop));
        assert(stop == (i == 7));
    }
    assert(a->host_inflight == 8);

    /* 4. Throttled STA A yields AC to awake STA B without pinning DRR. */
    txq[0].pending = 10; txq[1].pending = 5;
    ready[0] = &txq[0]; ready[1] = &txq[1]; next = 0; returned = 0;
    assert(mt76_txq_schedule_list(&phy[0], AC0, &budget) == 5);
    assert(test_bit(MT_WCID_FLAG_PS_DRAIN_THROTTLED, &a->flags));
    assert(txq[0].pending == 10 && txq[1].pending == 0 && returned == 1);

    /* 5. Hysteresis re-arm (limit=8 -> hyst=4 -> rearms once at pending==4, not at 7..5). */
    for (int i = 0; i < 3; i++) {
        mt76_tx_check_host_inflight(dev, a, &norm);
        assert(test_bit(MT_WCID_FLAG_PS_DRAIN_THROTTLED, &a->flags) && txq[0].scheduled == 0);
    }
    mt76_tx_check_host_inflight(dev, a, &norm);
    assert(a->host_inflight == 4 && !test_bit(MT_WCID_FLAG_PS_DRAIN_THROTTLED, &a->flags));
    assert(txq[0].scheduled == 1);

    /* 6. Unstick on limit clear (returns true, unthrottle reschedules queues). */
    a->host_inflight = 8;
    ready[0] = &txq[0]; ready[1] = NULL; next = 0;
    assert(mt76_txq_schedule_list(&phy[0], AC0, &budget) == 0);
    assert(test_bit(MT_WCID_FLAG_PS_DRAIN_THROTTLED, &a->flags));
    assert(mt76_wcid_set_ps_inflight_limit(dev, a, 0) == true);
    assert(!test_bit(MT_WCID_FLAG_PS_DRAIN_THROTTLED, &a->flags));
    rcu_read_unlock();
    mt76_wcid_unthrottle_ps_drain(dev, a->idx);
    assert(txq[0].scheduled == 2);

    /* 7. MLO def_wcid shared accounting across links (b completes a's frame). */
    rcu_read_lock();
    a->host_inflight = 0; b->host_inflight = 0; b->def_wcid = a; a->def_wcid = a;
    assert(!__mt76_tx_queue_skb(&phy[0], 0, &norm, b, b->peer, NULL));
    assert(a->host_inflight == 1 && b->host_inflight == 0);
    mt76_tx_check_host_inflight(dev, a, &norm);
    assert(a->host_inflight == 0);
    rcu_read_unlock();
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            prepare(work)
            tx = (work / 'tx.c').read_text()
            funcs = function((work / 'mt76.h').read_text(), 'mt76_queue_is_zte_woe_tx')
            funcs += ''.join(function(tx, name) for name in
                             ('mt76_ps_schedule_sta', 'mt76_sta_ps_transition',
                              'mt76_tx_accounting_wcid',
                              'mt76_wcid_ps_throttled',
                              'mt76_wcid_set_ps_inflight_limit',
                              'mt76_wcid_unthrottle_ps_drain',
                              'mt76_ps_tx_complete',
                              'mt76_tx_status_skb_add',
                              'mt76_tx_check_host_inflight',
                              '__mt76_tx_queue_skb',
                              'mt76_txq_send_burst',
                              'mt76_txq_schedule_list'))
            compile_run(work, PRE + aql() + funcs + cases)

    def test_mlo_accounting_and_unpublish(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            prepare(work)
            tx = (work / 'tx.c').read_text()
            main = (work / 'mt7996/main.c').read_text()
            self.assertIn('.sta_pre_rcu_remove = mt7996_sta_pre_rcu_remove,', main)
            funcs = ''.join(function(tx, name) for name in
                            ('mt76_ps_schedule_sta', 'mt76_sta_ps_transition',
                             'mt76_tx_accounting_wcid', 'mt76_wcid_ps_throttled',
                             'mt76_ps_tx_complete',
                             'mt76_tx_check_non_aql', '__mt76_tx_queue_skb'))
            funcs += function(main, 'mt7996_sta_pre_rcu_remove')
            compile_run(work, PRE + funcs + CROSS_CASES)

    def test_mlo_asymmetric_ps_and_link_selection(self):
        cases = r"""
int main(void)
{
    struct ieee80211_vif vif = {.active_links = BIT(0) | BIT(1)};
    struct mt7996_sta *msta;
    struct mt7996_sta_link *def, *sec;
    struct ieee80211_sta *sta;
    int budget = 64;

    /* 1. iPhone asymmetric MLO PS scenario:
     *    deflink = 2.4 GHz (link_id=0, phy_idx=0, wcid=5),
     *    seclink = 5 GHz   (link_id=1, phy_idx=1, wcid=9).
     */
    init();
    sta = &stas[1].sta;
    sta->mlo = true;
    sta->valid_links = BIT(0) | BIT(1);
    msta = (struct mt7996_sta *)sta->drv_priv;
    def = &msta->deflink;
    sec = &links[2];
    msta->deflink_id = 0;
    msta->seclink_id = 1;
    msta->link[0] = def;
    msta->link[1] = sec;
    def->wcid = (struct mt76_wcid){
        .def_wcid = &def->wcid, .sta = true, .link_valid = true,
        .peer = sta, .idx = 5, .phy_idx = MT_BAND0, .link_id = 0,
    };
    sec->wcid = (struct mt76_wcid){
        .def_wcid = &def->wcid, .sta = true, .link_valid = true,
        .peer = sta, .idx = 9, .phy_idx = MT_BAND1, .link_id = 1,
    };
    dev->wcid[5] = &def->wcid;
    dev->wcid[9] = &sec->wcid;
    mtxq[1].wcid = 5;
    txq[1].pending = 5;
    txq[1].vif = &vif;

    /* Both links awake: MLO_AWAKE=1, ALL TIDs (including odd TIDs 1/3/5/7)
     * prefer the 5 GHz seclink (1) instead of sending DSCP CS3/EF/CS5/CS7 to 2.4G. */
    rcu_read_lock();
    mt7996_sta_sync_mlo_ps(&chip, sta);
    assert(test_bit(MT_WCID_FLAG_MLO_AWAKE, &def->wcid.flags));
    for (u8 tid = 0; tid < 8; tid++)
        assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, tid) == 1);
    assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, 3) == 1);
    assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, 5) == 1);
    assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, 7) == 1);

    /* 2.4G deflink sleeps while 5G seclink stays awake (exact iPhone #109 case):
     * MLO_AWAKE stays 1, full burst admitted even with aql_tx_pending > 0,
     * all TIDs steer to awake 5G seclink (1), and awake completions do NOT
     * spuriously reschedule all TXQs.
     */
    mt7996_mac_ps_update(&chip, def, true, true);
    assert(test_bit(MT_WCID_FLAG_PS, &def->wcid.flags));
    assert(!test_bit(MT_WCID_FLAG_PS, &sec->wcid.flags));
    assert(test_bit(MT_WCID_FLAG_MLO_AWAKE, &def->wcid.flags));
    assert(!mt76_wcid_ps_throttled(dev, &def->wcid));
    for (u8 tid = 0; tid < 8; tid++)
        assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, tid) == 1);
    stas[1].airtime[0].aql_tx_pending = 64;
    txq[1].scheduled = 0;
    ready[0] = &txq[1]; ready[1] = NULL; next = 0; enqueued = 0; dma.kicks = 0;
    assert(mt76_txq_schedule_list(&phy[0], AC0, &budget) == 5);
    assert(enqueued == 5 && txq[1].pending == 0);
    mt76_ps_tx_complete(dev, &sec->wcid);
    assert(txq[1].scheduled == 0);

    /* 5G seclink sleeps while 2.4G deflink is awake -> ALL TIDs fall back to 2.4G (0). */
    mt7996_mac_ps_update(&chip, def, false, true);
    mt7996_mac_ps_update(&chip, sec, true, true);
    assert(test_bit(MT_WCID_FLAG_MLO_AWAKE, &def->wcid.flags));
    for (u8 tid = 0; tid < 8; tid++)
        assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, tid) == 0);
    mt7996_mac_ps_update(&chip, def, true, true);
    txq[1].scheduled = 0;

    /* Now both links asleep -> MLO_AWAKE clears 1->0,
     * TXQ throttles strictly to 1 pkt (blocked when aql_tx_pending > 0),
     * completion re-arms TXQ, and link selector returns deflink (0) for TIM.
     */
    assert(!test_bit(MT_WCID_FLAG_MLO_AWAKE, &def->wcid.flags));
    assert(mt76_wcid_ps_throttled(dev, &def->wcid));
    assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, 0) == 0);
    txq[1].pending = 5; next = 0; enqueued = 0; dma.kicks = 0;
    assert(mt76_txq_schedule_list(&phy[0], AC0, &budget) == 0);
    stas[1].airtime[0].aql_tx_pending = 0;
    next = 0; enqueued = 0; dma.kicks = 0;
    assert(mt76_txq_schedule_list(&phy[0], AC0, &budget) == 1);
    assert(enqueued == 1 && txq[1].pending == 4);
    mt76_ps_tx_complete(dev, &sec->wcid);
    assert(txq[1].scheduled == 1);

    /* 5G seclink wakes while 2.4G deflink stays asleep -> MLO_AWAKE flips 0->1,
     * unthrottles & schedules TXQ (1->2 per-link wake, 2->3 post-MLO_AWAKE
     * unthrottle), and full burst drains immediately!
     */
    mt7996_mac_ps_update(&chip, sec, false, true);
    assert(test_bit(MT_WCID_FLAG_MLO_AWAKE, &def->wcid.flags));
    assert(txq[1].scheduled == 3);
    next = 0; enqueued = 0; dma.kicks = 0;
    assert(mt76_txq_schedule_list(&phy[0], AC0, &budget) == 4);
    assert(enqueued == 4 && txq[1].pending == 0);

    /* Guardrails: inactive vif link or teardown falls back to deflink_id. */
    vif.active_links = BIT(0);
    assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, 0) == 0);
    vif.active_links = BIT(0) | BIT(1);
    sec->wcid.sta_disabled = true;
    assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, 0) == 0);
    mt7996_sta_sync_mlo_ps(&chip, sta);
    assert(!test_bit(MT_WCID_FLAG_MLO_AWAKE, &def->wcid.flags));
    sec->wcid.sta_disabled = false;

    /* 2. Reverse scenario: deflink=5G (bound WOE, link_id=0), seclink=2.4G (link_id=1).
     *    5G RX-PM fast gate puts deflink to sleep without touching 2.4G; MLO_AWAKE
     *    stays 1 and all TIDs steer to awake 2.4G seclink!
     */
    def->wcid.phy_idx = MT_BAND1;
    sec->wcid.phy_idx = MT_BAND0;
    clear_bit(MT_WCID_FLAG_PS, &def->wcid.flags);
    clear_bit(MT_WCID_FLAG_PS, &sec->wcid.flags);
    mt7996_sta_sync_mlo_ps(&chip, sta);
    for (u8 tid = 0; tid < 8; tid++)
        assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, tid) == 0);
    def->woe_vport = 20;
    rcu_read_unlock();
    mt7996_woe_ps_binding(&chip, def, true);
    assert(def->woe_pm_fallback);
    rcu_read_lock();
    mt7996_mac_ps_update(&chip, def, true, false); /* instant RX-PM on bound 5G */
    assert(test_bit(MT_WCID_FLAG_PS, &def->wcid.flags));
    assert(!test_bit(MT_WCID_FLAG_PS, &sec->wcid.flags));
    assert(test_bit(MT_WCID_FLAG_MLO_AWAKE, &def->wcid.flags));
    for (u8 tid = 0; tid < 8; tid++)
        assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, tid) == 1);

    /* 3. Single-link STA (!sta->mlo) never sets MT_WCID_FLAG_MLO_AWAKE. */
    mt7996_sta_sync_mlo_ps(&chip, &stas[0].sta);
    assert(!test_bit(MT_WCID_FLAG_MLO_AWAKE, &mstas[0].deflink.wcid.flags));
    assert(!test_bit(MT_WCID_FLAG_MLO_AWAKE, &links[0].wcid.flags));
    rcu_read_unlock();

    /* SER reset clears PS on all links and restores MLO_AWAKE on dual-link MLO. */
    mt7996_mac_reset_sta_ps(&chip);
    assert(!test_bit(MT_WCID_FLAG_PS, &def->wcid.flags));
    assert(test_bit(MT_WCID_FLAG_MLO_AWAKE, &def->wcid.flags));
    assert(!in_rcu && !in_bh);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            prepare(work)
            tx = (work / 'tx.c').read_text()
            ops = (work / 'mt7996/mac.c').read_text()
            self.assertIn('ieee80211_is_data_present(hdr->frame_control)', ops)
            self.assertIn('link_id == IEEE80211_LINK_UNSPECIFIED', ops)
            self.assertIn('mt7996_mlo_tx_link_id(dev, vif, sta, msta, tid)', ops)
            funcs = function((work / 'mt76.h').read_text(), 'mt76_queue_is_zte_woe_tx')
            funcs += ''.join(function(tx, name) for name in
                             ('mt76_ps_schedule_sta', 'mt76_sta_ps_transition',
                              'mt76_tx_accounting_wcid', 'mt76_wcid_ps_throttled',
                              'mt76_wcid_unthrottle_ps_drain', 'mt76_ps_tx_complete',
                              'mt76_txq_send_burst', 'mt76_txq_schedule_list'))
            funcs += ''.join(function(ops, name) for name in
                             ('mt7996_mlo_link_awake', 'mt7996_sta_sync_mlo_ps',
                              'mt7996_ps_sync_fresh', 'mt7996_ps_retry_link',
                              'mt7996_woe_ps_binding', 'mt7996_mac_ps_update',
                              'mt7996_mac_reset_sta_ps',
                              'mt7996_mlo_link_usable', 'mt7996_mlo_tx_link_id'))
            compile_run(work, PRE + aql() + '#define __mt76_tx_queue_skb queue_stub\n' +
                        funcs + cases)

    def test_patch232_all_tids_prefer_awake_5g_and_patch900_removed(self):
        """Always-on host regression test for P0-2 (patch 232) and removal of patch 900."""
        p232 = (PATCHES / '232-mt76-mt7996-mlo-asymmetric-ps-and-link-select.patch').read_text()
        self.assertNotIn('tid % 2) ? low_id : high_id', p232)
        added_mac = '\n'.join(
            ln[1:] for ln in p232.split('+++ b/mt7996/mac.c', 1)[1].split('--- a/mt7996/main.c', 1)[0].splitlines()
            if ln.startswith((' ', '+')) and not ln.startswith('+++')
        )
        funcs = ''.join(function(added_mac, n) for n in ('mt7996_mlo_link_usable', 'mt7996_mlo_tx_link_id'))
        driver_test = r"""
int main(void)
{
    struct ieee80211_vif vif = {.active_links = BIT(0) | BIT(1)};
    struct ieee80211_sta *sta;
    struct mt7996_sta *msta;
    struct mt7996_sta_link *def, *sec;

    init();
    sta = &stas[1].sta;
    sta->mlo = true;
    sta->valid_links = BIT(0) | BIT(1);
    msta = (struct mt7996_sta *)sta->drv_priv;
    def = &msta->deflink;
    sec = &links[2];
    msta->deflink_id = 0;
    msta->seclink_id = 1;
    msta->link[0] = def;
    msta->link[1] = sec;
    def->wcid = (struct mt76_wcid){
        .def_wcid = &def->wcid, .sta = true, .link_valid = true,
        .peer = sta, .idx = 5, .phy_idx = MT_BAND0, .link_id = 0,
    };
    sec->wcid = (struct mt76_wcid){
        .def_wcid = &def->wcid, .sta = true, .link_valid = true,
        .peer = sta, .idx = 9, .phy_idx = MT_BAND1, .link_id = 1,
    };
    dev->wcid[5] = &def->wcid;
    dev->wcid[9] = &sec->wcid;

    rcu_read_lock();
    /* Both awake: every TID (0..7, including odd 3/5/7) uses 5 GHz (link 1). */
    for (u8 tid = 0; tid < 8; tid++)
        assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, tid) == 1);

    /* 5 GHz asleep: every TID falls back to awake 2.4 GHz (link 0). */
    set_bit(MT_WCID_FLAG_PS, &sec->wcid.flags);
    for (u8 tid = 0; tid < 8; tid++)
        assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, tid) == 0);
    clear_bit(MT_WCID_FLAG_PS, &sec->wcid.flags);

    /* 2.4 GHz asleep: every TID stays on awake 5 GHz (link 1). */
    set_bit(MT_WCID_FLAG_PS, &def->wcid.flags);
    for (u8 tid = 0; tid < 8; tid++)
        assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, tid) == 1);
    clear_bit(MT_WCID_FLAG_PS, &def->wcid.flags);

    /* Reverse band mapping (deflink=5G link 0, seclink=2.4G link 1). */
    def->wcid.phy_idx = MT_BAND1;
    sec->wcid.phy_idx = MT_BAND0;
    for (u8 tid = 0; tid < 8; tid++)
        assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, tid) == 0);
    set_bit(MT_WCID_FLAG_PS, &def->wcid.flags);
    for (u8 tid = 0; tid < 8; tid++)
        assert(mt7996_mlo_tx_link_id(&chip, &vif, sta, msta, tid) == 1);
    rcu_read_unlock();
    return 0;
}
"""
        p900_path = MT76 / 'patches/900-mt76-reduce-rx-reorder-timeout.patch'
        self.assertFalse(p900_path.exists(), f'Removed patch must not exist: {p900_path}')
        for patch in (MT76 / 'patches').glob('*.patch'):
            self.assertNotIn(
                'mt76_aggr_tid_to_timeo',
                patch.read_text(),
                f'Upstream mt76 RX BA reorder timeout must stay unaltered ({patch.name})',
            )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            compile_run(work, PRE + funcs + driver_test)


if __name__ == '__main__':
    unittest.main()
