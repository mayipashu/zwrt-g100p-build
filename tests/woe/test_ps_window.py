# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual PS pressure / status probe code independently of the radio."""
from pathlib import Path
import os
import re
import shlex
import subprocess
import tempfile
import unittest

BASE = Path(__file__).resolve().parents[2]
PATCH384, = (BASE / 'package/kernel/mac80211/patches/subsys').glob('384-*.patch')
PATCH385, = (BASE / 'package/kernel/mac80211/patches/subsys').glob('385-*.patch')


def apply_385_text(base_text, rel_path):
    block = PATCH385.read_text().split(f'+++ b/{rel_path}\n', 1)[1]
    delta = block.split('\n--- a/', 1)[0]
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / 'f'
        p.write_text(base_text)
        subprocess.run(['patch', '-f', '-F', '0', '-s', 'f'], cwd=tmp,
                       input=delta + '\n', text=True, check=True)
        return p.read_text()


ROWS384 = '\n'.join(r[1:] for r in PATCH384.read_text().splitlines()
                    if r.startswith('+') and not r.startswith('+++'))
ROWS385 = '\n'.join(r[1:] for r in PATCH385.read_text().splitlines()
                    if r.startswith('+') and not r.startswith('+++'))
WINDOW = re.search(r'struct ieee80211_sta_ps_window \{.*?^\};',
                   ROWS384, re.S | re.M)[0]
assert 'bool pressure, critical_pressure, air;' in ROWS385
WINDOW = WINDOW.replace('bool pressure, air;', 'bool pressure, critical_pressure, air;')
CODE_BASE = re.search(r'^void ieee80211_sta_ps_window\([^;]*?\)\n\{.*?^\}',
                      ROWS384, re.S | re.M)[0]
assert 'window->critical_pressure = used >= capacity - capacity / 8 ||' in ROWS385
CODE = CODE_BASE.replace(
    'window->air = false;',
    'window->critical_pressure = used >= capacity - capacity / 8 ||\n'
    '\t\t\t\t    (used && ps_hold_pressure());\n'
    '\twindow->air = false;'
)
WAKE_FN = re.search(r'^void ieee80211_sta_ps_wake_state\([^;]*?\)\n\{.*?^\}',
                    ROWS385, re.S | re.M)[0]
FENCE = ROWS385[ROWS385.index('static bool ps_flow_before('):
                ROWS385.index('EXPORT_SYMBOL_GPL(ieee80211_sta_ps_before);')]
PROBE_BASE = ROWS384[ROWS384.index('if (from_hold && airtime'):ROWS384.rindex('void ieee80211_sta_ps_window(')]
assert 'READ_ONCE(tx.sta->ps_awake_probe) &&' in ROWS385
PROBE = PROBE_BASE.replace('!READ_ONCE(tx.sta->ps_aql_limit)', 'READ_ONCE(tx.sta->ps_awake_probe)')

PRE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <limits.h>
typedef uint32_t u32;
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
#define READ_ONCE(v) (v)
#define WRITE_ONCE(x,v) ((x)=(v))
#define atomic_read(p) (*(p))
#define IEEE80211_NUM_ACS 4
#define IEEE80211_TX_CTL_NO_ACK 2u
#define IEEE80211_TX_CTL_REQ_TX_STATUS 8u
#define time_after_eq(a,b) ((long)((a)-(b)) >= 0)
#define msecs_to_jiffies(n) (((n) + 9)/10)
static unsigned long jiffies;
struct ieee80211_ps_hold {
    u32 added,taken,cur,slow_estimates,probes;
    unsigned long next_probe;
    bool low;
};
typedef u32 codel_time_t;
#define IEEE80211_NUM_TIDS 16
#define codel_time_before_eq(a,b) ((int32_t)((a)-(b))<=0)
#define codel_skb_time_func(s) ((s)->at)
#define skb_peek(q) (*(q))
#define skb_queue_walk(q,s) for ((s)=*(q);(s);(s)=(s)->next)
#define list_for_each_entry(f,h,link) for ((f)=(h)->first;(f);(f)=(f)->link)
#define to_txq_info(q) ((q)->info)
struct sk_buff {u32 at;struct sk_buff *next;};
struct fq_flow {struct sk_buff *queue;struct fq_flow *flowchain;};
struct list_head {struct fq_flow *first;};
struct txq_info {
    struct {struct list_head new_flows,old_flows;} tin;
    struct sk_buff *frags,*hold;
};
struct ieee80211_txq {struct txq_info *info;};
struct ieee80211_sta {struct ieee80211_txq *txq[IEEE80211_NUM_TIDS];};
struct radio {u32 hold_used;struct fq {int lock;} fq;};
struct sta_info {
    struct ieee80211_sta sta;
    struct ieee80211_ps_hold hold;
    struct radio *local;
    struct { int aql_tx_pending; } airtime[4];
    u32 hold_epoch,ps_aql_limit;
    bool ps_hold_active, ps_awake_probe;
};
static bool pressure;
static bool ps_hold_pressure(void) {return pressure;}
static u32 ps_hold_capacity(void) {return 1000;}
struct fake_fq {int lock;} queue;
static void spin_lock_bh(int *l) {assert(!*l);*l=1;}
static void spin_unlock_bh(int *l) {assert(*l);*l=0;}
"""

FN = r"""
static u32 estimate(struct sta_info *sta, u32 hold_epoch, bool from_hold,
                    u32 airtime, u32 flags) {
    struct {struct sta_info *sta;} tx={sta};
    struct {u32 flags;} control={flags}, *info=&control;
    struct fake_fq *fq=&queue;
    REPLACE_PROBE
    assert(!fq->lock);
    return info->flags;
}
"""

CASES = r"""
int main(void) {
    struct radio r={0};
    struct sta_info a={.local=&r,.hold_epoch=5,.ps_hold_active=true};
    struct sta_info b={.local=&r,.hold_epoch=6,.ps_hold_active=true};
    struct ieee80211_sta_ps_window z;
    /* Other TIDs and even a newer head in a different flow can run ahead
     * of the last old packet. Check equality and clock wrap as well. */
    struct sk_buff fresh={.at=2},old={.at=UINT32_MAX};
    struct fq_flow flow={.queue=&old},first={.queue=&fresh,.flowchain=&flow};
    struct txq_info txqi={.tin.old_flows.first=&first};
    struct ieee80211_txq txq={&txqi};
    a.sta.txq[15]=&txq;
    assert(ieee80211_sta_ps_before(&a.sta,UINT32_MAX) && !r.fq.lock);
    assert(!ieee80211_sta_ps_before(&b.sta,UINT32_MAX));
    flow.queue=&fresh;
    assert(!ieee80211_sta_ps_before(&a.sta,UINT32_MAX));
    txqi.frags=&fresh; fresh.next=&old;
    assert(ieee80211_sta_ps_before(&a.sta,0));
    fresh.next=NULL;
    assert(!ieee80211_sta_ps_before(&a.sta,0) && !r.fq.lock);
    a.hold.added=125;a.hold.taken=25;a.hold.cur=100;
    r.hold_used=749;
    ieee80211_sta_ps_window(&a.sta,&z);
    assert(z.added==125 && z.taken==25 && z.queued==100 && !z.pressure && !z.air);
    for (unsigned i=0;i<4;i++) {
        a.airtime[i].aql_tx_pending=1;
        ieee80211_sta_ps_window(&a.sta,&z); assert(z.air);
        ieee80211_sta_ps_window(&b.sta,&z); assert(!z.air && !z.queued);
        a.airtime[i].aql_tx_pending=0;
    }
    r.hold_used=750;ieee80211_sta_ps_window(&a.sta,&z);assert(z.pressure && !z.critical_pressure);
    r.hold_used=874;ieee80211_sta_ps_window(&a.sta,&z);assert(z.pressure && !z.critical_pressure);
    r.hold_used=875;ieee80211_sta_ps_window(&a.sta,&z);assert(z.pressure && z.critical_pressure);
    r.hold_used=1;a.hold.low=true;ieee80211_sta_ps_window(&a.sta,&z);assert(!z.pressure && !z.critical_pressure);
    ieee80211_sta_ps_window(&b.sta,&z);assert(!z.pressure && !z.critical_pressure);
    pressure=true;ieee80211_sta_ps_window(&b.sta,&z);assert(z.pressure && z.critical_pressure);
    r.hold_used=0;ieee80211_sta_ps_window(&a.sta,&z);assert(!z.pressure && !z.critical_pressure);
    jiffies=ULONG_MAX-4;
    /* Sleeping STA (ps_aql_limit=1200, awake_probe=false) never probes. */
    a.ps_aql_limit=1200;
    ieee80211_sta_ps_wake_state(&a.sta,false);
    assert(!estimate(&a,5,true,2036,0));
    /* Awake wake-drain keeps ps_aql_limit=1200 while probing slow frames <=1/100ms. */
    ieee80211_sta_ps_wake_state(&a.sta,true);
    ieee80211_sta_ps_wake_state(&b.sta,true);
    assert(!estimate(&a,5,false,2036,0));
    assert(!estimate(&a,5,true,1199,0));
    assert(!estimate(&a,4,true,2036,0));
    assert(estimate(&a,5,true,2036,2)==2);
    assert(estimate(&a,5,true,2036,8)==8 && !a.hold.probes);
    a.ps_hold_active=false;assert(!estimate(&a,5,true,2036,0));
    a.ps_hold_active=true;
    assert(estimate(&a,5,true,2036,1)==9 && a.hold.probes==1 && a.ps_aql_limit==1200);
    assert(estimate(&b,6,true,1200,0)==8 && b.hold.probes==1);
    for(unsigned i=0;i<10;i++,jiffies++)assert(!estimate(&a,5,true,2036,0));
    assert(estimate(&a,5,true,2036,0)==8 && a.hold.probes==2);
    /* Re-sleep disables wake probing immediately even past 100ms. */
    jiffies+=20;
    ieee80211_sta_ps_wake_state(&a.sta,false);
    assert(!estimate(&a,5,true,2036,0) && a.hold.probes==2);
    return 0;
}
"""


class PowerWindowTests(unittest.TestCase):
    def test_feedback_and_pressure(self):
        cc = shlex.split(os.environ.get('HOSTCC') or 'cc')
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / 'run'
            program = PRE + WINDOW + '\n' + WAKE_FN + '\n' + CODE + '\n' + FENCE + FN.replace('REPLACE_PROBE', PROBE) + CASES
            subprocess.run(cc + ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                                 '-x', 'c', '-', '-o', str(binary)], input=program,
                           cwd=folder, text=True, check=True)
            subprocess.run([binary], cwd=folder, check=True, timeout=5)


if __name__ == '__main__':
    unittest.main()
