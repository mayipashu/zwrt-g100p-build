# SPDX-License-Identifier: GPL-2.0-only
"""Run the real patched algorithms with a host lock/timer and list harness."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

if __package__:
    from .replay import NET, SEC, replay
else:
    from replay import NET, SEC, replay


def region(src, start, end):
    i = src.index(start)
    return src[i:src.index(end, i)]


class VendorKernels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.checked = replay(cls.root)
        cls.sec = (cls.root / SEC).read_text()
        cls.flow = (cls.root / NET / 'zx279133-offload.c').read_text()
        cls.host = (cls.root / NET / 'zx279133-host.c').read_text()
        cls.api = (cls.root / NET / 'zx279133-offload-api.c').read_text()

    def run_c(self, src):
        if not shutil.which('clang'):
            self.skipTest('requires clang')
        binary = self.root / 'run'
        subprocess.run(['clang', '-std=gnu11', '-Wall', '-Werror', '-x', 'c',
                        '-o', binary, '-'], input=src, text=True, check=True)
        subprocess.run([binary], check=True)

    def test_series_dry_run_and_lifetimes(self):
        self.assertEqual([p[:3] for p in self.checked], ['259', '749'])
        summary = region(self.api, 'static ssize_t offload_summary_show', 'static DEVICE_ATTR_RO(offload_summary)')
        self.assertIn('version=1 ready=%u generation=%llu zcam_used=%u zcam_capacity=%u', summary)
        self.assertNotIn('xa_for_each', summary)
        self.assertEqual(self.host.count('atomic_inc(&manager->zcam_occupied)'), 1)
        self.assertEqual(self.host.count('atomic_dec(&manager->zcam_occupied)'), 1)
        self.assertIn('test_and_clear_bit(zx279133_zcam_slot', self.host)
        self.assertIn('bpool_idle_timeout_ms = 120000;', self.sec)
        self.assertRegex(self.sec, r'#define\s+ZX_BOUNCE_POOL_DEF_SLOTS\s+128')
        shutdown = region(self.sec, 'static void zx_bpool_shutdown', 'static int zx_bpool_alloc')
        for cancel in ['cancel_delayed_work_sync', 'cancel_work_sync']:
            self.assertLess(shutdown.index('bpool_removing, true'), shutdown.index(cancel))
            self.assertLess(shutdown.index(cancel), shutdown.index('zx_bpool_destroy_locked'))
        add = region(self.flow, 'static int zx279133_flow_replace(', 'static void zx279133_flow_entry_unindex(')
        self.assertLess(add.index('zx279133_wan_index(offload, entry);'), add.index('zx279133_flow_table_write('))
        self.assertIn('out_clear_ikey:\n\tzx279133_wan_unindex(entry);', add)
        remove = region(self.flow, '/* Take one entry out of the hardware', 'static int zx279133_flow_destroy')
        self.assertLess(remove.index('zx279133_flow_entry_hw_clear'), remove.index('zx279133_wan_unindex'))
        self.assertLess(remove.index('zx279133_wan_unindex'), remove.index('zte_nppt_wanid_put'))
        self.assertIn('static_assert(sizeof(struct hlist_node) * 2 <= 32)', self.flow)

    def test_idle_deadline_rollback_and_busy(self):
        self.run_c(r'''
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
static unsigned long jiffies, pending;
static unsigned int bpool_idle_timeout_ms = 120000;
enum { ZX_BPOOL_UNINIT, ZX_BPOOL_READY, ZX_BPOOL_RELEASING };
struct zx279133_ipsec_dev {
    unsigned long bpool_idle_since, bpool_fail_jiffies, bpool_src_bytes;
    int bpool_state, bpool_in_use, bpool_total_slots, bpool_free_count;
    bool bpool_removing;
    int bpool_releases, bpool_lock, bpool_mutex;
};
#define READ_ONCE(a) (a)
#define atomic_read(p) (*(p))
#define atomic_set(p,n) (*(p)=(n))
#define atomic64_inc(p) (++*(p))
#define mutex_lock(p) assert(++*(p) == 1)
#define mutex_unlock(p) assert(--*(p) == 0)
#define spin_lock_irqsave(p, f) do { f=0; mutex_lock(p); } while (0)
#define spin_unlock_irqrestore(p, f) do { (void)f; mutex_unlock(p); } while (0)
#define lockdep_assert_held(p) assert(*(p) == 1)
#define time_before(a,b) ((long)((a)-(b)) < 0)
#define msecs_to_jiffies(n) (n)
#define delayed_work_pending(p) (pending != 0)
#define schedule_delayed_work(p,n) do { if (!pending) pending = (n); } while(0)
#define dev_info(dev, fmt, bytes) ((void)(bytes))
#define ZX_BOUNCE_SLOT_SIZE 20480
static void zx_bpool_destroy_locked(struct zx279133_ipsec_dev *p) {
    assert(p->bpool_mutex && !p->bpool_lock && !p->bpool_in_use);
    assert(p->bpool_state == ZX_BPOOL_RELEASING);
}
''' + region(self.sec, 'static void zx_bpool_mark_idle_locked', 'static int zx_bpool_set_timeout') +
            region(self.sec, 'static int zx_bpool_release_idle(', 'static void zx_bpool_idle_work_fn') + r'''
int main(void) {
    struct zx279133_ipsec_dev p = {.bpool_state=ZX_BPOOL_READY, .bpool_total_slots=128,
                                   .bpool_free_count=128, .bpool_lock=1};
    zx_bpool_mark_idle_locked(&p);
    assert(pending==120000);
    jiffies=119999;
    zx_bpool_mark_idle_locked(&p);
    p.bpool_lock=0;
    pending=0;
    jiffies=120000;
    assert(!zx_bpool_release_idle(&p,true) && pending==119999);
    jiffies=239999;
    pending=0;
    p.bpool_in_use=1;
    assert(zx_bpool_release_idle(&p,true)==-EBUSY);
    p.bpool_in_use=0;
    p.bpool_free_count--;
    assert(zx_bpool_release_idle(&p,true)==-EBUSY);
    p.bpool_free_count++;
    bpool_idle_timeout_ms=0;
    assert(!zx_bpool_release_idle(&p,true) && !p.bpool_releases);
    bpool_idle_timeout_ms=120000;
    p.bpool_removing=true;
    assert(!zx_bpool_release_idle(&p,true) && !p.bpool_releases && !pending);
    p.bpool_removing=false;
    assert(!zx_bpool_release_idle(&p,true) && p.bpool_releases==1);
    assert(!zx_bpool_release_idle(&p,true) && p.bpool_releases==1);
    p.bpool_state=ZX_BPOOL_READY;
    bpool_idle_timeout_ms=0;
    assert(!zx_bpool_release_idle(&p,false) && p.bpool_releases==2);
}
''')

    def test_shared_profile_vlan_session_and_quarantine(self):
        header = (self.root / 'include/uapi/linux/zte_npu_ctl.h').read_text()
        self.run_c(r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
typedef uint32_t u32, __u32;
typedef uint16_t u16, __u16;
''' + region(header, '#define ZTE_NPU_WAN_BIND_F_FLUSH', '#define ZTE_NPU_CTL_IOC_WAN_BINDING') + r'''
_Static_assert(sizeof(struct zte_npu_wan_binding_req)==32, "bad ioctl size");
_Static_assert(offsetof(struct zte_npu_wan_binding_req, wanid_mask)==16, "bad mask offset");
struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };
struct zx279133_flow_entry {
    struct hlist_node wan_node, binding_node;
    int upstream, wanid, wan_sid, failed, retired, cookie, reply_indexed, fblock;
    struct zx279133_flow_entry *reply_key;
    struct {
        int egress_base_ifindex, ingress_base_ifindex;
        struct { struct {int vid, tagged;} vlan; } data;
    } spec;
};
struct zx279133_flow_offload {
    int lock, detached;
    struct hlist_head wan_buckets[32], wan_bindings[1];
};
#define ZTE_NPPT_WANID_COUNT 32
#define zx279133_vlan_egress_vid(data) ((data)->vlan.vid)
#define jhash_2words(i,v,x) ((i) + (v))
#define lockdep_assert_held(p) assert(*(p) == 1)
#define READ_ONCE(a) (a)
#define BIT(n) (1u << (n))
#define mutex_lock(p) assert(++*(p) == 1)
#define mutex_unlock(p) assert(--*(p) == 0)
#define schedule_work(x) ((void)0)
#define rhashtable_lookup_fast(t,key,p) (key)
#define xa_for_each(t,i,e) for ((i)=0,(e)=NULL; (i)<0; ++(i))
static void hlist_add_head(struct hlist_node *n, struct hlist_head *h) {
    n->next=h->first;
    n->pprev=&h->first;
    if(n->next) n->next->pprev=&n->next;
    h->first=n;
}
static void hlist_del_init(struct hlist_node *n) {
    if (!n->pprev) return;
    *n->pprev=n->next;
    if (n->next) n->next->pprev=n->pprev;
    n->pprev=NULL;
    n->next=NULL;
}
/* Deliberately collide every logical binding. The exact key must still win. */
#define hash_add(t,n,k) hlist_add_head((n), &(t)[(k)&0])
#define hash_del(n) hlist_del_init(n)
#define hlist_for_each_entry_safe(e,tmp,head,member) \
    for (struct hlist_node *cur=(head)->first; cur && \
        (((tmp)=cur->next), ((e)=(void*)((char*)cur - offsetof(struct zx279133_flow_entry,member))),1);cur=(tmp))
#define hash_for_each_possible_safe(t,e,tmp,member,k) hlist_for_each_entry_safe(e,tmp,&(t)[(k)&0],member)
''' + region(self.flow, 'static int zx279133_binding_ifindex(', 'static int zx279133_flow_replace(') + r'''
static int zx279133_flow_entry_remove(struct zx279133_flow_offload *o,
                                      struct zx279133_flow_entry *e,
                                      int cookie, void *stats, bool retire) {
    assert(o->lock && retire && !e->retired);
    if(e->failed) return -EIO;
    zx279133_wan_unindex(e);
    e->retired=1;
    return 0;
}
''' + region(self.flow, 'static int zx279133_retire_one(', 'static int zx279133_offload_flush_ifindex(') + r'''
int main(void) {
    struct zx279133_flow_offload o={.lock=1};
    struct zx279133_flow_entry rows[6]={0};
    struct zte_npu_wan_binding_req r={.ifindex=13,.vlan_id=41,.pppoe_sid=7,.wanid_mask=~0U};
    for (int i=0;i<6;i++) {
        struct zx279133_flow_entry *e=&rows[i];
        e->upstream=i%2==0;
        e->wanid=e->upstream ? (i==4?11:9) : 31;
        e->wan_sid=i<2 ? 7 : 8;
        e->spec.egress_base_ifindex=e->spec.ingress_base_ifindex=13;
        e->spec.data.vlan.tagged=1;
        e->spec.data.vlan.vid=i<4 ? 41 : 42;
        e->reply_indexed=e->upstream;
        e->reply_key=e->upstream ? e+1 : NULL;
        zx279133_wan_index(&o,e);
    }
    o.lock=0;
    assert(!zx279133_wan_binding(&o,&r));
    assert(r.matched==2 && r.wanid_mask==(BIT(9)|BIT(31)) && !r.flushed);
    r.flags=ZTE_NPU_WAN_BIND_F_FLUSH;
    rows[0].failed=1;
    assert(zx279133_wan_binding(&o,&r)==-EIO && r.flushed==1);
    assert(!rows[0].retired && rows[1].retired && !rows[2].retired);
    rows[0].failed=0;
    assert(!zx279133_wan_binding(&o,&r) && r.matched==1 && r.flushed==1);
    assert(!zx279133_wan_binding(&o,&r) && !r.matched && !r.wanid_mask);
    u32 flushed=0;
    assert(!zx279133_offload_flush_wanid(&o,9,&flushed) && flushed==2);
    assert(rows[2].retired && rows[3].retired && !rows[4].retired && !rows[5].retired);
    r.vlan_id=42; r.pppoe_sid=0;
    assert(!zx279133_wan_binding(&o,&r) && r.flushed==2);
    assert(!o.wan_bindings[0].first && !o.wan_buckets[31].first);
    o.detached=1;
    assert(zx279133_wan_binding(&o,&r)==-ENODEV);
    assert(zx279133_offload_flush_wanid(&o,32,&flushed)==-EINVAL);
}
''')
