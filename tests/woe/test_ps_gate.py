# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the patched G100 PS gate, exact ERAM I/O and IDM skb handoff.

Hardware, sleeping locks and mac80211 are stubbed. Real TX_FREE and delivery
must additionally be measured on the target.
"""
from pathlib import Path
import subprocess
import tempfile
import unittest

if __package__:
    from .test_backend import HERE, body, build_sources
    from .test_dual_readback import sources
else:
    from test_backend import HERE, body, build_sources
    from test_dual_readback import sources


PREFIX = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint16_t __be16;
#define BIT(n) (1U << (n))
#define ETH_ALEN 6
#define ZX279133_WIFI_MAX_WCIDS 8
#define ZX279133_WIFI_MAX_STA_SLOTS 4
#define ZX279133_WIFI_VPORT_BASE 16
#define ZX279133_WIFI_VPORT_MAX 18
#define ZTE_WOE_REORDER_MAX_BAIDS 2
'''

FIXTURE = r'''
#define ZX279133_SMMU0_CMD_WRITE 2
#define ZX279133_SMMU0_CMD_READ 1
#define ETH_HLEN 14
#define VLAN_ETH_HLEN 18
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88a8
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define VLAN_PRIO_SHIFT 13
#define htons(v) (v)
#define ntohs(v) (v)
#define PACKET_HOST 1
#define CHECKSUM_NONE 2
#define GFP_ATOMIC 1
#define likely(x) (x)
#define unlikely(x) (x)
#define atomic64_add(n,p) (*(p) += (n))
#define zx279133_wifi_vport_ndev_rcu zx279133_mtk_woe_vport_ndev_rcu
struct vlan_hdr { __be16 h_vlan_TCI; __be16 h_vlan_encapsulated_proto; };
struct iphdr { u8 ihl_ver; u8 tos; };
struct sk_buff {
    struct net_device *dev;
    unsigned int len, pkt_type, ip_summed, zte_wifi_punted, network_header;
    u32 priority;
    bool freed, sent;
    unsigned int protocol;
    u8 data[32];
    __be16 h_proto;
};
static const void *skb_header_pointer(const struct sk_buff *skb, unsigned int off,
                                      unsigned int len, void *buf)
{
    if (off + len > sizeof(skb->data))
        return NULL;
    memcpy(buf, skb->data + off, len);
    return buf;
}
#define pskb_may_pull(s,n) ((s)->len >= (n))
#define skb_headroom(s) 48U
#define skb_tailroom(s) 48U
#define skb_cloned(s) false
#define pskb_expand_head(s,h,t,g) ((void)(s),(void)(h),(void)(t),(void)(g),0)
#define skb_reset_mac_header(s) ((void)(s))
#define skb_reset_mac_len(s) ((void)(s))
#define eth_hdr(s) (s)
#define skb_set_network_header(s,n) ((s)->network_header=(n))
#define net_xmit_eval(n) ((n) != 0 && (n) != 2)
static struct net_device ap;
static int dev_queue_xmit(struct sk_buff *skb)
{
    assert(!spinning && !skb->freed && !skb->sent);
    assert(skb->dev == &ap && skb->zte_wifi_punted);
    assert(skb->ip_summed == CHECKSUM_NONE && skb->pkt_type == PACKET_HOST);
    assert(skb->protocol == skb->h_proto && skb->network_header == ETH_HLEN);
    skb->sent = true;
    return 0;
}
static void dev_kfree_skb_any(struct sk_buff *skb)
{
    assert(!skb->freed && !skb->sent);
    skb->freed = true;
}

static u32 bss_rows[3][4], ssids[4];
static unsigned int reads, writes, fail_read;
static bool timeout_write, corrupt_write, revoke, policy_change;
static unsigned int revoke_on_read;
static struct zx279133_eth *const eth = &eth_context;
static struct zx279133_wifi_slot *const parent = &eth_context.wifi_slots[0];
static struct zx279133_wifi_slot *const out = &eth_context.wifi_slots[1];
static struct zx279133_wifi_sta_entry *const sta = &eth_context.wifi_stas[1];
static const u8 first[6] = {2,1,2,3,4,1}, second[6] = {2,1,2,3,4,2};
static const u8 primary[6] = {2,1,2,3,4,3}, partner[6] = {2,1,2,3,4,4};

static u32 get_unaligned_be16(const u8 *a) { return ((u32)a[0]<<8)|a[1]; }
static u32 get_unaligned_be32(const u8 *a)
{
    return (get_unaligned_be16(a)<<16)|get_unaligned_be16(a+2);
}
static u32 zx279133_eram_post_qmg_block(struct zx279133_eth *e, u32 blk)
{
    assert(e==eth && !e->is_zx279132);
    return blk;
}
static u32 *get_row(u32 offset)
{
    u32 blk=offset>>7;
    assert((offset & 127u)==0);
    if (blk==28028U)
        return ssids;
    assert(blk>=27379U && blk<27379U+3);
    return bss_rows[blk-27379U];
}
static void holds_datapath(void)
{
    assert(!spinning && !reading && locked >= 2);
    assert(lock_stack[locked-1]==&zx279133_wifi_reg_lock);
    assert(lock_stack[locked-2]==&eth->datapath_lock);
}
#undef lockdep_assert_held
#define lockdep_assert_held(p) assert(locked && (lock_stack[locked-1]==(p) || \
    (locked>1 && lock_stack[locked-2]==(p))))
static int zx279133_smmu0_read(struct zx279133_eth *e, u32 offset,
                               u32 *words, unsigned int n, int cmd)
{
    assert(e==eth && cmd==ZX279133_SMMU0_CMD_READ && n==4);
    holds_datapath();
    reads++;
    if (reads==revoke_on_read) {
        sta->valid=false;
        sta->dirty=true;
    }
    if (reads==fail_read)
        return -ETIMEDOUT;
    memcpy(words,get_row(offset),sizeof(ssids));
    return 0;
}
static int zx279133_smmu0_write(struct zx279133_eth *e, u32 offset,
                                const u32 *words, unsigned int n, int cmd)
{
    assert(e==eth && cmd==ZX279133_SMMU0_CMD_WRITE && n==4);
    holds_datapath();
    writes++;
    u32 *row=get_row(offset);
    /* The parent is always outside an MLD programming operation. */
    assert(row!=bss_rows[0]);
    if (locked==3) {
        /* Activation takes two locks; only the PS-only path takes three. */
        assert(row!=ssids && ((row[3]^words[3])==BIT(29)));
        assert(!memcmp(row,words,3*sizeof(u32)));
    }
    memcpy(row,words,sizeof(ssids));
    if (corrupt_write)
        row[3]^=BIT(29);
    if (revoke) {
        sta->valid=false;
        sta->dirty=true;
    }
    if (policy_change)
        ap.flags|=BR_ISOLATED;
    return timeout_write ? -ETIMEDOUT : 0;
}
'''

CASES = r'''
static void init_ps(bool start_ps)
{
    assert(!spinning && !locked && !reading);
    memset(eth,0,sizeof(*eth));
    memset(bss_rows,0xa5,sizeof(bss_rows));
    memset(ssids,0x3c,sizeof(ssids));
    for (int i=0;i<ZX279133_WIFI_MAX_WCIDS;i++)
        eth->wifi_stas[i].sta_slot=ZX279133_WIFI_MAX_STA_SLOTS;
    individual_port=1;
    eth->woe_ops=&zx279133_mtk_woe_ops;
    eth->hardware_prepared=eth->wifi_woe_hw_active=eth->wifi_woe_ppu_armed=true;
    eth->ppu_wifi_d17_loaded=true;
    ap=(struct net_device){.ifindex=8,.running=true,.carrier=true,.bridge=true,
                           .flags=BR_HAIRPIN_MODE|BR_MULTICAST_TO_UNICAST,
                           .dev_addr={2,1,2,3,4,5}};
    *parent=(struct zx279133_wifi_slot){.used=true,.up=true,.ndev=&ap,.ifindex=8,
                                        .vport=16,.hairpin_cpu=true,.mc2uc=true};
    timeout_write=corrupt_write=revoke=policy_change=false;
    reads=writes=fail_read=revoke_on_read=0;
    fail_setup=0;
    pending_work=0;
    assert(zte_wifi_mld_add_ps(&ap,primary,4,1,first,true,1,start_ps)==17);
    assert(zte_wifi_mld_add(&ap,partner,8,2,second,true,0)==18);
}
static void init(void) { init_ps(false); }
static void publish(unsigned int id)
{
    struct zx279133_wifi_sta_entry *s=&eth->wifi_stas[id];
    mutex_lock(&eth->datapath_lock);
    assert(!zx279133_mld5_program(eth,s));
    mutex_unlock(&eth->datapath_lock);
    s->zcam_valid=s->hw_programmed=true;
    s->dirty=false;
    pending_work=0;
}
static void rx(u8 vp,const u8 *mac,bool expect)
{
    struct sk_buff skb={.len=512,.h_proto=0x86dd};
    ether_addr_copy(skb.data,mac);
    zx279133_wifi_idm_egress_xmit(eth,&skb,vp);
    assert(skb.freed==!expect && skb.sent==expect);
}
static void enter_sleep(void)
{
    assert(zte_wifi_mld_ps_set(1,17,first,true)==0);
    assert(sta->valid && sta->mld_ps && !sta->dirty && sta->zcam_valid);
    assert(out->hw_programmed && out->mld_ps_active && (bss_rows[1][3]&BIT(29)));
    assert(!pending_work);
    u16 vp=16;
    assert(!zx279133_wifi_peer_port(eth,first,&vp) && vp==17);
}
int main(void)
{
    /* The NPU worker may run before radio binding or any PS callback. */
    init_ps(true);
    assert(sta->dirty && sta->mld_ps && !eth->wifi_stas[2].mld_ps);
    publish(1);
    assert(out->mld_ps_active && (bss_rows[1][3]&BIT(29)));
    assert(!zte_wifi_mld_ps_set_gen(1,17,first,false,out->mld_gen));
    assert(!out->mld_ps_active && !(bss_rows[1][3]&BIT(29)));
    init();
    /* A PM event can precede the worker's first publication. */
    assert(!zte_wifi_mld_ps_set(1,17,first,true) && !writes && !reads);
    assert(sta->dirty && sta->mld_ps);
    publish(1); publish(2);
    assert(!out->used && out->mld_ps_active && (bss_rows[1][3]&BIT(29)));
    assert(!(bss_rows[2][3]&BIT(29)));
    u32 copy[3][4], lanes[4];
    memcpy(copy,bss_rows,sizeof(copy));
    memcpy(lanes,ssids,sizeof(lanes));
    unsigned int initial=writes;
    enter_sleep();
    assert(writes==initial);
    rx(17,second,false);
    rx(17,first,true);
    assert(out->dn_xmit_packets==1 && out->dn_xmit_bytes==512 && out->dn_drop_packets==1);
    assert(!zte_wifi_mld_ps_set(1,17,first,false));
    assert(!out->mld_ps_active && !sta->mld_ps && !out->mld_ps_errno);
    assert(out->mld_ps_changes==1 && writes==initial+1);
    copy[1][3]^=BIT(29);
    assert(!memcmp(copy,bss_rows,sizeof(copy)) && !memcmp(lanes,ssids,sizeof(lanes)));
    enter_sleep();
    assert(writes==initial+2 && out->mld_ps_changes==2);
    memcpy(copy,bss_rows,sizeof(copy));
    /* Reprogramming a live sleep reservation must not clear its route. */
    sta->dirty=true;
    memset(bss_rows[1],0,sizeof(bss_rows[1]));
    publish(1);
    assert(!memcmp(copy,bss_rows,sizeof(copy)) && !memcmp(lanes,ssids,sizeof(lanes)));
    assert(!zte_wifi_mld_ps_set(2,18,second,true));
    assert((bss_rows[2][3]&BIT(29)) && (bss_rows[1][3]&BIT(29)));
    assert(!zte_wifi_mld_ps_set(1,17,first,false));
    assert((bss_rows[2][3]&BIT(29)) && !(bss_rows[1][3]&BIT(29)));
    rx(18,second,true);
    unsigned int before=writes;
    assert(zte_wifi_mld_ps_set(1,16,first,true)==-ESTALE);
    assert(zte_wifi_mld_ps_set(2,17,first,true)==-ESTALE);
    assert(zte_wifi_mld_ps_set(1,17,second,true)==-ESTALE);
    assert(zte_wifi_mld_ps_set(8,17,first,true)==-EINVAL);
    assert(zte_wifi_mld_ps_set(1,15,first,true)==-EINVAL);
    assert(zte_wifi_mld_ps_set(1,47,first,true)==-EINVAL);
    assert(zte_wifi_mld_ps_set(1,17,NULL,true)==-EINVAL);
    ap.flags|=BR_ISOLATED;
    assert(zte_wifi_mld_ps_set(1,17,first,true)==-EAGAIN);
    ap.flags&=~BR_ISOLATED;
    assert(!sta->mld_ps && !out->mld_ps_active);
    eth->hardware_prepared=false;
    assert(zte_wifi_mld_ps_set(2,18,second,false)==-EAGAIN);
    assert(eth->wifi_stas[2].mld_ps && eth->wifi_slots[2].mld_ps_active);
    eth->hardware_prepared=true;
    parent->is_wan=true;
    assert(zte_wifi_mld_ps_set(1,17,first,true)==-ESTALE);
    parent->is_wan=false;
    out->ndev=&ap;
    assert(zte_wifi_mld_ps_set(1,17,first,true)==-ESTALE);
    out->ndev=NULL;
    out->mld5_draining=true;
    assert(zte_wifi_mld_ps_set(1,17,first,false)==-ESTALE);
    rx(17,first,false);
    out->mld5_draining=false;
    assert(writes==before);
    /* A queued wake returns EAGAIN while the engine is down. Now remove
     * the old STA and reallocate its WCID and child port to a new MAC.
     * A delayed retry must neither unpause it nor transfer the old state. */
    init(); publish(1); publish(2); enter_sleep();
    eth->wifi_woe_hw_active=false;
    assert(zte_wifi_mld_ps_set(1,17,first,false)==-EAGAIN);
    assert(sta->mld_ps && out->mld_ps_active && !sta->dirty);
    eth->wifi_woe_hw_active=true;
    zx279133_mld5_retire(eth,sta,"unlink",-ECANCELED);
    mutex_lock(&eth->datapath_lock);
    assert(!zx279133_mld5_program(eth,sta) && out->mld5_draining);
    mutex_unlock(&eth->datapath_lock);
    /* Complete the original hardware worker's slot retirement. */
    eth->wifi_sta_slot_used[0]&=~(1UL<<sta->sta_slot);
    *sta=(struct zx279133_wifi_sta_entry){.sta_slot=ZX279133_WIFI_MAX_STA_SLOTS};
    zx279133_mld5_drain_complete(eth);
    const u8 replacement[]={2,1,2,3,4,8};
    assert(zte_wifi_mld_add(&ap,primary,4,1,replacement,true,1)==17);
    assert(!sta->mld_ps && !out->mld_ps_active);
    publish(1);
    assert(!zte_wifi_mld_ps_set(1,17,replacement,true));
    before=writes;
    assert(zte_wifi_mld_ps_set(1,17,first,false)==-ESTALE);
    assert(writes==before && sta->mld_ps && out->mld_ps_active && !sta->dirty);
    rx(17,first,false);
    rx(17,replacement,true);

    /* Same tuple, fresh lease: neither a stale nor a zero generation can
     * touch MMIO. An early programming failure remains visible after drain. */
    init();publish(1);publish(2);
    u32 gen, seen;
    assert(!zte_wifi_mld_generation(1,17,first,&gen) && gen);
    assert(zte_wifi_mld_generation(1,17,second,&seen)==-ESTALE && !seen);
    fail_read=reads+1;
    int callbacks=retired;
    assert(zte_wifi_mld_ps_set_gen(1,17,first,true,gen)==-ETIMEDOUT);
    assert(zte_wifi_mld_generation(1,17,first,&seen)==-EINPROGRESS && seen==gen);
    assert(!strcmp(out->mld_last.stage,"ps") && out->mld_last.error==-ETIMEDOUT);
    mutex_lock(&eth->datapath_lock);
    assert(!zx279133_mld5_program(eth,sta) && out->mld5_draining);
    mutex_unlock(&eth->datapath_lock);
    eth->wifi_sta_slot_used[0]&=~(1UL<<sta->sta_slot);
    sta->sta_slot=ZX279133_WIFI_MAX_STA_SLOTS;
    sta->dirty=sta->mld5=sta->zcam_valid=sta->hw_programmed=false;
    assert(zte_wifi_mld_generation(1,17,first,&seen)==-EINPROGRESS && seen==gen);
    assert(retired==callbacks);
    zx279133_mld5_drain_complete(eth);
    assert(retired==callbacks+1);
    assert(zte_wifi_mld_generation(1,17,first,&seen)==-ETIMEDOUT && seen==gen);
    assert(zte_wifi_mld_add(&ap,primary,4,1,first,true,1)==17);
    assert(!zte_wifi_mld_generation(1,17,first,&seen) && seen && seen!=gen);
    assert(out->mld_last.gen==gen && !strcmp(out->mld_last.stage,"ps"));
    publish(1);enter_sleep();before=writes;
    assert(zte_wifi_mld_ps_set_gen(1,17,first,false,gen)==-ESTALE);
    assert(zte_wifi_mld_ps_set_gen(1,17,first,false,0)==-ESTALE);
    assert(writes==before && out->mld_ps_active);
    assert(!zte_wifi_mld_ps_set_gen(1,17,first,false,seen) && !out->mld_ps_active);

    /* Pre-read and post-read failures isolate only this reservation. */
    for (unsigned int err=1;err<=7;err++) {
        init();publish(1);publish(2);
        memcpy(copy,bss_rows,sizeof(copy));
        if (err<=4) fail_read=reads+err;
        if (err==5) timeout_write=true;
        if (err==6) corrupt_write=true;
        if (err==7) policy_change=true;
        int expected=err==7?-EAGAIN:err==6?-EIO:-ETIMEDOUT;
        assert(zte_wifi_mld_ps_set(1,17,first,true)==expected);
        assert(out->mld_ps_errors==1 && out->mld_ps_errno==expected);
        assert(!strcmp(out->mld_last.stage,err==7?"policy":"ps"));
        assert(out->mld_last.error==(err==7?-ESTALE:expected));
        assert(!sta->valid && sta->dirty && !out->hw_programmed && pending_work);
        assert(out->mld5_pinned && sta->zcam_valid && !out->mld5_draining);
        assert(eth->wifi_stas[2].valid && !eth->wifi_stas[2].dirty);
        assert(!memcmp(copy[0],bss_rows[0],sizeof(copy[0])));
        assert(!memcmp(copy[2],bss_rows[2],sizeof(copy[2])));
        assert(zte_wifi_mld_ps_set(1,17,first,false)==-ESTALE);
    }
    /* A switchdev revocation during either pre-read or post-read wins
     * even if the read itself simultaneously reports a timeout. */
    for (unsigned int stage=1;stage<=4;stage++) {
        init();publish(1);publish(2);
        revoke_on_read=fail_read=reads+stage;
        assert(zte_wifi_mld_ps_set(1,17,first,true)==-ESTALE);
        assert(!sta->valid && sta->dirty && !out->mld_ps_changes);
        assert(eth->wifi_stas[2].valid && !eth->wifi_stas[2].dirty);
        rx(17,first,false);
    }
    init();publish(1);publish(2);
    revoke=true;
    assert(zte_wifi_mld_ps_set(1,17,first,true)==-ESTALE);
    assert(!sta->valid && !out->mld_ps_changes);
    rx(17,first,false);
    assert(!locked && !reading && !spinning && !flushes);
    return 0;
}
'''


def make_src(work):
    build_sources(work)
    wifi = (work / 'zx279133-wifi.c').read_text()
    hdr = (work / 'zx279133-wifi.h').read_text()
    woe = (work / 'zx279133-woe.c').read_text()
    # Reuse the existing lock stubs but run the real driver table helpers.
    stub = (HERE / 'hardware.h').read_text().split('static int zx279133_np_wltbl_bssid_write_locked(')[0]
    tables = sources(work / 'registers')
    tables = '\n'.join(line for line in tables.splitlines()
                       if not line.startswith(('#define ZX279133_WIFI_VPORT_', '#define ZX279133_WIFI_DYN_')))
    parts = [PREFIX, body(hdr, 'struct zx279133_wifi_sta_entry {', '};'),
             body(hdr, 'struct zx279133_wifi_ba_entry {', '};'),
             body(hdr, 'struct zx279133_mld_retire {', '};'), stub, FIXTURE,
             tables, body(woe, 'bool zte_woe_any_enabled('),
             body(wifi, 'static inline u32\nzx279133_wifi_slot_policy_flags('),
             body(wifi, 'static bool zx279133_wifi_sta_ready('),
             body(wifi, 'static bool zx279133_wifi_sta_pending('),
             body(wifi, 'static bool zx279133_mld5_policy_ready('),
             body(wifi, 'static bool zx279133_mld5_eligible('),
             body(wifi[wifi.index('/* Shared by AP link removal'):], 'static void zx279133_mld5_retire('),
             body(wifi, 'int zte_wifi_mld_add_ps('),
             body(wifi, 'int zte_wifi_mld_add('),
             body(wifi, 'static int zx279133_mld5_program('),
             body(wifi, 'void zx279133_mld5_drain_complete('),
             body(wifi, 'static bool zx279133_mld_ps_owned('),
             body(wifi, 'int zte_wifi_mld_generation('),
             body(wifi, 'static int zx279133_mld_ps_set('),
             body(wifi, 'int zte_wifi_mld_ps_set_gen('),
             body(wifi, 'int zte_wifi_mld_ps_set('),
             body(wifi, 'int zx279133_wifi_peer_port('),
             body(wifi, 'static struct net_device *\nzx279133_mtk_woe_vport_ndev_rcu('),
             body(wifi, 'void zx279133_wifi_idm_egress_xmit('), CASES]
    return '\n'.join(parts)


class PsGateTest(unittest.TestCase):
    def test_sleep_and_wake(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            src = work / 'gate.c'
            src.write_text(make_src(work))
            exe = work / 'gate'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-Wno-unused-function', '-Wno-unused-variable', src,
                            '-o', exe], check=True, cwd=work)
            subprocess.run([exe], check=True, cwd=work)

    def test_handoff_epochs_and_red_headroom(self):
        patch746, = (HERE.parents[1] / 'target/linux/zte/patches-7.3').glob('746-*.patch')
        text = patch746.read_text()
        # Verify exact #23 Invariant #1 ordering: idm_q11_started + smp_wmb() BEFORE RX_RELEASE, idm_q11_done AFTER
        idm = text.split('+++ b/drivers/net/ethernet/zte/zx279133-idm.c', 1)[1].split('\ndiff --git ', 1)[0]
        self.assertLess(idm.index('atomic64_add(rx_work, &eth->idm_q11_started);'),
                        idm.index('smp_wmb();'))
        self.assertLess(idm.index('smp_wmb();'),
                        idm.index('ZX279133_IDM_RX_RELEASE'))
        self.assertLess(idm.index('ZX279133_IDM_RX_RELEASE'),
                        idm.index('atomic64_add(rx_work, &eth->idm_q11_done);'))
        self.assertLess(idm.index('zx279133_idm_rx_count(eth, 11U & 7U) >> 16'),
                        idm.index('smp_rmb();'))
        # Verify BMU safety headroom (0x0c00=3072) and restore in zx279133-tm.c
        tm = text.split('+++ b/drivers/net/ethernet/zte/zx279133-tm.c', 1)[1].split('\ndiff --git ', 1)[0]
        self.assertIn('0x0c00U', tm)
        self.assertIn('eth->wifi_red_saved[3]', tm)
        # Verify CPU0 affinity split gated on !is_zx279132 in zx279133-main.c
        main = text.split('+++ b/drivers/net/ethernet/zte/zx279133-main.c', 1)[1].split('\ndiff --git ', 1)[0]
        self.assertEqual(main.count('eth->is_zx279132 ? 1 : 0'), 2)
        # Compile & run real zte_woe_cpu_dmad_epoch() wraparound + monotonicity test
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            build_sources(work)
            woe = (work / 'zx279133-woe.c').read_text()
            epoch_fn = body(woe, 'int zte_woe_cpu_dmad_epoch(')
            prog = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
typedef uint32_t u32;
typedef uint64_t u64;
#define ZTE_WOE_CPU_RING_DEPTH 8U
#define READ_ONCE(x) (x)
#define likely(x) (x)
#define spin_lock_irqsave(l, f) do { assert(!*(l)); *(l)=1; (f)=1; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(*(l) && (f)); *(l)=0; } while (0)
struct zte_woe_port_ctx {
    bool initialized;
    int tx_lock;
    u32 cpu_dmad_wr, cpu_dmad_rd;
    u64 cpu_dmad_submitted, cpu_dmad_consumed;
};
struct zte_woe_dev {
    bool is_132;
    u32 *base;
    struct zte_woe_port_ctx ports[2];
};
static u32 fake_rd_reg[2];
static struct zte_woe_dev dev_inst = { .base = fake_rd_reg };
static struct zte_woe_dev *g_zte_woe = &dev_inst;
static bool zte_woe_port_valid(struct zte_woe_dev *w, u32 id) { return w && id < 2; }
static bool zte_woe_is_132(struct zte_woe_dev *w) { return w->is_132; }
static u32 zte_woe_133_band(u32 id) { return id; }
#define ZX132_WOE_TX_CPU_DMAD_RD 0
#define ZX133_WOE_TX_CPU_DMAD_RD(b) (b)
static u32 zte_woe_readl(struct zte_woe_port_ctx *p, u32 off) { (void)p; return fake_rd_reg[off]; }
static u32 readl(u32 *addr) { return *addr; }
""" + epoch_fn + r"""
int main(void) {
    u64 sub = 0, cons = 0;
    assert(zte_woe_cpu_dmad_epoch(1, &sub, &cons) == -ENODEV);
    dev_inst.ports[1].initialized = true;
    /* Advance across ring wraparound (depth=8): 0 -> 5 -> 2 (delta 5 + 5 = 10) */
    dev_inst.ports[1].cpu_dmad_submitted = 12;
    fake_rd_reg[1] = 5;
    assert(zte_woe_cpu_dmad_epoch(1, &sub, &cons) == 0 && sub == 12 && cons == 5);
    /* Re-reading same RD does not double-count */
    assert(zte_woe_cpu_dmad_epoch(1, &sub, &cons) == 0 && sub == 12 && cons == 5);
    /* Wraparound past 8 -> 2 (+5) */
    fake_rd_reg[1] = 2;
    assert(zte_woe_cpu_dmad_epoch(1, &sub, &cons) == 0 && sub == 12 && cons == 10);
    /* Final 2 descriptors -> catches up to 12 */
    fake_rd_reg[1] = 4;
    assert(zte_woe_cpu_dmad_epoch(1, &sub, &cons) == 0 && sub == 12 && cons == 12);
    return 0;
}
"""
            src = work / 'epoch.c'
            src.write_text(prog)
            exe = work / 'epoch'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', src, '-o', exe],
                           check=True, cwd=work)
            subprocess.run([exe], check=True, cwd=work)


if __name__ == '__main__':
    unittest.main()
