/* SPDX-License-Identifier: GPL-2.0-only */
/* test_backend.py supplies the real two-pass worker and table definitions. */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define ETH_ALEN 6
#define ZX279133_WIFI_MAX_WCIDS 1024U
#define ZX279133_WIFI_MAX_STA_SLOTS 148U
#define ZTE_WOE_REORDER_MAX_BAIDS 32U
#define ZX279133_WIFI_VPORT_BASE 16U
#define ZX279133_WIFI_DYN_VPORT_MAX 46U
#define ZX279133_WLTBL_STAID_SELECTOR 0U
#define ZX279133_WLTBL_STAID_FOOTER 0xc0U
#define ZX279133_WLTBL_MUL_SELECTOR 7U
#define ZX279133_WLTBL_MUL_FOOTER 0xa7U
#define ZTE_REORDER_CMD_SETUP 0U
#define ZTE_REORDER_CMD_BAR_SSN 1U
#define ZTE_REORDER_CMD_DELETE 2U
#define ZX279133_WIFI_BA_DEL_MAX_RETRIES 3U
#define ZX279133_WIFI_BA_SETUP_MAX_RETRIES 5U
#define dev_warn_ratelimited(...) ((void)0)
#define BIT(n) (1U<<(n))
#define READ_ONCE(x) (x)
#define ether_addr_equal(a,b) (memcmp((a),(b),6)==0)
#define is_valid_ether_addr(mac) (((mac)[0] & 1)==0 && (mac)[0]!=0)
#define container_of(x,t,m) (&state)
#define spin_lock_irqsave(l,f) do { assert(!locked); locked=true; (f)=1; } while(0)
#define spin_unlock_irqrestore(l,f) do { assert(locked && (f)); locked=false; } while(0)
#define clear_bit(i,m) do { assert((i)==1); returned++; } while(0)
struct work_struct { int unused; };
struct zte_nppt { int unused; };
/* STATION_TYPES */
#define ZX279133_WIFI_MC_TID_SLOT(b) (148U + ((b)&1U))
#define ether_addr_copy(a,b) memcpy(a,b,6)
#define udelay(x) ((void)0)
#include "zx279133-tcf-queue.h"
struct zx279133_eth {
    struct zx133_tcf_book tcf;
    int dev;
    bool wifi_woe_hw_active, wifi_woe_ppu_armed, wifi_reorder_enabled;
    u32 wifi_reorder_max_baids;
    struct zte_nppt *flow_offload;
    struct zx279133_wifi_sta_entry wifi_stas[ZX279133_WIFI_MAX_WCIDS];
    struct zx279133_wifi_ba_entry wifi_bas[ZTE_WOE_REORDER_MAX_BAIDS];
    struct zx279133_wifi_slot {
        bool mc2uc;
        u8 mld5_parent;
        u16 mld5_wcid;
        u32 mld_gen;
        struct zx279133_mld_retire mld_last;
    } wifi_slots[32];
};
static struct zx279133_eth state;
static struct zte_nppt np;
static struct zx279133_wifi_sta_entry *const s=&state.wifi_stas[1];
static bool withdraw_at_lookup,locked,fixture_retry,fail_lookup,fail_erase,visible,reserved,fail_alloc;
static int failed_tid,changed_owner,returned,mask,early,attempts,cleaned;
static int zte_nppt_begin(struct zte_nppt *p) {assert(p==&np && !locked);return 0;}
static void zte_nppt_end(struct zte_nppt *p) {assert(p==&np && !locked);}
static int zte_nppt_zcam_alloc(struct zte_nppt *p,const u8 *key,u8 sel,u8 *b,u8 *c,u8 *a)
{
    assert(!locked && sel==0 && !reserved);
    if(fail_alloc)return -1;
    *b=1;*c=2;*a=3;reserved=true;
    return 0;
}
static void zte_nppt_zcam_release(struct zte_nppt *p,u8 b,u8 c,u8 a)
{
    assert(!locked && !visible && reserved && b==1 && c==2 && a==3);
    reserved=false;
}
static int zte_nppt_zcam_write(struct zte_nppt *p,u8 b,u8 c,u8 a,const u32 *v,unsigned len)
{
    assert(!locked && reserved && len==8 && b==1 && c==2 && a==3);
    if(v[7]==0) {
        if(fail_erase)return -1;
        visible=false;
        return 0;
    }
    attempts++;
    if (withdraw_at_lookup) { s->valid=false; s->dirty=true; }
    if(mask!=255)early++;
    visible=true; /* a timed-out write may still reach hardware */
    return fail_lookup ? -1 : 0;
}
static int zx279133_np_wltbl_tid_write_locked(struct zx279133_eth *e,u16 pos,u8 band,
                                               u8 baid,bool has_ba,bool valid)
{
    assert(!locked && pos>=8 && pos<16 && band==1);
    int tid=pos-8;
    if(valid) {
        assert(has_ba==(tid==3));
        if(has_ba)assert(baid==5);
        if(tid==changed_owner){s->valid=false;s->dirty=true;}
    }
    if(tid==failed_tid)return -1;
    if(valid)mask|=BIT(tid);
    else {assert(!visible);mask&=~BIT(tid);cleaned++;}
    return 0;
}
static bool fail_bss;
static int restores;
#define zx279133_mld5_policy_ready(eth,sl) (!(sl)->mc2uc)
static int zx279133_mld5_program(struct zx279133_eth *eth,
                                 const struct zx279133_wifi_sta_entry *sta)
{
    assert(!locked);
    if (!sta->valid) {
        assert(!visible && !reserved && !mask);
        restores++;
        return 0;
    }
    return fail_bss ? -1 : 0;
}
static bool read_error;
static u32 queue_depth;
static int zx279133_np_wltbl_baid_update_locked(struct zx279133_eth *e, u8 baid,
                                                u16 wcid, u8 vport, u8 tid, bool valid)
{
    (void)e; (void)baid; (void)wcid; (void)vport; (void)tid; (void)valid;
    return 0;
}
static int zx279133_np_reorder_ba_cmd_locked(struct zx279133_eth *e, u8 baid,
                                             u8 cmd, u16 win, u16 ssn, u8 max_amsdu)
{
    (void)e; (void)baid; (void)cmd; (void)win; (void)ssn; (void)max_amsdu;
    return 0;
}
static int zx279133_tcf_depth_locked(struct zx279133_eth *eth,u16 qid,u32 *n)
{
    assert(!locked && eth->tcf.enabled && qid == 65 && !visible);
    if (read_error) return -EIO;
    *n=queue_depth;
    return 0;
}
/* WORKER */
static void init(void)
{
    memset(&state,0,sizeof(state));
    state.flow_offload=&np;
    state.wifi_woe_hw_active=state.wifi_woe_ppu_armed=true;
    withdraw_at_lookup=fail_bss=false;
    restores=0;
    *s=(struct zx279133_wifi_sta_entry){.valid=true,.dirty=true,.wcid=1,.sta_slot=1,
                                       .vport=16,.band_idx=1,.mac={2,0,0,0,0,1}};
    state.wifi_bas[5]=(struct zx279133_wifi_ba_entry){.valid=true,.hw_programmed=true,
                                                       .vport=16,.wcid=1,.tid=3};
    failed_tid=changed_owner=-1;
    locked=fixture_retry=fail_lookup=fail_erase=visible=reserved=fail_alloc=false;
    returned=mask=early=attempts=cleaned=0;
}
static void sync_sta(void){zx279133_wifi_sta_work_fn(NULL);assert(!locked);}
static void remove_sta(void){s->valid=false;s->dirty=true;sync_sta();}
int main(void)
{
    int premature=0,owner=0;
    init();sync_sta();
    assert(zx279133_wifi_sta_ready(s) && mask==255 && visible && !fixture_retry);
    assert(early==0);
    remove_sta();assert(!visible && !reserved && !mask && returned==1);
    for (int i=0;i<8;i++) {
        init();failed_tid=i;sync_sta();
        assert(!zx279133_wifi_sta_ready(s) && s->dirty && fixture_retry);
        assert(attempts==0 && visible==0);
        premature+=visible;
        failed_tid=-1;sync_sta();
        assert(zx279133_wifi_sta_ready(s) && mask==255 && !fixture_retry && visible);
        init();changed_owner=i;sync_sta();
        assert(s->dirty && !s->valid && !zx279133_wifi_sta_ready(s));
        owner+=visible;
        assert(visible==0 && attempts==0);
        sync_sta();assert(!reserved && !mask && returned==1);
    }
    init();failed_tid=4;sync_sta();
    failed_tid=2;remove_sta();
    assert(!returned && s->dirty && !visible && fixture_retry);
    failed_tid=-1;sync_sta();
    assert(!mask && returned==1 && !s->dirty && !reserved);
    init();fail_alloc=true;sync_sta();
    assert(!attempts && !reserved && !mask && fixture_retry);
    init();fail_lookup=true;sync_sta();
    assert(visible && reserved && s->zcam_valid && !zx279133_wifi_sta_ready(s));
    fail_lookup=false;fail_erase=true;remove_sta();
    assert(visible && reserved && s->dirty && !returned);
    fail_erase=false;sync_sta();assert(!reserved && !visible && !mask && returned==1);
    init();failed_tid=1;
    for(int n=0;n<4;n++){sync_sta();assert(fixture_retry==(n<3));}
    assert(s->dirty && s->sync_retries==3 && !zx279133_wifi_sta_ready(s));
    assert(!premature && !owner);

    /* Preserve the initiating programming failure through a second withdrawal
     * and a full delete pass. An invalidated policy is not a retryable error. */
    const char *stages[]={"program","zcam_alloc","tid","zcam_write","policy","tcf"};
    for (int i=0;i<6;i++) {
        init(); s->mld5=true; s->mld5_parent=16; s->vport=17; state.wifi_bas[5].vport=17;
        struct zx279133_wifi_slot *child=&state.wifi_slots[1];
        child->mld5_parent=16; child->mld5_wcid=1; child->mld_gen=9;
        fail_bss=i==0; fail_alloc=i==1; failed_tid=i==2?3:-1; fail_lookup=i==3;
        state.wifi_woe_hw_active=i!=4;
        if (i==5) {
            state.tcf.enabled=true;
            memset(state.tcf.busy,1,sizeof(state.tcf.busy));
        }
        sync_sta();
        assert(!s->valid && s->dirty && attempts==(i==3) && visible==(i==3));
        assert(!strcmp(child->mld_last.stage,stages[i]));
        assert(child->mld_last.error==(i==4?-ESTALE:i==5?-ENOSPC:-1));
        assert(child->mld_last.wcid==1 && child->mld_last.gen==9);
        zx279133_mld5_retire(&state,s,"unlink",-ECANCELED);
        failed_tid=-1; sync_sta();
        assert(restores==1 && returned==1 && !s->mld5 && !visible && !reserved);
        assert(!strcmp(child->mld_last.stage,stages[i]));
    }

    init(); s->mld5=true; s->mld5_parent=16; s->vport=17; state.wifi_bas[5].vport=17; withdraw_at_lookup=true; sync_sta();
    assert(attempts==1 && !visible && !reserved && !s->valid);
    sync_sta(); assert(restores==1 && returned==1);

    init(); s->mld5=true; s->mld5_parent=16; s->vport=17; state.wifi_bas[5].vport=17; withdraw_at_lookup=fail_erase=true; sync_sta();
    assert(visible && reserved && !s->valid && s->zcam_valid);
    sync_sta(); assert(!restores && !returned && s->dirty);
    fail_erase=false; sync_sta(); assert(restores==1 && returned==1 && !visible);

    /* Same two-pass worker, this time running actual G100S TCF leases.
     * A TID failure must leave the old lease fenced and no live ZCAM.
     */
    init();state.tcf.enabled=true;failed_tid=2;sync_sta();
    assert(state.tcf.busy[65] && !visible && !reserved && !attempts);
    failed_tid=-1;sync_sta();assert(visible && state.tcf.binds==1);
    queue_depth=2;remove_sta();
    assert(s->tcf_wait && s->dirty && !returned && !visible && state.tcf.busy[65]);
    queue_depth=0;read_error=true;sync_sta();
    assert(!s->tcf_wait && s->dirty && !returned && state.tcf.busy[65]);
    read_error=false;sync_sta();
    assert(returned==1 && !state.tcf.busy[65] && !s->dirty);
    init();state.tcf.enabled=true;s->mld5=true;s->mld5_parent=16;
    s->vport=17;state.wifi_bas[5].vport=17;sync_sta();assert(visible);
    fail_erase=true;remove_sta();assert(visible && state.tcf.busy[65] && !returned);
    fail_erase=false;sync_sta();
    assert(state.tcf.busy[65] && state.tcf.retired_port[65]==17 && !visible);
    assert(zx133_tcf_reap(&state.tcf,65,17,false)==-EAGAIN);
    assert(!zx133_tcf_reap(&state.tcf,65,17,true) && !state.tcf.busy[65]);
    return 0;
}
