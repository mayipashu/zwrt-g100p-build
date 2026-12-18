# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the submitted setup-link TLV, admission and revocation code.

The fixture supplies two synthetic radios and stubs only their MCU and
NPU I/O. It cannot verify hardware DMA, completion or over-the-air receipt.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

if __package__:
    from .test_reassoc import PATCHES, apply_patch, sources
else:
    from test_reassoc import PATCHES, apply_patch, sources

DRIVER = (PATCHES.parent / "zte_woe.c").read_text()


def function(src, name):
    found = re.search(r"^(?:static )?(?:int|bool|void)\s+" + name + r"\(.*?^\}", src, re.M | re.S)
    if not found:
        raise AssertionError(f"Missing {name}")
    return found.group() + "\n"


def compile_run(work, code):
    binary = work / "mld"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-parameter", "-Wno-unused-function",
                    "-x", "c", "-", "-o", binary], input=code, text=True, check=True)
    subprocess.run([binary], check=True)


DEFS = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint16_t __le16;
typedef uint32_t __le32;
#define ETH_ALEN 6
#define BIT(x) (1UL << (x))
#define IEEE80211_MLD_MAX_NUM_LINKS 15
#define IEEE80211_LINK_UNSPECIFIED 15
#define IEEE80211_EML_CAP_EMLSR_SUPP 1
#define IEEE80211_EML_CAP_EMLMR_SUPPORT 2
#define IEEE80211_KEY_FLAG_PAIRWISE 1
#define IEEE80211_KEY_FLAG_NO_AUTO_TX 2
#define MT7996_ZTE_WOE_WTBL_MAX 1024
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,y) ((x)=(y))
#define ether_addr_equal(a,b) (!memcmp(a,b,6))
#define ether_addr_copy(a,b) memcpy(a,b,6)
#define eth_zero_addr(a) memset(a,0,6)
#define is_valid_ether_addr(a) (!((a)[0]&1) && memcmp(a,"\0\0\0\0\0\0",6))
#define module_param(...)
#define module_param_string(...)
#define MODULE_PARM_DESC(...)
#define MODULE_INFO(...)
#define hweight16(x) __builtin_popcount((unsigned short)(x))
#define mutex_lock(m) do { assert(!*(m)); *(m)=1; } while (0)
#define mutex_unlock(m) do { assert(*(m)); *(m)=0; } while (0)
#define mt7996_sta_link_protected(d,s,i) ((s)->link[i])
#define mt7996_vif_link(d,v,i) ((v)->links[i])
#define link_sta_dereference_protected(s,i) ((s)->link[i])
#define link_conf_dereference_protected(v,i) ((v)->cfg[i])
#define rcu_access_pointer(x) (x)
#define mt76_vif_link_phy(l) ((l)->phy)
#define mt76_zte_woe_active(m) (!!(m)->woe)
#define NL80211_IFTYPE_AP 1
#define NL80211_BAND_2GHZ 0
#define NL80211_BAND_5GHZ 1
#define ieee80211_vif_is_mld(v) ((v)->mld)
#define is_mt7990(d) ((d)->mt7993)
#define dev_info_ratelimited(...) ((void)0)
#define dev_warn_ratelimited(...) ((void)0)
#define mt7996_woe_ps_owner(c,l,m,p,b) assert((l)->woe_vport==(p))
#define mt7996_woe_ps_binding(d,l,b) assert(!(b) || (l)->woe_vport)
#define queue_work(...) ((void)0)
#define zte_wifi_get_vport(...) (-1)
struct net_device { int unused; };
struct mt76_phy { int band_idx; };
struct channel { int band; };
struct chandef { struct channel *chan; };
struct context { struct chandef def; };
struct mt76_wcid { bool sta, link_valid, sta_disabled, offchannel;
    u16 idx; u8 link_id, phy_idx, hw_key_idx, hw_key_idx2; int tx_info; };
struct mt7996_sta_link {
    struct mt7996_sta *sta;
    struct mt76_wcid wcid;
    bool woe_ptk_ready, woe_mld_secure;
    u8 woe_vport; struct { int flow[2]; } twt;
};
struct mt7996_vif_link {
    struct { struct mt76_phy *phy; struct context *ctx; int idx, band_idx, cipher;
             bool offchannel; struct mt76_wcid *wcid; } mt76; struct mt7996_sta_link msta_link;
};
struct mt7996_vif { unsigned woe_link_gen; u8 woe_setup_bss[2], woe_setup_bssid[2][6]; };
struct mt7996_sta {
    struct mt7996_sta_link deflink, *link[15];
    u8 deflink_id, seclink_id, woe_setup_id;
    u16 woe_setup_wcid;
    unsigned woe_link_gen;
    struct mt7996_vif *vif;
    bool woe_mlo_pending, woe_rekey_allowed;
};
struct ieee80211_bss_conf { int link_id; bool csa_active, enable_beacon;
    u8 addr[6], *bssid; struct { struct chandef oper; } chanreq;
    struct ieee80211_vif *vif; };
struct ieee80211_vif {
    void *drv_priv; u8 addr[6]; unsigned active_links, valid_links; bool mld; int type;
    struct ieee80211_bss_conf bss_conf, *cfg[15]; struct mt7996_vif_link *links[15];
};
struct ieee80211_link_sta {
    struct ieee80211_sta *sta; int link_id; u8 addr[6];
    struct { bool has_he; } he_cap; struct { bool has_eht; } eht_cap;
};
struct ieee80211_sta {
    void *drv_priv; u8 addr[6]; unsigned valid_links, eml_cap; bool mlo, wme;
    struct ieee80211_link_sta deflink, *link[15];
};
struct mt7996_zte_woe_ctx { bool active, ser_in_progress; struct { bool enabled; } bands[2];
    unsigned long sta_poll_next[1024], rx_rate_next[1024], ba_start_next[1024]; };
struct wiphy_work { bool pending; };
struct mt76_dev { int mutex; bool mt7993; struct mt76_wcid *wcid[1024];
                  struct mt7996_zte_woe_ctx *woe; };
struct mt7996_dev {
    struct mt76_dev mt76;
    struct { bool hw_init_done, hw_full_reset, restart; } recovery;
    struct wiphy_work woe_rekey_work;
};
static struct mt7996_dev device;
static struct mt7996_zte_woe_ctx engine;
static struct mt7996_vif ap;
static struct mt7996_sta owner;
static struct mt7996_sta_link secondary;
static struct ieee80211_link_sta partner;
static struct ieee80211_vif iface;
static struct ieee80211_sta client;
static struct net_device host;
static struct mt7996_vif_link vlinks[2];
static struct ieee80211_bss_conf bss[2];
static struct mt76_phy phy[2];
static struct context ctxt[2];
static struct channel channel[2];
static int adds, checks, withdrawals, unpins;
static bool reset_race, deny, fail_retire;
#define mt7996_woe_vif_ndev(v) (&host)
static int mac_pton(const char *s, u8 *a) {
    if (strcmp(s,"02:00:00:00:00:03")) return 0;
    memcpy(a,(u8[]){2,0,0,0,0,3},6); return 1;
}
static int zte_wifi_mld5_add(struct net_device *dev, const u8 *addr, u8 idx,
                             u16 wcid, const u8 *mac, bool direct) {
    assert(!device.mt76.mutex && dev==&host && wcid==99 && idx==44);
    assert(ether_addr_equal(addr,bss[1].addr) && ether_addr_equal(mac,client.addr));
    checks++;
    if (deny) return -EBUSY;
    if (direct) adds++;
    if (reset_race) engine.ser_in_progress=true;
    return 19;
}
static int zte_wifi_mld_add_ps(struct net_device *dev, const u8 *addr, u8 idx,
                               u16 wcid, const u8 *mac, bool direct, u8 band, bool start_ps) {
    assert(client.mlo && band==1 && start_ps);
    return zte_wifi_mld5_add(dev,addr,idx,wcid,mac,direct);
}
static int zte_wifi_mld_add(struct net_device *dev, const u8 *addr, u8 idx,
                            u16 wcid, const u8 *mac, bool direct, u8 band) {
    assert(!device.mt76.mutex && dev==&host && wcid==99 && idx==43 && !band);
    assert(ether_addr_equal(addr,bss[0].addr) && ether_addr_equal(mac,client.addr));
    checks++;
    if (deny) return -EBUSY;
    if (direct) adds++;
    return 18;
}
static void zte_wifi_mld5_remove(struct net_device *d, const u8 *addr, u8 idx) {
    assert(d==&host && (idx==43 || idx==44) && ether_addr_equal(addr,bss[idx-43].addr));
    unpins++;
}
static int zte_wltbl_sta_update(u16 wcid, int port, const u8 *mac, bool valid) {
    assert(!valid && wcid==99 && port==18+owner.deflink.wcid.phy_idx &&
           ether_addr_equal(mac,client.addr));
    withdrawals++;
    return fail_retire ? -EIO : 0;
}
"""

GATE = DRIVER[DRIVER.index("static char zte_mld5_peer[18];"):
              DRIVER.index("void mt7996_zte_woe_vif_update(")] + function(
                  DRIVER, "mt7996_zte_woe_sta_update")

FIXTURE = r"""
/* Logical ID 3 is 5 GHz. ID 0 is its lower-numbered 2.4 GHz partner. */
static void setup(bool mlo) {
    const unsigned mask=BIT(3) | (mlo ? BIT(0) : 0);
    device=(struct mt7996_dev){.mt76={.woe=&engine,.mt7993=true},.recovery.hw_init_done=true};
    engine=(struct mt7996_zte_woe_ctx){.active=true,.bands={{true},{true}}};
    ap=(struct mt7996_vif){0};
    iface=(struct ieee80211_vif){.drv_priv=&ap,.addr={2,0,0,0,0,4},
        .mld=true,.type=NL80211_IFTYPE_AP,.valid_links=9,.active_links=9};
    owner=(struct mt7996_sta){.deflink_id=3,.seclink_id=0,.woe_setup_id=3,
        .woe_setup_wcid=99,.woe_mlo_pending=mlo,.vif=&ap};
    client=(struct ieee80211_sta){.drv_priv=&owner,.mlo=mlo,.wme=true,
        .valid_links=mask,.addr={2,0,0,0,0,3}};
    for (int n=0;n<2;n++) {
        int id=n ? 3 : 0;
        struct mt7996_sta_link *l=n ? &owner.deflink : &secondary;
        struct ieee80211_link_sta *p=n ? &client.deflink : &partner;
        *p=(struct ieee80211_link_sta){.sta=&client,.link_id=id,.addr={2,0,0,0,0,5+n},
            .he_cap.has_he=true,.eht_cap.has_eht=true};
        if (!mlo && n) ether_addr_copy(p->addr,client.addr);
        *l=(struct mt7996_sta_link){.sta=&owner,.woe_mld_secure=true,.woe_ptk_ready=true,
            .wcid={.idx=98+n,.link_valid=true,.link_id=id,.phy_idx=n,.sta=true}};
        device.mt76.wcid[98+n]=&l->wcid;
        phy[n].band_idx=n;
        channel[n].band=n;
        ctxt[n].def.chan=&channel[n];
        vlinks[n]=(struct mt7996_vif_link){.mt76={.phy=&phy[n],.ctx=&ctxt[n],.idx=43+n,.band_idx=n}};
        bss[n]=(struct ieee80211_bss_conf){.vif=&iface,.link_id=id,.enable_beacon=true,
            .addr={2,0,0,0,0,9+n},.chanreq.oper.chan=&channel[n]};
        bss[n].bssid=bss[n].addr;
        iface.cfg[id]=&bss[n]; iface.links[id]=&vlinks[n];
        if (n || mlo) {client.link[id]=p; owner.link[id]=l;}
    }
    zte_mld5_direct=zte_mld5_all=zte_mld5_mlo=true;
    zte_mld2=false;
    zte_mld5_peer[0]=0;
    checks=adds=withdrawals=unpins=0;
    deny=reset_race=fail_retire=false;
}
/* Keep logical setup ID 3 while exchanging the two actual radios. */
static void low_band(void) {
    owner.deflink.wcid.phy_idx=0; secondary.wcid.phy_idx=1;
    bss[0].link_id=3; bss[1].link_id=0;
    iface.cfg[3]=&bss[0]; iface.cfg[0]=&bss[1];
    iface.links[3]=&vlinks[0]; iface.links[0]=&vlinks[1];
}
static void publish(void) {
    mt7996_zte_woe_sta_update(&device,&iface,&client,true);
    assert(!device.mt76.mutex);
}
#define REJECT(change) do { setup(true); change; publish(); \
    assert(!checks && !owner.deflink.woe_vport); } while (0)
static void gate_tests(void) {
    assert(!zte_mld5_peer[0]);
#ifdef G100_MLD_WOE_LAB
    assert(zte_mld5_direct && zte_mld5_all && zte_mld5_mlo && zte_mld2);
#else
    assert(!zte_mld5_direct && !zte_mld5_all && !zte_mld5_mlo && !zte_mld2);
#endif
    setup(true); deny=true;
    assert(mt7996_zte_woe_sta_update(&device,&iface,&client,true)==-EBUSY);
    assert(!owner.deflink.woe_vport && !adds && checks==1);
    setup(true); publish(); assert(adds==1 && owner.deflink.woe_vport==19);
    assert(ether_addr_equal(ap.woe_setup_bssid[1],bss[1].addr));
    mt7996_zte_woe_sta_update(&device,&iface,&client,false);
    assert(withdrawals==1 && !owner.deflink.woe_vport);
    setup(false); zte_mld5_mlo=false; publish(); assert(adds==1);
    /* Single-link 2.4 GHz peer still admits under zte_mld2, while dual-link
     * MLO setup on 2.4 GHz is strictly rejected to avoid trapping MLO downlink
     * on a sleeping 20 MHz 2.4 GHz link instead of awake 5 GHz.
     */
    setup(false); low_band(); publish(); assert(!checks);
    zte_mld2=true; publish(); assert(adds==1 && owner.deflink.woe_vport==18);
    assert(ether_addr_equal(ap.woe_setup_bssid[0],bss[0].addr));
    mt7996_zte_woe_sta_update(&device,&iface,&client,false);
    assert(withdrawals==1 && !owner.deflink.woe_vport);
    setup(true); low_band(); publish(); assert(!checks);
    zte_mld2=true; publish(); assert(!checks && !adds && !owner.deflink.woe_vport);
    setup(false); low_band(); zte_mld2=true; owner.deflink.wcid.hw_key_idx=1; publish();
    assert(!checks);
    setup(true); zte_mld5_all=false; zte_mld5_direct=false;
    strcpy(zte_mld5_peer,"02:00:00:00:00:03"); publish();
    assert(checks==1 && !adds && !owner.deflink.woe_vport);
    zte_mld5_direct=true; publish(); assert(adds==1);
    REJECT(zte_mld5_mlo=false);
    REJECT(zte_mld5_direct=false);
    REJECT(zte_mld5_all=false);
    REJECT(strcpy(zte_mld5_peer,"02:00:00:00:00:03"));
    REJECT(owner.woe_setup_id=0);
    REJECT(owner.deflink_id=0);
    REJECT(owner.woe_setup_wcid=98);
    REJECT(owner.seclink_id=3);
    REJECT(owner.seclink_id=15);
    REJECT(owner.woe_mlo_pending=false);
    REJECT(owner.woe_link_gen++);
    REJECT(owner.deflink.woe_mld_secure=false);
    REJECT(secondary.woe_mld_secure=false);
    REJECT(secondary.woe_ptk_ready=false);
    REJECT(owner.deflink.woe_ptk_ready=false);
    REJECT(secondary.wcid.hw_key_idx=1);
    REJECT(owner.deflink.wcid.hw_key_idx=1);
    REJECT(secondary.wcid.idx=99);
    REJECT(device.mt76.wcid[99]=NULL);
    REJECT(device.mt76.wcid[98]=NULL);
    REJECT(secondary.wcid.sta_disabled=true);
    REJECT(client.link[3]=&partner);
    REJECT(client.valid_links=BIT(3));
    REJECT(client.eml_cap=IEEE80211_EML_CAP_EMLSR_SUPP);
    REJECT(iface.active_links=BIT(3));
    REJECT(bss[0].csa_active=true);
    REJECT(bss[1].enable_beacon=false);
    REJECT(phy[1].band_idx=0);
    REJECT(low_band(); zte_mld2=true; channel[0].band=NL80211_BAND_5GHZ);
    REJECT(low_band(); zte_mld2=true; secondary.wcid.phy_idx=0);
    REJECT(low_band(); zte_mld2=true; ap.woe_setup_bssid[0][0]=2);
    REJECT(engine.ser_in_progress=true);
    REJECT(device.recovery.hw_full_reset=true);
    setup(true); deny=true; publish(); assert(checks==1 && !adds && !owner.deflink.woe_vport);
    setup(true); reset_race=true; publish();
    assert(adds==1 && withdrawals==1 && !owner.deflink.woe_vport);
    setup(true); reset_race=true; fail_retire=true; publish();
    assert(withdrawals==1 && owner.deflink.woe_vport==19 && device.recovery.restart);
}
"""

MCU = r"""
enum set_key_cmd { DISABLE_KEY, SET_KEY };
enum ieee80211_sta_state { IEEE80211_STA_NOTEXIST, IEEE80211_STA_NONE,
    IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED };
enum mt76_sta_event { MT76_STA_EVENT_ASSOC, MT76_STA_EVENT_AUTHORIZE,
                      MT76_STA_EVENT_DISASSOC };
enum { CONN_STATE_CONNECT, CONN_STATE_PORT_SECURE, CONN_STATE_DISCONNECT };
enum { WLAN_CIPHER_SUITE_TKIP, WLAN_CIPHER_SUITE_CCMP, WLAN_CIPHER_SUITE_CCMP_256,
    WLAN_CIPHER_SUITE_GCMP, WLAN_CIPHER_SUITE_GCMP_256, WLAN_CIPHER_SUITE_SMS4,
    WLAN_CIPHER_SUITE_AES_CMAC, WLAN_CIPHER_SUITE_BIP_CMAC_256, WLAN_CIPHER_SUITE_BIP_GMAC_128,
    WLAN_CIPHER_SUITE_BIP_GMAC_256, WLAN_CIPHER_SUITE_WEP40, WLAN_CIPHER_SUITE_WEP104 };
#define NL80211_IFTYPE_ADHOC 2
#define NL80211_IFTYPE_MESH_POINT 3
#define IEEE80211_KEY_FLAG_GENERATE_MMIE 4
#define fallthrough __attribute__((fallthrough))
#define MT_WCID_TX_INFO_SET 1
#define ARRAY_SIZE(x) ((int)(sizeof(x)/sizeof((x)[0])))
#define container_of(p,t,f) ((t *)((char *)(p)-offsetof(t,f)))
#define cpu_to_le16(x) (x)
#define le16_to_cpu(x) (x)
#define __packed __attribute__((packed))
struct ieee80211_hw { int *wiphy; };
struct ieee80211_channel_switch { unsigned count; };
struct ieee80211_key_conf { int flags, link_id, keyidx, cipher; };
struct wiphy;
struct sk_buff { u16 words[64]; u8 *data; unsigned headroom, len; };
struct tlv;
static struct sk_buff packet;
static struct ieee80211_hw radio;
static struct ieee80211_key_conf key;
static bool uploaded;
static int bad_key_link, bad_sta_link, reply_mode;
#define mt7996_hw_dev(h) (&device)
#define mt76_hw(d) (&radio)
#define mt7996_vif_link_phy(l) ((struct mt7996_phy *)(l))
#define mt76_connac_mcu_get_cipher(c) (c)
#define mt7996_mcu_add_bss_info(...) ((void)0)
#define mt76_wcid_key_setup(...) ((void)0)
#define mt7996_mcu_add_beacon(...) ((void)0)
#define mt7996_mcu_sta_key_tlv(d,w,s,k,op) ((w)->link_id==bad_key_link ? -EIO : 0)
#define for_each_set_bit(i,mask,n) for ((i)=0;(i)<(n);(i)++) if (*(mask)&BIT(i))
#define for_each_sta_active_link(v,s,l,i) for ((i)=0;(i)<15;(i)++) \
    if (((v)->active_links & BIT(i)) && ((l)=(s)->link[(i)]))
#define mt7996_set_active_links(...) ((void)0)
#define mt7996_mac_sta_remove(...) ((void)0)
static unsigned long removed;
static unsigned int released, switched;
struct mt7996_phy { struct { int num_sta; } *mt76; };
#define __mt7996_phy(d,id) ((struct mt7996_phy *)NULL)
#define mt7996_mac_wtbl_update(...) ((void)0)
#define spin_lock_bh(...) ((void)0)
#define spin_unlock_bh(...) ((void)0)
#define list_empty(...) true
#define list_del_init(...) ((void)0)
#define rcu_assign_pointer(p,v) ((p)=(v))
#define dev_err_ratelimited(...) ((void)0)
#define mt76_wcid_mask_clear(mask,idx) (released=(idx))
#define mt76_dereference(p,d) (assert((d)->mutex),(p))
#define mt7996_sta_init_txq_wcid(s,idx) (switched=(idx))
#define kfree_rcu(...) ((void)0)
#define lockdep_is_held(m) (*(m))
#define rcu_replace_pointer(p,v,held) replace_link(&(p),v,held)
static struct mt7996_sta_link *replace_link(struct mt7996_sta_link **p,
                                             struct mt7996_sta_link *v, bool held) {
    struct mt7996_sta_link *old=*p;
    assert(held && !v);
    *p=v;
    return old;
}
static void mt76_wcid_cleanup(struct mt76_dev *d, struct mt76_wcid *wc) {
    assert(d->mutex && !d->wcid[wc->idx]);
    removed |= BIT(wc->link_id);
}
#define mt7996_mac_twt_teardown_flow(...) ((void)0)
#define mt7996_mcu_teardown_mld_sta(...) ((void)0)
#define mt7996_mcu_add_rate_ctrl(...) 0
#define mt76_connac_mcu_add_tlv(s,t,n) ((struct tlv *)(s))
#define __mt76_connac_mcu_alloc_sta_req(d,l,w,n) ((void)(w), &packet)
#define IS_ERR(s) false
#define PTR_ERR(s) (-EIO)
#define mt76_connac_mcu_sta_basic_tlv(...) ((void)0)
#define mt7996_mcu_sta_hdr_trans_tlv(...) ((void)0)
#define mt7996_mcu_sta_tx_proc_tlv(...) ((void)0)
#define mt7996_mcu_sta_hdrt_tlv(...) ((void)0)
#define mt7996_mcu_sta_bfer_tlv(...) ((void)0)
#define mt7996_mcu_sta_bfee_tlv(...) ((void)0)
#define mt7996_mcu_sta_ht_tlv(...) ((void)0)
#define mt7996_mcu_sta_vht_tlv(...) ((void)0)
#define mt76_connac_mcu_sta_uapsd(...) ((void)0)
#define mt7996_mcu_sta_amsdu_tlv(...) ((void)0)
#define mt7996_mcu_sta_he_tlv(...) ((void)0)
#define mt7996_mcu_sta_he_6g_tlv(...) ((void)0)
#define mt7996_mcu_sta_eht_tlv(...) ((void)0)
#define mt7996_mcu_sta_muru_tlv(...) ((void)0)
#define mt7996_mcu_sta_eht_mld_tlv(...) ((void)0)
#define mt7996_mcu_add_group(d,l,w) ((w)->link_id==bad_sta_link ? -EIO : 0)
#define dev_kfree_skb(s) ((void)0)
#define mt76_mcu_skb_send_msg(d,s,c,wait) (assert((d)->mutex && (wait)), 0)
#define MCU_UNI_CMD_EVENT BIT(1)
#define MCU_UNI_CMD_UNSOLICITED_EVENT BIT(2)
#define MCU_UNI_EVENT_RESULT 1
#define MCU_UNI_CMD_STA_REC_UPDATE 3
#define MCU_WMWA_UNI_CMD(x) (0x10000 | MCU_UNI_CMD_##x)
#define skb_headroom(s) ((s)->headroom)
#define skb_headlen(s) ((s)->len)
#define le32_to_cpu(x) (x)
#define wiphy_work_queue(w,work) do { assert(!device.mt76.mutex); (work)->pending=true; } while(0)
static void ieee80211_iter_keys(struct ieee80211_hw *h, struct ieee80211_vif *v,
    void (*cb)(struct ieee80211_hw *, struct ieee80211_vif *, struct ieee80211_sta *,
               struct ieee80211_key_conf *, void *), void *data) {
    if (uploaded) cb(h, &iface, &client, &key, data);
}
static int mt7996_mac_sta_add_links(struct mt7996_dev *d, struct ieee80211_vif *v,
                                    struct ieee80211_sta *s, unsigned long mask) {
    assert(d->mt76.mutex);
    if (mask & BIT(3)) owner.deflink_id=3;
    if (mask & BIT(0)) owner.seclink_id=0;
    return 0;
}
"""

ACK = r"""
static int mt76_mcu_skb_send_and_get_msg(struct mt76_dev *d, struct sk_buff *skb,
                                         int cmd, bool wait, struct sk_buff **out) {
    static struct { struct mt7996_mcu_rxd rxd; struct mt7996_mcu_uni_event event; } response;
    static struct sk_buff reply;
    assert(d->mutex && wait && out);
    response.rxd=(struct mt7996_mcu_rxd){.eid=1,.seq=4,.option=MCU_UNI_CMD_EVENT};
    response.event=(struct mt7996_mcu_uni_event){.cid=3,.status=0};
    reply.data=(u8 *)&response.event;
    reply.headroom=sizeof(response.rxd);
    reply.len=sizeof(response.event);
    *out=&reply;
    switch (reply_mode) {
    case 1: response.rxd.eid=2; break;
    case 2: response.rxd.seq=0; break;
    case 3: response.rxd.option=0; break;
    case 4: response.rxd.option|=MCU_UNI_CMD_UNSOLICITED_EVENT; break;
    case 5: response.event.cid=4; break;
    case 6: response.event.status=1; break;
    case 7: reply.len--; break;
    case 8: reply.headroom--; break;
    case 9: *out=NULL; break;
    case 10: *out=NULL; return -ETIMEDOUT;
    }
    return 0;
}
"""

LIFECYCLE = r"""
static void drain(void) {
    if (device.woe_rekey_work.pending) {
        device.woe_rekey_work.pending=false;
        mt7996_woe_rekey_work(NULL,&device.woe_rekey_work);
    }
    assert(!device.mt76.mutex);
}
static int transition(enum ieee80211_sta_state from, enum ieee80211_sta_state to) {
    return mt7996_sta_state(&radio,&iface,&client,from,to);
}
static int send_key(enum set_key_cmd cmd) {
    int result=mt7996_set_key(&radio,cmd,&iface,&client,&key);
    uploaded=(!result && cmd==SET_KEY);
    return result;
}
static void associate(bool replay) {
    setup(true);
    bad_key_link=bad_sta_link=-1; removed=released=switched=0;
    reply_mode=0;
    owner.deflink.woe_ptk_ready=secondary.woe_ptk_ready=false;
    owner.deflink.woe_mld_secure=secondary.woe_mld_secure=false;
    key=(struct ieee80211_key_conf){IEEE80211_KEY_FLAG_PAIRWISE,-1,0,WLAN_CIPHER_SUITE_CCMP};
    if (!replay) client.valid_links=BIT(3);
    assert(!transition(IEEE80211_STA_NOTEXIST, IEEE80211_STA_NONE));
    assert(owner.woe_setup_id==(replay ? IEEE80211_LINK_UNSPECIFIED : 3));
    if (!replay) {
        client.valid_links=BIT(3)|BIT(0);
        assert(!mt7996_mac_sta_change_links(&radio,&iface,&client,BIT(3),client.valid_links));
    }
    assert(!transition(IEEE80211_STA_AUTH,IEEE80211_STA_ASSOC));
    assert(!owner.deflink.woe_mld_secure);
    assert(!send_key(SET_KEY));
    assert(owner.deflink.woe_ptk_ready && secondary.woe_ptk_ready);
    assert(!device.woe_rekey_work.pending && !checks);
}
static int authorize(void) {
    return transition(IEEE80211_STA_ASSOC,IEEE80211_STA_AUTHORIZED);
}
static void lifecycle_tests(void) {
    struct sta_rec_mld_setup *mld=(void *)&packet;
    struct mld_setup_link *links=(void *)mld->link_info;
    associate(false); assert(!authorize());
    assert(mld->link_num==2 && mld->setup_wcid==99 && mld->primary_id==99 &&
           mld->seconed_id==98 && ether_addr_equal(mld->mld_addr,client.addr));
    assert(links[0].wcid==98 && links[0].bss_idx==43);
    assert(links[1].wcid==99 && links[1].bss_idx==44);
    assert(device.woe_rekey_work.pending && !checks);
    drain(); assert(adds==1 && !owner.woe_mlo_pending);
    assert(!send_key(DISABLE_KEY)); assert(withdrawals==1);
    assert(!send_key(SET_KEY)); drain(); assert(adds==1 && !owner.deflink.woe_vport);
    associate(false); bad_sta_link=0; assert(authorize()==-EIO); drain(); assert(!checks);
    associate(false); bad_sta_link=3; assert(authorize()==-EIO); drain(); assert(!checks);
    for (int mode=1;mode<=10;mode++) {
        associate(false); reply_mode=mode;
        assert(authorize()==(mode==10 ? -ETIMEDOUT : 0));
        drain(); assert(!checks && !secondary.woe_mld_secure);
        associate(false); reply_mode=mode;
        assert(send_key(SET_KEY)==(mode==10 ? -ETIMEDOUT : 0));
        assert(!secondary.woe_ptk_ready);
        reply_mode=0; assert(!authorize()); drain(); assert(!checks);
    }
    associate(false); bad_key_link=3; assert(send_key(SET_KEY)==-EIO);
    assert(!authorize()); drain(); assert(!checks);
    associate(true); assert(!authorize()); drain(); assert(!checks);
    associate(false); iface.active_links=BIT(3); assert(!authorize());
    assert(!owner.deflink.woe_mld_secure); drain(); assert(!checks);
    associate(false); assert(!authorize()); uploaded=false; drain(); assert(!checks);
    associate(false); assert(!authorize());
    assert(!transition(IEEE80211_STA_AUTHORIZED,IEEE80211_STA_ASSOC)); drain(); assert(!checks);
    associate(false); assert(!authorize());
    assert(!mt7996_mac_sta_change_links(&radio,&iface,&client,9,8)); drain(); assert(!checks);
    associate(false); assert(!authorize()); mt7996_woe_mlo_leave(&iface); drain(); assert(!checks);
    associate(false); assert(!authorize()); drain(); assert(adds==1);
    mt7996_woe_mlo_leave(&iface); assert(unpins==1);
    associate(false); assert(!authorize()); drain(); assert(adds==1);
    assert(!mt7996_mac_sta_change_links(&radio,&iface,&client,9,1));
    assert(withdrawals==1 && !owner.deflink.woe_vport);
    assert(released==99 && switched==98 && !owner.link[3] && !device.mt76.wcid[99]);
    associate(false); assert(!authorize()); drain(); fail_retire=true;
    assert(mt7996_mac_sta_change_links(&radio,&iface,&client,9,1)==-EBUSY);
    assert(device.recovery.restart && owner.deflink.woe_vport==19 && removed==BIT(3));
    assert(!released && switched==98 && !owner.link[3] && !device.mt76.wcid[99]);
    associate(false); assert(!authorize()); drain(); fail_retire=true;
    assert(mt7996_mac_sta_change_links(&radio,&iface,&client,9,8)==-EBUSY);
    assert(device.recovery.restart && owner.deflink.woe_vport==19 && removed==BIT(0));
    assert(released==98 && !switched && !owner.link[0] && device.mt76.wcid[99]);
    for (unsigned count=0; count<=1; count++) {
        struct ieee80211_channel_switch sw={.count=count};
        associate(false); low_band(); zte_mld2=true;
        assert(!authorize()); drain(); assert(!adds && !owner.deflink.woe_vport);
        assert(links[1].bss_idx==43);
        associate(false); zte_mld2=true;
        assert(!authorize()); drain(); assert(owner.deflink.woe_vport==19);
        ap.woe_setup_bss[0]=43; ether_addr_copy(ap.woe_setup_bssid[0],bss[0].addr);
        assert(!mt7996_pre_channel_switch(&radio,&iface,&sw));
        assert(unpins==2 && ap.woe_link_gen==1);
        assert(!mt7996_pre_channel_switch(&radio,&iface,&sw));
        assert(unpins==2);
        associate(false); assert(!authorize());
        assert(!mt7996_pre_channel_switch(&radio,&iface,&sw));
        drain(); assert(!adds);
    }
    return;
}
"""


class MldPeerTests(unittest.TestCase):
    def test_two_link_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = DEFS + GATE + FIXTURE + "int main(void) { gate_tests(); }"
            compile_run(Path(tmp), code)
            compile_run(Path(tmp), "#define G100_MLD_WOE_LAB\n" + code)

    def test_setup_command_and_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            sources(work)
            directory = work / "mt7996"
            for name in ("mcu.c", "mcu.h"):
                if not (directory / name).exists():
                    snapshot = Path(os.environ["MT76_AFTER_212"])
                    (directory / name).write_bytes((snapshot / "mt7996" / name).read_bytes())
            for num in (215, 216, 217, 218):
                apply_patch(next(PATCHES.glob(f"{num}-*.patch")), work)
            main = (directory / "main.c").read_text()
            mcu = (directory / "mcu.c").read_text()
            header = (directory / "mcu.h").read_text()
            parts = [DEFS, GATE, FIXTURE, MCU]
            for name in ("mt7996_mcu_rxd", "mt7996_mcu_uni_event",
                         "sta_rec_mld_setup", "mld_setup_link"):
                parts.append(re.search(r"^struct " + name + r" \{.*?^\}(?: __packed)?;",
                                       header, re.M | re.S).group())
            parts.append(ACK)
            for name in ("mt7996_woe_sta_confirmed", "mt7996_woe_send_sta",
                         "mt7996_mcu_sta_mld_setup_tlv", "mt7996_mcu_add_sta",
                         "mt7996_mcu_add_key"):
                parts.append(function(mcu, name))
            for name in ("mt7996_set_hw_key", "mt7996_woe_mlo_leave", "mt7996_pre_channel_switch",
                         "mt7996_woe_rekey_iter", "mt7996_woe_rekey_work", "mt7996_set_key",
                         "mt7996_mac_sta_deinit_link", "mt7996_mac_sta_remove_links",
                         "mt7996_mac_sta_change_links", "mt7996_mac_sta_add",
                         "mt7996_mac_sta_event", "mt7996_sta_state"):
                parts.append(function(main, name))
            parts += [LIFECYCLE, "int main(void) { lifecycle_tests(); }"]
            compile_run(work, "\n".join(parts))


if __name__ == "__main__":
    unittest.main()
