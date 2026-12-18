# SPDX-License-Identifier: GPL-2.0-only
"""Replay ALL_STA data on the patched mt76 C parser; no radio or network I/O."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

NAME = '230-mt7996-woe-refresh-data-rate.patch'


def prepare(work):
    # The optional, expanded snapshot is useful for isolated, pre-build tests.
    if os.environ.get('MT76_AFTER_228') and os.environ.get('MT76_ARCHIVE', '-') == '-':
        src = Path(os.environ['MT76_AFTER_228'])
        (work / 'mt7996').mkdir()
        for name in ('mt76.h', 'mt76_connac_mcu.h', 'mt76_connac3_mac.h', 'tx.c',
                     'mt7996/mt7996.h', 'mt7996/mcu.h', 'mt7996/mcu.c',
                     'mt7996/mac.c', 'mt7996/debugfs.c'):
            shutil.copyfile(src / name, work / name)
        patch = Path(__file__).resolve().with_name(NAME)
        if not patch.exists():
            patch = Path(__file__).resolve().parents[2] / 'package/kernel/mt76/woe/patches' / NAME
        subprocess.run(['patch', '-f', '-p1', '-F', '0', '-i', patch],
                       cwd=work, check=True, capture_output=True)
        return

    if __package__:
        from .test_ps_sync import PATCHES, apply_patch, prepare as prepare_to_228
    else:
        from test_ps_sync import PATCHES, apply_patch, prepare as prepare_to_228
    prepare_to_228(work)
    if 'mt7996_mcu_refresh_woe_rate(' not in (work / 'mt7996/mcu.c').read_text():
        # The rate change is independent of the optional drain patch.
        apply_patch(PATCHES / NAME, work)


def snippet(text, start, end):
    pos = text.index(start)
    return text[pos:text.index(end, pos) + len(end)] + '\n'


def replay(work):
    radio = work / 'mt7996'
    mcu = (radio / 'mcu.c').read_text()
    mh = (radio / 'mcu.h').read_text()
    mac = (radio / 'mac.c').read_text()
    mt = (work / 'mt76.h').read_text()
    db = (radio / 'debugfs.c').read_text()
    src = (work / 'mt76_connac_mcu.h').read_text()
    connac = (work / 'mt76_connac3_mac.h').read_text()
    assert re.search(r'#define\s+MT_RXD0_LENGTH\s+GENMASK\(15, 0\)', connac)
    assert 'spin_lock_bh(&dev->status_lock)' in snippet(
        (work / 'tx.c').read_text(), '\nmt76_tx_status_lock(', '\n}')
    txs = snippet(mac, '\nmt7996_mac_add_txs_skb(', '\n}')
    assert txs.index('mt76_tx_status_lock(') < txs.index('wcid->rate = rate;') < txs.index('mt76_tx_status_unlock(')
    assert 'debugfs_create_file("woe_rate", 0400' in db
    helper = snippet(mcu, 'static bool\nmt7996_mcu_refresh_woe_rate(', '\n}')
    assert 'tx->rx_' not in helper
    return ''.join((
        HEAD,
        snippet(mt, 'enum mt76_phy_type {', '\n};'),
        snippet(src, 'enum UNI_ALL_STA_INFO_TAG {', '\n};'),
        snippet(mh, 'struct mt7996_mcu_rxd {', '\n};'),
        snippet(mh, 'struct all_sta_trx_rate {', '\n} __packed;'),
        snippet(mh, 'struct mt7996_mcu_all_sta_info_event {', '\n} __packed;'),
        snippet((radio / 'mt7996.h').read_text(), 'struct mt7996_woe_rate_stats {', '\n};'),
        SHIMS,
        snippet(mcu, 'static int\nmt7996_mcu_update_tx_gi(', '\n}'),
        helper,
        snippet(mcu, 'static void\nmt7996_mcu_rx_all_sta_info_event(', '\n}'),
        snippet(db, 'static int mt7996_woe_rate_show(', '\n}'),
        CASES,
    ))


HEAD = r"""
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16, __le16;
typedef uint32_t __le32;
typedef unsigned int atomic_t;
#define __packed __attribute__((packed))
#define DECLARE_FLEX_ARRAY(type, name) struct { struct {} __e_ ## name; type name[]; }
#define IEEE80211_NUM_ACS 4
#define MT_RXD0_LENGTH 65535U
#define MT7996_WTBL_STA 11
#define MT_BAND1 1
#define NL80211_BAND_5GHZ 1
#define IEEE80211_MLD_MAX_NUM_LINKS 15
#define BIT(n) (1U << (n))
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define READ_ONCE(x) (x)
#define rcu_dereference(x) (x)
#define container_of(ptr,t,m) ((t *)((char *)(ptr)-offsetof(t,m)))
#define hweight8(x) __builtin_popcount(x)
#define le16_to_cpu(x) (x)
#define le32_to_cpu(x) (x)
#define atomic_inc(x) (++*(x))
#define atomic_add(n,x) (*(x)+=(n))
#define atomic_read(x) (*(x))
#define dev_err(...) do { assert(!locked); } while (0)
#define seq_printf(s,...) snprintf((s)->buf,sizeof((s)->buf),__VA_ARGS__)
enum { IEEE80211_STA_RX_BW_20, IEEE80211_STA_RX_BW_40, IEEE80211_STA_RX_BW_80,
       IEEE80211_STA_RX_BW_160, IEEE80211_STA_RX_BW_320 };
enum { RATE_INFO_BW_20, RATE_INFO_BW_5, RATE_INFO_BW_10, RATE_INFO_BW_40,
       RATE_INFO_BW_80, RATE_INFO_BW_160, RATE_INFO_BW_320 };
enum { RATE_INFO_FLAGS_MCS=1, RATE_INFO_FLAGS_VHT_MCS=2, RATE_INFO_FLAGS_SHORT_GI=4,
       RATE_INFO_FLAGS_HE_MCS=16, RATE_INFO_FLAGS_EHT_MCS=128 };
enum { NL80211_RATE_INFO_HE_GI_3_2=2, NL80211_RATE_INFO_EHT_GI_3_2=2 };
"""


SHIMS = r"""
_Static_assert(sizeof(struct mt7996_mcu_rxd)==44,"RXD");
_Static_assert(sizeof(struct mt7996_mcu_all_sta_info_event)==16,"ALL_STA");
_Static_assert(offsetof(struct mt7996_mcu_all_sta_info_event,sta_num)==10,"count");
_Static_assert(sizeof(struct all_sta_trx_rate)==20,"stride");
_Static_assert(offsetof(struct all_sta_trx_rate,tx_mode)==4,"TX");
_Static_assert(offsetof(struct all_sta_trx_rate,tx_nss)==11,"TX NSS");
_Static_assert(offsetof(struct all_sta_trx_rate,rx_rate)==12,"RX");
_Static_assert(UNI_ALL_STA_TXRX_RATE==0,"rate tag");
struct seq_file { void *private; char buf[512]; };
struct sk_buff { u8 *data; unsigned int len; bool fail; };
struct rate_info {
    u16 flags,legacy;
    u8 bw,nss,mcs,he_gi,he_dcm,he_ru_alloc,eht_gi,eht_ru_alloc;
};
struct ieee80211_link_sta {
    u8 rx_nss,bandwidth,link_id;
    struct { bool has_he; } he_cap;
    struct { bool has_eht; } eht_cap;
    struct { bool vht_supported; } vht_cap;
};
struct ieee80211_sta {
    bool mlo;
    u16 valid_links;
    struct ieee80211_link_sta deflink, *link[IEEE80211_MLD_MAX_NUM_LINKS];
};
struct ieee80211_channel { unsigned int band; };
struct mt76_phy {
    struct { struct ieee80211_channel *chan; } chandef;
    bool offchannel;
    u8 band_idx,antenna_mask;
};
struct mt76_wcid {
    u16 idx;
    u8 offchannel:1,sta:1,sta_disabled:1,phy_idx:2;
    u8 link_id:4;
    bool link_valid;
    struct { unsigned int tx_bytes,rx_bytes,tx_packets,rx_packets; } stats;
    struct mt76_wcid *def_wcid;
    struct rate_info rate;
};
struct mt7996_sta_link {
    struct mt76_wcid wcid;
    bool woe_ptk_ready,woe_pm_fallback,woe_mld_secure;
    u8 woe_vport;
    struct { u8 flowid_mask; } twt;
};
struct mt7996_dev {
    struct {
        struct mt76_wcid *slots[16];
        struct mt76_phy *phys[2];
        int status_lock;
        bool chip,woe,tcf;
    } mt76;
    struct mt7996_woe_rate_stats woe_rate;
};
static struct mt7996_dev dev;
static struct mt7996_sta_link link1;
static struct ieee80211_sta sta1;
static struct mt76_phy phy1;
static struct ieee80211_channel chan1;
static int rcu,locked,inject;
#define is_mt7990(m) ((m)->chip)
#define mt76_zte_woe_active(m) ((m)->woe)
#define rcu_read_lock() do { assert(!rcu); rcu++; } while (0)
#define rcu_read_unlock() do { assert(rcu && !locked); rcu--; } while (0)
static bool mt7996_zte_tcf_active(struct mt7996_dev *d)
{ assert(rcu && locked); return d->mt76.tcf; }
static bool skb_linearize(struct sk_buff *skb) { return skb->fail; }
static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *w)
{ assert(rcu && locked); return w && w->sta ? &sta1 : NULL; }
static struct mt76_wcid *mt76_wcid_ptr(struct mt7996_dev *d,u16 id)
{ assert(rcu); return id<ARRAY_SIZE(d->mt76.slots)?d->mt76.slots[id]:NULL; }
static void spin_lock_bh(int *lk)
{
    assert(lk==&dev.mt76.status_lock && rcu && !locked);
    if(inject==1) dev.mt76.slots[1]=NULL;
    if(inject==2) link1.wcid.rate=(struct rate_info){.flags=RATE_INFO_FLAGS_HE_MCS,.mcs=5,.nss=1};
    if(inject==3) link1.woe_vport=0;
    locked++;
}
static void spin_unlock_bh(int *lk)
{ assert(lk==&dev.mt76.status_lock && locked==1 && rcu); locked--; }
"""


CASES = r"""
static u8 packet[2048] __attribute__((aligned(8)));
static struct sk_buff skb;
#define RX ((struct mt7996_mcu_rxd *)packet)
#define EVT ((struct mt7996_mcu_all_sta_info_event *)(packet+44))
#define TX EVT->rate[0]
#define W link1.wcid
#define R W.rate
#define S dev.woe_rate
#define PEER sta1.deflink
static void size_event(unsigned int n, unsigned int stride)
{
    skb.len=60+n*stride;
    assert(skb.len<=sizeof(packet));
    RX->rxd[0]=skb.len|0xcafe0000;
    RX->len=skb.len-32;
    EVT->len=12+n*stride;
    EVT->sta_num=n;
}
static void init(void)
{
    memset(packet,0,sizeof(packet));
    dev=(struct mt7996_dev){};
    link1=(struct mt7996_sta_link){};
    sta1=(struct ieee80211_sta){};
    phy1=(struct mt76_phy){};
    dev.mt76.chip=dev.mt76.tcf=dev.mt76.woe=true;
    chan1.band=NL80211_BAND_5GHZ;
    phy1.band_idx=MT_BAND1;
    phy1.antenna_mask=3;
    phy1.chandef.chan=&chan1;
    dev.mt76.phys[1]=&phy1;
    dev.mt76.slots[1]=&W;
    W.idx=1; W.sta=true; W.link_valid=true; W.phy_idx=1; W.link_id=1;
    W.def_wcid=&W;
    link1.woe_pm_fallback=link1.woe_ptk_ready=true;
    link1.woe_vport=16;
    sta1.valid_links=BIT(1);
    sta1.link[1]=&PEER;
    PEER.link_id=1;
    PEER.rx_nss=2;
    PEER.bandwidth=IEEE80211_STA_RX_BW_160;
    PEER.vht_cap.vht_supported=PEER.he_cap.has_he=PEER.eht_cap.has_eht=true;
    R=(struct rate_info){.legacy=60,.flags=RATE_INFO_FLAGS_SHORT_GI,.he_gi=2,
        .eht_gi=2,.he_dcm=1,.he_ru_alloc=7,.eht_ru_alloc=4,.mcs=3};
    skb=(struct sk_buff){.data=packet};
    size_event(1,20);
    TX=(struct all_sta_trx_rate){.wlan_idx=1,.tx_mode=MT_PHY_TYPE_HE_SU,
        .tx_mcs=11,.tx_nss=2,.tx_gi=1,.tx_bw=IEEE80211_STA_RX_BW_80,
        .rx_mode=MT_PHY_TYPE_VHT,.rx_rate=1,.rx_nsts=7,.rx_bw=3};
    inject=0;
}
static void run(void)
{
    mt7996_mcu_rx_all_sta_info_event(&dev,&skb);
    assert(!rcu && !locked);
    assert(S.rows==S.no_wcid+S.unbound+S.eligible);
    assert(S.eligible==S.keep_data+S.bad_mode+S.bad_phy+S.from_empty+S.from_legacy);
    assert(S.from_empty+S.from_legacy==S.vht+S.he+S.eht);
    assert(S.from_6m<=S.from_legacy);
}
static void accepted(void)
{
    init(); run();
    assert(S.frames==1 && S.eligible==1 && S.from_legacy==1 && S.from_6m==1 && S.he==1);
    assert(R.flags==RATE_INFO_FLAGS_HE_MCS && R.he_gi==1 && R.mcs==11 && R.nss==2);
    assert(R.bw==RATE_INFO_BW_80 && !R.legacy && !R.eht_gi && !R.he_dcm && !R.he_ru_alloc && !R.eht_ru_alloc);
    TX.tx_mcs=3; TX.tx_gi=2; run();
    assert(S.keep_data==1 && R.mcs==11 && R.he_gi==2 && R.nss==2);
    struct seq_file out={.private=&dev};
    assert(!mt7996_woe_rate_show(&out,NULL));
    assert(strstr(out.buf,"frames=2 rows=2 ") && strstr(out.buf,"from_6m=1 ") && !strstr(out.buf,"wcid=" "1 "));
    init(); R=(struct rate_info){}; TX.tx_mode=MT_PHY_TYPE_EHT_SU; TX.tx_mcs=13;
    TX.tx_bw=IEEE80211_STA_RX_BW_160; TX.tx_gi=2; run();
    assert(S.from_empty && S.eht && R.mcs==13 && R.eht_gi==2 && R.bw==RATE_INFO_BW_160);
    assert(R.flags==RATE_INFO_FLAGS_EHT_MCS && !R.he_gi);
    /* Bound 5 GHz MLO setup WCID with verified secure state refreshes 6M -> EHT. */
    init(); sta1.mlo=true; sta1.valid_links=BIT(0)|BIT(1); link1.woe_mld_secure=true;
    TX.tx_mode=MT_PHY_TYPE_EHT_SU; TX.tx_mcs=8; TX.tx_bw=IEEE80211_STA_RX_BW_160;
    TX.tx_gi=1; run();
    assert(S.eligible==1 && S.from_legacy==1 && S.from_6m==1 && S.eht==1);
    assert(R.flags==RATE_INFO_FLAGS_EHT_MCS && R.mcs==8 && R.eht_gi==1 && R.bw==RATE_INFO_BW_160);
    init(); TX.tx_mode=MT_PHY_TYPE_VHT; TX.tx_mcs=9; TX.tx_bw=IEEE80211_STA_RX_BW_40; run();
    assert(S.vht==1 && !R.legacy && !R.he_gi && !R.eht_gi && R.nss==2 && R.bw==RATE_INFO_BW_40);
    assert(R.flags==(RATE_INFO_FLAGS_VHT_MCS|RATE_INFO_FLAGS_SHORT_GI));
    init(); TX.tx_bw=0; TX.tx_nss=1; TX.tx_mcs=0; TX.tx_gi=0; R.legacy=540; run();
    assert(S.he && S.from_legacy && !S.from_6m && !R.mcs && R.nss==1 && R.bw==RATE_INFO_BW_20);
    init(); size_event(70,20); EVT->more=1;
    EVT->rate[69]=TX; TX.wlan_idx=65535;
    run(); assert(S.rows==70 && S.he==1 && S.no_wcid==69);
    init(); skb.len+=4; run(); assert(S.he==1);
    init(); TX.tx_gi=3; run(); assert(S.gi_err && S.bad_phy && !S.he && R.legacy==60);
    init(); R=(struct rate_info){.flags=RATE_INFO_FLAGS_MCS,.mcs=6}; run();
    assert(S.keep_data && R.flags==RATE_INFO_FLAGS_MCS && R.mcs==6);
    init(); inject=1; run(); assert(S.no_wcid && R.legacy==60 && R.he_gi==2);
    init(); inject=2; run(); assert(S.keep_data && R.mcs==5 && R.nss==1 && R.he_gi==1);
    init(); inject=3; run(); assert(S.unbound && R.legacy==60);
}
#define GUARD(cmd) do { init(); cmd; run(); assert(S.unbound && !S.eligible && R.legacy==60 && R.he_gi==1); } while(0)
#define BAD(cmd) do { init(); cmd; run(); assert(S.bad_phy+S.bad_mode==1 && R.legacy==60); } while(0)
static void denied(void)
{
    GUARD(dev.mt76.chip=false); GUARD(dev.mt76.tcf=false); GUARD(dev.mt76.woe=false);
    GUARD(sta1.mlo=true); /* !woe_mld_secure */
    GUARD(sta1.mlo=true; link1.woe_mld_secure=true; sta1.valid_links=BIT(0));
    GUARD(sta1.mlo=true; link1.woe_mld_secure=true; link1.woe_pm_fallback=false);
    GUARD(sta1.mlo=true; link1.woe_mld_secure=true; W.def_wcid=NULL);
    GUARD(W.sta=0); GUARD(W.def_wcid=NULL);
    GUARD(W.sta_disabled=1); GUARD(W.offchannel=1); GUARD(W.link_valid=false);
    GUARD(W.phy_idx=0); GUARD(dev.mt76.phys[1]=NULL); GUARD(phy1.band_idx=0);
    GUARD(chan1.band=0); GUARD(phy1.chandef.chan=NULL); GUARD(phy1.offchannel=true);
    GUARD(W.link_id=15); GUARD(sta1.valid_links=3); GUARD(sta1.link[1]=NULL);
    GUARD(PEER.link_id=0); GUARD(link1.woe_pm_fallback=false); GUARD(link1.woe_ptk_ready=false);
    GUARD(link1.woe_vport=15); GUARD(link1.woe_vport=47); GUARD(link1.twt.flowid_mask=1);
    GUARD(W.idx=TX.wlan_idx=12; dev.mt76.slots[12]=&W);
    GUARD(W.idx=TX.wlan_idx=0; dev.mt76.slots[0]=&W);
    init(); W.idx=2; run(); assert(S.no_wcid && R.he_gi==2);
    BAD(TX.tx_nss=0); BAD(TX.tx_nss=3); BAD(phy1.antenna_mask=1);
    BAD(TX.tx_bw=4); BAD(TX.tx_bw=255); BAD(PEER.bandwidth=1); BAD(TX.tx_stbc=1);
    BAD(PEER.he_cap.has_he=false); BAD(TX.tx_mcs=12); BAD(TX.tx_mcs=16);
    BAD(TX.tx_mode=MT_PHY_TYPE_VHT; TX.tx_mcs=10);
    BAD(TX.tx_mode=MT_PHY_TYPE_VHT; TX.tx_mcs=8; TX.tx_gi=2);
    BAD(TX.tx_mode=MT_PHY_TYPE_VHT; TX.tx_mcs=9; TX.tx_bw=0);
    BAD(TX.tx_mode=MT_PHY_TYPE_EHT_SU; TX.tx_mcs=14);
    BAD(TX.tx_mode=MT_PHY_TYPE_EHT_SU; PEER.eht_cap.has_eht=false);
    BAD(TX.tx_mode=MT_PHY_TYPE_EHT_SU; TX.tx_gi=3);
    BAD(TX.tx_mode=MT_PHY_TYPE_HE_MU); BAD(TX.tx_mode=MT_PHY_TYPE_HE_TB);
    BAD(TX.tx_mode=MT_PHY_TYPE_HE_EXT_SU); BAD(TX.tx_mode=MT_PHY_TYPE_EHT_TRIG);
    BAD(TX.tx_mode=MT_PHY_TYPE_EHT_MU); BAD(TX.tx_mode=MT_PHY_TYPE_CCK);
    BAD(TX.tx_mode=MT_PHY_TYPE_HT); BAD(TX.tx_mode=MT_PHY_TYPE_OFDM; TX.rx_mode=MT_PHY_TYPE_HE_SU);
    BAD(TX.tx_mode=255);
}
#define TRUNC(cmd,field) do { init(); cmd; run(); assert(S.field==1 && !S.rows && R.legacy==60 && R.he_gi==2); } while(0)
static void bounds(void)
{
    for(unsigned int i=0;i<80;i++) {
        init(); skb.len=i; run();
        assert(!S.rows && R.legacy==60 && R.he_gi==2);
    }
    TRUNC(skb.fail=true,bad_head);
    TRUNC(RX->len=0,bad_fw); TRUNC(RX->len++,bad_fw);
    TRUNC(RX->rxd[0]--,bad_fw); TRUNC(RX->rxd[0]++,bad_fw);
    TRUNC(EVT->len=11,bad_tlv); TRUNC(EVT->len=33,bad_tlv);
    TRUNC(RX->len--; skb.len+=4,bad_tlv);
    TRUNC(EVT->len=31,bad_count); TRUNC(EVT->sta_num=65535,bad_count);
    TRUNC(EVT->sta_num=2,bad_count); TRUNC(size_event(71,20),bad_count);
    init(); size_event(0,20); run(); assert(S.frames==1 && !S.rows && !S.bad_count);
    init(); size_event(1,12); EVT->tag=UNI_ALL_STA_TXRX_MSDU_COUNT;
    EVT->msdu_cnt[0].tx_msdu_cnt=42; EVT->msdu_cnt[0].rx_msdu_cnt=9; run();
    assert(W.stats.tx_packets==42 && W.stats.rx_packets==9 && !S.frames);
    skb.len--; run(); assert(W.stats.tx_packets==42);
    init(); size_event(1,36); EVT->tag=UNI_ALL_STA_TXRX_ADM_STAT;
    memset(EVT->adm_stat,0,36); EVT->adm_stat[0].wlan_idx=1;
    EVT->adm_stat[0].tx_bytes[0]=3; EVT->adm_stat[0].rx_bytes[3]=55; run();
    assert(W.stats.tx_bytes==3 && W.stats.rx_bytes==55 && !S.frames);
    skb.len--; run(); assert(W.stats.tx_bytes==3);
    init(); EVT->tag=999; run(); assert(!S.frames && R.he_gi==2);
}
int main(void)
{
#ifdef CONFIG_MT7996_ZTE_WOE
    accepted(); denied(); bounds();
#else
    init(); mt7996_mcu_rx_all_sta_info_event(&dev,&skb);
    assert(!S.eligible && !S.he && R.legacy==60 && R.he_gi==1 && !rcu && !locked);
#endif
    return 0;
}
"""


class RateReplay(unittest.TestCase):
    def test_rate_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            prepare(work)
            code = replay(work)
            for enabled in (True, False):
                with self.subTest(woe=enabled):
                    opts = ['-DCONFIG_MT7996_ZTE_WOE'] if enabled else []
                    if os.environ.get('MT76_RATE_SANITIZE') == '1':
                        opts += ['-fsanitize=address,undefined', '-fno-sanitize-recover=all']
                    binary = work / 'test_rate'
                    subprocess.run(['cc', '-std=gnu11', '-O2', '-Wall', '-Werror',
                                    '-Wno-unused-function', '-Wno-unused-parameter',
                                    *opts, '-x', 'c', '-', '-o', binary],
                                   input=code, text=True, check=True)
                    subprocess.run([binary], timeout=8, check=True)


if __name__ == '__main__':
    unittest.main()

