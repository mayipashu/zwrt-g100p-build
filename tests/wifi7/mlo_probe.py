# SPDX-License-Identifier: GPL-2.0-only
"""Run the hostapd discovery gate, including its real bounded state and clock checks."""
from pathlib import Path
import subprocess
import tempfile
import unittest

PATCH = (Path(__file__).resolve().parents[2] / 'package/network/services/hostapd'
         / 'patches/806-mld-prefer-5ghz.patch')


def additions(patch, filename):
    diff = patch.split('+++ b/' + filename + '\n', 1)[1].split('--- a/', 1)[0]
    return '\n'.join(line[1:] for line in diff.splitlines() if line.startswith('+'))


PRELUDE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
#define ETH_ALEN 6
#define IEEE80211_EHT_CAPAB_MIN_LEN 11
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define os_memcpy memcpy
#define ether_addr_equal(a,b) (memcmp((a),(b),ETH_ALEN)==0)
#define is_zero_ether_addr(a) ether_addr_equal(a,"\0\0\0\0\0\0")
#define is_broadcast_ether_addr(a) ether_addr_equal(a,"\xff\xff\xff\xff\xff\xff")
#define is_multicast_ether_addr(a) ((a)[0]&1)
#define for_each_mld_link(p,h) for ((p)=(h); (p); (p)=(p)->next)
enum { HAPD_IFACE_ENABLED=1, WILDCARD_SSID_MATCH, EXACT_SSID_MATCH, CO_LOCATED_SSID_MATCH };
struct os_reltime { long sec, usec; };
static struct os_reltime now = { 100, 500000 };
static int clock_error;
static int os_get_reltime(struct os_reltime *out) { *out=now; return clock_error; }
static bool os_reltime_before(struct os_reltime *a, struct os_reltime *b) {
    return a->sec < b->sec || (a->sec == b->sec && a->usec < b->usec);
}
static bool is_24ghz_freq(int f) { return f >= 2400 && f <= 2484; }
struct ieee80211_mgmt { u8 sa[6], da[6], bssid[6]; };
struct ieee802_11_elems { const u8 *probe_req_mle, *eht_capabilities; int eht_capabilities_len; };
struct sta_info { u8 addr[6]; };
struct config { bool mld_ap, mlo_prefer_5ghz, send_probe_response, ignore_broadcast_ssid; };
struct iface { int freq, state; bool cac_started; };
'''

FIXTURE = r'''
struct hostapd_data {
    struct config *conf;
    struct iface *iface;
    struct hostapd_data *next;
    int mld;
    u8 own_addr[6];
    bool started, disabled, drv_priv, beacon_set_done, csa_in_progress;
    struct mlo_probe_state mlo_probe;
};
static struct sta_info sta;
static bool connected;
static struct sta_info *ap_get_sta(struct hostapd_data *h, const u8 *mac) {
    return h && connected && ether_addr_equal(sta.addr,mac) ? &sta : NULL;
}
static struct config low = {true,true,true,false}, high = {true,true,true,false};
static struct iface a = {2412,HAPD_IFACE_ENABLED,false}, b = {5745,HAPD_IFACE_ENABLED,false};
static struct hostapd_data partner = {
    .conf=&high, .iface=&b, .mld=1, .started=true,
    .drv_priv=true, .beacon_set_done=true
};
static struct hostapd_data ap = {.conf=&low, .iface=&a, .next=&partner, .mld=1,
                                 .own_addr={2,0,0,0,0,1}};
static struct ieee80211_mgmt frame;
static struct ieee802_11_elems elems;
static const u8 eht[IEEE80211_EHT_CAPAB_MIN_LEN] = {1}, ml[] = {1,0,1};
static bool ml_probe, sent;
static int mld_id=-1, links=0xffff, res=WILDCARD_SSID_MATCH;

'''

MAIN = r'''
static bool defer(int rssi) {
    sent=false;
    respond(&ap,&frame,rssi);
    return !sent;
}
#define BYPASS(field,bad) do { int old=(field); (field)=(bad); \
    assert(!defer(-45)); (field)=old; } while (0)

static void discovery(int match) {
    res=match;
    memset(&ap.mlo_probe,0,sizeof(ap.mlo_probe));
    memset(frame.da,0xff,6);
    memset(frame.bssid,0xff,6);
    frame.sa[0]=2;
    memcpy(sta.addr,frame.sa,6);
    elems.eht_capabilities=NULL;
    elems.eht_capabilities_len=0;
    assert(!defer(-20)); /* Wi-Fi 4/5/6: no EHT IE */
    elems.eht_capabilities=eht;
    elems.eht_capabilities_len=sizeof(eht);
    BYPASS(elems.eht_capabilities_len,IEEE80211_EHT_CAPAB_MIN_LEN-1);
    BYPASS(connected,true); BYPASS(res,CO_LOCATED_SSID_MATCH);
    memcpy(frame.da,ap.own_addr,6);
    assert(!defer(-45));
    memset(frame.da,0xff,6);
    memcpy(frame.bssid,ap.own_addr,6);
    assert(!defer(-45));
    memset(frame.bssid,0xff,6);
    elems.probe_req_mle=ml;
    assert(!defer(-45)); /* invalid ML parse despite EHT */
    ml_probe=true;
    BYPASS(mld_id,0); BYPASS(links,2);
    elems.probe_req_mle=NULL;
    ml_probe=false;
    BYPASS(frame.sa[0],0); BYPASS(frame.sa[0],3);
    BYPASS(a.freq,5745); BYPASS(a.freq,0); BYPASS(ap.disabled,true);
    BYPASS(low.mld_ap,false); BYPASS(low.mlo_prefer_5ghz,false);
    BYPASS(ap.mld,0); BYPASS(partner.mld,2); BYPASS(high.mld_ap,false);
    BYPASS(partner.started,false); BYPASS(partner.disabled,true);
    BYPASS(partner.drv_priv,false); BYPASS(partner.beacon_set_done,false);
    BYPASS(high.send_probe_response,false); BYPASS(high.ignore_broadcast_ssid,true);
    BYPASS(b.freq,4999); BYPASS(b.freq,5925); BYPASS(b.state,0);
    BYPASS(b.cac_started,true); BYPASS(partner.csa_in_progress,true);
    BYPASS(clock_error,-1);
    assert(!defer(-82) && !defer(-76) && !defer(0) && !defer(127));
    assert(!ap.mlo_probe.steered && !ap.mlo_probe.fallback_admit);

    /* No prior association, no ML element. A 50 ms retry must get through. */
    assert(defer(-45));
    now.usec+=50000;
    assert(!defer(-45));
    assert(ap.mlo_probe.steered==1 && ap.mlo_probe.fallback_admit==1);
    res=match==EXACT_SSID_MATCH ? WILDCARD_SSID_MATCH : EXACT_SSID_MATCH;
    now.sec+=120; now.usec--;
    assert(!defer(-75)); /* still live, even across a change in SSID type */
    assert(ap.mlo_probe.steered==1 && ap.mlo_probe.fallback_admit==2);
    res=match;
    now.sec+=120;
    assert(defer(-75)); /* expires exactly 120 s after the last retry */
    for (int interval=15; interval<=16; interval++) {
        now.sec+=120;
        unsigned steered=ap.mlo_probe.steered, admitted=ap.mlo_probe.fallback_admit;
        for (int i=0;i<50;i++) {
            if (i) now.sec+=interval;
            assert(defer(-45)==(i==0));
        }
        assert(ap.mlo_probe.steered==steered+1 && ap.mlo_probe.fallback_admit==admitted+49);
    }
}

int main(void) {
    discovery(EXACT_SSID_MATCH);
    discovery(WILDCARD_SSID_MATCH);

    /* Fill and overflow at one instant. A live window must never be evicted. */
    assert(ARRAY_SIZE(ap.mlo_probe.grace)==32);
    for (unsigned i=1;i<4096;i++) {
        frame.sa[4]=i>>8; frame.sa[5]=i;
        assert(defer(-45)==(i<ARRAY_SIZE(ap.mlo_probe.grace)));
    }
    unsigned admitted=ap.mlo_probe.fallback_admit;
    frame.sa[4]=0;
    for (unsigned i=0;i<32;i++) {
        frame.sa[5]=i;
        assert(!defer(-45));
    }
    assert(ap.mlo_probe.fallback_admit==admitted+32);
    frame.sa[5]=0;
    now.sec+=120;
    assert(defer(-45));
    now.sec+=120;

    /* A valid, non-directed ML discovery suffices even without EHT IE. */
    elems.probe_req_mle=ml; ml_probe=true;
    elems.eht_capabilities=NULL;
    elems.eht_capabilities_len=0;
    assert(defer(-45) && !defer(-45));
    return 0;
}
'''


class MloProbeTest(unittest.TestCase):
    def test_discovery(self):
        patch = PATCH.read_text()
        state = additions(patch, 'src/ap/hostapd.h').split('struct mlo_probe_state mlo_probe;')[0]
        beacon = additions(patch, 'src/ap/beacon.c')
        helpers = beacon.split('\tbool ml_probe;')[0]
        gate = beacon[beacon.index('if ((res == WILDCARD_SSID_MATCH'):beacon.index('if (ml_probe) {')]
        self.assertIn('bss->mlo_prefer_5ghz = true;', additions(patch, 'src/ap/ap_config.c'))
        self.assertNotIn('hostapd_mlo_probe_remember', patch)
        self.assertNotIn('recent[', state)
        code = PRELUDE + state + FIXTURE + helpers + '''
static void respond(struct hostapd_data *hapd, struct ieee80211_mgmt *mgmt, int ssi_signal) {
''' + gate + 'sent=true;\n}\n' + MAIN
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(['cc', '-std=c11', '-DCONFIG_IEEE80211BE',
                            '-Wall', '-Wextra', '-Werror', '-x', 'c',
                            '-', '-o', 'fixture'], cwd=directory, input=code, text=True, check=True)
            subprocess.run(['./fixture'], cwd=directory, check=True)


if __name__ == '__main__':
    unittest.main()
