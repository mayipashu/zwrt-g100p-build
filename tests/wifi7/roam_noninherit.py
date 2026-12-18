# SPDX-License-Identifier: GPL-2.0-only
"""Execute the hostapd partner-profile filter with isolated IE buffers."""
from pathlib import Path
import subprocess
import tempfile
import unittest

PATCH = (Path(__file__).resolve().parents[2] / 'package/network/services/hostapd'
         / 'patches/805-mld-assoc-vht-noninherit.patch')

PREFIX = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t u8;
enum { WLAN_EID_EXTENSION=255, WLAN_EID_EXT_NON_INHERITANCE=56,
       WLAN_EID_VHT_CAP=191, WLAN_EID_VHT_OPERATION=192 };
struct element { u8 id, datalen, data[]; };
#define for_each_element(e,d,l) \
    for ((e) = (const struct element *)(d); \
         (d)+(l)-(const u8 *)(e) >= 2 && \
         (d)+(l)-(const u8 *)(e) >= 2+(e)->datalen; \
         (e) = (const struct element *)((e)->data + (e)->datalen))
#define os_memcpy memcpy
struct config { bool mld_ap, vendor_vht, disable_11ac, ieee80211ac; };
struct iface { int freq; };
struct hostapd_data {
    struct config *conf, *iconf;
    struct iface *iface;
    int mld_link_id;
};
struct sta_info { struct { bool mld_sta; } mld_info; int mld_assoc_link_id; };
static bool is_24ghz_freq(int freq) { return freq >= 2412 && freq <= 2484; }
static bool is_5ghz_freq(int freq) { return freq >= 4900 && freq < 5925; }
static struct hostapd_data *source;
static struct hostapd_data *hostapd_mld_get_link_bss(struct hostapd_data *h, int id)
{
    return h && source && source->mld_link_id == id ? source : NULL;
}
'''

MAIN = r'''
int main(void)
{
    struct config high = { .mld_ap=true, .ieee80211ac=true };
    struct config low = { .mld_ap=true };
    struct iface a = {5220}, b = {2412};
    struct hostapd_data ap = {&high, &high, &a, 3};
    struct hostapd_data partner = {&low, &low, &b, 0};
    struct sta_info sta = {{true}, 3};
    u8 frame[42] = {191,0,0,0, 1,1,12, 255,1,35};
    u8 expected[] = {255,5,56,2,191,192,0};
    u8 *end = frame + 10;
    source = &ap;
#define CHECK_SKIP(h,s,p,n) do { \
        u8 prev[sizeof(frame)]; \
        memcpy(prev, frame, sizeof(frame)); \
        assert(hostapd_ml_vht_noninherit(h,s,frame,p,(p)+(n)) == (p)); \
        assert(memcmp(prev,frame,sizeof(frame)) == 0); \
    } while (0)
#define SKIP() CHECK_SKIP(&partner, &sta, end, 7)
    CHECK_SKIP(&partner,NULL,end,7);
    CHECK_SKIP(&partner,&sta,frame+3,7);
    CHECK_SKIP(&partner,&sta,end,6);
    low.mld_ap=false; SKIP(); low.mld_ap=true;
    sta.mld_info.mld_sta=false; SKIP(); sta.mld_info.mld_sta=true;
    sta.mld_assoc_link_id=0; SKIP();
    sta.mld_assoc_link_id=1; SKIP(); sta.mld_assoc_link_id=3;
    low.vendor_vht=true; SKIP(); low.vendor_vht=false;
    high.disable_11ac=true; SKIP(); high.disable_11ac=false;
    high.ieee80211ac=false; SKIP(); high.ieee80211ac=true;
    a.freq=6095; SKIP(); a.freq=2412; SKIP();
    b.freq=5220; SKIP(); a.freq=5220; SKIP(); b.freq=2412;
    frame[4]=191; SKIP(); frame[4]=192; SKIP(); frame[4]=1;
    frame[8]=2; SKIP(); frame[8]=1;
    frame[9]=56; SKIP(); frame[9]=35;
    assert(hostapd_ml_vht_noninherit(&partner,&sta,frame,end,end+7)==end+7);
    assert(!memcmp(end,expected,sizeof(expected)) && !end[7]);
    end+=7;
    SKIP();
    return 0;
}
'''


class MloProfileTest(unittest.TestCase):
    def test_noninherit(self):
        patch = PATCH.read_text()
        src = '\n'.join(line[1:] for line in patch.splitlines() if line.startswith('+'))
        start = src.index('static u8 * hostapd_ml_vht_noninherit(')
        code = src[start:src.index('static void ml_build_assoc_resp_profile(', start)]
        patched = '\n'.join(line[1:] for line in patch.splitlines() if line[:1] in ('+', ' '))
        self.assertIn('if (!offload && type != LINK_PARSE_RECONF)\n'
                      '\t\tml_build_assoc_resp_profile(hapd, link, origin_sta);', patched)
        self.assertIn('ml_build_assoc_resp_profile(hapd, link, NULL);', patched)
        self.assertIn('hostapd_ml_vht_noninherit(hapd, origin, buf, p, buf + buflen);\n\nout:', patched)
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-x', 'c', '-',
                            '-o', 'test'], cwd=directory, input=PREFIX + code + MAIN, text=True, check=True)
            subprocess.run(['./test'], cwd=directory, check=True)


if __name__ == '__main__':
    unittest.main()
