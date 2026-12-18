#!/usr/bin/env python3
"""Compile the new hostapd and usteer helpers with isolated C fixtures."""
from pathlib import Path
import subprocess
import tempfile
import unittest

PKG = Path(__file__).resolve().parents[2] / 'package'
HOSTAPD = PKG / 'network/services/hostapd/patches/804-mld-legacy-roam.patch'
USTEER = PKG / 'zte/usteer/patches/100-mld-steering.patch'


def additions(patch, name):
    section = patch.read_text().split('+++ b/' + name + '\n', 1)[1].split('--- a/', 1)[0]
    return '\n'.join(line[1:] for line in section.splitlines() if line.startswith('+'))


def run_c(source, *flags):
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(['cc', '-std=c11', '-O2', '-Werror=implicit-function-declaration',
                        *flags, '-x', 'c', '-', '-o', 'fixture'],
                       text=True, input=source, cwd=folder, check=True)
        subprocess.run(['./fixture'], cwd=folder, check=True)


COMMON = """
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
"""

STA = """
enum { WLAN_STA_AUTH=1, WLAN_STA_ASSOC_REQ_OK=2, WLAN_STA_ASSOC=4, WLAN_STA_PREAUTH=8 };
struct sta_info { int flags, addr, wpa_sm; bool mld, added_unassoc, legacy_no_driver; };
struct config { bool mld_ap; };
struct hostapd_data {
    struct config *conf;
    int mld, mld_link_id, drv_priv;
    struct sta_info *sta;
    struct hostapd_data *next;
};
static int freed, order[3];
#define for_each_mld_link(o,h) for ((o)=(h); (o); (o)=(o)->next)
#define ap_sta_is_mld(h,s) ((s)->mld)
#define wpa_printf(...) ((void)0)
static struct sta_info *ap_get_sta(struct hostapd_data *h, int addr) {
    return h->sta && h->sta->addr == addr ? h->sta : NULL;
}
static void ap_free_sta(struct hostapd_data *h, struct sta_info *s) {
    assert(h->sta==s && h->mld_link_id!=0 && freed<3);
    order[freed]=h->mld_link_id;
    h->sta=NULL;
    freed++;
}
"""

STA_MAIN = """
int main(void) {
    struct config cfg = { true };
    struct sta_info new = { .addr=1, .wpa_sm=1 };
    struct sta_info old = { .addr=1, .wpa_sm=2, .flags=WLAN_STA_ASSOC };
    struct hostapd_data b = { &cfg, 1, 1, 42, &old, NULL };
    struct hostapd_data a = { &cfg, 1, 0, 42, &new, &b };
    for (int i=0; i<3; i++) {
        new.flags=i;
        ap_sta_finish_legacy_roam(&a,&new);
        assert(!freed);
    }
    new.flags=WLAN_STA_AUTH | WLAN_STA_ASSOC_REQ_OK;
#define BLOCK(field,value) do { int saved=(field); (field)=(value); \
    ap_sta_finish_legacy_roam(&a,&new); assert(!freed); (field)=saved; } while(0)
    BLOCK(cfg.mld_ap,false);
    BLOCK(b.mld,2);
    BLOCK(b.drv_priv,99);
    BLOCK(b.mld_link_id,0);
    BLOCK(old.mld,true);
    BLOCK(new.mld,true);
    BLOCK(old.addr,2);
    BLOCK(old.wpa_sm,new.wpa_sm);
    BLOCK(old.flags,WLAN_STA_PREAUTH);
    BLOCK(new.flags,new.flags | WLAN_STA_PREAUTH);
#ifdef CONFIG_IEEE80211BE
    assert(ap_sta_legacy_sibling(&a,&new,true)==&b);
    new.flags=WLAN_STA_AUTH;
    assert(ap_sta_legacy_shadow(&a,&new));
    new.added_unassoc=true;
    assert(!ap_sta_legacy_shadow(&a,&new));
    new.added_unassoc=false;
    new.flags|=WLAN_STA_ASSOC;
    assert(!ap_sta_legacy_shadow(&a,&new));
    new.flags=WLAN_STA_AUTH | WLAN_STA_ASSOC_REQ_OK;
    new.legacy_no_driver=true;
    assert(ap_sta_legacy_shadow(&a,&new));
    old.flags=0;
    assert(!ap_sta_legacy_sibling(&a,&new,true));
    old.added_unassoc=true;
    assert(ap_sta_legacy_sibling(&a,&new,true)==&b);
    old.flags=WLAN_STA_ASSOC;
    old.added_unassoc=false;
    ap_sta_finish_legacy_roam(&a,&new);
    ap_sta_finish_legacy_roam(&a,&new);
    assert(freed==1 && a.sta==&new && !b.sta);
    /* A pending authentication precedes the actual owner. Clean both
       and leave the new station and its independent state machine alone. */
    struct sta_info pending = { .addr=1, .wpa_sm=3, .flags=WLAN_STA_AUTH };
    struct hostapd_data c = { &cfg, 1, 2, 42, &old, NULL };
    b.sta=&pending;
    b.next=&c;
    assert(ap_sta_legacy_sibling(&a,&new,true)==&c);
    ap_sta_finish_legacy_roam(&a,&new);
    assert(freed==3 && order[1]==2 && order[2]==1);
    assert(pending.legacy_no_driver && !old.legacy_no_driver);
    assert(!b.sta && !c.sta && a.sta==&new);
    assert(ap_sta_legacy_shadow(&a,&new));
    new.legacy_no_driver=false;
    assert(!ap_sta_legacy_shadow(&a,&new));
    ap_sta_shadow_timeout(&a,&new);
    assert(freed==3 && a.sta==&new);
#else
    ap_sta_finish_legacy_roam(&a,&new);
    assert(!freed);
#endif
}
"""

LINK = """
static uint64_t current_time=5000;
static struct { unsigned local_sta_update; } config = { 1000 };
#define if_nametoindex(name) 1
#define usteer_node_set_blob(field, value) (*(field) = false)
#define blobmsg_get_u32(field) (field)
enum { MSG_FREQ, MSG_CHANNEL, MSG_OP_CLASS };
struct usteer_node { bool rrm_nr; int freq, channel, op_class; };
struct usteer_local_node {
    struct usteer_link_identity link;
    struct usteer_node node;
    struct { bool present; } nl80211;
    int ifindex;
    const char *iface;
};
"""

LINK_MAIN = """
static void fixture_poll(struct usteer_local_node *ln, unsigned freq, unsigned channel, unsigned op_class) {
    struct usteer_node *node=&ln->node;
    unsigned tb[]={ freq, channel, op_class };
    POLL_START
    FREQ_UPDATE
    STATUS_UPDATE
}

int main(void) {
    struct usteer_local_node ap = { .ifindex=1 };
    struct usteer_local_node *ln=&ap;
    assert(usteer_link_usable(ln));
    ln->link.unclassified_mld=true;
    assert(!usteer_link_usable(ln));
    ln->link.unclassified_mld=false;
    ln->link.mld=true;
    ln->link.enabled=ln->node.rrm_nr=ln->nl80211.present=true;
    ln->link.last_complete=2999;
    assert(!usteer_link_usable(ln));
    ln->link.last_complete=5001;
    assert(!usteer_link_usable(ln));
    ln->link.last_complete=current_time;
    assert(usteer_link_usable(ln));
    ln->ifindex=2;
    assert(!usteer_link_usable(ln));
    ln->ifindex=1;
    /* Start another poll while the previous neighbor report still exists. */
    ln->node.freq=5220;
    ln->node.channel=44;
    ln->node.op_class=129;
    fixture_poll(ln,5220,44,129);
    assert(usteer_link_usable(ln));
    fixture_poll(ln,5260,44,129);
    assert(!usteer_link_usable(ln) && !ln->link.last_complete && !ln->node.rrm_nr);
    ln->node.rrm_nr=true;
    ln->link.last_complete=current_time;
    fixture_poll(ln,5220,44,128);
    assert(!usteer_link_usable(ln) && !ln->link.last_complete && !ln->node.rrm_nr);
    ln->node.rrm_nr=true;
    ln->link.last_complete=current_time;
    fixture_poll(ln,5220,48,129);
    assert(!usteer_link_usable(ln) && !ln->link.last_complete && !ln->node.rrm_nr);
}
"""


class GuardTests(unittest.TestCase):
    def test_legacy_roam(self):
        helpers = additions(HOSTAPD, 'src/ap/sta_info.c').split('/* A failed authentication')[0]
        for flags in ([], ['-DCONFIG_IEEE80211BE']):
            with self.subTest(flags=flags):
                run_c(COMMON + STA + helpers + STA_MAIN, *flags)

    def test_shadow_cleanup_before_driver_events(self):
        mgmt = additions(HOSTAPD, 'src/ap/ieee802_11.c')
        local = additions(HOSTAPD, 'src/ap/sta_info.c')
        self.assertEqual(mgmt.count('ap_free_sta(hapd, sta);'), 2)
        self.assertEqual(mgmt.count('ap_sta_legacy_shadow(hapd, sta)'), 3)
        self.assertIn('sta->legacy_no_driver = 0;', mgmt)
        self.assertEqual(local.count('if (ap_sta_defer_shadow_free(hapd, sta))'), 3)
        self.assertIn('eloop_register_timeout(0, 0, ap_sta_shadow_timeout, hapd, sta);', local)

    def test_link_freshness(self):
        status_fields = additions(USTEER, 'ubus.c')
        self.assertIn('"link_ready", ln->link.enabled', status_fields)
        self.assertIn('"link_usable", usteer_link_usable(ln)', status_fields)
        identity = additions(USTEER, 'node.h').split('};', 1)[0] + '};\n'
        usable = additions(USTEER, 'band_steering.c').split('\n}', 1)[0] + '\n}\n'
        poll = USTEER.read_text().split('case REQ_CLIENTS:\n', 1)[1].split('ubus_invoke_async', 1)[0]
        start = '\n'.join(line[1:] for line in poll.splitlines() if line.startswith('+'))
        local = additions(USTEER, 'local_node.c')
        freq = local[local.index('if (ln->link.mld && blobmsg_get_u32(tb[MSG_FREQ])'):]
        status = local[local.index('if (!ln->link.enabled ||'):]
        main = LINK_MAIN.replace('POLL_START', start)
        main = main.replace('FREQ_UPDATE', freq.split('}', 1)[0] + '}')
        main = main.replace('STATUS_UPDATE', status.split('}', 1)[0] + '}')
        run_c(COMMON + identity + LINK + usable + main,
              '-D_DEFAULT_SOURCE', '-D_DARWIN_C_SOURCE')


if __name__ == '__main__':
    unittest.main()
