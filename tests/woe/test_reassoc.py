# SPDX-License-Identifier: GPL-2.0-only
"""Run mt7996 callback bodies with stub hardware before and after 213/214.

CI supplies MT76_ARCHIVE. For an offline review MT76_AFTER_212 may instead
point to an expanded mt76 tree ending at patch 212. No radio is accessed.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

MT76 = Path(__file__).resolve().parents[2] / "package/kernel/mt76"
PATCHES = MT76 / "woe/patches"


def apply_patch(path, work):
    cmd = ["patch", "-f", "-p1", "-i", str(path)]
    if path.parent == PATCHES:
        cmd += ["-F", "0"]
    result = subprocess.run(cmd, cwd=work, capture_output=True, text=True)
    if result.returncode:
        raise AssertionError(f"{path.name}: {result.stdout} {result.stderr}")


def sources(work):
    archive = os.environ.get("MT76_ARCHIVE")
    snapshot = os.environ.get("MT76_AFTER_212")
    if archive and archive != "-":
        raw = Path(archive).read_bytes()
        expected = re.search(r"^PKG_MIRROR_HASH:=(\w+)$", (MT76 / "Makefile").read_text(), re.M)
        if hashlib.sha256(raw).hexdigest() != expected[1]:
            raise AssertionError("Unrecognized mt76 source archive")
        subprocess.run(["tar", "-xf", "-", "--strip-components=1"], cwd=work,
                       input=subprocess.check_output(["zstd", "-dc"], input=raw), check=True)
        for path in sorted((MT76 / "patches").glob("*.patch")):
            apply_patch(path, work)
        for num in (210, 211, 212):
            apply_patch(next(PATCHES.glob(f"{num}-*.patch")), work)
    elif snapshot:
        (work / "mt7996").mkdir()
        for name in ("main.c", "init.c", "mt7996.h"):
            (work / "mt7996" / name).write_bytes((Path(snapshot) / "mt7996" / name).read_bytes())
    else:
        raise unittest.SkipTest("set MT76_ARCHIVE or MT76_AFTER_212 to run driver callbacks")
    before = (work / "mt7996/main.c").read_text()
    for num in (213, 214):
        apply_patch(next(PATCHES.glob(f"{num}-*.patch")), work)
    return before, (work / "mt7996/main.c").read_text()


def callbacks(source, fixed):
    names = ["mt7996_stop", "mt7996_set_hw_key", "mt7996_set_key",
             "mt7996_mac_sta_change_links", "mt7996_mac_sta_event", "mt7996_sta_state"]
    if fixed:
        names[2:2] = ["mt7996_woe_rekey_iter", "mt7996_woe_rekey_work"]
    out = []
    for name in names:
        match = re.search(r"^(?:static )?(?:int|void)\s+" + name + r"\(.*?^\}", source, re.M | re.S)
        if not match:
            raise AssertionError(f"Missing {name}")
        out.append(match.group())
    return "\n".join(out)


STUBS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint16_t u16;
enum set_key_cmd { DISABLE_KEY, SET_KEY };
enum ieee80211_sta_state { IEEE80211_STA_NOTEXIST, IEEE80211_STA_NONE,
    IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED };
enum mt76_sta_event { MT76_STA_EVENT_ASSOC, MT76_STA_EVENT_AUTHORIZE,
                      MT76_STA_EVENT_DISASSOC };
enum { CONN_STATE_CONNECT, CONN_STATE_PORT_SECURE, CONN_STATE_DISCONNECT };
enum { NL80211_IFTYPE_ADHOC, NL80211_IFTYPE_AP, NL80211_IFTYPE_MESH_POINT };
enum { WLAN_CIPHER_SUITE_TKIP, WLAN_CIPHER_SUITE_CCMP, WLAN_CIPHER_SUITE_CCMP_256,
    WLAN_CIPHER_SUITE_GCMP, WLAN_CIPHER_SUITE_GCMP_256, WLAN_CIPHER_SUITE_SMS4,
    WLAN_CIPHER_SUITE_AES_CMAC, WLAN_CIPHER_SUITE_BIP_CMAC_256, WLAN_CIPHER_SUITE_BIP_GMAC_128,
    WLAN_CIPHER_SUITE_BIP_GMAC_256, WLAN_CIPHER_SUITE_WEP40, WLAN_CIPHER_SUITE_WEP104 };
#define IEEE80211_KEY_FLAG_PAIRWISE 1
#define IEEE80211_KEY_FLAG_NO_AUTO_TX 2
#define IEEE80211_KEY_FLAG_GENERATE_MMIE 4
#define IEEE80211_MLD_MAX_NUM_LINKS 15
#define MT_WCID_TX_INFO_SET 1
#define BIT(i) (1UL << (i))
#define ARRAY_SIZE(x) ((int)(sizeof(x)/sizeof((x)[0])))
#define fallthrough __attribute__((fallthrough))
#define container_of(p,t,f) ((t *)((char *)(p)-offsetof(t,f)))
struct wiphy { int locked; };
struct wiphy_work { bool pending; };
struct ieee80211_hw { struct wiphy *wiphy; };
struct ieee80211_key_conf { int keyidx, link_id, flags, cipher; };
struct ieee80211_link_sta { int unused; };
struct ieee80211_bss_conf { bool enable_beacon; };
struct ieee80211_sta { void *drv_priv; bool mlo; unsigned long valid_links; };
struct ieee80211_vif { void *drv_priv; bool mld; int type; unsigned long valid_links;
                         struct ieee80211_bss_conf bss_conf; };
struct mt7996_dev { struct { int mutex; bool active; } mt76;
    struct { bool hw_init_done, restart, hw_full_reset; } recovery;
    struct wiphy_work woe_rekey_work; };
struct mt7996_vif { unsigned woe_link_gen; };
struct mt7996_sta_link { struct { int sta, sta_disabled, tx_info; u8 hw_key_idx, hw_key_idx2; } wcid;
    bool woe_ptk_ready; u8 woe_vport; struct { int flow[2]; } twt; };
struct mt7996_sta { struct mt7996_sta_link deflink; bool woe_rekey_allowed;
    unsigned woe_link_gen; struct mt7996_vif *vif; };
struct mt7996_vif_link { struct { int cipher; } mt76; struct mt7996_sta_link msta_link; };
static struct mt7996_dev device;
static struct mt7996_vif_link vl;
static struct mt7996_vif mvif;
static struct mt7996_sta station;
static struct wiphy radio = { .locked = 1 };
static struct ieee80211_hw hw = { &radio };
static struct ieee80211_vif vif = { &mvif, true, NL80211_IFTYPE_AP, 3, {true} };
static struct ieee80211_sta sta = { &station, false, BIT(1) };
static struct ieee80211_key_conf key;
static int mcu_error, withdrawn, publishes;
static bool uploaded, allow, refuse_delete, link_up;
#define mt7996_hw_dev(hw) (&device)
#define mt76_hw(device) (&hw)
#define mt76_zte_woe_active(m) ((m)->active)
#define ieee80211_vif_is_mld(vif) ((vif)->mld)
#define mutex_lock(m) do { assert(!*(m)); *(m)=1; } while(0)
#define mutex_unlock(m) do { assert(*(m)); *(m)=0; } while(0)
#define for_each_set_bit(i,links,n) for ((i)=0; (i)<(n); (i)++) if (*(links)&BIT(i))
#define for_each_sta_active_link(v,s,l,i) for ((i)=1,(l)=NULL; (i)==1; (i)++)
#define mt7996_vif_link(d,v,i) (assert((d)->mt76.mutex), link_up ? &vl : NULL)
#define mt7996_vif_link_phy(l) ((struct mt7996_phy *)(l))
#define mt7996_sta_link_protected(d,s,i) ((i)==1 ? &(s)->deflink : NULL)
#define link_conf_dereference_protected(v,i) (&(v)->bss_conf)
#define mt76_connac_mcu_get_cipher(c) (c)
#define mt7996_mcu_add_bss_info(...) ((void)0)
#define mt76_wcid_key_setup(...) ((void)0)
#define mt7996_mcu_add_beacon(...) ((void)0)
#define mt7996_mcu_add_key(...) (assert(device.mt76.mutex && !station.deflink.woe_vport), mcu_error)
#define mt7996_mac_twt_teardown_flow(...) ((void)0)
#define mt7996_mcu_teardown_mld_sta(...) ((void)0)
#define mt7996_mac_sta_add(...) 0
#define mt7996_mac_sta_remove(...) ((void)0)
#define mt7996_mac_sta_add_links(d,v,s,add) ((void)(add),0)
#define mt7996_mac_sta_remove_links(d,v,s,rem) ((void)(rem))
#define mt7996_set_active_links(v) ((void)0)
#define mt7996_mcu_add_sta(d,c,ls,l,m,s,b) ((void)(ls), add_sta((m),(s)))
#define mt7996_mcu_add_rate_ctrl(...) add_sta(&station.deflink,CONN_STATE_CONNECT)
static int add_sta(struct mt7996_sta_link *link, int state) {
    assert(device.mt76.mutex);
    if (state == CONN_STATE_CONNECT && (!link->wcid.sta || link->wcid.sta_disabled))
        return -EINVAL;
    return mcu_error;
}
static void mt7996_zte_woe_sta_update(struct mt7996_dev *d, struct ieee80211_vif *v,
                                      struct ieee80211_sta *s, bool valid) {
    assert(!d->mt76.mutex && radio.locked);
    if (!valid) {
        withdrawn++;
        if (!refuse_delete) station.deflink.woe_vport = 0;
    } else if (allow && station.deflink.woe_ptk_ready) {
        assert(!s->mlo && v->mld && !station.deflink.woe_vport);
        station.deflink.woe_vport = 16;
        publishes++;
    }
}
#if FIXED
static void wiphy_work_queue(struct wiphy *w, struct wiphy_work *work) {
    assert(w->locked && !device.mt76.mutex);
    work->pending=true;
}
static void wiphy_work_cancel(struct wiphy *w, struct wiphy_work *work) {
    assert(w->locked);
    work->pending=false;
}
static void ieee80211_iter_keys(struct ieee80211_hw *h, struct ieee80211_vif *v,
    void (*cb)(struct ieee80211_hw *, struct ieee80211_vif *, struct ieee80211_sta *,
               struct ieee80211_key_conf *, void *), void *data) {
    assert(h->wiphy->locked && !v);
    if (uploaded) cb(h, &vif, &sta, &key, data);
}
#endif
"""

SCENARIOS = r"""
static void drain(void) {
#if FIXED
    if (device.woe_rekey_work.pending) {
        device.woe_rekey_work.pending = false;
        mt7996_woe_rekey_work(&radio, &device.woe_rekey_work);
    }
#endif
}
static int step(enum ieee80211_sta_state from, enum ieee80211_sta_state to) {
    return mt7996_sta_state(&hw, &vif, &sta, from, to);
}
static int command(enum set_key_cmd cmd) {
    int result = mt7996_set_key(&hw, cmd, &vif, &sta, &key);
    if (!result) uploaded = cmd == SET_KEY;
    return result;
}
static void reset(bool opt_in) {
    device = (struct mt7996_dev){.mt76.active=true, .recovery.hw_init_done=true};
    station = (struct mt7996_sta){.vif=&mvif, .deflink.wcid.sta=1};
    key = (struct ieee80211_key_conf){0,-1,IEEE80211_KEY_FLAG_PAIRWISE,WLAN_CIPHER_SUITE_CCMP};
    link_up=true; uploaded=false; allow=opt_in; refuse_delete=false;
    sta.mlo=false; mcu_error=withdrawn=publishes=0;
    assert(!step(IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC));
    assert(!command(SET_KEY));
    assert(!device.woe_rekey_work.pending && !publishes);
    assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED));
    assert(publishes==(opt_in ? 1 : 0));
}
static void replace(void) {
    assert(!command(DISABLE_KEY));
    assert(!station.deflink.woe_vport && !station.deflink.woe_ptk_ready);
    assert(!command(SET_KEY));
    assert(!station.deflink.woe_vport);
}
int main(void) {
    reset(true);
    replace();
    assert(withdrawn==1 && publishes==1);
    drain();
    assert(publishes==(FIXED ? 2 : 1));
    assert(!step(IEEE80211_STA_AUTHORIZED, IEEE80211_STA_ASSOC));
    assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTH));
    assert(!station.deflink.wcid.sta && station.deflink.wcid.sta_disabled);
    assert(step(IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC)==(FIXED ? 0 : -EINVAL));
    assert(!device.mt76.mutex);
#if FIXED
    assert(station.deflink.wcid.sta && !station.deflink.wcid.sta_disabled);
    reset(true);
    assert(!command(SET_KEY)); /* direct replacement */
    assert(withdrawn==1 && device.woe_rekey_work.pending && publishes==1);
    drain();
    assert(publishes==2);
    replace(); drain();
    assert(publishes==3 && station.deflink.woe_vport==16);
    reset(false); allow=true;
    replace(); drain();
    assert(!publishes && !device.woe_rekey_work.pending);
    reset(true); assert(!command(DISABLE_KEY)); drain();
    assert(!station.deflink.woe_vport && !device.woe_rekey_work.pending);
    reset(true); refuse_delete=true;
    assert(!command(DISABLE_KEY));
    assert(command(SET_KEY)==-EBUSY && !device.woe_rekey_work.pending);
    assert(station.deflink.woe_vport==16 && !station.woe_rekey_allowed);
    reset(true); mcu_error=-EIO;
    assert(command(SET_KEY)==-EIO && !device.woe_rekey_work.pending);
    assert(!station.deflink.woe_ptk_ready && !station.deflink.woe_vport);
    reset(true); key.flags |= IEEE80211_KEY_FLAG_NO_AUTO_TX;
    replace(); drain();
    assert(!station.deflink.woe_ptk_ready && publishes==1);
    reset(true); key.keyidx=1;
    replace(); drain();
    assert(!station.deflink.woe_vport && publishes==1);
    reset(true); link_up=false;
    replace(); drain();
    assert(!station.deflink.woe_ptk_ready && publishes==1);
    for (int scenario=0; scenario<11; scenario++) {
        reset(true); replace();
        assert(device.woe_rekey_work.pending);
        switch (scenario) {
        case 0: assert(!step(IEEE80211_STA_AUTHORIZED, IEEE80211_STA_ASSOC)); break;
        case 1: assert(!command(DISABLE_KEY)); break;
        case 2: assert(!mt7996_mac_sta_change_links(&hw,&vif,&sta,BIT(1),BIT(0))); break;
        case 3: mvif.woe_link_gen++; break;
        case 4: uploaded=false; break;
        case 5: device.recovery.restart=true; break;
        case 6: sta.mlo=true; break;
        case 7: allow=false; break;
        case 8: device.mt76.active=false; break;
        case 9: mt7996_stop(&hw,false); assert(!device.woe_rekey_work.pending); break;
        case 10: station.deflink.wcid.hw_key_idx=1; break;
        }
        drain();
        assert(publishes==1 && !station.deflink.woe_vport);
    }
#endif
    return 0;
}
"""


class ReassociationTests(unittest.TestCase):
    def test_live_key_enumeration(self):
        patch = next(PATCHES.glob("214-*")).read_text()
        self.assertIn("wiphy_work_init(&dev->woe_rekey_work", patch)
        self.assertIn("wiphy_work_cancel(hw->wiphy, &dev->woe_rekey_work)", patch)
        self.assertIn("ieee80211_iter_keys(mt76_hw(dev), NULL, mt7996_woe_rekey_iter", patch)
        self.assertIn("mvif->woe_link_gen++", patch)

    def test_reassoc_and_ptk0(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for fixed, source in enumerate(sources(work)):
                with self.subTest(patch=214 if fixed else 212):
                    code = STUBS + callbacks(source, fixed) + SCENARIOS
                    binary = work / f"callbacks-{fixed}"
                    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                                    "-Wno-unused-parameter", "-Wno-unused-function",
                                    f"-DFIXED={fixed}", "-x", "c", "-", "-o", binary],
                                   input=code, text=True, check=True)
                    subprocess.run([binary], check=True)


if __name__ == "__main__":
    unittest.main()
