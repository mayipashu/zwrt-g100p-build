# SPDX-License-Identifier: GPL-2.0-only
"""Compile the real MRU policy and exercise mt7996 recovery with a fake WM."""
from pathlib import Path
import tempfile
import unittest

if __package__:
    from .test_ps_sync import MT76, compile_run, function, prepare
else:
    from test_ps_sync import MT76, compile_run, function, prepare


PRE = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#undef static_assert
#define static_assert(cond) _Static_assert(cond, #cond)
#ifndef EREMOTEIO
#define EREMOTEIO 121
#endif
typedef uint8_t u8;
typedef uint16_t __le16;
typedef uint64_t u64;
#define __packed __attribute__((packed))
#define BIT_ULL(i) (1ULL << (i))
#define READ_ONCE(x) (x)
#define cpu_to_le16(x) (x)
#define test_bit(i, p) (*(p) & (1UL << (i)))
#define module_param_named(...)
#define MODULE_PARM_DESC(...)
#define dev_warn_ratelimited(...)
#define mutex_lock(p) assert(!(*(p))++)
#define mutex_unlock(p) assert(--(*(p)) == 0)
#define lockdep_assert_held(p) assert(*(p) == 1)
#define of_machine_is_compatible(x) true
#define is_mt7990(x) true
#define MCU_WM_UNI_CMD(x) 0x38
enum { MT_BAND1 = 1, NL80211_BAND_5GHZ = 1, MT76_STATE_RUNNING = 0,
       MT76_MCU_RESET = 1, MT_MCU_CMD_WDT_MASK = 0xc0000000u };
struct channel { int band; };
struct cfg80211_chan_def { struct channel *chan; };
struct mt76_phy { int band_idx, state; struct cfg80211_chan_def chandef; };
struct mt7996_dev {
    struct { int mutex; } mt76;
    struct mt76_phy mphy;
    struct { unsigned state; } recovery;
    u64 zte_mru_bss;
    u8 zte_mru_request, zte_mru_ack;
    bool zte_mru_pending, has_eht;
};
struct mt7996_phy { struct mt7996_dev *dev; struct mt76_phy *mt76; };
static struct channel chan = { NL80211_BAND_5GHZ };
static struct mt7996_dev chip = { .has_eht = true };
static struct mt76_phy radio = { .band_idx = MT_BAND1 };
static struct mt7996_phy high = { &chip, &radio }, low = { &chip, &chip.mphy };
#define mt7996_band_phy(dev, b) ((b) == NL80211_BAND_5GHZ ? &high : &low)
static int sends, automatic, result, reset_during_send;
static int mt76_mcu_send_msg(void *m, int cmd, const void *buf, int len, bool wait) {
    const u8 *b = buf;
    lockdep_assert_held(&chip.mt76.mutex);
    assert(wait && cmd == 0x38 && len == 16 && b[6] == 12);
    assert(b[8] == !b[11] && b[9] == MT_BAND1 && !b[10] && !b[12] && !b[13]);
    assert(!chip.zte_mru_ack && !chip.mphy.state && chip.zte_mru_bss);
    automatic = b[11];
    sends++;
    if (reset_during_send) chip.mphy.state = 1 << MT76_MCU_RESET;
    return result;
}
"""
POLICY = (MT76 / 'woe/zte_mru.c').read_text().split('static int mru_boot', 1)[1]
POLICY = 'static int mru_boot' + POLICY.split('DEFINE_DEBUGFS_ATTRIBUTE', 1)[0]
COMMON = r"""
static int status(void) { u64 v; assert(!zte_mru_get(&chip, &v)); return v; }
static void bss(struct mt7996_phy *phy, int idx, bool active) {
    mutex_lock(&chip.mt76.mutex);
    mt7996_zte_mru_bss(phy, idx, active);
    mutex_unlock(&chip.mt76.mutex);
}
static void replay(void) {
    mutex_lock(&chip.mt76.mutex);
    mt7996_zte_mru_replay(&chip);
    mutex_unlock(&chip.mt76.mutex);
}
"""
TEST = r"""
int main(void) {
    assert(status() == 3 && zte_mru_set(&chip, 1) == -ENETDOWN);
    bss(&low, 1, true); bss(&high, 64, true);
    assert(status() == 3 && !sends);
    bss(&high, 1, true);
    assert(status() == 2 && !sends && !chip.zte_mru_pending); /* firmware default */
    mru_boot = 1;
    bss(&high, 1, true);
    assert(status() == 2 && !sends && chip.zte_mru_pending);
    radio.state = 1; replay();
    assert(status() == 2 && !sends && chip.zte_mru_pending);
    radio.chandef.chan = &chan; replay();
    assert(status() == 1 && sends == 1 && automatic && !chip.zte_mru_pending);
    assert(!zte_mru_set(&chip, 0) && status() == 0 && !automatic);
    assert(zte_mru_set(&chip, 2) == -EINVAL && status() == 0);
    chip.recovery.state = MT_MCU_CMD_WDT_MASK;
    assert(status() == 2 && zte_mru_set(&chip, 1) == -ENETDOWN && sends == 2);
    chip.recovery.state = 0;
    replay(); /* a rejected request must never override explicit OFF */
    assert(status() == 0 && !automatic && sends == 3);
    result = 7;
    assert(zte_mru_set(&chip, 1) == -EREMOTEIO && status() == 2);
    assert(!chip.zte_mru_pending && chip.zte_mru_request == 1);
    result = -ETIMEDOUT;
    assert(zte_mru_set(&chip, 1) == -ETIMEDOUT && status() == 2);
    result = 0; reset_during_send = 1;
    assert(zte_mru_set(&chip, 1) == -ENETDOWN && status() == 2);
    assert(chip.zte_mru_request == 1);
    reset_during_send = 0; chip.mphy.state = 0;
    bss(&high, 63, true); bss(&high, 1, false);
    assert(chip.zte_mru_bss == BIT_ULL(63) && status() == 0);
    radio.state = 0;
    assert(status() == 2 && zte_mru_set(&chip, 1) == -ENETDOWN);
    bss(&high, 63, false);
    assert(status() == 3 && !chip.zte_mru_pending);
    radio.state = 1; bss(&high, 2, true);
    assert(status() == 0 && !automatic);
    return 0;
}
"""
CSA = r"""
struct ieee80211_hw { int dummy; };
struct ieee80211_vif { int type; };
struct ieee80211_bss_conf {
    struct { struct cfg80211_chan_def oper; } chanreq;
    bool enable_beacon, eht_support;
};
struct mt7996_vif_link { struct { u8 idx; bool offchannel; } mt76; };
static struct mt7996_vif_link member;
static int rf_error, resume_error;
#define NL80211_IFTYPE_AP 3
#define mt7996_hw_dev(hw) (&chip)
#define mt7996_vif_conf_link(d,v,c) (&member)
#define mt7996_mcu_update_bss_rfch(p,l) (rf_error)
#define ieee80211_iterate_stations_mtx(...)
#define mt7996_mcu_rdd_resume_tx(p) (resume_error)
"""
LIFECYCLE = r"""
int main(void) {
    struct ieee80211_vif vif = { NL80211_IFTYPE_AP };
    struct ieee80211_bss_conf info = { .enable_beacon = true, .eht_support = true };
    info.chanreq.oper.chan = &chan;
    member.mt76.idx = 5;
    mru_boot = 1;
    bss(&high, 2, true);
    radio.state = 1; radio.chandef.chan = &chan;
    tick(&low); assert(!sends);
    tick(&high); tick(&high); assert(status() == 1 && sends == 1);
    l1(false); assert(status() == 2 && sends == 1);
    l1(true); assert(status() == 1 && sends == 2);
    assert(!zte_mru_set(&chip, 0));
    l1(true); assert(status() == 0 && sends == 4 && !automatic);
    full(); assert(status() == 3 && !chip.zte_mru_bss);
    bss(&high, 7, true);
    assert(status() == 0 && !automatic && chip.zte_mru_bss == BIT_ULL(7));
    bss(&high, 7, false);
    #define SWITCH() mt7996_post_channel_switch(NULL, &vif, &info)
    rf_error = -EIO; assert(SWITCH() == -EIO && status() == 3);
    rf_error = 0; resume_error = -EIO; assert(SWITCH() == -EIO && status() == 3);
    resume_error = 0; member.mt76.offchannel = true;
    assert(!SWITCH() && status() == 3);
    member.mt76.offchannel = false; info.eht_support = false;
    assert(!SWITCH() && status() == 3);
    info.eht_support = true; vif.type = 0; assert(!SWITCH() && status() == 3);
    vif.type = NL80211_IFTYPE_AP; assert(!SWITCH() && status() == 0);
    assert(chip.zte_mru_bss == BIT_ULL(5) && !automatic && sends == 6);
    result = -EIO; assert(!SWITCH() && status() == 2);
    tick(&high); assert(sends == 7); /* never spin on hard MCU failure */
    return 0;
}
"""


class MruDriverTest(unittest.TestCase):
    def test_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), PRE + POLICY + COMMON + TEST)

    def test_recovery_and_csa(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            prepare(work)
            mac = (work / 'mt7996/mac.c').read_text()
            main = (work / 'mt7996/main.c').read_text()
            full = function(mac, 'mt7996_mac_full_reset')
            reset = function(mac, 'mt7996_mac_reset_work')
            tick = function(mac, 'mt7996_mac_work')
            self.assertLess(full.index('dev->zte_mru_bss = 0'), full.index('mt7996_mac_restart(dev)'))
            self.assertLess(reset.index('clear_bit(MT76_MCU_RESET'), reset.index('mt7996_update_beacons(dev)'))
            self.assertIn('recovered = mt7996_wait_reset_state(dev, MT_MCU_CMD_RECOVERY_DONE)', reset)
            self.assertIn('recovered &= mt7996_wait_reset_state(dev, MT_MCU_CMD_NORMAL_STATE)', reset)
            # Execute the locked driver hooks, replacing only the actual DMA/firmware work.
            lock = 'mutex_lock(&dev->mt76.mutex);'
            hooks = ('static void full(void) { struct mt7996_dev *dev = &chip;\n' +
                     full[full.index(lock):full.index('for (i = 0; i < 10;')] +
                     'mutex_unlock(&dev->mt76.mutex); }\n' +
                     'static void l1(bool recovered) { struct mt7996_dev *dev = &chip;\n' +
                     reset[reset.index(lock):reset.index('mt76_worker_disable')] +
                     reset.split('mt7996_update_beacons(dev);')[1].split('mt7996_for_each_phy')[0] + '}\n' +
                     'static void tick(struct mt7996_phy *phy) { struct mt76_phy *mphy = phy->mt76;\n' +
                     lock.replace('dev->', 'chip.') + tick.split('mutex_lock(&mphy->dev->mutex);')[1]
                     .split('mt76_update_survey')[0] + 'mutex_unlock(&chip.mt76.mutex); }\n')
            compile_run(work, PRE + POLICY + COMMON + CSA + function(main, 'mt7996_post_channel_switch')
                        + hooks + LIFECYCLE)


if __name__ == '__main__':
    unittest.main()
