"""Offline regression checks for ZX279201 MiniOLT (765/766), libctsgw, and scripts."""
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
PATCHES = ROOT / 'target/linux/zte/patches-7.3'
MINIOLT = ROOT / 'package/zte/zte-miniolt'
PON_TOOLS = ROOT / 'package/zte/zte-pon-tools'
PON_ONUS = ROOT / 'target/linux/zte/image/pon-onus.mk'
OLT_INIT = ROOT / 'package/zte/luci-app-zte-pon/root/etc/init.d/zwrt-olt'


def extract_func(src, signature_prefix):
    idx = src.index(signature_prefix)
    start = src.rindex('\n', 0, idx) + 1 if '\n' in src[:idx] else 0
    end = src.index('\n}', idx) + 2
    return src[start:end] + '\n'


def apply_matching_patches(root, wanted_files):
    wanted = {f.encode() for f in wanted_files}
    for patch in sorted(PATCHES.glob('*.patch')):
        chunks = []
        for diff in re.split(rb'(?m)(?=^--- (?:a/|/dev/null))', patch.read_bytes()):
            m = re.match(rb'--- [^\n]+\n\+\+\+ b/([^\s\t\r\n]+)', diff)
            if m and m.group(1) in wanted:
                chunks.append(diff)
        if chunks:
            subprocess.run(['patch', '-F', '0', '-f', '-s', '-p1'],
                           input=b''.join(chunks), cwd=root, check=True,
                           timeout=30)


class MiniOltTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def cc(self, sources, out_name, extra_args=(), libs=()):
        out = self.root / out_name
        cmd = [os.environ.get('CC', 'cc'), '-std=gnu11', '-O2', '-Wall',
               '-Wextra', '-Werror', *extra_args, *map(str, sources),
               '-o', str(out), *libs]
        subprocess.run(cmd, cwd=self.root, check=True, timeout=30)
        return out

    def test_native_auth_file_and_policy_reload(self):
        # Exercise the real start/reload/supervisor paths with only local files.
        run = self.root / 'run'
        spi = self.root / 'spi/port'
        net = self.root / 'net'
        for directory in (spi, net / 'mini-olt', net / 'fttr0'):
            directory.mkdir(parents=True)
        (spi / 'fttr_ctrl').touch()
        (spi / 'fttr_status').write_text('tx_disable=1 laser_allowed=0\n')
        (self.root / 'companion_miniolt_enable').touch()
        (net / 'fttr0/fttr_client_isolate').touch()
        gems = net / 'fttr0/fttr_gem_list'
        gems.touch()
        uci = self.root / 'uci'
        uci.write_text('#!/bin/sh\n[ "$1 $2" = "-q get" ] && [ -f "$3" ] || exit 1\ncat "$3"\n')
        uci.chmod(0o755)
        olt = self.root / 'olt'
        olt.write_text('''#!/bin/sh
printf '%s\\n' "$@" >> child.argv
[ "$1" = laser-off ] && exit 0
cp run/supervisor owner.argv
exit 7
''')
        olt.chmod(0o755)
        env = dict(os.environ, UCI_BIN=str(uci), ZWRT_OLT_BIN=str(olt),
                   ZWRT_OLT_STATE_DIR=str(run), ZWRT_OLT_LOCK_DIR=str(self.root / 'lock'),
                   ZWRT_OLT_STATE_FILE=str(run / 'state.json'), ZWRT_OLT_FAULT_FILE=str(run / 'fault.json'),
                   ZWRT_OLT_ISOLATE_SYSFS=str(net / 'fttr0/fttr_client_isolate'),
                   ZWRT_OLT_SPI_ROOT=str(spi.parent), ZWRT_OLT_SPI_DEVICES=str(spi.parent),
                   ZWRT_OLT_ETH_SYSFS=str(self.root), ZWRT_OLT_NET_ROOT=str(net),
                   ZWRT_OLT_PERIPHERAL_DEV=str(olt), ZWRT_OLT_IP_BIN='/usr/bin/true',
                   ZTE_MINIOLT_INIT=str(self.root / 'no-oem'))
        harness = '''
initscript="$1"
. "$initscript"
procd_open_instance() { :; }
procd_set_param() {
    printf '%s\\n' "$@" >> procd.log
    if [ "$1" = command ]; then shift; printf '%s\\n' "$@" > procd.argv; fi
}
procd_close_instance() { :; }
service_running() { [ -f running ]; }
procd_send_signal() { echo "$3" >> signals; rm -f running; cleanup_olt_runtime_files; }
start() { start_service; }
"$2"
'''

        def set_option(key, value):
            (self.root / ('zwrt-olt.main.' + key)).write_text(value + '\n')

        def invoke(action, expected=0):
            result = subprocess.run(['/bin/sh', '-x', '-c', harness, 'sh', OLT_INIT, action],
                                    cwd=self.root, env=env, capture_output=True, text=True,
                                    errors='replace', timeout=10)
            self.assertEqual(result.returncode, expected)
            self.assertFalse(list(run.glob('.auth.*')))
            self.assertNotIn('Marker', result.stdout + result.stderr)
            return (self.root / 'procd.argv').read_text().splitlines()

        secret = " Marker=$'\\ "
        auth = run / 'auth.conf'
        set_option('enabled', '1')
        args = invoke('start_service')
        self.assertEqual(args[args.index('--auth-config') + 1], str(auth))
        self.assertEqual(auth.read_text(), 'auth_mode=legacy\nauth_me=auto\nauth_profile=ct_fttr\n'
                         'loid=\nloid_password=\n')
        (self.root / 'running').touch()
        gems.write_text('1024\n')
        invoke('reload_service')
        self.assertEqual(gems.read_text(), '1024\n')
        self.assertFalse((self.root / 'signals').exists())
        for key, value in [('auth_mode', 'loid_pw'), ('auth_me', 'itu_256'),
                           ('auth_profile', 'custom'), ('loid', '012345678901234567890123'),
                           ('loid_password', '000000000000')]:
            set_option(key, value)
        self.assertEqual(invoke('reload_service'), args)
        self.assertEqual((self.root / 'signals').read_text(), 'TERM\n')
        self.assertEqual(gems.read_text(), '\n')
        self.assertTrue(auth.read_text().endswith('loid_password=000000000000\n'))
        (self.root / 'running').touch()
        (run / 'state.json').write_text('{"running":true}\n')
        set_option('loid_password', secret)
        self.assertEqual(invoke('reload_service'), args)
        self.assertEqual((self.root / 'signals').read_text(), 'TERM\nTERM\n')
        self.assertFalse((run / 'state.json').exists())
        self.assertEqual(auth.stat().st_mode & 0o777, 0o600)
        self.assertEqual(auth.read_text(), 'auth_mode=loid_pw\nauth_me=itu_256\nauth_profile=custom\n'
                         'loid=012345678901234567890123\nloid_password=' + secret + '\n')
        owner = subprocess.run(args, cwd=self.root, env=env, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(owner.returncode, 0)
        self.assertFalse(auth.exists())
        self.assertNotIn('Marker', owner.stdout + owner.stderr)
        for path in ('procd.argv', 'procd.log', 'owner.argv', 'child.argv', 'run/fault.json'):
            contents = (self.root / path).read_text()
            self.assertNotIn('Marker', contents)
            self.assertNotIn('--loid-password', contents)
        invoke('start_service')
        invoke('stop_service')
        self.assertFalse(auth.exists())
        for invalid in ('', 'x' * 13, 'x\n', 'x\nauth_mode=legacy', 'x\t', 'x\x1e', '非ASCII'):
            set_option('loid_password', invalid)
            invoke('start_service', expected=1)
            self.assertFalse(auth.exists())
        set_option('loid_password', secret)
        set_option('mode', 'epon-10g')
        invoke('start_service', expected=1)
        self.assertFalse(auth.exists())

    def test_765_allowlist_and_laser_safety(self):
        (self.root / 'drivers/mfd').mkdir(parents=True)
        apply_matching_patches(self.root, ['drivers/mfd/zx279201.c'])
        src = (self.root / 'drivers/mfd/zx279201.c').read_text()

        # Verify laser safety & lifecycle invariants in 765 source
        self.assertIn('ZX201_REG_MINIOLT_TX_DIS', src)
        self.assertIn('ZX201_REG_GPON_DTX_TX_CFG', src)
        self.assertIn('ZX201_GPON_DTX_PONDIS_SOFT', src)
        self.assertIn('ZX201_REG_GPON_OPT_CTRL_CFG', src)
        self.assertIn('static bool zx201_laser_allowed;', src)
        self.assertIn('DEVICE_ATTR(fttr_ctrl, 0600', src)
        self.assertIn('devm_add_action_or_reset(&spi->dev, zx201_miniolt_cleanup', src)

        probe_fn = extract_func(src, 'static int zx201_probe(')
        self.assertIn('zx201_assert_laser_off_locked(regmap)', probe_fn)
        cleanup_fn = extract_func(src, 'static void zx201_miniolt_cleanup(')
        self.assertIn('zx201_assert_laser_off_locked(map)', cleanup_fn)
        cfg_fn = extract_func(src, 'static int zx201_pon_power_on_locked(')
        self.assertIn('zx201_assert_laser_off_locked(map)', cfg_fn)
        dis_fn = extract_func(src, 'static void zx201_pon_power_off_locked(')
        self.assertIn('zx201_assert_laser_off_locked(map)', dis_fn)

        store_fn = extract_func(src, 'static ssize_t fttr_ctrl_store(')
        self.assertNotIn('devm_', store_fn)
        self.assertGreaterEqual(store_fn.count('zx201_assert_laser_off_locked(map)'), 4)
        self.assertIn('regmap_clear_bits(map, ZX201_REG_GPON_DTX_TX_CFG', store_fn)
        self.assertIn('zx201_laser_allowed = true;', store_fn)

        ioctl_fn = extract_func(src, 'static long zx201_miniolt_ioctl(')
        self.assertIn('reg == ZX201_REG_GPON_DTX_TX_CFG &&', ioctl_fn)
        self.assertIn('!zx201_laser_allowed || zx201_shutdown_failed', ioctl_fn)
        self.assertIn('wval |= ZX201_GPON_DTX_PONDIS_SOFT;', ioctl_fn)
        self.assertIn('reg == ZX201_REG_GPIO_DIR_OUT', ioctl_fn)
        self.assertIn('regmap_update_bits(zx201_miniolt_map, reg, mask', ioctl_fn)
        self.assertIn('ZX201_GPIO_BOB_CHIP_RESET', ioctl_fn)

        status_fn = extract_func(src, 'static ssize_t fttr_status_show(')
        ctrl_show_fn = extract_func(src, 'static ssize_t fttr_ctrl_show(')
        for show in (status_fn, ctrl_show_fn):
            self.assertIn('!zx201_read_interlock_locked(map, &st)', show)
            self.assertIn('ready=0 read_error=1', show)
            self.assertNotIn('(void)regmap_read', show)
        self.assertIn('dtx_tx_cfg=0x%08x opt_ctrl_cfg=0x%08x laser_allowed=%u', status_fn)

        # Compile the actual allowlist, dual-register shutdown and interlock readback.
        interlock = src[src.index('static bool zx201_gpio_sample('):src.index('static ssize_t fttr_status_show(')]
        allow_fn = extract_func(src, 'static bool zx201_miniolt_reg_allowed(')
        assert_off_fn = extract_func(src, 'static int zx201_assert_laser_off_locked(struct regmap *map)\n{')
        harness = self.root / 'test_765.c'
        harness.write_text('''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint32_t u32;
typedef uint8_t u8;
#define BIT(n) (1U << (n))
#define ZX201_ID_REG 0x4cU
#define ZX201_INNERPORT_MAC 0x090000U
#define ZX201_RJ45_MAC 0x0a0000U
#define ZX201_REG_MINIOLT_STATUS 0x000000U
#define ZX201_REG_PON_IRQ_MASK 0x000003U
#define ZX201_REG_PON_IRQ_STA 0x000004U
#define ZX201_REG_OLT_LED0 0x000007U
#define ZX201_REG_OLT_LED1 0x000008U
#define ZX201_REG_OPTICAL_STATE 0x00000aU
#define ZX201_REG_GPIO_DIR_OUT 0x000038U
#define ZX201_REG_GPIO_IN 0x00003cU
#define ZX201_GPIO_IN_REG 0x00003cU
#define ZX201_INNERPORT_STATUS 0x0b0021U
#define ZX201_GPIO_DIR_BIT(pin) BIT(16 + (pin))
#define ZX201_GPIO_DATA_BIT(pin) BIT(pin)
#define ZX201_GPIO_PON_ABS_SFP 2U
#define ZX201_GPIO_BOB_CHIP_RESET 6U
#define ZX201_REG_MINIOLT_TX_DIS 0x004400U
#define ZX201_MINIOLT_TX_DIS_BIT BIT(0)
#define ZX201_REG_GPON_OPT_CTRL_CFG 0x030065U
#define ZX201_REG_GPON_DTX_TX_CFG 0x030400U
#define ZX201_GPON_DTX_PONDIS_SOFT BIT(0)
#define ZX201_INNERPORT_XMAC0_ERR 0x0b0035U
#define ZX201_INNERPORT_XMAC1_ERR 0x0b0036U

struct regmap {
    unsigned int saw_legacy;
    unsigned int saw_gpon;
    int fail_legacy;
    int fail_gpon;
    unsigned int fail_read;
    unsigned int invalid_read;
};
static bool zx201_laser_allowed = true;
static bool zx201_shutdown_failed;
static void *zx201_laser_owner;
static int zx201_miniolt_lock;
#define lockdep_assert_held(l) ((void)(l))

static int regmap_set_bits(struct regmap *map, unsigned int reg, unsigned int bits)
{
    if (reg == ZX201_REG_MINIOLT_TX_DIS) {
        map->saw_legacy |= bits;
        return map->fail_legacy;
    }
    if (reg == ZX201_REG_GPON_DTX_TX_CFG) {
        map->saw_gpon |= bits;
        return map->fail_gpon;
    }
    return -1;
}
static int regmap_read(struct regmap *map, unsigned int reg, unsigned int *val)
{
    if (reg == map->fail_read)
        return -5;
    if (reg == map->invalid_read)
        *val = ~0U;
    else if (reg == ZX201_REG_MINIOLT_TX_DIS)
        *val = map->saw_legacy;
    else if (reg == ZX201_REG_GPON_DTX_TX_CFG)
        *val = map->saw_gpon;
    else
        *val = 0;
    return 0;
}
''' + allow_fn + assert_off_fn + interlock + '''
int main(void)
{
    /* RO allowed */
    assert(zx201_miniolt_reg_allowed(0x000000U, false));
    assert(zx201_miniolt_reg_allowed(0x000003U, false));
    assert(zx201_miniolt_reg_allowed(0x000004U, false));
    assert(zx201_miniolt_reg_allowed(0x000005U, false)); /* init_sta */
    assert(zx201_miniolt_reg_allowed(0x000007U, false));
    assert(zx201_miniolt_reg_allowed(0x000008U, false));
    assert(zx201_miniolt_reg_allowed(0x00000aU, false));
    assert(zx201_miniolt_reg_allowed(0x004400U, false)); /* TXDisable RO */
    assert(zx201_miniolt_reg_allowed(0x0b0036U, false));
    assert(zx201_miniolt_reg_allowed(0x09081cU, false));
    assert(zx201_miniolt_reg_allowed(0x0a09a0U, false));
    /* RW allowed (0x030400 bit 0 masked when !zx201_laser_allowed; 0x000038 masked to GPIO6) */
    assert(zx201_miniolt_reg_allowed(0x000038U, false));
    assert(zx201_miniolt_reg_allowed(0x000038U, true));
    assert(zx201_miniolt_reg_allowed(0x030000U, true));
    assert(zx201_miniolt_reg_allowed(0x030055U, true));
    assert(zx201_miniolt_reg_allowed(0x030065U, true));
    assert(zx201_miniolt_reg_allowed(0x030221U, true));
    assert(zx201_miniolt_reg_allowed(0x030225U, true));
    assert(zx201_miniolt_reg_allowed(0x030400U, true));
    assert(zx201_miniolt_reg_allowed(0x030410U, true));
    assert(zx201_miniolt_reg_allowed(0x0304a0U, true));
    assert(zx201_miniolt_reg_allowed(0x04032eU, true));
    assert(zx201_miniolt_reg_allowed(0x050000U, true));
    /* Strictly DENIED writes (TOP CRM 0x000000..0a, legacy TXDisable, GPIO_IN, SerDes, XMAC ctrl) */
    assert(!zx201_miniolt_reg_allowed(0x000000U, true));
    assert(!zx201_miniolt_reg_allowed(0x000003U, true));
    assert(!zx201_miniolt_reg_allowed(0x000004U, true));
    assert(!zx201_miniolt_reg_allowed(0x000005U, true));
    assert(!zx201_miniolt_reg_allowed(0x000007U, true));
    assert(!zx201_miniolt_reg_allowed(0x000008U, true));
    assert(!zx201_miniolt_reg_allowed(0x00000aU, true));
    /* Exhaustive TOP 0x000000..0x0000ff guard: ONLY 0x000038 (GPIO6-masked) is writable */
    for (unsigned int r = 0x000000U; r <= 0x0000ffU; r++) {
        bool expect_w = (r == 0x000038U);
        bool expect_r = (r <= 0x00000aU) || (r == 0x000038U) || (r == 0x00004cU);
        assert(zx201_miniolt_reg_allowed(r, true) == expect_w);
        assert(zx201_miniolt_reg_allowed(r, false) == expect_r);
    }
    assert(!zx201_miniolt_reg_allowed(0x060100U, true));
    assert(!zx201_miniolt_reg_allowed(0x004400U, true));
    assert(!zx201_miniolt_reg_allowed(0x00003cU, false));
    assert(!zx201_miniolt_reg_allowed(0x00003cU, true));
    assert(!zx201_miniolt_reg_allowed(0x070000U, true));
    assert(!zx201_miniolt_reg_allowed(0x080000U, true));
    assert(!zx201_miniolt_reg_allowed(0x090000U, true));
    assert(!zx201_miniolt_reg_allowed(0x0a0000U, true));
    assert(!zx201_miniolt_reg_allowed(0x0b0036U, true));

    /* Fail-safe dual-register assertion even when legacy write fails */
    struct regmap m1 = { 0 };
    zx201_laser_allowed = true;
    assert(zx201_assert_laser_off_locked(&m1) == 0);
    assert(!zx201_laser_allowed);
    assert(m1.saw_legacy == ZX201_MINIOLT_TX_DIS_BIT);
    assert(m1.saw_gpon == ZX201_GPON_DTX_PONDIS_SOFT);

    struct regmap m2 = { .fail_legacy = -5, .fail_gpon = 0 };
    zx201_laser_allowed = true;
    assert(zx201_assert_laser_off_locked(&m2) == -5);
    assert(zx201_laser_allowed && zx201_shutdown_failed);
    assert(m2.saw_legacy == ZX201_MINIOLT_TX_DIS_BIT);
    assert(m2.saw_gpon == ZX201_GPON_DTX_PONDIS_SOFT);
    struct zx201_interlock st;
    assert(!zx201_read_interlock_locked(&m2, &st));
    m2.fail_legacy = 0;
    m2.fail_gpon = -5;
    assert(zx201_assert_laser_off_locked(&m2) == -5);
    assert(zx201_laser_allowed && !zx201_read_interlock_locked(&m2, &st));
    m2.fail_gpon = 0;
    assert(zx201_assert_laser_off_locked(&m2) == 0);
    assert(zx201_read_interlock_locked(&m2, &st) && st.tx_disable);
    unsigned int regs[] = { ZX201_REG_MINIOLT_TX_DIS, ZX201_REG_GPON_DTX_TX_CFG,
                            ZX201_REG_GPIO_DIR_OUT, ZX201_REG_GPIO_IN };
    for (unsigned int i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        m2.fail_read = regs[i];
        assert(!zx201_read_interlock_locked(&m2, &st));
        m2.fail_read = 0;
        m2.invalid_read = regs[i];
        assert(!zx201_read_interlock_locked(&m2, &st));
        m2.invalid_read = 0;
    }
    m2.saw_gpon = 0;
    assert(!zx201_read_interlock_locked(&m2, &st));
    m2.saw_legacy = 0;
    assert(zx201_read_interlock_locked(&m2, &st) && !st.tx_disable);
    m2.fail_legacy = m2.fail_gpon = -5;
    m2.fail_read = ZX201_REG_GPON_DTX_TX_CFG;
    assert(zx201_assert_laser_off_locked(&m2) == -5);
    assert(!zx201_laser_allowed && !zx201_read_interlock_locked(&m2, &st));
    return 0;
}
''')
        exe = self.cc([harness], 'test_765')
        subprocess.run([exe], check=True, timeout=10)

    def test_743_gpon_1250m_serdes_profile_and_mode_switch(self):
        (self.root / 'drivers/mfd').mkdir(parents=True, exist_ok=True)
        apply_matching_patches(self.root, ['drivers/mfd/zx279201.c'])
        src = (self.root / 'drivers/mfd/zx279201.c').read_text()

        base_prof = src[src.index('static const struct reg_sequence zx201_pon_gpon_profile[] = {'):
                        src.index('/* The CPU-facing 10GBASE-R UNI profile')]
        poff_fn = extract_func(src, 'static void zx201_pon_power_off_locked(')
        pon_fn = extract_func(src, 'static int zx201_pon_power_on_locked(')
        pshow_fn = extract_func(src, 'static ssize_t miniolt_power_show(')
        pstore_fn = extract_func(src, 'static ssize_t miniolt_power_store(')
        fstore_fn = extract_func(src, 'static ssize_t fttr_ctrl_store(')

        harness = self.root / 'test_743_gpon.c'
        harness.write_text('''
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32;
typedef uint8_t u8;
typedef long ssize_t;
#define BIT(n) (1U << (n))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define CAP_NET_ADMIN 12
#define CAP_SYS_ADMIN 21
#define ZX201_PON_CTRL 0x060000U
#define ZX201_PON_ENABLE BIT(0)
#define ZX201_PON_PLL_STATUS 0x060054U
#define ZX201_PON_PLL_LOCK BIT(0)
#define ZX201_GPIO_OUT_REG 0x000038U
#define ZX201_UX3326_RST_N_BIT BIT(6)
#define ZX201_REG_MINIOLT_TX_DIS 0x004400U
#define ZX201_MINIOLT_TX_DIS_BIT BIT(0)
#define ZX201_REG_GPON_DTX_TX_CFG 0x030400U
#define ZX201_GPON_DTX_PONDIS_SOFT BIT(0)
#define ZX201_GPIO_BOB_CHIP_RESET 6U

struct reg_sequence { unsigned int reg; unsigned int def; };
struct device_node { int unused; };
struct device { struct device_node *of_node; void *drvdata; };
struct device_attribute { int unused; };
struct regmap {
    u32 r_48, r_4c, r_c0;
    unsigned int pon_enabled, power_offs, writes_total, laser_off_calls;
};

static bool zx201_pon_serdes_enabled;
static bool zx201_pon_serdes_gpon_sym = true;
static bool zx201_miniolt_dt_present;
static bool zx201_fttr_ctrl_active;
static bool zx201_laser_allowed;
static bool zx201_shutdown_failed;
static int miniolt_serdes = -1;
static int zx201_miniolt_lock;
static int reg_calls;

#define capable(c) ((void)(c), true)
#define dev_get_drvdata(d) ((struct regmap *)((d)->drvdata))
#define mutex_lock(l) assert(!(*(l))++)
#define mutex_unlock(l) assert(!(--(*(l))))
#define lockdep_assert_held(l) assert(*(l) == 1)
#define of_property_read_bool(np, k) ((void)(np), (void)(k), false)
#define of_property_present(np, k) ((void)(np), (void)(k), false)
#define dev_info(...) ((void)0)
#define dev_warn(...) ((void)0)
#define msleep(ms) ((void)(ms))
#define sysfs_emit(buf, fmt, ...) snprintf(buf, 64, fmt, ##__VA_ARGS__)

static char *strim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1])) s[--n] = '\\0';
    return s;
}
static int kstrtobool(const char *s, bool *res) {
    if (!strcmp(s, "1") || !strcmp(s, "y") || !strcmp(s, "Y")) { *res = true; return 0; }
    if (!strcmp(s, "0") || !strcmp(s, "n") || !strcmp(s, "N")) { *res = false; return 0; }
    return -EINVAL;
}
static int zx201_assert_laser_off_locked(struct regmap *map) {
    lockdep_assert_held(&zx201_miniolt_lock);
    zx201_laser_allowed = false;
    map->laser_off_calls++;
    return 0;
}
static int zx201_miniolt_register_locked(struct regmap *map) {
    (void)map;
    reg_calls++;
    return 0;
}
static int zx201_gpio_set_locked(struct regmap *map, u8 pin, bool val) {
    (void)map; (void)pin; (void)val;
    return 0;
}
static int regmap_multi_reg_write(struct regmap *map, const struct reg_sequence *regs, int n) {
    assert(!map->pon_enabled); /* Overrides must land BEFORE ZX201_PON_ENABLE! */
    for (int i = 0; i < n; i++) {
        map->writes_total++;
        if (regs[i].reg == 0x060048) map->r_48 = regs[i].def;
        if (regs[i].reg == 0x06004c) map->r_4c = regs[i].def;
        if (regs[i].reg == 0x0600c0) map->r_c0 = regs[i].def;
    }
    return 0;
}
static int regmap_set_bits(struct regmap *map, unsigned int reg, unsigned int bits) {
    if (reg == ZX201_PON_CTRL && (bits & ZX201_PON_ENABLE))
        map->pon_enabled = 1;
    return 0;
}
static int regmap_clear_bits(struct regmap *map, unsigned int reg, unsigned int bits) {
    if (reg == ZX201_PON_CTRL && (bits & ZX201_PON_ENABLE)) {
        map->pon_enabled = 0;
        map->power_offs++;
    }
    return 0;
}
#define regmap_read_poll_timeout(map, reg, val, cond, us, to) \
    ((void)(map), (void)(reg), (void)(us), (void)(to), (val) = ZX201_PON_PLL_LOCK, (cond) ? 0 : -ETIMEDOUT)

''' + base_prof + '\n' + poff_fn + '\n' + pon_fn + '\n' + pshow_fn + '\n' + pstore_fn + '\n' + fstore_fn + '''
int main(void) {
    struct regmap map = {0};
    struct device dev = { .drvdata = &map };
    struct device_attribute attr = {0};
    char buf[64];

    /* 1. Default miniolt_serdes=-1 on G100S/G100P (no DT flag): "gpon" selects 1.244G US */
    assert(miniolt_power_store(&dev, &attr, "gpon\\n", 5) == 5);
    assert(zx201_pon_serdes_enabled && !zx201_pon_serdes_gpon_sym);
    assert(map.pon_enabled && !zx201_laser_allowed && map.laser_off_calls == 1);
    assert(map.r_48 == 0x071ceb2aU && map.r_4c == 0x62002200U && map.r_c0 == 0x0091e048U);
    miniolt_power_show(&dev, &attr, buf);
    assert(!strcmp(buf, "1\\n"));

    /* 2. Idempotent repeat "gpon" AND fttr_ctrl "enable=1" preserve 1.244G with 0 extra SPI writes */
    unsigned int w0 = map.writes_total;
    assert(miniolt_power_store(&dev, &attr, "gpon\\n", 5) == 5);
    assert(map.writes_total == w0);
    assert(fttr_ctrl_store(&dev, &attr, "enable=1\\n", 9) == 9);
    assert(map.writes_total == w0 && !zx201_pon_serdes_gpon_sym && zx201_fttr_ctrl_active);

    /* 3. Switching "gpon" -> "gpon-sym" power-cycles & relocks 2.488G profile */
    assert(miniolt_power_store(&dev, &attr, "gpon-sym\\n", 9) == 9);
    assert(map.power_offs == 1 && zx201_pon_serdes_enabled && zx201_pon_serdes_gpon_sym);
    assert(map.r_48 == 0x0f1ceb2aU && map.r_4c == 0x60002200U && map.r_c0 == 0x0091e040U);

    /* 4. Switching back via fttr_ctrl "enable=gpon" power-cycles cleanly to 1.244G */
    assert(fttr_ctrl_store(&dev, &attr, "enable=gpon\\n", 12) == 12);
    assert(map.power_offs == 2 && !zx201_pon_serdes_gpon_sym);
    assert(map.r_48 == 0x071ceb2aU && map.r_4c == 0x62002200U && map.r_c0 == 0x0091e048U);

    /* 5. Power off ("0") and legacy "1" -> 2.488G GPON-SYM */
    assert(miniolt_power_store(&dev, &attr, "0\\n", 2) == 2);
    assert(!zx201_pon_serdes_enabled && !map.pon_enabled);
    miniolt_power_show(&dev, &attr, buf);
    assert(!strcmp(buf, "0\\n"));
    assert(miniolt_power_store(&dev, &attr, "1\\n", 2) == 2);
    assert(zx201_pon_serdes_enabled && zx201_pon_serdes_gpon_sym);
    assert(map.r_48 == 0x0f1ceb2aU && map.r_4c == 0x60002200U && map.r_c0 == 0x0091e040U);

    /* 6. Explicit miniolt_serdes=0 disable still blocks miniolt_power when fttr_ctrl inactive */
    zx201_fttr_ctrl_active = false;
    miniolt_serdes = 0;
    assert(miniolt_power_store(&dev, &attr, "gpon\\n", 5) == -ENODEV);
    assert(miniolt_power_store(&dev, &attr, "badmode\\n", 8) == -EINVAL);
    return 0;
}
''')
        exe = self.cc([harness], 'test_743_gpon')
        subprocess.run([exe], check=True, timeout=10)

    def test_766_fttr_mac_table_and_invariants(self):
        (self.root / 'drivers/net/ethernet/zte').mkdir(parents=True)
        files = [
            'drivers/net/ethernet/zte/zx279133.h',
            'drivers/net/ethernet/zte/zx279133-main.c',
            'drivers/net/ethernet/zte/zx279133-netdev.c',
            'drivers/net/ethernet/zte/zx279133-idm.c',
        ]
        apply_matching_patches(self.root, files)
        main_c = (self.root / files[1]).read_text()
        netdev_c = (self.root / files[2]).read_text()
        idm_c = (self.root / files[3]).read_text()

        # Structural invariants locked in Phase 1 gatekeeper review (#33/#36) + v2.1.2 switchdev hardening
        self.assertIn('DEVICE_ATTR(companion_miniolt_enable, 0600', main_c)
        self.assertIn('DEVICE_ATTR(fttr_gem_list, 0600', netdev_c)
        self.assertIn('DEVICE_ATTR(fttr_mac_table, 0400', netdev_c)
        self.assertIn('DEVICE_ATTR(fttr_client_isolate, 0644', netdev_c)
        self.assertIn('devm_add_action_or_reset(dev, zx279133_companion_miniolt_cleanup', main_c)

        set_en = extract_func(netdev_c, 'int zx279133_companion_miniolt_set_enabled(')
        self.assertIn('register_netdevice(', set_en)
        self.assertIn('unregister_netdevice(', set_en)
        self.assertIn('zx279133_fttr_register_switchdev(eth, fttr);', set_en)
        self.assertGreaterEqual(set_en.count('zx279133_fttr_unregister_switchdev(fttr);'), 2)
        self.assertNotIn('register_netdev(', set_en)
        self.assertNotIn('unregister_netdev(', set_en)
        self.assertNotIn('devm_', set_en)

        xmit_common = extract_func(netdev_c, 'static netdev_tx_t zx279133_start_xmit_common(')
        self.assertLess(xmit_common.index('return NETDEV_TX_BUSY;'),
                        xmit_common.index('ZX279133_ZX201_FTTR_TPID'))
        self.assertIn('0x08070000U', xmit_common)
        self.assertIn('0x08000000U', xmit_common)
        self.assertIn('0x08010000U', xmit_common)
        self.assertIn('!is_fttr_tx', xmit_common)

        pause_fn = extract_func(netdev_c, 'static bool zx279133_shared_tx_pause(')
        resume_fn = extract_func(netdev_c, 'static void zx279133_shared_tx_resume(')
        reclaim_fn = extract_func(idm_c, 'unsigned int zx279133_idm_tx_reclaim_queue_locked(')
        self.assertIn('eth->fttr_ndev', pause_fn)
        self.assertIn('eth->fttr_ndev', resume_fn)
        self.assertIn('eth->fttr_ndev', reclaim_fn)

        fast_tun = extract_func(idm_c, 'static bool zx279133_idm_rx_try_tun(')
        self.assertLess(fast_tun.index('rcu_access_pointer(eth->fttr_ndev)'),
                        fast_tun.index('ZX279133_ZX201_UNI_PORT'))

        self.assertIn('zx279133_fttr_learn_sa(eth,\n\t\t\t\t\t\t\t\t       skb->data + ETH_ALEN,', idm_c)
        self.assertNotIn('eth_hdr(skb)', idm_c[idm_c.index('ZX279133_ZX201_FTTR_TPID'):
                                                idm_c.index('ZX279133_ZX201_FTTR_TPID') + 1800])

        # Compile and unit-test real learn_sa / lookup_mac / gem_in_list C logic
        learn_locked_fn = extract_func(netdev_c, 'static bool zx279133_fttr_learn_sa_locked(')
        learn_fn = extract_func(netdev_c, 'void zx279133_fttr_learn_sa(')
        lookup_locked_fn = extract_func(netdev_c, 'static u16 zx279133_fttr_lookup_mac_locked(')
        lookup_fn = extract_func(netdev_c, 'static u16 zx279133_fttr_lookup_mac(')
        gem_in_fn = extract_func(netdev_c, 'static bool zx279133_fttr_gem_in_list(')

        harness = self.root / 'test_766.c'
        harness.write_text('''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define ETH_ALEN 6
#define HZ 100UL
#define ZX279133_FTTR_MAC_BUCKETS 4096U
#define ZX279133_FTTR_MAC_PROBE_MAX 16U
#define ZX279133_FTTR_MAC_AGE_SECS 300U
#define ZX279133_FTTR_MAX_GEMS 100U
#define ZX279133_FTTR_GEM_MIN 1U
#define ZX279133_FTTR_GEM_MAX 4095U
#define likely(x) (x)
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define rcu_read_lock() do {} while (0)
#define rcu_read_unlock() do {} while (0)
#define rcu_dereference(p) (p)
#define spin_lock_bh(l) ((void)(l))
#define spin_unlock_bh(l) ((void)(l))
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define time_before(a, b) time_after(b, a)

static unsigned long jiffies = 1000UL;
static bool force_collision = false;

static bool is_valid_ether_addr(const u8 *m)
{
    if (m[0] & 1) return false;
    return (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) != 0;
}
static bool ether_addr_equal(const u8 *a, const u8 *b)
{
    return memcmp(a, b, ETH_ALEN) == 0;
}
static void ether_addr_copy(u8 *d, const u8 *s) { memcpy(d, s, ETH_ALEN); }

struct zx279133_fttr_mac_entry {
    u8 mac[ETH_ALEN];
    u16 gem_id;
    unsigned long last_seen;
    bool valid;
};
struct zx279133_fttr_gems {
    u16 count;
    u16 gems[ZX279133_FTTR_MAX_GEMS];
};
struct zx279133_fttr_priv {
    bool client_isolate;
    unsigned int mac_count;
};
struct net_device {
    struct zx279133_fttr_priv priv;
};
static inline struct zx279133_fttr_priv *netdev_priv(const struct net_device *dev)
{
    return (struct zx279133_fttr_priv *)&dev->priv;
}
struct zx279133_eth {
    int fttr_mac_lock;
    struct zx279133_fttr_mac_entry *fttr_mac_tbl;
    struct net_device *fttr_ndev;
};
static bool zx279133_fttr_is_local_mac_rcu(const struct zx279133_eth *eth,
                                           const struct net_device *fndev,
                                           const u8 *mac)
{
    (void)eth;
    (void)fndev;
    (void)mac;
    return false;
}

static u32 zx279133_fttr_mac_hash(const u8 *mac)
{
    if (force_collision)
        return 42U;
    return ((u32)mac[4] << 4 | mac[5]) & (ZX279133_FTTR_MAC_BUCKETS - 1U);
}
''' + learn_locked_fn + learn_fn + lookup_locked_fn + lookup_fn + gem_in_fn + '''
int main(void)
{
    struct net_device fttr_ndev = { 0 };
    struct zx279133_eth eth = { .fttr_ndev = &fttr_ndev };
    eth.fttr_mac_tbl = calloc(ZX279133_FTTR_MAC_BUCKETS, sizeof(*eth.fttr_mac_tbl));
    assert(eth.fttr_mac_tbl);

    u8 mac_a[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x01 };
    u8 mac_b[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x02 };
    u8 zero_m[6] = { 0 };
    u8 mcast_m[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 };

    /* Reject invalid MACs and out-of-range GEM IDs */
    zx279133_fttr_learn_sa(&eth, zero_m, 1024);
    zx279133_fttr_learn_sa(&eth, mcast_m, 1024);
    zx279133_fttr_learn_sa(&eth, mac_a, 0);
    zx279133_fttr_learn_sa(&eth, mac_a, 4096);
    assert(zx279133_fttr_lookup_mac(&eth, mac_a) == 0);
    assert(fttr_ndev.priv.mac_count == 0);

    /* Basic learn, lookup, and GEM move update */
    zx279133_fttr_learn_sa(&eth, mac_a, 1024);
    zx279133_fttr_learn_sa(&eth, mac_b, 1025);
    assert(fttr_ndev.priv.mac_count == 2);
    assert(zx279133_fttr_lookup_mac(&eth, mac_a) == 1024);
    assert(zx279133_fttr_lookup_mac(&eth, mac_b) == 1025);
    zx279133_fttr_learn_sa(&eth, mac_a, 1026);
    assert(fttr_ndev.priv.mac_count == 2);
    assert(zx279133_fttr_lookup_mac(&eth, mac_a) == 1026);

    /* 300s aging expiration decrements mac_count accurately */
    jiffies += (ZX279133_FTTR_MAC_AGE_SECS * HZ) + 1UL;
    assert(zx279133_fttr_lookup_mac(&eth, mac_a) == 0);
    assert(zx279133_fttr_lookup_mac(&eth, mac_b) == 0);
    assert(fttr_ndev.priv.mac_count == 0);

    /* Forced 16-slot collision + oldest eviction test */
    force_collision = true;
    for (unsigned i = 0; i < ZX279133_FTTR_MAC_PROBE_MAX; i++) {
        u8 m[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0x00, (u8)(i + 1) };
        jiffies += 10UL;
        zx279133_fttr_learn_sa(&eth, m, (u16)(2000 + i));
    }
    assert(fttr_ndev.priv.mac_count == ZX279133_FTTR_MAC_PROBE_MAX);
    /* Refresh entry #0 so entry #1 becomes the oldest */
    u8 m0[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0x00, 1 };
    u8 m1[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0x00, 2 };
    u8 m17[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0x00, 17 };
    jiffies += 10UL;
    zx279133_fttr_learn_sa(&eth, m0, 2000);
    jiffies += 10UL;
    zx279133_fttr_learn_sa(&eth, m17, 2017);
    assert(fttr_ndev.priv.mac_count == ZX279133_FTTR_MAC_PROBE_MAX);
    assert(zx279133_fttr_lookup_mac(&eth, m0) == 2000);
    assert(zx279133_fttr_lookup_mac(&eth, m1) == 0);    /* oldest evicted */
    assert(zx279133_fttr_lookup_mac(&eth, m17) == 2017);

    /* Active GEM list & anti-reflection simulation */
    struct zx279133_fttr_gems gems = { .count = 3, .gems = { 1024, 1025, 1026 } };
    assert(zx279133_fttr_gem_in_list(&gems, 1025));
    assert(!zx279133_fttr_gem_in_list(&gems, 1099));
    u16 src_gem = 1025, flooded = 0;
    for (u16 i = 0; i < gems.count; i++) {
        if (gems.gems[i] != src_gem) {
            assert(gems.gems[i] == 1024 || gems.gems[i] == 1026);
            flooded++;
        }
    }
    assert(flooded == 2);

    free(eth.fttr_mac_tbl);
    return 0;
}
''')
        exe = self.cc([harness], 'test_766')
        subprocess.run([exe], check=True, timeout=10)

    def test_libctsgw_events_and_sn_redaction(self):
        harness = self.root / 'test_libctsgw.c'
        harness.write_text('''
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

void ctsgw_test_set_paths(const char *gem_list_path, const char *state_dir,
                          const char *state_tmp_path, const char *state_path);
int ctSgwAppPostMsg(int event, void *in, int in_len, void *out, int *out_len);

static void read_file_str(const char *path, char *buf, size_t sz)
{
    FILE *fp = fopen(path, "r");
    assert(fp);
    size_t n = fread(buf, 1, sz - 1, fp);
    buf[n] = '\\0';
    fclose(fp);
}

int main(int argc, char **argv)
{
    assert(argc == 5);
    ctsgw_test_set_paths(argv[1], argv[2], argv[3], argv[4]);

    uint32_t out_val = 0;
    int out_len = sizeof(out_val);
    assert(ctSgwAppPostMsg(7, "", 0, &out_val, &out_len) == 0);
    assert(out_val == 0x30U && out_len == 4);

    char buf[512];
    read_file_str(argv[4], buf, sizeof(buf));
    assert(strstr(buf, "\\"active\\":true") && strstr(buf, "\\"onu_online\\":0"));

    out_val = 99U;
    out_len = sizeof(out_val);
    assert(ctSgwAppPostMsg(8, "", 0, &out_val, &out_len) == 0);
    assert(out_val == 0U && out_len == 4);

    /*
     * Event 3 (oltMacGetBasicStatsFromDB): exact OEM stack layout where 2-byte
     * uint16_t out_len sits immediately below out_buf[0..11] ([r11-22] vs [r11-20]).
     * Must set out_buf[0]=0 (DetectRogueOnu), out_buf[1]=1 (Dnoptenable),
     * zero out_buf[2..11], and never overwrite adjacent bytes via 4-byte store.
     */
    struct ev3_frame {
        uint16_t pad_align;
        uint16_t out_len;
        uint8_t out_buf[12];
        uint32_t canary;
    } ev3;
    _Static_assert(offsetof(struct ev3_frame, out_len) == 2, "2-byte aligned out_len");
    _Static_assert(offsetof(struct ev3_frame, out_buf) == 4, "adjacent out_buf");
    _Static_assert(offsetof(struct ev3_frame, canary) == 16, "adjacent canary");
    memset(&ev3, 0xaa, sizeof(ev3));
    ev3.out_len = 12U;
    ev3.canary = 0xdeadbeefU;
    assert(ctSgwAppPostMsg(3, NULL, 0, ev3.out_buf, (int *)(void *)&ev3.out_len) == 0);
    assert(ev3.out_len == 12U);
    assert(ev3.out_buf[0] == 0U);
    assert(ev3.out_buf[1] == 1U);
    for (int i = 2; i < 12; i++)
        assert(ev3.out_buf[i] == 0U);
    assert(ev3.canary == 0xdeadbeefU);

    /* Event 3 truncated capacity (cap=1, cap=0) and NULL safety */
    memset(&ev3, 0xaa, sizeof(ev3));
    ev3.out_len = 1U;
    ev3.canary = 0x12345678U;
    assert(ctSgwAppPostMsg(3, NULL, 0, ev3.out_buf, (int *)(void *)&ev3.out_len) == 0);
    assert(ev3.out_len == 1U && ev3.out_buf[0] == 0U && ev3.out_buf[1] == 0xaaU);
    assert(ev3.canary == 0x12345678U);

    memset(&ev3, 0xaa, sizeof(ev3));
    ev3.out_len = 0U;
    assert(ctSgwAppPostMsg(3, NULL, 0, ev3.out_buf, (int *)(void *)&ev3.out_len) == 0);
    assert(ev3.out_len == 0U && ev3.out_buf[0] == 0xaaU);
    assert(ctSgwAppPostMsg(3, NULL, 0, NULL, NULL) == 0);

    /* Event 1: full 0x4b4 layout with 5 entries (3 valid unique GEMs across 2 ONUs + dup + invalid) */
    uint8_t msg[0x4b4];
    memset(msg, 0, sizeof(msg));
    uint32_t count = 5;
    uint32_t gems[5] = { 1024, 1025, 1024, 0, 1026 };
    memcpy(msg, &count, 4);
    memcpy(msg + 4, gems, sizeof(gems));
    /* Two distinct fake SNs (must NEVER leak into state.json or gem_list) */
    memcpy(msg + 404 + 0 * 8, "ZTEG1111", 8);
    memcpy(msg + 404 + 1 * 8, "ZTEG1111", 8);
    memcpy(msg + 404 + 2 * 8, "ZTEG1111", 8);
    memcpy(msg + 404 + 3 * 8, "ZTEG2222", 8);
    memcpy(msg + 404 + 4 * 8, "ZTEG2222", 8);

    assert(ctSgwAppPostMsg(1, msg, (int)sizeof(msg), NULL, NULL) == 0);
    read_file_str(argv[1], buf, sizeof(buf));
    assert(strcmp(buf, "1024 1025 1026\\n") == 0);
    assert(!strstr(buf, "ZTEG"));

    read_file_str(argv[4], buf, sizeof(buf));
    assert(strcmp(buf, "{\\"active\\":true,\\"onu_online\\":2,\\"onu_total\\":2,\\"gem_count\\":3}\\n") == 0);
    assert(!strstr(buf, "ZTEG"));

    /* Event 1 with count=0 clears gem list */
    memset(msg, 0, sizeof(msg));
    assert(ctSgwAppPostMsg(1, msg, (int)sizeof(msg), NULL, NULL) == 0);
    read_file_str(argv[1], buf, sizeof(buf));
    assert(strcmp(buf, "\\n") == 0);
    read_file_str(argv[4], buf, sizeof(buf));
    assert(strstr(buf, "\\"onu_online\\":0") && strstr(buf, "\\"gem_count\\":0"));

    /* Oversized count & malformed/NULL inputs must not crash */
    uint32_t bad_count = 999999U;
    memcpy(msg, &bad_count, 4);
    assert(ctSgwAppPostMsg(1, msg, 12, NULL, NULL) == 0);
    assert(ctSgwAppPostMsg(1, NULL, 0, NULL, NULL) == 0);
    assert(ctSgwAppPostMsg(2, NULL, 0, NULL, NULL) == 0);
    assert(ctSgwAppPostMsg(18, NULL, 0, NULL, NULL) == 0);
    return 0;
}
''')
        exe = self.cc([MINIOLT / 'src/libctsgw.c', harness], 'test_libctsgw',
                      extra_args=['-DTEST_HOST'])
        gem_file = self.root / 'fttr_gem_list'
        state_dir = self.root / 'run'
        subprocess.run([exe, gem_file, state_dir,
                        state_dir / 'state.json.tmp',
                        state_dir / 'state.json'], check=True, timeout=10)

    def test_ux3326s_fttr_spi_status_merge(self):
        harness = self.root / 'test_fttr_merge.c'
        harness.write_text('''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include "zte_pon_shm.h"
#include "ux3326s_fttr.h"

static void put(const char *p, const char *s)
{
    FILE *fp = fopen(p, "w");
    assert(fp && fputs(s, fp) >= 0 && !fclose(fp));
}

int main(void)
{
    struct zte_fttr_status st = { 0 };
    char json[2048];
    assert(mkdir("spi4.2", 0700) == 0);
    assert(mkdir("spi4.2/of_node", 0700) == 0);
    put("spi4.2/of_node/compatible", "zte,zx279201");
    put("spi4.2/miniolt_serdes", "enabled=1 pll_locked=1 rx_los=0 cdr_locked=1\\n");
    put("spi4.2/miniolt_gpon", "urxr_init_done=1 udbr_init_done=1\\n");
    put("spi4.2/fttr_status",
        "ready=1 chip_id=0x201d0000 uid=000000000000000000000000\\n"
        "miniolt_status=0x00000000 init_sta=0x00000007 serdes_rst=0x00000000 optical_state=0x00000002\\n"
        "pon_abs=0 bob_reset_n=1 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1\\n"
        "pon_serdes_mode=0x00200101 serdes_pll=0x00000003 serdes_rxlos=0x00000000\\n"
        "die_temp_efuse=0x00000000 die_temp_raw=0x00000000\\n"
        "dtx_tx_cfg=0x00000007 opt_ctrl_cfg=0x00000000 laser_allowed=0\\n");

    assert(zte_fttr_read_spi(".", &st.zx201));
    assert(st.zx201.present && st.zx201.ready && st.zx201.tx_disable);
    assert(st.zx201.chip_id == 0x201d0000U);
    assert(st.zx201.fttr_ctrl_en && !st.zx201.pon_abs && st.zx201.bob_reset_n);
    assert((st.zx201.flags & (ZTE_FTTR_READY_VALID | ZTE_FTTR_TX_VALID |
                              ZTE_FTTR_SERDES_VALID | ZTE_FTTR_GPON_VALID)) ==
           (ZTE_FTTR_READY_VALID | ZTE_FTTR_TX_VALID |
            ZTE_FTTR_SERDES_VALID | ZTE_FTTR_GPON_VALID));
    st.present = true;
    assert(zte_fttr_format_json(&st, json, sizeof(json)) > 0);
    assert(strstr(json, "\\"tx_disable\\":true"));
    assert(strstr(json, "\\"fttr_ctrl_en\\":true"));
    assert(strstr(json, "\\"chip_id\\":\\"0x201d0000\\""));
    return 0;
}
''')
        exe = self.cc([PON_TOOLS / 'src/ux3326s_fttr.c', harness],
                      'test_fttr_merge',
                      extra_args=[f'-I{PON_TOOLS / "src"}'], libs=['-lm'])
        subprocess.run([exe], cwd=self.root, check=True, timeout=10)

    def test_scripts_trap_laser_off_and_import_oem(self):
        for name in ('run-miniolt.sh', 'zte-miniolt.init', 'zte-miniolt-ctl'):
            script_path = MINIOLT / 'files' / name
            subprocess.run(['sh', '-n', script_path], check=True)
            txt = script_path.read_text()
            # No printf writes into sysfs (BusyBox printf + procd libsetlbf.so bug)
            self.assertNotRegex(txt, r'printf\b[^\n]*>\s*[^\n]*(fttr_ctrl|fttr_gem_list|companion_miniolt_enable)')

        init_txt = (MINIOLT / 'files/zte-miniolt.init').read_text()
        self.assertNotIn('procd_set_param stdout 1', init_txt)
        self.assertNotIn('procd_set_param stderr 1', init_txt)

        run_txt = (MINIOLT / 'files/run-miniolt.sh').read_text()
        self.assertIn('unset LD_PRELOAD', run_txt)
        self.assertIn('env -u LD_PRELOAD "$OEM_LOADER"', run_txt)
        ctl_txt = (MINIOLT / 'files/zte-miniolt-ctl').read_text()
        self.assertIn('unset LD_PRELOAD', ctl_txt)

        # Sandbox run-miniolt.sh: missing OEM binary must STILL enforce tx_disable=1 via trap
        # AND clear any inherited 64-bit LD_PRELOAD before invoking child commands.
        spi_dev = self.root / 'spi/spi1.0'
        spi_dev.mkdir(parents=True)
        fttr_ctrl = spi_dev / 'fttr_ctrl'
        fttr_ctrl.write_text('tx_disable=0\n')
        net_fttr = self.root / 'net/fttr0'
        net_fttr.mkdir(parents=True)
        gem_list = net_fttr / 'fttr_gem_list'
        gem_list.write_text('1024 1025\n')

        fake_bin = self.root / 'fake_bin'
        fake_bin.mkdir()
        seen_preload = self.root / 'seen_ld_preload'
        fake_logger = fake_bin / 'logger'
        fake_logger.write_text(f'#!/bin/sh\nprintf "%s\\n" "${{LD_PRELOAD:-UNSET}}" > "{seen_preload}"\n')
        fake_logger.chmod(0o755)

        env = dict(
            os.environ,
            PATH=f'{fake_bin}:{os.environ.get("PATH", "/usr/bin:/bin")}',
            LD_PRELOAD='/nonexistent/64bit/libsetlbf.so',
            ZTE_MINIOLT_SPI_ROOT=str(self.root / 'spi'),
            ZTE_MINIOLT_NET_ROOT=str(self.root / 'net'),
            ZTE_MINIOLT_OEM_DIR=str(self.root / 'empty-oem'),
            ZTE_MINIOLT_WORKDIR=str(self.root / 'run'),
            ZTE_MINIOLT_OSSTMP=str(self.root / 'osstmp'),
        )
        res = subprocess.run(['sh', MINIOLT / 'files/run-miniolt.sh'],
                             env=env, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(fttr_ctrl.read_text().strip(), 'tx_disable=1')
        self.assertEqual(gem_list.read_text().strip(), '')
        self.assertEqual(seen_preload.read_text().strip(), 'UNSET')

        # Build a BusyBox-like PATH containing hexdump and NO od to verify import-oem
        no_od_bin = self.root / 'no_od_bin'
        no_od_bin.mkdir()
        for tool in ('hexdump', 'tr', 'sed', 'mkdir', 'chmod', 'cp', 'grep', 'readlink', 'cat'):
            found = subprocess.run(['sh', '-c', f'command -v {tool}'],
                                   capture_output=True, text=True)
            if found.returncode == 0 and found.stdout.strip():
                os.symlink(found.stdout.strip(), no_od_bin / tool)

        # Test import-oem with synthetic valid ELF32 ARM hard-float vs soft-float & truncated
        def make_arm_elf(flags):
            hdr = bytearray(64)
            hdr[0:6] = b'\x7fELF\x01\x01'
            struct.pack_into('<H', hdr, 18, 40)        # EM_ARM
            struct.pack_into('<I', hdr, 36, flags)
            return bytes(hdr)

        oem_src = self.root / 'oem_src'
        (oem_src / 'lib').mkdir(parents=True)
        for rel in ('xpondrvARM32.bin', 'lib/ld-linux-armhf.so.3',
                    'lib/libc.so.6', 'lib/libm.so.6'):
            (oem_src / rel).write_bytes(make_arm_elf(0x05000400))

        oem_dst = self.root / 'etc-miniolt'
        sysup = self.root / 'sysupgrade.conf'
        ctl_env = dict(os.environ,
                       PATH=str(no_od_bin),
                       ZTE_MINIOLT_OEM_DIR=str(oem_dst),
                       ZTE_MINIOLT_SYSUPGRADE_CONF=str(sysup))
        self.assertFalse((no_od_bin / 'od').exists())
        subprocess.run(['/bin/sh', MINIOLT / 'files/zte-miniolt-ctl', 'import-oem',
                        str(oem_src)], env=ctl_env, check=True, timeout=10)
        # Idempotent second run must not duplicate /etc/sysupgrade.conf line
        subprocess.run(['/bin/sh', MINIOLT / 'files/zte-miniolt-ctl', 'import-oem',
                        str(oem_src)], env=ctl_env, check=True, timeout=10)
        self.assertEqual(sysup.read_text().splitlines(), [str(oem_dst)])
        self.assertEqual(os.stat(oem_dst / 'xpondrvARM32.bin').st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(oem_dst / 'lib/ld-linux-armhf.so.3').st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(oem_dst / 'lib/libc.so.6').st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(oem_dst / 'lib/libm.so.6').st_mode & 0o777, 0o600)

        # Truncated file (<40B) must be rejected without od
        (oem_src / 'xpondrvARM32.bin').write_bytes(b'\x7fELF\x01\x01\x00\x00')
        trunc = subprocess.run(['/bin/sh', MINIOLT / 'files/zte-miniolt-ctl',
                                'import-oem', str(oem_src)], env=ctl_env,
                               capture_output=True, text=True, timeout=10)
        self.assertNotEqual(trunc.returncode, 0)

        # Soft-float ARM ELF (0x05000200) must be rejected without od
        (oem_src / 'xpondrvARM32.bin').write_bytes(make_arm_elf(0x05000200))
        bad = subprocess.run(['/bin/sh', MINIOLT / 'files/zte-miniolt-ctl',
                              'import-oem', str(oem_src)], env=ctl_env,
                             capture_output=True, text=True, timeout=10)
        self.assertNotEqual(bad.returncode, 0)

    def test_miniolt_sysupgrade_keep_d_preserves_oem_runtime(self):
        keep_file = MINIOLT / 'files/zte-miniolt.keep'
        self.assertTrue(keep_file.is_file(), 'zte-miniolt.keep must exist under files/')
        keep_lines = [
            line.strip()
            for line in keep_file.read_text().splitlines()
            if line.strip() and not line.strip().startswith('#')
        ]
        self.assertIn('/etc/zte-miniolt', keep_lines)
        self.assertNotIn('/etc/zte-miniolt/', keep_lines)

        mk_txt = (MINIOLT / 'Makefile').read_text()
        install_block = mk_txt.split('define Package/zte-miniolt/install\n', 1)[1].split('endef\n', 1)[0]
        self.assertIn('$(1)/lib/upgrade/keep.d', install_block)
        self.assertRegex(
            install_block,
            r'\$\(INSTALL_DATA\)\s+\./files/zte-miniolt\.keep\s+\$\(1\)/lib/upgrade/keep\.d/zte-miniolt',
        )

        # Verify OpenWrt sysupgrade & zte-overlay-rescue keep.d parsing preserves all OEM runtime files
        staged_root = self.root / 'staged_root'
        oem_lib = staged_root / 'etc/zte-miniolt/lib'
        oem_lib.mkdir(parents=True)
        expected_rel = [
            'etc/zte-miniolt/xpondrvARM32.bin',
            'etc/zte-miniolt/lib/ld-linux-armhf.so.3',
            'etc/zte-miniolt/lib/libc.so.6',
            'etc/zte-miniolt/lib/libm.so.6',
        ]
        for rel in expected_rel:
            (staged_root / rel).write_bytes(b'\x7fELF')

        parsed = subprocess.run(
            ['sed', '-ne', '/^[[:space:]]*$/d; /^#/d; p', str(keep_file)],
            check=True, capture_output=True, text=True, timeout=10,
        ).stdout.splitlines()
        self.assertEqual(parsed, ['/etc/zte-miniolt'])

        kept_paths = []
        for entry in parsed:
            target = staged_root / entry.lstrip('/')
            self.assertTrue(target.exists())
            found = subprocess.run(
                ['find', str(target), '(', '-type', 'f', '-o', '-type', 'l', ')'],
                check=True, capture_output=True, text=True, timeout=10,
            ).stdout.splitlines()
            kept_paths.extend(str(Path(p).relative_to(staged_root)) for p in found)
        self.assertEqual(sorted(kept_paths), sorted(expected_rel))

    def test_pon_onus_mk_symmetric_sp_packages(self):
        txt = PON_ONUS.read_text()
        s_block = txt.split('define Device/zte_g100s-17n3\n', 1)[1].split('endef\n', 1)[0]
        p_block = txt.split('define Device/zte_g100p-17n3-256m\n', 1)[1].split('endef\n', 1)[0]
        for pkg in ('kmod-zte-zx279201', 'zte-miniolt', 'luci-app-zte-roam'):
            self.assertIn(pkg, s_block)
            self.assertIn(pkg, p_block)


if __name__ == '__main__':
    unittest.main()
