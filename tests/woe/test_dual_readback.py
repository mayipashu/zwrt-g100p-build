# SPDX-License-Identifier: GPL-2.0-only
"""Run the ZX279133 BSSID writer and both readers against in-memory ERAM."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

PATCHES = Path(__file__).resolve().parents[2] / 'target/linux/zte/patches-7.3'
DIR = Path('drivers/net/ethernet/zte')


def sources(work):
    (work / DIR).mkdir(parents=True)
    targets = (DIR / 'zx279133-np.c', DIR / 'zx279133-wifi.h')
    for path in sorted(PATCHES.glob('*.patch')):
        for block in re.split(r'(?m)(?=^--- (?:\S+/|/dev/null))', path.read_text(errors='replace')):
            match = re.search(r'^\+\+\+ [^/\s]+/(\S+)', block, re.M)
            if match and Path(match[1]) in targets:
                p = subprocess.run(['patch', '-p1', '-f', '-F', '0'], cwd=work,
                                   text=True, input=block, capture_output=True)
                if p.returncode:
                    raise AssertionError(f'{path.name}: {p.stdout} {p.stderr}')
    src, hdr = ((work / target).read_text() for target in targets)
    constants = re.findall(r'^#define ZX279133_(?:WIFI_(?:VPORT_BASE|DYN_VPORT_MAX|'
                           r'MC_TID_SLOT|IDM_PUNT_Q|VPORT_F_(?:IDM|ISOLATE|HAIRPIN_CPU|MC2UC))|'
                           r'WLTBL_(?:BSSID|SSID)_BASE_BLK)\b.*', hdr, re.M)
    parts = []
    for func in ('wltbl_bssid_write', 'mld_read', 'mld_verify', 'mld5_verify', 'mld_ps'):
        start = src.index(f'int zx279133_np_{func}_locked(')
        parts.append(src[start:src.index('\n}', start) + 2])
    return '\n'.join(constants + parts)


HARDWARE = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;

#define BIT(n) (1U << (n))
#define ZX279133_SMMU0_CMD_READ 1
#define ZX279133_SMMU0_CMD_WRITE 2
#define lockdep_assert_held(p) assert(*(p))
struct zx279133_eth { bool datapath_lock, is_zx279132; };
static struct zx279133_eth hw = {.datapath_lock = true};
static u32 bssid[31][4], ssid[8][4];
static unsigned int reads, writes, fail_read;

static u32 get_unaligned_be16(const u8 *a) { return (a[0] << 8) | a[1]; }
static u32 get_unaligned_be32(const u8 *a)
{
    return (get_unaligned_be16(a) << 16) | get_unaligned_be16(a + 2);
}
static bool is_valid_ether_addr(const u8 *a)
{
    return !(a[0] & 1) && memcmp(a, (const u8[6]){0}, 6);
}
static u32 zx279133_eram_post_qmg_block(struct zx279133_eth *e, u32 blk)
{
    assert(e == &hw && !e->is_zx279132);
    return blk;
}
static u32 *row(u32 offset)
{
    assert(!(offset & 127U));
    unsigned int blk = offset >> 7;
    if (blk >= 27379 && blk < 27379 + 31) return bssid[blk - 27379];
    assert(blk >= 28028 && blk < 28028 + 8);
    return ssid[blk - 28028];
}
static int zx279133_smmu0_write(struct zx279133_eth *e, u32 off,
                               const u32 *words, unsigned int n, int cmd)
{
    assert(e == &hw && e->datapath_lock && n == 4 && cmd == ZX279133_SMMU0_CMD_WRITE);
    writes++;
    memcpy(row(off), words, 4 * sizeof(u32));
    return 0;
}
static int zx279133_smmu0_read(struct zx279133_eth *e, u32 off,
                              u32 *words, unsigned int n, int cmd)
{
    assert(e == &hw && e->datapath_lock && n == 4 && cmd == ZX279133_SMMU0_CMD_READ);
    if (++reads == fail_read) return -ETIMEDOUT;
    memcpy(words, row(off), 4 * sizeof(u32));
    return 0;
}
'''

CASES = r'''
#define verify zx279133_np_mld_verify_locked
#define write_bss zx279133_np_wltbl_bssid_write_locked
int main(void)
{
    const u8 addr[] = {2,0x14,0x26,0x37,0x48,0x59};
    const u8 other[] = {2,0x14,0x26,0x37,0x48,0x58};
    const u32 policy = 0x00c00000U;
    const u8 bss = 9;
    memset(ssid, 0xa5, sizeof(ssid));
    for (unsigned int i = 0; i < 31; i++) {
        u8 vp = 16 + i;
        for (u8 band = 0; band <= 1; band++) {
            u32 prev[4];
            memcpy(prev, ssid[i / 4], sizeof(prev));
            assert(!write_bss(&hw, vp, addr, band, bss, policy, true));
            /* Independent vectors from the 133 hardware table layout. */
            assert(bssid[i][3] == (band ? 0xcac00009U : 0x8ac00009U));
            assert(bssid[i][2] == (band ? 0x7ff92c96U : 0x7ff91c56U));
            assert(bssid[i][1] == (band ? 0x04a80214U : 0x04a00214U));
            assert(bssid[i][0] == 0x26374859U);
            prev[i % 4] = (band ? 0x81000000U : 0x80000000U) | vp;
            assert(!memcmp(ssid[i / 4], prev, sizeof(prev)));
            unsigned int before = writes;
            assert(!verify(&hw, vp, addr, bss, policy, band));
            assert(verify(&hw, vp, addr, bss, policy, !band) == -EIO);
            assert(verify(&hw, vp, other, bss, policy, band) == -EIO);
            assert(verify(&hw, vp, addr, bss ^ 1, policy, band) == -EIO);
            assert(verify(&hw, vp, addr, bss, 0, band) == -EIO);
            assert(zx279133_np_mld5_verify_locked(&hw, vp, addr, bss, policy) ==
                   (band ? 0 : -EIO));
            /* Every bit of the selected BSSID row and SSID lane is significant. */
            for (unsigned int j = 0; j < 160; j++) {
                u32 *word = j < 128 ? &bssid[i][j / 32] : &ssid[i / 4][i % 4];
                *word ^= BIT(j % 32);
                assert(verify(&hw, vp, addr, bss, policy, band) == -EIO);
                *word ^= BIT(j % 32);
            }
            for (int stage = 1; stage <= 2; stage++) {
                fail_read = reads + stage;
                assert(verify(&hw, vp, addr, bss, policy, band) == -ETIMEDOUT);
            }
            assert(writes == before);
            /* Sleep/wake changes exactly the private 0x65 IDM bit,
             * retaining the host SSID and neighbouring 0x68 lanes. */
            u32 image[31][4], lanes[8][4];
            memcpy(image, bssid, sizeof(image));
            memcpy(lanes, ssid, sizeof(lanes));
            assert(!zx279133_np_mld_ps_locked(&hw, vp, addr, bss, policy, band, true));
            image[i][3] ^= 0x20000000U;
            assert(!memcmp(image, bssid, sizeof(image)) && !memcmp(lanes, ssid, sizeof(lanes)));
            assert(!verify(&hw, vp, addr, bss, policy | BIT(29), band));
            assert(verify(&hw, vp, addr, bss, policy, band) == -EIO);
            assert(!zx279133_np_mld_ps_locked(&hw, vp, addr, bss, policy, band, true));
            assert(writes == before + 1);
            assert(!zx279133_np_mld_ps_locked(&hw, vp, addr, bss, policy, band, false));
            image[i][3] ^= 0x20000000U;
            assert(!memcmp(image, bssid, sizeof(image)) && !memcmp(lanes, ssid, sizeof(lanes)));
            assert(writes == before + 2);
            /* Any inconsistency other than the gate itself must reject
             * a change. Neither a stale BSS nor a stale SSID is repaired. */
            for (unsigned int j = 0; j < 160; j++) {
                u32 *word = j < 128 ? &bssid[i][j / 32] : &ssid[i / 4][i % 4];
                if (j == 3*32 + 29) continue;
                *word ^= BIT(j % 32);
                assert(zx279133_np_mld_ps_locked(&hw, vp, addr, bss, policy, band, true) == -EIO);
                assert(writes == before + 2);
                *word ^= BIT(j % 32);
            }
        }
    }
    /* Exercise both bands simultaneously in adjacent lanes with inverted parity. */
    assert(!write_bss(&hw, 16, addr, 1, 9, policy, true));
    assert(!write_bss(&hw, 17, other, 0, 0, 0, true));
    assert(!verify(&hw, 16, addr, 9, policy, 1));
    assert(!verify(&hw, 17, other, 0, 0, 0));
    assert(!write_bss(&hw, 16, NULL, 0, 0, 0, false));
    assert(verify(&hw, 16, addr, 9, policy, 1) == -EIO);
    assert(!verify(&hw, 17, other, 0, 0, 0));

    unsigned int start = reads;
    assert(verify(NULL, 17, addr, bss, policy, 0) == -EINVAL);
    assert(verify(&hw, 17, NULL, bss, policy, 0) == -EINVAL);
    assert(verify(&hw, 17, (const u8[6]){0}, bss, policy, 0) == -EINVAL);
    assert(verify(&hw, 17, (const u8[6]){1}, bss, policy, 0) == -EINVAL);
    assert(verify(&hw, 15, addr, bss, policy, 0) == -EINVAL);
    assert(verify(&hw, 47, addr, bss, policy, 1) == -EINVAL);
    assert(verify(&hw, 17, addr, bss, policy, 2) == -EINVAL);
    assert(verify(&hw, 17, addr, bss, policy, 255) == -EINVAL);
    assert(verify(&hw, 17, addr, bss, BIT(30), 0) == -EINVAL);
    hw.is_zx279132 = true;
    assert(verify(&hw, 17, addr, bss, policy, 1) == -EINVAL);
    assert(start == reads);
    return 0;
}
'''


class DualRadioReadback(unittest.TestCase):
    def test_exact_registers(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            src = work / 'readback.c'
            src.write_text(HARDWARE + sources(work) + '\n' + CASES)
            exe = work / 'readback'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', src, '-o', exe],
                           check=True)
            subprocess.run([exe], check=True, cwd=work)


if __name__ == '__main__':
    unittest.main()
