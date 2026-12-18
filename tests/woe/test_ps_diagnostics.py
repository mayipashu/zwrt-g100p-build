# SPDX-License-Identifier: GPL-2.0-only
"""Compare the actual old and new mac80211 STA aqm callbacks on short reads."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


PATCH_DIR = Path(__file__).resolve().parents[2] / "package/kernel/mac80211/patches/subsys"
PATCH, = PATCH_DIR.glob("382-*.patch")
STA, PHY = PATCH.read_text().split("+++ b/net/mac80211/debugfs.c\n")


def image(hunk, sign):
    return "\n".join(line[1:] for line in hunk.splitlines()
                     if line.startswith((" ", sign)))


def callbacks():
    old = image(STA, "-").split("STA_OPS(aqm);")[0]
    old = old[old.index("#define AQM_TXQ_ENTRY_LEN"):]
    new = image(STA, "+").split("static ssize_t sta_airtime_read")[0]
    new = new[new.index("#define AQM_TXQ_ENTRY_LEN"):]
    return old.replace("sta_aqm_read(", "legacy_read(") + "\n#undef AQM_TXQ_ENTRY_LEN\n" + new


STUBS = r"""
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#define loff_t int64_t
typedef uint8_t u8;
typedef uint32_t u32;
#define __user
#define GFP_KERNEL 0
#define IEEE80211_NUM_TIDS 16
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define test_bit(bit, addr) ((*(addr)) & (1UL << (bit)))
#define READ_ONCE(value) (assert(held), (value))
enum { IEEE80211_TXQ_STOP, IEEE80211_TXQ_AMPDU, IEEE80211_TXQ_NO_AMSDU,
       IEEE80211_TXQ_DIRTY };
struct inode { void *i_private; };
struct file { void *private_data; };
struct file_operations {
    int (*open)(struct inode *, struct file *);
    ssize_t (*read)(struct file *, char *, size_t, loff_t *);
    int (*release)(struct inode *, struct file *);
    int llseek;
};
enum { generic_file_llseek = 1 };
struct ieee80211_txq { u8 tid, ac; };
struct txq_info {
    struct { u32 backlog_bytes, backlog_packets, flows, overlimit, collisions,
                 tx_bytes, tx_packets; } tin;
    struct { u32 drop_count, ecn_mark; } cstats;
    unsigned long flags;
    struct ieee80211_txq txq;
};
struct ieee80211_local { struct { int lock; } fq; };
struct sta_info {
    struct ieee80211_local *local;
    struct { struct ieee80211_txq *txq[IEEE80211_NUM_TIDS + 1]; } sta;
};
static unsigned locks, held, formats, locked_formats, allocs, frees, fail;
#define spin_lock_bh(lockptr) do { assert(!held && !*(lockptr)); held=1; locks++; } while (0)
#define spin_unlock_bh(lockptr) do { assert(held && !*(lockptr)); held=0; } while (0)
#define to_txq_info(q) (assert(held), (struct txq_info *)((char *)(q) - offsetof(struct txq_info, txq)))
static void *kzalloc(size_t size, int flags)
{
    assert(!held && !flags && size <= 4096);
    if (fail) return NULL;
    allocs++;
    return calloc(1, size);
}
static void kfree(void *p)
{
    assert(!held && p);
    frees++;
    free(p);
}
static int __attribute__((format(printf, 3, 4)))
scnprintf(char *buf, size_t size, const char *format, ...)
{
    va_list args;
    formats++;
    locked_formats += held;
    va_start(args, format);
    int n = vsnprintf(buf, size, format, args);
    va_end(args);
    assert(n >= 0 && (size_t)n < size);
    return n;
}
static ssize_t simple_read_from_buffer(char *dst, size_t n, loff_t *pos,
                                       const void *src, size_t len)
{
    assert(!held);
    if (*pos < 0) return -EINVAL;
    if ((size_t)*pos >= len || !n) return 0;
    if (n > len - *pos) n = len - *pos;
    memcpy(dst, (const char *)src + *pos, n);
    *pos += n;
    return n;
}
"""

CHECK = r"""
int main(void)
{
    struct ieee80211_local local = {0};
    struct sta_info sta = {.local=&local};
    struct txq_info q[17] = {0};
    struct inode inode = {.i_private=&sta};
    struct file legacy = {.private_data=&sta}, first = {0}, second = {0};
    const struct file_operations *ops = &sta_aqm_ops;
    char expected[4096] = {0}, bytes[4096] = {0};
    loff_t off = 0;
    for (unsigned i = 0; i < 17; i++) {
        q[i].txq = (struct ieee80211_txq){i, i % 4};
        q[i].tin = (__typeof__(q[i].tin)){11+i, 22, 33, 66, 77, 88, 99};
        q[i].cstats.drop_count = 44;
        q[i].cstats.ecn_mark = 55;
        q[i].flags = i;
        sta.sta.txq[i] = &q[i].txq;
    }
    while (legacy_read(&legacy, expected + off, 1, &off) == 1) {}
    size_t len = strlen(expected);
    assert(len > 500 && locks == len + 1 && allocs == locks && frees == locks);
    assert(locked_formats == locks * 18);
    locks = allocs = frees = formats = locked_formats = 0;
    fail = 1;
    assert(ops->open(&inode, &first) == -ENOMEM);
    assert(!first.private_data && !locks && !allocs);
    fail = 0;
    assert(ops->llseek == generic_file_llseek);
    assert(!ops->open(&inode, &first) && locks == 1 && formats == 18);
    off = 0;
    assert(!ops->read(&first, bytes, 0, &off) && !off);
    while ((size_t)off < len) {
        assert(ops->read(&first, bytes + off, 1, &off) == 1);
        q[0].tin.backlog_bytes++;
        q[0].flags ^= 1;
    }
    assert(!ops->read(&first, bytes, 1, &off));
    assert(!strcmp(expected, bytes));
    assert(locks == 1 && allocs == 1 && formats == 18 && !locked_formats);

    /* A second descriptor sees the new state. Rewinding the first does not. */
    sta.sta.txq[1] = NULL;
    assert(!ops->open(&inode, &second));
    assert(locks == 2 && allocs == 2 && formats == 18 + 17);
    off = 0;
    ssize_t got = ops->read(&second, bytes, sizeof(bytes), &off);
    assert(got > 0 && (size_t)got < len);
    bytes[got] = 0;
    assert(!strstr(bytes, "\n1 1 ") && !strstr(bytes, "\n0 0 11 "));
    assert(!ops->release(&inode, &second));
    off = 0;
    assert(ops->read(&first, bytes, sizeof(bytes), &off) == (ssize_t)len);
    assert(!memcmp(expected, bytes, len) && locks == 2 && formats == 35);
    assert(!ops->release(&inode, &first));

    /* All TIDs, full-width counters, every flag. No truncation at the end. */
    for (unsigned i = 0; i < 17; i++) {
        memset(&q[i], 0xff, sizeof(q[i]));
        q[i].txq = (struct ieee80211_txq){i, i % 4};
        sta.sta.txq[i] = &q[i].txq;
    }
    assert(!ops->open(&inode, &first));
    off = 0;
    got = ops->read(&first, bytes, sizeof(bytes), &off);
    assert(got > 0 && (size_t)got < sizeof(bytes) && bytes[got-1] == '\n');
    bytes[got] = 0;
    assert(strstr(bytes, "\n16 0 4294967295 4294967295 "));
    assert(strstr(strstr(bytes, "\n16 0 "), "(STOP AMPDU NO-AMSDU DIRTY)\n"));
    /* debugfs can invoke release after removing the station. */
    inode.i_private = NULL;
    memset(&sta, 0, sizeof(sta));
    assert(!ops->release(&inode, &first));
    assert(allocs == frees && locks == 3 && !held && !locked_formats);
    return 0;
}
"""


class Diagnostics(unittest.TestCase):
    def test_snapshot_and_short_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "aqm"
            subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Werror",
                            "-Wno-sign-compare", "-x", "c", "-", "-o", exe],
                           input="\n".join((STUBS, callbacks(), CHECK)),
                           text=True, check=True)
            subprocess.run([exe], timeout=5, check=True)

    def test_phy_counter_order(self):
        self.assertEqual(re.findall(r"fq->(\w+),", image(PHY, "+")),
                         ["flows_cnt", "backlog", "overlimit", "overmemory",
                          "collisions", "memory_usage", "memory_limit"])


if __name__ == "__main__":
    unittest.main()
