# SPDX-License-Identifier: GPL-2.0-only
"""Compile the real v4 layout, ZRAM parser and json-c sidecar consumers offline."""
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
C = ROOT / 'package/zte/zte-pon-tools'
R = ROOT / 'package/zte/zte-rs/crates'


class HomeStatistics(unittest.TestCase):
    def test_layout_every_offset(self):
        header = (C / 'src/zte_pon_shm.h').read_text()
        rust = (R / 'zte-sys/src/uapi_shm.rs').read_text()
        c = re.findall(r'SHM_OFFSET\((\w+), (\w+), (\d+)\);', header)
        rs = re.findall(r'offset_of!\((\w+), (\w+)\) == (\d+)', rust)
        self.assertEqual(len(c), 225)
        self.assertEqual(c, rs)
        self.assertIn(('zte_pon_shm', 'last_viewer_ms', '24'), c)
        self.assertIn(('zte_pon_shm', 'l2br_slots', '2728'), c)
        self.assertIn('size_of::<zte_pon_shm>() == 3224', rust)
        subprocess.run(['clang', '-std=c11', '-Wall', '-Werror', '-I', C / 'src', '-fsyntax-only',
                        '-x', 'c', '-'], input='#include "zte_pon_shm.h"\n', text=True, check=True)

    def test_zram(self):
        source = r"""
#include "zram_stats.h"
#include <assert.h>
int main(void) {
    struct zram_stats z;
    assert(zram_parse("1048576 200000 245760 0 888888 2 3 4 5", &z));
    assert(z.original == 1048576 && z.compressed == 200000 && z.physical == 245760 && z.peak == 888888);
    assert(zram_parse("0 0 0 0 0", &z) && !z.physical);
    assert(!zram_parse("0 0 -1 0 1", &z));
    assert(!zram_parse("0 0 27bad 0 1", &z));
    assert(!zram_parse("0 0 17", &z));
    assert(!zram_parse("0 0 18446744073709551616 0 7", &z));
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'zram'
            subprocess.run(['cc', '-std=c11', '-I', C / 'rpcd', '-x', 'c', '-', '-o', exe],
                           input=source, text=True, check=True)
            subprocess.run([exe], check=True)

    def test_json_snapshot_boundaries(self):
        if not shutil.which('pkg-config') or subprocess.run(['pkg-config', '--exists', 'json-c']).returncode:
            self.skipTest('json-c development headers required for host cache test')
        flags = shlex.split(subprocess.check_output(['pkg-config', '--cflags', '--libs', 'json-c'], text=True))
        common = (C / 'rpcd/home_common.inc').read_text()
        cache = (C / 'rpcd/home_cache.inc').read_text()
        # Use the actual json-c parser, size/lease and count validation. Only the
        # libubox sink and the file name change; no ubus server or live state.
        source = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <json-c/json.h>
static char g_home_scratch[16384 + 2];
#define blobmsg_add_u32(b,k,v) printf("%s=%u ", k, (unsigned)(v))
#define blobmsg_add_double(b,k,v) printf("%s=%.2f ", k, (double)(v))
#define rpc_add_null(b,k) printf("%s=null ", k)
""" + common[common.index('static ssize_t rpc_read_file_raw'):common.index('static bool rpc_read_line')]
        source += cache[cache.index('static struct json_object *rpc_local_json'):
                        cache.index('static void rpc_emit_apps')].replace('/var/run/zte-home-stats.json', 'sample')
        source += cache[cache.index('static bool rpc_count'):cache.index('static void rpc_copy_value')]
        source += cache[cache.index('static bool rpc_read_stats_rtt'):]
        source += """
int main(void) {
    struct json_object *stats = rpc_load_stats(20000);
    double rtt = 0.0;
    rpc_emit_conntrack(stats);
    if (rpc_read_stats_rtt(stats, &rtt))
        printf("stats_rtt=%.1f ", rtt);
    else
        printf("stats_rtt=null ");
    if (stats) json_object_put(stats);
    return 0;
}
"""
        body = ('{"schema":1,"sample_mono_ms":5000,"conntrack":'
                '{"total":32768,"hw":8192,"sw":8192,"normal":16384,"complete":true},"rtt_ms":6.44}')
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'cache'
            subprocess.run(['cc', '-std=gnu11', '-x', 'c', '-', '-o', exe, *flags],
                           input=source, text=True, check=True)
            def read(raw):
                (Path(tmp) / 'sample').write_text(raw)
                return dict(kv.split('=') for kv in subprocess.check_output([exe], cwd=tmp, text=True).split())
            self.assertEqual(read(body.ljust(16384))['hw_flow_pct'], '25.00')
            self.assertEqual(read(body)['conntrack_sw'], '8192')
            self.assertEqual(read(body)['stats_rtt'], '6.4')
            self.assertEqual(read(body.replace('6.44', '7'))['stats_rtt'], '7.0')
            for bad_rtt in ('null', '0', '-1.5', '60000', '"6.4"', 'true'):
                self.assertEqual(read(body.replace('6.44', bad_rtt))['stats_rtt'], 'null')
            for bad in (body.ljust(16385), body + 'x', body + '\0', body[:-2],
                        body.replace('5000', '4999'), body.replace('5000', '20001'),
                        body.replace('true', 'false'), body.replace('8192', '-1'),
                        body.replace('32768', '32769'), body.replace('8192', '"8192"')):
                with self.subTest(length=len(bad)):
                    res = read(bad)
                    self.assertTrue(all(v == 'null' for k, v in res.items() if k != 'stats_rtt'))
            self.assertEqual(read(body.replace('5000', '4999'))['stats_rtt'], 'null')
            empty = body.replace('32768', '0').replace('8192', '0').replace('16384', '0')
            self.assertEqual(read(empty)['hw_flow_pct'], 'null')
            self.assertEqual(read(empty)['conntrack_total'], '0')

    def test_wan_rate_sliding_window(self):
        common = (C / 'rpcd/home_common.inc').read_text()
        net = (C / 'rpcd/home_network.inc').read_text()
        source = (
            "#include <assert.h>\n"
            "#include <stdbool.h>\n"
            "#include <stdint.h>\n"
            "#include <stdio.h>\n"
            "#include <string.h>\n"
            + common[common.index('#define RPC_WAN_RATE_HIST_CAP'):common.index('static bool rpc_contains_ci')]
            + net[net.index('static uint64_t rpc_bytes_to_bps'):net.index('static void rpc_read_wan')]
            + r"""
static uint64_t staircase_bytes(uint64_t bps, uint64_t t_ms, uint64_t step_ms)
{
    uint64_t snapped = step_ms ? ((t_ms / step_ms) * step_ms) : t_ms;
    return (uint64_t)(((__uint128_t)bps * (__uint128_t)snapped) / 8000U);
}

int main(void)
{
    const uint64_t true_rx = 371000000ULL;
    const uint64_t true_tx = 35000000ULL;
    const uint64_t steps[3] = { 3000ULL, 1000ULL, 0ULL };
    const int64_t jitter[8] = { -180, 190, -150, 170, -120, 140, -190, 160 };
    (void)g_wan_prev;

    /* 1. Steady 371 Mbps under 3s staircase, 1s (post-774) staircase, and continuous counter */
    for (int s = 0; s < 3; s++) {
        struct rpc_wan_rate_state st;
        uint64_t t = 10000ULL;
        memset(&st, 0, sizeof(st));
        for (int i = 0; i < 30; i++) {
            uint64_t rx = staircase_bytes(true_rx, t, steps[s]);
            uint64_t tx = staircase_bytes(true_tx, t, steps[s]);
            uint64_t rx_bps = 0, tx_bps = 0;
            rpc_wan_rate_sample(&st, "pppoe-wan", rx, tx, t, 0, 0, &rx_bps, &tx_bps);
            if (i >= 5) {
                assert(rx_bps >= 365000000ULL && rx_bps <= 377000000ULL);
                assert(tx_bps >= 33500000ULL && tx_bps <= 36500000ULL);
            }
            t += 2000ULL;
        }
    }

    /* 2. Jitter + multi-tab rapid burst (<1000ms) under 3s and 1s staircases */
    for (int s = 0; s < 2; s++) {
        struct rpc_wan_rate_state st;
        uint64_t t = 20000ULL;
        memset(&st, 0, sizeof(st));
        for (int i = 0; i < 30; i++) {
            uint64_t rx = staircase_bytes(true_rx, t, steps[s]);
            uint64_t rx_bps = 0, tx_bps = 0;
            uint64_t burst_rx = 0, burst_tx = 0;
            rpc_wan_rate_sample(&st, "pppoe-wan", rx, 0, t, 0, 0, &rx_bps, &tx_bps);
            rpc_wan_rate_sample(&st, "pppoe-wan", rx, 0, t + 300ULL, 0, 0, &burst_rx, &burst_tx);
            assert(burst_rx == rx_bps);
            if (i >= 6) {
                assert(rx_bps >= 315000000ULL && rx_bps <= 425000000ULL);
            }
            t = (uint64_t)((int64_t)t + 2000 + jitter[i % 8]);
        }
    }

    /* 3. Interface switch, counter reset, stale >30s gap, and 6s zero decay */
    {
        struct rpc_wan_rate_state st;
        uint64_t t = 50000ULL, rx = 0, rx_bps = 0, tx_bps = 0;
        memset(&st, 0, sizeof(st));
        for (int i = 0; i < 8; i++) {
            rx = staircase_bytes(true_rx, t, 1000ULL);
            rpc_wan_rate_sample(&st, "pon", rx, 0, t, 0, 0, &rx_bps, &tx_bps);
            t += 2000ULL;
        }
        assert(rx_bps >= 360000000ULL && rx_bps <= 382000000ULL);

        /* Switch interface to pppoe-wan -> cleanly seeds without huge delta */
        rpc_wan_rate_sample(&st, "pppoe-wan", 1000ULL, 0, t, 123456ULL, 0, &rx_bps, &tx_bps);
        assert(rx_bps == 123456ULL);

        /* Build up traffic then stop -> decays to 0 after full 6s idle window */
        for (int i = 1; i <= 5; i++) {
            t += 2000ULL;
            rx = 1000ULL + (uint64_t)i * 92750000ULL;
            rpc_wan_rate_sample(&st, "pppoe-wan", rx, 0, t, 0, 0, &rx_bps, &tx_bps);
        }
        assert(rx_bps > 300000000ULL);
        for (int i = 0; i < 4; i++) {
            t += 2000ULL;
            rpc_wan_rate_sample(&st, "pppoe-wan", rx, 0, t, 0, 0, &rx_bps, &tx_bps);
        }
        assert(rx_bps == 0ULL);

        /* Counter rollback (PPPoE redial) -> resets to 0 */
        t += 2000ULL;
        rpc_wan_rate_sample(&st, "pppoe-wan", 500ULL, 0, t, 0, 0, &rx_bps, &tx_bps);
        assert(rx_bps == 0ULL);

        /* Stale >30s gap -> resets to 0 */
        t += 35000ULL;
        rpc_wan_rate_sample(&st, "pppoe-wan", 999999999ULL, 0, t, 0, 0, &rx_bps, &tx_bps);
        assert(rx_bps == 0ULL);
    }
    return 0;
}
"""
        )
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'wan_rate'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-x', 'c', '-', '-o', exe],
                           input=source, text=True, check=True)
            subprocess.run([exe], check=True)

    def test_kernel_stat_group_1hz_patch(self):
        p320 = (ROOT / 'target/linux/zte/patches-7.3/320-net-zx279133-npu-interfaces.patch').read_text()
        # ZFP V4.0 folds 1Hz stat-group sampling (HZ / 2 epoch + group_sample_ms=1000) into 320.
        self.assertIn('u64 epoch = div_u64(get_jiffies_64(), max_t(u32, 1U, HZ / 2));', p320)
        self.assertIn('group_sample_ms=1000', p320)

    def test_kernel_sw_direct_encap_acct_patch(self):
        p300 = (ROOT / 'target/linux/zte/patches-7.3/300-netfilter-flowtable-lifecycle.patch').read_text()
        # ZFP V4.0 folds sw direct-xmit encap accounting directly into 300.
        self.assertIn('--- a/net/netfilter/nf_flow_table_core.c', p300)
        self.assertIn('--- a/net/netfilter/nf_flow_table_ip.c', p300)
        self.assertEqual(p300.count('+\tnf_flow_encap_sw_acct(flow, dir, skb);'), 2)

        # Extract the exact patched nf_flow_encap_sw_acct() and
        # nf_flow_encap_dev/tx_acct/rx_acct from 300, compile with -Werror,
        # and verify symmetric PPPoE/bridge/tunnel accounting with zero double-count.
        ip_section = p300[p300.index('--- a/net/netfilter/nf_flow_table_ip.c'):]
        sw_fn_lines = []
        in_fn = False
        for line in ip_section.splitlines():
            if line == '+static void nf_flow_encap_sw_acct(const struct flow_offload *flow,':
                in_fn = True
            if in_fn:
                if line.startswith('+'):
                    sw_fn_lines.append(line[1:])
                if line == '+}':
                    break
        self.assertTrue(sw_fn_lines, 'nf_flow_encap_sw_acct not found in 300 patch')
        sw_fn = '\n'.join(sw_fn_lines) + '\n'

        core_fn_lines = []
        in_core = False
        for line in p300.splitlines():
            if line == '+static struct net_device *':
                in_core = True
            if in_core:
                if line.startswith('+'):
                    core_fn_lines.append(line[1:])
                if line == ' static void flow_offload_del(struct nf_flowtable *flow_table,':
                    break
        core_fn = '\n'.join(core_fn_lines) + '\n'
        self.assertIn('!tuple->out.encap_ifidx', core_fn)

        common = (C / 'rpcd/home_common.inc').read_text()
        net_inc = (C / 'rpcd/home_network.inc').read_text()
        rate_code = (
            common[common.index('#define RPC_WAN_RATE_HIST_CAP'):common.index('static bool rpc_contains_ci')]
            + net_inc[net_inc.index('static uint64_t rpc_bytes_to_bps'):net_inc.index('static void rpc_read_wan')]
        )

        harness = (
            "#include <assert.h>\n"
            "#include <stdbool.h>\n"
            "#include <stdint.h>\n"
            "#include <stdio.h>\n"
            "#include <string.h>\n"
            "typedef uint32_t u32;\n"
            "typedef uint64_t u64;\n"
            "enum flow_offload_tuple_dir { FLOW_OFFLOAD_DIR_ORIGINAL = 0, FLOW_OFFLOAD_DIR_REPLY = 1 };\n"
            "enum flow_offload_xmit_type { FLOW_OFFLOAD_XMIT_NEIGH = 0, FLOW_OFFLOAD_XMIT_XFRM, FLOW_OFFLOAD_XMIT_DIRECT };\n"
            "enum netdev_pcpu_stat_type { NETDEV_PCPU_STAT_NONE = 0, NETDEV_PCPU_STAT_TSTATS = 1 };\n"
            "struct u64_stats_sync { int dummy; };\n"
            "struct pcpu_sw_netstats { u64 rx_packets, rx_bytes, tx_packets, tx_bytes; struct u64_stats_sync syncp; };\n"
            "struct net_device { int ifindex; enum netdev_pcpu_stat_type pcpu_stat_type; struct pcpu_sw_netstats *tstats; };\n"
            "struct net { struct net_device *devs[32]; };\n"
            "struct nf_conn { struct net *net; };\n"
            "struct flow_offload_tuple {\n"
            "    int iifidx;\n"
            "    enum flow_offload_xmit_type xmit_type;\n"
            "    struct { u32 ifidx; u32 encap_ifidx; } out;\n"
            "};\n"
            "struct flow_offload_tuple_rhash { struct flow_offload_tuple tuple; };\n"
            "struct flow_offload { struct nf_conn *ct; struct flow_offload_tuple_rhash tuplehash[2]; };\n"
            "struct skb_shared_info { u32 gso_segs; };\n"
            "struct sk_buff { u32 len; struct skb_shared_info shinfo; };\n"
            "static inline struct skb_shared_info *skb_shinfo(const struct sk_buff *s) { return (struct skb_shared_info *)&s->shinfo; }\n"
            "static inline struct net *nf_ct_net(const struct nf_conn *ct) { return ct->net; }\n"
            "static inline struct net_device *dev_get_by_index_rcu(struct net *n, u32 idx) { return (idx > 0 && idx < 32) ? n->devs[idx] : NULL; }\n"
            "#define rcu_read_lock() do {} while (0)\n"
            "#define rcu_read_unlock() do {} while (0)\n"
            "#define local_bh_disable() do {} while (0)\n"
            "#define local_bh_enable() do {} while (0)\n"
            "#define this_cpu_ptr(p) (p)\n"
            "#define u64_stats_update_begin(s) ((void)(s))\n"
            "#define u64_stats_update_end(s) ((void)(s))\n"
            "#define u64_stats_add(p, v) (*(p) += (v))\n"
            + core_fn
            + sw_fn
            + rate_code
            + r"""
int main(void)
{
    struct pcpu_sw_netstats st_pon = {0}, st_vlan = {0}, st_ppp = {0}, st_wifi = {0}, st_br = {0}, st_tun = {0};
    struct net_device d_pon  = { .ifindex = 3, .pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS, .tstats = &st_pon };
    struct net_device d_vlan = { .ifindex = 4, .pcpu_stat_type = NETDEV_PCPU_STAT_NONE,   .tstats = &st_vlan };
    struct net_device d_ppp  = { .ifindex = 5, .pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS, .tstats = &st_ppp };
    struct net_device d_wifi = { .ifindex = 6, .pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS, .tstats = &st_wifi };
    struct net_device d_br   = { .ifindex = 7, .pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS, .tstats = &st_br };
    struct net_device d_tun  = { .ifindex = 8, .pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS, .tstats = &st_tun };
    struct net net = {0};
    struct nf_conn ct = { .net = &net };
    (void)g_wan_prev;
    net.devs[3] = &d_pon;
    net.devs[4] = &d_vlan;
    net.devs[5] = &d_ppp;
    net.devs[6] = &d_wifi;
    net.devs[7] = &d_br;
    net.devs[8] = &d_tun;

    /* 1. PPPoE over VLAN/PON + Wi-Fi bridge port (asymmetric WOE SW uplink + SW downlink) */
    struct flow_offload flow = { .ct = &ct };
    flow.tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple = (struct flow_offload_tuple){
        .iifidx = 6, .xmit_type = FLOW_OFFLOAD_XMIT_DIRECT, .out = { .ifidx = 3, .encap_ifidx = 5 },
    };
    flow.tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple = (struct flow_offload_tuple){
        .iifidx = 3, .xmit_type = FLOW_OFFLOAD_XMIT_DIRECT, .out = { .ifidx = 6, .encap_ifidx = 7 },
    };

    /* Uplink: single packet (1420 B) + GSO 4-seg packet (5760 B) */
    struct sk_buff up1 = { .len = 1420, .shinfo = { .gso_segs = 0 } };
    struct sk_buff up4 = { .len = 5760, .shinfo = { .gso_segs = 4 } };
    nf_flow_encap_sw_acct(&flow, FLOW_OFFLOAD_DIR_ORIGINAL, &up1);
    nf_flow_encap_sw_acct(&flow, FLOW_OFFLOAD_DIR_ORIGINAL, &up4);

    assert(st_ppp.tx_packets == 5 && st_ppp.tx_bytes == 7180);
    assert(st_ppp.rx_packets == 0 && st_ppp.rx_bytes == 0);
    assert(st_br.rx_packets == 5 && st_br.rx_bytes == 7180);
    assert(st_br.tx_packets == 0 && st_br.tx_bytes == 0);
    /* Lower devices pon & phy0-ap0 MUST NOT be double-counted */
    assert(st_pon.tx_packets == 0 && st_pon.tx_bytes == 0);
    assert(st_pon.rx_packets == 0 && st_pon.rx_bytes == 0);
    assert(st_wifi.rx_packets == 0 && st_wifi.rx_bytes == 0);

    /* Downlink: symmetric RX on pppoe-wan and TX on br-lan */
    struct sk_buff dn1 = { .len = 1480, .shinfo = { .gso_segs = 0 } };
    nf_flow_encap_sw_acct(&flow, FLOW_OFFLOAD_DIR_REPLY, &dn1);
    assert(st_ppp.rx_packets == 1 && st_ppp.rx_bytes == 1480);
    assert(st_br.tx_packets == 1 && st_br.tx_bytes == 1480);
    assert(st_pon.rx_packets == 0 && st_pon.rx_bytes == 0);
    assert(st_wifi.tx_packets == 0 && st_wifi.tx_bytes == 0);

    /* 2. Direct physical WAN (out.encap_ifidx == out.ifidx == pon): zero double-count */
    struct flow_offload direct = { .ct = &ct };
    direct.tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple = (struct flow_offload_tuple){
        .iifidx = 6, .xmit_type = FLOW_OFFLOAD_XMIT_DIRECT, .out = { .ifidx = 3, .encap_ifidx = 3 },
    };
    direct.tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple = (struct flow_offload_tuple){
        .iifidx = 3, .xmit_type = FLOW_OFFLOAD_XMIT_DIRECT, .out = { .ifidx = 6, .encap_ifidx = 6 },
    };
    nf_flow_encap_sw_acct(&direct, FLOW_OFFLOAD_DIR_ORIGINAL, &up1);
    nf_flow_encap_sw_acct(&direct, FLOW_OFFLOAD_DIR_REPLY, &dn1);
    assert(st_pon.tx_bytes == 0 && st_pon.rx_bytes == 0);
    assert(st_wifi.tx_bytes == 0 && st_wifi.rx_bytes == 0);

    /* 3. L3 tunnel (out.encap_ifidx = tun): accounted exactly once */
    struct flow_offload tun_flow = { .ct = &ct };
    tun_flow.tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple = (struct flow_offload_tuple){
        .iifidx = 6, .xmit_type = FLOW_OFFLOAD_XMIT_DIRECT, .out = { .ifidx = 3, .encap_ifidx = 8 },
    };
    tun_flow.tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple = (struct flow_offload_tuple){
        .iifidx = 3, .xmit_type = FLOW_OFFLOAD_XMIT_DIRECT, .out = { .ifidx = 6, .encap_ifidx = 7 },
    };
    nf_flow_encap_sw_acct(&tun_flow, FLOW_OFFLOAD_DIR_ORIGINAL, &up1);
    assert(st_tun.tx_packets == 1 && st_tun.tx_bytes == 1420);
    assert(st_pon.tx_bytes == 0);

    /* 4. Non-TSTATS VLAN upper, XMIT_NEIGH/XFRM, encap_ifidx==0, and iifidx==encap_ifidx guard */
    struct flow_offload edge = { .ct = &ct };
    edge.tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple = (struct flow_offload_tuple){
        .iifidx = 5, .xmit_type = FLOW_OFFLOAD_XMIT_DIRECT, .out = { .ifidx = 3, .encap_ifidx = 4 },
    };
    edge.tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple = (struct flow_offload_tuple){
        .iifidx = 3, .xmit_type = FLOW_OFFLOAD_XMIT_DIRECT, .out = { .ifidx = 6, .encap_ifidx = 5 },
    };
    nf_flow_encap_sw_acct(&edge, FLOW_OFFLOAD_DIR_ORIGINAL, &up1);
    assert(st_vlan.tx_bytes == 0 && st_ppp.rx_bytes == 1480);

    edge.tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple = (struct flow_offload_tuple){
        .iifidx = 6, .xmit_type = FLOW_OFFLOAD_XMIT_NEIGH, .out = { .ifidx = 3, .encap_ifidx = 5 },
    };
    edge.tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple = (struct flow_offload_tuple){
        .iifidx = 3, .xmit_type = FLOW_OFFLOAD_XMIT_XFRM, .out = { .ifidx = 6, .encap_ifidx = 0 },
    };
    nf_flow_encap_sw_acct(&edge, FLOW_OFFLOAD_DIR_ORIGINAL, &up1);
    assert(st_ppp.tx_bytes == 7180 && st_ppp.rx_bytes == 1480);

    /* 5. End-to-end Home WAN rate check: 58 Mbps SW uplink + 371 Mbps HW downlink on pppoe-wan */
    struct rpc_wan_rate_state rst;
    memset(&rst, 0, sizeof(rst));
    memset(&st_ppp, 0, sizeof(st_ppp));
    uint64_t t = 10000ULL, rx_bps = 0, tx_bps = 0;
    struct sk_buff up_chunk = { .len = 14500000U, .shinfo = { .gso_segs = 10000 } }; /* 58 Mbps * 2s */
    for (int i = 0; i < 10; i++) {
        nf_flow_encap_sw_acct(&flow, FLOW_OFFLOAD_DIR_ORIGINAL, &up_chunk);
        st_ppp.rx_bytes += 92750000ULL; /* 371 Mbps * 2s from HW stat_group */
        rpc_wan_rate_sample(&rst, "pppoe-wan", st_ppp.rx_bytes, st_ppp.tx_bytes,
                            t, 0, 0, &rx_bps, &tx_bps);
        t += 2000ULL;
    }
    assert(rx_bps >= 365000000ULL && rx_bps <= 377000000ULL);
    assert(tx_bps >= 56500000ULL && tx_bps <= 59500000ULL);
    return 0;
}
"""
        )
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'sw_encap_acct'
            subprocess.run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-x', 'c', '-', '-o', exe],
                           input=harness, text=True, check=True)
            subprocess.run([exe], check=True)

    def test_viewer_only_worker(self):
        path = R / 'zte-pon-core/src/pon_shm'
        engine = (path / 'engine.rs').read_text()
        self.assertNotIn('zx279133-flows-', engine)
        self.assertNotIn('/proc/net/nf_conntrack', engine)
        slow = (path / 'home.rs').read_text()
        self.assertLess(slow.index('if !viewer_alive(viewer, now)'), slow.index('.spawn('))
        self.assertLess(slow.index('if !active()'), slow.index('"/proc/net/nf_conntrack"'))
        self.assertLess(slow.index('is_finished()'), slow.index('.join()'))
        self.assertIn('reader.viewer_ms()', slow)
        self.assertIn('!active() || file.write_all', slow)
        self.assertIn('fs::rename(&tmp, &target)', slow)
        self.assertLess(slow.index('if !active()'), slow.index('probe_home_rtt_us(&active)'))
        self.assertIn('autorate_state_fresh_at', slow)
        self.assertNotRegex(slow, r'Command::|\.output\(')
        app = (R / 'zte-sqm-ctl/src/home_snapshot.rs').read_text()
        self.assertIn('if !active() || io.ctl_call', app)
        self.assertIn('LOCK_SH | LOCK_NB', app)
        self.assertNotRegex(app, r'Command::|\\.spawn\(|\\.output\(')
