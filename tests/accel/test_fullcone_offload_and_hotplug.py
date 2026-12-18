# SPDX-License-Identifier: GPL-2.0-only
"""Verify v1.4.4 BCM-NAT fullcone flowtable offload, MLO hotplug, and autorate 10G clamp."""
from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
ZTE = ROOT / "target/linux/zte"
PATCH_984 = ZTE / "patches-7.3/984-netfilter-flowtable-allow-bcm-fullcone-offload.patch"
PATCH_982 = ZTE / "patches-7.3/982-add-bcm-fullconenat-support.patch"
PATCH_360 = ZTE / "patches-7.3/360-net-zx279133-npu-qos.patch"
HOTPLUG = ZTE / "zx279133/base-files/etc/hotplug.d/net/99-zte-wifi-fw4"
AUTORATE = ROOT / "package/zte/sqm-npu-policy/src/sqm-npu-autorate.c"
ZTE_MK = ZTE / "Makefile"
ZTE_CORE_MK = ROOT / "package/zte/zte-core/Makefile"


def extract_added_function(patch_text: str, sig_prefix: str) -> str:
    reconstructed = "\n".join(
        line[1:]
        for line in patch_text.splitlines()
        if (line.startswith("+") and not line.startswith("+++"))
        or line.startswith(" ")
    )
    start = reconstructed.index(sig_prefix)
    depth = 0
    started = False
    for idx in range(start, len(reconstructed)):
        ch = reconstructed[idx]
        if ch == "{":
            depth += 1
            started = True
        elif ch == "}":
            depth -= 1
            if started and depth == 0:
                return reconstructed[start : idx + 1]
    raise AssertionError(f"Unclosed function for {sig_prefix}")


class FullconeOffloadAndHotplugTests(unittest.TestCase):
    def test_release_bumps_and_patch_scope(self):
        m_krel = re.search(r"^LINUX_RELEASE:=(\d+)$", ZTE_MK.read_text(), re.M)
        self.assertIsNotNone(m_krel)
        self.assertGreaterEqual(int(m_krel.group(1)), 11)
        zte_core_mk = ZTE_CORE_MK.read_text()
        m_rel = re.search(r"^PKG_RELEASE:=(\d+)$", zte_core_mk, re.M)
        self.assertIsNotNone(m_rel)
        self.assertGreaterEqual(int(m_rel.group(1)), 15)
        patch_text = PATCH_984.read_text()
        self.assertIn("--- a/net/netfilter/nft_flow_offload.c", patch_text)
        self.assertIn("+++ b/net/netfilter/nft_flow_offload.c", patch_text)
        self.assertIn("--- a/net/netfilter/nf_flow_table_core.c", patch_text)
        self.assertIn("+++ b/net/netfilter/nf_flow_table_core.c", patch_text)
        # Ensure BCM-NAT helper name stays aligned with 982
        self.assertIn('"BCM-NAT"', PATCH_982.read_text())
        self.assertIn('strcmp(helper->name, "BCM-NAT") != 0', patch_text)
        self.assertIn('strcmp(exp_helper->name, "BCM-NAT") == 0', patch_text)
        self.assertIn("!nft_flow_offload_helper_allowed(ct)", patch_text)
        self.assertIn("nf_flow_table_extend_bcm_nat_expect(flow->ct);", patch_text)

    def test_bcm_nat_helper_gate_and_expect_extend_c_behavior(self):
        patch_text = PATCH_984.read_text()
        helper_fn = extract_added_function(
            patch_text, "static bool nft_flow_offload_helper_allowed("
        )
        extend_fn = extract_added_function(
            patch_text, "static void nf_flow_table_extend_bcm_nat_expect("
        )

        harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;

#define NFPROTO_IPV4 2
#define NFPROTO_IPV6 10
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IP_CT_DIR_ORIGINAL 0
#define IP_CT_DIR_REPLY 1
#define NF_CT_EXT_HELPER 1
#define NF_CT_EXPECT_CLASS_DEFAULT 0
#define NF_CT_EXPECT_PERMANENT 1U
#define IPS_CONFIRMED_BIT 3
#define IPS_OFFLOAD_BIT 14
#define HZ 100U
#define CONFIG_NF_NAT 1
#define IS_ENABLED(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define rcu_read_lock() do {} while (0)
#define rcu_read_unlock() do {} while (0)
#define rcu_dereference(p) (p)

struct hlist_node { struct hlist_node *next; };
struct hlist_head { struct hlist_node *first; };
#define hlist_for_each_entry_rcu(pos, head, member) \
    for ((pos) = (head)->first ? (struct nf_conntrack_expect *)((char *)(head)->first - offsetof(struct nf_conntrack_expect, member)) : NULL; \
         (pos) != NULL; \
         (pos) = (pos)->member.next ? (struct nf_conntrack_expect *)((char *)(pos)->member.next - offsetof(struct nf_conntrack_expect, member)) : NULL)

union nf_inet_addr { u32 ip; u32 all[4]; };
union nf_conntrack_man_proto { struct { u16 port; } udp; u16 all; };

struct nf_conntrack_tuple {
    struct { union nf_inet_addr u3; union nf_conntrack_man_proto u; u8 l3num; } src;
    struct { union nf_inet_addr u3; union nf_conntrack_man_proto u; u8 protonum; } dst;
};

struct nf_conntrack_tuple_mask {
    struct { union nf_inet_addr u3; union nf_conntrack_man_proto u; } src;
};

struct nf_conntrack_tuple_hash { struct nf_conntrack_tuple tuple; };

struct nf_conntrack_expect_policy { u32 max_expected; u32 timeout; };

struct nf_conntrack_helper {
    const char *name;
    const struct nf_conntrack_expect_policy *expect_policy;
};

struct nf_conntrack_expect {
    struct hlist_node lnode;
    struct nf_conntrack_tuple tuple;
    struct nf_conntrack_tuple_mask mask;
    u32 timeout;
    u32 flags;
    u8 class;
    const struct nf_conntrack_helper *helper;
    union nf_inet_addr saved_addr;
    union nf_conntrack_man_proto saved_proto;
};

struct nf_conn_help {
    const struct nf_conntrack_helper *helper;
    struct hlist_head expectations;
    u8 expecting[4];
};

struct net { int id; };
struct nf_conntrack_zone { u16 id; };

struct nf_conn {
    struct nf_conntrack_tuple_hash tuplehash[2];
    unsigned long status;
    bool has_helper_ext;
    struct nf_conn_help *help;
    struct net *net;
    struct nf_conntrack_zone zone;
};

static u32 nfct_time_stamp = 100000U;
static struct nf_conntrack_expect *g_hash_exp = NULL;

static inline bool nf_ct_ext_exist(const struct nf_conn *ct, int id) {
    return id == NF_CT_EXT_HELPER && ct->has_helper_ext;
}
static inline struct nf_conn_help *nfct_help(const struct nf_conn *ct) {
    return ct->help;
}
static inline bool test_bit(int bit, const unsigned long *addr) {
    return ((*addr) >> bit) & 1UL;
}
static inline bool nf_ct_is_confirmed(const struct nf_conn *ct) {
    return test_bit(IPS_CONFIRMED_BIT, &ct->status);
}
static inline struct net *nf_ct_net(const struct nf_conn *ct) { return ct->net; }
static inline const struct nf_conntrack_zone *nf_ct_zone(const struct nf_conn *ct) {
    return &ct->zone;
}
static inline bool nf_inet_addr_cmp(const union nf_inet_addr *a, const union nf_inet_addr *b) {
    return a->ip == b->ip;
}
static struct nf_conntrack_expect *__nf_ct_expect_find(
    struct net *net, const struct nf_conntrack_zone *zone,
    const struct nf_conntrack_tuple *tuple)
{
    (void)net; (void)zone;
    if (!g_hash_exp)
        return NULL;
    if (g_hash_exp->tuple.src.l3num == tuple->src.l3num &&
        g_hash_exp->tuple.dst.protonum == tuple->dst.protonum &&
        g_hash_exp->tuple.dst.u3.ip == tuple->dst.u3.ip &&
        g_hash_exp->tuple.dst.u.udp.port == tuple->dst.u.udp.port &&
        (s32)(g_hash_exp->timeout - nfct_time_stamp) > 0)
        return g_hash_exp;
    return NULL;
}
""" + helper_fn + "\n" + extend_fn + r"""
static struct nf_conn make_ct(u8 l3, u8 proto, u32 lan_ip, u16 lan_port,
                              u32 wan_ip, u16 wan_port)
{
    struct nf_conn ct;
    memset(&ct, 0, sizeof(ct));
    ct.tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.l3num = l3;
    ct.tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.protonum = proto;
    ct.tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u3.ip = lan_ip;
    ct.tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u.udp.port = lan_port;
    ct.tuplehash[IP_CT_DIR_REPLY].tuple.dst.u3.ip = wan_ip;
    ct.tuplehash[IP_CT_DIR_REPLY].tuple.dst.u.udp.port = wan_port;
    ct.status = (1UL << IPS_CONFIRMED_BIT) | (1UL << IPS_OFFLOAD_BIT);
    return ct;
}

int main(void)
{
    struct nf_conntrack_expect_policy pol = { .max_expected = 1024, .timeout = 240 };
    struct nf_conntrack_helper h_bcm = { .name = "BCM-NAT", .expect_policy = &pol };
    struct nf_conntrack_helper h_ftp = { .name = "ftp", .expect_policy = &pol };
    struct nf_conntrack_helper h_sip = { .name = "sip", .expect_policy = &pol };
    struct nf_conntrack_helper h_tftp = { .name = "tftp", .expect_policy = &pol };
    struct nf_conntrack_helper h_pptp = { .name = "pptp", .expect_policy = &pol };

    /* 1. No helper extension -> allowed */
    struct nf_conn ct = make_ct(NFPROTO_IPV4, IPPROTO_UDP, 0xc0a80a8dU, 5000, 0x01020304U, 5000);
    assert(nft_flow_offload_helper_allowed(&ct));

    /* 2. Real ALG helpers MUST remain rejected */
    struct nf_conntrack_expect exp_live;
    memset(&exp_live, 0, sizeof(exp_live));
    exp_live.class = NF_CT_EXPECT_CLASS_DEFAULT;
    exp_live.flags = NF_CT_EXPECT_PERMANENT;
    exp_live.timeout = nfct_time_stamp + 240U * HZ;
    exp_live.tuple.src.l3num = NFPROTO_IPV4;
    exp_live.tuple.dst.protonum = IPPROTO_UDP;
    exp_live.tuple.dst.u3.ip = 0x01020304U;
    exp_live.tuple.dst.u.udp.port = 5000;
    exp_live.saved_addr.ip = 0xc0a80a8dU;
    exp_live.saved_proto.udp.port = 5000;
    exp_live.helper = &h_bcm;

    struct nf_conn_help help;
    memset(&help, 0, sizeof(help));
    help.expectations.first = &exp_live.lnode;
    help.expecting[NF_CT_EXPECT_CLASS_DEFAULT] = 1;
    ct.has_helper_ext = true;
    ct.help = &help;

    const struct nf_conntrack_helper *algs[] = { &h_ftp, &h_sip, &h_tftp, &h_pptp };
    for (size_t i = 0; i < sizeof(algs)/sizeof(algs[0]); i++) {
        help.helper = algs[i];
        assert(!nft_flow_offload_helper_allowed(&ct));
    }

    /* 3. BCM-NAT on TCP or IPv6 MUST be rejected */
    help.helper = &h_bcm;
    ct.tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.protonum = IPPROTO_TCP;
    assert(!nft_flow_offload_helper_allowed(&ct));
    ct.tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.protonum = IPPROTO_UDP;
    ct.tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.l3num = NFPROTO_IPV6;
    assert(!nft_flow_offload_helper_allowed(&ct));
    ct.tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.l3num = NFPROTO_IPV4;

    /* 4. BCM-NAT IPv4 UDP with live permanent own expectation -> ALLOWED */
    assert(nft_flow_offload_helper_allowed(&ct));

    /* 5. BCM-NAT IPv4 UDP before expectation is installed -> REJECTED */
    help.expecting[NF_CT_EXPECT_CLASS_DEFAULT] = 0;
    help.expectations.first = NULL;
    g_hash_exp = NULL;
    assert(!nft_flow_offload_helper_allowed(&ct));

    /* 6. Sibling flow (expecting[0]==0) with matching live wildcard BCM-NAT exp in hash -> ALLOWED */
    g_hash_exp = &exp_live;
    assert(nft_flow_offload_helper_allowed(&ct));

    /* 7. Sibling mismatch (different LAN port, non-BCM-NAT helper, or non-wildcard mask) -> REJECTED */
    exp_live.saved_proto.udp.port = 5001;
    assert(!nft_flow_offload_helper_allowed(&ct));
    exp_live.saved_proto.udp.port = 5000;
    exp_live.helper = &h_sip;
    assert(!nft_flow_offload_helper_allowed(&ct));
    exp_live.helper = &h_bcm;
    exp_live.mask.src.u3.ip = 0xffffffffU;
    assert(!nft_flow_offload_helper_allowed(&ct));
    exp_live.mask.src.u3.ip = 0;

    /* 8. Own expectation already expired -> REJECTED */
    g_hash_exp = NULL;
    help.expectations.first = &exp_live.lnode;
    help.expecting[NF_CT_EXPECT_CLASS_DEFAULT] = 1;
    exp_live.timeout = nfct_time_stamp - 1U;
    assert(!nft_flow_offload_helper_allowed(&ct));

    /* 9. GC extend: does NOT resurrect expired expectation */
    nf_flow_table_extend_bcm_nat_expect(&ct);
    assert(exp_live.timeout == nfct_time_stamp - 1U);

    /* 10. GC extend: untouched when >= half policy timeout remains */
    exp_live.timeout = nfct_time_stamp + 180U * HZ;
    nf_flow_table_extend_bcm_nat_expect(&ct);
    assert(exp_live.timeout == nfct_time_stamp + 180U * HZ);

    /* 11. GC extend: refreshed to +240s when 0 < rem < 120s */
    exp_live.timeout = nfct_time_stamp + 60U * HZ;
    nf_flow_table_extend_bcm_nat_expect(&ct);
    assert(exp_live.timeout == nfct_time_stamp + 240U * HZ);

    /* 12. GC extend: ignored for non-BCM-NAT or non-offloaded flows */
    exp_live.timeout = nfct_time_stamp + 30U * HZ;
    help.helper = &h_sip;
    nf_flow_table_extend_bcm_nat_expect(&ct);
    assert(exp_live.timeout == nfct_time_stamp + 30U * HZ);
    help.helper = &h_bcm;
    ct.status &= ~(1UL << IPS_OFFLOAD_BIT);
    nf_flow_table_extend_bcm_nat_expect(&ct);
    assert(exp_live.timeout == nfct_time_stamp + 30U * HZ);

    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "bcm_nat_test.c"
            exe = Path(tmp) / "bcm_nat_test"
            src.write_text(harness)
            subprocess.run(
                [os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)],
                check=True,
            )
            subprocess.run([str(exe)], check=True)

    def test_hotplug_matches_mlo_and_rejects_non_wifi(self):
        subprocess.run(["sh", "-n", str(HOTPLUG)], check=True)
        script_text = HOTPLUG.read_text()
        self.assertIn("zte-mld[0-9]*", script_text)

        # Extract the exact case pattern from the hotplug script and test it in sh
        m = re.search(r"case\s+\"\$INTERFACE\"\s+in\n([^\n]+)\n", script_text)
        self.assertIsNotNone(m)
        pat = m.group(1).strip().rstrip(")")
        probe = f"""
match_if() {{
    case "$1" in
    {pat}) return 0 ;;
    *) return 1 ;;
    esac
}}
for ok in phy0-ap0 phy1-ap0 phy0-sta0 wlan0 zte-mld0 zte-mld1; do
    match_if "$ok" || {{ echo "MISSED $ok"; exit 1; }}
done
for bad in lan1 pon pppoe-wan br-lan eth0 fttr0 zte-mldx; do
    if match_if "$bad"; then echo "FALSE_MATCH $bad"; exit 1; fi
done
exit 0
"""
        subprocess.run(["sh", "-c", probe], check=True)

    def test_autorate_10g_hardware_shaper_clamp(self):
        # Kernel hard ceiling in 360-net-zx279133-npu-qos.patch
        self.assertIn("request->rate_kbps > 10000000", PATCH_360.read_text())
        ar_text = AUTORATE.read_text()
        self.assertIn("#define NPU_QOS_MAX_RATE_KBPS\t\t10000000U", ar_text)
        self.assertIn("if (max_up > NPU_QOS_MAX_RATE_KBPS)", ar_text)
        self.assertIn("if (max_down > NPU_QOS_MAX_RATE_KBPS)", ar_text)
        self.assertIn("if (target_kbps > NPU_QOS_MAX_RATE_KBPS)", ar_text)

        # Compile and verify arithmetic clamping for 10Gbps + 105%/120% & >10Gbps CLI args
        c_test = r"""
#include <assert.h>
#include <stdint.h>
#define NPU_QOS_MAX_RATE_KBPS 10000000U
static void calc_bounds(uint32_t base, uint32_t min_pct, uint32_t max_pct,
                        uint32_t *base_out, uint32_t *min_out, uint32_t *max_out)
{
    if (base > NPU_QOS_MAX_RATE_KBPS)
        base = NPU_QOS_MAX_RATE_KBPS;
    uint32_t mn = (uint32_t)(((uint64_t)base * (uint64_t)min_pct) / 100ULL);
    uint32_t mx = (uint32_t)(((uint64_t)base * (uint64_t)max_pct) / 100ULL);
    if (mx > NPU_QOS_MAX_RATE_KBPS)
        mx = NPU_QOS_MAX_RATE_KBPS;
    if (mn > mx)
        mn = mx;
    *base_out = base;
    *min_out = mn;
    *max_out = mx;
}
int main(void)
{
    uint32_t b, mn, mx;
    calc_bounds(10000000U, 35U, 105U, &b, &mn, &mx);
    assert(b == 10000000U && mn == 3500000U && mx == 10000000U);
    calc_bounds(10000000U, 35U, 120U, &b, &mn, &mx);
    assert(b == 10000000U && mn == 3500000U && mx == 10000000U);
    calc_bounds(15000000U, 35U, 120U, &b, &mn, &mx);
    assert(b == 10000000U && mn == 3500000U && mx == 10000000U);
    calc_bounds(350000U, 35U, 105U, &b, &mn, &mx);
    assert(b == 350000U && mn == 122500U && mx == 367500U);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "clamp_test.c"
            exe = Path(tmp) / "clamp_test"
            src.write_text(c_test)
            subprocess.run(
                [os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)],
                check=True,
            )
            subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    unittest.main()
