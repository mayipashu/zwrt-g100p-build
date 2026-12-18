#!/usr/bin/env python3
"""Offline tests for hostapd ubus RRM channel_reports bounds, stagefp safety, usteer.init overlay, and LuCI manifests."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
UBUS_C = ROOT / 'package/network/services/hostapd/src/src/ap/ubus.c'
USTEER_INIT = ROOT / 'package/zte/usteer/files/usteer.init'
LUCI_ROAM = ROOT / 'package/zte/luci-app-zte-roam'


def extract_beacon_req_func(src):
    start = src.index('enum {\n\tBEACON_REQ_ADDR,')
    end = src.index('\nenum {\n\tLM_REQ_ADDR,', start)
    return src[start:end]


RRM_PRELUDE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define ETH_ALEN 6
#define SSID_MAX_LEN 32
#define WLAN_EID_SSID 0
#define UBUS_STATUS_INVALID_ARGUMENT 2
#define UBUS_STATUS_UNKNOWN_ERROR 7
#define BLOBMSG_TYPE_STRING 3
#define BLOBMSG_TYPE_INT32 5
#define BLOBMSG_TYPE_ARRAY 1
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))

struct ubus_context { int dummy; };
struct ubus_object { int dummy; };
struct ubus_request_data { int dummy; };
struct hostapd_data { struct { struct ubus_object obj; } ubus; };
struct blobmsg_policy { const char *name; int type; };

/* Lightweight recursive blob_attr mock for unit testing hostapd_rrm_beacon_req */
struct blob_attr {
    int type;
    u32 u32_val;
    const char *str_val;
    int str_len; /* includes NUL like OpenWrt blobmsg string data_len */
    struct blob_attr *children;
    int n_children;
};

static struct blob_attr *mock_tb[16];
static int blobmsg_parse(const struct blobmsg_policy *p, int n, struct blob_attr **tb, void *d, int l) {
    (void)p; (void)d; (void)l;
    memcpy(tb, mock_tb, n * sizeof(*tb));
    return 0;
}
static void *blob_data(struct blob_attr *a) { (void)a; return NULL; }
static int blob_len(struct blob_attr *a) { (void)a; return 0; }
static int blobmsg_type(struct blob_attr *a) { return a->type; }
static u32 blobmsg_get_u32(struct blob_attr *a) { return a->u32_val; }
static void *blobmsg_data(struct blob_attr *a) { return (void *)a->str_val; }
static int blobmsg_data_len(struct blob_attr *a) { return a->str_len; }
#define blobmsg_for_each_attr(pos, attr, rem) \
    for (rem = (attr)->n_children, pos = (attr)->children; rem > 0; rem--, pos++)

static int hwaddr_aton(const char *txt, u8 *addr) {
    if (!txt || strlen(txt) != 17) return -1;
    memset(addr, 0x22, ETH_ALEN);
    return 0;
}

struct wpabuf {
    size_t size;
    size_t used;
    u8 buf[512];
};
static struct wpabuf *wpabuf_alloc(size_t len) {
    struct wpabuf *b = calloc(1, sizeof(*b));
    assert(len <= sizeof(b->buf));
    b->size = len;
    return b;
}
static void wpabuf_free(struct wpabuf *b) { free(b); }
static void wpabuf_put_u8(struct wpabuf *b, u8 v) {
    assert(b->used + 1 <= b->size);
    b->buf[b->used++] = v;
}
static void wpabuf_put_le16(struct wpabuf *b, u16 v) {
    wpabuf_put_u8(b, v & 0xff);
    wpabuf_put_u8(b, (v >> 8) & 0xff);
}
static void wpabuf_put_data(struct wpabuf *b, const void *d, size_t n) {
    assert(b->used + n <= b->size);
    memcpy(b->buf + b->used, d, n);
    b->used += n;
}

static int send_calls;
static u8 last_req[512];
static size_t last_req_len;
static int hostapd_send_beacon_req(struct hostapd_data *h, const u8 *addr, u8 rm, const struct wpabuf *req) {
    (void)h; (void)addr; (void)rm;
    send_calls++;
    last_req_len = req->used;
    assert(req->used == req->size);
    assert(3 + req->used <= 255);
    memcpy(last_req, req->buf, req->used);
    return 0;
}
'''

RRM_MAIN = r'''
static struct blob_attr mk_str(const char *s) {
    return (struct blob_attr){ .type = BLOBMSG_TYPE_STRING, .str_val = s, .str_len = (int)strlen(s) + 1 };
}
static struct blob_attr mk_u32(u32 v) {
    return (struct blob_attr){ .type = BLOBMSG_TYPE_INT32, .u32_val = v };
}
static struct blob_attr mk_arr(struct blob_attr *ch, int n) {
    return (struct blob_attr){ .type = BLOBMSG_TYPE_ARRAY, .children = ch, .n_children = n };
}

int main(void) {
    struct hostapd_data hapd = {0};
    struct blob_attr addr = mk_str("aa:bb:cc:dd:ee:ff");
    struct blob_attr op = mk_u32(81), ch = mk_u32(255), dur = mk_u32(100), mode = mk_u32(1);
    struct blob_attr ssid = mk_str("FTTR"), det = mk_u32(0);

    /* 1. Valid multi-opclass channel_reports -> exact subelement ID 51 encoding */
    struct blob_attr g1[] = { mk_u32(81), mk_u32(1), mk_u32(6), mk_u32(11) };
    struct blob_attr g2[] = { mk_u32(128), mk_u32(36), mk_u32(44) };
    struct blob_attr groups[] = { mk_arr(g1, 4), mk_arr(g2, 3) };
    struct blob_attr cr = mk_arr(groups, 2);
    memset(mock_tb, 0, sizeof(mock_tb));
    mock_tb[BEACON_REQ_ADDR] = &addr;
    mock_tb[BEACON_REQ_OP_CLASS] = &op;
    mock_tb[BEACON_REQ_CHANNEL] = &ch;
    mock_tb[BEACON_REQ_DURATION] = &dur;
    mock_tb[BEACON_REQ_MODE] = &mode;
    mock_tb[BEACON_REQ_SSID] = &ssid;
    mock_tb[BEACON_REQ_REPORTING_DETAIL] = &det;
    mock_tb[BEACON_REQ_CHANNEL_REPORTS] = &cr;

    assert(hostapd_rrm_beacon_req(NULL, &hapd.ubus.obj, NULL, NULL, NULL) == 0);
    assert(send_calls == 1);
    /* 13 hdr + (2+4 SSID) + 3 detail + (2+4 g1) + (2+3 g2) = 33 */
    assert(last_req_len == 33);
    const u8 expected_tail[] = { 51, 4, 81, 1, 6, 11, 51, 3, 128, 36, 44 };
    assert(memcmp(last_req + 22, expected_tail, sizeof(expected_tail)) == 0);

    /* 2. Reject 1-element channel report (no channels) */
    struct blob_attr bad_short[] = { mk_u32(81) };
    struct blob_attr bad_g1[] = { mk_arr(bad_short, 1) };
    struct blob_attr bad_cr1 = mk_arr(bad_g1, 1);
    mock_tb[BEACON_REQ_CHANNEL_REPORTS] = &bad_cr1;
    assert(hostapd_rrm_beacon_req(NULL, &hapd.ubus.obj, NULL, NULL, NULL) == UBUS_STATUS_INVALID_ARGUMENT);
    assert(send_calls == 1);

    /* 3. Reject >255 op_class or channel */
    struct blob_attr bad_val[] = { mk_u32(81), mk_u32(256) };
    struct blob_attr bad_g2[] = { mk_arr(bad_val, 2) };
    struct blob_attr bad_cr2 = mk_arr(bad_g2, 1);
    mock_tb[BEACON_REQ_CHANNEL_REPORTS] = &bad_cr2;
    assert(hostapd_rrm_beacon_req(NULL, &hapd.ubus.obj, NULL, NULL, NULL) == UBUS_STATUS_INVALID_ARGUMENT);
    assert(send_calls == 1);

    /* 4. Reject non-array outer item */
    struct blob_attr bad_type[] = { mk_u32(81) };
    struct blob_attr bad_cr3 = mk_arr(bad_type, 1);
    mock_tb[BEACON_REQ_CHANNEL_REPORTS] = &bad_cr3;
    assert(hostapd_rrm_beacon_req(NULL, &hapd.ubus.obj, NULL, NULL, NULL) == UBUS_STATUS_INVALID_ARGUMENT);
    assert(send_calls == 1);

    /* 5. Reject overflow beyond 252-byte Measurement Request payload limit */
    struct blob_attr huge[240];
    for (int i = 0; i < 240; i++) huge[i] = mk_u32(i < 200 ? (u32)(i + 1) : 1);
    struct blob_attr huge_g[] = { mk_arr(huge, 240) };
    struct blob_attr huge_cr = mk_arr(huge_g, 1);
    mock_tb[BEACON_REQ_CHANNEL_REPORTS] = &huge_cr;
    assert(hostapd_rrm_beacon_req(NULL, &hapd.ubus.obj, NULL, NULL, NULL) == UBUS_STATUS_INVALID_ARGUMENT);
    assert(send_calls == 1);

    /* 6. Reject >32 byte SSID */
    struct blob_attr long_ssid = mk_str("123456789012345678901234567890123");
    mock_tb[BEACON_REQ_SSID] = &long_ssid;
    mock_tb[BEACON_REQ_CHANNEL_REPORTS] = NULL;
    assert(hostapd_rrm_beacon_req(NULL, &hapd.ubus.obj, NULL, NULL, NULL) == UBUS_STATUS_INVALID_ARGUMENT);
    assert(send_calls == 1);

    return 0;
}
'''


class RoamUciSafetyTests(unittest.TestCase):
    def test_ubus_channel_reports_bounds(self):
        src = UBUS_C.read_text()
        self.assertEqual(src.count('"mld_sta"'), 1)
        self.assertEqual(src.count('"mld_link_id"'), 1)
        func = extract_beacon_req_func(src)
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(
                ['cc', '-std=c11', '-O2', '-Wall', '-Werror', '-x', 'c', '-', '-o', 'rrm_test'],
                text=True,
                input=RRM_PRELUDE + func + RRM_MAIN,
                cwd=folder,
                check=True,
            )
            subprocess.run(['./rrm_test'], cwd=folder, check=True)

    def test_stagefp_and_usteer_init_overlay(self):
        # No uci-defaults mutating wireless or usteer in luci-app-zte-roam or usteer
        for pkg in (LUCI_ROAM, ROOT / 'package/zte/usteer'):
            self.assertEqual(list(pkg.rglob('uci-defaults/*')), [])

        cfg_text = (LUCI_ROAM / 'root/etc/config/zte_roam').read_text()
        self.assertIn("option enabled '0'", cfg_text)
        self.assertIn("option mld_sta_roam '0'", cfg_text)
        self.assertIn("option legacy_sta_roam '0'", cfg_text)

        init_text = USTEER_INIT.read_text()
        self.assertIn('procd_add_reload_trigger usteer zte_roam', init_text)
        subprocess.run(['sh', '-n', str(USTEER_INIT)], check=True)

        # Sandbox run of usteer.init load_config() + load_zte_roam_overlay()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'etc/config').mkdir(parents=True)
            usteer_cfg = root / 'etc/config/usteer'
            wireless_cfg = root / 'etc/config/wireless'
            zte_roam_cfg = root / 'etc/config/zte_roam'
            usteer_cfg.write_text("config usteer\n\toption network 'lan'\n\toption local_mode '0'\n")
            wireless_cfg.write_text("config wifi-iface 'zte_wifi7_mlo'\n\toption ieee80211r '0'\n")
            zte_roam_cfg.write_text(cfg_text)

            h_usteer_before = hashlib.sha256(usteer_cfg.read_bytes()).hexdigest()
            h_wireless_before = hashlib.sha256(wireless_cfg.read_bytes()).hexdigest()

            def run_load(roam_content):
                zte_roam_cfg.write_text(roam_content)
                log = root / 'ubus.log'
                if log.exists():
                    log.unlink()
                # Extract functions from usteer.init and run with minimal stubs
                script = f"""
set -e
CFG_DIR="{root}/etc/config"
LOG="{log}"
uci() {{
    [ "$1" = "-q" ] && shift
    [ "$1" = "get" ] || return 0
    key="$2"
    case "$key" in
        usteer.@usteer[-1].network) echo "lan" ;;
        usteer.@usteer[-1].enabled) echo "1" ;;
        zte_roam.global.*)
            opt="${{key#zte_roam.global.}}"
            sed -nE "s/^[[:space:]]*option[[:space:]]+$opt[[:space:]]+'([^']*)'/\\1/p" "$CFG_DIR/zte_roam" | head -n 1
            ;;
    esac
}}
ifstatus() {{ echo '{{"l3_device":"br-lan"}}'; }}
ubus() {{
    if [ "$1" = "-t" ]; then return 0; fi
    echo "$*" >> "$LOG"
}}
config_load() {{ :; }}
config_foreach() {{ :; }}
config_list_foreach() {{ :; }}
config_get() {{ :; }}
config_get_bool() {{ :; }}
JSON_OUT=""
json_init() {{ JSON_OUT="{{"; }}
json_add_array() {{ :; }}
json_close_array() {{ :; }}
json_add_string() {{ [ -n "$1" ] && JSON_OUT="${{JSON_OUT}}\\"$1\\":\\"$2\\","; }}
json_add_boolean() {{
    if [ "$2" = "1" ]; then v=true; else v=false; fi
    JSON_OUT="${{JSON_OUT}}\\"$1\\":${{v}},"
}}
json_add_int() {{ JSON_OUT="${{JSON_OUT}}\\"$1\\":$2,"; }}
json_load() {{ :; }}
json_get_var() {{ eval "$1=br-lan"; }}
json_dump() {{ echo "${{JSON_OUT%,}}}}"; }}

ENABLED=1
{init_text.replace('. /lib/functions/network.sh', ':').replace('. /usr/share/libubox/jshn.sh', ':').replace('. /lib/functions.sh', ':').replace('/etc/config/zte_roam', str(zte_roam_cfg))}
load_config
"""
                subprocess.run(['sh', '-c', script], check=True)
                return [l for l in log.read_text().splitlines() if l.strip()]

            # Case A: enabled='0' -> ONLY set_config, NEVER update_config
            calls_off = run_load(cfg_text)
            self.assertEqual(len(calls_off), 1)
            self.assertTrue(calls_off[0].startswith('call usteer set_config '))

            # Case B: shipped default config enabled='1' -> balanced preset works unshadowed
            calls_bal = run_load(cfg_text.replace("option enabled '0'", "option enabled '1'"))
            self.assertEqual(len(calls_bal), 2)
            self.assertTrue(calls_bal[1].startswith('call usteer update_config '))
            payload_bal = json.loads(calls_bal[1].split('update_config ', 1)[1])
            self.assertIs(payload_bal['fttr_roam_enabled'], True)
            self.assertIs(payload_bal['mld_band_steering'], True)
            self.assertIs(payload_bal['fdb_evict_enabled'], True)
            self.assertIs(payload_bal['auto_disassoc_imminent'], True)
            self.assertIs(payload_bal['mld_sta_roam'], False)
            self.assertIs(payload_bal['legacy_sta_roam'], False)
            self.assertEqual(payload_bal['roam_rssi_5g'], -70)
            self.assertEqual(payload_bal['roam_rssi_2g'], -60)
            self.assertEqual(payload_bal['roam_rssi_delta'], 10)
            self.assertEqual(payload_bal['roam_load_limit'], 80)

            # Case C: switching ONLY profile='aggressive' on shipped config changes thresholds
            calls_agg = run_load(
                cfg_text.replace("option enabled '0'", "option enabled '1'")
                        .replace("option profile 'balanced'", "option profile 'aggressive'")
            )
            payload_agg = json.loads(calls_agg[1].split('update_config ', 1)[1])
            self.assertEqual(payload_agg['roam_rssi_5g'], -65)
            self.assertEqual(payload_agg['roam_rssi_2g'], -58)
            self.assertEqual(payload_agg['roam_rssi_delta'], 8)
            self.assertEqual(payload_agg['roam_load_limit'], 75)
            self.assertIs(payload_agg['auto_disassoc_imminent'], True)

            # Case D: switching ONLY profile='conservative' on shipped config changes thresholds + disables imminent
            calls_cons = run_load(
                cfg_text.replace("option enabled '0'", "option enabled '1'")
                        .replace("option profile 'balanced'", "option profile 'conservative'")
            )
            payload_cons = json.loads(calls_cons[1].split('update_config ', 1)[1])
            self.assertEqual(payload_cons['roam_rssi_5g'], -75)
            self.assertEqual(payload_cons['roam_rssi_2g'], -55)
            self.assertEqual(payload_cons['roam_rssi_delta'], 12)
            self.assertEqual(payload_cons['roam_load_limit'], 85)
            self.assertIs(payload_cons['auto_disassoc_imminent'], False)

            # Case E: explicit user override still takes precedence over preset
            calls_ovr = run_load(
                cfg_text.replace("option enabled '0'", "option enabled '1'")
                + "\toption roam_rssi_5g '-68'\n"
            )
            payload_ovr = json.loads(calls_ovr[1].split('update_config ', 1)[1])
            self.assertEqual(payload_ovr['roam_rssi_5g'], -68)
            self.assertEqual(payload_ovr['roam_rssi_2g'], -60)

            # Disk files untouched (stagefp invariant)
            self.assertEqual(hashlib.sha256(usteer_cfg.read_bytes()).hexdigest(), h_usteer_before)
            self.assertEqual(hashlib.sha256(wireless_cfg.read_bytes()).hexdigest(), h_wireless_before)

    def test_luci_app_zte_roam_manifests_and_ui(self):
        menu = json.loads((LUCI_ROAM / 'root/usr/share/luci/menu.d/luci-app-zte-roam.json').read_text())
        acl = json.loads((LUCI_ROAM / 'root/usr/share/rpcd/acl.d/luci-app-zte-roam.json').read_text())['luci-app-zte-roam']
        ucitrack = json.loads((LUCI_ROAM / 'root/usr/share/ucitrack/luci-app-zte-roam.json').read_text())
        js_path = LUCI_ROAM / 'htdocs/luci-static/resources/view/network/zte-roam.js'
        js_src = js_path.read_text()

        self.assertEqual(menu['admin/ont']['title'], '光猫管理')
        self.assertEqual(menu['admin/ont/roam']['order'], 30)
        self.assertEqual(menu['admin/ont/roam']['action']['path'], 'network/zte-roam')
        self.assertEqual(ucitrack, {'config': 'zte_roam', 'init': 'usteer'})
        # Least-privilege ACL: no arbitrary file exec, only zte_roam UCI
        self.assertEqual(acl['read']['uci'], ['zte_roam'])
        self.assertEqual(acl['write']['uci'], ['zte_roam'])
        self.assertNotIn('file', acl['read'])
        self.assertNotIn('file', acl['write'])
        for method in ('local_info', 'remote_info', 'connected_clients', 'get_config', 'roam_stats'):
            self.assertIn(method, acl['read']['ubus']['usteer'])
        # Pure-config UI invariants: strictly zte_roam UCI form, zero live telemetry polling
        self.assertIn("new form.Map('zte_roam'", js_src)
        self.assertNotIn("form.Map('wireless'", js_src)
        self.assertNotIn("form.Map('usteer'", js_src)
        self.assertNotIn("poll.add", js_src)

        subprocess.run(['node', '--check', str(js_path)], check=True)


if __name__ == '__main__':
    unittest.main()
