#!/usr/bin/env python3
"""Compile and test usteer 101-fttr-intelligent-roaming.patch logic offline."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PATCH101 = ROOT / 'package/zte/usteer/patches/101-fttr-intelligent-roaming.patch'


def extract_added_section(patch_text, filename):
    marker = f'+++ b/{filename}\n'
    idx = patch_text.index(marker) + len(marker)
    rest = patch_text[idx:]
    end = rest.find('\n--- a/')
    return rest if end < 0 else rest[:end]


def extract_added_lines_after(section, anchor):
    idx = section.index(anchor)
    lines = []
    for line in section[idx:].splitlines():
        if line.startswith('@@'):
            continue
        if line.startswith('+') and not line.startswith('+++'):
            lines.append(line[1:])
        elif line.startswith(' '):
            lines.append(line[1:])
    return '\n'.join(lines) + '\n'


PRELUDE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NO_SIGNAL 0xff
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))

struct list_head { struct list_head *next, *prev; };
static inline void INIT_LIST_HEAD(struct list_head *h) { h->next = h; h->prev = h; }
static inline void list_add(struct list_head *n, struct list_head *h) {
    n->next = h->next; n->prev = h; h->next->prev = n; h->next = n;
}
#define list_for_each_entry(pos, head, member) \
    for (pos = container_of((head)->next, typeof(*pos), member); \
         &pos->member != (head); \
         pos = container_of(pos->member.next, typeof(*pos), member))

enum usteer_node_type { NODE_TYPE_LOCAL, NODE_TYPE_REMOTE };
enum usteer_sta_connection_state { STA_NOT_CONNECTED = 0, STA_CONNECTED = 1, STA_DISCONNECTED = 2 };
enum usteer_beacon_measurement_mode {
    BEACON_MEASUREMENT_PASSIVE = 0,
    BEACON_MEASUREMENT_ACTIVE = 1,
    BEACON_MEASUREMENT_TABLE = 2,
};

#define USTEER_BOUNCE_HIST_MAX 8
#define USTEER_ROAM_LOG_MAX 32

enum usteer_roam_reason {
    ROAM_REASON_NONE = 0,
    ROAM_REASON_BAND_UP,
    ROAM_REASON_BAND_DOWN,
    ROAM_REASON_CROSS_AP,
    ROAM_REASON_BTM_QUERY,
    ROAM_REASON_LEGACY_KICK,
    ROAM_REASON_FDB_EVICT,
    ROAM_REASON_BOUNCE_BLOCK,
};

struct usteer_roam_log_entry {
    uint64_t timestamp;
    uint8_t sta[6];
    uint8_t from_bssid[6];
    uint8_t to_bssid[6];
    uint8_t reason;
    int16_t cur_rssi;
    int16_t target_rssi;
    bool from_11k;
    bool disassoc_imminent;
};

struct usteer_roam_stats {
    uint32_t btm_2g_to_5g;
    uint32_t btm_5g_to_2g;
    uint32_t btm_cross_ap;
    uint32_t btm_escalated;
    uint32_t btm_rejected;
    uint32_t beacon_req_tx;
    uint32_t beacon_report_rx;
    uint32_t bounce_suppressed;
    uint32_t legacy_kick_tx;
    uint32_t fdb_evict_ok;
    uint32_t fdb_evict_denied_fdb;
    uint32_t fdb_evict_denied_active;
    uint32_t log_head;
    uint32_t log_count;
    struct usteer_roam_log_entry log[USTEER_ROAM_LOG_MAX];
};

struct usteer_config {
    uint32_t measurement_report_timeout;
    uint32_t seen_policy_timeout;
    uint32_t initial_connect_delay;
    uint32_t roam_trigger_interval;
    uint32_t roam_scan_interval;
    uint32_t steer_reject_timeout;
    uint32_t load_kick_min_clients;
    uint32_t load_kick_threshold;
    bool fttr_roam_enabled;
    int32_t roam_rssi_5g;
    int32_t roam_rssi_2g;
    int32_t band_steer_5g_bonus;
    int32_t band_steer_2g_margin;
    int32_t roam_rssi_delta;
    uint32_t roam_load_limit;
    uint32_t bounce_window_ms;
    uint32_t bounce_limit;
    uint32_t bounce_dwell_ms;
    bool auto_disassoc_imminent;
    uint32_t btm_disassoc_timer;
    bool mld_sta_roam;
    bool legacy_sta_roam;
    bool fdb_evict_enabled;
    uint32_t fdb_evict_inactive_ms;
};

struct usteer_node {
    struct list_head sta_info;
    struct list_head measurements;
    enum usteer_node_type type;
    void *rrm_nr;
    char ssid[33];
    uint8_t bssid[6];
    int freq;
    int n_assoc;
    int max_assoc;
    int load;
};

struct usteer_local_node {
    struct usteer_node node;
    struct { bool mld; bool usable; } link;
    int ifindex;
};

struct usteer_remote_node {
    struct list_head list;
    struct usteer_node node;
};

struct sta;
struct sta_info {
    struct list_head list;
    struct list_head node_list;
    struct usteer_node *node;
    struct sta *sta;
    uint64_t seen;
    uint64_t connected_since;
    uint64_t roam_kick;
    uint64_t kick_time;
    uint64_t fttr_scan_req_time;
    int signal;
    uint8_t rrm;
    bool bss_transition;
    bool mld_sta;
    uint8_t btm_gentle_tries;
    uint8_t btm_reject_streak;
    uint8_t fttr_scan_empty_streak;
    bool fttr_scan_pending;
    struct { uint8_t status_code; uint64_t timestamp; } bss_transition_response;
    struct { bool legacy_authorized; bool link_confirmed; } band_steering;
    uint8_t connected;
};

struct sta {
    struct list_head nodes;
    struct list_head measurements;
    uint64_t roam_hist[USTEER_BOUNCE_HIST_MAX];
    uint8_t roam_hist_count;
    uint64_t bounce_until;
    uint32_t steer_tx_count;
    uint32_t steer_reject_count;
    uint32_t fdb_evict_count;
    uint8_t addr[6];
};

struct usteer_measurement_report {
    struct usteer_node *node;
    struct list_head sta_list;
    uint64_t timestamp;
    uint8_t rcpi;
    uint8_t rsni;
};

static struct usteer_config config;
static struct usteer_roam_stats roam_stats;
static uint64_t current_time = 100000;

static struct usteer_local_node *mock_locals[8];
static int mock_n_locals;
static struct list_head remote_nodes;

#define for_each_local_node(n) \
    for (int _li = 0; _li < mock_n_locals && ((n) = &mock_locals[_li]->node, 1); _li++)
#define for_each_remote_node(rn) \
    list_for_each_entry(rn, &remote_nodes, list)

static void usteer_update_time(void) {}
static bool usteer_link_usable(struct usteer_local_node *ln) { return ln->link.usable; }
static bool usteer_policy_node_below_max_assoc(struct usteer_node *n) {
    return !n->max_assoc || n->n_assoc < n->max_assoc;
}
static int usteer_measurement_get_rssi(struct usteer_measurement_report *r) {
    if (!r->rsni) return (int)r->rcpi - 255;
    return ((int)r->rcpi / 2) - 110;
}
static struct usteer_measurement_report *
usteer_measurement_report_get(struct sta *sta, struct usteer_node *node, bool create) {
    struct usteer_measurement_report *mr;
    (void)create;
    list_for_each_entry(mr, &sta->measurements, sta_list)
        if (mr->node == node) return mr;
    return NULL;
}
static struct sta_info *
usteer_sta_info_get(struct sta *sta, struct usteer_node *node, bool *create) {
    struct sta_info *si;
    (void)create;
    list_for_each_entry(si, &sta->nodes, list)
        if (si->node == node) return si;
    return NULL;
}
static bool usteer_sta_supports_beacon_measurement_mode(struct sta_info *si, enum usteer_beacon_measurement_mode m) {
    return (si->rrm & (1u << (4 + m))) != 0;
}
static void usteer_sta_disconnected(struct sta_info *si) {
    si->connected = STA_NOT_CONNECTED;
    si->connected_since = 0;
    si->btm_gentle_tries = 0;
}

/* Mock ubus / nl80211 / FDB hooks */
static int scan_calls, btm_calls, evict_calls, kick_ban_calls;
static int last_scan_mode;
static struct usteer_node *last_btm_target;
static bool last_btm_imminent, last_btm_abridged;
static uint32_t last_btm_timer, last_kick_ban_ms;
static bool mock_fdb_moved, mock_inactive_ok;
static uint32_t mock_inactive_ms;

int usteer_sta_select_beacon_measurement_mode(struct sta_info *si);

static int usteer_ubus_trigger_client_scan(struct sta_info *si) {
    int mode = usteer_sta_select_beacon_measurement_mode(si);
    if (mode < 0)
        return 0;
    last_scan_mode = mode;
    scan_calls++;
    roam_stats.beacon_req_tx++;
    return 0;
}
static int usteer_ubus_bss_transition_request_ex(struct sta_info *si, uint8_t dt,
    bool imm, bool abr, uint8_t vp, uint32_t timer, struct usteer_node *target) {
    (void)si; (void)dt; (void)vp;
    btm_calls++;
    last_btm_target = target;
    last_btm_imminent = imm;
    last_btm_abridged = abr;
    last_btm_timer = timer;
    return 0;
}
static int usteer_ubus_evict_stale_client(struct sta_info *si) {
    (void)si;
    evict_calls++;
    return 0;
}
static void usteer_ubus_kick_client_ban(struct sta_info *si, uint32_t ban_ms) {
    kick_ban_calls++;
    last_kick_ban_ms = ban_ms;
    usteer_sta_disconnected(si);
    si->roam_kick = current_time;
}
static bool usteer_fdb_moved_off_local_wifi(const uint8_t *addr, int *out_ifindex) {
    (void)addr;
    if (mock_fdb_moved && out_ifindex) *out_ifindex = 77;
    return mock_fdb_moved;
}
static bool usteer_nl80211_get_sta_inactive(struct usteer_local_node *ln, const uint8_t *addr, uint32_t *out) {
    (void)ln; (void)addr;
    if (!mock_inactive_ok) return false;
    *out = mock_inactive_ms;
    return true;
}

static bool below_load_threshold(struct usteer_node *node) {
    return node->n_assoc >= (int)config.load_kick_min_clients &&
           node->load > (int)config.load_kick_threshold;
}
'''

MAIN = r'''
static void reset_config(void) {
    memset(&config, 0, sizeof(config));
    memset(&roam_stats, 0, sizeof(roam_stats));
    config.measurement_report_timeout = 120000;
    config.seen_policy_timeout = 30000;
    config.initial_connect_delay = 0;
    config.roam_trigger_interval = 15000;
    config.roam_scan_interval = 10000;
    config.steer_reject_timeout = 60000;
    config.load_kick_min_clients = 5;
    config.load_kick_threshold = 75;
    config.fttr_roam_enabled = true;
    config.roam_rssi_5g = -70;
    config.roam_rssi_2g = -60;
    config.band_steer_5g_bonus = 20;
    config.band_steer_2g_margin = 10;
    config.roam_rssi_delta = 10;
    config.roam_load_limit = 80;
    config.bounce_window_ms = 60000;
    config.bounce_limit = 3;
    config.bounce_dwell_ms = 1200000;
    config.auto_disassoc_imminent = true;
    config.btm_disassoc_timer = 30;
    config.mld_sta_roam = false;
    config.legacy_sta_roam = false;
    config.fdb_evict_enabled = true;
    config.fdb_evict_inactive_ms = 200;
    scan_calls = btm_calls = evict_calls = kick_ban_calls = 0;
    last_scan_mode = -1;
    last_btm_target = NULL;
    last_btm_imminent = last_btm_abridged = false;
    last_btm_timer = last_kick_ban_ms = 0;
    mock_fdb_moved = mock_inactive_ok = false;
    mock_inactive_ms = 0;
    current_time = 200000;
}

static void init_local(struct usteer_local_node *ln, const char *ssid, uint8_t b0, int freq, bool mld) {
    memset(ln, 0, sizeof(*ln));
    INIT_LIST_HEAD(&ln->node.sta_info);
    INIT_LIST_HEAD(&ln->node.measurements);
    ln->node.type = NODE_TYPE_LOCAL;
    ln->node.rrm_nr = (void *)1;
    strcpy(ln->node.ssid, ssid);
    ln->node.bssid[0] = 0x02; ln->node.bssid[5] = b0;
    ln->node.freq = freq;
    ln->link.mld = mld;
    ln->link.usable = true;
    ln->ifindex = 10;
}

static void init_remote(struct usteer_remote_node *rn, const char *ssid, uint8_t b0, int freq) {
    memset(rn, 0, sizeof(*rn));
    INIT_LIST_HEAD(&rn->node.sta_info);
    INIT_LIST_HEAD(&rn->node.measurements);
    rn->node.type = NODE_TYPE_REMOTE;
    rn->node.rrm_nr = (void *)1;
    strcpy(rn->node.ssid, ssid);
    rn->node.bssid[0] = 0x02; rn->node.bssid[5] = b0;
    rn->node.freq = freq;
}

int main(void) {
    static struct usteer_local_node ln2g, ln5g;
    static struct usteer_remote_node rn5g;
    static struct sta s;
    static struct sta_info si2g, si5g;
    static struct usteer_measurement_report mr5g, mr2g, mr_rem;

    /* 1. Verify load comparison bug fix (policy.c:65,110) */
    reset_config();
    init_local(&ln2g, "FTTR", 1, 2437, true);
    init_local(&ln5g, "FTTR", 2, 5220, true);
    ln2g.node.n_assoc = 6; ln2g.node.load = 85;
    ln5g.node.n_assoc = 2; ln5g.node.load = 20;
    assert(has_better_load(&ln2g.node, &ln5g.node) && !has_better_load(&ln5g.node, &ln2g.node));
    assert(!has_better_load(&ln5g.node, &ln2g.node));
    ln2g.node.load = 20;
    assert(!has_better_load(&ln2g.node, &ln5g.node));

    /* 2. Verify 802.11k RCPI (standard & Apple rsni==0) + fallback */
    reset_config();
    INIT_LIST_HEAD(&remote_nodes);
    init_local(&ln2g, "FTTR", 1, 2437, true);
    init_local(&ln5g, "FTTR", 2, 5220, true);
    init_remote(&rn5g, "FTTR", 3, 5220);
    mock_locals[0] = &ln2g; mock_locals[1] = &ln5g; mock_n_locals = 2;
    list_add(&rn5g.list, &remote_nodes);

    memset(&s, 0, sizeof(s));
    INIT_LIST_HEAD(&s.nodes); INIT_LIST_HEAD(&s.measurements);
    s.addr[0] = 0xaa; s.addr[5] = 0x01;
    memset(&mr5g, 0, sizeof(mr5g));
    mr5g.node = &ln5g.node; mr5g.timestamp = current_time;
    mr5g.rcpi = 96; mr5g.rsni = 255; /* (96/2)-110 = -62 dBm */
    list_add(&mr5g.sta_list, &s.measurements);
    bool from11k = false;
    assert(usteer_node_effective_rssi(&s, &ln5g.node, &from11k) == -62 && from11k);
    mr5g.rcpi = 193; mr5g.rsni = 0; /* Apple: 193-255 = -62 dBm */
    assert(usteer_node_effective_rssi(&s, &ln5g.node, &from11k) == -62 && from11k);
    mr5g.timestamp = current_time - 130000; /* expired (>120000ms) -> NO_SIGNAL when no sta_info */
    assert(usteer_node_effective_rssi(&s, &ln5g.node, &from11k) == NO_SIGNAL && !from11k);

    /* 3. 2.4G -> 5G MLD band steer with 11k scan-wait-score loop */
    memset(&si2g, 0, sizeof(si2g));
    si2g.node = &ln2g.node; si2g.sta = &s;
    si2g.connected = STA_CONNECTED; si2g.connected_since = 50000;
    si2g.signal = -55; si2g.bss_transition = true; si2g.rrm = (1u << 5); /* ACTIVE */
    si2g.band_steering.legacy_authorized = true;
    si2g.band_steering.link_confirmed = true;
    list_add(&si2g.list, &s.nodes);
    list_add(&si2g.node_list, &ln2g.node.sta_info);

    /* Tick 1: triggers 11k scan and waits */
    usteer_fttr_roam_check(&ln2g);
    assert(scan_calls == 1 && btm_calls == 0);

    /* Tick 2 (+500ms): no report yet -> still waits */
    current_time += 500;
    usteer_fttr_roam_check(&ln2g);
    assert(btm_calls == 0);

    /* Weak 5G 11k report (-75 dBm < -70) blocks steering & starts exponential scan backoff */
    mr5g.timestamp = current_time; mr5g.rcpi = 70; mr5g.rsni = 255; /* -75 dBm */
    usteer_fttr_roam_check(&ln2g);
    assert(btm_calls == 0 && si2g.fttr_scan_empty_streak == 1 && !si2g.fttr_scan_pending);

    /* +10s (< backed-off 20s): NO scan storm! */
    current_time += 10000;
    usteer_fttr_roam_check(&ln2g);
    assert(scan_calls == 1 && btm_calls == 0);

    /* +10s more (total +20s == backed-off scan_int): sends scan #2, then strong 5G (-62 dBm) steers! */
    current_time += 10000;
    usteer_fttr_roam_check(&ln2g);
    assert(scan_calls == 2 && si2g.fttr_scan_pending);
    current_time += 500;
    mr5g.timestamp = current_time; mr5g.rcpi = 96; mr5g.rsni = 255; /* -62 dBm */
    usteer_fttr_roam_check(&ln2g);
    assert(btm_calls == 1 && last_btm_target == &ln5g.node &&
           !last_btm_imminent && last_btm_abridged && roam_stats.btm_2g_to_5g == 1 &&
           si2g.fttr_scan_empty_streak == 0);

    /* 3b. 2.4G deadband (-75..-60 dBm) resets tries & emits ZERO scans/BTMs; no 5G peer -> ZERO scans */
    si2g.signal = -68; /* in [-75, -60) deadband */
    si2g.btm_gentle_tries = 2;
    current_time += 20000;
    usteer_fttr_roam_check(&ln2g);
    assert(scan_calls == 2 && btm_calls == 1 && si2g.btm_gentle_tries == 0);

    /* 2.4G at -50 dBm when 5G peer is overloaded/unusable -> ZERO scans */
    si2g.signal = -50;
    ln5g.node.load = 90;
    rn5g.node.load = 90;
    current_time += 20000;
    usteer_fttr_roam_check(&ln2g);
    assert(scan_calls == 2 && btm_calls == 1);
    ln5g.node.load = 20;
    rn5g.node.load = 20;

    /* 3c. 2.4G at -69 dBm NEVER escalates or kicks; weak_2g=-75, crit_2g=-83 */
    reset_config();
    INIT_LIST_HEAD(&remote_nodes);
    init_local(&ln2g, "FTTR", 1, 2437, true);
    init_remote(&rn5g, "FTTR", 3, 2437); /* remote 2.4G AP */
    mock_locals[0] = &ln2g; mock_n_locals = 1;
    list_add(&rn5g.list, &remote_nodes);
    memset(&s, 0, sizeof(s)); INIT_LIST_HEAD(&s.nodes); INIT_LIST_HEAD(&s.measurements);
    memset(&si2g, 0, sizeof(si2g));
    si2g.node = &ln2g.node; si2g.sta = &s;
    si2g.connected = STA_CONNECTED; si2g.connected_since = 50000;
    si2g.signal = -69; si2g.bss_transition = true; si2g.btm_gentle_tries = 2;
    si2g.band_steering.legacy_authorized = true; si2g.band_steering.link_confirmed = true;
    list_add(&si2g.list, &s.nodes); list_add(&si2g.node_list, &ln2g.node.sta_info);
    memset(&mr_rem, 0, sizeof(mr_rem));
    mr_rem.node = &rn5g.node; mr_rem.timestamp = current_time;
    mr_rem.rcpi = 110; mr_rem.rsni = 255; /* -55 dBm */
    list_add(&mr_rem.sta_list, &s.measurements);
    usteer_fttr_roam_check(&ln2g);
    assert(btm_calls == 0 && si2g.btm_gentle_tries == 0);
    /* Only truly weak 2.4G (-78 < -75) triggers gentle BTM, and -84 (< -83 crit) escalates */
    si2g.signal = -78;
    usteer_fttr_roam_check(&ln2g);
    assert(btm_calls == 1 && !last_btm_imminent);
    si2g.signal = -84; si2g.btm_gentle_tries = 2; current_time += 20000;
    usteer_fttr_roam_check(&ln2g);
    assert(btm_calls == 2 && last_btm_imminent && last_btm_timer == 30);

    /* 4. 5G -> 2.4G weak-signal downgrade + margin protection (+10 dB) */
    reset_config();
    INIT_LIST_HEAD(&remote_nodes);
    init_local(&ln2g, "FTTR", 1, 2437, true);
    init_local(&ln5g, "FTTR", 2, 5220, true);
    mock_locals[0] = &ln2g; mock_locals[1] = &ln5g; mock_n_locals = 2;
    memset(&s, 0, sizeof(s)); INIT_LIST_HEAD(&s.nodes); INIT_LIST_HEAD(&s.measurements);
    memset(&si5g, 0, sizeof(si5g));
    si5g.node = &ln5g.node; si5g.sta = &s;
    si5g.connected = STA_CONNECTED; si5g.connected_since = 50000;
    si5g.signal = -73; si5g.bss_transition = true; si5g.rrm = 0; /* non-11k */
    si5g.band_steering.legacy_authorized = true;
    si5g.band_steering.link_confirmed = true;
    list_add(&si5g.list, &s.nodes);
    list_add(&si5g.node_list, &ln5g.node.sta_info);
    memset(&mr2g, 0, sizeof(mr2g));
    mr2g.node = &ln2g.node; mr2g.timestamp = current_time;
    mr2g.rcpi = 88; mr2g.rsni = 255; /* -66 dBm (+7 dB < +10 margin) -> blocked */
    list_add(&mr2g.sta_list, &s.measurements);
    usteer_fttr_roam_check(&ln5g);
    assert(btm_calls == 0);

    mr2g.rcpi = 98; mr2g.rsni = 255; /* -61 dBm (+12 dB >= +10 margin) -> steer! */
    usteer_fttr_roam_check(&ln5g);
    assert(btm_calls == 1 && last_btm_target == &ln2g.node &&
           !last_btm_imminent && roam_stats.btm_5g_to_2g == 1);

    /* 5. Gentle-first BTM escalation & anti-bounce (3 in 60s -> 1200s dwell) */
    si5g.signal = -80; /* below crit (-70 - 8 = -78) */
    current_time += 20000;
    usteer_fttr_roam_check(&ln5g); /* 2nd gentle try */
    assert(btm_calls == 2 && !last_btm_imminent);
    current_time += 20000;
    usteer_fttr_roam_check(&ln5g); /* 3rd try: btm_gentle_tries==2 -> escalated! */
    assert(btm_calls == 3 && last_btm_imminent && last_btm_timer == 30 && roam_stats.btm_escalated == 1);
    /* 3 events in 40s <= 60s window triggered bounce protection! */
    assert(usteer_sta_bounce_blocked(&s));
    current_time += 20000;
    usteer_fttr_roam_check(&ln5g);
    assert(btm_calls == 3 && roam_stats.bounce_suppressed == 1);

    /* Signal recovery resets btm_gentle_tries */
    si5g.signal = -55;
    usteer_fttr_roam_check(&ln5g);
    assert(si5g.btm_gentle_tries == 0);

    /* 6. Cross-AP hysteresis & MLO STA protection */
    reset_config();
    INIT_LIST_HEAD(&remote_nodes);
    init_local(&ln2g, "FTTR", 1, 2437, true);
    init_local(&ln5g, "FTTR", 2, 5220, true);
    init_remote(&rn5g, "FTTR", 3, 5220);
    mock_locals[0] = &ln2g; mock_locals[1] = &ln5g; mock_n_locals = 2;
    list_add(&rn5g.list, &remote_nodes);
    memset(&s, 0, sizeof(s)); INIT_LIST_HEAD(&s.nodes); INIT_LIST_HEAD(&s.measurements);
    memset(&si5g, 0, sizeof(si5g));
    si5g.node = &ln5g.node; si5g.sta = &s;
    si5g.connected = STA_CONNECTED; si5g.connected_since = 50000;
    si5g.signal = -74; si5g.bss_transition = true;
    si5g.mld_sta = true; /* TRUE MLO STA */
    list_add(&si5g.list, &s.nodes);
    list_add(&si5g.node_list, &ln5g.node.sta_info);
    memset(&mr_rem, 0, sizeof(mr_rem));
    mr_rem.node = &rn5g.node; mr_rem.timestamp = current_time;
    mr_rem.rcpi = 100; mr_rem.rsni = 255; /* -60 dBm (+14 dB) */
    list_add(&mr_rem.sta_list, &s.measurements);
    /* mld_sta_roam=false -> MLO STA untouched */
    usteer_fttr_roam_check(&ln5g);
    assert(btm_calls == 0);
    /* Enable mld_sta_roam=true -> allows cross-AP ONLY (never intra-AP!) */
    config.mld_sta_roam = true;
    usteer_fttr_roam_check(&ln5g);
    assert(btm_calls == 1 && last_btm_target == &rn5g.node && roam_stats.btm_cross_ap == 1);

    /* 7. Legacy non-11v STA forced roam gate */
    reset_config();
    INIT_LIST_HEAD(&remote_nodes);
    init_local(&ln5g, "FTTR", 2, 5220, true);
    init_remote(&rn5g, "FTTR", 3, 5220);
    mock_locals[0] = &ln5g; mock_n_locals = 1;
    list_add(&rn5g.list, &remote_nodes);
    memset(&s, 0, sizeof(s)); INIT_LIST_HEAD(&s.nodes); INIT_LIST_HEAD(&s.measurements);
    memset(&si5g, 0, sizeof(si5g));
    si5g.node = &ln5g.node; si5g.sta = &s;
    si5g.connected = STA_CONNECTED; si5g.connected_since = 50000;
    si5g.signal = -80; si5g.bss_transition = false;
    si5g.band_steering.legacy_authorized = true;
    si5g.band_steering.link_confirmed = true;
    list_add(&si5g.list, &s.nodes);
    list_add(&si5g.node_list, &ln5g.node.sta_info);
    memset(&mr_rem, 0, sizeof(mr_rem));
    mr_rem.node = &rn5g.node; mr_rem.timestamp = current_time;
    mr_rem.rcpi = 100; mr_rem.rsni = 255; /* -60 dBm (+20 dB) */
    list_add(&mr_rem.sta_list, &s.measurements);
    usteer_fttr_roam_check(&ln5g);
    assert(kick_ban_calls == 0);
    config.legacy_sta_roam = true;
    usteer_fttr_roam_check(&ln5g);
    assert(kick_ban_calls == 1 && last_kick_ban_ms == 5000 && roam_stats.legacy_kick_tx == 1);

    /* 8. Three-factor FDB-verified stale-STA silent eviction (anti-spoof + anti-race) */
    reset_config();
    INIT_LIST_HEAD(&remote_nodes);
    init_local(&ln5g, "FTTR", 2, 5220, true);
    init_remote(&rn5g, "FTTR", 3, 5220);
    mock_locals[0] = &ln5g; mock_n_locals = 1;
    memset(&s, 0, sizeof(s)); INIT_LIST_HEAD(&s.nodes); INIT_LIST_HEAD(&s.measurements);
    memset(&si5g, 0, sizeof(si5g));
    si5g.node = &ln5g.node; si5g.sta = &s;
    si5g.connected = STA_CONNECTED; si5g.connected_since = current_time - 30000; /* local_age = 30000ms */
    si5g.mld_sta = true; /* works for MLO STA too once connected_since > 0 */
    list_add(&si5g.list, &s.nodes);
    list_add(&si5g.node_list, &ln5g.node.sta_info);

    /* (a) Spoofed UDP with MAC still on local Wi-Fi FDB -> DENIED */
    mock_fdb_moved = false; mock_inactive_ok = true; mock_inactive_ms = 500;
    usteer_try_fdb_evict_stale_sta(&s, &rn5g.node, 1000);
    assert(evict_calls == 0 && roam_stats.fdb_evict_denied_fdb == 1 && si5g.connected == STA_CONNECTED);

    /* (b) FDB moved, but STA still active on local air (inactive_ms=50 < 200) -> DENIED */
    mock_fdb_moved = true; mock_inactive_ms = 50;
    usteer_try_fdb_evict_stale_sta(&s, &rn5g.node, 1000);
    assert(evict_calls == 0 && roam_stats.fdb_evict_denied_active == 1 && si5g.connected == STA_CONNECTED);

    /* (c) Stale UDP (remote_age=40000 >= local_age=30000) -> DENIED */
    mock_inactive_ms = 500;
    usteer_try_fdb_evict_stale_sta(&s, &rn5g.node, 40000);
    assert(evict_calls == 0 && si5g.connected == STA_CONNECTED);

    /* (d) All 3 factors confirmed (remote_age=1000 < 30000, FDB moved to fttr0/lan, inactive=500>=200) -> EVICT! */
    usteer_try_fdb_evict_stale_sta(&s, &rn5g.node, 1000);
    assert(evict_calls == 1 && roam_stats.fdb_evict_ok == 1 &&
           s.fdb_evict_count == 1 && si5g.connected == STA_NOT_CONNECTED);

    /* 9. 802.11k Beacon Measurement mode selection (Active -> Passive -> Table fallback) */
    reset_config();
    INIT_LIST_HEAD(&remote_nodes);
    init_local(&ln2g, "FTTR", 1, 2437, true);
    init_local(&ln5g, "FTTR", 2, 5220, true);
    mock_locals[0] = &ln2g; mock_locals[1] = &ln5g; mock_n_locals = 2;
    memset(&s, 0, sizeof(s)); INIT_LIST_HEAD(&s.nodes); INIT_LIST_HEAD(&s.measurements);
    memset(&si2g, 0, sizeof(si2g));
    si2g.node = &ln2g.node; si2g.sta = &s;
    si2g.connected = STA_CONNECTED; si2g.connected_since = 50000;
    si2g.signal = -55; si2g.bss_transition = true;
    si2g.band_steering.legacy_authorized = true;
    si2g.band_steering.link_confirmed = true;
    list_add(&si2g.list, &s.nodes);
    list_add(&si2g.node_list, &ln2g.node.sta_info);

    si2g.rrm = 0x73; /* Active + Passive + Table -> prefers Active (1) */
    assert(usteer_sta_select_beacon_measurement_mode(&si2g) == BEACON_MEASUREMENT_ACTIVE);
    si2g.rrm = 0x53; /* Passive + Table -> falls back to Passive (0) */
    assert(usteer_sta_select_beacon_measurement_mode(&si2g) == BEACON_MEASUREMENT_PASSIVE);
    si2g.rrm = 0x43; /* macOS en0 live cap (Table only) -> falls back to Table (2) */
    assert(usteer_sta_select_beacon_measurement_mode(&si2g) == BEACON_MEASUREMENT_TABLE);
    si2g.rrm = 0x03; /* Link + Neighbor only, no Beacon -> -1 */
    assert(usteer_sta_select_beacon_measurement_mode(&si2g) == -1);

    /* Live macOS 0x43 flow: triggers Table (mode=2) scan, waits 1.5s, falls back cleanly on no report */
    si2g.rrm = 0x43;
    usteer_fttr_roam_check(&ln2g);
    assert(scan_calls == 1 && last_scan_mode == BEACON_MEASUREMENT_TABLE && btm_calls == 0);
    current_time += 500;
    usteer_fttr_roam_check(&ln2g);
    assert(btm_calls == 0);
    current_time += 1100; /* >= 1500ms timeout -> co-located fallback steers 2.4G->5G */
    usteer_fttr_roam_check(&ln2g);
    assert(btm_calls == 1 && last_btm_target == &ln5g.node && roam_stats.btm_2g_to_5g == 1);

    /* 10. Standalone mode (no usable remote peers): weak_link NEVER triggers 102.4ms 802.11k scans */
    reset_config();
    INIT_LIST_HEAD(&remote_nodes);
    init_local(&ln2g, "FTTR", 1, 2437, true);
    init_local(&ln5g, "FTTR", 2, 5220, true);
    mock_locals[0] = &ln2g; mock_locals[1] = &ln5g; mock_n_locals = 2;
    memset(&s, 0, sizeof(s)); INIT_LIST_HEAD(&s.nodes); INIT_LIST_HEAD(&s.measurements);
    memset(&si5g, 0, sizeof(si5g));
    si5g.node = &ln5g.node; si5g.sta = &s;
    si5g.connected = STA_CONNECTED; si5g.connected_since = 50000;
    si5g.signal = -73; /* weak_link on 5G (< -70) */
    si5g.bss_transition = true; si5g.rrm = 0x73; /* Active + Passive + Table */
    si5g.band_steering.legacy_authorized = true;
    si5g.band_steering.link_confirmed = true;
    list_add(&si5g.list, &s.nodes);
    list_add(&si5g.node_list, &ln5g.node.sta_info);
    for (int i = 0; i < 10; i++) {
        usteer_fttr_roam_check(&ln5g);
        current_time += 10000;
    }
    assert(scan_calls == 0 && btm_calls == 0 && !si5g.fttr_scan_pending);

    /* Remote AP on a different SSID or overloaded does not count as usable roaming peer */
    static struct usteer_remote_node rn_other, rn_busy;
    init_remote(&rn_other, "OTHER", 4, 5220);
    init_remote(&rn_busy, "FTTR", 5, 5220);
    rn_busy.node.load = 85; /* >= roam_load_limit (80) */
    list_add(&rn_other.list, &remote_nodes);
    list_add(&rn_busy.list, &remote_nodes);
    usteer_fttr_roam_check(&ln5g);
    current_time += 15000;
    usteer_fttr_roam_check(&ln5g);
    assert(scan_calls == 0 && btm_calls == 0);

    /* 11. Multi-AP weak_link exponential backoff (10s -> 20s -> 40s -> 80s -> 160s -> 300s) */
    reset_config();
    INIT_LIST_HEAD(&remote_nodes);
    init_local(&ln5g, "FTTR", 2, 5220, true);
    init_remote(&rn5g, "FTTR", 3, 5220);
    mock_locals[0] = &ln5g; mock_n_locals = 1;
    list_add(&rn5g.list, &remote_nodes);
    memset(&s, 0, sizeof(s)); INIT_LIST_HEAD(&s.nodes); INIT_LIST_HEAD(&s.measurements);
    memset(&si5g, 0, sizeof(si5g));
    si5g.node = &ln5g.node; si5g.sta = &s;
    si5g.connected = STA_CONNECTED; si5g.connected_since = 50000;
    si5g.signal = -73; /* weak_link on 5G (< -70) */
    si5g.bss_transition = true; si5g.rrm = 0x73;
    si5g.band_steering.legacy_authorized = true;
    si5g.band_steering.link_confirmed = true;
    list_add(&si5g.list, &s.nodes);
    list_add(&si5g.node_list, &ln5g.node.sta_info);
    memset(&mr_rem, 0, sizeof(mr_rem));
    mr_rem.node = &rn5g.node; mr_rem.rcpi = 70; mr_rem.rsni = 255; /* -75 dBm (not better) */
    list_add(&mr_rem.sta_list, &s.measurements);

    const uint64_t expected_wait[5] = { 20000, 40000, 80000, 160000, 300000 };
    for (int step = 0; step < 5; step++) {
        /* Trigger scan #(step+1) */
        usteer_fttr_roam_check(&ln5g);
        assert(scan_calls == step + 1 && si5g.fttr_scan_pending);
        /* Weak report completes scan -> increments streak and arms backoff */
        current_time += 500;
        mr_rem.timestamp = current_time;
        usteer_fttr_roam_check(&ln5g);
        assert(!si5g.fttr_scan_pending && btm_calls == 0);
        assert(si5g.fttr_scan_empty_streak == (uint8_t)(step + 1));
        /* 1s before backoff expires -> NO scan */
        current_time += expected_wait[step] - 1000;
        usteer_fttr_roam_check(&ln5g);
        assert(scan_calls == step + 1);
        /* Advance final 1s so next iteration triggers at exact backoff interval */
        current_time += 1000;
    }
    /* Scan #6 at 300s cap -> strong remote AP (-58 dBm) steers & resets streak */
    usteer_fttr_roam_check(&ln5g);
    assert(scan_calls == 6 && si5g.fttr_scan_pending);
    current_time += 500;
    mr_rem.timestamp = current_time;
    mr_rem.rcpi = 104; mr_rem.rsni = 255; /* (104/2)-110 = -58 dBm (+15 dB >= +10 delta) */
    usteer_fttr_roam_check(&ln5g);
    assert(btm_calls == 1 && last_btm_target == &rn5g.node &&
           roam_stats.btm_cross_ap == 1 && si5g.fttr_scan_empty_streak == 0);

    return 0;
}
'''


class UsteerFTTRPolicyTests(unittest.TestCase):
    def test_patch101_policy_and_fdb_eviction(self):
        patch_text = PATCH101.read_text()
        policy_sec = extract_added_section(patch_text, 'policy.c')
        sta_sec = extract_added_section(patch_text, 'sta.c')
        ubus_sec = extract_added_section(patch_text, 'ubus.c')
        # Verify ubus.c passes selected mode (Active/Passive/Table) instead of hardcoding ACTIVE
        self.assertIn('+	mode = usteer_sta_select_beacon_measurement_mode(si);', ubus_sec)
        self.assertIn('+	blobmsg_add_u32(&b, "mode", (uint32_t) mode);', ubus_sec)
        # Extract fixed has_better_load + actual sta.c mode selector + new FTTR policy & FDB eviction
        hbl = (
            'static bool has_better_load(struct usteer_node *node_cur, struct usteer_node *node_new) {\n'
            '    return below_load_threshold(node_cur) && !below_load_threshold(node_new);\n'
            '}\n'
        )
        self.assertIn('+	return below_load_threshold(node_cur) && !below_load_threshold(node_new);', policy_sec)
        self.assertIn('+	    !has_better_load(new_node, current_node))', policy_sec)
        mode_sel = extract_added_lines_after(sta_sec, '+int\n+usteer_sta_select_beacon_measurement_mode(')
        mode_sel = mode_sel.split('\nbool\nusteer_sta_supports_link_measurement', 1)[0] + '\n'
        fttr_code = extract_added_lines_after(policy_sec, '+const char *usteer_roam_reason_str(')
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(
                ['cc', '-std=gnu99', '-O2', '-Wall', '-Werror', '-x', 'c', '-', '-o', 'fixture'],
                text=True,
                input=PRELUDE + hbl + mode_sel + fttr_code + MAIN,
                cwd=folder,
                check=True,
            )
            subprocess.run(['./fixture'], cwd=folder, check=True)


if __name__ == '__main__':
    unittest.main()
