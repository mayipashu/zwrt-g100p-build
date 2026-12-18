// SPDX-License-Identifier: GPL-2.0-only
//! ZTE ZX279133 NPU hardware acceleration, FullCone NAT, Wi-Fi/WOE & system telemetry helper.

pub mod parsers;
pub mod runtime;

use zte_sys::json::JsonWriter;

use self::parsers::{PeerGroupStats, WifiTelemetry};
use self::runtime::{
    cmd_set_cpufreq, cmd_set_fullcone, cmd_set_offload, cmd_set_tcp_cc, collect_status,
    StatusSnapshot,
};

fn write_opt_bool(w: &mut JsonWriter, k: &str, v: Option<bool>) {
    match v {
        Some(b) => w.kv_bool(k, b),
        None => w.kv_null(k),
    }
}

fn write_opt_u64(w: &mut JsonWriter, k: &str, v: Option<u64>) {
    match v {
        Some(n) => w.kv_u64(k, n),
        None => w.kv_null(k),
    }
}

fn write_opt_rate(w: &mut JsonWriter, k: &str, v: Option<f64>) {
    w.key(k);
    match v {
        Some(val) if val.is_finite() => {
            let s = format!("{val}");
            w.val_raw(&s);
        }
        _ => w.val_null(),
    }
}

fn write_peer_group(w: &mut JsonWriter, k: &str, g: &PeerGroupStats) {
    w.key_obj(k);
    w.kv_u64("seen", g.seen);
    w.kv_u64("requested", g.requested);
    w.kv_u64("hw_free", g.hw_free);
    write_opt_u64(w, "hw_delta", g.hw_delta);
    write_opt_u64(w, "host_delta", g.host_delta);
    w.end_obj();
}

fn write_wifi(w: &mut JsonWriter, wifi: &WifiTelemetry) {
    w.key_obj("wifi");
    w.kv_opt_str("mode", wifi.mode.as_deref());
    write_opt_bool(w, "woe_enabled", wifi.woe_enabled);
    write_opt_u64(w, "stas", wifi.stas);
    write_opt_u64(w, "zcam", wifi.zcam);
    w.key_arr("bands");
    for band in &wifi.bands {
        w.begin_obj();
        write_opt_bool(w, "en", band.en);
        write_opt_u64(w, "batches", band.batches);
        write_opt_u64(w, "hw_free", band.hw_free);
        if let Some(r) = &band.radio {
            w.kv_u64("channel", r.channel);
            write_opt_u64(w, "width_mhz", r.width_mhz);
            w.kv_opt_str("ap_state", r.ap_state.as_deref());
            w.kv_bool("mld", r.mld);
            if let Some(rates) = &r.rates {
                w.kv_u64("authorized", rates.authorized);
                write_opt_rate(w, "up_mbps", rates.up_mbps);
                write_opt_rate(w, "down_mbps", rates.down_mbps);
            } else {
                w.kv_null("authorized");
                w.kv_null("up_mbps");
                w.kv_null("down_mbps");
            }
        }
        w.end_obj();
    }
    w.end_arr();
    if let Some(peers) = &wifi.peers {
        w.key_obj("peers");
        write_peer_group(w, "mlo", &peers.mlo);
        write_peer_group(w, "mld_single", &peers.mld_single);
        write_peer_group(w, "ordinary", &peers.ordinary);
        w.end_obj();
    }
    w.end_obj();
}

pub fn render_status_json(st: &StatusSnapshot) -> String {
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();

    // 1. wifi
    write_wifi(&mut w, &st.wifi);

    // 2. offload
    w.key_obj("offload");
    if st.fw_valid {
        w.kv_bool("flow_offloading", st.fw_sw);
        w.kv_bool("flow_offloading_hw", st.fw_hw);
        w.kv_u64("fullcone", st.fw_fc);
    } else {
        w.kv_null("flow_offloading");
        w.kv_null("flow_offloading_hw");
        w.kv_null("fullcone");
    }
    write_opt_bool(&mut w, "fullcone_active", st.fullcone_active);
    write_opt_bool(&mut w, "ready", st.eth.ready);
    w.kv_i64("api", st.eth.api);
    w.kv_i64("ikey_depth", st.eth.ikey_depth);
    w.kv_i64("stat_depth", st.eth.stat_depth);
    w.kv_i64("age_depth", st.eth.age_depth);
    w.kv_i64("ddr_mb", st.eth.ddr_mb);
    w.kv_i64("zcam_used", st.flows.zcam_used);
    w.kv_i64("hw_flows", st.flows.hw_flows);
    w.kv_i64("pending", st.flows.pending);
    w.kv_i64("error", st.flows.error);
    write_opt_bool(&mut w, "flowtable_hw", st.flowtable_hw);
    if let Some(ct) = &st.conntrack {
        w.kv_u64("conntrack_total", ct.total);
        w.kv_u64("conntrack_offload", ct.offload);
        w.kv_u64("conntrack_hw", ct.hw);
    } else {
        w.kv_null("conntrack_total");
        w.kv_null("conntrack_offload");
        w.kv_null("conntrack_hw");
    }
    w.kv_str("wan_ports", &st.wan_ports);
    w.kv_bool("qos_enabled", st.eth.qos_enabled);
    w.kv_i64("seddr_mb", st.eth.seddr_mb);
    w.kv_i64("plcr_buckets", st.eth.plcr_buckets);
    w.kv_bool("esp_rss", st.eth.esp_rss);
    w.kv_bool("esp_ipv6", st.eth.esp_ipv6);
    w.kv_bool("l2br_armed", st.l2br_armed);
    w.kv_str("tcp_cc", &st.tcp_cc);
    w.kv_str("tcp_available", &st.tcp_avail);
    w.kv_str("zx279201_chip_id", &st.bridge.chip_id);
    write_opt_bool(&mut w, "zx279201_ready", st.bridge.ready);
    write_opt_bool(&mut w, "zx279201_10g_link", st.bridge.link_10g);
    write_opt_bool(&mut w, "zx279201_phy_link", st.bridge.phy_link);
    write_opt_bool(&mut w, "zx279201_2500basex_link", st.bridge.link_2500basex);
    write_opt_u64(&mut w, "zx279201_speed_mbps", st.bridge.speed_mbps);
    w.kv_opt_str("zx279201_duplex", st.bridge.duplex.as_deref());
    write_opt_u64(&mut w, "zcam_capacity", st.flows.zcam_capacity);
    write_opt_bool(&mut w, "mcast_offload", st.mcast.enabled);
    write_opt_u64(&mut w, "mcast_active_groups", st.mcast.active_groups);
    write_opt_u64(&mut w, "mcast_active_acls", st.mcast.active_acls);
    w.end_obj();

    // 3. system
    w.key_obj("system");
    w.kv_bool("cpu_configurable", st.cpu_configurable);
    w.kv_str("cpu_saved_gov", &st.cpu_saved_gov);
    w.kv_str("cpu_saved_min", &st.cpu_saved_min);
    w.kv_str("cpu_saved_max", &st.cpu_saved_max);
    w.kv_i64("cpu_cur_khz", st.cpu_cur_khz);
    w.kv_i64("cpu_min_khz", st.cpu_min_khz);
    w.kv_i64("cpu_max_khz", st.cpu_max_khz);
    w.kv_str("cpu_gov", &st.cpu_gov);
    w.kv_str("cpu_avail_govs", &st.cpu_avail_govs);
    w.kv_str("cpu_avail_freqs", &st.cpu_avail_freqs);
    for (key, temp) in [
        ("temp_cpu_c", &st.temp_cpu_c),
        ("temp_wifi24_c", &st.temp_wifi24_c),
        ("temp_wifi5_c", &st.temp_wifi5_c),
    ] {
        match temp {
            Some(raw_num) => w.kv_raw(key, raw_num),
            None => w.kv_null(key),
        }
    }
    w.kv_u64("mem_total_kb", st.mem.total_kb);
    w.kv_u64("mem_used_kb", st.mem.used_kb);
    w.kv_u64("mem_avail_kb", st.mem.avail_kb);
    w.kv_u64("zram_total_kb", st.mem.zram_total_kb);
    w.kv_u64("zram_used_kb", st.mem.zram_used_kb);
    w.kv_str("load1", &st.load1);
    w.kv_u64("uptime_sec", st.uptime_sec);
    w.end_obj();

    // 4. ports
    w.key_arr("ports");
    for p in &st.ports {
        w.begin_obj();
        w.kv_str("name", p.name);
        w.kv_str("role", p.role);
        w.kv_str("cap", p.cap);
        write_opt_bool(&mut w, "up", p.up);
        w.kv_i64("speed", p.speed);
        w.kv_str("duplex", &p.duplex);
        w.kv_str("operstate", &p.operstate);
        w.kv_u64("rx_bytes", p.rx_bytes);
        w.kv_u64("tx_bytes", p.tx_bytes);
        w.end_obj();
    }
    w.end_arr();

    w.end_obj();
    w.into_string()
}

pub fn run(cli_args: &[String]) -> i32 {
    let sub = cli_args.first().map(|s| s.as_str()).unwrap_or("status");
    let a1 = cli_args.get(1).map(|s| s.as_str()).unwrap_or("");
    let a2 = cli_args.get(2).map(|s| s.as_str()).unwrap_or("");
    let a3 = cli_args.get(3).map(|s| s.as_str()).unwrap_or("");

    match sub {
        "status" => {
            let st = collect_status();
            println!("{}", render_status_json(&st));
            0
        }
        "set-offload" => cmd_set_offload(a1),
        "set-fullcone" => cmd_set_fullcone(a1),
        "set-tcp-cc" => cmd_set_tcp_cc(a1),
        "set-cpufreq" => cmd_set_cpufreq(a1, a2, a3),
        _ => {
            eprintln!("Usage: zte-npu-status {{status|set-offload <0|1>|set-fullcone <0|2>|set-tcp-cc <algorithm>|set-cpufreq <gov|-> [max_khz|-] [min_khz|-]}}");
            1
        }
    }
}
