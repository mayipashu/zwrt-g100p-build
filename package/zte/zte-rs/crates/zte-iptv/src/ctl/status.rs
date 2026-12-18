// SPDX-License-Identifier: GPL-2.0-only
//! Status telemetry collector and RFC 8259 JSON serializer for `zte-iptv-ctl`
//! using `zte_sys::json::JsonWriter` (zero BusyBox awk / jshn.sh forks).

use std::fs;
use std::process::{Command, Stdio};

use zte_sys::json::JsonWriter;
use zte_sys::sysfs::{read_text, read_trimmed, resolve_path, sysroot};

use crate::ctl::domain::{
    add_unique_word, is_valid_json_object, parse_kv_value, parse_msd_port, parse_table_id,
    parse_ubus_wan_status,
};
use crate::ctl::sys_ops::{
    build_current_opt60_hex, detect_dsa_reserved_vids, discover_wan_candidates,
    find_br_lan_section, get_active_opt60_hex, get_full_lan_pool, get_section_ports,
    get_tracked_pulled_ports, is_daemon_running, is_executable, resolve_wan_dev, uci_exists,
    uci_get, uci_get_or, uci_get_words, MSD_STATUS_FILE, OMC_STATUS_FILE, STATE_DIR,
};

struct PortInfo {
    name: String,
    present: bool,
    in_iptv: bool,
    operstate: String,
    carrier: i64,
    speed: i64,
    duplex: String,
}

fn read_port_info(name: &str, in_iptv: bool) -> PortInfo {
    let mut info = PortInfo {
        name: name.to_string(),
        present: false,
        in_iptv,
        operstate: "down".to_string(),
        carrier: 0,
        speed: 0,
        duplex: String::new(),
    };
    if resolve_path(&format!("/sys/class/net/{name}")).is_dir() {
        info.present = true;
        if let Some(op) = read_trimmed(&format!("/sys/class/net/{name}/operstate")) {
            if !op.is_empty() {
                info.operstate = op;
            }
        }
        let carrier_val = read_trimmed(&format!("/sys/class/net/{name}/carrier"))
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        info.carrier = if carrier_val > 0 { carrier_val } else { 0 };
        if info.carrier == 1 {
            let speed_val = read_trimmed(&format!("/sys/class/net/{name}/speed"))
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            info.speed = if speed_val > 0 { speed_val } else { 0 };
            info.duplex = read_trimmed(&format!("/sys/class/net/{name}/duplex")).unwrap_or_default();
        }
    }
    info
}

fn read_json_file_or_null(abs_path: &str) -> String {
    if let Some(text) = read_text(abs_path) {
        let single: String = text
            .chars()
            .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
            .collect();
        let trimmed = single.trim();
        if is_valid_json_object(trimmed) {
            return trimmed.to_string();
        }
    }
    "null".to_string()
}

fn run_cmd_stdout(prog: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn query_ip_table_routes(table_id: u16) -> (Option<String>, u64) {
    let tbl_s = table_id.to_string();
    let Some(out) = run_cmd_stdout("ip", &["-4", "route", "show", "table", &tbl_s]) else {
        return (None, 0);
    };
    let mut gw: Option<String> = None;
    let mut cnt: u64 = 0;
    for line in out.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        if toks[0] != "unreachable" {
            cnt += 1;
        }
        if gw.is_none() && toks.len() >= 3 && toks[0] == "default" && toks[1] == "via" {
            gw = Some(toks[2].to_string());
        }
    }
    (gw, cnt)
}

pub fn build_status_json() -> String {
    let offline_sysroot = sysroot().is_some();

    let enabled = uci_get_or("zte_iptv.main.enabled", "0") == "1";
    let mode = uci_get_or("zte_iptv.main.mode", "ipoe_wan_only");
    let auth_type = uci_get_or("zte_iptv.main.auth_type", "none");
    let bridge_ipoe = uci_get_or("zte_iptv.main.bridge_router_ipoe", "0") == "1";
    let bridge_snoop = uci_get_or("zte_iptv.main.bridge_igmp_snooping", "0") == "1";
    let vlan_id = uci_get_or("zte_iptv.main.vlan_id", "45");
    let mcast_vlan = uci_get("zte_iptv.main.mcast_vlan").unwrap_or_default();
    let table_id = parse_table_id(uci_get("zte_iptv.main.ip4table").as_deref());
    let lan_ip = uci_get_or("zte_iptv.main.lan_ipaddr", "192.168.88.1");
    let main_lan_ip_raw = uci_get_or("network.lan.ipaddr", "192.168.1.1");
    let main_lan_ip = main_lan_ip_raw
        .split('/')
        .next()
        .unwrap_or("192.168.1.1")
        .to_string();

    let br_sec = find_br_lan_section().unwrap_or_default();
    let cur_br_ports = get_section_ports(&br_sec);
    let pulled_ports = get_tracked_pulled_ports();
    let full_pool = get_full_lan_pool(if br_sec.is_empty() { None } else { Some(&br_sec) });
    let wan_dev = resolve_wan_dev();
    let wan_cands = discover_wan_candidates();
    let reserved_vids = detect_dsa_reserved_vids();

    let active = uci_exists("network.zte_iptv_br") || uci_exists("network.zte_iptv_wan");

    // br-iptv state
    let mut briptv_present = false;
    let mut briptv_up = false;
    let mut briptv_snooping: u64 = 0;
    let mut briptv_querier: u64 = 0;
    let mut briptv_members: Vec<String> = Vec::new();

    if resolve_path("/sys/class/net/br-iptv").is_dir() {
        briptv_present = true;
        let op = read_trimmed("/sys/class/net/br-iptv/operstate").unwrap_or_default();
        let car = read_trimmed("/sys/class/net/br-iptv/carrier").unwrap_or_default();
        if op == "up" || car == "1" {
            briptv_up = true;
        }
        briptv_snooping = read_trimmed("/sys/class/net/br-iptv/bridge/multicast_snooping")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        briptv_querier = read_trimmed("/sys/class/net/br-iptv/bridge/multicast_querier")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let brif_dir = resolve_path("/sys/class/net/br-iptv/brif");
        if let Ok(entries) = fs::read_dir(&brif_dir) {
            let mut names: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                .collect();
            names.sort();
            for n in names {
                add_unique_word(&mut briptv_members, &n);
            }
        }
    }
    if briptv_members.is_empty() {
        briptv_members = uci_get_words("network.zte_iptv_br.ports");
    }

    // IPoE / WAN status
    let mut opt60_prev = String::new();
    let mut opt60_act = String::new();
    let mut ipoe_up = false;
    let mut ipoe_pending = false;
    let mut ipoe_dev = String::new();
    let mut ipoe_ip = String::new();
    let mut ipoe_mask = String::new();
    let mut ipoe_gw = String::new();
    let mut ipoe_dns: Vec<String> = Vec::new();
    let mut ipoe_uptime: u64 = 0;
    let mut ipoe_lease: u64 = 0;
    let mut opt121_cnt: u64 = 0;
    let mut tbl_route_cnt: u64 = 0;

    if mode != "ipoe_bridge" || bridge_ipoe {
        opt60_prev = build_current_opt60_hex().ok().flatten().unwrap_or_default();
        opt60_act = get_active_opt60_hex();
        if opt60_act.is_empty() {
            opt60_act = opt60_prev.clone();
        }

        if !offline_sysroot {
            if let Some(ubus_raw) =
                run_cmd_stdout("ubus", &["-S", "call", "network.interface.zte_iptv_wan", "status"])
            {
                if let Some(st) = parse_ubus_wan_status(&ubus_raw) {
                    ipoe_up = st.up;
                    ipoe_pending = st.pending;
                    ipoe_dev = st.device;
                    ipoe_uptime = st.uptime;
                    ipoe_ip = st.ipaddr;
                    ipoe_mask = st.mask;
                }
            }
        }

        if auth_type == "static_unauth" && mode != "ipoe_bridge" {
            if ipoe_ip.is_empty() {
                ipoe_ip = uci_get_or("zte_iptv.main.static_ipaddr", "10.254.253.2");
            }
            if ipoe_mask.is_empty() {
                ipoe_mask = "30".to_string();
            }
            if ipoe_gw.is_empty() {
                ipoe_gw = uci_get("zte_iptv.main.static_gateway").unwrap_or_default();
            }
            if resolve_path(&format!("/sys/class/net/{wan_dev}.{vlan_id}")).is_dir() {
                ipoe_up = true;
            }
        } else if let Some(lease_txt) = read_text(&format!("{STATE_DIR}/lease.env")) {
            if ipoe_dev.is_empty() {
                ipoe_dev = parse_kv_value(&lease_txt, "l3_device").unwrap_or_default();
            }
            if ipoe_ip.is_empty() {
                ipoe_ip = parse_kv_value(&lease_txt, "ip").unwrap_or_default();
            }
            if ipoe_mask.is_empty() {
                ipoe_mask = parse_kv_value(&lease_txt, "mask").unwrap_or_default();
            }
            if let Some(rtr) = parse_kv_value(&lease_txt, "router") {
                if let Some(first_gw) = rtr.split_whitespace().next() {
                    ipoe_gw = first_gw.to_string();
                }
            }
            if let Some(dns_s) = parse_kv_value(&lease_txt, "dns") {
                ipoe_dns = dns_s.split_whitespace().map(|s| s.to_string()).collect();
            }
            if let Some(l_s) = parse_kv_value(&lease_txt, "lease") {
                ipoe_lease = l_s.parse().unwrap_or(0);
            }
            if !ipoe_ip.is_empty() {
                ipoe_up = true;
            }
        }

        if !offline_sysroot {
            let (route_gw, route_cnt) = query_ip_table_routes(table_id);
            tbl_route_cnt = route_cnt;
            if ipoe_gw.is_empty() {
                if let Some(g) = route_gw {
                    ipoe_gw = g;
                }
            }
        }

        if ipoe_dev.is_empty() {
            ipoe_dev = format!("{wan_dev}.{vlan_id}");
        }

        if let Some(opt121_txt) = read_text(&format!("{STATE_DIR}/opt121.routes")) {
            opt121_cnt = opt121_txt.lines().count() as u64;
        }
    } else {
        ipoe_dev = format!("{wan_dev}.{vlan_id}");
        if resolve_path(&format!("/sys/class/net/{ipoe_dev}")).is_dir()
            && read_trimmed(&format!("/sys/class/net/{ipoe_dev}/carrier")).as_deref() == Some("1")
        {
            ipoe_up = true;
        }
    }

    let briptv_ip_disp = if mode == "ipoe_route" {
        lan_ip.as_str()
    } else if mode == "ipoe_bridge" && bridge_ipoe {
        ipoe_ip.as_str()
    } else {
        ""
    };

    // Companion Daemon 1: zte-iptv-omcproxy
    let omc_inst = is_executable("/usr/sbin/zte-iptv-omcproxy");
    let omc_en = uci_get_or("zte_omcproxy.main.enabled", "0") == "1";
    let omc_run = is_daemon_running("zte-iptv-omcproxy");
    let omc_up_cfg = uci_get_or("zte_omcproxy.main.uplink", "auto");
    let omc_dl_cfg = {
        let w = uci_get_words("zte_omcproxy.main.downlink");
        if w.is_empty() {
            vec!["lan".to_string()]
        } else {
            w
        }
    };
    let omc_daemon_json = if omc_run {
        read_json_file_or_null(OMC_STATUS_FILE)
    } else {
        "null".to_string()
    };

    // Companion Daemon 2: zte-iptv-msd
    let msd_inst = is_executable("/usr/sbin/zte-iptv-msd");
    let msd_en = uci_get_or("zte_msd.main.enabled", "0") == "1";
    let msd_run = is_daemon_running("zte-iptv-msd");
    let msd_port = parse_msd_port(uci_get("zte_msd.main.port").as_deref());
    let msd_scope = uci_get_or("zte_msd.main.bind_scope", "all");
    let msd_prof = uci_get_or("zte_msd.main.profile", "4k_stable");
    let msd_fcc = uci_get_or("zte_msd.main.enable_fcc", "1") == "1";
    let msd_def_fcc = uci_get("zte_msd.main.default_fcc").unwrap_or_default();
    let msd_rtsp = uci_get_or("zte_msd.main.enable_rtsp", "1") == "1";
    let msd_has_tok = !uci_get("zte_msd.main.token").unwrap_or_default().is_empty();
    let msd_daemon_json = if msd_run {
        read_json_file_or_null(MSD_STATUS_FILE)
    } else {
        "null".to_string()
    };

    // PON datapath hints
    let mut pon_avail = false;
    let mut dp_json = r#"{"service_ready":false,"count":0,"candidates":[]}"#.to_string();
    let mut pon_st_json = "null".to_string();
    if is_executable("/usr/sbin/zte-ponctl") {
        pon_avail = true;
        if !offline_sysroot {
            if let Some(dp_out) = run_cmd_stdout("/usr/sbin/zte-ponctl", &["datapath"]) {
                let t = dp_out.trim();
                if is_valid_json_object(t) {
                    dp_json = t.to_string();
                }
            }
            if let Some(st_out) = run_cmd_stdout("/usr/sbin/zte-ponctl", &["status-json"]) {
                let t = st_out.trim();
                if is_valid_json_object(t) {
                    pon_st_json = t.to_string();
                }
            }
        }
    }

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_bool("enabled", enabled);
    w.kv_bool("active", active);
    w.kv_str("mode", &mode);
    w.kv_str("auth_type", &auth_type);
    w.kv_bool("bridge_router_ipoe", bridge_ipoe);
    w.kv_bool("bridge_igmp_snooping", bridge_snoop);
    w.kv_str("wan_dev", &wan_dev);

    w.key_arr("wan_candidates");
    for c in &wan_cands {
        w.val_str(c);
    }
    w.end_arr();

    w.key_arr("reserved_vids");
    for &v in &reserved_vids {
        w.val_u64(u64::from(v));
    }
    w.end_arr();

    w.kv_str("vlan_id", &vlan_id);
    w.kv_str("mcast_vlan", &mcast_vlan);
    w.kv_u64("ip4table", u64::from(table_id));
    w.kv_str("main_lan_ip", &main_lan_ip);
    w.kv_str("lan_ipaddr", &lan_ip);

    w.key_obj("br_lan");
    w.kv_str("section", &br_sec);
    w.key_arr("current_ports");
    for p in &cur_br_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.key_arr("pulled_ports");
    for p in &pulled_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.key_arr("all_ports");
    for p in &full_pool {
        let in_iptv = pulled_ports.iter().any(|pp| pp == p);
        let pi = read_port_info(p, in_iptv);
        w.begin_obj();
        w.kv_str("name", &pi.name);
        w.kv_bool("present", pi.present);
        w.kv_bool("in_iptv", pi.in_iptv);
        w.kv_str("operstate", &pi.operstate);
        w.kv_i64("carrier", pi.carrier);
        w.kv_i64("speed", pi.speed);
        w.kv_str("duplex", &pi.duplex);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();

    w.key_obj("br_iptv");
    w.kv_bool("present", briptv_present);
    w.kv_bool("up", briptv_up);
    w.kv_u64("igmp_snooping", briptv_snooping);
    w.kv_u64("multicast_querier", briptv_querier);
    w.kv_str("ipaddr", briptv_ip_disp);
    w.key_arr("ports");
    for p in &briptv_members {
        w.val_str(p);
    }
    w.end_arr();
    w.end_obj();

    w.key_obj("ipoe");
    w.kv_bool("up", ipoe_up);
    w.kv_bool("pending", ipoe_pending);
    w.kv_str("device", &ipoe_dev);
    w.kv_str("ipaddr", &ipoe_ip);
    w.kv_str("mask", &ipoe_mask);
    w.kv_str("gateway", &ipoe_gw);
    w.key_arr("dns");
    for d in &ipoe_dns {
        w.val_str(d);
    }
    w.end_arr();
    w.kv_u64("uptime", ipoe_uptime);
    w.kv_u64("lease", ipoe_lease);
    w.kv_u64("opt121_count", opt121_cnt);
    w.kv_u64("table_routes", tbl_route_cnt);
    w.kv_str("opt60_hex", &opt60_prev);
    w.kv_str("opt60_active_hex", &opt60_act);
    w.end_obj();

    w.key_obj("omcproxy");
    w.kv_bool("installed", omc_inst);
    w.kv_bool("enabled", omc_en);
    w.kv_bool("running", omc_run);
    w.kv_str("uplink_cfg", &omc_up_cfg);
    w.key_arr("downlink_cfg");
    for dl in &omc_dl_cfg {
        w.val_str(dl);
    }
    w.end_arr();
    w.kv_raw("daemon", &omc_daemon_json);
    w.end_obj();

    w.key_obj("msd");
    w.kv_bool("installed", msd_inst);
    w.kv_bool("enabled", msd_en);
    w.kv_bool("running", msd_run);
    w.kv_u64("port", u64::from(msd_port));
    w.kv_str("bind_scope", &msd_scope);
    w.kv_str("profile", &msd_prof);
    w.kv_bool("enable_fcc", msd_fcc);
    w.kv_str("default_fcc", &msd_def_fcc);
    w.kv_bool("enable_rtsp", msd_rtsp);
    w.kv_bool("has_token", msd_has_tok);
    w.kv_str("url_lan", &format!("http://{main_lan_ip}:{msd_port}"));
    w.kv_str("url_iptv", &format!("http://{lan_ip}:{msd_port}"));
    w.kv_raw("daemon", &msd_daemon_json);
    w.end_obj();

    w.key_obj("pon");
    w.kv_bool("available", pon_avail);
    w.kv_raw("datapath", &dp_json);
    w.kv_raw("status", &pon_st_json);
    w.end_obj();

    w.end_obj();
    w.into_string()
}
