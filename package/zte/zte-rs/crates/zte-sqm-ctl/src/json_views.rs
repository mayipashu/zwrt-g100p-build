// SPDX-License-Identifier: GPL-2.0-only
//! Exact RFC 8259 JSON views consumed by LuCI (`zte-sqm.js`, `status/apps.js`, `zte_apps_card.lua`):
//! `status`, `mac-snap`, `connections`, and `app-limit list`.

use std::fmt::Write as _;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::raw::c_void;
use std::str::FromStr;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{cstr_from_buf, IPPROTO_TCP, IPPROTO_UDP};
use zte_sys::uapi_npu::{
    zte_npu_clients_resp, zte_npu_flow_record, zte_npu_flows_req, zte_npu_qos_status,
    zte_npu_sqm_app_hit, zte_npu_sqm_audit_rec, zte_npu_sqm_client_entry,
    zte_npu_sqm_flow_cap_entry, zte_npu_sqm_mac_rec, zte_npu_sqm_mac_rule_rec,
    zte_npu_sqm_mac_snap_req, zte_npu_sqm_port_entry, zte_npu_sqm_snap_req, zte_npu_sqm_wl_entry,
    ZTE_NPU_CTL_IOC_DUMP_FLOWS, ZTE_NPU_CTL_IOC_GET_CLIENTS, ZTE_NPU_CTL_IOC_GET_QOS_STATUS,
    ZTE_NPU_CTL_IOC_SQM_MAC_SNAP, ZTE_NPU_CTL_IOC_SQM_SNAP, ZTE_NPU_CTL_MAX_CLIENTS,
    ZTE_NPU_CTL_MAX_FLOWS_BATCH, ZTE_NPU_CTL_VERSION, ZTE_NPU_FLOW_F_HAS_STAT,
    ZTE_NPU_FLOW_F_IN_DDR, ZTE_NPU_FLOW_F_POLICE_SET, ZTE_NPU_FLOW_F_STAT_SHARED,
    ZTE_NPU_QOS_F_QUEUE_SPLIT, ZTE_NPU_QOS_F_SQM_ENABLED, ZTE_NPU_QOS_MAX_SCHEDS,
    ZTE_NPU_QOS_MAX_SHAPERS,
    ZTE_NPU_SQM_MAC_SLOTS_48, ZTE_NPU_SQM_MAX_APPHIT_BATCH,
    ZTE_NPU_SQM_MAX_AUDIT_BATCH, ZTE_NPU_SQM_MAX_MPOL_BATCH, ZTE_NPU_SQM_RULE_APPS_MAX,
};

use crate::actions::EFFECTIVE_POLICY_PATH;
use crate::hist::{
    hist_query_range, parse_ymd, write_history_meta_json, write_mac_apps_cat_json,
    SQM_HIST_MAX_MACS,
};
use crate::io_adapter::{box_zeroed, vec_zeroed, write_atomic, CtlIo};
use crate::oaf::{load_oaf_catalog_tmpfs, oaf_cat_name, OafCatalog, ZTE_CUSTOM_OAF_DEFAULT_PATH};
use crate::parse::{
    audit_event_str, build_npu_tuple_key, count_custom_oaf_lines_text, decode_sqm_ct_mark,
    fnv1a_conn_hash, format_family_addr, format_ipv4_be, format_mac_str, is_private_lan_addr,
    learn_reason_str, mac_pol_state_str, parse_arp_text, parse_autorate_state,
    parse_dhcp_leases_text, parse_ipv6_neigh_text, parse_nft_rule_hits, parse_weights_str,
    valid_ifname, ArpEntry, LeaseEntry, RuleHit, AF_INET6_U8, COUNTER_KEYS, DEFAULT_WEIGHTS,
};
use crate::policy::{collect_uci_app_limits, collect_uci_mac_policies_all_with_leases};
use crate::topology::collect_wan_phys_ports;
use crate::uci::UciDoc;

pub const AUTORATE_STATE_PATH: &str = "/var/run/sqm-npu-autorate.state";
pub const CONN_PREV_PATH: &str = "/tmp/sqm-npu-conn.prev";
pub const DHCP_LEASES_PATH: &str = "/tmp/dhcp.leases";
pub const SQM_UCI_PATH: &str = "/etc/config/sqm-npu";

pub fn load_arp_table(io: &dyn CtlIo, cap: usize) -> Vec<ArpEntry> {
    let p = io.resolve_path("/proc/net/arp");
    match fs::read_to_string(p) {
        Ok(text) => parse_arp_text(&text, cap),
        Err(_) => Vec::new(),
    }
}

pub fn load_dhcp_leases(io: &dyn CtlIo, cap: usize) -> Vec<LeaseEntry> {
    let p = io.resolve_path(DHCP_LEASES_PATH);
    match fs::read_to_string(p) {
        Ok(text) => parse_dhcp_leases_text(&text, cap),
        Err(_) => Vec::new(),
    }
}

pub fn load_ipv6_neigh(io: &dyn CtlIo, cap: usize) -> Vec<ArpEntry> {
    if io.root_prefix().is_some() {
        let p = io.resolve_path("/tmp/sqm-npu-neigh6.txt");
        return match fs::read_to_string(p) {
            Ok(text) => parse_ipv6_neigh_text(&text, cap),
            Err(_) => Vec::new(),
        };
    }
    let ip_bin = if io.path_executable("/sbin/ip") {
        "/sbin/ip"
    } else if io.path_executable("/usr/sbin/ip") {
        "/usr/sbin/ip"
    } else {
        return Vec::new();
    };
    match io.exec_capture(&[ip_bin, "-6", "neigh", "show"]) {
        Ok(text) => parse_ipv6_neigh_text(&text, cap),
        Err(_) => Vec::new(),
    }
}

fn collect_nft_rule_hits(io: &dyn CtlIo, cap: usize) -> Vec<RuleHit> {
    if io.root_prefix().is_some() || !io.path_executable("/usr/sbin/nft") {
        return Vec::new();
    }
    match io.exec_capture(&["/usr/sbin/nft", "list", "table", "inet", "zte_sqm"]) {
        Ok(text) => parse_nft_rule_hits(&text, cap),
        Err(_) => Vec::new(),
    }
}

pub fn append_host_limits_json(
    jw: &mut JsonWriter,
    io: &dyn CtlIo,
    cl_resp: &zte_npu_clients_resp,
) {
    let arps = load_arp_table(io, 256);
    let uci_doc = UciDoc::load(io, SQM_UCI_PATH).ok();

    jw.begin_arr();
    let cnt = (cl_resp.count as usize).min(ZTE_NPU_CTL_MAX_CLIENTS);
    for ce in &cl_resp.entries[..cnt] {
        let mac_s = format_mac_str(&ce.mac);
        let mut ip_s = arps
            .iter()
            .find(|a| a.mac == ce.mac)
            .map(|a| a.ip.clone())
            .unwrap_or_default();
        if ip_s.is_empty() {
            if let Some(ref doc) = uci_doc {
                for s in &doc.secs {
                    if s.stype == "host_limit" && s.get("mac", "").eq_ignore_ascii_case(&mac_s) {
                        ip_s = s.get("ip", "").to_string();
                        break;
                    }
                }
            }
        }
        jw.begin_obj();
        jw.kv_str("mac", &mac_s);
        jw.kv_str("ip", &ip_s);
        jw.kv_u64("slot", ce.slot as u64);
        jw.kv_bool("programmed", ce.programmed != 0);
        jw.kv_u64("up_kbps", ce.upload_bps.saturating_mul(8) / 1000);
        jw.kv_u64("down_kbps", ce.download_bps.saturating_mul(8) / 1000);
        jw.kv_u64("burst_bytes", ce.burst_bytes as u64);
        jw.end_obj();
    }
    jw.end_arr();
}

pub fn append_flow_caps_json(
    jw: &mut JsonWriter,
    app_cat: &OafCatalog,
    fcaps: &[zte_npu_sqm_flow_cap_entry],
) {
    jw.begin_arr();
    for fc in fcaps {
        let has_peer_ip = (fc.has_peer & 1) != 0;
        let any_lan = (fc.has_peer & 2) != 0;
        let has_mac = (fc.has_peer & 4) != 0;
        let pstr = if fc.proto == IPPROTO_TCP as u8 {
            "tcp"
        } else if fc.proto == IPPROTO_UDP as u8 {
            "udp"
        } else {
            "any"
        };
        let fam_s = if any_lan {
            "dual"
        } else if fc.family == AF_INET6_U8 {
            "ipv6"
        } else {
            "ipv4"
        };

        let mut mac_s = String::new();
        let lan_s = if has_mac {
            mac_s = format_mac_str(&fc.mac);
            format!("mac:{mac_s}")
        } else if any_lan {
            "any".to_string()
        } else {
            format_family_addr(fc.family, &fc.lan_addr)
        };
        let peer_s = if has_peer_ip && !any_lan {
            format_family_addr(fc.family, &fc.peer_addr)
        } else {
            "any".to_string()
        };

        let app_display = if fc.app_id > 0 {
            let res = app_cat.resolve_label(fc.app_id, fc.cat_id, None);
            if !res.full_label.is_empty() {
                res.full_label
            } else {
                res.app_name
            }
        } else if fc.cat_id > 0 && fc.cat_id <= 12 {
            format!("{}（整类）", oaf_cat_name(fc.cat_id))
        } else {
            String::new()
        };

        jw.begin_obj();
        jw.kv_u64("id", fc.id as u64);
        jw.kv_str("scope", if fc.scope == 0 { "flow" } else { "group" });
        jw.kv_str("family", fam_s);
        jw.kv_str("proto", pstr);
        jw.kv_str("lan", &lan_s);
        jw.kv_str("mac", &mac_s);
        jw.kv_u64("lport", fc.lport as u64);
        jw.kv_str("peer", &peer_s);
        jw.kv_u64("pport", fc.pport as u64);
        jw.kv_u64("cat_id", fc.cat_id as u64);
        jw.kv_u64("app_id", fc.app_id as u64);
        jw.kv_str("app_name", &app_display);
        jw.kv_u64("up_kbps", fc.up_kbps);
        jw.kv_u64("down_kbps", fc.down_kbps);
        jw.kv_u64("flows", fc.flows as u64);
        jw.kv_u64("ttl_s", fc.ttl_s as u64);
        jw.end_obj();
    }
    jw.end_arr();
}

pub fn append_app_limits_json(
    jw: &mut JsonWriter,
    io: &dyn CtlIo,
    app_cat: &OafCatalog,
    opt_doc: Option<&UciDoc>,
    fcaps: &[zte_npu_sqm_flow_cap_entry],
) {
    let owned_doc;
    let doc = match opt_doc {
        Some(d) => Some(d),
        None => {
            owned_doc = UciDoc::load(io, SQM_UCI_PATH).ok();
            owned_doc.as_ref()
        }
    };
    let alims = doc.map(collect_uci_app_limits).unwrap_or_default();

    jw.begin_arr();
    for al in &alims {
        let mac_s = if al.has_mac {
            format_mac_str(&al.mac)
        } else {
            String::new()
        };
        let (cid, mut app_n, full_n) = if al.app_id > 0 {
            let res = app_cat.resolve_label(al.app_id, al.cat_id, None);
            (res.cat_id, res.app_name, res.full_label)
        } else {
            let cn = oaf_cat_name(al.cat_id).to_string();
            let fl = format!("{cn}（整类）");
            (al.cat_id, cn, fl)
        };
        if !al.name.is_empty() {
            app_n = al.name.clone();
        }

        let mut bound_flows = 0u32;
        let mut cap_id = 0u32;
        for fc in fcaps {
            let fc_mac = (fc.has_peer & 4) != 0;
            if fc_mac != al.has_mac {
                continue;
            }
            if fc_mac && fc.mac != al.mac {
                continue;
            }
            if (al.app_id > 0 && fc.app_id == al.app_id)
                || (al.app_id == 0 && fc.app_id == 0 && fc.cat_id == al.cat_id)
            {
                bound_flows = fc.flows;
                cap_id = fc.id;
                break;
            }
        }

        jw.begin_obj();
        jw.kv_str("id", &al.sec_id);
        jw.kv_u64("cap_id", cap_id as u64);
        jw.kv_u64("app_id", al.app_id as u64);
        jw.kv_u64("cat_id", cid as u64);
        jw.kv_str("cat_name", oaf_cat_name(cid));
        jw.kv_str("app_name", &app_n);
        jw.kv_str("label", if !full_n.is_empty() { &full_n } else { &app_n });
        jw.kv_str("mac", &mac_s);
        jw.kv_u64("up_kbps", al.up_kbps as u64);
        jw.kv_u64("down_kbps", al.down_kbps as u64);
        jw.kv_u64("flows", bound_flows as u64);
        jw.end_obj();
    }
    jw.end_arr();
}

pub fn cmd_status_json(io: &dyn CtlIo) -> i32 {
    const WL_CAP: usize = 128;
    const FCAP_CAP: usize = 256;
    const CLI_CAP: usize = 128;
    const PORT_CAP: usize = 256;

    let mut qst = box_zeroed::<zte_npu_qos_status>();
    let mut snap = box_zeroed::<zte_npu_sqm_snap_req>();
    let mut cl_resp = box_zeroed::<zte_npu_clients_resp>();
    let mut wls = vec_zeroed::<zte_npu_sqm_wl_entry>(WL_CAP);
    let mut hits = vec_zeroed::<zte_npu_sqm_app_hit>(ZTE_NPU_SQM_MAX_APPHIT_BATCH);
    let mut fcaps = vec_zeroed::<zte_npu_sqm_flow_cap_entry>(FCAP_CAP);
    let mut cls = vec_zeroed::<zte_npu_sqm_client_entry>(CLI_CAP);
    let mut pts = vec_zeroed::<zte_npu_sqm_port_entry>(PORT_CAP);

    qst.version = ZTE_NPU_CTL_VERSION;
    let qos_ok = io
        .ctl_call(
            ZTE_NPU_CTL_IOC_GET_QOS_STATUS,
            &mut *qst as *mut _ as *mut c_void,
            false,
        )
        .is_ok();

    snap.version = ZTE_NPU_CTL_VERSION;
    snap.max_whitelist = WL_CAP as u32;
    snap.whitelist_ptr = wls.as_mut_ptr() as u64;
    snap.max_app_hits = ZTE_NPU_SQM_MAX_APPHIT_BATCH as u32;
    snap.app_hits_ptr = hits.as_mut_ptr() as u64;
    snap.max_flow_caps = FCAP_CAP as u32;
    snap.flow_caps_ptr = fcaps.as_mut_ptr() as u64;
    snap.max_clients = CLI_CAP as u32;
    snap.clients_ptr = cls.as_mut_ptr() as u64;
    snap.max_ports = PORT_CAP as u32;
    snap.ports_ptr = pts.as_mut_ptr() as u64;
    let snap_ok = io
        .ctl_call(
            ZTE_NPU_CTL_IOC_SQM_SNAP,
            &mut *snap as *mut _ as *mut c_void,
            false,
        )
        .is_ok();
    let avail = qos_ok && snap_ok;

    cl_resp.version = ZTE_NPU_CTL_VERSION;
    let _ = io.ctl_call(
        ZTE_NPU_CTL_IOC_GET_CLIENTS,
        &mut *cl_resp as *mut _ as *mut c_void,
        false,
    );

    let app_cat = load_oaf_catalog_tmpfs(io);

    let mut weights = DEFAULT_WEIGHTS;
    let mut strict_q0 = false;
    if let Ok(uci_doc) = UciDoc::load(io, SQM_UCI_PATH) {
        if let Some(wan_sec) = uci_doc.find_named(Some("wan"), Some("wan")) {
            let (w, _) = parse_weights_str(wan_sec.get_opt("wan_weights"));
            weights = w;
            strict_q0 = wan_sec.get_bool("strict_q0", false);
        }
    }

    let snap_wan_dev = cstr_from_buf(&snap.wan_dev);
    let mut wan_phys = String::new();
    if !snap_wan_dev.is_empty() && snap_wan_dev != "auto" && !snap_wan_dev.starts_with("pppoe-") {
        wan_phys = snap_wan_dev.split('.').next().unwrap_or("").to_string();
    }
    if wan_phys.is_empty() {
        let scnt = (qst.shaper_count as usize).min(ZTE_NPU_QOS_MAX_SHAPERS);
        for sh in &qst.shapers[..scnt] {
            let ifn = cstr_from_buf(&sh.ifname);
            if sh.queue >= 8 && !ifn.starts_with("lan") && !ifn.is_empty() {
                wan_phys = ifn.to_string();
                break;
            }
        }
    }
    if wan_phys.is_empty() {
        let wreq = collect_wan_phys_ports(io);
        if wreq.count > 0 {
            let first = cstr_from_buf(&wreq.ifnames[0]);
            if valid_ifname(first) {
                wan_phys = first.to_string();
            }
        }
    }

    let sched_cnt = (qst.sched_count as usize).min(ZTE_NPU_QOS_MAX_SCHEDS);
    if sched_cnt > 0 {
        let mut sc = &qst.scheds[0];
        for cand in &qst.scheds[..sched_cnt] {
            let ifn = cstr_from_buf(&cand.ifname);
            let match_phys = !wan_phys.is_empty() && ifn == wan_phys;
            let match_pfx = !snap_wan_dev.is_empty()
                && ifn.len() >= 3
                && snap_wan_dev.len() >= 3
                && ifn.as_bytes()[..3] == snap_wan_dev.as_bytes()[..3];
            if match_phys || match_pfx {
                sc = cand;
                break;
            }
        }
        for q in 0..8 {
            if sc.weights[q] > 0 {
                weights[q] = sc.weights[q];
            }
        }
        strict_q0 = sc.strict_queue == 0;
    }

    let custom_lines = fs::read_to_string(io.resolve_path(ZTE_CUSTOM_OAF_DEFAULT_PATH))
        .map(|t| count_custom_oaf_lines_text(&t))
        .unwrap_or(0);
    let rhits = collect_nft_rule_hits(io, 64);

    let ar = fs::read_to_string(io.resolve_path(AUTORATE_STATE_PATH))
        .map(|t| parse_autorate_state(&t))
        .unwrap_or_default();

    let cap_max = if snap.cap_buckets_max != 0 {
        snap.cap_buckets_max
    } else if qst.plcr_buckets != 0 {
        qst.plcr_buckets
    } else {
        2028
    };

    let mut jw = JsonWriter::with_capacity(8192);
    jw.begin_obj();
    jw.kv_bool("available", avail);
    jw.kv_bool("qos_available", qos_ok);
    jw.kv_bool("classifier_available", snap_ok);
    jw.kv_str(
        "experimental_sqm",
        if qos_ok && (qst.flags & ZTE_NPU_QOS_F_SQM_ENABLED) != 0 {
            "Y"
        } else {
            "N"
        },
    );
    jw.kv_bool(
        "queue_split",
        qos_ok && (qst.flags & ZTE_NPU_QOS_F_QUEUE_SPLIT) != 0,
    );

    jw.key_obj("config");
    // Autorate changes live shapers; expose the verified base rates separately.
    if let Ok(effective) = UciDoc::load(io, EFFECTIVE_POLICY_PATH) {
        if let Some(wan) = effective
            .find_named(Some("wan"), Some("wan"))
            .filter(|wan| wan.get_bool("enabled", false))
        {
            jw.kv_u64("effective_upload", wan.get_u32("upload", 0) as u64);
            jw.kv_u64("effective_download", wan.get_u32("download", 0) as u64);
        }
    }
    jw.kv_u64("enabled", snap.enabled as u64);
    jw.kv_u64("sensitivity", snap.sensitivity as u64);
    jw.kv_u64("obs_pkts", snap.obs_pkts as u64);
    jw.kv_u64("fanout_thresh", snap.fanout_thresh as u64);
    jw.kv_u64("ds_bt_mode", snap.ds_bt_mode as u64);
    jw.kv_u64("ds_bt_active", snap.ds_bt_active as u64);
    jw.kv_u64("hi_prio_level", snap.hi_prio_level as u64);
    jw.kv_u64("custom_rules", snap.custom_rules as u64);
    jw.kv_u64("ds_bt_rate_kbps", snap.ds_bt_rate_kbps);
    jw.kv_u64("ds_bulk_rate_kbps", snap.ds_bulk_rate_kbps);
    jw.kv_u64("elephant_mb", snap.elephant_mb);
    jw.kv_u64("port_ttl", snap.port_ttl as u64);
    jw.kv_u64("p2p_ttl", snap.p2p_ttl as u64);
    jw.kv_u64("trust_dscp", snap.trust_dscp as u64);
    jw.kv_u64("wash_dscp_up", snap.wash_dscp_up as u64);
    jw.kv_u64("wash_dscp_down", snap.wash_dscp_down as u64);
    jw.kv_u64("udp_game_max_pps", snap.udp_game_max_pps as u64);
    jw.kv_u64("ack_demote_ratio", snap.ack_demote_ratio as u64);
    jw.kv_u64("domain_rules", snap.domain_rules as u64);
    jw.kv_u64("sig_rules", snap.sig_rules as u64);
    jw.kv_u64("custom_oaf_lines", custom_lines as u64);
    jw.kv_str("wan_dev", if snap_wan_dev.is_empty() { "auto" } else { snap_wan_dev });
    jw.kv_str("wan_phys", &wan_phys);
    jw.kv_i64("active_probes", snap.active_probes as i64);
    jw.kv_u64("probes_max", if snap.probes_max != 0 { snap.probes_max } else { 512 } as u64);
    jw.kv_u64("whitelist_count", snap.whitelist_count as u64);
    jw.kv_u64("learned_ports", snap.learned_ports as u64);
    jw.kv_u64("active_p2p_clients", snap.active_p2p_clients as u64);
    jw.kv_u64("policy_gen", snap.policy_gen as u64);
    jw.kv_u64("flow_caps", snap.flow_caps as u64);
    jw.kv_u64("cap_buckets", snap.cap_buckets as u64);
    jw.kv_u64("cap_buckets_max", cap_max as u64);
    jw.kv_u64("seddr_mb", if snap.seddr_mb != 0 { snap.seddr_mb } else { qst.seddr_mb } as u64);
    jw.kv_u64("port_hw_hits", snap.port_hw_hits);
    jw.kv_bool("strict_q0", strict_q0);
    jw.end_obj();

    jw.key_obj("counters");
    for (i, &k) in COUNTER_KEYS.iter().enumerate() {
        jw.kv_u64(k, snap.counters[i]);
    }
    jw.end_obj();

    jw.key_obj("autorate");
    jw.kv_bool("running", ar.running);
    jw.kv_str("state", &ar.state);
    jw.kv_u64("load_pct", ar.load_pct as u64);
    jw.kv_u64("ul_load_pct", ar.ul_load_pct as u64);
    jw.kv_u64("dl_load_pct", ar.dl_load_pct as u64);
    jw.kv_u64("ach_kbps", ar.ach_kbps as u64);
    jw.kv_u64("ul_kbps", ar.ul_kbps as u64);
    jw.kv_u64("dl_kbps", ar.dl_kbps as u64);
    jw.kv_f64("rtt_ms", ar.rtt_ms, 1);
    jw.kv_f64("base_ms", ar.base_ms, 1);
    jw.kv_f64("delta_ms", ar.delta_ms, 1);
    jw.kv_u64("ul_qlen", ar.ul_qlen as u64);
    jw.kv_u64("dl_qlen", ar.dl_qlen as u64);
    jw.kv_bool("seddr", ar.seddr);
    jw.end_obj();

    jw.key_arr("queues");
    for q in 0..8 {
        jw.begin_obj();
        jw.kv_u64("id", q as u64);
        jw.kv_u64("weight", weights[q] as u64);
        jw.kv_i64("flows", snap.queues[q].flows as i64);
        jw.kv_u64("pkts", snap.queues[q].pkts);
        jw.kv_u64("bytes", snap.queues[q].bytes);
        jw.end_obj();
    }
    jw.end_arr();

    jw.key_arr("shapers");
    let scnt = (qst.shaper_count as usize).min(ZTE_NPU_QOS_MAX_SHAPERS);
    for sh in &qst.shapers[..scnt] {
        jw.begin_obj();
        jw.kv_str("iface", cstr_from_buf(&sh.ifname));
        if sh.queue >= 8 {
            jw.kv_str("queue", "port");
        } else {
            jw.kv_u64("queue", sh.queue as u64);
        }
        jw.kv_bool("applied", sh.applied != 0);
        jw.kv_bool("uncertain", sh.uncertain != 0);
        jw.kv_u64("rate_kbps", sh.rate_kbps as u64);
        jw.kv_u64("cap_raw", sh.cap_raw as u64);
        jw.end_obj();
    }
    jw.end_arr();

    jw.key_arr("clients");
    let out_cli = (snap.out_clients as usize).min(CLI_CAP);
    for c in &cls[..out_cli] {
        let ip_s = format_family_addr(c.family, &c.addr);
        jw.begin_obj();
        jw.kv_str("ip", &ip_s);
        jw.kv_bool("active", c.active != 0);
        jw.kv_str("reason", learn_reason_str(c.reason));
        jw.kv_u64("fanout", c.fanout as u64);
        jw.kv_u64("bt_hits", c.bt_hits as u64);
        jw.kv_u64("ttl_s", c.ttl_s as u64);
        jw.end_obj();
    }
    jw.end_arr();

    jw.key_arr("ports");
    let out_pts = (snap.out_ports as usize).min(PORT_CAP);
    for p in &pts[..out_pts] {
        let ip_s = format_family_addr(p.family, &p.addr);
        jw.begin_obj();
        jw.kv_str("ip", &ip_s);
        jw.kv_u64("port", p.port as u64);
        jw.kv_str("source", learn_reason_str(p.source));
        jw.kv_u64("hits", p.hits as u64);
        jw.kv_u64("ttl_s", p.ttl_s as u64);
        jw.end_obj();
    }
    jw.end_arr();

    jw.key_arr("whitelist");
    let out_wl = (snap.out_whitelist as usize).min(WL_CAP);
    for w in &wls[..out_wl] {
        let ip_s = format_family_addr(w.family, &w.addr);
        jw.val_str(&format!("{ip_s}/{}", w.prefixlen));
    }
    jw.end_arr();

    let out_fc = (snap.out_flow_caps as usize).min(FCAP_CAP);
    jw.key("flow_caps");
    append_flow_caps_json(&mut jw, &app_cat, &fcaps[..out_fc]);

    jw.key("app_limits");
    append_app_limits_json(&mut jw, io, &app_cat, None, &fcaps[..out_fc]);

    jw.key("host_limits");
    append_host_limits_json(&mut jw, io, &cl_resp);

    jw.key_arr("app_hits");
    let out_ah = (snap.out_app_hits as usize).min(ZTE_NPU_SQM_MAX_APPHIT_BATCH);
    for h in &hits[..out_ah] {
        let raw_n = cstr_from_buf(&h.name);
        let res = app_cat.resolve_label(h.app_id, 0, Some(raw_n));
        let kstr = match h.kind {
            2 => "hw_dpi",
            1 => "sig",
            _ => "sni",
        };
        jw.begin_obj();
        jw.kv_str("kind", kstr);
        jw.kv_u64("app_id", h.app_id as u64);
        jw.kv_u64("cat_id", res.cat_id as u64);
        jw.kv_bool("custom", false);
        jw.kv_str("name", &res.full_label);
        jw.kv_u64("queue", (h.queue & 7) as u64);
        jw.kv_u64("hits", h.hits as u64);
        jw.end_obj();
    }
    jw.end_arr();

    jw.key_arr("rule_hits");
    for rh in &rhits {
        jw.begin_obj();
        jw.kv_str("name", &rh.name);
        jw.kv_u64("pkts", rh.pkts);
        jw.kv_u64("bytes", rh.bytes);
        jw.end_obj();
    }
    jw.end_arr();

    // Emit live UCI mac_policy resolution state (hostname Auto-VIP / static MAC / unmatched)
    // directly in `sqm-npu-ctl status` for LuCI `zte-sqm.js` VIP table rendering.
    let status_uci_doc = UciDoc::load(io, "/etc/config/sqm-npu").unwrap_or_default();
    let status_leases = load_dhcp_leases(io, 256);
    let status_uci_pols =
        collect_uci_mac_policies_all_with_leases(&status_uci_doc, &status_leases, 0, 0);
    jw.key_obj("mac_policy");
    jw.key_arr("rules");
    for u in &status_uci_pols {
        let rmac = if u.resolved {
            format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                u.mac[0], u.mac[1], u.mac[2], u.mac[3], u.mac[4], u.mac[5]
            )
        } else {
            String::new()
        };
        jw.begin_obj();
        jw.kv_str("uci_id", &u.sec_id);
        jw.kv_str("name", &u.name);
        jw.kv_str("mode", mac_pol_state_str(u.action));
        jw.kv_u64("target_queue", (u.target_q & 0x07) as u64);
        jw.kv_bool("active", u.resolved);
        jw.kv_str("mac", &u.configured_mac);
        jw.kv_str("hostname", &u.hostname);
        jw.kv_str("resolved_mac", &rmac);
        jw.kv_str("mac_source", u.mac_source);
        jw.end_obj();
    }
    jw.end_arr();
    jw.end_obj();

    jw.end_obj();
    let mut out = jw.into_string();
    out.push('\n');
    io.write_stdout(&out);
    0
}

pub fn cmd_mac_snap_json(io: &dyn CtlIo, args: &[String]) -> i32 {
    let mut start_ymd = 0u32;
    let mut end_ymd = 0u32;
    if let Some(s) = args.get(2).filter(|s| !s.is_empty()) {
        match parse_ymd(s) {
            Some(v) => start_ymd = v,
            None => {
                io.write_stderr(&format!("sqm-npu-ctl: invalid start date '{s}'\n"));
                return 2;
            }
        }
    }
    if let Some(s) = args.get(3).filter(|s| !s.is_empty()) {
        match parse_ymd(s) {
            Some(v) => end_ymd = v,
            None => {
                io.write_stderr(&format!("sqm-npu-ctl: invalid end date '{s}'\n"));
                return 2;
            }
        }
    }

    let mut macs = vec_zeroed::<zte_npu_sqm_mac_rec>(SQM_HIST_MAX_MACS);
    let mut rules = vec_zeroed::<zte_npu_sqm_mac_rule_rec>(ZTE_NPU_SQM_MAX_MPOL_BATCH);
    let mut audits = vec_zeroed::<zte_npu_sqm_audit_rec>(ZTE_NPU_SQM_MAX_AUDIT_BATCH);
    let mut fsnap = box_zeroed::<zte_npu_sqm_snap_req>();
    let mut fcaps = vec_zeroed::<zte_npu_sqm_flow_cap_entry>(256);

    fsnap.version = ZTE_NPU_CTL_VERSION;
    fsnap.max_flow_caps = 256;
    fsnap.flow_caps_ptr = fcaps.as_mut_ptr() as u64;
    let _ = io.ctl_call(
        ZTE_NPU_CTL_IOC_SQM_SNAP,
        &mut *fsnap as *mut _ as *mut c_void,
        false,
    );

    let mut mreq = zte_npu_sqm_mac_snap_req {
        version: ZTE_NPU_CTL_VERSION,
        max_macs: SQM_HIST_MAX_MACS as u32,
        macs_ptr: macs.as_mut_ptr() as u64,
        max_rules: ZTE_NPU_SQM_MAX_MPOL_BATCH as u32,
        rules_ptr: rules.as_mut_ptr() as u64,
        max_audits: ZTE_NPU_SQM_MAX_AUDIT_BATCH as u32,
        audits_ptr: audits.as_mut_ptr() as u64,
        ..Default::default()
    };

    let ok = io
        .ctl_call(
            ZTE_NPU_CTL_IOC_SQM_MAC_SNAP,
            &mut mreq as *mut _ as *mut c_void,
            false,
        )
        .is_ok();
    if !ok {
        let (tz_min, lt) = io.tz_offset_minutes();
        mreq.tz_offset_min = tz_min;
        mreq.cur_wday = lt.wday.max(0) as u16;
        mreq.cur_min_of_day = (lt.hour.max(0) * 60 + lt.min.max(0)) as u32;
        mreq.cur_slot = (mreq.cur_min_of_day / 30) as u16;
    }
    let live_cnt = if ok {
        (mreq.out_macs as usize).min(SQM_HIST_MAX_MACS)
    } else {
        0
    };

    let doc = UciDoc::load(io, SQM_UCI_PATH).ok();
    let (htbl, hmeta) = hist_query_range(io, &macs[..live_cnt], doc.as_ref(), start_ymd, end_ymd);
    let app_cat = load_oaf_catalog_tmpfs(io);
    let leases = load_dhcp_leases(io, 128);
    let arps = load_arp_table(io, 128);

    let mut jw = JsonWriter::with_capacity(16384);
    jw.begin_obj();
    jw.kv_bool("available", ok || !htbl.entries.is_empty());
    jw.kv_i64("tz_offset_min", mreq.tz_offset_min as i64);
    jw.kv_u64("cur_slot", mreq.cur_slot as u64);
    jw.kv_u64("cur_wday", mreq.cur_wday as u64);
    jw.kv_u64("cur_min_of_day", mreq.cur_min_of_day as u64);

    jw.key_arr("categories");
    for c in 0u8..=12 {
        jw.begin_obj();
        jw.kv_u64("id", c as u64);
        jw.kv_str("name", oaf_cat_name(c));
        jw.end_obj();
    }
    jw.end_arr();

    jw.key_arr("clients");
    for mr in htbl.entries.iter().take(SQM_HIST_MAX_MACS) {
        let mac_s = format_mac_str(&mr.mac);
        let mut ip_s = format_ipv4_be(mr.ipv4_be);
        let mut host_s = String::new();

        for l in &leases {
            if l.mac == mr.mac {
                if ip_s.is_empty() {
                    ip_s = l.ip.clone();
                }
                if !l.hostname.is_empty() {
                    host_s = l.hostname.clone();
                }
                break;
            }
        }
        if ip_s.is_empty() {
            if let Some(a) = arps.iter().find(|a| a.mac == mr.mac) {
                ip_s = a.ip.clone();
            }
        }
        if host_s.is_empty() {
            if let Some(ref d) = doc {
                for s in &d.secs {
                    if s.stype == "mac_policy" && s.get("mac", "").eq_ignore_ascii_case(&mac_s) {
                        let nm = s.get("name", "");
                        if !nm.is_empty() {
                            host_s = nm.to_string();
                        }
                        break;
                    }
                }
            }
        }
        if host_s.is_empty() && !mr.hostname.is_empty() {
            host_s = mr.hostname.clone();
        }

        jw.begin_obj();
        jw.kv_str("mac", &mac_s);
        jw.kv_str("ip", &ip_s);
        jw.kv_str("hostname", &host_s);
        jw.kv_str("policy", mac_pol_state_str(mr.policy_state));
        jw.kv_bool("is_p2p", (mr.is_p2p & 1) != 0);
        jw.kv_bool("is_pcdn", (mr.is_p2p & 2) != 0);
        jw.kv_bool("quota_hit", (mr.is_p2p & 4) != 0);
        jw.kv_u64("idle_sec", mr.idle_sec as u64);
        jw.kv_u64("rx_bytes", mr.rx_bytes);
        jw.kv_u64("tx_bytes", mr.tx_bytes);
        jw.kv_u64("rx_pkts", mr.rx_pkts);
        jw.kv_u64("tx_pkts", mr.tx_pkts);
        jw.key_arr("slots");
        for &sb in mr.slot_bytes.iter().take(ZTE_NPU_SQM_MAC_SLOTS_48) {
            jw.val_u64(sb);
        }
        jw.end_arr();
        write_mac_apps_cat_json(&app_cat, mr, &mut jw);
        jw.end_obj();
    }
    jw.end_arr();

    jw.key_arr("rules");
    let uci_pols = doc
        .as_ref()
        .map(|d| {
            collect_uci_mac_policies_all_with_leases(
                d,
                &leases,
                mreq.cur_wday as i32,
                mreq.cur_min_of_day as i32,
            )
        })
        .unwrap_or_default();
    let rcnt = (mreq.out_rules as usize).min(ZTE_NPU_SQM_MAX_MPOL_BATCH);
    for rr in &rules[..rcnt] {
        let mac_s = format_mac_str(&rr.mac);
        let st_s = format!("{:02}:{:02}", rr.start_min / 60, rr.start_min % 60);
        let en_s = format!("{:02}:{:02}", rr.end_min / 60, rr.end_min % 60);
        let matched = uci_pols.iter().find(|u| {
            u.resolved
                && u.mac == rr.mac
                && u.start_min == rr.start_min
                && u.end_min == rr.end_min
                && u.cat_mask == rr.cat_mask
                && u.app_ids[0] == rr.app_ids[0]
        });
        let (rname, rsec, rhost, rsrc) = matched
            .map(|u| (u.name.as_str(), u.sec_id.as_str(), u.hostname.as_str(), u.mac_source))
            .unwrap_or(("", "", "", "static"));

        jw.begin_obj();
        jw.kv_str("mac", &mac_s);
        jw.kv_str("resolved_mac", &mac_s);
        jw.kv_str("hostname", rhost);
        jw.kv_str("mac_source", rsrc);
        jw.kv_str("uci_id", rsec);
        jw.kv_str("name", rname);
        jw.kv_str("mode", mac_pol_state_str(rr.action));
        jw.kv_u64("target_queue", (rr.flags & 0x07) as u64);
        jw.kv_u64("days_mask", rr.days_mask as u64);
        jw.kv_str("start", &st_s);
        jw.kv_str("end", &en_s);
        jw.kv_bool("active", rr.active_now != 0);
        jw.kv_u64("up_kbps", rr.up_kbps);
        jw.kv_u64("down_kbps", rr.down_kbps);
        jw.kv_u64("cat_mask", rr.cat_mask as u64);
        jw.key_arr("cats");
        for c in 1u8..=12 {
            if (rr.cat_mask & (1u16 << c)) != 0 {
                jw.begin_obj();
                jw.kv_u64("id", c as u64);
                jw.kv_str("name", oaf_cat_name(c));
                jw.end_obj();
            }
        }
        jw.end_arr();
        jw.key_arr("apps");
        for &aid in rr.app_ids.iter().take(ZTE_NPU_SQM_RULE_APPS_MAX) {
            if aid == 0 {
                break;
            }
            let res = app_cat.resolve_label(aid, 0, None);
            jw.begin_obj();
            jw.kv_u64("id", aid as u64);
            jw.kv_u64("cat_id", res.cat_id as u64);
            jw.kv_str("name", &res.app_name);
            jw.end_obj();
        }
        jw.end_arr();
        jw.kv_u64("quota_min", rr.quota_min as u64);
        jw.kv_u64("quota_mb", rr.quota_mb as u64);
        jw.kv_u64("used_sec", rr.used_sec as u64);
        jw.kv_u64("used_mb", rr.used_mb as u64);
        jw.kv_bool("quota_hit", (rr.flags & 0x20) != 0);
        jw.kv_bool("quic_fallback", (rr.flags & 0x08) != 0);
        jw.kv_bool("block_doh", (rr.flags & 0x10) != 0);
        jw.end_obj();
    }
    for u in uci_pols.iter().filter(|u| !u.resolved) {
        let st_s = format!("{:02}:{:02}", u.start_min / 60, u.start_min % 60);
        let en_s = format!("{:02}:{:02}", u.end_min / 60, u.end_min % 60);
        jw.begin_obj();
        jw.kv_str("mac", &u.configured_mac);
        jw.kv_str("resolved_mac", "");
        jw.kv_str("hostname", &u.hostname);
        jw.kv_str("mac_source", u.mac_source);
        jw.kv_str("uci_id", &u.sec_id);
        jw.kv_str("name", &u.name);
        jw.kv_str("mode", mac_pol_state_str(u.action));
        jw.kv_u64("target_queue", (u.target_q & 0x07) as u64);
        jw.kv_u64("days_mask", u.days_mask as u64);
        jw.kv_str("start", &st_s);
        jw.kv_str("end", &en_s);
        jw.kv_bool("active", false);
        jw.kv_u64("up_kbps", u.up_kbps as u64);
        jw.kv_u64("down_kbps", u.down_kbps as u64);
        jw.kv_u64("cat_mask", u.cat_mask as u64);
        jw.key_arr("cats");
        jw.end_arr();
        jw.key_arr("apps");
        jw.end_arr();
        jw.kv_u64("quota_min", u.quota_min as u64);
        jw.kv_u64("quota_mb", u.quota_mb as u64);
        jw.kv_u64("used_sec", 0);
        jw.kv_u64("used_mb", 0);
        jw.kv_bool("quota_hit", false);
        jw.kv_bool("quic_fallback", (u.flags & 0x08) != 0);
        jw.kv_bool("block_doh", (u.flags & 0x10) != 0);
        jw.end_obj();
    }
    jw.end_arr();

    let out_fc = (fsnap.out_flow_caps as usize).min(256);
    jw.key("app_limits");
    append_app_limits_json(&mut jw, io, &app_cat, doc.as_ref(), &fcaps[..out_fc]);

    jw.key_arr("audit");
    let acnt = (mreq.out_audits as usize).min(ZTE_NPU_SQM_MAX_AUDIT_BATCH);
    for ar in &audits[..acnt] {
        let mac_s = format_mac_str(&ar.mac);
        let host_s = leases
            .iter()
            .find(|l| l.mac == ar.mac && !l.hostname.is_empty())
            .map(|l| l.hostname.as_str())
            .unwrap_or("");
        let (acid, app_n) = if ar.app_id > 0 {
            let res = app_cat.resolve_label(ar.app_id, ar.cat_id, None);
            (res.cat_id, res.app_name)
        } else if ar.cat_id <= 12 {
            (ar.cat_id, oaf_cat_name(ar.cat_id).to_string())
        } else {
            (ar.cat_id, String::new())
        };
        jw.begin_obj();
        jw.kv_u64("age_sec", ar.age_sec as u64);
        jw.kv_str("mac", &mac_s);
        jw.kv_str("hostname", host_s);
        jw.kv_str("event", audit_event_str(ar.event));
        jw.kv_u64("cat_id", acid as u64);
        jw.kv_str("cat_name", oaf_cat_name(acid));
        jw.kv_u64("app_id", ar.app_id as u64);
        jw.kv_str("app_name", &app_n);
        jw.kv_u64("action_val", ar.action_val as u64);
        jw.kv_u64("value", ar.bytes_or_lim);
        jw.end_obj();
    }
    jw.end_arr();

    write_history_meta_json(&hmeta, &mut jw);

    jw.end_obj();
    let mut out = jw.into_string();
    out.push('\n');
    io.write_stdout(&out);
    0
}

struct ConnPrevSample {
    hash: u64,
    bytes: u64,
    pkts: u64,
    up_bytes: u64,
    down_bytes: u64,
    has_dir: bool,
}

struct ConnItem {
    proto: &'static str,
    family: &'static str,
    src: String,
    dst: String,
    lan_ip: String,
    peer_ip: String,
    sport: u16,
    dport: u16,
    lan_port: u16,
    peer_port: u16,
    hw: &'static str,
    meter: i32,
    queue: u8,
    origin: &'static str,
    bytes: u64,
    up_bytes: u64,
    down_bytes: u64,
    pkts: u64,
    kbps: u64,
    up_kbps: u64,
    down_kbps: u64,
    pps: u64,
    cap_id: u32,
    cap_scope: &'static str,
    cap_up_kbps: u64,
    cap_down_kbps: u64,
    stat_shared: bool,
    hash: u64,
}

fn parse_ip_bytes(is_v6: bool, s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    if is_v6 {
        if let Ok(v6) = Ipv6Addr::from_str(s) {
            out = v6.octets();
        }
    } else if let Ok(v4) = Ipv4Addr::from_str(s) {
        out[0..4].copy_from_slice(&v4.octets());
    }
    out
}

pub fn cmd_connections_json(io: &dyn CtlIo) -> i32 {
    const FCAP_CAP: usize = 256;
    let mut frec = vec_zeroed::<zte_npu_flow_record>(ZTE_NPU_CTL_MAX_FLOWS_BATCH);
    let mut snap = box_zeroed::<zte_npu_sqm_snap_req>();
    let mut fcaps = vec_zeroed::<zte_npu_sqm_flow_cap_entry>(FCAP_CAP);
    let mut cl_resp = box_zeroed::<zte_npu_clients_resp>();

    let mut freq = zte_npu_flows_req {
        version: ZTE_NPU_CTL_VERSION,
        max_records: ZTE_NPU_CTL_MAX_FLOWS_BATCH as u32,
        records_ptr: frec.as_mut_ptr() as u64,
        ..Default::default()
    };
    let _ = io.ctl_call(
        ZTE_NPU_CTL_IOC_DUMP_FLOWS,
        &mut freq as *mut _ as *mut c_void,
        false,
    );

    snap.version = ZTE_NPU_CTL_VERSION;
    snap.max_flow_caps = FCAP_CAP as u32;
    snap.flow_caps_ptr = fcaps.as_mut_ptr() as u64;
    let _ = io.ctl_call(
        ZTE_NPU_CTL_IOC_SQM_SNAP,
        &mut *snap as *mut _ as *mut c_void,
        false,
    );

    cl_resp.version = ZTE_NPU_CTL_VERSION;
    let _ = io.ctl_call(
        ZTE_NPU_CTL_IOC_GET_CLIENTS,
        &mut *cl_resp as *mut _ as *mut c_void,
        false,
    );

    let prev_path = io.resolve_path(CONN_PREV_PATH);
    let mut prev_ts_ns = 0u64;
    let mut prev_arr: Vec<ConnPrevSample> = Vec::new();
    if let Ok(text) = fs::read_to_string(&prev_path) {
        let mut lines = text.lines();
        if let Some(first) = lines.next() {
            if let Ok(ts) = first.trim().parse::<u64>() {
                prev_ts_ns = ts;
            }
        }
        for pline in lines {
            if prev_arr.len() >= 1024 {
                break;
            }
            let parts: Vec<&str> = pline.split_whitespace().collect();
            if parts.len() >= 3 {
                if let (Ok(h), Ok(b), Ok(pk)) = (
                    u64::from_str_radix(parts[0], 16),
                    parts[1].parse::<u64>(),
                    parts[2].parse::<u64>(),
                ) {
                    let has_dir = parts.len() == 5;
                    let ub = if has_dir {
                        parts[3].parse::<u64>().unwrap_or(0)
                    } else {
                        0
                    };
                    let db = if has_dir {
                        parts[4].parse::<u64>().unwrap_or(0)
                    } else {
                        0
                    };
                    prev_arr.push(ConnPrevSample {
                        hash: h,
                        bytes: b,
                        pkts: pk,
                        up_bytes: ub,
                        down_bytes: db,
                        has_dir,
                    });
                }
            }
        }
    }

    let now_ns = io.mono_ns();
    let dt_ms = if prev_ts_ns > 0 && now_ns > prev_ts_ns {
        (now_ns - prev_ts_ns) / 1_000_000
    } else {
        0
    };

    let freq_cnt = (freq.count as usize).min(ZTE_NPU_CTL_MAX_FLOWS_BATCH);
    let out_fc = (snap.out_flow_caps as usize).min(FCAP_CAP);
    let mut conns: Vec<ConnItem> = Vec::new();
    let mut total_ct = 0u32;

    if let Ok(ct_text) = fs::read_to_string(io.resolve_path("/proc/net/nf_conntrack")) {
        for line in ct_text.lines() {
            let is_v6 = line.starts_with("ipv6");
            if !is_v6 && !line.starts_with("ipv4") {
                continue;
            }
            let is_tcp = line.contains(" tcp ");
            let is_udp = !is_tcp && line.contains(" udp ");
            if !is_tcp && !is_udp {
                continue;
            }

            let mut o_src = "";
            let mut o_dst = "";
            let mut r_src = "";
            let mut r_dst = "";
            let mut o_sp = 0u16;
            let mut o_dp = 0u16;
            let mut r_sp = 0u16;
            let mut r_dp = 0u16;
            let mut pk1 = 0u64;
            let mut by1 = 0u64;
            let mut pk2 = 0u64;
            let mut by2 = 0u64;
            let mut mark = 0u32;
            let mut src_seen = 0;
            let mut dst_seen = 0;
            let mut sp_seen = 0;
            let mut dp_seen = 0;
            let mut pk_seen = 0;
            let mut by_seen = 0;
            let ct_hw_offload = line.contains("[HW_OFFLOAD]");
            let ct_sw_offload = line.contains("[OFFLOAD]");

            for tok in line.split_whitespace() {
                if let Some(v) = tok.strip_prefix("src=") {
                    src_seen += 1;
                    if src_seen == 1 {
                        o_src = v;
                    } else if src_seen == 2 {
                        r_src = v;
                    }
                } else if let Some(v) = tok.strip_prefix("dst=") {
                    dst_seen += 1;
                    if dst_seen == 1 {
                        o_dst = v;
                    } else if dst_seen == 2 {
                        r_dst = v;
                    }
                } else if let Some(v) = tok.strip_prefix("sport=") {
                    sp_seen += 1;
                    let pv = v.parse::<u16>().unwrap_or(0);
                    if sp_seen == 1 {
                        o_sp = pv;
                    } else if sp_seen == 2 {
                        r_sp = pv;
                    }
                } else if let Some(v) = tok.strip_prefix("dport=") {
                    dp_seen += 1;
                    let pv = v.parse::<u16>().unwrap_or(0);
                    if dp_seen == 1 {
                        o_dp = pv;
                    } else if dp_seen == 2 {
                        r_dp = pv;
                    }
                } else if let Some(v) = tok.strip_prefix("packets=") {
                    pk_seen += 1;
                    let pv = v.parse::<u64>().unwrap_or(0);
                    if pk_seen == 1 {
                        pk1 = pv;
                    } else if pk_seen == 2 {
                        pk2 = pv;
                    }
                } else if let Some(v) = tok.strip_prefix("bytes=") {
                    by_seen += 1;
                    let bv = v.parse::<u64>().unwrap_or(0);
                    if by_seen == 1 {
                        by1 = bv;
                    } else if by_seen == 2 {
                        by2 = bv;
                    }
                } else if let Some(v) = tok.strip_prefix("mark=") {
                    mark = if let Some(hx) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
                        u32::from_str_radix(hx, 16).unwrap_or(0)
                    } else {
                        v.parse::<u32>().unwrap_or(0)
                    };
                }
            }

            if o_src.is_empty() || o_dst.is_empty() {
                continue;
            }
            total_ct += 1;
            if conns.len() >= 512 {
                continue;
            }

            let oa_s = parse_ip_bytes(is_v6, o_src);
            let oa_d = parse_ip_bytes(is_v6, o_dst);
            let ra_s = if !r_src.is_empty() {
                parse_ip_bytes(is_v6, r_src)
            } else {
                [0u8; 16]
            };
            let ra_d = if !r_dst.is_empty() {
                parse_ip_bytes(is_v6, r_dst)
            } else {
                [0u8; 16]
            };

            let orig_lan = is_private_lan_addr(is_v6, &oa_s)
                || (!is_private_lan_addr(is_v6, &ra_s) && o_sp >= 1024);
            let (lan_ip, lan_port, peer_ip, peer_port) = if orig_lan {
                (o_src.to_string(), o_sp, o_dst.to_string(), o_dp)
            } else {
                (
                    if !r_src.is_empty() { r_src } else { o_dst }.to_string(),
                    if r_sp != 0 { r_sp } else { o_dp },
                    o_src.to_string(),
                    o_sp,
                )
            };

            let (mut queue, origin) = decode_sqm_ct_mark(mark);
            let mut meter = -1i32;
            let mut hw = if ct_hw_offload {
                "npu"
            } else if ct_sw_offload {
                "ft"
            } else {
                "sw"
            };
            let mut stat_shared = false;

            let l4p = if is_tcp {
                IPPROTO_TCP as u8
            } else {
                IPPROTO_UDP as u8
            };
            let k_orig = build_npu_tuple_key(is_v6, l4p, &oa_s, &oa_d, o_sp, o_dp);
            let k_repl = build_npu_tuple_key(is_v6, l4p, &ra_s, &ra_d, r_sp, r_dp);

            let mut hw_orig_pk = 0u64;
            let mut hw_orig_by = 0u64;
            let mut hw_repl_pk = 0u64;
            let mut hw_repl_by = 0u64;
            for fr in &frec[..freq_cnt] {
                let m_orig = fr.key[3..16] == k_orig[3..16];
                let m_repl = !m_orig && !r_src.is_empty() && fr.key[3..16] == k_repl[3..16];
                if m_orig || m_repl {
                    hw = if (fr.flags & ZTE_NPU_FLOW_F_IN_DDR) != 0 {
                        "ddr"
                    } else {
                        "zcam"
                    };
                    queue = (fr.queue & 7) as u8;
                    if (fr.flags & ZTE_NPU_FLOW_F_POLICE_SET) != 0 {
                        meter = fr.meter_bucket as i32;
                    }
                    if (fr.flags & ZTE_NPU_FLOW_F_HAS_STAT) != 0 {
                        if (fr.flags & ZTE_NPU_FLOW_F_STAT_SHARED) != 0 {
                            stat_shared = true;
                        } else if m_orig {
                            hw_orig_pk = hw_orig_pk.saturating_add(fr.packets);
                            hw_orig_by = hw_orig_by.saturating_add(fr.bytes);
                        } else {
                            hw_repl_pk = hw_repl_pk.saturating_add(fr.packets);
                            hw_repl_by = hw_repl_by.saturating_add(fr.bytes);
                        }
                    }
                }
            }

            let orig_pk = pk1.max(hw_orig_pk);
            let repl_pk = pk2.max(hw_repl_pk);
            let orig_by = by1.max(hw_orig_by);
            let repl_by = by2.max(hw_repl_by);
            let up_bytes = if orig_lan { orig_by } else { repl_by };
            let down_bytes = if orig_lan { repl_by } else { orig_by };
            let pkts = orig_pk.saturating_add(repl_pk);
            let bytes = up_bytes.saturating_add(down_bytes);
            let proto_s = if is_tcp { "tcp" } else { "udp" };
            let hash = fnv1a_conn_hash(proto_s, o_src, o_sp, o_dst, o_dp);

            let mut kbps = 0u64;
            let mut up_kbps = 0u64;
            let mut down_kbps = 0u64;
            let mut pps = 0u64;
            if dt_ms >= 200 {
                if let Some(prev) = prev_arr.iter().find(|p| p.hash == hash) {
                    if prev.has_dir {
                        let du = up_bytes.saturating_sub(prev.up_bytes);
                        let dd = down_bytes.saturating_sub(prev.down_bytes);
                        up_kbps = (du.saturating_mul(8)) / dt_ms;
                        down_kbps = (dd.saturating_mul(8)) / dt_ms;
                        kbps = up_kbps.saturating_add(down_kbps);
                    } else {
                        let db = bytes.saturating_sub(prev.bytes);
                        kbps = (db.saturating_mul(8)) / dt_ms;
                        if up_bytes > 0 && down_bytes == 0 {
                            up_kbps = kbps;
                        } else if down_bytes > 0 && up_bytes == 0 {
                            down_kbps = kbps;
                        }
                    }
                    let dp = pkts.saturating_sub(prev.pkts);
                    pps = (dp.saturating_mul(1000)) / dt_ms;
                }
            }

            let lan_bin = parse_ip_bytes(is_v6, &lan_ip);
            let peer_bin = parse_ip_bytes(is_v6, &peer_ip);
            let alen = if is_v6 { 16 } else { 4 };
            let mut cap_id = 0u32;
            let mut cap_scope = "";
            let mut cap_up_kbps = 0u64;
            let mut cap_down_kbps = 0u64;
            for fc in &fcaps[..out_fc] {
                if (fc.has_peer & 2) != 0 {
                    continue;
                }
                let fc_v6 = fc.family == AF_INET6_U8;
                if fc_v6 != is_v6 {
                    continue;
                }
                if fc.proto != 0 && fc.proto != l4p {
                    continue;
                }
                if fc.lan_addr[..alen] != lan_bin[..alen] {
                    continue;
                }
                if (fc.has_peer & 1) != 0 && fc.peer_addr[..alen] != peer_bin[..alen] {
                    continue;
                }
                if fc.lport != 0 && fc.lport != lan_port {
                    continue;
                }
                if fc.pport != 0 && fc.pport != peer_port {
                    continue;
                }
                cap_id = fc.id;
                cap_scope = if fc.scope == 0 { "flow" } else { "group" };
                cap_up_kbps = fc.up_kbps;
                cap_down_kbps = fc.down_kbps;
                if fc.scope == 0 {
                    break;
                }
            }

            conns.push(ConnItem {
                proto: proto_s,
                family: if is_v6 { "ipv6" } else { "ipv4" },
                src: o_src.to_string(),
                dst: o_dst.to_string(),
                lan_ip,
                peer_ip,
                sport: o_sp,
                dport: o_dp,
                lan_port,
                peer_port,
                hw,
                meter,
                queue,
                origin,
                bytes,
                up_bytes,
                down_bytes,
                pkts,
                kbps,
                up_kbps,
                down_kbps,
                pps,
                cap_id,
                cap_scope,
                cap_up_kbps,
                cap_down_kbps,
                stat_shared,
                hash,
            });
        }
    }

    // Save current snapshot for delta kbps calculation on next poll
    {
        let mut pf_buf = String::with_capacity(conns.len() * 48 + 32);
        let _ = writeln!(pf_buf, "{now_ns}");
        for c in &conns {
            let _ = writeln!(
                pf_buf,
                "{:x} {} {} {} {}",
                c.hash, c.bytes, c.pkts, c.up_bytes, c.down_bytes
            );
        }
        let _ = write_atomic(&prev_path, pf_buf.as_bytes(), false);
    }

    conns.sort_by(|a, b| b.kbps.cmp(&a.kbps).then_with(|| b.bytes.cmp(&a.bytes)));

    let c_cat = load_oaf_catalog_tmpfs(io);
    let mut jw = JsonWriter::with_capacity(8192);
    jw.begin_obj();
    jw.kv_u64("total", total_ct as u64);
    jw.kv_u64("hw_zcam", freq.total_zcam as u64);
    jw.kv_u64("hw_ddr", freq.total_ddr as u64);
    jw.kv_u64("cap_buckets", snap.cap_buckets as u64);
    jw.kv_u64(
        "cap_buckets_max",
        if snap.cap_buckets_max != 0 {
            snap.cap_buckets_max
        } else {
            2028
        } as u64,
    );
    jw.key("flow_caps");
    append_flow_caps_json(&mut jw, &c_cat, &fcaps[..out_fc]);
    jw.key("host_limits");
    append_host_limits_json(&mut jw, io, &cl_resp);

    jw.key_arr("connections");
    for c in conns.iter().take(200) {
        jw.begin_obj();
        jw.kv_str("proto", c.proto);
        jw.kv_str("family", c.family);
        jw.kv_str("src", &c.src);
        jw.kv_u64("sport", c.sport as u64);
        jw.kv_str("dst", &c.dst);
        jw.kv_u64("dport", c.dport as u64);
        jw.kv_str("lan_ip", &c.lan_ip);
        jw.kv_u64("lan_port", c.lan_port as u64);
        jw.kv_str("peer_ip", &c.peer_ip);
        jw.kv_u64("peer_port", c.peer_port as u64);
        jw.kv_str("hw", c.hw);
        jw.kv_i64("meter", c.meter as i64);
        jw.kv_u64("queue", c.queue as u64);
        jw.kv_str("origin", c.origin);
        jw.kv_u64("bytes", c.bytes);
        jw.kv_u64("pkts", c.pkts);
        jw.kv_u64("kbps", c.kbps);
        jw.kv_u64("up_kbps", c.up_kbps);
        jw.kv_u64("down_kbps", c.down_kbps);
        jw.kv_u64("pps", c.pps);
        jw.kv_u64("cap_id", c.cap_id as u64);
        jw.kv_str("cap_scope", c.cap_scope);
        jw.kv_u64("cap_up_kbps", c.cap_up_kbps);
        jw.kv_u64("cap_down_kbps", c.cap_down_kbps);
        jw.kv_str("stat_scope", if c.stat_shared { "group" } else { "flow" });
        jw.end_obj();
    }
    jw.end_arr();
    jw.end_obj();

    let mut out = jw.into_string();
    out.push('\n');
    io.write_stdout(&out);
    0
}
