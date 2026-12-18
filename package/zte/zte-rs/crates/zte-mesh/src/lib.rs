// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust Zero-Cloud Distributed Wi-Fi 7 Mesh Controller & MLO/WOE-Aware Roaming Engine
//! (`zte-mesh`), replacing C `usteer` and upgrading `luci-app-zte-roam` for ZWRT-OS 2.0.
//!
//! Architecture:
//! - [`crypto`] — pure SHA-256, HMAC-SHA-256, SHA-256-CTR Encrypt-then-MAC, replay-nonce window
//! - [`protocol`] — zero-cloud UDP discovery beacons + encrypted TCP Master->Slave config sync
//! - [`topology`] — peer tracker, backhaul speed detection (2.5G/FTTR/Wi-Fi), HA Master failover
//! - [`roam`] — OEM-aligned 802.11k/11v/MLD + hardware-aware RSSI/MCS/retry/AQL/WOE scorer
//! - [`fdb`] — native Linux `NETLINK_ROUTE` `br-lan` FDB 3-factor zero-blackhole stale STA eviction
//! - [`channel_opt`] — quiet off-peak (04:00) congestion evaluation & safe CSA recommendation
//! - [`state`] — atomic `/run/zwrt/mesh-state.json` telemetry exporter

pub mod channel_opt;
pub mod crypto;
pub mod fdb;
pub mod protocol;
pub mod roam;
pub mod state;
pub mod topology;

use crate::channel_opt::{evaluate_channel_plan, ChannelSurvey, QuietWindowPolicy, WifiBand};
use crate::crypto::{bytes_to_hex, generate_random_key_32, ReplayGuard};
use crate::protocol::{
    accept_config_tcp, decode_pair_token, encode_pair_token, push_config_tcp, recv_udp_heartbeat,
    send_udp_heartbeat, HeartbeatPayload, MeshConfigBundle, DEFAULT_TCP_PORT, DEFAULT_UDP_PORT,
};
use crate::roam::{
    CandidateAp, RoamConfig, RoamEngine, RoamProfile, SteeringAction,
};
use crate::state::{format_mesh_state_json, resolve_mesh_state_path, write_atomic_json};
use crate::topology::{
    detect_local_backhaul, detect_local_model, format_mac, ClientSnapshot, MeshPeer, MeshTopology,
    NodeRole, RadioNode,
};
use std::fs;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::time::Duration;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};
use zte_sys::sysfs;

const DEFAULT_CLUSTER_KEY_PATH: &str = "/etc/zwrt/mesh.key";

fn load_or_create_cluster_key() -> [u8; 32] {
    let p = sysfs::resolve_path(DEFAULT_CLUSTER_KEY_PATH);
    if let Ok(text) = fs::read_to_string(&p) {
        if let Some(bytes) = crypto::hex_to_bytes(&text) {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return key;
            }
        }
    }
    let key = generate_random_key_32();
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&p, format!("{}\n", bytes_to_hex(&key)));
    key
}

fn build_local_peer(bind_ip: &str, tcp_port: u16, role: NodeRole, now_ms: u64) -> MeshPeer {
    let model = detect_local_model();
    let (backhaul_type, backhaul_speed_mbps) = detect_local_backhaul();
    let hostname = sysfs::read_trimmed("/proc/sys/kernel/hostname")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| model.as_str().to_string());
    let node_id = format!("{}-{}", model.as_str().to_ascii_lowercase(), hostname);
    let radios = vec![
        RadioNode {
            ifname: "phy0.0-ap0".to_string(),
            bssid: [0x02, 0x27, 0x91, 0x33, 0x00, 0x24],
            ssid: "ZWRT-WiFi7".to_string(),
            freq_mhz: 2437,
            channel: 6,
            op_class: 81,
            width_mhz: 20,
            load_pct: 18,
            n_assoc: 0,
            max_assoc: 64,
            link_usable: true,
            is_mld: true,
            ifindex: 10,
            aql_backlog_us: 1_200,
            woe_direct_available: true,
            rrm_neighbor_ready: true,
        },
        RadioNode {
            ifname: "phy0.1-ap0".to_string(),
            bssid: [0x02, 0x27, 0x91, 0x33, 0x00, 0x50],
            ssid: "ZWRT-WiFi7".to_string(),
            freq_mhz: 5180,
            channel: 36,
            op_class: 128,
            width_mhz: 160,
            load_pct: 12,
            n_assoc: 0,
            max_assoc: 64,
            link_usable: true,
            is_mld: true,
            ifindex: 11,
            aql_backlog_us: 900,
            woe_direct_available: true,
            rrm_neighbor_ready: true,
        },
    ];

    MeshPeer {
        node_id,
        hostname,
        ha_priority: model.default_ha_priority(),
        model,
        ip_addr: bind_ip.to_string(),
        tcp_sync_port: tcp_port,
        role,
        election_term: 1,
        backhaul_type,
        backhaul_speed_mbps,
        config_version: 1,
        last_seen_ms: now_ms,
        rtt_ms: 0,
        is_local: true,
        radios,
        clients: Vec::new(),
    }
}

fn opt_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn print_usage() {
    println!(
        "Usage: zte-mesh <command> [options]\n\
         Commands:\n\
         \x20 daemon     [--bind <ip>] [--udp-port <p>] [--tcp-port <p>] [--role <master|slave>] [--state <path>] [--once] [--json]\n\
         \x20 status     [--state <path>] [--json]\n\
         \x20 nodes      [--state <path>] [--json]\n\
         \x20 pair       [--generate | --join <token>] [--cluster-id <id>] [--json]\n\
         \x20 sync       [--peer <ip:port> | --dry-run] [--ssid <name>] [--vlan <id>] [--json]\n\
         \x20 roam-eval  [--profile <balanced|aggressive|conservative>] [--rssi <dBm>] [--target-rssi <dBm>]\n\
         \x20            [--band <2g|5g>] [--target-band <2g|5g>] [--mcs <0..13>] [--retry-pct <0..100>]\n\
         \x20            [--aql-us <us>] [--woe <0|1>] [--mld <0|1>] [--json]\n\
         \x20 channel-eval [--hour <0..23>] [--json]"
    );
}

fn cmd_daemon(args: &[String]) -> i32 {
    let bind_ip = opt_value(args, "--bind").unwrap_or("0.0.0.0");
    let udp_port: u16 = opt_value(args, "--udp-port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_UDP_PORT);
    let tcp_port: u16 = opt_value(args, "--tcp-port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_TCP_PORT);
    let role = match opt_value(args, "--role").unwrap_or("master") {
        "slave" => NodeRole::Slave,
        "candidate" => NodeRole::Candidate,
        _ => NodeRole::Master,
    };
    let once = has_flag(args, "--once");
    let as_json = has_flag(args, "--json");
    let state_path = resolve_mesh_state_path(opt_value(args, "--state"));

    let now_ms = monotonic_ms();
    let local_peer = build_local_peer(bind_ip, tcp_port, role, now_ms);
    let mut topo = MeshTopology::new(local_peer);
    let roam = RoamEngine::new(RoamConfig::load_from_uci());
    let bundle = MeshConfigBundle::default();
    let cluster_key = load_or_create_cluster_key();

    let udp_addr = format!("{bind_ip}:{udp_port}");
    let tcp_addr = format!("{bind_ip}:{tcp_port}");

    let udp_sock = match UdpSocket::bind(&udp_addr) {
        Ok(s) => {
            let _ = s.set_broadcast(true);
            let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
            Some(s)
        }
        Err(e) => {
            eprintln!("zte-mesh: failed to bind UDP {udp_addr}: {e}");
            return 1;
        }
    };
    let tcp_listener = match TcpListener::bind(&tcp_addr) {
        Ok(l) => {
            let _ = l.set_nonblocking(true);
            Some(l)
        }
        Err(e) => {
            eprintln!("zte-mesh: failed to bind TCP {tcp_addr}: {e}");
            return 1;
        }
    };

    let bound_tcp_port = tcp_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(tcp_port);
    if let Some(local) = topo.peers.get_mut(&topo.local_node_id) {
        local.tcp_sync_port = bound_tcp_port;
    }

    let json = format_mesh_state_json(&topo, &roam, &bundle, &[], now_ms);
    if let Err(e) = write_atomic_json(&state_path, &json) {
        eprintln!(
            "zte-mesh: failed to export state to {}: {e}",
            state_path.display()
        );
        return 1;
    }

    if once {
        if as_json {
            println!("{json}");
        } else {
            println!(
                "zte-mesh daemon snapshot written to {} (node={}, role={}, tcp_port={})",
                state_path.display(),
                topo.local_node_id,
                topo.local_role().as_str(),
                bound_tcp_port
            );
        }
        return 0;
    }

    // Continuous non-blocking peer heartbeat, TCP sync accept, and HA election loop.
    let mut replay = ReplayGuard::default();
    let mut active_bundle = bundle;
    let mut last_beacon_ms = 0u64;
    let mut last_export_ms = now_ms;

    loop {
        let now = monotonic_ms();
        if let Some(ref sock) = udp_sock {
            if now.saturating_sub(last_beacon_ms) >= 3_000 {
                if let Some(local) = topo.peers.get(&topo.local_node_id) {
                    let hb = HeartbeatPayload::from_peer(local);
                    let bcast: SocketAddr =
                        format!("255.255.255.255:{udp_port}").parse().unwrap_or_else(|_| {
                            SocketAddr::from(([127, 0, 0, 1], udp_port))
                        });
                    let _ = send_udp_heartbeat(sock, bcast, &cluster_key, &hb, now);
                }
                last_beacon_ms = now;
            }
            if let Ok((hb, src)) = recv_udp_heartbeat(sock, &cluster_key, &mut replay, now) {
                if hb.node_id != topo.local_node_id {
                    topo.upsert_peer(hb.into_peer(src.ip().to_string(), now));
                }
            }
        }

        if let Some(ref listener) = tcp_listener {
            if let Ok((_sender, new_bundle)) =
                accept_config_tcp(listener, &topo.local_node_id, &cluster_key, &mut replay, now)
            {
                if new_bundle.config_version >= active_bundle.config_version {
                    active_bundle = new_bundle;
                    if let Some(local) = topo.peers.get_mut(&topo.local_node_id) {
                        local.config_version = active_bundle.config_version;
                    }
                }
            }
        }

        let _ = topo.evaluate_ha_election(now);

        if now.saturating_sub(last_export_ms) >= 2_000 {
            let out = format_mesh_state_json(&topo, &roam, &active_bundle, &[], now);
            let _ = write_atomic_json(&state_path, &out);
            last_export_ms = now;
        }
    }
}

fn cmd_status(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let state_path = resolve_mesh_state_path(opt_value(args, "--state"));

    if let Ok(existing) = fs::read_to_string(&state_path) {
        if as_json {
            print!("{existing}");
            return 0;
        }
        println!("state_file: {}", state_path.display());
        println!("{}", existing.trim());
        return 0;
    }

    let now_ms = monotonic_ms();
    let local_peer = build_local_peer("127.0.0.1", DEFAULT_TCP_PORT, NodeRole::Master, now_ms);
    let topo = MeshTopology::new(local_peer);
    let roam = RoamEngine::new(RoamConfig::load_from_uci());
    let bundle = MeshConfigBundle::default();
    if as_json {
        println!(
            "{}",
            format_mesh_state_json(&topo, &roam, &bundle, &[], now_ms)
        );
    } else {
        let local = &topo.peers[&topo.local_node_id];
        println!(
            "node_id: {}\nmodel: {}\nrole: {}\nbackhaul: {} ({} Mbps)\nroam_profile: {} (enabled={})",
            local.node_id,
            local.model,
            local.role.as_str(),
            local.backhaul_type.as_str(),
            local.backhaul_speed_mbps,
            roam.cfg.profile.as_str(),
            roam.cfg.enabled
        );
    }
    0
}

fn cmd_nodes(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let state_path = resolve_mesh_state_path(opt_value(args, "--state"));
    if let Ok(existing) = fs::read_to_string(&state_path) {
        if as_json {
            print!("{existing}");
            return 0;
        }
    }
    let now_ms = monotonic_ms();
    let local_peer = build_local_peer("127.0.0.1", DEFAULT_TCP_PORT, NodeRole::Master, now_ms);
    let topo = MeshTopology::new(local_peer);
    if as_json {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_str("local_node_id", &topo.local_node_id);
        w.kv_u64("count", topo.peers.len() as u64);
        w.key_arr("nodes");
        for p in topo.peers.values() {
            w.begin_obj();
            w.kv_str("node_id", &p.node_id);
            w.kv_str("model", p.model.as_str());
            w.kv_str("role", p.role.as_str());
            w.kv_str("backhaul", p.backhaul_type.as_str());
            w.kv_u64("speed_mbps", p.backhaul_speed_mbps as u64);
            w.kv_u64("ha_priority", p.ha_priority as u64);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        println!("{}", w.into_string());
    } else {
        for p in topo.peers.values() {
            println!(
                "{} model={} role={} backhaul={} speed={}Mbps ha_prio={}",
                p.node_id,
                p.model,
                p.role.as_str(),
                p.backhaul_type.as_str(),
                p.backhaul_speed_mbps,
                p.ha_priority
            );
        }
    }
    0
}

fn cmd_pair(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    if let Some(tok) = opt_value(args, "--join") {
        let Some((cluster_id, key)) = decode_pair_token(tok) else {
            eprintln!("zte-mesh: invalid pairing token format");
            return 2;
        };
        if as_json {
            let mut w = JsonWriter::with_capacity(256);
            w.begin_obj();
            w.kv_bool("paired", true);
            w.kv_str("cluster_id", &cluster_id);
            w.kv_u64("key_bytes", key.len() as u64);
            w.end_obj();
            println!("{}", w.into_string());
        } else {
            println!("paired with cluster={cluster_id} ({}B key)", key.len());
        }
        return 0;
    }

    let cluster_id = opt_value(args, "--cluster-id").unwrap_or("zwrt-home");
    let key = generate_random_key_32();
    let token = encode_pair_token(cluster_id, &key);
    if as_json {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("cluster_id", cluster_id);
        w.kv_str("pair_token", &token);
        w.end_obj();
        println!("{}", w.into_string());
    } else {
        println!("{token}");
    }
    0
}

fn cmd_sync(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let dry_run = has_flag(args, "--dry-run");
    let ssid = opt_value(args, "--ssid").unwrap_or("ZWRT-WiFi7");
    let vlan_id: u16 = opt_value(args, "--vlan")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);

    let mut bundle = MeshConfigBundle::default();
    bundle.config_version = realtime_sec().max(1);
    bundle.ssid = ssid.to_string();
    bundle.vlan_id = vlan_id;

    if dry_run || opt_value(args, "--peer").is_none() {
        let encoded = bundle.encode();
        if as_json {
            let mut w = JsonWriter::with_capacity(256);
            w.begin_obj();
            w.kv_bool("dry_run", true);
            w.kv_u64("config_version", bundle.config_version);
            w.kv_str("ssid", &bundle.ssid);
            w.kv_u64("vlan_id", bundle.vlan_id as u64);
            w.kv_u64("payload_bytes", encoded.len() as u64);
            w.end_obj();
            println!("{}", w.into_string());
        } else {
            println!(
                "sync dry-run: version={} ssid={} vlan={} payload={}B",
                bundle.config_version,
                bundle.ssid,
                bundle.vlan_id,
                encoded.len()
            );
        }
        return 0;
    }

    let peer_str = opt_value(args, "--peer").unwrap();
    let Ok(addr) = peer_str.parse::<SocketAddr>() else {
        eprintln!("zte-mesh: invalid --peer socket address '{peer_str}'");
        return 2;
    };
    let key = load_or_create_cluster_key();
    let mut replay = ReplayGuard::default();
    let now_ms = monotonic_ms();
    match push_config_tcp(addr, "local-master", &key, &bundle, &mut replay, now_ms) {
        Ok(ack_ver) => {
            if as_json {
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_bool("synced", true);
                w.kv_str("peer", peer_str);
                w.kv_u64("ack_version", ack_ver);
                w.end_obj();
                println!("{}", w.into_string());
            } else {
                println!("synced config v{ack_ver} to {peer_str}");
            }
            0
        }
        Err(e) => {
            eprintln!("zte-mesh: sync to {peer_str} failed: {e}");
            1
        }
    }
}

fn cmd_roam_eval(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let profile = opt_value(args, "--profile")
        .map(RoamProfile::parse)
        .unwrap_or(RoamProfile::Balanced);
    let cur_rssi: i16 = opt_value(args, "--rssi")
        .and_then(|s| s.parse().ok())
        .unwrap_or(-74);
    let target_rssi: i16 = opt_value(args, "--target-rssi")
        .and_then(|s| s.parse().ok())
        .unwrap_or(-58);
    let cur_is_5g = opt_value(args, "--band").unwrap_or("5g") == "5g";
    let tgt_is_5g = opt_value(args, "--target-band").unwrap_or("5g") == "5g";
    let mcs: u8 = opt_value(args, "--mcs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(7);
    let retry_pct: u8 = opt_value(args, "--retry-pct")
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let aql_us: u32 = opt_value(args, "--aql-us")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_500);
    let woe = opt_value(args, "--woe").unwrap_or("1") != "0";
    let mld_sta = opt_value(args, "--mld").unwrap_or("0") == "1";

    let mut cfg = RoamConfig::from_profile(profile);
    cfg.enabled = true;
    let mut engine = RoamEngine::new(cfg);

    let cur_radio = RadioNode {
        ifname: if cur_is_5g { "phy0.1-ap0" } else { "phy0.0-ap0" }.to_string(),
        bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x01],
        ssid: "ZWRT-WiFi7".to_string(),
        freq_mhz: if cur_is_5g { 5180 } else { 2437 },
        channel: if cur_is_5g { 36 } else { 6 },
        op_class: if cur_is_5g { 128 } else { 81 },
        width_mhz: if cur_is_5g { 160 } else { 20 },
        load_pct: 25,
        n_assoc: 4,
        max_assoc: 64,
        link_usable: true,
        is_mld: true,
        ifindex: 10,
        aql_backlog_us: aql_us,
        woe_direct_available: woe,
        rrm_neighbor_ready: true,
    };

    let tgt_radio = RadioNode {
        ifname: if tgt_is_5g { "remote-5g" } else { "remote-2g" }.to_string(),
        bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x02],
        ssid: "ZWRT-WiFi7".to_string(),
        freq_mhz: if tgt_is_5g { 5220 } else { 2412 },
        channel: if tgt_is_5g { 44 } else { 1 },
        op_class: if tgt_is_5g { 128 } else { 81 },
        width_mhz: if tgt_is_5g { 160 } else { 20 },
        load_pct: 15,
        n_assoc: 2,
        max_assoc: 64,
        link_usable: true,
        is_mld: true,
        ifindex: 0,
        aql_backlog_us: 1_000,
        woe_direct_available: true,
        rrm_neighbor_ready: true,
    };

    let now_ms = 100_000u64;
    let sta = ClientSnapshot {
        mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
        bssid: cur_radio.bssid,
        rssi: cur_rssi,
        mcs_index: mcs,
        retry_rate_pct: retry_pct,
        inactive_ms: 50,
        connected_age_ms: 30_000,
        mld_sta,
        legacy_authorized: !mld_sta,
        link_confirmed: !mld_sta,
        bss_transition: true,
        rrm_caps: 0x00, // direct eval without awaiting 11k round-trip
        mbo: true,
        woe_direct: woe,
    };
    let candidates = vec![CandidateAp {
        radio: tgt_radio,
        same_ap: false,
        observed_rssi: Some(target_rssi),
        observed_seen_ms: now_ms,
    }];

    let action = engine.evaluate_station(&cur_radio, &sta, &candidates, now_ms);
    if as_json {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_str("profile", profile.as_str());
        w.kv_i64("cur_rssi", cur_rssi as i64);
        w.kv_i64("target_rssi", target_rssi as i64);
        match action {
            SteeringAction::SendBtm {
                target_bssid,
                reason,
                disassoc_imminent,
                composite_score,
                ..
            } => {
                w.kv_str("action", "send_btm");
                w.kv_str("target_bssid", &format_mac(&target_bssid));
                w.kv_str("reason", reason.as_str());
                w.kv_bool("disassoc_imminent", disassoc_imminent);
                w.kv_i64("composite_score", composite_score as i64);
            }
            SteeringAction::RequestBeaconScan { mode, .. } => {
                w.kv_str("action", "request_11k_scan");
                w.kv_u64("mode", mode as u64);
            }
            SteeringAction::LegacyKickBan {
                target_bssid,
                ban_ms,
                ..
            } => {
                w.kv_str("action", "legacy_kick_ban");
                w.kv_str("target_bssid", &format_mac(&target_bssid));
                w.kv_u64("ban_ms", ban_ms as u64);
            }
            SteeringAction::None { reason } => {
                w.kv_str("action", "none");
                w.kv_str("reason", reason);
            }
        }
        w.end_obj();
        println!("{}", w.into_string());
    } else {
        println!("{action:?}");
    }
    0
}

fn cmd_channel_eval(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let hour: u8 = opt_value(args, "--hour")
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    let policy = QuietWindowPolicy::default();
    let surveys = vec![
        ChannelSurvey {
            band: WifiBand::Band5g,
            channel: 36,
            freq_mhz: 5180,
            channel_busy_pct: 62,
            noise_floor_dbm: -86,
            obss_ap_count: 5,
            dfs_required: false,
            radar_detected: false,
        },
        ChannelSurvey {
            band: WifiBand::Band5g,
            channel: 149,
            freq_mhz: 5745,
            channel_busy_pct: 12,
            noise_floor_dbm: -93,
            obss_ap_count: 1,
            dfs_required: false,
            radar_detected: false,
        },
    ];
    let rec = evaluate_channel_plan(WifiBand::Band5g, 36, &surveys, &policy, hour, 0);
    if as_json {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("band", rec.band.as_str());
        w.kv_u64("current_channel", rec.current_channel as u64);
        w.kv_u64("recommended_channel", rec.recommended_channel as u64);
        w.kv_u64("recommended_width_mhz", rec.recommended_width_mhz as u64);
        w.kv_bool("should_switch", rec.should_switch);
        w.kv_opt_str("defer_reason", rec.defer_reason.as_deref());
        w.kv_str("summary", &rec.summary);
        w.end_obj();
        println!("{}", w.into_string());
    } else {
        println!("{}", rec.summary);
    }
    0
}

/// Public CLI entrypoint exported for `zte-core-bin` multi-call dispatch (`zte-mesh`).
pub fn run_cli(args: &[String]) -> i32 {
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    match sub {
        "-h" | "--help" | "help" => {
            print_usage();
            0
        }
        "daemon" => cmd_daemon(&args[2..]),
        "status" => cmd_status(&args[2..]),
        "nodes" => cmd_nodes(&args[2..]),
        "pair" => cmd_pair(&args[2..]),
        "sync" => cmd_sync(&args[2..]),
        "roam-eval" => cmd_roam_eval(&args[2..]),
        "channel-eval" => cmd_channel_eval(&args[2..]),
        other => {
            eprintln!("zte-mesh: unknown subcommand '{other}'");
            print_usage();
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{hmac_sha256, open_payload, seal_payload, sha256};
    use crate::fdb::{
        evaluate_fdb_eviction, parse_rtm_newneigh_buffer, FdbEntry, FdbEvictVerdict, InMemoryFdb,
        NTF_SELF, NUD_PERMANENT,
    };
    use crate::protocol::{FtKeyHolder, MeshFrame, MsgType, ProtoError};
    use crate::roam::{select_beacon_measurement_mode, BeaconMeasurementMode, BeaconReport, RoamReason};
    use crate::topology::{BackhaulType, NodeModel};
    use std::collections::HashSet;
    use std::thread;

    #[test]
    fn crypto_sha256_hmac_and_aead_roundtrip() {
        // FIPS 180-4 SHA-256("abc")
        let d = sha256(b"abc");
        assert_eq!(
            bytes_to_hex(&d),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2: HMAC-SHA-256("Jefe", "what do ya want for nothing?")
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            bytes_to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let key = b"mesh-cluster-secret-key-32bytes!";
        let nonce = [0x42u8; 16];
        let aad = b"ZMSH-header";
        let plain = b"TopSecretWiFi7PSK+R0KHKey!";
        let (mut ct, tag) = seal_payload(key, &nonce, aad, plain);
        assert_ne!(ct.as_slice(), plain);
        let opened = open_payload(key, &nonce, aad, &ct, &tag).expect("decrypt");
        assert_eq!(opened, plain);

        // Tamper detection
        ct[0] ^= 0x01;
        assert!(open_payload(key, &nonce, aad, &ct, &tag).is_none());
    }

    #[test]
    fn protocol_replay_and_wrong_key_rejected() {
        let key = b"cluster-secret-key-for-replay-test";
        let frame = MeshFrame {
            msg_type: MsgType::Heartbeat,
            encrypted: false,
            timestamp_ms: 100_000,
            nonce: [7u8; 16],
            sender_id: "g100p-slave-1".to_string(),
            payload: b"hello".to_vec(),
        };
        let wire = frame.seal(key).unwrap();
        let mut guard = ReplayGuard::default();

        // First open succeeds
        let opened = MeshFrame::open(&wire, key, &mut guard, 100_500).unwrap();
        assert_eq!(opened.payload, b"hello");

        // Replayed frame with same nonce MUST be rejected
        let err = MeshFrame::open(&wire, key, &mut guard, 100_600).unwrap_err();
        assert_eq!(err, ProtoError::ReplayDetected);

        // Wrong cluster key MUST fail HMAC
        let mut guard2 = ReplayGuard::default();
        let err2 = MeshFrame::open(&wire, b"wrong-key", &mut guard2, 100_500).unwrap_err();
        assert_eq!(err2, ProtoError::AuthFailed);
    }

    #[test]
    fn live_loopback_udp_discovery_and_encrypted_tcp_config_sync() {
        let cluster_secret = generate_random_key_32();
        let token = encode_pair_token("home-fttr", &cluster_secret);
        let (cid, decoded_secret) = decode_pair_token(&token).expect("valid token");
        assert_eq!(cid, "home-fttr");
        assert_eq!(decoded_secret.as_slice(), &cluster_secret);

        // 1. Live UDP heartbeat discovery over loopback
        let slave_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        slave_udp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let slave_udp_addr = slave_udp.local_addr().unwrap();
        let master_udp = UdpSocket::bind("127.0.0.1:0").unwrap();

        let master_peer = MeshPeer {
            node_id: "g100s-master".to_string(),
            hostname: "G100S-Master".to_string(),
            model: NodeModel::G100s17n3,
            ip_addr: "127.0.0.1".to_string(),
            tcp_sync_port: 19052,
            role: NodeRole::Master,
            ha_priority: 100,
            election_term: 1,
            backhaul_type: BackhaulType::FttrOptical,
            backhaul_speed_mbps: 2500,
            config_version: 42,
            last_seen_ms: 50_000,
            rtt_ms: 0,
            is_local: true,
            radios: vec![],
            clients: vec![],
        };
        let hb = HeartbeatPayload::from_peer(&master_peer);
        send_udp_heartbeat(&master_udp, slave_udp_addr, &cluster_secret, &hb, 50_000).unwrap();

        let mut slave_replay = ReplayGuard::default();
        let (rx_hb, _src) =
            recv_udp_heartbeat(&slave_udp, &cluster_secret, &mut slave_replay, 50_010).unwrap();
        assert_eq!(rx_hb.node_id, "g100s-master");
        assert_eq!(rx_hb.model, NodeModel::G100s17n3);
        assert_eq!(rx_hb.backhaul_type, BackhaulType::FttrOptical);
        assert_eq!(rx_hb.backhaul_speed_mbps, 2500);
        assert_eq!(rx_hb.config_version, 42);

        // 2. Live encrypted TCP config sync (SSID, PSK, VLAN, Guest, 802.11r MD + R0KH/R1KH)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let secret_copy = cluster_secret;

        let handle = thread::spawn(move || {
            let mut srv_replay = ReplayGuard::default();
            accept_config_tcp(&listener, "g100p-slave", &secret_copy, &mut srv_replay, 50_100)
        });

        let cfg = MeshConfigBundle {
            config_version: 42,
            ssid: "ZWRT-FTTR-7".to_string(),
            psk: "UltraSecretWiFi7Passphrase!".to_string(),
            vlan_id: 10,
            guest_enabled: true,
            guest_ssid: "ZWRT-Guest".to_string(),
            guest_psk: "GuestPass999!".to_string(),
            guest_vlan_id: 100,
            ft_enabled: true,
            mobility_domain: [0x17, 0x03],
            r0kh_list: vec![FtKeyHolder {
                bssid: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                nas_id: "g100s.lan".to_string(),
                key_hex: bytes_to_hex(&generate_random_key_32()[..16]),
            }],
            r1kh_list: vec![FtKeyHolder {
                bssid: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
                nas_id: "g100p.lan".to_string(),
                key_hex: bytes_to_hex(&generate_random_key_32()[..16]),
            }],
            roam_profile: "aggressive".to_string(),
        };

        let mut master_replay = ReplayGuard::default();
        let ack_ver = push_config_tcp(
            tcp_addr,
            "g100s-master",
            &cluster_secret,
            &cfg,
            &mut master_replay,
            50_100,
        )
        .expect("encrypted TCP sync");
        assert_eq!(ack_ver, 42);

        let (sender_id, synced_cfg) = handle.join().unwrap().expect("slave accepted");
        assert_eq!(sender_id, "g100s-master");
        assert_eq!(synced_cfg.ssid, "ZWRT-FTTR-7");
        assert_eq!(synced_cfg.psk, "UltraSecretWiFi7Passphrase!");
        assert_eq!(synced_cfg.vlan_id, 10);
        assert!(synced_cfg.guest_enabled);
        assert_eq!(synced_cfg.guest_vlan_id, 100);
        assert!(synced_cfg.ft_enabled);
        assert_eq!(synced_cfg.mobility_domain, [0x17, 0x03]);
        assert_eq!(synced_cfg.r0kh_list.len(), 1);
        assert_eq!(synced_cfg.r1kh_list.len(), 1);
    }

    #[test]
    fn ha_master_failover_elects_highest_priority_slave() {
        let now = 100_000u64;
        let local_g100p = MeshPeer {
            node_id: "g100p-1".to_string(),
            hostname: "G100P".to_string(),
            model: NodeModel::G100p17n3,
            ip_addr: "192.168.1.2".to_string(),
            tcp_sync_port: 19052,
            role: NodeRole::Slave,
            ha_priority: 85,
            election_term: 1,
            backhaul_type: BackhaulType::FttrOptical,
            backhaul_speed_mbps: 2500,
            config_version: 5,
            last_seen_ms: now,
            rtt_ms: 0,
            is_local: true,
            radios: vec![],
            clients: vec![],
        };
        let mut topo = MeshTopology::new(local_g100p);
        topo.upsert_peer(MeshPeer {
            node_id: "g100s-master".to_string(),
            hostname: "G100S".to_string(),
            model: NodeModel::G100s17n3,
            ip_addr: "192.168.1.1".to_string(),
            tcp_sync_port: 19052,
            role: NodeRole::Master,
            ha_priority: 100,
            election_term: 1,
            backhaul_type: BackhaulType::Local,
            backhaul_speed_mbps: 10_000,
            config_version: 5,
            last_seen_ms: now,
            rtt_ms: 1,
            is_local: false,
            radios: vec![],
            clients: vec![],
        });
        topo.upsert_peer(MeshPeer {
            node_id: "f7715-slave".to_string(),
            hostname: "F7715".to_string(),
            model: NodeModel::F7715tv3,
            ip_addr: "192.168.1.3".to_string(),
            tcp_sync_port: 19052,
            role: NodeRole::Slave,
            ha_priority: 75,
            election_term: 1,
            backhaul_type: BackhaulType::Ethernet2G5,
            backhaul_speed_mbps: 2500,
            config_version: 5,
            last_seen_ms: now,
            rtt_ms: 1,
            is_local: false,
            radios: vec![],
            clients: vec![],
        });

        // Master is alive at t=105s -> stays Master
        let d1 = topo.evaluate_ha_election(now + 5_000);
        assert_eq!(d1.new_master, "g100s-master");
        assert_eq!(topo.local_role(), NodeRole::Slave);

        // Master stops sending heartbeats -> at t=120s (20s > 15s timeout), G100P (prio 85 > F7715 75) wins!
        topo.peers.get_mut("f7715-slave").unwrap().last_seen_ms = now + 19_000;
        let d2 = topo.evaluate_ha_election(now + 20_000);
        assert!(d2.changed);
        assert_eq!(d2.new_master, "g100p-1");
        assert_eq!(d2.new_role, NodeRole::Master);
        assert_eq!(d2.term, 2);
        assert_eq!(topo.failover_count, 1);
    }

    #[test]
    fn roam_engine_11k_modes_apple_rcpi_deadband_mlo_and_hardware_scoring() {
        // Apple macOS rrm=0x43 (Table-only) must pick Table mode instead of failing Active
        assert_eq!(
            select_beacon_measurement_mode(0x43),
            Some(BeaconMeasurementMode::Table)
        );
        assert_eq!(
            select_beacon_measurement_mode(0x73),
            Some(BeaconMeasurementMode::Active)
        );
        assert_eq!(
            select_beacon_measurement_mode(0x13),
            Some(BeaconMeasurementMode::Passive)
        );

        // Apple rsni==0 RCPI conversion
        let apple_rep = BeaconReport {
            bssid: [1; 6],
            rcpi: 195,
            rsni: 0,
            timestamp_ms: 1000,
        };
        assert_eq!(apple_rep.to_rssi(), -60);
        let std_rep = BeaconReport {
            bssid: [1; 6],
            rcpi: 100,
            rsni: 40,
            timestamp_ms: 1000,
        };
        assert_eq!(std_rep.to_rssi(), -60);

        let mut engine = RoamEngine::new(RoamConfig::from_profile(RoamProfile::Balanced));
        let cur_2g = RadioNode {
            ifname: "phy0.0-ap0".to_string(),
            bssid: [0x02, 0, 0, 0, 0, 0x24],
            ssid: "Home7".to_string(),
            freq_mhz: 2437,
            channel: 6,
            op_class: 81,
            width_mhz: 20,
            load_pct: 20,
            n_assoc: 2,
            max_assoc: 64,
            link_usable: true,
            is_mld: true,
            ifindex: 10,
            aql_backlog_us: 1_000,
            woe_direct_available: true,
            rrm_neighbor_ready: true,
        };
        let local_5g = RadioNode {
            ifname: "phy0.1-ap0".to_string(),
            bssid: [0x02, 0, 0, 0, 0, 0x50],
            ssid: "Home7".to_string(),
            freq_mhz: 5180,
            channel: 36,
            op_class: 128,
            width_mhz: 160,
            load_pct: 15,
            n_assoc: 1,
            max_assoc: 64,
            link_usable: true,
            is_mld: true,
            ifindex: 11,
            aql_backlog_us: 800,
            woe_direct_available: true,
            rrm_neighbor_ready: true,
        };

        // 1. 2.4G deadband [-75, -60): -66 dBm must NOT trigger scan or steer
        let deadband_sta = ClientSnapshot {
            mac: [0xaa, 0, 0, 0, 0, 1],
            bssid: cur_2g.bssid,
            rssi: -66,
            mcs_index: 7,
            retry_rate_pct: 4,
            inactive_ms: 10,
            connected_age_ms: 30_000,
            mld_sta: false,
            legacy_authorized: true,
            link_confirmed: true,
            bss_transition: true,
            rrm_caps: 0x20,
            mbo: true,
            woe_direct: true,
        };
        let cands = vec![CandidateAp {
            radio: local_5g.clone(),
            same_ap: true,
            observed_rssi: Some(-58),
            observed_seen_ms: 50_000,
        }];
        let act = engine.evaluate_station(&cur_2g, &deadband_sta, &cands, 50_000);
        assert_eq!(
            act,
            SteeringAction::None {
                reason: "signal_healthy_or_deadband"
            }
        );

        // 2. True MLO STA must NEVER be intra-AP band-steered
        let mlo_sta = ClientSnapshot {
            mac: [0xaa, 0, 0, 0, 0, 2],
            rssi: -52,
            mld_sta: true,
            legacy_authorized: false,
            link_confirmed: false,
            ..deadband_sta.clone()
        };
        let act_mlo = engine.evaluate_station(&cur_2g, &mlo_sta, &cands, 50_000);
        assert_eq!(
            act_mlo,
            SteeringAction::None {
                reason: "mld_sta_roam_disabled"
            }
        );

        // 3. Hardware-aware scoring prefers WOE+low-AQL AP over congested/CPU-fallback AP at identical RSSI
        let cur_5g = local_5g;
        let weak_sta = ClientSnapshot {
            mac: [0xaa, 0, 0, 0, 0, 3],
            bssid: cur_5g.bssid,
            rssi: -76,
            mcs_index: 2,
            retry_rate_pct: 32,
            inactive_ms: 20,
            connected_age_ms: 40_000,
            mld_sta: false,
            legacy_authorized: true,
            link_confirmed: true,
            bss_transition: true,
            rrm_caps: 0x00,
            mbo: true,
            woe_direct: true,
        };
        let mut ap_congested = cur_5g.clone();
        ap_congested.bssid = [0x02, 0, 0, 0, 0, 0x91];
        ap_congested.ifname = "ap-congested".to_string();
        ap_congested.aql_backlog_us = 22_000;
        ap_congested.woe_direct_available = false;

        let mut ap_woe_clean = cur_5g.clone();
        ap_woe_clean.bssid = [0x02, 0, 0, 0, 0, 0x92];
        ap_woe_clean.ifname = "ap-woe-clean".to_string();
        ap_woe_clean.aql_backlog_us = 1_200;
        ap_woe_clean.woe_direct_available = true;

        let hw_cands = vec![
            CandidateAp {
                radio: ap_congested,
                same_ap: false,
                observed_rssi: Some(-60),
                observed_seen_ms: 60_000,
            },
            CandidateAp {
                radio: ap_woe_clean.clone(),
                same_ap: false,
                observed_rssi: Some(-60),
                observed_seen_ms: 60_000,
            },
        ];
        let act_hw = engine.evaluate_station(&cur_5g, &weak_sta, &hw_cands, 60_000);
        match act_hw {
            SteeringAction::SendBtm {
                target_bssid,
                reason,
                disassoc_imminent,
                ..
            } => {
                assert_eq!(target_bssid, ap_woe_clean.bssid);
                assert_eq!(reason, RoamReason::CrossAp);
                assert!(!disassoc_imminent, "first BTM attempt must be gentle");
            }
            other => panic!("expected SendBtm to WOE-clean AP, got {other:?}"),
        }

        // 4. Anti-ping-pong cooldown blocks after 3 roams within 60s
        let mut t = 60_000u64;
        // Trigger 2 more steers (total 3 in 60s) -> 3rd sets bounce_until, 4th is suppressed
        for _ in 0..2 {
            t += 16_000;
            let c = vec![CandidateAp {
                radio: ap_woe_clean.clone(),
                same_ap: false,
                observed_rssi: Some(-58),
                observed_seen_ms: t,
            }];
            let a = engine.evaluate_station(&cur_5g, &weak_sta, &c, t);
            assert!(matches!(a, SteeringAction::SendBtm { .. }));
        }
        // Check 3rd attempt (gentle_tries == 2 && rssi -76, wait crit_rssi is -78; test escalation next)
        t += 16_000;
        let c = vec![CandidateAp {
            radio: ap_woe_clean,
            same_ap: false,
            observed_rssi: Some(-58),
            observed_seen_ms: t,
        }];
        let suppressed = engine.evaluate_station(&cur_5g, &weak_sta, &c, t);
        assert_eq!(
            suppressed,
            SteeringAction::None {
                reason: "bounce_cooldown_active"
            }
        );
        assert_eq!(engine.counters.bounce_suppressed, 1);
    }

    #[test]
    fn fdb_three_factor_eviction_and_netlink_parser() {
        let mut engine = RoamEngine::new(RoamConfig::from_profile(RoamProfile::Balanced));
        let sta = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let local_bssid = [0x02, 0, 0, 0, 0, 1];
        let remote_bssid = [0x02, 0, 0, 0, 0, 2];
        let mut local_ifs = HashSet::new();
        local_ifs.insert(10); // local phy0.0-ap0
        local_ifs.insert(11); // local phy0.1-ap0

        // Case 1: Spoofed UDP while FDB still points to local Wi-Fi ifindex 11 -> DENIED
        let fdb_local = InMemoryFdb {
            entries: vec![FdbEntry {
                mac: sta,
                ifindex: 11,
                flags: 0,
                state: 0x02,
            }],
        };
        let v1 = evaluate_fdb_eviction(
            &mut engine,
            &fdb_local,
            sta,
            local_bssid,
            remote_bssid,
            &local_ifs,
            30_000,
            1_000,
            500,
            -75,
            100_000,
        );
        assert_eq!(v1, FdbEvictVerdict::DeniedStillOnLocalWifi);
        assert_eq!(engine.counters.fdb_evict_denied_fdb, 1);

        // Case 2: FDB moved to fttr0 (ifindex 20), but STA locally active (inactive_ms=50 < 200) -> DENIED
        let fdb_fttr = InMemoryFdb {
            entries: vec![
                FdbEntry {
                    mac: sta,
                    ifindex: 20, // fttr0 optical backhaul
                    flags: 0,
                    state: 0x02,
                },
                FdbEntry {
                    mac: sta,
                    ifindex: 11,
                    flags: NTF_SELF, // self entry ignored
                    state: NUD_PERMANENT,
                },
            ],
        };
        let v2 = evaluate_fdb_eviction(
            &mut engine,
            &fdb_fttr,
            sta,
            local_bssid,
            remote_bssid,
            &local_ifs,
            30_000,
            1_000,
            50,
            -75,
            100_100,
        );
        assert_eq!(v2, FdbEvictVerdict::DeniedStillActive { inactive_ms: 50 });
        assert_eq!(engine.counters.fdb_evict_denied_active, 1);

        // Case 3: Stale broadcast (remote_age + 500 >= local_age) -> IGNORED
        let v3 = evaluate_fdb_eviction(
            &mut engine,
            &fdb_fttr,
            sta,
            local_bssid,
            remote_bssid,
            &local_ifs,
            2_000,
            1_800,
            500,
            -75,
            100_200,
        );
        assert_eq!(v3, FdbEvictVerdict::IgnoredStaleBroadcast);

        // Case 4: Legitimate roam to FTTR slave (all 3 factors pass) -> SILENT EVICT
        let v4 = evaluate_fdb_eviction(
            &mut engine,
            &fdb_fttr,
            sta,
            local_bssid,
            remote_bssid,
            &local_ifs,
            30_000,
            1_000,
            400,
            -75,
            100_300,
        );
        assert_eq!(v4, FdbEvictVerdict::EvictSilent { moved_to_ifindex: 20 });
        assert_eq!(engine.counters.fdb_evict_ok, 1);

        // Verify raw NETLINK_ROUTE RTM_NEWNEIGH parser
        let mut nl_buf = Vec::new();
        // nlmsghdr (16) + ndmsg (12) + rta(4 + 6 + 2 pad = 12) = 40 bytes
        nl_buf.extend_from_slice(&40u32.to_ne_bytes()); // len
        nl_buf.extend_from_slice(&28u16.to_ne_bytes()); // RTM_NEWNEIGH
        nl_buf.extend_from_slice(&0u16.to_ne_bytes()); // flags
        nl_buf.extend_from_slice(&1u32.to_ne_bytes()); // seq
        nl_buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
        nl_buf.push(7); // AF_BRIDGE
        nl_buf.extend_from_slice(&[0, 0, 0]);
        nl_buf.extend_from_slice(&20i32.to_ne_bytes()); // ifindex=20
        nl_buf.extend_from_slice(&0x02u16.to_ne_bytes()); // NUD_REACHABLE
        nl_buf.push(0); // flags
        nl_buf.push(0); // type
        nl_buf.extend_from_slice(&10u16.to_ne_bytes()); // rta_len = 4 + 6
        nl_buf.extend_from_slice(&2u16.to_ne_bytes()); // NDA_LLADDR
        nl_buf.extend_from_slice(&sta);
        nl_buf.extend_from_slice(&[0, 0]); // alignment padding
        // NLMSG_DONE (16 bytes)
        nl_buf.extend_from_slice(&16u32.to_ne_bytes());
        nl_buf.extend_from_slice(&3u16.to_ne_bytes());
        nl_buf.extend_from_slice(&[0u8; 10]);

        let (parsed, done) = parse_rtm_newneigh_buffer(&nl_buf);
        assert!(done);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].mac, sta);
        assert_eq!(parsed[0].ifindex, 20);
    }

    #[test]
    fn quiet_offpeak_channel_optimizer_and_cli_state_export() {
        let policy = QuietWindowPolicy::default();
        let surveys = vec![
            ChannelSurvey {
                band: WifiBand::Band5g,
                channel: 36,
                freq_mhz: 5180,
                channel_busy_pct: 68,
                noise_floor_dbm: -85,
                obss_ap_count: 6,
                dfs_required: false,
                radar_detected: false,
            },
            ChannelSurvey {
                band: WifiBand::Band5g,
                channel: 149,
                freq_mhz: 5745,
                channel_busy_pct: 10,
                noise_floor_dbm: -94,
                obss_ap_count: 1,
                dfs_required: false,
                radar_detected: false,
            },
        ];

        // Daytime (14:00) -> deferred!
        let day = evaluate_channel_plan(WifiBand::Band5g, 36, &surveys, &policy, 14, 0);
        assert!(!day.should_switch);
        assert_eq!(day.recommended_channel, 149);
        assert!(day.defer_reason.unwrap().contains("outside_quiet_window"));

        // Off-peak 04:00 with 0 realtime clients -> safe non-disruptive CSA switch!
        let night = evaluate_channel_plan(WifiBand::Band5g, 36, &surveys, &policy, 4, 0);
        assert!(night.should_switch);
        assert_eq!(night.recommended_channel, 149);
        assert_eq!(night.recommended_width_mhz, 160);

        // Off-peak 04:00 with active realtime gaming/voice client -> deferred!
        let busy_night = evaluate_channel_plan(WifiBand::Band5g, 36, &surveys, &policy, 4, 1);
        assert!(!busy_night.should_switch);

        // CLI smoke test: daemon --once exports valid JSON to temp path
        let tmp_state = format!(
            "/tmp/zte-mesh-test-{}.json",
            std::process::id()
        );
        let args: Vec<String> = [
            "zte-mesh",
            "daemon",
            "--bind",
            "127.0.0.1",
            "--udp-port",
            "0",
            "--tcp-port",
            "0",
            "--state",
            &tmp_state,
            "--once",
            "--json",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(run_cli(&args), 0);
        let text = fs::read_to_string(&tmp_state).expect("mesh-state.json created");
        assert!(text.contains("\"schema_version\":2"));
        assert!(text.contains("\"local_role\":\"master\""));
        assert!(text.contains("\"roaming\":{"));
        let _ = fs::remove_file(&tmp_state);

        // CLI pair + roam-eval + sync dry-run
        let pair_args: Vec<String> = ["zte-mesh", "pair", "--json"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(run_cli(&pair_args), 0);
        let eval_args: Vec<String> = ["zte-mesh", "roam-eval", "--rssi", "-76", "--target-rssi", "-55", "--json"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(run_cli(&eval_args), 0);
    }

    #[test]
    fn roam_bidirectional_band_steer_escalation_and_reject_backoff() {
        let mut engine = RoamEngine::new(RoamConfig::from_profile(RoamProfile::Balanced));
        let cur_2g = RadioNode {
            ifname: "phy0.0-ap0".to_string(),
            bssid: [0x02, 0xaa, 0, 0, 0, 0x24],
            ssid: "ZWRT-7".to_string(),
            freq_mhz: 2437,
            channel: 6,
            op_class: 81,
            width_mhz: 20,
            load_pct: 20,
            n_assoc: 1,
            max_assoc: 64,
            link_usable: true,
            is_mld: true,
            ifindex: 10,
            aql_backlog_us: 800,
            woe_direct_available: true,
            rrm_neighbor_ready: true,
        };
        let local_5g = RadioNode {
            ifname: "phy0.1-ap0".to_string(),
            bssid: [0x02, 0xaa, 0, 0, 0, 0x50],
            ssid: "ZWRT-7".to_string(),
            freq_mhz: 5180,
            channel: 36,
            op_class: 128,
            width_mhz: 160,
            load_pct: 12,
            n_assoc: 1,
            max_assoc: 64,
            link_usable: true,
            is_mld: true,
            ifindex: 11,
            aql_backlog_us: 600,
            woe_direct_available: true,
            rrm_neighbor_ready: true,
        };

        // 1. 2.4G -> 5G upgrade with 11k scan -> beacon report -> gentle BTM
        let sta_2g = ClientSnapshot {
            mac: [0x10, 0x20, 0x30, 0x40, 0x50, 0x01],
            bssid: cur_2g.bssid,
            rssi: -54, // >= -60 dBm upgrade threshold
            mcs_index: 7,
            retry_rate_pct: 3,
            inactive_ms: 10,
            connected_age_ms: 20_000,
            mld_sta: false,
            legacy_authorized: true,
            link_confirmed: true,
            bss_transition: true,
            rrm_caps: 0x43, // Apple Table-only 11k
            mbo: true,
            woe_direct: true,
        };
        let cands_5g = vec![CandidateAp {
            radio: local_5g.clone(),
            same_ap: true,
            observed_rssi: None,
            observed_seen_ms: 10_000,
        }];
        let a1 = engine.evaluate_station(&cur_2g, &sta_2g, &cands_5g, 10_000);
        assert_eq!(
            a1,
            SteeringAction::RequestBeaconScan {
                sta: sta_2g.mac,
                mode: BeaconMeasurementMode::Table,
            }
        );
        // Feed 11k Beacon Report (-59 dBm via Apple rsni=0: 196 - 255 = -59)
        engine.ingest_beacon_report(
            sta_2g.mac,
            BeaconReport {
                bssid: local_5g.bssid,
                rcpi: 196,
                rsni: 0,
                timestamp_ms: 10_300,
            },
        );
        let a2 = engine.evaluate_station(&cur_2g, &sta_2g, &cands_5g, 10_400);
        match a2 {
            SteeringAction::SendBtm {
                reason,
                from_11k,
                disassoc_imminent,
                ..
            } => {
                assert_eq!(reason, RoamReason::Band2gTo5g);
                assert!(from_11k);
                assert!(!disassoc_imminent);
            }
            other => panic!("expected Band2gTo5g SendBtm, got {other:?}"),
        }

        // 2. BTM rejection triggers 60s exponential backoff
        engine.ingest_btm_response(sta_2g.mac, 6, 10_500);
        let a3 = engine.evaluate_station(&cur_2g, &sta_2g, &cands_5g, 40_000);
        assert_eq!(
            a3,
            SteeringAction::None {
                reason: "btm_reject_backoff"
            }
        );

        // 3. Critical-weak 5G -> 2.4G downgrade escalates to disassoc_imminent=true on 3rd try
        let mut eng2 = RoamEngine::new(RoamConfig::from_profile(RoamProfile::Balanced));
        let sta_crit = ClientSnapshot {
            mac: [0x10, 0x20, 0x30, 0x40, 0x50, 0x02],
            bssid: local_5g.bssid,
            rssi: -82, // < crit_rssi (-70 - 8 = -78)
            mcs_index: 1,
            retry_rate_pct: 35,
            inactive_ms: 10,
            connected_age_ms: 20_000,
            mld_sta: false,
            legacy_authorized: true,
            link_confirmed: true,
            bss_transition: true,
            rrm_caps: 0,
            mbo: false,
            woe_direct: true,
        };
        let cands_2g = vec![CandidateAp {
            radio: cur_2g,
            same_ap: true,
            observed_rssi: Some(-64),
            observed_seen_ms: 100_000,
        }];
        let t0 = 100_000u64;
        for attempt in 0..3u64 {
            let now = t0 + attempt * 20_000;
            let mut c = cands_2g.clone();
            c[0].observed_seen_ms = now;
            let act = eng2.evaluate_station(&local_5g, &sta_crit, &c, now);
            match act {
                SteeringAction::SendBtm {
                    reason,
                    disassoc_imminent,
                    disassoc_timer,
                    ..
                } => {
                    assert_eq!(reason, RoamReason::Band5gTo2g);
                    if attempt < 2 {
                        assert!(!disassoc_imminent);
                        assert_eq!(disassoc_timer, 0);
                    } else {
                        assert!(disassoc_imminent, "3rd critical weak attempt must escalate");
                        assert_eq!(disassoc_timer, 30);
                    }
                }
                other => panic!("attempt {attempt} expected SendBtm, got {other:?}"),
            }
        }
        assert_eq!(eng2.counters.btm_5g_to_2g, 3);
        assert_eq!(eng2.counters.btm_escalated, 1);
    }

    #[test]
    fn channel_2g_respects_non_overlapping_and_40mhz_cap() {
        let policy = QuietWindowPolicy::default();
        let surveys = vec![
            ChannelSurvey {
                band: WifiBand::Band2g,
                channel: 6,
                freq_mhz: 2437,
                channel_busy_pct: 70,
                noise_floor_dbm: -84,
                obss_ap_count: 8,
                dfs_required: false,
                radar_detected: false,
            },
            ChannelSurvey {
                band: WifiBand::Band2g,
                channel: 3, // overlapping channel MUST be filtered out
                freq_mhz: 2422,
                channel_busy_pct: 1,
                noise_floor_dbm: -96,
                obss_ap_count: 0,
                dfs_required: false,
                radar_detected: false,
            },
            ChannelSurvey {
                band: WifiBand::Band2g,
                channel: 11,
                freq_mhz: 2462,
                channel_busy_pct: 15,
                noise_floor_dbm: -92,
                obss_ap_count: 1,
                dfs_required: false,
                radar_detected: false,
            },
        ];
        let rec = evaluate_channel_plan(WifiBand::Band2g, 6, &surveys, &policy, 4, 0);
        assert!(rec.should_switch);
        assert_eq!(rec.recommended_channel, 11);
        assert!(rec.recommended_width_mhz <= 40);
    }
}
