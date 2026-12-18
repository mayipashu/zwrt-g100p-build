// SPDX-License-Identifier: GPL-2.0-only
//! Atomic `/run/zwrt/mesh-state.json` telemetry exporter & state snapshot formatter.

use crate::channel_opt::ChannelRecommendation;
use crate::protocol::MeshConfigBundle;
use crate::roam::RoamEngine;
use crate::topology::{format_mac, MeshTopology};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use zte_sys::json::JsonWriter;
use zte_sys::sysfs;

pub const DEFAULT_MESH_STATE_PATH: &str = "/run/zwrt/mesh-state.json";

/// Formats complete live mesh topology, HA election state, roaming counters/events,
/// and channel recommendations into a single RFC 8259 JSON document.
pub fn format_mesh_state_json(
    topo: &MeshTopology,
    roam: &RoamEngine,
    bundle: &MeshConfigBundle,
    channel_recs: &[ChannelRecommendation],
    now_ms: u64,
) -> String {
    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    w.kv_u64("schema_version", 2);
    w.kv_u64("timestamp_ms", now_ms);
    w.kv_str("local_node_id", &topo.local_node_id);
    w.kv_str("local_role", topo.local_role().as_str());
    w.kv_opt_str("master_node_id", topo.current_master_id.as_deref());
    w.kv_u64("election_term", topo.election_term);
    w.kv_u64("failover_count", topo.failover_count as u64);
    w.kv_u64("config_version", bundle.config_version);

    // Synced wireless/mesh cluster summary (never leak plaintext PSK or R0KH secrets!)
    w.key_obj("cluster_config");
    w.kv_str("ssid", &bundle.ssid);
    w.kv_bool("psk_configured", !bundle.psk.is_empty());
    w.kv_u64("vlan_id", bundle.vlan_id as u64);
    w.kv_bool("guest_enabled", bundle.guest_enabled);
    w.kv_str("guest_ssid", &bundle.guest_ssid);
    w.kv_u64("guest_vlan_id", bundle.guest_vlan_id as u64);
    w.kv_bool("ft_11r_enabled", bundle.ft_enabled);
    w.kv_str(
        "mobility_domain",
        &format!(
            "{:02x}{:02x}",
            bundle.mobility_domain[0], bundle.mobility_domain[1]
        ),
    );
    w.kv_u64("r0kh_count", bundle.r0kh_list.len() as u64);
    w.kv_u64("r1kh_count", bundle.r1kh_list.len() as u64);
    w.kv_str("roam_profile", roam.cfg.profile.as_str());
    w.end_obj();

    // Roaming engine status & counters (aligned with luci-app-zte-roam)
    w.key_obj("roaming");
    w.kv_bool("enabled", roam.cfg.enabled);
    w.kv_str("profile", roam.cfg.profile.as_str());
    w.kv_bool("fdb_evict_enabled", roam.cfg.fdb_evict_enabled);
    w.kv_bool("mld_sta_roam", roam.cfg.mld_sta_roam);
    w.kv_bool("legacy_sta_roam", roam.cfg.legacy_sta_roam);
    w.kv_bool("local_mode", roam.cfg.local_mode);
    w.kv_i64("roam_rssi_5g", roam.cfg.roam_rssi_5g as i64);
    w.kv_i64("roam_rssi_2g", roam.cfg.roam_rssi_2g as i64);
    w.kv_i64("band_steer_5g_bonus", roam.cfg.band_steer_5g_bonus as i64);
    w.kv_i64("band_steer_2g_margin", roam.cfg.band_steer_2g_margin as i64);
    w.kv_i64("roam_rssi_delta", roam.cfg.roam_rssi_delta as i64);
    w.kv_u64("roam_load_limit", roam.cfg.roam_load_limit as u64);
    w.kv_u64("aql_threshold_us", roam.cfg.aql_threshold_us as u64);
    w.key_obj("counters");
    w.kv_u64("btm_2g_to_5g", roam.counters.btm_2g_to_5g as u64);
    w.kv_u64("btm_5g_to_2g", roam.counters.btm_5g_to_2g as u64);
    w.kv_u64("btm_cross_ap", roam.counters.btm_cross_ap as u64);
    w.kv_u64("btm_escalated", roam.counters.btm_escalated as u64);
    w.kv_u64("btm_rejected", roam.counters.btm_rejected as u64);
    w.kv_u64("beacon_req_tx", roam.counters.beacon_req_tx as u64);
    w.kv_u64("beacon_report_rx", roam.counters.beacon_report_rx as u64);
    w.kv_u64("bounce_suppressed", roam.counters.bounce_suppressed as u64);
    w.kv_u64("legacy_kick_tx", roam.counters.legacy_kick_tx as u64);
    w.kv_u64("fdb_evict_ok", roam.counters.fdb_evict_ok as u64);
    w.kv_u64(
        "fdb_evict_denied_fdb",
        roam.counters.fdb_evict_denied_fdb as u64,
    );
    w.kv_u64(
        "fdb_evict_denied_active",
        roam.counters.fdb_evict_denied_active as u64,
    );
    w.end_obj();
    w.key_arr("events");
    for ev in &roam.events {
        w.begin_obj();
        w.kv_u64("age_ms", now_ms.saturating_sub(ev.timestamp_ms));
        w.kv_str("sta", &format_mac(&ev.sta));
        w.kv_str("from_bssid", &format_mac(&ev.from_bssid));
        w.kv_str("to_bssid", &format_mac(&ev.to_bssid));
        w.kv_str("reason", ev.reason.as_str());
        w.kv_i64("cur_rssi", ev.cur_rssi as i64);
        w.kv_i64("target_rssi", ev.target_rssi as i64);
        w.kv_bool("from_11k", ev.from_11k);
        w.kv_bool("disassoc_imminent", ev.disassoc_imminent);
        w.kv_i64("composite_score", ev.composite_score as i64);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();

    // Cluster nodes (local + remote peers)
    w.key_arr("nodes");
    for peer in topo.peers.values() {
        let status = peer.status(
            now_ms,
            topo.degraded_timeout_ms,
            topo.master_offline_timeout_ms,
        );
        w.begin_obj();
        w.kv_str("node_id", &peer.node_id);
        w.kv_str("hostname", &peer.hostname);
        w.kv_str("model", peer.model.as_str());
        w.kv_str("ip", &peer.ip_addr);
        w.kv_u64("tcp_sync_port", peer.tcp_sync_port as u64);
        w.kv_str("role", peer.role.as_str());
        w.kv_str("status", status.as_str());
        w.kv_bool("is_local", peer.is_local);
        w.kv_u64("ha_priority", peer.ha_priority as u64);
        w.kv_str("backhaul_type", peer.backhaul_type.as_str());
        w.kv_u64("backhaul_speed_mbps", peer.backhaul_speed_mbps as u64);
        w.kv_u64("config_version", peer.config_version);
        w.kv_u64("last_seen_age_ms", now_ms.saturating_sub(peer.last_seen_ms));
        w.kv_u64("rtt_ms", peer.rtt_ms as u64);
        w.kv_u64("client_count", peer.clients.len() as u64);

        w.key_arr("radios");
        for r in &peer.radios {
            w.begin_obj();
            w.kv_str("ifname", &r.ifname);
            w.kv_str("bssid", &format_mac(&r.bssid));
            w.kv_str("ssid", &r.ssid);
            w.kv_str("band", r.band_label());
            w.kv_u64("freq_mhz", r.freq_mhz as u64);
            w.kv_u64("channel", r.channel as u64);
            w.kv_u64("width_mhz", r.width_mhz as u64);
            w.kv_u64("load_pct", r.load_pct as u64);
            w.kv_u64("n_assoc", r.n_assoc as u64);
            w.kv_bool("link_usable", r.link_usable);
            w.kv_bool("is_mld", r.is_mld);
            w.kv_u64("aql_backlog_us", r.aql_backlog_us as u64);
            w.kv_bool("woe_direct_available", r.woe_direct_available);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("clients");
        for c in &peer.clients {
            let bounce_rem = roam
                .sta_states
                .get(&c.mac)
                .map(|s| s.bounce_remaining_ms(now_ms))
                .unwrap_or(0);
            w.begin_obj();
            w.kv_str("mac", &format_mac(&c.mac));
            w.kv_str("bssid", &format_mac(&c.bssid));
            w.kv_i64("rssi", c.rssi as i64);
            w.kv_u64("mcs_index", c.mcs_index as u64);
            w.kv_u64("retry_rate_pct", c.retry_rate_pct as u64);
            w.kv_u64("inactive_ms", c.inactive_ms as u64);
            w.kv_u64("connected_age_ms", c.connected_age_ms as u64);
            w.kv_bool("mld_sta", c.mld_sta);
            w.kv_bool("bss_transition", c.bss_transition);
            w.kv_bool("mbo", c.mbo);
            w.kv_bool("woe_direct", c.woe_direct);
            w.kv_u64("bounce_remaining_ms", bounce_rem);
            w.end_obj();
        }
        w.end_arr();

        w.end_obj();
    }
    w.end_arr();

    // Channel congestion evaluation recommendations
    w.key_arr("channel_recommendations");
    for rec in channel_recs {
        w.begin_obj();
        w.kv_str("band", rec.band.as_str());
        w.kv_u64("current_channel", rec.current_channel as u64);
        w.kv_u64("recommended_channel", rec.recommended_channel as u64);
        w.kv_u64("recommended_width_mhz", rec.recommended_width_mhz as u64);
        w.kv_i64("current_score", rec.current_score as i64);
        w.kv_i64("recommended_score", rec.recommended_score as i64);
        w.kv_bool("should_switch", rec.should_switch);
        w.kv_opt_str("defer_reason", rec.defer_reason.as_deref());
        w.kv_str("summary", &rec.summary);
        w.end_obj();
    }
    w.end_arr();

    w.end_obj();
    w.into_string()
}

/// Atomically writes JSON payload to `path` (creates parent dirs, writes `.tmp` and renames).
pub fn write_atomic_json(path: &Path, json: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = PathBuf::from(format!("{}.tmp", path.display()));
    let mut payload = String::with_capacity(json.len() + 1);
    payload.push_str(json);
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    fs::write(&tmp_path, payload)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

pub fn resolve_mesh_state_path(override_path: Option<&str>) -> PathBuf {
    match override_path.filter(|s| !s.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => sysfs::resolve_path(DEFAULT_MESH_STATE_PATH),
    }
}
