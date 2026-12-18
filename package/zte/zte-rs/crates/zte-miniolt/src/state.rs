// SPDX-License-Identifier: GPL-2.0-only
//! Atomic `/run/zwrt/fttr-state.json` unified telemetry exporter combining:
//! - ZX279201 companion mini-OLT & UX3326S BOSA telemetry
//! - Dual-register laser safety interlock status
//! - Downstream FTTR slave ONU table & allocated bandwidth
//! - Upstream PON auto-detection, OLT vendor quirks, discovered VLANs, and optical health

use crate::hardware::{LaserSafetyReport, MiniOltHardwareSnapshot};
use crate::onboarding::{DiscoveredVlanRule, PonDetectionReport};
use crate::optical_health::OpticalHealthReport;
use crate::slaves::SlaveOnuTracker;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use zte_pon_core::ux3326s_fttr::parse::format_json as format_fttr_hw_json;
use zte_sys::json::JsonWriter;
use zte_sys::sysfs;

pub const DEFAULT_FTTR_STATE_PATH: &str = "/run/zwrt/fttr-state.json";

pub fn format_fttr_state_json(
    hw: &MiniOltHardwareSnapshot,
    laser: &LaserSafetyReport,
    slaves: &SlaveOnuTracker,
    pon: &PonDetectionReport,
    vlans: &[DiscoveredVlanRule],
    opt_health: &OpticalHealthReport,
    now_ms: u64,
) -> String {
    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    w.kv_u64("schema_version", 2);
    w.kv_u64("timestamp_ms", now_ms);

    // Raw ZX279201 + UX3326S hardware JSON directly from zte_pon_core::ux3326s_fttr
    let hw_raw = format_fttr_hw_json(&hw.fttr);
    w.kv_raw("hardware", &hw_raw);

    // Companion interface counters & runtime status
    w.key_obj("companion");
    w.kv_opt_str(
        "spi_dir",
        hw.spi_dir.as_ref().and_then(|p| p.to_str()),
    );
    w.kv_bool("oem_runtime_ready", hw.oem_runtime_ready);
    w.kv_bool("shim_present", hw.shim_present);
    w.kv_bool("runtime_state_active", hw.runtime_state_active);
    w.kv_bool("miniolt_netdev_present", hw.miniolt_netdev_present);
    w.kv_bool("fttr0_present", hw.fttr0_present);
    w.kv_u64("miniolt_rx_packets", hw.miniolt_rx_packets);
    w.kv_u64("miniolt_tx_packets", hw.miniolt_tx_packets);
    w.kv_u64("fttr0_rx_packets", hw.fttr0_rx_packets);
    w.kv_u64("fttr0_tx_packets", hw.fttr0_tx_packets);
    w.key_arr("active_gems");
    for &g in &hw.fttr_gem_list {
        w.val_u64(g as u64);
    }
    w.end_arr();
    w.end_obj();

    // Dual-register laser safety interlock status
    w.key_obj("laser_safety");
    w.kv_bool("safe_to_enable", laser.safe_to_enable);
    w.kv_bool("laser_currently_enabled", laser.laser_currently_enabled);
    w.kv_str(
        "reg_miniolt_tx_dis",
        &format!("0x{:06x}", laser.dual_reg_tx_dis_addr),
    );
    w.kv_str(
        "reg_gpon_dtx_tx_cfg",
        &format!("0x{:06x}", laser.dual_reg_dtx_cfg_addr),
    );
    w.kv_bool("gate_zx279201_ready", laser.gate_zx279201_ready);
    w.kv_bool("gate_serdes_pll_locked", laser.gate_serdes_pll_locked);
    w.kv_bool("gate_bosa_calibrated", laser.gate_bosa_calibrated);
    w.kv_bool("gate_optical_ddm_safe", laser.gate_optical_ddm_safe);
    w.kv_bool("gate_transceiver_seated", laser.gate_transceiver_seated);
    w.kv_bool("gate_control_plane_ready", laser.gate_control_plane_ready);
    w.key_arr("failed_gates");
    for g in &laser.failed_gates {
        w.val_str(g);
    }
    w.end_arr();
    w.end_obj();

    // Downstream FTTR slave ONUs (privacy-safe redacted SN + optical + bandwidth)
    w.key_obj("fttr_slaves");
    w.kv_u64("online", slaves.online_count() as u64);
    w.kv_u64("total", slaves.total_count() as u64);
    w.kv_u64(
        "total_allocated_down_mbps",
        slaves.total_allocated_down_mbps() as u64,
    );
    w.key_arr("nodes");
    for s in slaves.slaves.values() {
        w.begin_obj();
        w.kv_u64("onu_id", s.onu_id as u64);
        w.kv_str("sn", &s.sn_redacted);
        w.kv_str("mac", &s.mac);
        w.kv_str("model", &s.model);
        w.kv_str("link_state", s.link_state.as_str());
        w.key_arr("gem_ports");
        for &g in &s.gem_ports {
            w.val_u64(g as u64);
        }
        w.end_arr();
        match s.rx_power_dbm {
            Some(v) => w.kv_f64("rx_power_dbm", v, 2),
            None => w.kv_null("rx_power_dbm"),
        }
        match s.tx_power_dbm {
            Some(v) => w.kv_f64("tx_power_dbm", v, 2),
            None => w.kv_null("tx_power_dbm"),
        }
        w.kv_u64("allocated_bw_down_mbps", s.allocated_bw_down_mbps as u64);
        w.kv_u64("allocated_bw_up_mbps", s.allocated_bw_up_mbps as u64);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();

    // Upstream PON Auto-Onboarding + OLT vendor quirks
    w.key_obj("upstream_pon");
    w.kv_bool("shm_available", pon.shm_available);
    w.kv_str("mode", pon.mode.as_str());
    w.kv_str("confidence", pon.mode_confidence);
    w.kv_str("onu_state", &pon.onu_state);
    w.kv_u64("onu_id", pon.onu_id as u64);
    w.kv_bool("rx_los", pon.rx_los);
    w.kv_bool("pll_locked", pon.pll_locked);
    w.kv_bool("cdr_locked", pon.cdr_locked);
    w.kv_bool("ds_synced", pon.ds_synced);
    w.kv_bool("service_ready", pon.service_ready);
    w.kv_u64("nominal_down_mbps", pon.nominal_down_mbps as u64);
    w.kv_u64("nominal_up_mbps", pon.nominal_up_mbps as u64);
    w.kv_str("olt_vendor", pon.olt_quirks.vendor.as_str());
    w.kv_str("olt_vendor_id", &pon.olt_quirks.vendor_id_raw);
    w.kv_str("olt_equip_id", &pon.olt_quirks.equip_id_raw);
    w.kv_str(
        "recommended_enh_row_mode",
        pon.olt_quirks.recommended_enh_row_mode,
    );
    w.kv_str(
        "recommended_omci_tx_mode",
        pon.olt_quirks.recommended_omci_tx_mode,
    );
    w.kv_str(
        "recommended_omci_ik_mode",
        pon.olt_quirks.recommended_omci_ik_mode,
    );
    w.kv_str("next_step", &pon.next_step);
    w.end_obj();

    // Discovered OLT-pushed VLAN rules for Cockpit 1-click binding
    w.key_arr("discovered_vlans");
    for v in vlans {
        w.begin_obj();
        w.kv_u64("vid", v.vid as u64);
        match v.uni_vid {
            Some(u) => w.kv_u64("uni_vid", u as u64),
            None => w.kv_null("uni_vid"),
        }
        match v.ani_vid {
            Some(a) => w.kv_u64("ani_vid", a as u64),
            None => w.kv_null("ani_vid"),
        }
        w.kv_str("vlan_action", v.vlan_action);
        w.kv_u64("pbit_mask", v.pbit_mask as u64);
        w.kv_bool("multicast", v.multicast);
        w.kv_u64("gem_id", v.gem_id as u64);
        w.kv_u64("alloc_id", v.alloc_id as u64);
        w.kv_str("role", v.role.as_str());
        w.kv_str("suggested_ifname", &v.suggested_ifname);
        w.kv_str("suggested_proto", v.suggested_proto);
        w.end_obj();
    }
    w.end_arr();

    // Optical Power Degradation Baseline Health
    w.key_obj("optical_health");
    w.kv_str("severity", opt_health.severity.as_str());
    w.kv_bool("valid", opt_health.sample.valid);
    if opt_health.sample.valid {
        w.kv_f64("rx_power_dbm", opt_health.sample.rx_power_dbm, 2);
        w.kv_f64("tx_power_dbm", opt_health.sample.tx_power_dbm, 2);
        w.kv_f64("tx_bias_ma", opt_health.sample.tx_bias_ma, 2);
        w.kv_f64("temp_c", opt_health.sample.temp_c, 2);
        w.kv_f64("vcc_v", opt_health.sample.vcc_v, 3);
    }
    match opt_health.rx_drift_db {
        Some(d) => w.kv_f64("rx_drift_db", d, 2),
        None => w.kv_null("rx_drift_db"),
    }
    match opt_health.tx_bias_drift_ma {
        Some(d) => w.kv_f64("tx_bias_drift_ma", d, 2),
        None => w.kv_null("tx_bias_drift_ma"),
    }
    w.key_arr("anomalies");
    for a in &opt_health.anomalies {
        w.val_str(a);
    }
    w.end_arr();
    w.end_obj();

    w.end_obj();
    w.into_string()
}

pub fn write_atomic_json(path: &Path, json: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let mut payload = String::with_capacity(json.len() + 1);
    payload.push_str(json);
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    fs::write(&tmp, payload)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn resolve_fttr_state_path(override_path: Option<&str>) -> PathBuf {
    match override_path.filter(|s| !s.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => sysfs::resolve_path(DEFAULT_FTTR_STATE_PATH),
    }
}
