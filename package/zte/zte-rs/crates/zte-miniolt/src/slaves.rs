// SPDX-License-Identifier: GPL-2.0-only
//! Downstream FTTR Slave ONU Tracker:
//! Tracks per-slave MAC/SN, optical Rx/Tx dBm, link state, GEM ports, and allocated bandwidth.

use crate::ctsgw::{format_gpon_sn, redact_gpon_sn, GemportReport};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlaveLinkState {
    Online,
    Ranging,
    Los,
    Offline,
}

impl SlaveLinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Ranging => "ranging",
            Self::Los => "los",
            Self::Offline => "offline",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SlaveOnu {
    pub onu_id: u16,
    pub sn_display: String,
    pub sn_redacted: String,
    pub mac: String,
    pub model: String,
    pub link_state: SlaveLinkState,
    pub gem_ports: Vec<u16>,
    pub rx_power_dbm: Option<f64>,
    pub tx_power_dbm: Option<f64>,
    pub allocated_bw_down_mbps: u32,
    pub allocated_bw_up_mbps: u32,
    pub last_seen_ms: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SlaveOnuTracker {
    pub slaves: BTreeMap<String, SlaveOnu>,
    pub default_down_bw_mbps: u32,
    pub default_up_bw_mbps: u32,
}

impl SlaveOnuTracker {
    pub fn new() -> Self {
        Self {
            slaves: BTreeMap::new(),
            // ZX279201 downstream GPON symmetric 2.5G profile (`gpon_sym_2g5`)
            default_down_bw_mbps: 2500,
            default_up_bw_mbps: 1250,
        }
    }

    /// Merges a live `libctsgw.so` Event 1 GEM-port / ONU-SN report into the slave table.
    pub fn ingest_gemport_report(&mut self, report: &GemportReport, now_ms: u64) {
        // Group GEM ports by SN (or synthetic GEM key if SN bytes were omitted)
        let mut grouped: BTreeMap<String, Vec<u16>> = BTreeMap::new();
        for b in &report.bindings {
            let key = match b.sn_bytes {
                Some(sn) => format_gpon_sn(&sn),
                None => format!("ONU-GEM-{}", b.gem_port),
            };
            let entry = grouped.entry(key).or_default();
            if !entry.contains(&b.gem_port) {
                entry.push(b.gem_port);
            }
        }

        // Mark previously known slaves absent from this report as offline
        for (sn, slave) in self.slaves.iter_mut() {
            if !grouped.contains_key(sn) {
                slave.link_state = SlaveLinkState::Offline;
                slave.gem_ports.clear();
            }
        }

        let active_count = grouped.len().max(1) as u32;
        let fair_down = (self.default_down_bw_mbps / active_count).max(100);
        let fair_up = (self.default_up_bw_mbps / active_count).max(100);

        let mut next_id = self
            .slaves
            .values()
            .map(|s| s.onu_id)
            .max()
            .unwrap_or(0);

        for (sn, gems) in grouped {
            let entry = self.slaves.entry(sn.clone()).or_insert_with(|| {
                next_id = next_id.saturating_add(1);
                let model = infer_slave_model_from_sn(&sn);
                SlaveOnu {
                    onu_id: next_id,
                    sn_display: sn.clone(),
                    sn_redacted: redact_gpon_sn(&sn),
                    mac: String::new(),
                    model,
                    link_state: SlaveLinkState::Online,
                    gem_ports: Vec::new(),
                    rx_power_dbm: None,
                    tx_power_dbm: None,
                    allocated_bw_down_mbps: fair_down,
                    allocated_bw_up_mbps: fair_up,
                    last_seen_ms: now_ms,
                }
            });
            entry.link_state = SlaveLinkState::Online;
            entry.gem_ports = gems;
            entry.allocated_bw_down_mbps = fair_down;
            entry.allocated_bw_up_mbps = fair_up;
            entry.last_seen_ms = now_ms;
        }
    }

    /// Updates optical Rx/Tx dBm and MAC address telemetry for a specific slave ONU.
    pub fn update_slave_telemetry(
        &mut self,
        sn: &str,
        mac: Option<&str>,
        rx_dbm: Option<f64>,
        tx_dbm: Option<f64>,
        down_bw_mbps: Option<u32>,
        up_bw_mbps: Option<u32>,
        now_ms: u64,
    ) {
        if let Some(slave) = self.slaves.get_mut(sn) {
            if let Some(m) = mac {
                slave.mac = m.to_string();
            }
            if let Some(rx) = rx_dbm {
                slave.rx_power_dbm = Some(rx);
                if rx <= -30.0 {
                    slave.link_state = SlaveLinkState::Los;
                }
            }
            if let Some(tx) = tx_dbm {
                slave.tx_power_dbm = Some(tx);
            }
            if let Some(d) = down_bw_mbps {
                slave.allocated_bw_down_mbps = d;
            }
            if let Some(u) = up_bw_mbps {
                slave.allocated_bw_up_mbps = u;
            }
            slave.last_seen_ms = now_ms;
        }
    }

    pub fn online_count(&self) -> u32 {
        self.slaves
            .values()
            .filter(|s| s.link_state == SlaveLinkState::Online)
            .count() as u32
    }

    pub fn total_count(&self) -> u32 {
        self.slaves.len() as u32
    }

    pub fn total_allocated_down_mbps(&self) -> u32 {
        self.slaves
            .values()
            .filter(|s| s.link_state == SlaveLinkState::Online)
            .map(|s| s.allocated_bw_down_mbps)
            .sum()
    }
}

fn infer_slave_model_from_sn(sn: &str) -> String {
    if sn.starts_with("ZTEG") {
        "ZTE-FTTR-Slave".to_string()
    } else if sn.starts_with("HWTC") {
        "Huawei-FTTR-Slave".to_string()
    } else if sn.starts_with("FHTT") {
        "FiberHome-FTTR-Slave".to_string()
    } else {
        "Generic-FTTR-ONU".to_string()
    }
}
