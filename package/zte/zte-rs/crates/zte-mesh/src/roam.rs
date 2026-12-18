// SPDX-License-Identifier: GPL-2.0-only
//! Hardware-Aware Wi-Fi 7 MLO / WOE Roaming Decision Engine.
//!
//! Preserves 100% of the OEM-aligned `luci-app-zte-roam` / `101-fttr-intelligent-roaming`
//! semantics:
//! - Presets (`balanced`, `aggressive`, `conservative`) with exact RSSI/load/bounce thresholds
//! - 802.11k adaptive probing (`Active -> Passive -> Table`, Apple `rrm=0x43` & `rsni=0` RCPI)
//! - 2.4 GHz deadband `[weak_2g, roam_rssi_2g)` + scan exponential backoff (`10s..300s`)
//! - Strict Wi-Fi 7 MLO safety boundary (never intra-AP split true MLO STAs)
//! - Gentle-first 802.11v BTM with critical-weak escalation & BTM-reject backoff (`60s..300s`)
//! - Sliding-window anti-ping-pong cooldown (`3 / 60s -> 1200s` dwell)
//!
//! Upgraded for ZWRT-OS 2.0 with composite hardware-aware AP scoring:
//! - Per-link RSSI (11k RCPI preferred over observed)
//! - MCS index quality
//! - Frame retry rate degradation trigger & penalty
//! - MT7993 AQL queue backlog penalty (`aql_threshold = 12000 us`)
//! - WOE direct-path hardware offload availability bonus

use crate::topology::{ClientSnapshot, RadioNode};
use std::collections::{HashMap, VecDeque};
use zte_sys::uci::UciPackage;

pub const NO_SIGNAL: i16 = 255;
pub const ROAM_LOG_MAX: usize = 32;
pub const BOUNCE_HIST_MAX: usize = 8;
pub const MT7993_AQL_THRESHOLD_US: u32 = 12_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoamProfile {
    Balanced,
    Aggressive,
    Conservative,
}

impl RoamProfile {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "aggressive" => Self::Aggressive,
            "conservative" => Self::Conservative,
            _ => Self::Balanced,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Aggressive => "aggressive",
            Self::Conservative => "conservative",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BeaconMeasurementMode {
    Passive = 0,
    Active = 1,
    Table = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoamReason {
    None,
    Band2gTo5g,
    Band5gTo2g,
    CrossAp,
    BtmQuery,
    LegacyKick,
    FdbEvict,
    BounceBlock,
}

impl RoamReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Band2gTo5g => "band_2g_to_5g",
            Self::Band5gTo2g => "band_5g_to_2g",
            Self::CrossAp => "cross_ap",
            Self::BtmQuery => "btm_query",
            Self::LegacyKick => "legacy_kick",
            Self::FdbEvict => "fdb_evict",
            Self::BounceBlock => "bounce_block",
        }
    }
}

/// Complete roaming policy configuration (1:1 aligned with `luci-app-zte-roam` presets +
/// ZWRT-OS 2.0 MT7993 AQL/WOE/MCS/retry weights).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoamConfig {
    pub enabled: bool,
    pub profile: RoamProfile,
    pub local_mode: bool,
    pub roam_rssi_5g: i16,
    pub roam_rssi_2g: i16,
    pub band_steer_5g_bonus: i16,
    pub band_steer_2g_margin: i16,
    pub roam_rssi_delta: i16,
    pub roam_load_limit: u8,
    pub roam_trigger_interval_ms: u64,
    pub roam_scan_interval_ms: u64,
    pub initial_connect_delay_ms: u64,
    pub measurement_report_timeout_ms: u64,
    pub seen_policy_timeout_ms: u64,
    pub steer_reject_timeout_ms: u64,
    pub bounce_window_ms: u64,
    pub bounce_limit: u8,
    pub bounce_dwell_ms: u64,
    pub auto_disassoc_imminent: bool,
    pub btm_disassoc_timer: u16,
    pub mld_sta_roam: bool,
    pub legacy_sta_roam: bool,
    pub fdb_evict_enabled: bool,
    pub fdb_evict_inactive_ms: u32,
    // Hardware-aware ZWRT-OS 2.0 thresholds
    pub retry_rate_trigger_pct: u8,
    pub aql_threshold_us: u32,
    pub woe_direct_bonus: i32,
}

impl RoamConfig {
    pub fn from_profile(profile: RoamProfile) -> Self {
        match profile {
            RoamProfile::Aggressive => Self {
                enabled: true,
                profile,
                local_mode: false,
                roam_rssi_5g: -65,
                roam_rssi_2g: -58,
                band_steer_5g_bonus: 20,
                band_steer_2g_margin: 8,
                roam_rssi_delta: 8,
                roam_load_limit: 75,
                roam_trigger_interval_ms: 10_000,
                roam_scan_interval_ms: 8_000,
                initial_connect_delay_ms: 5_000,
                measurement_report_timeout_ms: 120_000,
                seen_policy_timeout_ms: 30_000,
                steer_reject_timeout_ms: 60_000,
                bounce_window_ms: 60_000,
                bounce_limit: 3,
                bounce_dwell_ms: 900_000,
                auto_disassoc_imminent: true,
                btm_disassoc_timer: 30,
                mld_sta_roam: false,
                legacy_sta_roam: false,
                fdb_evict_enabled: true,
                fdb_evict_inactive_ms: 200,
                retry_rate_trigger_pct: 20,
                aql_threshold_us: MT7993_AQL_THRESHOLD_US,
                woe_direct_bonus: 6,
            },
            RoamProfile::Conservative => Self {
                enabled: true,
                profile,
                local_mode: false,
                roam_rssi_5g: -75,
                roam_rssi_2g: -55,
                band_steer_5g_bonus: 15,
                band_steer_2g_margin: 12,
                roam_rssi_delta: 12,
                roam_load_limit: 85,
                roam_trigger_interval_ms: 30_000,
                roam_scan_interval_ms: 15_000,
                initial_connect_delay_ms: 5_000,
                measurement_report_timeout_ms: 120_000,
                seen_policy_timeout_ms: 30_000,
                steer_reject_timeout_ms: 60_000,
                bounce_window_ms: 60_000,
                bounce_limit: 3,
                bounce_dwell_ms: 1_200_000,
                auto_disassoc_imminent: false,
                btm_disassoc_timer: 30,
                mld_sta_roam: false,
                legacy_sta_roam: false,
                fdb_evict_enabled: true,
                fdb_evict_inactive_ms: 200,
                retry_rate_trigger_pct: 30,
                aql_threshold_us: MT7993_AQL_THRESHOLD_US,
                woe_direct_bonus: 6,
            },
            RoamProfile::Balanced => Self {
                enabled: true,
                profile,
                local_mode: false,
                roam_rssi_5g: -70,
                roam_rssi_2g: -60,
                band_steer_5g_bonus: 20,
                band_steer_2g_margin: 10,
                roam_rssi_delta: 10,
                roam_load_limit: 80,
                roam_trigger_interval_ms: 15_000,
                roam_scan_interval_ms: 10_000,
                initial_connect_delay_ms: 5_000,
                measurement_report_timeout_ms: 120_000,
                seen_policy_timeout_ms: 30_000,
                steer_reject_timeout_ms: 60_000,
                bounce_window_ms: 60_000,
                bounce_limit: 3,
                bounce_dwell_ms: 1_200_000,
                auto_disassoc_imminent: true,
                btm_disassoc_timer: 30,
                mld_sta_roam: false,
                legacy_sta_roam: false,
                fdb_evict_enabled: true,
                fdb_evict_inactive_ms: 200,
                retry_rate_trigger_pct: 25,
                aql_threshold_us: MT7993_AQL_THRESHOLD_US,
                woe_direct_bonus: 6,
            },
        }
    }

    /// Loads overlay from `/etc/config/zte_roam` (non-invasive, preserves unset fields as preset defaults).
    pub fn load_from_uci() -> Self {
        let Some(pkg) = UciPackage::load("zte_roam") else {
            return Self::from_profile(RoamProfile::Balanced);
        };
        let Some(sec) = pkg.section_by_name("global") else {
            return Self::from_profile(RoamProfile::Balanced);
        };
        let profile = sec
            .get("profile")
            .map(RoamProfile::parse)
            .unwrap_or(RoamProfile::Balanced);
        let mut cfg = Self::from_profile(profile);

        if let Some(v) = sec.get("enabled") {
            cfg.enabled = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Some(v) = sec.get("local_mode") {
            cfg.local_mode = v == "1";
        }
        if let Some(v) = sec.get("fdb_evict_enabled") {
            cfg.fdb_evict_enabled = v == "1";
        }
        if let Some(v) = sec.get("mld_sta_roam") {
            cfg.mld_sta_roam = v == "1";
        }
        if let Some(v) = sec.get("legacy_sta_roam") {
            cfg.legacy_sta_roam = v == "1";
        }
        if let Some(v) = sec.get("auto_disassoc_imminent") {
            cfg.auto_disassoc_imminent = v == "1";
        }
        if let Some(v) = sec.get("roam_rssi_5g").and_then(|s| s.parse().ok()) {
            cfg.roam_rssi_5g = v;
        }
        if let Some(v) = sec.get("roam_rssi_2g").and_then(|s| s.parse().ok()) {
            cfg.roam_rssi_2g = v;
        }
        if let Some(v) = sec.get("band_steer_5g_bonus").and_then(|s| s.parse().ok()) {
            cfg.band_steer_5g_bonus = v;
        }
        if let Some(v) = sec.get("band_steer_2g_margin").and_then(|s| s.parse().ok()) {
            cfg.band_steer_2g_margin = v;
        }
        if let Some(v) = sec.get("roam_rssi_delta").and_then(|s| s.parse().ok()) {
            cfg.roam_rssi_delta = v;
        }
        if let Some(v) = sec.get("roam_load_limit").and_then(|s| s.parse().ok()) {
            cfg.roam_load_limit = v;
        }
        if let Some(v) = sec.get("bounce_limit").and_then(|s| s.parse().ok()) {
            cfg.bounce_limit = v;
        }
        if let Some(v) = sec.get("bounce_dwell_ms").and_then(|s| s.parse().ok()) {
            cfg.bounce_dwell_ms = v;
        }
        if let Some(v) = sec.get("fdb_evict_inactive_ms").and_then(|s| s.parse().ok()) {
            cfg.fdb_evict_inactive_ms = v;
        }
        cfg
    }
}

/// 802.11k Beacon Measurement Report received from a STA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeaconReport {
    pub bssid: [u8; 6],
    pub rcpi: u8,
    pub rsni: u8,
    pub timestamp_ms: u64,
}

impl BeaconReport {
    /// Converts 802.11k RCPI to signed RSSI dBm, preserving Apple `rsni == 0` -> `rcpi - 255`.
    pub fn to_rssi(self) -> i16 {
        if self.rsni == 0 {
            (self.rcpi as i16) - 255
        } else {
            ((self.rcpi as i16) / 2) - 110
        }
    }
}

/// Selects the highest-priority supported 802.11k Beacon Measurement mode:
/// `Active (1) -> Passive (0) -> Table (2)` (supports Apple `rrm_caps = 0x43` Table-only).
pub fn select_beacon_measurement_mode(rrm_caps: u8) -> Option<BeaconMeasurementMode> {
    // IEEE 802.11 RRM Enabled Capabilities octet 0:
    // bit 4 = Passive (0x10), bit 5 = Active (0x20), bit 6 = Table (0x40)
    if (rrm_caps & (1 << 5)) != 0 {
        Some(BeaconMeasurementMode::Active)
    } else if (rrm_caps & (1 << 4)) != 0 {
        Some(BeaconMeasurementMode::Passive)
    } else if (rrm_caps & (1 << 6)) != 0 {
        Some(BeaconMeasurementMode::Table)
    } else {
        None
    }
}

/// Candidate AP entry presented to the composite hardware-aware scorer.
#[derive(Clone, Debug)]
pub struct CandidateAp {
    pub radio: RadioNode,
    pub same_ap: bool,
    pub observed_rssi: Option<i16>,
    pub observed_seen_ms: u64,
}

/// Per-STA persistent roaming state (bounce history, 11k reports, BTM tries & reject backoff).
#[derive(Clone, Debug, Default)]
pub struct StaRoamState {
    pub roam_hist: VecDeque<u64>,
    pub bounce_until_ms: u64,
    pub last_steer_ms: u64,
    pub btm_gentle_tries: u8,
    pub btm_reject_streak: u8,
    pub last_btm_reject_ms: u64,
    pub scan_req_ms: u64,
    pub scan_pending: bool,
    pub scan_empty_streak: u8,
    pub steer_tx_count: u32,
    pub steer_reject_count: u32,
    pub fdb_evict_count: u32,
    pub reports: HashMap<[u8; 6], BeaconReport>,
}

impl StaRoamState {
    pub fn is_bounce_blocked(&self, now_ms: u64) -> bool {
        self.bounce_until_ms > 0 && now_ms < self.bounce_until_ms
    }

    pub fn bounce_remaining_ms(&self, now_ms: u64) -> u64 {
        self.bounce_until_ms.saturating_sub(now_ms)
    }

    pub fn record_roam_event(&mut self, cfg: &RoamConfig, now_ms: u64) {
        while let Some(&ts) = self.roam_hist.front() {
            if now_ms.saturating_sub(ts) > cfg.bounce_window_ms {
                self.roam_hist.pop_front();
            } else {
                break;
            }
        }
        if self.roam_hist.len() >= BOUNCE_HIST_MAX {
            self.roam_hist.pop_front();
        }
        self.roam_hist.push_back(now_ms);
        if cfg.bounce_limit > 0 && self.roam_hist.len() >= cfg.bounce_limit as usize {
            self.bounce_until_ms = now_ms.saturating_add(cfg.bounce_dwell_ms);
        }
    }

    pub fn record_btm_response(&mut self, status_code: u8, now_ms: u64) {
        if status_code != 0 {
            self.btm_reject_streak = self.btm_reject_streak.saturating_add(1).min(8);
            self.last_btm_reject_ms = now_ms;
            self.steer_reject_count = self.steer_reject_count.saturating_add(1);
        } else {
            self.btm_reject_streak = 0;
        }
    }

    pub fn btm_reject_backoff_active(&self, cfg: &RoamConfig, now_ms: u64) -> bool {
        if self.btm_reject_streak == 0 || now_ms < self.last_btm_reject_ms {
            return false;
        }
        let shift = if self.btm_reject_streak > 1 {
            (self.btm_reject_streak - 1).min(3)
        } else {
            0
        };
        let backoff = (cfg.steer_reject_timeout_ms << shift).min(300_000);
        now_ms.saturating_sub(self.last_btm_reject_ms) < backoff
    }

    pub fn effective_rssi(
        &self,
        cand: &CandidateAp,
        cfg: &RoamConfig,
        now_ms: u64,
    ) -> (Option<i16>, bool) {
        if let Some(rep) = self.reports.get(&cand.radio.bssid) {
            if now_ms >= rep.timestamp_ms
                && now_ms - rep.timestamp_ms <= cfg.measurement_report_timeout_ms
            {
                let rssi = rep.to_rssi();
                if (-110..0).contains(&rssi) {
                    return (Some(rssi), true);
                }
            }
        }
        if let Some(obs) = cand.observed_rssi {
            if (-120..0).contains(&obs)
                && now_ms >= cand.observed_seen_ms
                && now_ms - cand.observed_seen_ms <= cfg.seen_policy_timeout_ms
            {
                return (Some(obs), false);
            }
        }
        (None, false)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoamCounters {
    pub btm_2g_to_5g: u32,
    pub btm_5g_to_2g: u32,
    pub btm_cross_ap: u32,
    pub btm_escalated: u32,
    pub btm_rejected: u32,
    pub beacon_req_tx: u32,
    pub beacon_report_rx: u32,
    pub bounce_suppressed: u32,
    pub legacy_kick_tx: u32,
    pub fdb_evict_ok: u32,
    pub fdb_evict_denied_fdb: u32,
    pub fdb_evict_denied_active: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoamEvent {
    pub timestamp_ms: u64,
    pub sta: [u8; 6],
    pub from_bssid: [u8; 6],
    pub to_bssid: [u8; 6],
    pub reason: RoamReason,
    pub cur_rssi: i16,
    pub target_rssi: i16,
    pub from_11k: bool,
    pub disassoc_imminent: bool,
    pub composite_score: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SteeringAction {
    None {
        reason: &'static str,
    },
    RequestBeaconScan {
        sta: [u8; 6],
        mode: BeaconMeasurementMode,
    },
    SendBtm {
        sta: [u8; 6],
        target_bssid: [u8; 6],
        target_ifname: String,
        reason: RoamReason,
        target_rssi: i16,
        from_11k: bool,
        disassoc_imminent: bool,
        disassoc_timer: u16,
        composite_score: i32,
    },
    LegacyKickBan {
        sta: [u8; 6],
        target_bssid: [u8; 6],
        ban_ms: u32,
        target_rssi: i16,
    },
}

/// Breakdown of the hardware-aware composite score for a candidate AP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateScore {
    pub total: i32,
    pub rssi_component: i32,
    pub band_bonus: i32,
    pub mcs_adjustment: i32,
    pub retry_relief: i32,
    pub aql_penalty: i32,
    pub woe_bonus: i32,
    pub load_penalty: i32,
}

/// Computes the hardware-aware composite score for migrating `sta` (on `cur_radio`) to `cand`.
pub fn compute_composite_score(
    cfg: &RoamConfig,
    cur_radio: &RadioNode,
    sta: &ClientSnapshot,
    cand: &CandidateAp,
    cand_rssi: i16,
) -> CandidateScore {
    let rssi_component = cand_rssi as i32;
    let band_bonus = if cand.radio.is_5g() {
        cfg.band_steer_5g_bonus as i32
    } else {
        0
    };

    // MCS index quality: if current link has collapsed to low MCS (<= 3 on 5G or <= 2 on 2.4G),
    // reward moving to a cleaner candidate AP.
    let mcs_adjustment = if sta.mcs_index <= 2 {
        8
    } else if sta.mcs_index <= 4 {
        4
    } else if sta.mcs_index >= 10 && cand.same_ap && !cand.radio.is_5g() {
        -4
    } else {
        0
    };

    // Frame retry rate relief: high retry rate on current link boosts switching motivation.
    let retry_relief = if sta.retry_rate_pct >= cfg.retry_rate_trigger_pct {
        ((sta.retry_rate_pct.saturating_sub(cfg.retry_rate_trigger_pct) as i32) / 3).min(12) + 4
    } else {
        0
    };

    // MT7993 AQL queue backlog penalty on the candidate radio (proportional above 50% threshold).
    let half_thresh = (cfg.aql_threshold_us / 2).max(1);
    let aql_penalty = if cand.radio.aql_backlog_us > half_thresh {
        let excess = cand.radio.aql_backlog_us - half_thresh;
        let scaled = ((excess as i64 * 15) / (cfg.aql_threshold_us.max(1) as i64)) as i32;
        -scaled.min(25)
    } else {
        0
    };

    // Bonus if candidate AP has MT7993 WOE hardware direct-path active (vs CPU fallback).
    let woe_bonus = if cand.radio.woe_direct_available {
        cfg.woe_direct_bonus
    } else {
        -4
    };

    // Penalize high channel busy load (even below hard roam_load_limit), plus bonus if current
    // radio has severe AQL backlog relative to candidate.
    let mut load_penalty = -((cand.radio.load_pct as i32) / 10);
    if cur_radio.aql_backlog_us > cfg.aql_threshold_us
        && cand.radio.aql_backlog_us < cur_radio.aql_backlog_us / 2
    {
        load_penalty += 5;
    }

    let total = rssi_component
        + band_bonus
        + mcs_adjustment
        + retry_relief
        + aql_penalty
        + woe_bonus
        + load_penalty;

    CandidateScore {
        total,
        rssi_component,
        band_bonus,
        mcs_adjustment,
        retry_relief,
        aql_penalty,
        woe_bonus,
        load_penalty,
    }
}

/// Stateful roaming controller holding per-STA state, counters, and 32-entry event timeline.
#[derive(Clone, Debug)]
pub struct RoamEngine {
    pub cfg: RoamConfig,
    pub counters: RoamCounters,
    pub events: VecDeque<RoamEvent>,
    pub sta_states: HashMap<[u8; 6], StaRoamState>,
}

impl RoamEngine {
    pub fn new(cfg: RoamConfig) -> Self {
        Self {
            cfg,
            counters: RoamCounters::default(),
            events: VecDeque::with_capacity(ROAM_LOG_MAX),
            sta_states: HashMap::new(),
        }
    }

    pub fn record_event(&mut self, ev: RoamEvent) {
        if self.events.len() >= ROAM_LOG_MAX {
            self.events.pop_front();
        }
        self.events.push_back(ev);
    }

    pub fn ingest_beacon_report(&mut self, sta_mac: [u8; 6], report: BeaconReport) {
        self.counters.beacon_report_rx = self.counters.beacon_report_rx.saturating_add(1);
        self.sta_states
            .entry(sta_mac)
            .or_default()
            .reports
            .insert(report.bssid, report);
    }

    pub fn ingest_btm_response(&mut self, sta_mac: [u8; 6], status_code: u8, now_ms: u64) {
        if status_code != 0 {
            self.counters.btm_rejected = self.counters.btm_rejected.saturating_add(1);
        }
        self.sta_states
            .entry(sta_mac)
            .or_default()
            .record_btm_response(status_code, now_ms);
    }

    /// Finds the highest-scoring eligible target AP for `sta` on `cur_radio`.
    pub fn find_best_target<'a>(
        &self,
        cur_radio: &RadioNode,
        sta: &ClientSnapshot,
        sta_state: &StaRoamState,
        candidates: &'a [CandidateAp],
        now_ms: u64,
    ) -> Option<(&'a CandidateAp, i16, bool, RoamReason, CandidateScore)> {
        let cur_5g = cur_radio.is_5g();
        let overloaded = self.cfg.roam_load_limit > 0
            && (cur_radio.load_pct >= self.cfg.roam_load_limit
                || cur_radio.aql_backlog_us > self.cfg.aql_threshold_us);
        let degraded_air = sta.retry_rate_pct >= self.cfg.retry_rate_trigger_pct
            || (cur_5g && sta.mcs_index <= 2);

        let mut best: Option<(&CandidateAp, i16, bool, RoamReason, CandidateScore)> = None;

        for cand in candidates {
            if cand.radio.bssid == cur_radio.bssid {
                continue;
            }
            if cand.radio.ssid.is_empty() || cand.radio.ssid != cur_radio.ssid {
                continue;
            }
            if !cand.radio.rrm_neighbor_ready {
                continue;
            }
            if cand.radio.max_assoc > 0 && cand.radio.n_assoc >= cand.radio.max_assoc {
                continue;
            }
            if self.cfg.roam_load_limit > 0 && cand.radio.load_pct >= self.cfg.roam_load_limit {
                continue;
            }

            let cand_5g = cand.radio.is_5g();
            if cand.same_ap {
                if !cand.radio.link_usable {
                    continue;
                }
                // Strict OEM MLO safety guard: never intra-AP band-steer a true MLO STA
                if sta.mld_sta {
                    continue;
                }
                if cur_radio.is_mld && (!sta.legacy_authorized || !sta.link_confirmed) {
                    continue;
                }
                if cur_5g == cand_5g {
                    continue;
                }
            } else {
                if self.cfg.local_mode {
                    continue;
                }
                if sta.mld_sta && !self.cfg.mld_sta_roam {
                    continue;
                }
            }

            let (mut cand_rssi_opt, from_11k) = sta_state.effective_rssi(cand, &self.cfg, now_ms);
            let allow_fallback = select_beacon_measurement_mode(sta.rrm_caps).is_none()
                || (sta_state.scan_req_ms > 0
                    && now_ms.saturating_sub(sta_state.scan_req_ms) >= 1_500);

            let reason: RoamReason;
            if !cur_5g && cand_5g {
                // 2.4G -> 5G upgrade
                if cand.same_ap
                    && cand_rssi_opt.is_none()
                    && allow_fallback
                    && sta.rssi >= self.cfg.roam_rssi_2g
                {
                    cand_rssi_opt = Some(sta.rssi - 6);
                }
                let Some(cand_rssi) = cand_rssi_opt else {
                    continue;
                };
                if cand_rssi < self.cfg.roam_rssi_5g {
                    continue;
                }
                if cand.same_ap {
                    if sta.rssi < self.cfg.roam_rssi_2g && !overloaded && !degraded_air {
                        continue;
                    }
                } else if cand_rssi + self.cfg.band_steer_5g_bonus
                    < sta.rssi + self.cfg.roam_rssi_delta
                {
                    continue;
                }
                reason = if cand.same_ap {
                    RoamReason::Band2gTo5g
                } else {
                    RoamReason::CrossAp
                };
            } else if cur_5g && !cand_5g {
                // 5G -> 2.4G weak-signal downgrade
                if sta.rssi >= self.cfg.roam_rssi_5g && !overloaded && !degraded_air {
                    continue;
                }
                if cand.same_ap
                    && cand_rssi_opt.is_none()
                    && allow_fallback
                    && sta.rssi <= self.cfg.roam_rssi_5g - 4
                {
                    cand_rssi_opt = Some(sta.rssi + self.cfg.band_steer_2g_margin);
                }
                let Some(cand_rssi) = cand_rssi_opt else {
                    continue;
                };
                if !overloaded
                    && !degraded_air
                    && (cand_rssi - sta.rssi) < self.cfg.band_steer_2g_margin
                {
                    continue;
                }
                reason = if cand.same_ap {
                    RoamReason::Band5gTo2g
                } else {
                    RoamReason::CrossAp
                };
            } else {
                // Same-band cross-AP roaming: separate 2.4G weak floor = roam_rssi_5g - 5
                let trigger_rssi = if cur_5g {
                    self.cfg.roam_rssi_5g
                } else {
                    self.cfg.roam_rssi_5g - 5
                };
                if sta.rssi >= trigger_rssi && !overloaded && !degraded_air {
                    continue;
                }
                let Some(cand_rssi) = cand_rssi_opt else {
                    continue;
                };
                if !overloaded && !degraded_air && (cand_rssi - sta.rssi) < self.cfg.roam_rssi_delta
                {
                    continue;
                }
                reason = RoamReason::CrossAp;
            }

            let cand_rssi = cand_rssi_opt.unwrap_or(NO_SIGNAL);
            let score = compute_composite_score(&self.cfg, cur_radio, sta, cand, cand_rssi);
            if best.as_ref().is_none_or(|b| score.total > b.4.total) {
                best = Some((cand, cand_rssi, from_11k, reason, score));
            }
        }

        best
    }

    /// Evaluates one connected STA on `cur_radio` and emits the exact steering decision.
    pub fn evaluate_station(
        &mut self,
        cur_radio: &RadioNode,
        sta: &ClientSnapshot,
        candidates: &[CandidateAp],
        now_ms: u64,
    ) -> SteeringAction {
        if !self.cfg.enabled {
            return SteeringAction::None {
                reason: "roaming_disabled",
            };
        }
        if !cur_radio.link_usable {
            return SteeringAction::None {
                reason: "cur_link_unusable",
            };
        }
        if !(-120..0).contains(&sta.rssi) {
            return SteeringAction::None {
                reason: "invalid_rssi",
            };
        }
        if cur_radio.is_mld {
            if sta.mld_sta {
                if !self.cfg.mld_sta_roam {
                    return SteeringAction::None {
                        reason: "mld_sta_roam_disabled",
                    };
                }
            } else if !sta.legacy_authorized || !sta.link_confirmed {
                return SteeringAction::None {
                    reason: "mld_link_unconfirmed",
                };
            }
        }
        if (sta.connected_age_ms as u64) < self.cfg.initial_connect_delay_ms {
            return SteeringAction::None {
                reason: "initial_connect_delay",
            };
        }

        let cur_5g = cur_radio.is_5g();
        let weak_2g = self.cfg.roam_rssi_5g - 5;
        let has_usable_5g_peer = !cur_5g
            && candidates.iter().any(|c| {
                c.radio.is_5g()
                    && c.radio.bssid != cur_radio.bssid
                    && c.radio.ssid == cur_radio.ssid
                    && c.radio.rrm_neighbor_ready
                    && (!c.same_ap || c.radio.link_usable)
                    && (c.radio.max_assoc == 0 || c.radio.n_assoc < c.radio.max_assoc)
                    && (self.cfg.roam_load_limit == 0 || c.radio.load_pct < self.cfg.roam_load_limit)
            });

        let overloaded = self.cfg.roam_load_limit > 0
            && (cur_radio.load_pct >= self.cfg.roam_load_limit
                || cur_radio.aql_backlog_us > self.cfg.aql_threshold_us);
        let degraded_air = sta.retry_rate_pct >= self.cfg.retry_rate_trigger_pct
            || (cur_5g && sta.mcs_index <= 2);

        // 2.4G clean deadband [weak_2g .. roam_rssi_2g) unless overloaded or severe retry degradation
        let upgrade_2g = !cur_5g
            && has_usable_5g_peer
            && !sta.mld_sta
            && sta.rssi >= self.cfg.roam_rssi_2g;
        let weak_link = if cur_5g {
            sta.rssi < self.cfg.roam_rssi_5g
        } else {
            sta.rssi < weak_2g
        };
        let needs_eval = upgrade_2g || weak_link || overloaded || degraded_air;

        let state = self.sta_states.entry(sta.mac).or_default();

        if state.last_steer_ms > 0
            && now_ms.saturating_sub(state.last_steer_ms) < self.cfg.roam_trigger_interval_ms
        {
            return SteeringAction::None {
                reason: "trigger_interval_cooldown",
            };
        }

        if state.btm_reject_backoff_active(&self.cfg, now_ms) {
            return SteeringAction::None {
                reason: "btm_reject_backoff",
            };
        }

        if !needs_eval {
            state.btm_gentle_tries = 0;
            state.scan_empty_streak = 0;
            state.scan_pending = false;
            return SteeringAction::None {
                reason: "signal_healthy_or_deadband",
            };
        }

        if state.is_bounce_blocked(now_ms) {
            self.counters.bounce_suppressed = self.counters.bounce_suppressed.saturating_add(1);
            self.record_event(RoamEvent {
                timestamp_ms: now_ms,
                sta: sta.mac,
                from_bssid: cur_radio.bssid,
                to_bssid: [0u8; 6],
                reason: RoamReason::BounceBlock,
                cur_rssi: sta.rssi,
                target_rssi: NO_SIGNAL,
                from_11k: false,
                disassoc_imminent: false,
                composite_score: 0,
            });
            return SteeringAction::None {
                reason: "bounce_cooldown_active",
            };
        }

        // 802.11k adaptive beacon request with exponential backoff on empty scans
        if let Some(mode) = select_beacon_measurement_mode(sta.rrm_caps) {
            let mut scan_int = self.cfg.roam_scan_interval_ms.max(1_000);
            if upgrade_2g && !weak_link && !overloaded && !degraded_air && state.scan_empty_streak > 0
            {
                let shift = state.scan_empty_streak.min(5);
                scan_int = (scan_int << shift).min(300_000);
            }
            let has_fresh_11k = state.scan_req_ms > 0
                && state
                    .reports
                    .values()
                    .any(|r| r.bssid != cur_radio.bssid && r.timestamp_ms >= state.scan_req_ms);

            if !state.scan_pending
                && (state.scan_req_ms == 0
                    || now_ms.saturating_sub(state.scan_req_ms) >= scan_int)
            {
                state.scan_req_ms = now_ms;
                state.scan_pending = true;
                self.counters.beacon_req_tx = self.counters.beacon_req_tx.saturating_add(1);
                return SteeringAction::RequestBeaconScan { sta: sta.mac, mode };
            }
            if state.scan_pending {
                if now_ms.saturating_sub(state.scan_req_ms) < 1_500 && !has_fresh_11k {
                    return SteeringAction::None {
                        reason: "awaiting_11k_report",
                    };
                }
                state.scan_pending = false;
            } else if upgrade_2g
                && !weak_link
                && !overloaded
                && !degraded_air
                && state.scan_empty_streak > 0
            {
                return SteeringAction::None {
                    reason: "scan_empty_backoff",
                };
            }
        }

        let state_snapshot = self
            .sta_states
            .get(&sta.mac)
            .cloned()
            .unwrap_or_default();
        let best = self.find_best_target(cur_radio, sta, &state_snapshot, candidates, now_ms);

        let Some((target, target_rssi, from_11k, reason, score)) = best else {
            if upgrade_2g && !weak_link && !overloaded && !degraded_air {
                let st = self.sta_states.entry(sta.mac).or_default();
                st.scan_empty_streak = st.scan_empty_streak.saturating_add(1).min(5);
                st.scan_req_ms = now_ms;
            }
            return SteeringAction::None {
                reason: "no_eligible_candidate",
            };
        };

        let target_bssid = target.radio.bssid;
        let target_ifname = target.radio.ifname.clone();
        let crit_rssi = (if cur_5g { self.cfg.roam_rssi_5g } else { weak_2g }) - 8;

        let st = self.sta_states.entry(sta.mac).or_default();
        st.scan_empty_streak = 0;

        if sta.bss_transition {
            let escalate = self.cfg.auto_disassoc_imminent
                && st.btm_gentle_tries >= 2
                && sta.rssi < crit_rssi;
            let disassoc_timer = if escalate {
                self.cfg.btm_disassoc_timer
            } else {
                0
            };

            st.last_steer_ms = now_ms;
            st.btm_gentle_tries = st.btm_gentle_tries.saturating_add(1);
            st.steer_tx_count = st.steer_tx_count.saturating_add(1);
            st.record_roam_event(&self.cfg, now_ms);

            match reason {
                RoamReason::Band2gTo5g => {
                    self.counters.btm_2g_to_5g = self.counters.btm_2g_to_5g.saturating_add(1)
                }
                RoamReason::Band5gTo2g => {
                    self.counters.btm_5g_to_2g = self.counters.btm_5g_to_2g.saturating_add(1)
                }
                _ => self.counters.btm_cross_ap = self.counters.btm_cross_ap.saturating_add(1),
            }
            if escalate {
                self.counters.btm_escalated = self.counters.btm_escalated.saturating_add(1);
            }

            self.record_event(RoamEvent {
                timestamp_ms: now_ms,
                sta: sta.mac,
                from_bssid: cur_radio.bssid,
                to_bssid: target_bssid,
                reason,
                cur_rssi: sta.rssi,
                target_rssi,
                from_11k,
                disassoc_imminent: escalate,
                composite_score: score.total,
            });

            return SteeringAction::SendBtm {
                sta: sta.mac,
                target_bssid,
                target_ifname,
                reason,
                target_rssi,
                from_11k,
                disassoc_imminent: escalate,
                disassoc_timer,
                composite_score: score.total,
            };
        }

        if self.cfg.legacy_sta_roam
            && !sta.mld_sta
            && sta.rssi < crit_rssi
            && target_rssi != NO_SIGNAL
            && (target_rssi - sta.rssi) >= self.cfg.roam_rssi_delta
        {
            st.last_steer_ms = now_ms;
            st.record_roam_event(&self.cfg, now_ms);
            self.counters.legacy_kick_tx = self.counters.legacy_kick_tx.saturating_add(1);
            self.record_event(RoamEvent {
                timestamp_ms: now_ms,
                sta: sta.mac,
                from_bssid: cur_radio.bssid,
                to_bssid: target_bssid,
                reason: RoamReason::LegacyKick,
                cur_rssi: sta.rssi,
                target_rssi,
                from_11k,
                disassoc_imminent: true,
                composite_score: score.total,
            });
            return SteeringAction::LegacyKickBan {
                sta: sta.mac,
                target_bssid,
                ban_ms: 5_000,
                target_rssi,
            };
        }

        SteeringAction::None {
            reason: "sta_no_11v_and_legacy_disabled",
        }
    }
}
