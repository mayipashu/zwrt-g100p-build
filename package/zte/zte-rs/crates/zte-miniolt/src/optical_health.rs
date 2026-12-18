// SPDX-License-Identifier: GPL-2.0-only
//! Optical Power Degradation Baseline Tracker:
//! Tracks upstream PON BOSA & downstream FTTR UX3326S BOSA health against a persisted
//! golden baseline, detecting:
//! - `> 2.5 dB` Rx optical power drift (fiber bend, dirty APC connector, splice loss)
//! - Absolute Rx sensitivity / overload faults (`< -27 dBm`, `> -7 dBm`)
//! - Laser Tx bias current anomaly (`> 70 mA` warn, `> 85 mA` crit, or `+15 mA` jump over baseline)
//! - Thermal / Vcc anomalies (`> 68°C` warn, `> 78°C` crit; Vcc outside `3.05..=3.55 V`)
//! - 60-point sparkline ring trend analysis from `zte_pon_shm`

use std::fs;
use std::path::{Path, PathBuf};
use zte_pon_core::pon_shm::{zte_pon_shm, ZTE_PON_SHM_DBM_INVALID, ZTE_PON_SHM_HIST_LEN};
use zte_pon_core::ux3326s_fttr::Ux3326sState;
use zte_sys::json::JsonWriter;
use zte_sys::sysfs;

pub const DEFAULT_BASELINE_PATH: &str = "/run/zwrt/optical-baseline.json";

pub const RX_DRIFT_WARN_DB: f64 = 2.5;
pub const RX_DRIFT_CRIT_DB: f64 = 4.5;
pub const RX_ABS_WARN_LOW_DBM: f64 = -24.0;
pub const RX_ABS_CRIT_LOW_DBM: f64 = -27.0;
pub const RX_ABS_OVERLOAD_DBM: f64 = -7.0;

pub const TX_BIAS_WARN_MA: f64 = 70.0;
pub const TX_BIAS_CRIT_MA: f64 = 85.0;
pub const TX_BIAS_DRIFT_WARN_MA: f64 = 15.0;

pub const TEMP_WARN_C: f64 = 68.0;
pub const TEMP_CRIT_C: f64 = 78.0;
pub const TEMP_MIN_C: f64 = -5.0;

pub const VCC_MIN_V: f64 = 3.05;
pub const VCC_MAX_V: f64 = 3.55;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthSeverity {
    Healthy,
    Warning,
    Critical,
    Unavailable,
}

impl HealthSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::Unavailable => "unavailable",
        }
    }

    fn escalate(self, other: Self) -> Self {
        let rank = |s: Self| match s {
            Self::Unavailable => 0u8,
            Self::Healthy => 1,
            Self::Warning => 2,
            Self::Critical => 3,
        };
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// Instantaneous optical transceiver reading (upstream PON or downstream FTTR BOSA).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OpticalSample {
    pub valid: bool,
    pub rx_power_dbm: f64,
    pub tx_power_dbm: f64,
    pub tx_bias_ma: f64,
    pub temp_c: f64,
    pub vcc_v: f64,
}

impl OpticalSample {
    pub fn from_pon_shm(shm: &zte_pon_shm) -> Self {
        if shm.opt_valid_ddm == 0 {
            return Self {
                valid: false,
                rx_power_dbm: 0.0,
                tx_power_dbm: 0.0,
                tx_bias_ma: 0.0,
                temp_c: 0.0,
                vcc_v: 0.0,
            };
        }
        Self {
            valid: true,
            rx_power_dbm: (shm.opt_rx_dbm_x100 as f64) / 100.0,
            tx_power_dbm: (shm.opt_tx_dbm_x100 as f64) / 100.0,
            tx_bias_ma: (shm.opt_bias_ua10 as f64) / 100.0,
            temp_c: (shm.opt_temp_x100 as f64) / 100.0,
            vcc_v: (shm.opt_vcc_mv as f64) / 1000.0,
        }
    }

    pub fn from_fttr_bosa(bosa: &Ux3326sState) -> Self {
        Self {
            valid: bosa.present && bosa.valid_ddm,
            rx_power_dbm: bosa.rx_power_dbm,
            tx_power_dbm: bosa.tx_power_dbm,
            tx_bias_ma: bosa.tx_bias_ma,
            temp_c: bosa.temp_c,
            vcc_v: bosa.vcc_v,
        }
    }
}

/// Recorded golden optical baseline persisted across reboots/restarts.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OpticalBaseline {
    pub rx_power_dbm: f64,
    pub tx_power_dbm: f64,
    pub tx_bias_ma: f64,
    pub temp_c: f64,
    pub recorded_at_sec: u64,
}

impl OpticalBaseline {
    pub fn from_sample(s: &OpticalSample, now_sec: u64) -> Self {
        Self {
            rx_power_dbm: s.rx_power_dbm,
            tx_power_dbm: s.tx_power_dbm,
            tx_bias_ma: s.tx_bias_ma,
            temp_c: s.temp_c,
            recorded_at_sec: now_sec,
        }
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_f64("rx_power_dbm", self.rx_power_dbm, 2);
        w.kv_f64("tx_power_dbm", self.tx_power_dbm, 2);
        w.kv_f64("tx_bias_ma", self.tx_bias_ma, 2);
        w.kv_f64("temp_c", self.temp_c, 2);
        w.kv_u64("recorded_at_sec", self.recorded_at_sec);
        w.end_obj();
        w.into_string()
    }

    pub fn parse_json(text: &str) -> Option<Self> {
        let extract_f64 = |key: &str| -> Option<f64> {
            let pat = format!("\"{key}\":");
            let idx = text.find(&pat)? + pat.len();
            let num: String = text[idx..]
                .chars()
                .skip_while(|c| c.is_ascii_whitespace())
                .take_while(|c| c.is_ascii_digit() || *c == '-' || *c == '.' || *c == '+')
                .collect();
            num.parse::<f64>().ok()
        };
        let extract_u64 = |key: &str| -> Option<u64> {
            let pat = format!("\"{key}\":");
            let idx = text.find(&pat)? + pat.len();
            let num: String = text[idx..]
                .chars()
                .skip_while(|c| c.is_ascii_whitespace())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            num.parse::<u64>().ok()
        };
        Some(Self {
            rx_power_dbm: extract_f64("rx_power_dbm")?,
            tx_power_dbm: extract_f64("tx_power_dbm")?,
            tx_bias_ma: extract_f64("tx_bias_ma")?,
            temp_c: extract_f64("temp_c")?,
            recorded_at_sec: extract_u64("recorded_at_sec").unwrap_or(0),
        })
    }

    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        fs::write(&tmp, format!("{}\n", self.to_json()))?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Option<Self> {
        let text = fs::read_to_string(path).ok()?;
        Self::parse_json(&text)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RingTrend {
    pub samples: usize,
    pub min_rx_dbm: f64,
    pub max_rx_dbm: f64,
    pub avg_rx_dbm: f64,
    pub delta_first_to_last_db: f64,
}

/// Summarizes the 60-point circular optical Rx power history ring from `zte_pon_shm`.
pub fn summarize_rx_ring(shm: &zte_pon_shm) -> Option<RingTrend> {
    let count = (shm.opt_ring_count as usize).min(ZTE_PON_SHM_HIST_LEN);
    if count == 0 {
        return None;
    }
    let head = (shm.opt_ring_head as usize) % ZTE_PON_SHM_HIST_LEN;
    let start = if count == ZTE_PON_SHM_HIST_LEN {
        head
    } else {
        0
    };

    let mut vals = Vec::with_capacity(count);
    for i in 0..count {
        let raw = shm.rx_dbm_ring[(start + i) % ZTE_PON_SHM_HIST_LEN];
        if raw != ZTE_PON_SHM_DBM_INVALID {
            vals.push((raw as f64) / 100.0);
        }
    }
    if vals.is_empty() {
        return None;
    }
    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    let mut sum = 0.0;
    for &v in &vals {
        if v < min_v {
            min_v = v;
        }
        if v > max_v {
            max_v = v;
        }
        sum += v;
    }
    let delta = vals[vals.len() - 1] - vals[0];
    Some(RingTrend {
        samples: vals.len(),
        min_rx_dbm: min_v,
        max_rx_dbm: max_v,
        avg_rx_dbm: sum / (vals.len() as f64),
        delta_first_to_last_db: delta,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct OpticalHealthReport {
    pub severity: HealthSeverity,
    pub sample: OpticalSample,
    pub baseline: Option<OpticalBaseline>,
    pub rx_drift_db: Option<f64>,
    pub tx_bias_drift_ma: Option<f64>,
    pub anomalies: Vec<String>,
    pub ring_trend: Option<RingTrend>,
}

/// Evaluates an optical reading against its recorded baseline and absolute laser/thermal thresholds.
pub fn evaluate_optical_health(
    sample: OpticalSample,
    baseline: Option<OpticalBaseline>,
    ring_trend: Option<RingTrend>,
) -> OpticalHealthReport {
    if !sample.valid {
        return OpticalHealthReport {
            severity: HealthSeverity::Unavailable,
            sample,
            baseline,
            rx_drift_db: None,
            tx_bias_drift_ma: None,
            anomalies: vec!["optical_ddm_unavailable".to_string()],
            ring_trend,
        };
    }

    let mut severity = HealthSeverity::Healthy;
    let mut anomalies = Vec::new();
    let mut rx_drift_db = None;
    let mut tx_bias_drift_ma = None;

    // 1. Baseline Rx degradation (> 2.5 dB drift) & Tx bias aging check
    if let Some(base) = baseline {
        let rx_delta = sample.rx_power_dbm - base.rx_power_dbm;
        rx_drift_db = Some(rx_delta);
        let rx_loss = -rx_delta; // positive when signal degraded
        if rx_loss >= RX_DRIFT_CRIT_DB {
            severity = severity.escalate(HealthSeverity::Critical);
            anomalies.push(format!(
                "rx_power_critical_degradation({rx_delta:+.2}dB vs baseline {:.2}dBm)",
                base.rx_power_dbm
            ));
        } else if rx_loss > RX_DRIFT_WARN_DB || rx_delta.abs() > RX_DRIFT_WARN_DB {
            severity = severity.escalate(HealthSeverity::Warning);
            anomalies.push(format!(
                "rx_power_drift_exceeds_2.5db({rx_delta:+.2}dB vs baseline {:.2}dBm)",
                base.rx_power_dbm
            ));
        }

        let bias_delta = sample.tx_bias_ma - base.tx_bias_ma;
        tx_bias_drift_ma = Some(bias_delta);
        if bias_delta > TX_BIAS_DRIFT_WARN_MA {
            severity = severity.escalate(HealthSeverity::Warning);
            anomalies.push(format!(
                "tx_bias_aging_jump({bias_delta:+.1}mA vs baseline {:.1}mA)",
                base.tx_bias_ma
            ));
        }
    }

    // 2. Absolute Rx sensitivity & overload bounds
    if sample.rx_power_dbm <= RX_ABS_CRIT_LOW_DBM {
        severity = severity.escalate(HealthSeverity::Critical);
        anomalies.push(format!(
            "rx_power_critical_low({:.2}dBm <= {RX_ABS_CRIT_LOW_DBM:.1}dBm)",
            sample.rx_power_dbm
        ));
    } else if sample.rx_power_dbm <= RX_ABS_WARN_LOW_DBM {
        severity = severity.escalate(HealthSeverity::Warning);
        anomalies.push(format!(
            "rx_power_low({:.2}dBm <= {RX_ABS_WARN_LOW_DBM:.1}dBm)",
            sample.rx_power_dbm
        ));
    } else if sample.rx_power_dbm >= RX_ABS_OVERLOAD_DBM {
        severity = severity.escalate(HealthSeverity::Warning);
        anomalies.push(format!(
            "rx_power_overload({:.2}dBm >= {RX_ABS_OVERLOAD_DBM:.1}dBm)",
            sample.rx_power_dbm
        ));
    }

    // 3. Laser Tx bias absolute thresholds
    if sample.tx_bias_ma >= TX_BIAS_CRIT_MA {
        severity = severity.escalate(HealthSeverity::Critical);
        anomalies.push(format!(
            "tx_bias_critical({:.1}mA >= {TX_BIAS_CRIT_MA:.1}mA)",
            sample.tx_bias_ma
        ));
    } else if sample.tx_bias_ma >= TX_BIAS_WARN_MA {
        severity = severity.escalate(HealthSeverity::Warning);
        anomalies.push(format!(
            "tx_bias_high({:.1}mA >= {TX_BIAS_WARN_MA:.1}mA)",
            sample.tx_bias_ma
        ));
    }

    // 4. Transceiver temperature bounds
    if sample.temp_c >= TEMP_CRIT_C || sample.temp_c < TEMP_MIN_C {
        severity = severity.escalate(HealthSeverity::Critical);
        anomalies.push(format!("bosa_temp_critical({:.1}C)", sample.temp_c));
    } else if sample.temp_c >= TEMP_WARN_C {
        severity = severity.escalate(HealthSeverity::Warning);
        anomalies.push(format!("bosa_temp_high({:.1}C)", sample.temp_c));
    }

    // 5. Supply voltage bounds
    if sample.vcc_v > 0.0 && !(VCC_MIN_V..=VCC_MAX_V).contains(&sample.vcc_v) {
        severity = severity.escalate(HealthSeverity::Warning);
        anomalies.push(format!(
            "bosa_vcc_out_of_range({:.3}V not in {VCC_MIN_V:.2}..{VCC_MAX_V:.2}V)",
            sample.vcc_v
        ));
    }

    OpticalHealthReport {
        severity,
        sample,
        baseline,
        rx_drift_db,
        tx_bias_drift_ma,
        anomalies,
        ring_trend,
    }
}

pub fn resolve_baseline_path(override_path: Option<&str>) -> PathBuf {
    match override_path.filter(|s| !s.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => sysfs::resolve_path(DEFAULT_BASELINE_PATH),
    }
}
