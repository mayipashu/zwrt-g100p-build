// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic autonomous self-healing guard returning actionable `HealAction` recommendations.

use std::collections::{BTreeMap, BTreeSet};

use zte_sys::json::JsonWriter;

use crate::ring::{EventKind, FlightEvent, FlightRing, Severity};
use crate::sampler::TelemetrySample;

/// Concrete remediation action returned by the deterministic self-heal evaluator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HealAction {
    QuarantineFlooder {
        target_ip: Option<String>,
        duration_secs: u32,
        reason: String,
    },
    TightenSqm {
        profile: String,
        q0_cap_percent: u8,
        bw_scale_pct: u8,
        reason: String,
    },
    SwitchWan {
        from_wan: String,
        to_wan: String,
        flush_wanid: u8,
        reason: String,
    },
    RebalanceIrq {
        cpus: String,
        enable_idm_ordered: bool,
        reason: String,
    },
    RecoverWoePath {
        reason: String,
    },
    ThrottleSandbox {
        cgroup: String,
        target_high_mb: u32,
        reason: String,
    },
}

impl HealAction {
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::QuarantineFlooder { .. } => "quarantine_flooder",
            Self::TightenSqm { .. } => "tighten_sqm",
            Self::SwitchWan { .. } => "switch_wan",
            Self::RebalanceIrq { .. } => "rebalance_irq",
            Self::RecoverWoePath { .. } => "recover_woe_path",
            Self::ThrottleSandbox { .. } => "throttle_sandbox",
        }
    }

    pub fn reason(&self) -> &str {
        match self {
            Self::QuarantineFlooder { reason, .. }
            | Self::TightenSqm { reason, .. }
            | Self::SwitchWan { reason, .. }
            | Self::RebalanceIrq { reason, .. }
            | Self::RecoverWoePath { reason }
            | Self::ThrottleSandbox { reason, .. } => reason,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealRecommendation {
    pub priority: u8,
    pub trigger: EventKind,
    pub action: HealAction,
    pub command_hint: String,
    pub auto_safe: bool,
}

/// Evaluate recent flight events and optional live telemetry sample to produce
/// a deterministic, priority-sorted list of concrete remediation actions.
pub fn evaluate_heal(
    events: &[FlightEvent],
    sample: Option<&TelemetrySample>,
) -> Vec<HealRecommendation> {
    let mut recs: Vec<HealRecommendation> = Vec::new();
    let mut seen_kinds: BTreeSet<&'static str> = BTreeSet::new();

    let mut push_unique = |rec: HealRecommendation| {
        if seen_kinds.insert(rec.action.kind_name()) {
            recs.push(rec);
        }
    };

    // 1. IDM RX TCP Out-of-Order Spike -> Rebalance IRQ + enforce `idm_rx_ordered=1`
    if let Some(ev) = events
        .iter()
        .rev()
        .find(|e| e.kind == EventKind::IdmTcpOooSpike)
    {
        let prio = if ev.severity == Severity::Critical { 10 } else { 8 };
        push_unique(HealRecommendation {
            priority: prio,
            trigger: EventKind::IdmTcpOooSpike,
            action: HealAction::RebalanceIrq {
                cpus: "0,1".to_string(),
                enable_idm_ordered: true,
                reason: format!("TCPOFOQueue spike detected: {}", ev.summary),
            },
            command_hint: "cpupin apply && echo 1 > /sys/module/zx279133_np/parameters/idm_rx_ordered"
                .to_string(),
            auto_safe: true,
        });
    }

    // 2. ZCAM Collision / PPU Trap -> Quarantine flooder + Tighten SQM
    let ppu_or_zcam = events
        .iter()
        .rev()
        .find(|e| matches!(e.kind, EventKind::PpuTrap | EventKind::ZcamCollision));
    if let Some(ev) = ppu_or_zcam {
        let suspect_ip = ev
            .metrics
            .get("suspect_ip")
            .cloned()
            .or_else(|| sample.and_then(|s| s.suspect_flood_ip.clone()));
        let prio = if ev.severity == Severity::Critical { 9 } else { 7 };

        let cmd_hint = match &suspect_ip {
            Some(ip) => format!("zwrt-fw quarantine {ip} --ttl 300"),
            None => "zwrt-fw status --top-flooders".to_string(),
        };
        push_unique(HealRecommendation {
            priority: prio,
            trigger: ev.kind,
            action: HealAction::QuarantineFlooder {
                target_ip: suspect_ip,
                duration_secs: 300,
                reason: format!("NPU table/queue stress: {}", ev.summary),
            },
            command_hint: cmd_hint,
            auto_safe: ev.severity == Severity::Critical,
        });

        push_unique(HealRecommendation {
            priority: prio.saturating_sub(1),
            trigger: ev.kind,
            action: HealAction::TightenSqm {
                profile: "strict".to_string(),
                q0_cap_percent: 20,
                bw_scale_pct: 85,
                reason: "Clamp NPU 8-queue SQM burst ceiling to relieve PPU/ZCAM pressure"
                    .to_string(),
            },
            command_hint: "sqm-npu-ctl set-profile strict --q0-cap 20".to_string(),
            auto_safe: true,
        });
    }

    // 3. WAN Failover or Critical Optical Loss -> Switch WAN + flush stale ZCAM wanid
    let wan_ev = events.iter().rev().find(|e| {
        e.kind == EventKind::WanFailover
            || (e.kind == EventKind::OpticalDrift && e.severity == Severity::Critical)
    });
    if let Some(ev) = wan_ev {
        let current_wan = ev
            .metrics
            .get("active_wan")
            .filter(|s| !s.is_empty())
            .cloned()
            .or_else(|| {
                sample
                    .filter(|s| !s.active_wan.is_empty())
                    .map(|s| s.active_wan.clone())
            })
            .unwrap_or_else(|| "wan0".to_string());
        let (target_wan, flush_id) = if current_wan == "wan0" {
            ("wan1".to_string(), 0u8)
        } else {
            ("wan0".to_string(), 1u8)
        };
        push_unique(HealRecommendation {
            priority: 10,
            trigger: ev.kind,
            action: HealAction::SwitchWan {
                from_wan: current_wan.clone(),
                to_wan: target_wan.clone(),
                flush_wanid: flush_id,
                reason: format!("Uplink degradation ({}): {}", ev.kind.as_str(), ev.summary),
            },
            command_hint: format!(
                "zwrt-netd flush-wan {flush_id} && zwrt-netd apply --prefer {target_wan}"
            ),
            auto_safe: true,
        });
    }

    // 4. Wi-Fi WOE Fallback / MLO Disconnect -> Recover WOE Path + Rebalance IRQ
    if let Some(ev) = events
        .iter()
        .rev()
        .find(|e| matches!(e.kind, EventKind::WoeFallback | EventKind::MloDisconnect))
    {
        push_unique(HealRecommendation {
            priority: 7,
            trigger: ev.kind,
            action: HealAction::RecoverWoePath {
                reason: format!("Wi-Fi offload/MLO instability: {}", ev.summary),
            },
            command_hint: "zwrt-wifid tune-aql && zwrt-wifid apply".to_string(),
            auto_safe: true,
        });
        push_unique(HealRecommendation {
            priority: 6,
            trigger: ev.kind,
            action: HealAction::RebalanceIrq {
                cpus: "0,1".to_string(),
                enable_idm_ordered: true,
                reason: "Re-pin Wi-Fi/NPU IRQs to prevent MLO/WOE starvation".to_string(),
            },
            command_hint: "cpupin apply".to_string(),
            auto_safe: true,
        });
    }

    // 5. cgroup v2 Pressure -> Throttle optional sandbox apps to protect Core OS RAM
    if let Some(ev) = events
        .iter()
        .rev()
        .find(|e| e.kind == EventKind::CgroupPressure)
    {
        push_unique(HealRecommendation {
            priority: 8,
            trigger: EventKind::CgroupPressure,
            action: HealAction::ThrottleSandbox {
                cgroup: "apps-optional".to_string(),
                target_high_mb: 48,
                reason: format!("Sandbox memory pressure detected: {}", ev.summary),
            },
            command_hint: "zwrt-sandbox limits apps-optional --memory-high 48M".to_string(),
            auto_safe: true,
        });
    }

    recs.sort_by(|a, b| b.priority.cmp(&a.priority));
    recs
}

pub fn recommendations_to_json(recs: &[HealRecommendation]) -> String {
    let mut w = JsonWriter::with_capacity(recs.len() * 192 + 64);
    w.begin_obj();
    w.kv_u64("count", recs.len() as u64);
    w.key_arr("recommendations");
    for r in recs {
        w.begin_obj();
        w.kv_u64("priority", r.priority as u64);
        w.kv_str("trigger", r.trigger.as_str());
        w.kv_str("action", r.action.kind_name());
        w.kv_str("reason", r.action.reason());
        w.kv_str("command_hint", &r.command_hint);
        w.kv_bool("auto_safe", r.auto_safe);
        w.key_obj("params");
        match &r.action {
            HealAction::QuarantineFlooder {
                target_ip,
                duration_secs,
                ..
            } => {
                w.kv_opt_str("target_ip", target_ip.as_deref());
                w.kv_u64("duration_secs", *duration_secs as u64);
            }
            HealAction::TightenSqm {
                profile,
                q0_cap_percent,
                bw_scale_pct,
                ..
            } => {
                w.kv_str("profile", profile);
                w.kv_u64("q0_cap_percent", *q0_cap_percent as u64);
                w.kv_u64("bw_scale_pct", *bw_scale_pct as u64);
            }
            HealAction::SwitchWan {
                from_wan,
                to_wan,
                flush_wanid,
                ..
            } => {
                w.kv_str("from_wan", from_wan);
                w.kv_str("to_wan", to_wan);
                w.kv_u64("flush_wanid", *flush_wanid as u64);
            }
            HealAction::RebalanceIrq {
                cpus,
                enable_idm_ordered,
                ..
            } => {
                w.kv_str("cpus", cpus);
                w.kv_bool("enable_idm_ordered", *enable_idm_ordered);
            }
            HealAction::RecoverWoePath { .. } => {}
            HealAction::ThrottleSandbox {
                cgroup,
                target_high_mb,
                ..
            } => {
                w.kv_str("cgroup", cgroup);
                w.kv_u64("target_high_mb", *target_high_mb as u64);
            }
        }
        w.end_obj();
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

pub fn recommendations_to_text(recs: &[HealRecommendation]) -> String {
    if recs.is_empty() {
        return "HEAL CHECK OK: no remediation actions required\n".to_string();
    }
    let mut out = format!("HEAL CHECK: {} recommended action(s):\n", recs.len());
    for r in recs {
        out.push_str(&format!(
            "  [P{}] {} (trigger={}, auto_safe={}): {}\n       hint: {}\n",
            r.priority,
            r.action.kind_name(),
            r.trigger.as_str(),
            r.auto_safe,
            r.action.reason(),
            r.command_hint
        ));
    }
    out
}

/// Record an executed autonomous remediation into the flight recorder ring as `EventKind::AutoHeal`.
pub fn record_auto_heal(ring: &mut FlightRing, rec: &HealRecommendation) -> u64 {
    let mut metrics = BTreeMap::new();
    metrics.insert("action".into(), rec.action.kind_name().into());
    metrics.insert("trigger".into(), rec.trigger.as_str().into());
    metrics.insert("priority".into(), rec.priority.to_string());
    metrics.insert("command_hint".into(), rec.command_hint.clone());
    ring.push(FlightEvent::new(
        EventKind::AutoHeal,
        Severity::Info,
        "self-heal",
        format!("Applied {}: {}", rec.action.kind_name(), rec.action.reason()),
        metrics,
    ))
}
