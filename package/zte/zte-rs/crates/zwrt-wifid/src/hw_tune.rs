// SPDX-License-Identifier: GPL-2.0-only
//! Hardware Low-Latency AQL & MT7993 WOE Direct Tuning:
//! - Applies MT7993 AQL budgets (`aql_threshold=12000`, `VO 2000/5000`, `VI 2000/6000`,
//!   `BE 2000/5000`, `BK 1500/3000`) via `/sys/kernel/debug/ieee80211/phy*`
//! - Configures `zte_woe_en` & MLD offload module parameters in `/etc/modules.d/mt7996e`
//!   and reads live `/sys/module/mt7996e/parameters/*` state
//! - Pins MT7993 PCIe & ZX279133 WOE IRQs off CPU0

use std::fs;
use std::path::{Path, PathBuf};
use zte_sys::json::JsonWriter;
use zte_sys::sysfs::resolve_path;

use crate::config::{AqlBudget, WoeConfig};

pub const IEEE80211_DEBUGFS_ROOT: &str = "/sys/kernel/debug/ieee80211";
pub const MT7996E_MODCONF_PATH: &str = "/etc/modules.d/mt7996e";
pub const MT7996E_PARAMS_DIR: &str = "/sys/module/mt7996e/parameters";

/// Per-PHY AQL apply & readback status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhyAqlReport {
    pub phy: String,
    pub threshold_written: bool,
    pub limits_written: bool,
    pub current_threshold: Option<u32>,
    pub current_txq_limit: Option<String>,
}

/// Combined AQL tuning outcome across all detected `phy*` radios.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AqlApplyReport {
    pub budget: Option<AqlBudget>,
    pub phys: Vec<PhyAqlReport>,
}

impl AqlApplyReport {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        if let Some(b) = self.budget {
            w.kv_u64("threshold_us", b.threshold_us as u64);
            w.key_obj("txq_limits_us");
            w.key_arr("vo");
            w.val_u64(b.vo.0 as u64);
            w.val_u64(b.vo.1 as u64);
            w.end_arr();
            w.key_arr("vi");
            w.val_u64(b.vi.0 as u64);
            w.val_u64(b.vi.1 as u64);
            w.end_arr();
            w.key_arr("be");
            w.val_u64(b.be.0 as u64);
            w.val_u64(b.be.1 as u64);
            w.end_arr();
            w.key_arr("bk");
            w.val_u64(b.bk.0 as u64);
            w.val_u64(b.bk.1 as u64);
            w.end_arr();
            w.end_obj();
        }
        w.key_arr("phys");
        for p in &self.phys {
            w.begin_obj();
            w.kv_str("phy", &p.phy);
            w.kv_bool("threshold_written", p.threshold_written);
            w.kv_bool("limits_written", p.limits_written);
            match p.current_threshold {
                Some(v) => w.kv_u64("current_threshold", v as u64),
                None => w.kv_null("current_threshold"),
            }
            w.kv_opt_str("current_txq_limit", p.current_txq_limit.as_deref());
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
    }
}

/// Live `mt7996e` WOE & MLD kernel module parameter snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WoeModuleState {
    pub runtime_woe_en: Option<bool>,
    pub runtime_mld5_direct: Option<bool>,
    pub runtime_mld5_all: Option<bool>,
    pub runtime_mld5_mlo: Option<bool>,
    pub runtime_mld2: Option<bool>,
    pub runtime_mru: Option<bool>,
    pub configured_woe_en: Option<bool>,
    pub reboot_required: bool,
}

impl WoeModuleState {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        write_opt_bool(w, "runtime_woe_en", self.runtime_woe_en);
        write_opt_bool(w, "runtime_mld5_direct", self.runtime_mld5_direct);
        write_opt_bool(w, "runtime_mld5_all", self.runtime_mld5_all);
        write_opt_bool(w, "runtime_mld5_mlo", self.runtime_mld5_mlo);
        write_opt_bool(w, "runtime_mld2", self.runtime_mld2);
        write_opt_bool(w, "runtime_mru", self.runtime_mru);
        write_opt_bool(w, "configured_woe_en", self.configured_woe_en);
        w.kv_bool("reboot_required", self.reboot_required);
        w.end_obj();
    }
}

fn write_opt_bool(w: &mut JsonWriter, k: &str, v: Option<bool>) {
    match v {
        Some(b) => w.kv_bool(k, b),
        None => w.kv_null(k),
    }
}

/// Apply MT7993 AQL budgets (`aql_threshold` + `aql_txq_limit` AC0..AC3) to every `phy*` under `root`.
pub fn apply_aql_budget(debugfs_root_override: Option<&Path>, budget: AqlBudget) -> AqlApplyReport {
    let root: PathBuf = debugfs_root_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_path(IEEE80211_DEBUGFS_ROOT));

    let mut report = AqlApplyReport {
        budget: Some(budget),
        phys: Vec::new(),
    };

    let Ok(rd) = fs::read_dir(&root) else {
        return report;
    };

    let mut phys: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            if name.starts_with("phy") && e.path().is_dir() {
                Some((name, e.path()))
            } else {
                None
            }
        })
        .collect();
    phys.sort_by(|a, b| a.0.cmp(&b.0));

    let ac_lines = [
        format!("0 {} {}\n", budget.vo.0, budget.vo.1),
        format!("1 {} {}\n", budget.vi.0, budget.vi.1),
        format!("2 {} {}\n", budget.be.0, budget.be.1),
        format!("3 {} {}\n", budget.bk.0, budget.bk.1),
    ];
    let thr_line = format!("{}\n", budget.threshold_us);

    for (phy_name, phy_dir) in phys {
        let lim_path = phy_dir.join("aql_txq_limit");
        let thr_path = phy_dir.join("aql_threshold");

        let mut limits_written = false;
        if lim_path.exists() {
            // Write each AC line sequentially — Linux mac80211 debugfs `aql_txq_limit`
            // parses one `<ac> <low_us> <high_us>` record per write() syscall.
            let mut all_ok = true;
            for line in &ac_lines {
                if fs::write(&lim_path, line).is_err() {
                    all_ok = false;
                }
            }
            limits_written = all_ok;
        }

        let threshold_written = thr_path.exists() && fs::write(&thr_path, &thr_line).is_ok();

        let current_threshold = fs::read_to_string(&thr_path)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        let current_txq_limit = fs::read_to_string(&lim_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        report.phys.push(PhyAqlReport {
            phy: phy_name,
            threshold_written,
            limits_written,
            current_threshold,
            current_txq_limit,
        });
    }

    report
}

/// Read current AQL debugfs settings without mutating anything.
pub fn read_aql_status(debugfs_root_override: Option<&Path>) -> Vec<PhyAqlReport> {
    let root: PathBuf = debugfs_root_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_path(IEEE80211_DEBUGFS_ROOT));
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(&root) else {
        return out;
    };
    let mut phys: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            if name.starts_with("phy") && e.path().is_dir() {
                Some((name, e.path()))
            } else {
                None
            }
        })
        .collect();
    phys.sort_by(|a, b| a.0.cmp(&b.0));

    for (phy_name, phy_dir) in phys {
        let current_threshold = fs::read_to_string(phy_dir.join("aql_threshold"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        let current_txq_limit = fs::read_to_string(phy_dir.join("aql_txq_limit"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        out.push(PhyAqlReport {
            phy: phy_name,
            threshold_written: false,
            limits_written: false,
            current_threshold,
            current_txq_limit,
        });
    }
    out
}

/// Pure rewriter for `/etc/modules.d/mt7996e`, updating `zte_woe_en` and MLD offload flags
/// while preserving all comments and unrelated parameters (`zte_woe_poll_ms`, etc.).
pub fn rewrite_mt7996e_modconf(orig: Option<&str>, woe: &WoeConfig) -> String {
    let desired: [(&str, &str); 6] = [
        ("zte_woe_en", if woe.zte_woe_en { "1" } else { "0" }),
        ("zte_mld5_direct", if woe.zte_mld5_direct { "1" } else { "0" }),
        ("zte_mld5_all", if woe.zte_mld5_all { "1" } else { "0" }),
        ("zte_mld5_mlo", if woe.zte_mld5_mlo { "1" } else { "0" }),
        ("zte_mld2", if woe.zte_mld2 { "1" } else { "0" }),
        ("zte_mru", if woe.zte_mru { "1" } else { "0" }),
    ];

    let Some(existing) = orig else {
        let mut line = String::from("mt7996e");
        for (k, v) in desired {
            line.push(' ');
            line.push_str(k);
            line.push('=');
            line.push_str(v);
        }
        line.push('\n');
        return line;
    };

    let mut found_mod_line = false;
    let mut out = String::with_capacity(existing.len() + 64);

    for line in existing.lines() {
        let trimmed = line.trim_start();
        if trimmed.split_ascii_whitespace().next() == Some("mt7996e") && !found_mod_line {
            found_mod_line = true;
            let (code_part, comment_part) = match line.find('#') {
                Some(idx) => (&line[..idx], Some(&line[idx..])),
                None => (line, None),
            };
            let mut extra_tokens: Vec<&str> = Vec::new();
            for tok in code_part.split_ascii_whitespace().skip(1) {
                let is_managed = desired
                    .iter()
                    .any(|(k, _)| tok.starts_with(k) && tok.as_bytes().get(k.len()) == Some(&b'='));
                if !is_managed {
                    extra_tokens.push(tok);
                }
            }
            out.push_str("mt7996e");
            for (k, v) in desired {
                out.push(' ');
                out.push_str(k);
                out.push('=');
                out.push_str(v);
            }
            for tok in extra_tokens {
                out.push(' ');
                out.push_str(tok);
            }
            if let Some(c) = comment_part {
                out.push(' ');
                out.push_str(c.trim_end());
            }
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }

    if !found_mod_line {
        out.push_str("mt7996e");
        for (k, v) in desired {
            out.push(' ');
            out.push_str(k);
            out.push('=');
            out.push_str(v);
        }
        out.push('\n');
    }
    out
}

/// Read live `mt7996e` WOE kernel parameters and `/etc/modules.d/mt7996e` configuration.
pub fn read_woe_module_state(
    params_dir_override: Option<&Path>,
    modconf_override: Option<&Path>,
) -> WoeModuleState {
    let pdir = params_dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_path(MT7996E_PARAMS_DIR));
    let mconf = modconf_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_path(MT7996E_MODCONF_PATH));

    let read_param = |name: &str| -> Option<bool> {
        let s = fs::read_to_string(pdir.join(name)).ok()?;
        match s.trim() {
            "Y" | "y" | "1" => Some(true),
            "N" | "n" | "0" => Some(false),
            _ => None,
        }
    };

    let runtime_woe_en = read_param("zte_woe_en");
    let configured_woe_en = fs::read_to_string(&mconf).ok().and_then(|text| {
        for line in text.lines() {
            let mut toks = line.split_ascii_whitespace();
            if toks.next() != Some("mt7996e") {
                continue;
            }
            for tok in toks {
                if tok.starts_with('#') {
                    break;
                }
                if let Some(v) = tok.strip_prefix("zte_woe_en=") {
                    return match v {
                        "1" => Some(true),
                        "0" => Some(false),
                        _ => None,
                    };
                }
            }
        }
        None
    });

    let reboot_required = match (runtime_woe_en, configured_woe_en) {
        (Some(rt), Some(cfg)) => rt != cfg,
        _ => false,
    };

    WoeModuleState {
        runtime_woe_en,
        runtime_mld5_direct: read_param("zte_mld5_direct"),
        runtime_mld5_all: read_param("zte_mld5_all"),
        runtime_mld5_mlo: read_param("zte_mld5_mlo"),
        runtime_mld2: read_param("zte_mld2"),
        runtime_mru: read_param("zte_mru"),
        configured_woe_en,
        reboot_required,
    }
}

/// Persist `zte_woe_en` & MLD offload module options atomically into `/etc/modules.d/mt7996e`
/// and return the resulting live vs configured state.
pub fn configure_woe(
    woe: &WoeConfig,
    params_dir_override: Option<&Path>,
    modconf_override: Option<&Path>,
) -> Result<WoeModuleState, String> {
    let mconf = modconf_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_path(MT7996E_MODCONF_PATH));
    let orig = fs::read_to_string(&mconf).ok();
    let updated = rewrite_mt7996e_modconf(orig.as_deref(), woe);

    if let Some(parent) = mconf.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating '{}': {e}", parent.display()))?;
    }
    let tmp = mconf.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, &updated)
        .map_err(|e| format!("failed writing '{}': {e}", tmp.display()))?;
    fs::rename(&tmp, &mconf)
        .map_err(|e| format!("failed updating '{}': {e}", mconf.display()))?;

    // If kernel exposes writable `zte_woe_en` sysfs parameter in future driver builds, write it;
    // otherwise standard `0444` module_param takes effect cleanly on reload/reboot.
    let pdir = params_dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_path(MT7996E_PARAMS_DIR));
    let _ = fs::write(
        pdir.join("zte_woe_en"),
        if woe.zte_woe_en { "1\n" } else { "0\n" },
    );

    if woe.tune_irqs {
        tune_wifi_woe_irqs();
    }

    Ok(read_woe_module_state(
        params_dir_override,
        modconf_override,
    ))
}

/// Pin MT7993 PCIe MSI + ZX279133 WOE IRQs to CPU1 (keeping CPU0 free for PON/control plane),
/// matching `g100s-lowlat` & `99-zte-wifi-fw4`. Safely no-ops if `/proc/irq` is unavailable.
pub fn tune_wifi_woe_irqs() -> usize {
    let Ok(interrupts) = fs::read_to_string(resolve_path("/proc/interrupts")) else {
        return 0;
    };
    let ncpu = fs::read_to_string(resolve_path("/proc/cpuinfo"))
        .map(|s| {
            s.lines()
                .filter(|l| l.trim_start().starts_with("processor"))
                .count()
        })
        .unwrap_or(1);
    if ncpu < 2 {
        return 0;
    }

    let mut tuned = 0usize;
    for line in interrupts.lines() {
        let Some((irq_raw, _)) = line.split_once(':') else {
            continue;
        };
        let irq = irq_raw.trim();
        if irq.is_empty() || !irq.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let mask: Option<&str> = if line.contains("zx279133-pon") {
            Some("1")
        } else if line.contains("zx-woe-tx") {
            Some(if ncpu >= 4 { "4" } else { "1" })
        } else if line.contains("zx-woe1") {
            Some(if ncpu >= 4 { "8" } else { "2" })
        } else if line.contains("mt7996e")
            || line.contains("zx-woe0")
            || line.contains("zx-woe-rx")
        {
            Some("2")
        } else {
            None
        };

        if let Some(m) = mask {
            let aff_path = resolve_path(&format!("/proc/irq/{irq}/smp_affinity"));
            if fs::write(&aff_path, format!("{m}\n")).is_ok() {
                tuned += 1;
            }
        }
    }
    tuned
}
