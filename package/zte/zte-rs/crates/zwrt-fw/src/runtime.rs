// SPDX-License-Identifier: GPL-2.0-only
//! Atomic `nft -f -` executor, kernel capability prober (Broadcom Fullcone & per-device HW flowtable),
//! dynamic `quarantine`/`unquarantine` engine, and `/run/zwrt/fw-state.json` snapshot persistence.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::realtime_sec;
use zte_sys::sysfs::resolve_path;

use crate::compiler::{compile_ruleset, CompileOptions};
use crate::config::{
    is_valid_ipv4_or_cidr, is_valid_ipv6_or_cidr, FirewallConfig, FullconeMode, QuarantineEntry,
    DEFAULT_QUARANTINE_PATH, DEFAULT_STATE_PATH,
};
use crate::discover::{discover_flowtable_devices, DiscoveredFlowDevices};
use crate::parser::{parse_nft_table_list, LiveTableStatus};

/// Outcome of compiling/checking/applying the firewall ruleset.
#[derive(Clone, Debug)]
pub struct ApplyReport {
    pub dry_run: bool,
    pub applied: bool,
    pub ruleset: String,
    pub discovered: DiscoveredFlowDevices,
    pub active_devices: Vec<String>,
    pub hw_offload_active: bool,
    pub fullcone_active: bool,
    pub warnings: Vec<String>,
}

impl ApplyReport {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_bool("dry_run", self.dry_run);
        w.kv_bool("applied", self.applied);
        w.kv_bool("hw_offload", self.hw_offload_active);
        w.kv_bool("fullcone", self.fullcone_active);
        w.kv_u64("ruleset_bytes", self.ruleset.len() as u64);
        w.key_arr("flowtable_devices");
        for d in &self.active_devices {
            w.val_str(d);
        }
        w.end_arr();
        w.key_arr("warnings");
        for warn in &self.warnings {
            w.val_str(warn);
        }
        w.end_arr();
        w.end_obj();
    }
}

/// Candidate absolute paths searched before falling back to `"nft"` in `PATH`.
pub const NFT_CANDIDATE_PATHS: &[&str] = &["/usr/sbin/nft", "/sbin/nft"];

/// Resolve the `nft` executable path, preferring `/usr/sbin/nft`, then `/sbin/nft`,
/// and finally falling back to `"nft"` via `PATH` lookup.
pub fn resolve_nft_binary() -> std::path::PathBuf {
    resolve_nft_binary_from_candidates(NFT_CANDIDATE_PATHS)
}

/// Testable helper resolving the first existing file from `candidates`, or `"nft"`.
pub fn resolve_nft_binary_from_candidates(candidates: &[&str]) -> std::path::PathBuf {
    for &cand in candidates {
        let p = Path::new(cand);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    std::path::PathBuf::from("nft")
}

/// Run `nft` with given args and optional stdin payload.
pub fn run_nft(args: &[&str], stdin_payload: Option<&str>) -> Result<String, String> {
    let nft_bin = resolve_nft_binary();
    let mut cmd = Command::new(&nft_bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", nft_bin.display()))?;

    if let Some(data) = stdin_payload {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(data.as_bytes())
                .map_err(|e| format!("failed writing ruleset to nft stdin: {e}"))?;
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for nft: {e}"))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("nft exited with status {}", output.status)
        } else {
            stderr
        })
    }
}

/// Probe whether the running kernel & `nft` binary support `masquerade fullcone` (patch 983/984).
pub fn probe_fullcone_support() -> bool {
    let probe = "\
add table inet zwrt_fc_probe\n\
add chain inet zwrt_fc_probe srcnat { type nat hook postrouting priority srcnat; }\n\
add rule inet zwrt_fc_probe srcnat meta nfproto ipv4 masquerade fullcone\n";
    run_nft(&["-c", "-f", "-"], Some(probe)).is_ok()
}

/// Probe whether `flowtable` with `flags offload;` is supported for a specific set of devices
/// (matching `004-fw4-probe-hardware-offload-per-device.patch`).
pub fn probe_hw_offload_devices(devices: &[String]) -> bool {
    if devices.is_empty() {
        return false;
    }
    let probe = format!(
        "add table inet zwrt_hw_probe\n\
         add flowtable inet zwrt_hw_probe ft {{ hook ingress priority filter; devices = {{ {} }}; flags offload; }}\n",
        devices.join(", ")
    );
    run_nft(&["-c", "-f", "-"], Some(&probe)).is_ok()
}

/// Filter candidate flowtable devices individually so a single software-only bridge port
/// never disables hardware offload on all other devices (patch `004` semantics).
pub fn resolve_probed_hw_devices(candidates: &[String]) -> (Vec<String>, bool, Vec<String>) {
    let mut warnings = Vec::new();
    let mut supported = Vec::new();
    for dev in candidates {
        if probe_hw_offload_devices(std::slice::from_ref(dev)) {
            supported.push(dev.clone());
        } else {
            warnings.push(format!(
                "device '{dev}' rejected hardware flowtable probe; excluded from HW flowtable"
            ));
        }
    }
    if !supported.is_empty() && probe_hw_offload_devices(&supported) {
        (supported, true, warnings)
    } else {
        if !candidates.is_empty() {
            warnings.push(
                "hardware flowtable offload unavailable; falling back to software flowtable"
                    .to_string(),
            );
        }
        (candidates.to_vec(), false, warnings)
    }
}

/// Load persisted quarantine entries written by `zwrt-flight` or `zwrt-fw quarantine`,
/// merging them into `cfg` so `reload` never drops active flood blocks.
pub fn merge_persisted_quarantine(cfg: &mut FirewallConfig) {
    let path = resolve_path(DEFAULT_QUARANTINE_PATH);
    let Ok(text) = fs::read_to_string(&path) else {
        return;
    };
    let now = realtime_sec();
    for line in text.lines() {
        // Simple line-oriented format inside JSON or plain records: look for `"addr":"..."` + `"expires_at":N`
        if let Some(addr) = extract_json_str(line, "addr") {
            let expires_at = extract_json_u64(line, "expires_at").unwrap_or(0);
            if expires_at != 0 && expires_at <= now {
                continue;
            }
            let remaining = if expires_at > now {
                expires_at - now
            } else {
                0
            };
            let reason = extract_json_str(line, "reason").unwrap_or_else(|| "runtime".to_string());
            if is_valid_ipv4_or_cidr(&addr) {
                if !cfg.quarantine_v4.iter().any(|q| q.addr == addr) {
                    cfg.quarantine_v4.push(QuarantineEntry {
                        addr,
                        timeout_secs: remaining,
                        reason,
                    });
                }
            } else if is_valid_ipv6_or_cidr(&addr)
                && !cfg.quarantine_v6.iter().any(|q| q.addr == addr)
            {
                cfg.quarantine_v6.push(QuarantineEntry {
                    addr,
                    timeout_secs: remaining,
                    reason,
                });
            }
        }
    }
}

/// Compile and optionally atomically apply the ruleset (`nft -f -`).
pub fn apply_firewall(cfg: &FirewallConfig, dry_run: bool, probe_kernel: bool) -> Result<ApplyReport, String> {
    let mut effective_cfg = cfg.clone();
    merge_persisted_quarantine(&mut effective_cfg);

    let discovered = discover_flowtable_devices(&effective_cfg);
    let candidates = discovered.all_sorted();
    let mut warnings = Vec::new();

    let (active_devices, hw_ok) = if !effective_cfg.flow_offloading {
        (Vec::new(), false)
    } else if effective_cfg.flow_offloading_hw && probe_kernel {
        let (devs, ok, mut w) = resolve_probed_hw_devices(&candidates);
        warnings.append(&mut w);
        (devs, ok)
    } else {
        (candidates, effective_cfg.flow_offloading_hw)
    };

    let fullcone_ok = if effective_cfg.fullcone_mode == FullconeMode::BcmFullcone {
        if probe_kernel {
            if probe_fullcone_support() {
                true
            } else {
                warnings.push(
                    "kernel/nft does not advertise BCM fullcone; falling back to standard masquerade"
                        .to_string(),
                );
                false
            }
        } else {
            true
        }
    } else {
        false
    };

    let opts = CompileOptions {
        flowtable_devices: active_devices.clone(),
        hw_offload_supported: hw_ok,
        fullcone_supported: fullcone_ok,
    };

    let ruleset = compile_ruleset(&effective_cfg, &opts).map_err(|errs| errs.join("; "))?;

    if !dry_run {
        run_nft(&["-f", "-"], Some(&ruleset))?;
        let _ = write_state_snapshot(&effective_cfg, &active_devices, hw_ok, fullcone_ok);
    }

    Ok(ApplyReport {
        dry_run,
        applied: !dry_run,
        ruleset,
        discovered,
        active_devices,
        hw_offload_active: effective_cfg.flow_offloading && hw_ok,
        fullcone_active: fullcone_ok,
        warnings,
    })
}

/// Dynamically add an IPv4/IPv6 host or CIDR to `@quarantine_v4` or `@quarantine_v6`
/// without disrupting existing hardware-offloaded flows.
pub fn quarantine_addr(
    table: &str,
    addr: &str,
    timeout_secs: u64,
    reason: &str,
    dry_run: bool,
) -> Result<String, String> {
    let set_name = if is_valid_ipv4_or_cidr(addr) {
        "quarantine_v4"
    } else if is_valid_ipv6_or_cidr(addr) {
        "quarantine_v6"
    } else {
        return Err(format!("invalid IPv4/IPv6 address or CIDR: '{addr}'"));
    };

    let elem = if timeout_secs > 0 {
        format!("{{ {addr} timeout {timeout_secs}s }}")
    } else {
        format!("{{ {addr} }}")
    };
    let cmd_str = format!("add element inet {table} {set_name} {elem}");

    if !dry_run {
        run_nft(&["add", "element", "inet", table, set_name, &elem], None)?;
        let _ = update_persisted_quarantine(addr, Some((timeout_secs, reason)));
    }

    Ok(cmd_str)
}

/// Dynamically remove an IPv4/IPv6 host or CIDR from `@quarantine_v4` or `@quarantine_v6`.
pub fn unquarantine_addr(table: &str, addr: &str, dry_run: bool) -> Result<String, String> {
    let set_name = if is_valid_ipv4_or_cidr(addr) {
        "quarantine_v4"
    } else if is_valid_ipv6_or_cidr(addr) {
        "quarantine_v6"
    } else {
        return Err(format!("invalid IPv4/IPv6 address or CIDR: '{addr}'"));
    };

    let elem = format!("{{ {addr} }}");
    let cmd_str = format!("delete element inet {table} {set_name} {elem}");

    if !dry_run {
        run_nft(&["delete", "element", "inet", table, set_name, &elem], None)?;
        let _ = update_persisted_quarantine(addr, None);
    }

    Ok(cmd_str)
}

/// Query live `nft list table inet <table_name>` and parse counters/sets/flowtable.
pub fn query_live_status(table: &str) -> Result<LiveTableStatus, String> {
    match run_nft(&["list", "table", "inet", table], None) {
        Ok(text) => Ok(parse_nft_table_list(table, &text)),
        Err(e) => {
            if e.contains("No such file or directory") || e.contains("does not exist") {
                Ok(LiveTableStatus {
                    table_name: table.to_string(),
                    ..Default::default()
                })
            } else {
                Err(e)
            }
        }
    }
}

fn update_persisted_quarantine(addr: &str, add: Option<(u64, &str)>) -> std::io::Result<()> {
    let path = resolve_path(DEFAULT_QUARANTINE_PATH);
    let now = realtime_sec();
    let mut records: Vec<(String, u64, String)> = Vec::new();

    if let Ok(text) = fs::read_to_string(&path) {
        for line in text.lines() {
            if let Some(a) = extract_json_str(line, "addr") {
                let exp = extract_json_u64(line, "expires_at").unwrap_or(0);
                let rsn = extract_json_str(line, "reason").unwrap_or_default();
                if a != addr && (exp == 0 || exp > now) {
                    records.push((a, exp, rsn));
                }
            }
        }
    }

    if let Some((ttl, reason)) = add {
        let exp = if ttl > 0 { now.saturating_add(ttl) } else { 0 };
        records.push((addr.to_string(), exp, reason.to_string()));
    }

    let mut body = String::from("[\n");
    for (i, (a, exp, rsn)) in records.iter().enumerate() {
        let mut w = JsonWriter::with_capacity(96);
        w.begin_obj();
        w.kv_str("addr", a);
        w.kv_u64("expires_at", *exp);
        w.kv_str("reason", rsn);
        w.end_obj();
        body.push_str("  ");
        body.push_str(w.as_str());
        if i + 1 < records.len() {
            body.push(',');
        }
        body.push('\n');
    }
    body.push_str("]\n");

    write_atomic_text(&path, &body)
}

fn write_state_snapshot(
    cfg: &FirewallConfig,
    devices: &[String],
    hw_ok: bool,
    fullcone_ok: bool,
) -> std::io::Result<()> {
    let path = resolve_path(DEFAULT_STATE_PATH);
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_u64("updated_at", realtime_sec());
    w.kv_str("table", &cfg.table_name);
    w.kv_bool("flow_offloading", cfg.flow_offloading && !devices.is_empty());
    w.kv_bool("flow_offloading_hw", cfg.flow_offloading && hw_ok && !devices.is_empty());
    w.kv_u64("fullcone", cfg.fullcone_mode.as_u8() as u64);
    w.kv_bool("fullcone_active", fullcone_ok);
    w.kv_bool("mss_clamping", cfg.mss_clamping);
    w.kv_bool("anti_spoof", cfg.anti_spoof);
    w.key_arr("flowtable_devices");
    for d in devices {
        w.val_str(d);
    }
    w.end_arr();
    w.end_obj();
    write_atomic_text(&path, w.as_str())
}

pub fn write_atomic_text(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)
}

fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let pos = line.find(&needle)?;
    let rest = &line[pos + needle.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_json_u64(line: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let pos = line.find(&needle)?;
    let rest = line[pos + needle.len()..].trim_start();
    let end = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u64>().ok()
}
