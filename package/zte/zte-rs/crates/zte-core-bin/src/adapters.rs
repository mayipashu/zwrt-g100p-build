// SPDX-License-Identifier: GPL-2.0-only
//! Wave 2 ZWRT-OS 2.0 integration adapters wiring all real Rust subsystem engines
//! (`zwrt-cockpit`, `zte-mcp`, `zwrt-txcfg`, `zwrt-flight`, `zwrt-sysupgrade`,
//! `zwrt-sandbox`, `zte-hal`, `zwrt-fw`, `zwrt-netd`) into `zte-agentd` and `zte-mcp`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use zte_agentd::{
    CockpitAssetProvider, McpHandler, McpHttpRequest, McpHttpResponse, StaticAsset, SubsystemHooks,
};
use zte_hal::{detect_board_from_path, find_board, BoardProfile};
use zte_mcp::{
    parse_json, AuthContext, IntentParams, JsonValue, LiveSystemBackend, McpBackend,
    McpSecurityPolicy, McpServer, PinGamingParams, QuarantineParams, SwitchWanParams,
    WifiChannelOptParams, WriteApplyResult,
};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{kill, monotonic_ms, monotonic_ns, pid_t, realtime_sec, SIGHUP};
use zte_sys::sysfs;
use zwrt_flight::{
    export_diagnostic_bundle, sample_counters, EventKind, FlightEvent, FlightRing, SamplerPaths,
    Severity,
};
use zwrt_fw::{quarantine_addr, unquarantine_addr};
use zwrt_netd::multiwan::flush_wan_device;
use zwrt_sandbox::apps::SandboxManager;
use zwrt_sysupgrade::inspect::{inspect_image, InspectOptions};
use zwrt_txcfg::{
    begin_confirmed_for_path, check_expired, compile_intent, confirm, diff_configs,
    parse_ipv4_cidr, preflight_check_for_board, rollback, tx_status, TxStatus, WanConfig,
    ZwrtConfig,
};

// ---------------------------------------------------------------------------
// 1. Cockpit PWA Static Asset Provider (`zwrt-cockpit` -> `zte-agentd`)
// ---------------------------------------------------------------------------

pub struct CockpitAdapter;

impl CockpitAssetProvider for CockpitAdapter {
    fn get_asset(&self, path: &str) -> Option<StaticAsset> {
        zwrt_cockpit::get_asset(path).map(|a| StaticAsset {
            mime: a.mime,
            bytes: a.bytes,
            gzipped: a.gzipped,
            // `zte-agentd::http::format_asset_response` wraps `etag` in quotes `"..."`.
            etag: a.etag.trim_matches('"'),
        })
    }
}

// ---------------------------------------------------------------------------
// 2. Integrated MCP Backend (`zte-mcp` -> real `zwrt-txcfg`/`zwrt-flight`/`zwrt-fw`/`zwrt-netd`)
// ---------------------------------------------------------------------------

pub struct IntegratedMcpBackend {
    inner: LiveSystemBackend,
    sysroot: Option<PathBuf>,
    config_path: PathBuf,
    run_dir: PathBuf,
    cfg_lock: Mutex<()>,
}

impl IntegratedMcpBackend {
    pub fn new(sysroot: Option<PathBuf>, config_path: PathBuf, run_dir: PathBuf) -> Self {
        let mcp_state = run_dir.join("mcp");
        let inner = LiveSystemBackend::with_paths(sysroot.clone(), mcp_state);
        Self {
            inner,
            sysroot,
            config_path,
            run_dir,
            cfg_lock: Mutex::new(()),
        }
    }

    fn resolve_board(&self, cfg: &ZwrtConfig) -> Option<&'static BoardProfile> {
        let dt_path = resolve_in_sysroot(self.sysroot.as_deref(), "/proc/device-tree/compatible");
        detect_board_from_path(&dt_path).or_else(|| find_board(&cfg.system.board))
    }

    fn load_current_config(&self) -> (ZwrtConfig, String) {
        if let Ok(raw) = fs::read_to_string(&self.config_path) {
            if let Ok(cfg) = ZwrtConfig::from_toml(&raw) {
                return (cfg, raw);
            }
        }
        let def = ZwrtConfig::default();
        let raw = def.to_toml();
        (def, raw)
    }

    fn record_flight(&self, kind: EventKind, severity: Severity, subsystem: &str, summary: &str) {
        let flight_path = self.run_dir.join("flight.json");
        let mut ring = FlightRing::load_or_empty(&flight_path);
        ring.push(FlightEvent::new(
            kind,
            severity,
            subsystem,
            summary,
            BTreeMap::new(),
        ));
        let _ = ring.save_atomic(&flight_path);
    }
}

impl McpBackend for IntegratedMcpBackend {
    fn get_pipeline_xray(&self) -> Result<String, String> {
        self.inner.get_pipeline_xray()
    }

    fn get_npu_zcam_stats(&self) -> Result<String, String> {
        self.inner.get_npu_zcam_stats()
    }

    fn get_wifi_woe_clients(&self) -> Result<String, String> {
        self.inner.get_wifi_woe_clients()
    }

    fn get_optical_health(&self) -> Result<String, String> {
        self.inner.get_optical_health()
    }

    fn get_fttr_topology(&self) -> Result<String, String> {
        self.inner.get_fttr_topology()
    }

    fn get_flight_recorder_events(
        &self,
        limit: usize,
        kind_filter: Option<&str>,
    ) -> Result<String, String> {
        let flight_path = self.run_dir.join("flight.json");
        if flight_path.exists() {
            let ring = FlightRing::load_or_empty(&flight_path);
            let want_kind = kind_filter.and_then(EventKind::from_str_name);
            let matched: Vec<&FlightEvent> = ring
                .events()
                .iter()
                .rev()
                .filter(|ev| match (kind_filter, want_kind) {
                    (Some(_), Some(k)) => ev.kind == k,
                    (Some(raw), None) => ev
                        .kind
                        .as_str()
                        .eq_ignore_ascii_case(raw.trim()),
                    (None, _) => true,
                })
                .take(limit.max(1))
                .collect();

            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            w.kv_u64("max_bytes", ring.max_bytes() as u64);
            w.kv_u64("used_bytes", ring.used_bytes() as u64);
            w.kv_u64("total_events", ring.len() as u64);
            w.kv_u64("evicted_count", ring.evicted_count());
            w.kv_u64("returned", matched.len() as u64);
            w.key_arr("events");
            for ev in matched {
                w.begin_obj();
                w.kv_u64("seq", ev.seq);
                w.kv_u64("ts_sec", ev.ts_sec);
                w.kv_u64("uptime_ms", ev.uptime_ms);
                w.kv_str("kind", ev.kind.as_str());
                w.kv_str("severity", ev.severity.as_str());
                w.kv_str("subsystem", &ev.subsystem);
                w.kv_str("summary", &ev.summary);
                w.end_obj();
            }
            w.end_arr();
            w.end_obj();
            return Ok(w.into_string());
        }
        self.inner.get_flight_recorder_events(limit, kind_filter)
    }

    fn get_sqm_bufferbloat(&self) -> Result<String, String> {
        self.inner.get_sqm_bufferbloat()
    }

    fn get_memory_budget(&self) -> Result<String, String> {
        self.inner.get_memory_budget()
    }

    fn get_mesh_nodes(&self) -> Result<String, String> {
        self.inner.get_mesh_nodes()
    }

    fn apply_intent_policy(&self, params: &IntentParams) -> Result<WriteApplyResult, String> {
        let _guard = self.cfg_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (current, prev_toml) = self.load_current_config();
        let (candidate, summary) = compile_intent_with_aliases(&current, &params.intent)?;
        let board = self.resolve_board(&candidate);
        let report = preflight_check_for_board(&candidate, board);
        if !report.ok {
            return Err(format!("Preflight validation failed: {}", report.to_text()));
        }
        let diff = diff_configs(&current, &candidate);
        candidate.save_atomic(&self.config_path)?;
        let _ = trigger_live_reload_async(self.sysroot.as_deref(), &self.config_path);

        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_str("intent", &params.intent);
        w.kv_str("summary", &summary);
        w.kv_u64("change_count", diff.len() as u64);
        w.kv_raw("diff", &diff.to_json());
        w.end_obj();

        Ok(WriteApplyResult {
            summary,
            details_json: w.into_string(),
            rollback_snapshot: prev_toml,
        })
    }

    fn pin_gaming_client(&self, params: &PinGamingParams) -> Result<WriteApplyResult, String> {
        let _guard = self.cfg_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (current, prev_toml) = self.load_current_config();
        let mut candidate = current.clone();
        candidate.sqm.enabled = true;
        candidate.sqm.profile = "gaming".to_string();
        candidate.sqm.strict_q0 = true;
        candidate.sqm.preset_cloud_gaming = true;
        candidate.sqm.trust_dscp = true;

        let board = self.resolve_board(&candidate);
        let report = preflight_check_for_board(&candidate, board);
        if !report.ok {
            return Err(format!("Preflight validation failed: {}", report.to_text()));
        }
        candidate.save_atomic(&self.config_path)?;
        let _ = trigger_live_reload_async(self.sysroot.as_deref(), &self.config_path);

        let target = params
            .mac
            .as_deref()
            .or(params.ip.as_deref())
            .unwrap_or("unspecified");
        let summary = format!(
            "pinned gaming client '{}' ({}) to NPU HQoS queue {} (DSCP {})",
            params.label, target, params.queue, params.dscp
        );
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("label", &params.label);
        w.kv_opt_str("mac", params.mac.as_deref());
        w.kv_opt_str("ip", params.ip.as_deref());
        w.kv_u64("dscp", params.dscp as u64);
        w.kv_u64("queue", params.queue as u64);
        w.kv_str("sqm_profile", &candidate.sqm.profile);
        w.end_obj();

        Ok(WriteApplyResult {
            summary,
            details_json: w.into_string(),
            rollback_snapshot: prev_toml,
        })
    }

    fn switch_wan_policy(&self, params: &SwitchWanParams) -> Result<WriteApplyResult, String> {
        let _guard = self.cfg_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (current, prev_toml) = self.load_current_config();
        let mode = params.mode.trim().to_ascii_lowercase();
        if !matches!(mode.as_str(), "failover" | "balanced" | "policy") {
            return Err(format!(
                "invalid WAN mode '{}' (expected failover, balanced, or policy)",
                params.mode
            ));
        }

        let mut candidate = current.clone();
        for (name, wan) in candidate.wan.iter_mut() {
            wan.failover_mode = mode.clone();
            if let Some(ref primary) = params.primary_wan {
                if name == primary {
                    wan.metric = 10;
                } else if mode == "failover" {
                    wan.metric = 20;
                }
            }
        }
        let board = self.resolve_board(&candidate);
        let report = preflight_check_for_board(&candidate, board);
        if !report.ok {
            return Err(format!("Preflight validation failed: {}", report.to_text()));
        }
        candidate.save_atomic(&self.config_path)?;
        let _ = trigger_live_reload_async(self.sysroot.as_deref(), &self.config_path);

        let mut flushed_wanid: Option<u32> = None;
        let mut flush_msg = String::new();
        if params.flush_zcam {
            let active_ifs: Vec<String> = candidate
                .wan
                .values()
                .filter(|w| w.enabled)
                .map(|w| w.device.clone())
                .collect();
            let binding = |wan: &WanConfig| match wan.vlan_id {
                Some(vid) if vid > 0 => format!("{}.{vid}", wan.device),
                _ => wan.device.clone(),
            };
            let target = params.primary_wan.as_deref().and_then(|name| candidate.wan.get(name));
            if let Some(wan) = target.filter(|wan| wan.enabled) {
                let device = binding(wan);
                let unique = candidate.wan.values().filter(|w| w.enabled && binding(w) == device).count() == 1;
                let res = flush_wan_device(u32::from(wan.wanid),
                    unique.then_some(device.as_str()), &active_ifs);
                if res.flushed > 0 {
                    flushed_wanid = Some(res.wan_id);
                }
                flush_msg = res.message;
            } else {
                flush_msg = "未指定有效线路，已跳过加速连接清理".into();
            }
        }

        let summary = format!(
            "switched WAN policy to '{}' (primary={}, flush_zcam={})",
            mode,
            params.primary_wan.as_deref().unwrap_or("auto"),
            params.flush_zcam
        );
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("mode", &mode);
        w.kv_opt_str("primary_wan", params.primary_wan.as_deref());
        w.kv_bool("flush_zcam", params.flush_zcam);
        if let Some(id) = flushed_wanid {
            w.kv_u64("flushed_wanid", id as u64);
            w.kv_str("flush_detail", &flush_msg);
        }
        w.end_obj();

        Ok(WriteApplyResult {
            summary,
            details_json: w.into_string(),
            rollback_snapshot: prev_toml,
        })
    }

    fn trigger_wifi_channel_opt(
        &self,
        params: &WifiChannelOptParams,
    ) -> Result<WriteApplyResult, String> {
        let _guard = self.cfg_lock.lock().unwrap_or_else(|e| e.into_inner());
        let band = params.band.trim().to_ascii_lowercase();
        let is_2g = matches!(band.as_str(), "2g" | "2.4g" | "24g");
        let is_5g = matches!(band.as_str(), "5g" | "5ghz");
        if !is_2g && !is_5g {
            return Err(format!(
                "invalid Wi-Fi band '{}' (expected 2g or 5g)",
                params.band
            ));
        }
        if is_2g {
            if let Some(w) = params.width_mhz {
                if w > 40 {
                    return Err(format!(
                        "2.4 GHz channel width {w} MHz is strictly forbidden (max 40 MHz)"
                    ));
                }
            }
        }

        let (current, prev_toml) = self.load_current_config();
        let mut candidate = current.clone();
        let target_band = if is_2g { "2g" } else { "5g" };
        for radio in candidate.wifi.values_mut() {
            if radio.band.eq_ignore_ascii_case(target_band) {
                if let Some(ch) = params.channel {
                    radio.channel = ch.to_string();
                }
                if let Some(w) = params.width_mhz {
                    radio.width_mhz = w;
                }
            }
        }
        let board = self.resolve_board(&candidate);
        let report = preflight_check_for_board(&candidate, board);
        if !report.ok {
            return Err(format!("Preflight validation failed: {}", report.to_text()));
        }
        candidate.save_atomic(&self.config_path)?;
        let _ = trigger_live_reload_async(self.sysroot.as_deref(), &self.config_path);

        let summary = format!(
            "staged Wi-Fi {target_band} optimization (channel={:?}, width_mhz={:?})",
            params.channel, params.width_mhz
        );
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("band", target_band);
        match params.channel {
            Some(c) => w.kv_u64("channel", c as u64),
            None => w.kv_str("channel", "auto"),
        }
        match params.width_mhz {
            Some(m) => w.kv_u64("width_mhz", m as u64),
            None => w.kv_null("width_mhz"),
        }
        w.end_obj();

        Ok(WriteApplyResult {
            summary,
            details_json: w.into_string(),
            rollback_snapshot: prev_toml,
        })
    }

    fn quarantine_client(&self, params: &QuarantineParams) -> Result<WriteApplyResult, String> {
        let mut nft_cmd = String::new();
        let mut live_applied = false;
        let snapshot_token: String;

        if let Some(ref ip) = params.ip {
            // Validate IP and build exact nftables command via real `zwrt-fw` engine
            let dry_cmd = quarantine_addr("zwrt", ip, params.duration_secs, &params.reason, true)?;
            nft_cmd = dry_cmd;
            if quarantine_addr("zwrt", ip, params.duration_secs, &params.reason, false).is_ok() {
                live_applied = true;
            }
            snapshot_token = format!("quarantine_ip:{ip}");
        } else if let Some(ref mac) = params.mac {
            snapshot_token = format!("quarantine_mac:{mac}");
        } else {
            return Err("quarantine_client requires either 'ip' or 'mac'".to_string());
        }

        let target = params
            .ip
            .as_deref()
            .or(params.mac.as_deref())
            .unwrap_or("unknown");
        let summary = format!(
            "quarantined client {target} for {}s (reason: {})",
            params.duration_secs, params.reason
        );
        self.record_flight(EventKind::AutoHeal, Severity::Warn, "zwrt-fw", &summary);

        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_opt_str("ip", params.ip.as_deref());
        w.kv_opt_str("mac", params.mac.as_deref());
        w.kv_str("reason", &params.reason);
        w.kv_u64("duration_secs", params.duration_secs);
        w.kv_bool("live_nft_applied", live_applied);
        if !nft_cmd.is_empty() {
            w.kv_str("nft_command", &nft_cmd);
        }
        w.end_obj();

        Ok(WriteApplyResult {
            summary,
            details_json: w.into_string(),
            rollback_snapshot: snapshot_token,
        })
    }

    fn confirm_tx(&self, tx_id: &str, tool_name: &str) -> Result<String, String> {
        let mut w = JsonWriter::with_capacity(160);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("status", "confirmed");
        w.kv_str("tx_id", tx_id);
        w.kv_str("tool", tool_name);
        w.kv_u64("confirmed_epoch", realtime_sec());
        w.end_obj();
        Ok(w.into_string())
    }

    fn rollback_tx(
        &self,
        tx_id: &str,
        tool_name: &str,
        rollback_snapshot: &str,
    ) -> Result<String, String> {
        if let Some(ip) = rollback_snapshot.strip_prefix("quarantine_ip:") {
            let _ = unquarantine_addr("zwrt", ip, false);
        } else if !rollback_snapshot.starts_with("quarantine_mac:") && !rollback_snapshot.trim().is_empty()
        {
            let _guard = self.cfg_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(prev_cfg) = ZwrtConfig::from_toml(rollback_snapshot) {
                prev_cfg.save_atomic(&self.config_path)?;
                let _ = trigger_live_reload_async(self.sysroot.as_deref(), &self.config_path);
            }
        }
        self.record_flight(
            EventKind::TxRollback,
            Severity::Warn,
            "zte-mcp",
            &format!("MCP transaction '{tx_id}' ({tool_name}) rolled back"),
        );

        let mut w = JsonWriter::with_capacity(160);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("status", "rolled_back");
        w.kv_str("tx_id", tx_id);
        w.kv_str("tool", tool_name);
        w.kv_u64("rolled_back_epoch", realtime_sec());
        w.end_obj();
        Ok(w.into_string())
    }

    fn read_config_toml(&self) -> Result<String, String> {
        match fs::read_to_string(&self.config_path) {
            Ok(s) => Ok(s),
            Err(_) => Ok(ZwrtConfig::default().to_toml()),
        }
    }
}

/// Bridges `zte_mcp::McpServer` into `zte_agentd::McpHandler`.
pub struct McpAdapter {
    server: Arc<McpServer>,
}

impl McpAdapter {
    pub fn new(server: Arc<McpServer>) -> Self {
        Self { server }
    }
}

impl McpHandler for McpAdapter {
    fn handle_mcp(&self, req: &McpHttpRequest<'_>) -> McpHttpResponse {
        let resp = self.server.handle_http(
            req.method,
            req.body,
            req.bearer_token,
            req.session_id,
            req.is_loopback,
        );
        McpHttpResponse {
            status: resp.status,
            content_type: resp.content_type,
            body: resp.body,
            session_id: resp.session_id,
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Integrated SubsystemHooks (`zwrt-txcfg`, `zwrt-flight`, `zwrt-sysupgrade`,
//    `zwrt-sandbox`, `zte-hal`, `zwrt-fw`, `zwrt-netd`, `zte-mcp`)
// ---------------------------------------------------------------------------

pub struct IntegratedSubsystemHooks {
    sysroot: Option<PathBuf>,
    config_path: PathBuf,
    run_dir: PathBuf,
    tx_dir: PathBuf,
    mcp: Arc<McpServer>,
    tx_lock: Mutex<()>,
}

impl IntegratedSubsystemHooks {
    pub fn new(
        sysroot: Option<PathBuf>,
        config_path: PathBuf,
        run_dir: PathBuf,
        mcp: Arc<McpServer>,
    ) -> Self {
        let tx_dir = run_dir.join("tx");
        Self {
            sysroot,
            config_path,
            run_dir,
            tx_dir,
            mcp,
            tx_lock: Mutex::new(()),
        }
    }

    fn resolve(&self, abs: &str) -> PathBuf {
        resolve_in_sysroot(self.sysroot.as_deref(), abs)
    }

    fn detect_board(&self, cfg: Option<&ZwrtConfig>) -> Option<&'static BoardProfile> {
        let dt_path = self.resolve("/proc/device-tree/compatible");
        detect_board_from_path(&dt_path)
            .or_else(|| cfg.and_then(|c| find_board(&c.system.board)))
    }

    fn load_current(&self) -> (ZwrtConfig, String, bool) {
        match fs::read_to_string(&self.config_path) {
            Ok(raw) => {
                let cfg = ZwrtConfig::from_toml(&raw).unwrap_or_default();
                (cfg, raw, true)
            }
            Err(_) => {
                let def = ZwrtConfig::default();
                let raw = def.to_toml();
                (def, raw, false)
            }
        }
    }

    fn read_run_json_or(&self, filename: &str, fallback: &str) -> String {
        let direct = self.run_dir.join(filename);
        let fallback_sys = self.resolve(&format!("/run/zwrt/{filename}"));
        for cand in [direct, fallback_sys] {
            if let Ok(raw) = fs::read_to_string(&cand) {
                let t = raw.trim();
                if (t.starts_with('{') && t.ends_with('}'))
                    || (t.starts_with('[') && t.ends_with(']'))
                {
                    return t.to_string();
                }
            }
        }
        fallback.to_string()
    }

    fn parse_candidate_config(
        &self,
        current: &ZwrtConfig,
        body: &str,
    ) -> Result<(ZwrtConfig, String), String> {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return Err("Empty configuration payload".to_string());
        }

        if !trimmed.starts_with('{') {
            let cfg = ZwrtConfig::from_toml(body).map_err(|e| e.to_string())?;
            return Ok((cfg, "direct TOML config update".to_string()));
        }

        let val = parse_json(trimmed).map_err(|e| format!("Invalid JSON body: {e}"))?;
        if val.as_object().is_none() {
            return Err("JSON body must be an object".to_string());
        }

        // 1. Explicit full TOML string (`toml` or `config_toml`)
        if let Some(toml_str) = val.get_str("toml").or_else(|| val.get_str("config_toml")) {
            let cfg = ZwrtConfig::from_toml(toml_str).map_err(|e| e.to_string())?;
            let summary = val
                .get_str("summary")
                .unwrap_or("config commit confirmed")
                .to_string();
            return Ok((cfg, summary));
        }

        // 2. Named intent / preset (`intent` or `preset`)
        if let Some(preset) = val.get_str("intent").or_else(|| val.get_str("preset")) {
            return compile_intent_with_aliases(current, preset);
        }

        // 3. Structured Cockpit UI patch object (`changes` or top-level keys)
        let patch_val = val
            .get("changes")
            .filter(|v| v.as_object().is_some())
            .unwrap_or(&val);

        if let Some(preset) = patch_val
            .get_str("intent")
            .or_else(|| patch_val.get_str("preset"))
        {
            return compile_intent_with_aliases(current, preset);
        }

        let mut next = current.clone();
        apply_structured_patch(&mut next, patch_val)?;
        let summary = val
            .get_str("summary")
            .unwrap_or("Cockpit structured config update")
            .to_string();
        Ok((next, summary))
    }

    fn record_flight_event(
        &self,
        kind: EventKind,
        severity: Severity,
        subsystem: &str,
        summary: &str,
    ) {
        let path = self.run_dir.join("flight.json");
        let mut ring = FlightRing::load_or_empty(&path);
        ring.push(FlightEvent::new(
            kind,
            severity,
            subsystem,
            summary,
            BTreeMap::new(),
        ));
        let _ = ring.save_atomic(&path);
    }

    fn dispatch_mcp_tx_tool(&self, tool_name: &str, tx_id: &str) -> Result<String, String> {
        let mut req_w = JsonWriter::with_capacity(160);
        req_w.begin_obj();
        req_w.kv_str("jsonrpc", "2.0");
        req_w.kv_u64("id", 1);
        req_w.kv_str("method", "tools/call");
        req_w.key_obj("params");
        req_w.kv_str("name", tool_name);
        req_w.key_obj("arguments");
        req_w.kv_str("tx_id", tx_id);
        req_w.end_obj();
        req_w.end_obj();
        req_w.end_obj();

        let resp_opt = self
            .mcp
            .handle_jsonrpc(req_w.as_str(), AuthContext::stdio())?;
        let resp_str = resp_opt.ok_or_else(|| format!("MCP tool '{tool_name}' returned empty response"))?;
        let parsed = parse_json(&resp_str).map_err(|e| format!("Invalid MCP response JSON: {e}"))?;
        if let Some(err_obj) = parsed.get("error") {
            let msg = err_obj
                .get_str("message")
                .unwrap_or("MCP transaction operation failed");
            return Err(msg.to_string());
        }
        let result = parsed
            .get("result")
            .ok_or_else(|| "MCP response missing 'result'".to_string())?;
        let is_err = result.get_bool("isError").unwrap_or(false);
        let text = result
            .get("content")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
            .and_then(|item| item.get_str("text"))
            .unwrap_or("");
        if is_err {
            if let Ok(inner) = parse_json(text) {
                if let Some(msg) = inner.get_str("error") {
                    return Err(msg.to_string());
                }
            }
            return Err(if text.is_empty() {
                format!("MCP tool '{tool_name}' failed")
            } else {
                text.to_string()
            });
        }
        if !text.is_empty() {
            Ok(text.to_string())
        } else {
            let status = if tool_name == "confirm_transaction" {
                "confirmed"
            } else {
                "rolled_back"
            };
            let mut w = JsonWriter::with_capacity(128);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("status", status);
            w.kv_str("tx_id", tx_id);
            w.end_obj();
            Ok(w.into_string())
        }
    }

    fn commit_candidate(
        &self,
        candidate: &ZwrtConfig,
        timeout_secs: u64,
        summary: &str,
    ) -> Result<String, String> {
        let _ = self.check_tx_expired();
        let _guard = self.tx_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (prev_cfg, _, _) = self.load_current();
        let board = self.detect_board(Some(candidate));
        let report = preflight_check_for_board(candidate, board);
        if !report.ok {
            let errs: Vec<String> = report
                .errors()
                .iter()
                .map(|i| format!("{} ({}): {}", i.code, i.path, i.message))
                .collect();
            return Err(format!("Preflight validation failed: {}", errs.join("; ")));
        }

        let timeout = timeout_secs.clamp(5, 300);
        let diff = diff_configs(&prev_cfg, candidate);
        let state = begin_confirmed_for_path(&self.tx_dir, &self.config_path, candidate, timeout)?;
        let reload_triggered = trigger_live_reload_async(self.sysroot.as_deref(), &self.config_path);
        let now = realtime_sec();

        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("status", "pending_confirm");
        w.kv_str("tx_id", &state.tx_id);
        w.kv_str("id", &state.tx_id);
        w.kv_str("summary", summary);
        w.kv_u64("timeout_secs", state.timeout_secs);
        w.kv_u64("deadline_epoch", state.deadline_sec);
        w.kv_u64("remaining_secs", state.remaining_secs(now));
        w.kv_bool("requires_confirm", true);
        w.kv_bool("reload_triggered", reload_triggered);
        w.kv_raw("diff", &diff.to_json());
        w.end_obj();
        Ok(w.into_string())
    }
}

impl SubsystemHooks for IntegratedSubsystemHooks {
    fn get_config(&self) -> Result<String, String> {
        let _ = self.check_tx_expired();
        let (cfg, raw_toml, exists) = self.load_current();
        let tx_json = self.tx_status_json();
        let board = self
            .detect_board(Some(&cfg))
            .map(|b| b.compatible)
            .unwrap_or(cfg.system.board.as_str());

        let mut w = JsonWriter::with_capacity(raw_toml.len() * 2 + 512);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("path", &self.config_path.to_string_lossy());
        w.kv_bool("exists", exists);
        w.kv_str("board", board);
        w.kv_str("toml", &raw_toml);
        w.kv_str("config_toml", &raw_toml);
        w.kv_raw("config", &cfg.to_json());
        w.kv_raw("tx", &tx_json);
        w.end_obj();
        Ok(w.into_string())
    }

    fn diff_config(&self, body: &str) -> Result<String, String> {
        let (current, _, _) = self.load_current();
        let (candidate, summary) = self.parse_candidate_config(&current, body)?;
        let board = self.detect_board(Some(&candidate));
        let report = preflight_check_for_board(&candidate, board);
        let diff = diff_configs(&current, &candidate);
        let diff_text = diff.to_text();

        let mut w = JsonWriter::with_capacity(diff_text.len() + 512);
        w.begin_obj();
        w.kv_bool("ok", report.ok);
        w.kv_str("summary", &summary);
        w.kv_raw("diff", &diff.to_json());
        w.key_arr("lines");
        for line in diff_text.lines() {
            w.val_str(line);
        }
        w.end_arr();
        w.key_arr("preflight_errors");
        for err in report.errors() {
            w.val_str(&format!("{} ({}): {}", err.code, err.path, err.message));
        }
        w.end_arr();
        w.kv_raw("preflight", &report.to_json());
        w.end_obj();
        Ok(w.into_string())
    }

    fn commit_config(&self, body: &str) -> Result<String, String> {
        let (current, _, _) = self.load_current();
        let (candidate, summary) = self.parse_candidate_config(&current, body)?;
        let timeout_secs = extract_timeout_secs(body).unwrap_or(60);
        self.commit_candidate(&candidate, timeout_secs, &summary)
    }

    fn confirm_config(&self, body: &str) -> Result<String, String> {
        if self.check_tx_expired() {
            return Err(
                "Pending transaction expired and was automatically rolled back".to_string(),
            );
        }
        let req_tx_id = extract_tx_id(body);
        let _guard = self.tx_lock.lock().unwrap_or_else(|e| e.into_inner());
        let st = tx_status(&self.tx_dir)?;
        if st.status == TxStatus::Pending {
            if let Some(ref id) = req_tx_id {
                if !id.is_empty() && id != &st.tx_id {
                    return Err(format!(
                        "Transaction ID mismatch: expected '{}', got '{}'",
                        st.tx_id, id
                    ));
                }
            }
            let confirmed = confirm(&self.tx_dir)?;
            let reload_triggered =
                trigger_live_reload_async(self.sysroot.as_deref(), &self.config_path);

            let mut w = JsonWriter::with_capacity(224);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("status", "confirmed");
            w.kv_str("tx_id", &confirmed.tx_id);
            w.kv_str("message", &confirmed.message);
            w.kv_bool("reload_triggered", reload_triggered);
            w.kv_u64("confirmed_epoch", realtime_sec());
            w.end_obj();
            return Ok(w.into_string());
        }

        if let Some(mcp_tx) = self.mcp.tx_guard().current() {
            if let Some(ref id) = req_tx_id {
                if !id.is_empty() && id != &mcp_tx.tx_id {
                    return Err(format!(
                        "Transaction ID mismatch: expected '{}', got '{}'",
                        mcp_tx.tx_id, id
                    ));
                }
            }
            return self.dispatch_mcp_tx_tool("confirm_transaction", &mcp_tx.tx_id);
        }

        Err("No pending configuration transaction to confirm".to_string())
    }

    fn rollback_config(&self, body: &str) -> Result<String, String> {
        let req_tx_id = extract_tx_id(body);
        let _guard = self.tx_lock.lock().unwrap_or_else(|e| e.into_inner());
        let st = tx_status(&self.tx_dir)?;
        if st.status == TxStatus::Pending {
            if let Some(ref id) = req_tx_id {
                if !id.is_empty() && id != &st.tx_id {
                    return Err(format!(
                        "Transaction ID mismatch: expected '{}', got '{}'",
                        st.tx_id, id
                    ));
                }
            }
            let reverted = rollback(&self.tx_dir)?;
            let reload_triggered =
                trigger_live_reload_async(self.sysroot.as_deref(), &self.config_path);
            self.record_flight_event(
                EventKind::TxRollback,
                Severity::Warn,
                "zwrt-txcfg",
                &format!("transaction '{}' manually rolled back", reverted.tx_id),
            );

            let mut w = JsonWriter::with_capacity(224);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("status", "rolled_back");
            w.kv_str("tx_id", &reverted.tx_id);
            w.kv_str("message", &reverted.message);
            w.kv_bool("reload_triggered", reload_triggered);
            w.kv_u64("rolled_back_epoch", realtime_sec());
            w.end_obj();
            return Ok(w.into_string());
        }

        if let Some(mcp_tx) = self.mcp.tx_guard().current() {
            if let Some(ref id) = req_tx_id {
                if !id.is_empty() && id != &mcp_tx.tx_id {
                    return Err(format!(
                        "Transaction ID mismatch: expected '{}', got '{}'",
                        mcp_tx.tx_id, id
                    ));
                }
            }
            return self.dispatch_mcp_tx_tool("rollback_transaction", &mcp_tx.tx_id);
        }

        Err("No pending configuration transaction to roll back".to_string())
    }

    fn tx_status_json(&self) -> String {
        let now = realtime_sec();
        let st = tx_status(&self.tx_dir).unwrap_or_default();
        let mut w = JsonWriter::with_capacity(224);
        w.begin_obj();
        if st.status == TxStatus::Pending {
            let rem = st.remaining_secs(now);
            w.kv_bool("pending", true);
            w.kv_bool("active", true);
            w.kv_str("status", "pending");
            w.kv_str("tx_id", &st.tx_id);
            w.kv_str("id", &st.tx_id);
            w.kv_str("summary", &st.message);
            w.kv_u64("deadline_epoch", st.deadline_sec);
            w.kv_u64("remaining_secs", rem);
        } else if let Some(mcp_tx) = self.mcp.tx_guard().current() {
            let now_mono = monotonic_ms();
            let rem = if mcp_tx.deadline_mono_ms > 0 {
                mcp_tx.deadline_mono_ms.saturating_sub(now_mono) / 1000
            } else {
                mcp_tx.deadline_epoch.saturating_sub(now)
            };
            w.kv_bool("pending", true);
            w.kv_bool("active", true);
            w.kv_str("status", "pending_mcp");
            w.kv_str("tx_id", &mcp_tx.tx_id);
            w.kv_str("id", &mcp_tx.tx_id);
            w.kv_str("summary", &mcp_tx.summary);
            w.kv_u64("deadline_epoch", mcp_tx.deadline_epoch);
            w.kv_u64("remaining_secs", rem);
        } else {
            w.kv_bool("pending", false);
            w.kv_bool("active", false);
            w.kv_str("status", st.status.as_str());
            w.kv_null("tx_id");
            w.kv_u64("remaining_secs", 0);
        }
        w.end_obj();
        w.into_string()
    }

    fn check_tx_expired(&self) -> bool {
        let mut rolled_back = false;
        {
            let _guard = self.tx_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(Some(reverted)) = check_expired(&self.tx_dir) {
                self.record_flight_event(
                    EventKind::TxRollback,
                    Severity::Warn,
                    "zwrt-txcfg",
                    &format!(
                        "transaction '{}' expired and auto-rolled back",
                        reverted.tx_id
                    ),
                );
                let _ = trigger_live_reload_async(self.sysroot.as_deref(), &self.config_path);
                rolled_back = true;
            }
        }
        if self.mcp.check_expired_tx() {
            rolled_back = true;
        }
        rolled_back
    }

    fn tx_next_deadline_ms(&self) -> Option<u64> {
        let mut soonest: Option<u64> = None;

        if let Ok(st) = tx_status(&self.tx_dir) {
            if st.status == TxStatus::Pending {
                let now = realtime_sec();
                let rem_ms = st.deadline_sec.saturating_sub(now).saturating_mul(1000).max(250);
                soonest = Some(rem_ms);
            }
        }

        if let Some(mcp_tx) = self.mcp.tx_guard().current() {
            let rem_ms = if mcp_tx.deadline_mono_ms > 0 {
                mcp_tx
                    .deadline_mono_ms
                    .saturating_sub(monotonic_ms())
                    .max(100)
            } else {
                mcp_tx
                    .deadline_epoch
                    .saturating_sub(realtime_sec())
                    .saturating_mul(1000)
                    .max(250)
            };
            soonest = Some(match soonest {
                Some(a) => a.min(rem_ms),
                None => rem_ms,
            });
        }

        soonest
    }

    fn apply_intent(&self, body: &str) -> Result<String, String> {
        let val = parse_json(body.trim()).map_err(|e| format!("Invalid JSON body: {e}"))?;
        if val.as_object().is_none() {
            return Err("JSON body must be an object".to_string());
        }
        let preset = val
            .get_str("intent")
            .or_else(|| val.get_str("preset"))
            .ok_or_else(|| {
                "Missing required JSON string field 'intent' or 'preset'".to_string()
            })?;
        let timeout_secs = extract_timeout_secs(body).unwrap_or(60);
        let (current, _, _) = self.load_current();
        let (compiled, summary) = compile_intent_with_aliases(&current, preset)?;
        self.commit_candidate(&compiled, timeout_secs, &summary)
    }

    fn get_flight(&self) -> String {
        let path = self.run_dir.join("flight.json");
        let ring = if path.exists() {
            FlightRing::load_or_empty(&path)
        } else {
            let sys_path = self.resolve("/run/zwrt/flight.json");
            FlightRing::load_or_empty(&sys_path)
        };
        ring.to_json()
    }

    fn export_diag(&self) -> String {
        let flight_path = self.run_dir.join("flight.json");
        let ring = if flight_path.exists() {
            FlightRing::load_or_empty(&flight_path)
        } else {
            FlightRing::load_or_empty(&self.resolve("/run/zwrt/flight.json"))
        };
        let paths = SamplerPaths::from_roots(
            &self.resolve("/sys/kernel/debug"),
            &self.resolve("/proc/net/netstat"),
            &self.resolve("/sys/fs/cgroup"),
            &self.run_dir,
        );
        let sample = sample_counters(&paths);
        let (cfg, raw_cfg, _) = self.load_current();
        let board = self
            .detect_board(Some(&cfg))
            .map(|b| b.compatible)
            .unwrap_or(cfg.system.board.as_str());

        export_diagnostic_bundle(&ring, Some(&sample), Some(&raw_cfg), Some(board))
    }

    fn get_mesh(&self) -> String {
        self.read_run_json_or(
            "mesh-state.json",
            r#"{"role":"standalone","nodes":[],"steering_events":0}"#,
        )
    }

    fn get_fttr(&self) -> String {
        self.read_run_json_or(
            "fttr-state.json",
            r#"{"present":false,"laser_interlock":"safe","slaves":[]}"#,
        )
    }

    fn get_sandbox(&self) -> String {
        let apps_root = self.resolve("/overlay/zwrt-apps");
        let cgroup_root = self.resolve("/sys/fs/cgroup");
        let mgr = SandboxManager::new(apps_root, cgroup_root, self.run_dir.clone());
        match mgr.snapshot(None) {
            Ok(snap) => snap.to_json(),
            Err(_) => self.read_run_json_or(
                "sandbox-state.json",
                r#"{"schema":"zwrt-sandbox/v1","apps":[]}"#,
            ),
        }
    }

    fn inspect_sysupgrade(&self, payload: &[u8], content_type: &str) -> Result<String, String> {
        let sysroot = self
            .sysroot
            .clone()
            .unwrap_or_else(|| PathBuf::from("/"));
        let opts = InspectOptions {
            sysroot,
            board_override: None,
            expected_sha256: None,
            require_device_match: false,
            force: false,
        };

        // Case 1: JSON `{"path": "/path/to/image.bin"}` -> inspect directly on disk (O(1) RAM)
        if content_type.contains("application/json")
            || (!content_type.to_ascii_lowercase().contains("multipart/form-data")
                && payload.starts_with(b"{"))
        {
            let text = std::str::from_utf8(payload)
                .map_err(|_| "Invalid UTF-8 in sysupgrade JSON body".to_string())?;
            let val = parse_json(text).map_err(|e| format!("Invalid JSON body: {e}"))?;
            let path_str = val
                .get_str("path")
                .ok_or_else(|| "JSON body requires 'path' field pointing to .bin tarball".to_string())?;
            let report = inspect_image(Path::new(path_str), &opts)?;
            return Ok(inject_ok_true(&report.to_json()));
        }

        // Case 2: multipart/form-data or raw binary upload -> stage to temp file & inspect via `zwrt-sysupgrade`
        let file_bytes: &[u8] = if content_type
            .to_ascii_lowercase()
            .contains("multipart/form-data")
        {
            extract_multipart_first_file(payload, content_type)
                .ok_or_else(|| "Failed to extract firmware file from multipart/form-data".to_string())?
        } else {
            payload
        };

        let tmp_guard = TempFileGuard::create("zwrt-sysupgrade-inspect", file_bytes)?;
        let report = inspect_image(&tmp_guard.path, &opts)?;
        Ok(inject_ok_true(&report.to_json()))
    }
}

// ---------------------------------------------------------------------------
// 4. Applet Entrypoints Wired Into `main.rs` (`zte-agentd` & `zte-mcp`)
// ---------------------------------------------------------------------------

struct AgentCliPaths {
    sysroot: Option<PathBuf>,
    config_path: PathBuf,
    run_dir: PathBuf,
    force_no_auth: bool,
}

fn parse_agentd_cli_paths(args: &[String]) -> AgentCliPaths {
    let slice = match args.first() {
        Some(first) => {
            let base = first.rsplit('/').next().unwrap_or(first.as_str());
            if base == "zte-agentd" || base == "zwrt-agentd" {
                &args[1..]
            } else {
                args
            }
        }
        None => args,
    };

    let mut sysroot: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = std::env::var("ZWRT_CONFIG")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let mut state_dir: Option<PathBuf> = std::env::var("ZWRT_STATE_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("ZWRT_RUN_DIR").ok().filter(|s| !s.is_empty()))
        .map(PathBuf::from);
    let mut force_no_auth = std::env::var("ZWRT_NO_AUTH")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let mut i = 0;
    while i < slice.len() {
        match slice[i].as_str() {
            "--sysroot" if i + 1 < slice.len() => {
                sysroot = Some(PathBuf::from(&slice[i + 1]));
                i += 2;
            }
            "--config" if i + 1 < slice.len() => {
                config_path = Some(PathBuf::from(&slice[i + 1]));
                i += 2;
            }
            "--state-dir" | "--run-dir" if i + 1 < slice.len() => {
                state_dir = Some(PathBuf::from(&slice[i + 1]));
                i += 2;
            }
            "--no-auth" => {
                force_no_auth = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let resolved_cfg = config_path
        .unwrap_or_else(|| resolve_in_sysroot(sysroot.as_deref(), "/etc/zwrt/config.toml"));
    let resolved_run = state_dir
        .unwrap_or_else(|| resolve_in_sysroot(sysroot.as_deref(), "/run/zwrt"));

    AgentCliPaths {
        sysroot,
        config_path: resolved_cfg,
        run_dir: resolved_run,
        force_no_auth,
    }
}

/// Primary `zte-agentd` multi-call applet entrypoint wiring REAL `zwrt-cockpit`,
/// `zte-mcp`, `zwrt-txcfg`, `zwrt-flight`, `zwrt-sysupgrade`, `zwrt-sandbox`,
/// `zte-hal`, `zwrt-fw`, and `zwrt-netd` engines into `zte_agentd::run_with_all_providers`.
pub fn run_agentd(args: &[String]) -> i32 {
    let paths = parse_agentd_cli_paths(args);
    let mut mcp_policy = McpSecurityPolicy::load_from_config(Some(&paths.config_path));
    mcp_policy.state_dir = paths.run_dir.join("mcp");
    if paths.force_no_auth {
        mcp_policy.allow_loopback_noauth = true;
        mcp_policy.require_bearer = false;
    }
    let mcp_backend = IntegratedMcpBackend::new(
        paths.sysroot.clone(),
        paths.config_path.clone(),
        paths.run_dir.clone(),
    );
    let mcp_server = Arc::new(McpServer::new(mcp_policy, Box::new(mcp_backend)));

    let assets = CockpitAdapter;
    let mcp_adapter = McpAdapter::new(Arc::clone(&mcp_server));
    let hooks = IntegratedSubsystemHooks::new(
        paths.sysroot,
        paths.config_path,
        paths.run_dir,
        mcp_server,
    );

    zte_agentd::run_with_all_providers(args, &assets, &mcp_adapter, &hooks)
}

/// Multi-call `zte-mcp` applet entrypoint: uses the full integrated Rust backend
/// for `stdio` SSH piping and delegates `tools`/`self-test`/`--help` to `zte_mcp::run_cli`.
pub fn run_mcp(args: &[String]) -> i32 {
    let start = match args.first() {
        Some(first) => {
            let base = first.rsplit('/').next().unwrap_or(first.as_str());
            if base == "zte-mcp" || base == "zwrt-mcp" {
                1
            } else {
                0
            }
        }
        None => 0,
    };
    let slice = &args[start..];
    if slice.first().map(|s| s.as_str()) == Some("stdio") {
        let mut cfg_path: Option<PathBuf> = None;
        let mut state_dir: Option<PathBuf> = None;
        let mut force_writes = false;
        let mut i = 1;
        while i < slice.len() {
            match slice[i].as_str() {
                "--config" if i + 1 < slice.len() => {
                    cfg_path = Some(PathBuf::from(&slice[i + 1]));
                    i += 2;
                }
                "--state-dir" if i + 1 < slice.len() => {
                    state_dir = Some(PathBuf::from(&slice[i + 1]));
                    i += 2;
                }
                "--allow-writes" => {
                    force_writes = true;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        let resolved_cfg = cfg_path.unwrap_or_else(|| sysfs::resolve_path("/etc/zwrt/config.toml"));
        let resolved_run = state_dir.unwrap_or_else(|| sysfs::resolve_path("/run/zwrt"));
        let mut policy = McpSecurityPolicy::load_from_config(Some(&resolved_cfg));
        policy.state_dir = resolved_run.join("mcp");
        if force_writes {
            policy.allow_writes = true;
        }
        let backend = IntegratedMcpBackend::new(None, resolved_cfg, resolved_run);
        let server = McpServer::new(policy, Box::new(backend));
        let stdin = io::stdin();
        let stdout = io::stdout();
        return match server.serve_stdio(stdin.lock(), stdout.lock()) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("zte-mcp stdio error: {e}");
                1
            }
        };
    }

    zte_mcp::run_cli(args)
}

// ---------------------------------------------------------------------------
// 5. Pure Helpers
// ---------------------------------------------------------------------------

fn resolve_in_sysroot(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(r) => r.join(abs.trim_start_matches('/')),
        None => sysfs::resolve_path(abs),
    }
}

fn compile_intent_with_aliases(
    base: &ZwrtConfig,
    raw_preset: &str,
) -> Result<(ZwrtConfig, String), String> {
    let norm = raw_preset.trim().to_ascii_lowercase();
    match norm.as_str() {
        "esports_direct" => compile_intent(base, "esports"),
        "dual_isp_failover" => compile_intent(base, "dual-wan-failover"),
        "dual_isp_balanced" => compile_intent(base, "dual-wan-balanced"),
        "tun_bypass_cn" => {
            let mut cfg = base.clone();
            cfg.system.tcp_cc = "bbr".to_string();
            cfg.firewall.flow_offloading = true;
            cfg.firewall.flow_offloading_hw = true;
            cfg.firewall.fullcone = 2;
            for app in cfg.sandbox.values_mut() {
                app.tun_xdp_bypass = true;
            }
            Ok((
                cfg,
                "compiled CN direct HW-offload + overseas TUN-XDP bypass preset (HW flowtable + FullCone=2 + BBR)"
                    .to_string(),
            ))
        }
        "wfh" => {
            let mut cfg = base.clone();
            cfg.sqm.enabled = true;
            cfg.sqm.profile = "balanced".to_string();
            cfg.sqm.autorate = true;
            cfg.sqm.preset_wifi_calling = true;
            Ok((
                cfg,
                "compiled WFH VoIP/conference priority preset (SQM balanced + autorate + Wi-Fi calling)"
                    .to_string(),
            ))
        }
        "cinema" => {
            let mut cfg = base.clone();
            cfg.sqm.enabled = true;
            cfg.sqm.profile = "balanced".to_string();
            cfg.sqm.autorate = false;
            cfg.sqm.iptv_enabled = true;
            Ok((
                cfg,
                "compiled cinema IPTV low-jitter preset (SQM balanced + IPTV multicast)"
                    .to_string(),
            ))
        }
        "nas_turbo" => {
            let mut cfg = base.clone();
            cfg.firewall.flow_offloading = true;
            cfg.firewall.flow_offloading_hw = true;
            cfg.storage.usb_automount = true;
            cfg.storage.ksmbd_enabled = true;
            cfg.storage.ksmbd_idle_unload = true;
            Ok((
                cfg,
                "compiled NAS turbo preset (HW flowtable + USB ksmbd zero-RAM idle unload)"
                    .to_string(),
            ))
        }
        other => compile_intent(base, other),
    }
}

fn reconcile_lan_wan_ports(cfg: &mut ZwrtConfig) {
    let wan_base_devs: BTreeSet<String> = cfg
        .wan
        .values()
        .filter(|w| w.enabled)
        .map(|w| w.device.split('.').next().unwrap_or(w.device.as_str()).to_string())
        .collect();
    cfg.lan.ports.retain(|p| !wan_base_devs.contains(p));
}

fn apply_structured_patch(cfg: &mut ZwrtConfig, patch: &JsonValue) -> Result<(), String> {
    if let Some(host) = patch.get_str("hostname") {
        cfg.system.hostname = host.to_string();
    }
    if let Some(cidr) = patch.get_str("lan_cidr") {
        cfg.lan.cidr = cidr.to_string();
        if let Ok((ip, prefix)) = parse_ipv4_cidr(cidr) {
            cfg.lan.ipaddr = ip.to_string();
            let mask_u32 = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            cfg.lan.netmask = Ipv4Addr::from(mask_u32).to_string();
        }
    }
    if let Some(mode) = patch.get_str("wan_mode") {
        for wan in cfg.wan.values_mut() {
            wan.failover_mode = mode.to_string();
        }
    }
    if let Some(wans) = patch.get("wans").and_then(|v| v.as_array()) {
        let mode_override = patch.get_str("wan_mode").map(|s| s.to_string());
        for (idx, item) in wans.iter().enumerate() {
            if item.as_object().is_none() {
                continue;
            }
            let id = item
                .get_str("id")
                .or_else(|| item.get_str("name"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("wan{idx}"));
            let entry = cfg.wan.entry(id.clone()).or_insert_with(|| {
                let mut w = WanConfig::default();
                w.wanid = idx as u8;
                w.metric = if idx == 0 { 10 } else { 20 };
                w.device = if idx == 0 {
                    "pon".to_string()
                } else {
                    "lan5".to_string()
                };
                w
            });
            if let Some(en) = item.get_bool("enabled") {
                entry.enabled = en;
            }
            if let Some(dev) = item.get_str("device").or_else(|| item.get_str("iface")) {
                let mut parts = dev.splitn(2, '.');
                entry.device = parts.next().unwrap_or(dev).to_string();
                if let Some(vid_str) = parts.next() {
                    if let Ok(vid) = vid_str.parse::<u16>() {
                        entry.vlan_id = if vid > 0 { Some(vid) } else { None };
                    }
                }
            }
            if let Some(vid_val) = item.get("vlan_id") {
                if let Some(vid) = vid_val.as_u64() {
                    entry.vlan_id = if vid > 0 { Some(vid as u16) } else { None };
                }
            }
            if let Some(proto) = item.get_str("proto") {
                entry.proto = proto.to_string();
                entry.mtu = if proto == "pppoe" { 1492 } else { 1500 };
            }
            if let Some(u) = item.get_str("username") {
                entry.username = u.to_string();
            }
            if let Some(p) = item.get_str("password") {
                entry.password = p.to_string();
            }
            if let Some(ip) = item.get_str("ipaddr") {
                entry.ipaddr = ip.to_string();
            }
            if let Some(mask) = item.get_str("netmask") {
                entry.netmask = mask.to_string();
            }
            if let Some(gw) = item.get_str("gateway") {
                entry.gateway = gw.to_string();
            }
            if let Some(weight) = item.get("weight").and_then(|v| v.as_u64()) {
                entry.weight = (weight as u16).clamp(1, 100);
            }
            if let Some(probe) = item.get_str("probe") {
                if !probe.trim().is_empty() {
                    entry.probe_targets = vec![probe.trim().to_string()];
                }
            }
            if let Some(ref m) = mode_override {
                entry.failover_mode = m.clone();
            }
        }
        reconcile_lan_wan_ports(cfg);
    }
    if let Some(vid) = patch.get("pon_vlan").and_then(|v| v.as_u64()) {
        if let Some(w0) = cfg.wan.get_mut("wan0") {
            w0.vlan_id = if vid > 0 { Some(vid as u16) } else { None };
        }
    }
    if let Some(wifi) = patch.get("wifi").filter(|v| v.as_object().is_some()) {
        for radio in cfg.wifi.values_mut() {
            if radio.band.eq_ignore_ascii_case("2g") {
                if let Some(s) = wifi.get_str("ssid_24") {
                    if !s.is_empty() {
                        radio.ssid = s.to_string();
                    }
                }
                if let Some(bw) = wifi.get("bw_24").and_then(|v| v.as_u64()) {
                    radio.width_mhz = bw as u16;
                }
                if let Some(ch) = wifi.get_str("ch_24") {
                    radio.channel = ch.to_string();
                }
            } else if radio.band.eq_ignore_ascii_case("5g") {
                if let Some(s) = wifi.get_str("ssid_5") {
                    if !s.is_empty() {
                        radio.ssid = s.to_string();
                    }
                }
                if let Some(bw) = wifi.get("bw_5").and_then(|v| v.as_u64()) {
                    radio.width_mhz = bw as u16;
                }
                if let Some(ch) = wifi.get_str("ch_5") {
                    radio.channel = ch.to_string();
                }
            }
            if let Some(mlo) = wifi.get_bool("mlo") {
                radio.mlo_enabled = mlo;
            }
        }
    }
    if let Some(fc) = patch.get("fullcone") {
        if let Some(b) = fc.as_bool() {
            cfg.firewall.fullcone = if b { 2 } else { 0 };
        } else if let Some(n) = fc.as_u64() {
            cfg.firewall.fullcone = n as u8;
        }
    }
    if let Some(ft) = patch.get_bool("flowtable") {
        cfg.firewall.flow_offloading = ft;
        cfg.firewall.flow_offloading_hw = ft;
    }
    if let Some(sn) = patch.get_str("sn") {
        cfg.pon.serial_number = sn.to_string();
    }
    if let Some(mac) = patch.get_str("mac") {
        cfg.pon.macaddr = mac.to_string();
    }
    if let Some(loid) = patch.get_str("loid") {
        cfg.pon.loid = loid.to_string();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 5b. Live Daemon Reload Hooks (Non-Blocking Best-Effort on Real Router Linux)
// ---------------------------------------------------------------------------

const LIVE_CONFIG_PATH: &str = "/etc/zwrt/config.toml";
const ZWRT_CORE_BIN_PATH: &str = "/sbin/zwrt-core";
const LIVE_RELOAD_PATH_ENV: &str = "/usr/sbin:/sbin:/usr/bin:/bin";

static RELOAD_RUNNING: AtomicBool = AtomicBool::new(false);
static RELOAD_PENDING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReloadCommand {
    program: PathBuf,
    args: Vec<String>,
}

fn should_trigger_live_reload(
    sysroot: Option<&Path>,
    config_path: &Path,
    zwrt_core_bin: &Path,
) -> bool {
    if cfg!(not(target_os = "linux")) {
        return false;
    }
    if sysroot.is_some() {
        return false;
    }
    if config_path != Path::new(LIVE_CONFIG_PATH) {
        return false;
    }
    zwrt_core_bin.exists()
}

fn build_live_reload_commands(config_path: &Path, zwrt_core_bin: &Path) -> Vec<ReloadCommand> {
    let cfg_s = config_path.to_string_lossy().into_owned();
    vec![
        ReloadCommand {
            program: zwrt_core_bin.to_path_buf(),
            args: vec![
                "zwrt-netd".to_string(),
                "apply".to_string(),
                "--config".to_string(),
                cfg_s.clone(),
            ],
        },
        ReloadCommand {
            program: zwrt_core_bin.to_path_buf(),
            args: vec![
                "zwrt-fw".to_string(),
                "apply".to_string(),
                "--config".to_string(),
                cfg_s.clone(),
            ],
        },
        ReloadCommand {
            program: zwrt_core_bin.to_path_buf(),
            args: vec![
                "zwrt-wifid".to_string(),
                "apply".to_string(),
                "--config".to_string(),
                cfg_s,
            ],
        },
    ]
}

fn find_zwrt_netd_pids(proc_root: &Path, self_pid: u32) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(rd) = fs::read_dir(proc_root) else {
        return pids;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(s) = name.to_str() else { continue };
        let Ok(pid) = s.parse::<u32>() else { continue };
        if pid == 0 || pid == self_pid {
            continue;
        }
        let Ok(cmdline) = fs::read(ent.path().join("cmdline")) else {
            continue;
        };
        let parts: Vec<String> = cmdline
            .split(|&b| b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect();
        let has_netd = parts.iter().any(|p| {
            let base = p.rsplit('/').next().unwrap_or(p.as_str());
            base == "zwrt-netd"
        });
        let has_daemon = parts.iter().any(|p| p == "daemon");
        if has_netd && has_daemon {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

fn signal_zwrt_netd_sighup() {
    let pids = find_zwrt_netd_pids(Path::new("/proc"), std::process::id());
    if !pids.is_empty() {
        for pid in pids {
            unsafe {
                let _ = kill(pid as pid_t, SIGHUP);
            }
        }
        return;
    }
    for bin in ["/usr/bin/pkill", "/bin/pkill", "pkill"] {
        if let Ok(mut child) = Command::new(bin)
            .args(["-HUP", "zwrt-netd"])
            .env("PATH", LIVE_RELOAD_PATH_ENV)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let _ = child.wait();
            break;
        }
    }
}

fn run_live_reload_pass(config_path: &Path, zwrt_core_bin: &Path) {
    let cmds = build_live_reload_commands(config_path, zwrt_core_bin);
    // 1. Apply network topology (unbridge WAN port, create VLANs, bring links UP)
    if let Some(netd_apply) = cmds.first() {
        let _ = Command::new(&netd_apply.program)
            .args(&netd_apply.args)
            .env("PATH", LIVE_RELOAD_PATH_ENV)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    // 2. Wake zwrt-netd daemon via SIGHUP so PPPoE dials out immediately with updated credentials
    signal_zwrt_netd_sighup();
    // 3. Reload firewall flowtable & Wi-Fi hostapd configs
    for cmd in cmds.iter().skip(1) {
        let _ = Command::new(&cmd.program)
            .args(&cmd.args)
            .env("PATH", LIVE_RELOAD_PATH_ENV)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Triggers non-blocking best-effort reload of live ZWRT-OS 2.0 daemons when
/// `/etc/zwrt/config.toml` is written on real router hardware. Cleanly skipped
/// during unit tests, sysroot simulations, or when `/sbin/zwrt-core` is absent.
fn trigger_live_reload_async(sysroot: Option<&Path>, config_path: &Path) -> bool {
    let bin = Path::new(ZWRT_CORE_BIN_PATH);
    if !should_trigger_live_reload(sysroot, config_path, bin) {
        return false;
    }

    RELOAD_PENDING.store(true, Ordering::SeqCst);
    if RELOAD_RUNNING.swap(true, Ordering::AcqRel) {
        return true;
    }

    let cfg_owned = config_path.to_path_buf();
    let bin_owned = bin.to_path_buf();
    let spawn_res = std::thread::Builder::new()
        .name("zwrt-reload".to_string())
        .spawn(move || {
            while RELOAD_PENDING.swap(false, Ordering::AcqRel) {
                run_live_reload_pass(&cfg_owned, &bin_owned);
            }
            RELOAD_RUNNING.store(false, Ordering::Release);
            if RELOAD_PENDING.swap(false, Ordering::AcqRel)
                && !RELOAD_RUNNING.swap(true, Ordering::AcqRel)
            {
                run_live_reload_pass(&cfg_owned, &bin_owned);
                RELOAD_RUNNING.store(false, Ordering::Release);
            }
        });
    if spawn_res.is_err() {
        RELOAD_RUNNING.store(false, Ordering::Release);
        return false;
    }
    true
}

fn extract_timeout_secs(body: &str) -> Option<u64> {
    let val = parse_json(body.trim()).ok()?;
    val.get("timeout_secs")
        .and_then(|v| v.as_u64())
        .or_else(|| val.get("confirm_timeout").and_then(|v| v.as_u64()))
}

fn extract_tx_id(body: &str) -> Option<String> {
    let val = parse_json(body.trim()).ok()?;
    val.get_str("tx_id")
        .or_else(|| val.get_str("id"))
        .map(|s| s.to_string())
}

fn inject_ok_true(json: &str) -> String {
    let t = json.trim();
    if let Some(rest) = t.strip_prefix('{') {
        format!(r#"{{"ok":true,{rest}"#)
    } else {
        t.to_string()
    }
}

fn extract_multipart_first_file<'a>(payload: &'a [u8], content_type: &str) -> Option<&'a [u8]> {
    let boundary = content_type.split(';').find_map(|part| {
        let t = part.trim();
        t.strip_prefix("boundary=")
            .or_else(|| t.strip_prefix("BOUNDARY="))
            .map(|b| b.trim_matches('"'))
    })?;
    if boundary.is_empty() {
        return None;
    }
    let marker = format!("--{boundary}");
    let mb = marker.as_bytes();

    let mut pos = 0usize;
    let mut fallback: Option<&'a [u8]> = None;

    while pos < payload.len() {
        let rel = payload[pos..].windows(mb.len()).position(|w| w == mb)?;
        let after_marker = pos + rel + mb.len();
        if after_marker >= payload.len() {
            break;
        }
        // Closing boundary `--<boundary>--`
        if payload[after_marker..].starts_with(b"--") {
            break;
        }

        // Skip optional CRLF / LF right after boundary line
        let part_start = if payload[after_marker..].starts_with(b"\r\n") {
            after_marker + 2
        } else if payload[after_marker..].starts_with(b"\n") {
            after_marker + 1
        } else {
            after_marker
        };

        // Find the next boundary delimiter to bound this part
        let part_limit = payload[part_start..]
            .windows(mb.len())
            .position(|w| w == mb)
            .map(|off| part_start + off)
            .unwrap_or(payload.len());

        let part_slice = &payload[part_start..part_limit];
        let (hdr_bytes, body_raw) = if let Some(h_end) = part_slice.windows(4).position(|w| w == b"\r\n\r\n") {
            (&part_slice[..h_end], &part_slice[h_end + 4..])
        } else if let Some(h_end) = part_slice.windows(2).position(|w| w == b"\n\n") {
            (&part_slice[..h_end], &part_slice[h_end + 2..])
        } else {
            pos = part_limit;
            continue;
        };

        // Strip trailing CRLF or LF that belongs to the following boundary delimiter
        let body = body_raw
            .strip_suffix(b"\r\n")
            .or_else(|| body_raw.strip_suffix(b"\n"))
            .unwrap_or(body_raw);

        let hdr_lower = String::from_utf8_lossy(hdr_bytes).to_ascii_lowercase();
        let is_file_part = hdr_lower.contains("filename=")
            || hdr_lower.contains("name=\"firmware\"")
            || hdr_lower.contains("name=firmware");

        if is_file_part {
            return Some(body);
        }
        if fallback.is_none() && !body.is_empty() {
            fallback = Some(body);
        }
        pos = part_limit;
    }

    fallback
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn create(prefix: &str, bytes: &[u8]) -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}.bin",
            std::process::id(),
            monotonic_ns()
        ));
        fs::write(&path, bytes)
            .map_err(|e| format!("failed to write temporary firmware file: {e}"))?;
        Ok(Self { path })
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zte_agentd::{AgentConfig, AgentServer, AuthConfig};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "zwrt_core_adapters_{}_{}_{}",
            tag,
            std::process::id(),
            monotonic_ns()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn http_req(addr: std::net::SocketAddr, raw: &str) -> String {
        let mut s = TcpStream::connect(addr).expect("connect agentd");
        s.set_read_timeout(Some(Duration::from_secs(3))).ok();
        s.write_all(raw.as_bytes()).expect("write request");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("read response");
        out
    }

    #[test]
    fn cockpit_adapter_strips_quotes_and_serves_real_gzipped_pwa() {
        let adapter = CockpitAdapter;
        let root = adapter.get_asset("/").expect("root asset");
        assert!(root.gzipped);
        assert_eq!(root.mime, "text/html; charset=utf-8");
        assert!(!root.etag.starts_with('"') && !root.etag.ends_with('"'));
        assert_eq!(&root.bytes[..2], &[0x1f, 0x8b]);
        assert!(adapter.get_asset("/api/v2/xray").is_none());
    }

    #[test]
    fn full_integrated_agentd_cockpit_mcp_txcfg_flight_sandbox_end_to_end() {
        let dir = temp_dir("e2e");
        let cfg_path = dir.join("config.toml");
        let run_dir = dir.join("run");
        fs::create_dir_all(&run_dir).unwrap();

        let base = ZwrtConfig::default();
        base.save_atomic(&cfg_path).unwrap();

        let mut mcp_policy = McpSecurityPolicy::default();
        mcp_policy.state_dir = run_dir.join("mcp");
        mcp_policy.allow_loopback_noauth = true;
        mcp_policy.allow_writes = true;
        let mcp_backend = IntegratedMcpBackend::new(Some(dir.clone()), cfg_path.clone(), run_dir.clone());
        let mcp_server = Arc::new(McpServer::new(mcp_policy, Box::new(mcp_backend)));

        let cfg = AgentConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            unix_sock_path: None,
            sse_interval_ms: 100,
            sysroot: Some(dir.clone()),
            auth: AuthConfig::default(),
            install_signalfd: false,
        };
        let (server, handle) = AgentServer::bind(cfg).expect("bind agentd");
        let addr = handle.http_addr();

        let dir_bg = dir.clone();
        let cfg_bg = cfg_path.clone();
        let run_bg = run_dir.clone();
        let mcp_bg = Arc::clone(&mcp_server);
        let join = std::thread::spawn(move || {
            let assets = CockpitAdapter;
            let mcp = McpAdapter::new(Arc::clone(&mcp_bg));
            let hooks = IntegratedSubsystemHooks::new(Some(dir_bg), cfg_bg, run_bg, mcp_bg);
            let _ = server.run(&assets, &mcp, &hooks);
        });

        // 1. Cockpit PWA `/` returns gzipped HTML with single-quoted ETag
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).ok();
        s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut raw_bytes = Vec::new();
        s.read_to_end(&mut raw_bytes).unwrap();
        let hdr_end = raw_bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("http headers");
        let hdr_str = std::str::from_utf8(&raw_bytes[..hdr_end]).unwrap();
        assert!(hdr_str.contains("200 OK"));
        assert!(hdr_str.contains("Content-Encoding: gzip"));
        assert!(!hdr_str.contains("ETag: \"\""));
        assert_eq!(&raw_bytes[hdr_end + 4..hdr_end + 6], &[0x1f, 0x8b]);

        // 2. Real `zwrt-txcfg` diff + commit + rollback via HTTP
        let mut cand = ZwrtConfig::default();
        cand.system.hostname = "ZWRT-INTEGRATOR-TEST".to_string();
        let cand_toml = cand.to_toml();
        let diff_req = format!(
            "POST /api/v2/config/diff HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            cand_toml.len(),
            cand_toml
        );
        let diff_resp = http_req(addr, &diff_req);
        assert!(diff_resp.contains("200 OK"), "diff failed: {diff_resp}");
        assert!(diff_resp.contains("ZWRT-INTEGRATOR-TEST"));

        let commit_req = format!(
            "POST /api/v2/config/commit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            cand_toml.len(),
            cand_toml
        );
        let commit_resp = http_req(addr, &commit_req);
        assert!(commit_resp.contains("pending_confirm"), "commit failed: {commit_resp}");
        assert_eq!(
            ZwrtConfig::load_file(&cfg_path).unwrap().system.hostname,
            "ZWRT-INTEGRATOR-TEST"
        );

        let rb_body = "{}";
        let rb_req = format!(
            "POST /api/v2/config/rollback HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            rb_body.len(),
            rb_body
        );
        let rb_resp = http_req(addr, &rb_req);
        assert!(rb_resp.contains("rolled_back"), "rollback failed: {rb_resp}");
        assert_eq!(
            ZwrtConfig::load_file(&cfg_path).unwrap().system.hostname,
            "ZWRT-G100S"
        );

        // 3. Real `zwrt-txcfg` intent compiler + confirm
        let intent_body = r#"{"preset":"esports","timeout_secs":60}"#;
        let intent_req = format!(
            "POST /api/v2/intent HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            intent_body.len(),
            intent_body
        );
        let intent_resp = http_req(addr, &intent_req);
        assert!(intent_resp.contains("pending_confirm"), "intent failed: {intent_resp}");

        let confirm_req = format!(
            "POST /api/v2/config/confirm HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            rb_body.len(),
            rb_body
        );
        let confirm_resp = http_req(addr, &confirm_req);
        assert!(confirm_resp.contains("confirmed"), "confirm failed: {confirm_resp}");
        assert_eq!(ZwrtConfig::load_file(&cfg_path).unwrap().sqm.profile, "gaming");

        // 4. Real `zwrt-flight` + `diag/export` + `zwrt-sandbox`
        let flight_resp = http_req(
            addr,
            "GET /api/v2/flight HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        assert!(flight_resp.contains("TxRollback"), "flight missing rollback event: {flight_resp}");

        let diag_resp = http_req(
            addr,
            "GET /api/v2/diag/export HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        assert!(diag_resp.contains("\"anonymized\":true"), "diag failed: {diag_resp}");

        let sb_resp = http_req(
            addr,
            "GET /api/v2/sandbox HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        assert!(sb_resp.contains("zwrt-sandbox/v1"), "sandbox failed: {sb_resp}");

        // 5. Real `zte-mcp` tools/list (all 16 tools) + tools/call(get_pipeline_xray)
        let mcp_list_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
        let mcp_list_req = format!(
            "POST /api/v2/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            mcp_list_body.len(),
            mcp_list_body
        );
        let mcp_list_resp = http_req(addr, &mcp_list_req);
        assert!(mcp_list_resp.contains("get_pipeline_xray"));
        assert!(mcp_list_resp.contains("confirm_transaction"));

        // 6. MCP write transaction confirmed & rolled back via Cockpit `/api/v2/config/{confirm,rollback}`
        let mcp_write_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"apply_intent_policy","arguments":{"intent":"eco"}}}"#;
        let mcp_write_req = format!(
            "POST /api/v2/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            mcp_write_body.len(),
            mcp_write_body
        );
        let mcp_write_resp = http_req(addr, &mcp_write_req);
        assert!(mcp_write_resp.contains("pending_confirm"), "mcp write failed: {mcp_write_resp}");
        assert_eq!(ZwrtConfig::load_file(&cfg_path).unwrap().system.cpu_max_mhz, 900);

        // Roll back the pending MCP tx through Cockpit's `/api/v2/config/rollback` endpoint
        let rb_mcp_resp = http_req(addr, &rb_req);
        assert!(rb_mcp_resp.contains("200 OK") && rb_mcp_resp.contains("rolled_back"), "cockpit rollback of MCP tx failed: {rb_mcp_resp}");
        assert_eq!(ZwrtConfig::load_file(&cfg_path).unwrap().system.cpu_max_mhz, 1200);

        // Stage another MCP write tx and confirm it through Cockpit's `/api/v2/config/confirm` endpoint
        let mcp_write_resp2 = http_req(addr, &mcp_write_req);
        assert!(mcp_write_resp2.contains("pending_confirm"), "mcp write #2 failed: {mcp_write_resp2}");
        let confirm_mcp_resp = http_req(addr, &confirm_req);
        assert!(confirm_mcp_resp.contains("200 OK") && confirm_mcp_resp.contains("confirmed"), "cockpit confirm of MCP tx failed: {confirm_mcp_resp}");
        assert_eq!(ZwrtConfig::load_file(&cfg_path).unwrap().system.cpu_max_mhz, 900);

        handle.stop();
        let _ = join.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_cockpit_intent_aliases_compile_and_pass_preflight() {
        let base = ZwrtConfig::default();
        for preset in [
            "dual_isp_failover",
            "dual_isp_balanced",
            "esports_direct",
            "tun_bypass_cn",
            "wfh",
            "cinema",
            "nas_turbo",
        ] {
            let (cfg, summary) = compile_intent_with_aliases(&base, preset)
                .unwrap_or_else(|e| panic!("preset '{preset}' failed: {e}"));
            assert!(!summary.is_empty());
            let report = preflight_check_for_board(&cfg, None);
            assert!(
                report.ok,
                "preset '{preset}' failed preflight: {}",
                report.to_text()
            );
        }
    }

    #[test]
    fn multipart_extract_selects_firmware_file_even_after_form_fields() {
        let ct = "multipart/form-data; boundary=----ZwrtBoundary123";
        let payload = concat!(
            "------ZwrtBoundary123\r\n",
            "Content-Disposition: form-data; name=\"keep_config\"\r\n",
            "\r\n",
            "1\r\n",
            "------ZwrtBoundary123\r\n",
            "Content-Disposition: form-data; name=\"firmware\"; filename=\"zwrt-os-2.0.bin\"\r\n",
            "Content-Type: application/octet-stream\r\n",
            "\r\n",
            "FIRMWARE_BINARY_PAYLOAD_BYTES\r\n",
            "------ZwrtBoundary123--\r\n"
        );
        let extracted = extract_multipart_first_file(payload.as_bytes(), ct)
            .expect("must find firmware file part");
        assert_eq!(extracted, b"FIRMWARE_BINARY_PAYLOAD_BYTES");
    }

    #[test]
    fn live_reload_hooks_plan_exact_commands_and_skip_in_tests_and_sysroot() {
        let dir = temp_dir("reload_plan");
        let fake_bin = dir.join("zwrt-core");
        fs::write(&fake_bin, b"elf").unwrap();
        let fake_cfg = dir.join("config.toml");

        // Sysroot and non-live paths MUST cleanly skip live reload
        assert!(!should_trigger_live_reload(
            Some(&dir),
            Path::new(LIVE_CONFIG_PATH),
            &fake_bin
        ));
        assert!(!should_trigger_live_reload(None, &fake_cfg, &fake_bin));
        assert!(!should_trigger_live_reload(
            None,
            Path::new(LIVE_CONFIG_PATH),
            &dir.join("missing-bin")
        ));

        // On Linux with real /etc/zwrt/config.toml path and existing binary, gate passes
        assert_eq!(
            should_trigger_live_reload(None, Path::new(LIVE_CONFIG_PATH), &fake_bin),
            cfg!(target_os = "linux")
        );

        let cmds = build_live_reload_commands(Path::new(LIVE_CONFIG_PATH), Path::new(ZWRT_CORE_BIN_PATH));
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0].program, PathBuf::from("/sbin/zwrt-core"));
        assert_eq!(
            cmds[0].args,
            vec!["zwrt-netd", "apply", "--config", "/etc/zwrt/config.toml"]
        );
        assert_eq!(
            cmds[1].args,
            vec!["zwrt-fw", "apply", "--config", "/etc/zwrt/config.toml"]
        );
        assert_eq!(
            cmds[2].args,
            vec!["zwrt-wifid", "apply", "--config", "/etc/zwrt/config.toml"]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_zwrt_netd_pids_matches_only_daemon_excluding_self() {
        let dir = temp_dir("proc_scan");
        let self_pid = 4242u32;

        // Matching daemon invoked via /sbin/zwrt-core zwrt-netd daemon
        fs::create_dir_all(dir.join("1001")).unwrap();
        fs::write(
            dir.join("1001/cmdline"),
            b"/sbin/zwrt-core\0zwrt-netd\0daemon\0--config\0/etc/zwrt/config.toml\0",
        )
        .unwrap();

        // Matching daemon invoked via symlink /sbin/zwrt-netd daemon
        fs::create_dir_all(dir.join("1002")).unwrap();
        fs::write(dir.join("1002/cmdline"), b"/sbin/zwrt-netd\0daemon\0").unwrap();

        // Non-matching one-shot apply process
        fs::create_dir_all(dir.join("1003")).unwrap();
        fs::write(dir.join("1003/cmdline"), b"/sbin/zwrt-core\0zwrt-netd\0apply\0").unwrap();

        // Self PID must be ignored even if cmdline matches
        fs::create_dir_all(dir.join("4242")).unwrap();
        fs::write(dir.join("4242/cmdline"), b"/sbin/zwrt-netd\0daemon\0").unwrap();

        let found = find_zwrt_netd_pids(&dir, self_pid);
        assert_eq!(found, vec![1001, 1002]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pppoe_dual_wan_toml_commit_and_structured_lan_reconcile() {
        let dir = temp_dir("pppoe_commit");
        let cfg_path = dir.join("config.toml");
        let run_dir = dir.join("run");
        fs::create_dir_all(&run_dir).unwrap();
        ZwrtConfig::default().save_atomic(&cfg_path).unwrap();

        let mut mcp_policy = McpSecurityPolicy::default();
        mcp_policy.state_dir = run_dir.join("mcp");
        let mcp_backend =
            IntegratedMcpBackend::new(Some(dir.clone()), cfg_path.clone(), run_dir.clone());
        let mcp_server = Arc::new(McpServer::new(mcp_policy, Box::new(mcp_backend)));
        let hooks =
            IntegratedSubsystemHooks::new(Some(dir.clone()), cfg_path.clone(), run_dir.clone(), mcp_server);

        // 1. Structured WAN patch moving wan1 onto lan5 auto-removes lan5 from lan.ports
        let structured_body = r#"{
            "summary": "PPPoE dual WAN",
            "timeout_secs": 60,
            "changes": {
                "wan_mode": "balanced",
                "wans": [
                    {"id":"wan0","enabled":true,"device":"pon","vlan_id":41,"proto":"pppoe","username":"ct_user@163","password":"secret123"},
                    {"id":"wan1","enabled":true,"device":"lan5","vlan_id":0,"proto":"dhcp"}
                ]
            }
        }"#;
        let resp = hooks
            .commit_config(structured_body)
            .expect("PPPoE dual-WAN commit must pass preflight");
        assert!(resp.contains("\"pending_confirm\""));
        assert!(resp.contains("\"reload_triggered\":false"));

        let saved = ZwrtConfig::load_file(&cfg_path).unwrap();
        assert!(!saved.lan.ports.contains(&"lan5".to_string()));
        assert_eq!(saved.wan["wan0"].proto, "pppoe");
        assert_eq!(saved.wan["wan0"].vlan_id, Some(41));
        assert_eq!(saved.wan["wan0"].username, "ct_user@163");
        assert_eq!(saved.wan["wan0"].password, "secret123");
        assert!(saved.wan["wan1"].enabled);
        assert_eq!(saved.wan["wan1"].device, "lan5");

        let confirm_resp = hooks.confirm_config("{}").expect("confirm must succeed");
        assert!(confirm_resp.contains("\"confirmed\""));
        assert!(confirm_resp.contains("\"reload_triggered\":false"));

        // 2. Direct TOML commit from Cockpit `[保存并立即拨号]`
        let mut next = saved.clone();
        next.wan.get_mut("wan0").unwrap().username = "new_broadband_id".to_string();
        let next_toml = next.to_toml();
        let mut w = JsonWriter::with_capacity(next_toml.len() + 128);
        w.begin_obj();
        w.kv_str("toml", &next_toml);
        w.kv_str("summary", "PPPoE dial update");
        w.kv_u64("timeout_secs", 60);
        w.end_obj();
        let toml_resp = hooks.commit_config(w.as_str()).expect("TOML commit must succeed");
        assert!(toml_resp.contains("\"pending_confirm\""));
        assert_eq!(
            ZwrtConfig::load_file(&cfg_path).unwrap().wan["wan0"].username,
            "new_broadband_id"
        );
        let _ = hooks.confirm_config("{}").expect("confirm #2");

        let _ = fs::remove_dir_all(&dir);
    }
}
