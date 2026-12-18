// SPDX-License-Identifier: GPL-2.0-only
//! Wave 2 decoupling traits (`CockpitAssetProvider`, `McpHandler`, `SubsystemHooks`)
//! plus full standalone default implementations backed by `/etc/zwrt/config.toml`,
//! `/run/zwrt/*.json`, `/proc`, `/sys`, and `/sys/kernel/debug`.

use crate::telemetry::{is_plausible_json_container, TelemetrySampler};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use zte_pon_core::crypto::{bytes_to_hex, sha256};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi;
use zte_sys::sysfs;

static AGENT_TX_SEQ: AtomicU64 = AtomicU64::new(1);

/// Embedded static asset descriptor matching `zwrt-cockpit::StaticAsset` field-for-field.
#[derive(Clone, Copy, Debug)]
pub struct StaticAsset {
    pub mime: &'static str,
    pub bytes: &'static [u8],
    pub gzipped: bool,
    pub etag: &'static str,
}

/// Provides static Cockpit PWA web assets (wired to `zwrt-cockpit` in `zte-core-bin`).
pub trait CockpitAssetProvider: Send + Sync {
    fn get_asset(&self, path: &str) -> Option<StaticAsset>;
}

#[derive(Clone, Copy, Debug)]
pub struct McpHttpRequest<'a> {
    pub method: &'a str,
    pub body: &'a str,
    pub bearer_token: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub is_loopback: bool,
}

#[derive(Clone, Debug)]
pub struct McpHttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
    pub session_id: Option<String>,
}

/// Handles `/api/v2/mcp` Streamable HTTP JSON-RPC requests (wired to `zte-mcp` in `zte-core-bin`).
pub trait McpHandler: Send + Sync {
    fn handle_mcp(&self, req: &McpHttpRequest<'_>) -> McpHttpResponse;
}

/// Decoupled hooks for transactional config, intents, flight recorder, diag export,
/// mesh, FTTR, cgroup v2 sandbox, and sysupgrade image inspection.
pub trait SubsystemHooks: Send + Sync {
    fn get_config(&self) -> Result<String, String>;
    fn diff_config(&self, body: &str) -> Result<String, String>;
    fn commit_config(&self, body: &str) -> Result<String, String>;
    fn confirm_config(&self, body: &str) -> Result<String, String>;
    fn rollback_config(&self, body: &str) -> Result<String, String>;
    fn tx_status_json(&self) -> String;
    fn check_tx_expired(&self) -> bool;
    fn tx_next_deadline_ms(&self) -> Option<u64>;
    fn apply_intent(&self, body: &str) -> Result<String, String>;
    fn get_flight(&self) -> String;
    fn export_diag(&self) -> String;
    fn get_mesh(&self) -> String;
    fn get_fttr(&self) -> String;
    fn get_sandbox(&self) -> String;
    fn inspect_sysupgrade(&self, payload: &[u8], content_type: &str) -> Result<String, String>;
}

/// Minimal built-in Cockpit fallback used when `zte-agentd` runs standalone.
pub struct DefaultCockpitAssets;

const FALLBACK_HTML: &[u8] = b"<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ZWRT-OS 2.0 Cockpit</title><style>body{background:#070b14;color:#e2e8f0;font-family:ui-monospace,SFMono-Regular,monospace;margin:2rem}pre{background:#0d1424;padding:1rem;border:1px solid #1e293b;border-radius:8px;overflow:auto}</style></head><body><h1>ZWRT-OS 2.0 Control Plane (Standalone)</h1><p>API: <a style=\"color:#38bdf8\" href=\"/api/v2/xray\">/api/v2/xray</a> | <a style=\"color:#38bdf8\" href=\"/api/v2/memory\">/api/v2/memory</a> | <a style=\"color:#38bdf8\" href=\"/api/v2/health\">/api/v2/health</a></p><pre id=\"out\">Connecting SSE...</pre><script>const es=new EventSource('/api/v2/stream');es.addEventListener('xray',e=>{document.getElementById('out').textContent=JSON.stringify(JSON.parse(e.data),null,2);});</script></body></html>";
const FALLBACK_MANIFEST: &[u8] =
    br##"{"name":"ZWRT-OS 2.0 Cockpit","short_name":"ZWRT-OS","start_url":"/","display":"standalone","background_color":"#070b14","theme_color":"#070b14"}"##;
const FALLBACK_SW: &[u8] = b"self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));";
const FALLBACK_ICON: &[u8] = b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\"><rect width=\"64\" height=\"64\" rx=\"12\" fill=\"#070b14\"/><circle cx=\"32\" cy=\"32\" r=\"18\" fill=\"none\" stroke=\"#38bdf8\" stroke-width=\"4\"/></svg>";

impl CockpitAssetProvider for DefaultCockpitAssets {
    fn get_asset(&self, path: &str) -> Option<StaticAsset> {
        let clean = path.split('?').next().unwrap_or(path);
        match clean {
            "/" | "/index.html" => Some(StaticAsset {
                mime: "text/html; charset=utf-8",
                bytes: FALLBACK_HTML,
                gzipped: false,
                etag: "standalone-index-v2",
            }),
            "/manifest.json" => Some(StaticAsset {
                mime: "application/manifest+json",
                bytes: FALLBACK_MANIFEST,
                gzipped: false,
                etag: "standalone-manifest-v2",
            }),
            "/sw.js" => Some(StaticAsset {
                mime: "application/javascript; charset=utf-8",
                bytes: FALLBACK_SW,
                gzipped: false,
                etag: "standalone-sw-v2",
            }),
            "/icon.svg" => Some(StaticAsset {
                mime: "image/svg+xml",
                bytes: FALLBACK_ICON,
                gzipped: false,
                etag: "standalone-icon-v2",
            }),
            other if !other.starts_with("/api/") => Some(StaticAsset {
                mime: "text/html; charset=utf-8",
                bytes: FALLBACK_HTML,
                gzipped: false,
                etag: "standalone-index-v2",
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
struct PendingConfigTx {
    tx_id: String,
    previous_toml: String,
    previous_existed: bool,
    deadline_epoch: u64,
    deadline_mono_ms: u64,
    summary: String,
}

const DEFAULT_CONFIG_TOML: &str = "\
[system]\n\
hostname = \"ZWRT-G100S\"\n\
timezone = \"CST-8\"\n\
\n\
[lan]\n\
cidr = \"192.168.1.1/24\"\n\
\n\
[wan.primary]\n\
mode = \"failover\"\n\
iface = \"pon\"\n\
\n\
[wifi.radio2g]\n\
width_mhz = 40\n\
\n\
[wifi.radio5g]\n\
width_mhz = 160\n\
\n\
[sqm]\n\
profile = \"balanced\"\n\
\n\
[mcp]\n\
enabled = true\n\
allow_writes = false\n\
";

/// Full standalone `SubsystemHooks` implementation backed by `/etc/zwrt/config.toml`
/// and `/run/zwrt/*.json`.
pub struct DefaultSubsystemHooks {
    sysroot: Option<PathBuf>,
    config_path: PathBuf,
    state_dir: PathBuf,
    tx: Mutex<Option<PendingConfigTx>>,
}

impl DefaultSubsystemHooks {
    pub fn new(sysroot: Option<PathBuf>, config_path: Option<PathBuf>, state_dir: Option<PathBuf>) -> Self {
        let resolve = |abs: &str| match &sysroot {
            Some(r) => r.join(abs.trim_start_matches('/')),
            None => sysfs::resolve_path(abs),
        };
        let cfg_path = config_path.unwrap_or_else(|| resolve("/etc/zwrt/config.toml"));
        let st_dir = state_dir.unwrap_or_else(|| resolve("/run/zwrt/agentd-tx"));
        Self {
            sysroot,
            config_path: cfg_path,
            state_dir: st_dir,
            tx: Mutex::new(None),
        }
    }

    fn resolve(&self, abs: &str) -> PathBuf {
        match &self.sysroot {
            Some(r) => r.join(abs.trim_start_matches('/')),
            None => sysfs::resolve_path(abs),
        }
    }

    fn read_json_or(&self, abs: &str, fallback: &str) -> String {
        if let Ok(raw) = fs::read_to_string(self.resolve(abs)) {
            let t = raw.trim();
            if is_plausible_json_container(t) {
                return t.to_string();
            }
        }
        fallback.to_string()
    }

    fn read_current_toml(&self) -> (String, bool) {
        match fs::read_to_string(&self.config_path) {
            Ok(s) => (s, true),
            Err(_) => (DEFAULT_CONFIG_TOML.to_string(), false),
        }
    }

    fn write_toml_atomic(&self, content: &str) -> Result<(), String> {
        if let Some(parent) = self.config_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create config dir failed: {e}"))?;
        }
        let tmp = self.config_path.with_extension("toml.tmp");
        fs::write(&tmp, content).map_err(|e| format!("write tmp config failed: {e}"))?;
        fs::rename(&tmp, &self.config_path).map_err(|e| format!("rename config failed: {e}"))?;
        Ok(())
    }

    fn restore_tx_locked(&self, pending: &PendingConfigTx) {
        if pending.previous_existed {
            let _ = self.write_toml_atomic(&pending.previous_toml);
        } else {
            let _ = fs::remove_file(&self.config_path);
        }
        let _ = fs::remove_file(self.state_dir.join("pending.meta"));
    }

    fn begin_tx_with_toml(
        &self,
        candidate_toml: &str,
        timeout_secs: u64,
        summary: &str,
    ) -> Result<String, String> {
        let _ = self.check_tx_expired();
        let issues = preflight_validate_toml(candidate_toml);
        if !issues.is_empty() {
            return Err(format!("Preflight validation failed: {}", issues.join("; ")));
        }
        let mut guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.as_ref() {
            return Err(format!(
                "Transaction '{}' is already pending; confirm or rollback first",
                existing.tx_id
            ));
        }
        let (prev_toml, prev_existed) = self.read_current_toml();
        let diff_json = compute_toml_diff_json(&prev_toml, candidate_toml);

        self.write_toml_atomic(candidate_toml)?;
        let _ = fs::create_dir_all(&self.state_dir);

        let timeout = timeout_secs.clamp(5, 300);
        let now_epoch = libc_ffi::realtime_sec();
        let now_mono = libc_ffi::monotonic_ms();
        let seq = AGENT_TX_SEQ.fetch_add(1, Ordering::Relaxed);
        let tx_id = format!("cfg-{now_epoch}-{seq}");
        let pending = PendingConfigTx {
            tx_id: tx_id.clone(),
            previous_toml: prev_toml,
            previous_existed: prev_existed,
            deadline_epoch: now_epoch.saturating_add(timeout),
            deadline_mono_ms: now_mono.saturating_add(timeout.saturating_mul(1000)),
            summary: summary.to_string(),
        };
        let _ = fs::write(
            self.state_dir.join("pending.meta"),
            format!("{}\n{}\n", pending.tx_id, pending.deadline_epoch),
        );
        let deadline_epoch = pending.deadline_epoch;
        *guard = Some(pending);

        let mut w = JsonWriter::with_capacity(diff_json.len() + 256);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("status", "pending_confirm");
        w.kv_str("tx_id", &tx_id);
        w.kv_str("summary", summary);
        w.kv_u64("timeout_secs", timeout);
        w.kv_u64("deadline_epoch", deadline_epoch);
        w.kv_bool("requires_confirm", true);
        w.kv_raw("diff", &diff_json);
        w.end_obj();
        Ok(w.into_string())
    }
}

impl SubsystemHooks for DefaultSubsystemHooks {
    fn get_config(&self) -> Result<String, String> {
        let _ = self.check_tx_expired();
        let (toml, exists) = self.read_current_toml();
        let tx_json = self.tx_status_json();
        let mut w = JsonWriter::with_capacity(toml.len() + 256);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("path", &self.config_path.to_string_lossy());
        w.kv_bool("exists", exists);
        w.kv_str("toml", &toml);
        w.kv_raw("tx", &tx_json);
        w.end_obj();
        Ok(w.into_string())
    }

    fn diff_config(&self, body: &str) -> Result<String, String> {
        let candidate = extract_toml_from_body(body)?;
        let (current, _) = self.read_current_toml();
        let issues = preflight_validate_toml(&candidate);
        let diff = compute_toml_diff_json(&current, &candidate);

        let mut w = JsonWriter::with_capacity(diff.len() + 256);
        w.begin_obj();
        w.kv_bool("ok", issues.is_empty());
        w.kv_raw("diff", &diff);
        w.key_arr("preflight_errors");
        for err in &issues {
            w.val_str(err);
        }
        w.end_arr();
        w.end_obj();
        Ok(w.into_string())
    }

    fn commit_config(&self, body: &str) -> Result<String, String> {
        let candidate = extract_toml_from_body(body)?;
        let timeout_secs = extract_json_u64(body, "timeout_secs")
            .or_else(|| extract_json_u64(body, "confirm_timeout"))
            .unwrap_or(60);
        self.begin_tx_with_toml(&candidate, timeout_secs, "config commit confirmed")
    }

    fn confirm_config(&self, body: &str) -> Result<String, String> {
        if self.check_tx_expired() {
            return Err("Pending transaction expired and was automatically rolled back".to_string());
        }
        let req_tx_id = extract_json_string(body, "tx_id");
        let mut guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let Some(active) = guard.as_ref() else {
            return Err("No pending configuration transaction to confirm".to_string());
        };
        if let Some(ref id) = req_tx_id {
            if !id.is_empty() && id != &active.tx_id {
                return Err(format!(
                    "Transaction ID mismatch: expected '{}', got '{}'",
                    active.tx_id, id
                ));
            }
        }
        let done = guard.take().unwrap();
        let _ = fs::remove_file(self.state_dir.join("pending.meta"));

        let mut w = JsonWriter::with_capacity(160);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("status", "confirmed");
        w.kv_str("tx_id", &done.tx_id);
        w.kv_str("summary", &done.summary);
        w.kv_u64("confirmed_epoch", libc_ffi::realtime_sec());
        w.end_obj();
        Ok(w.into_string())
    }

    fn rollback_config(&self, body: &str) -> Result<String, String> {
        let req_tx_id = extract_json_string(body, "tx_id");
        let mut guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let Some(active) = guard.as_ref() else {
            return Err("No pending configuration transaction to roll back".to_string());
        };
        if let Some(ref id) = req_tx_id {
            if !id.is_empty() && id != &active.tx_id {
                return Err(format!(
                    "Transaction ID mismatch: expected '{}', got '{}'",
                    active.tx_id, id
                ));
            }
        }
        let pending = guard.take().unwrap();
        self.restore_tx_locked(&pending);

        let mut w = JsonWriter::with_capacity(160);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("status", "rolled_back");
        w.kv_str("tx_id", &pending.tx_id);
        w.kv_u64("rolled_back_epoch", libc_ffi::realtime_sec());
        w.end_obj();
        Ok(w.into_string())
    }

    fn tx_status_json(&self) -> String {
        let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let mut w = JsonWriter::with_capacity(160);
        w.begin_obj();
        match guard.as_ref() {
            Some(p) => {
                let now_mono = libc_ffi::monotonic_ms();
                let rem_secs = p.deadline_mono_ms.saturating_sub(now_mono) / 1000;
                w.kv_bool("pending", true);
                w.kv_str("tx_id", &p.tx_id);
                w.kv_str("summary", &p.summary);
                w.kv_u64("deadline_epoch", p.deadline_epoch);
                w.kv_u64("remaining_secs", rem_secs);
            }
            None => {
                w.kv_bool("pending", false);
                w.kv_null("tx_id");
                w.kv_u64("remaining_secs", 0);
            }
        }
        w.end_obj();
        w.into_string()
    }

    fn check_tx_expired(&self) -> bool {
        let mut guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let now_mono = libc_ffi::monotonic_ms();
        let expired = guard
            .as_ref()
            .map(|p| now_mono >= p.deadline_mono_ms)
            .unwrap_or(false);
        if expired {
            if let Some(p) = guard.take() {
                self.restore_tx_locked(&p);
                return true;
            }
        }
        false
    }

    fn tx_next_deadline_ms(&self) -> Option<u64> {
        let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let p = guard.as_ref()?;
        let now_mono = libc_ffi::monotonic_ms();
        Some(p.deadline_mono_ms.saturating_sub(now_mono).max(1))
    }

    fn apply_intent(&self, body: &str) -> Result<String, String> {
        let intent = extract_json_string(body, "intent")
            .or_else(|| extract_json_string(body, "preset"))
            .ok_or_else(|| "Missing required JSON string field 'intent' or 'preset'".to_string())?;
        let preset_patch = match intent.as_str() {
            "esports" => "[sqm]\nprofile = \"esports\"\nautorate = true\nhqos_game_queue = 7\n[wifi.aql]\nthreshold = 12000\n",
            "wfh" => "[sqm]\nprofile = \"wfh\"\nautorate = true\nvoip_priority = true\n",
            "cinema" => "[sqm]\nprofile = \"cinema\"\nautorate = false\n[iptv]\nigmp_fast_leave = true\n",
            "eco" => "[sqm]\nprofile = \"eco\"\n[system]\ncpu_governor = \"schedutil\"\n",
            "nas_turbo" => "[sqm]\nprofile = \"nas_turbo\"\n[storage]\nksmbd_auto = true\n[npu]\ntun_xdp_turbo = true\n",
            "balanced" => "[sqm]\nprofile = \"balanced\"\nautorate = true\n",
            other => {
                return Err(format!(
                    "Unknown intent '{other}'; expected esports, wfh, cinema, eco, nas_turbo, or balanced"
                ));
            }
        };
        let (current, _) = self.read_current_toml();
        let merged = merge_toml_sections(&current, preset_patch);
        let timeout_secs = extract_json_u64(body, "timeout_secs").unwrap_or(60);
        self.begin_tx_with_toml(&merged, timeout_secs, &format!("intent preset '{intent}'"))
    }

    fn get_flight(&self) -> String {
        self.read_json_or("/run/zwrt/flight.json", r#"{"events":[],"anomalies":0}"#)
    }

    fn export_diag(&self) -> String {
        let (raw_cfg, _) = self.read_current_toml();
        let redacted_cfg = redact_sensitive_text(&raw_cfg);
        let flight = redact_sensitive_text(&self.get_flight());
        let net = redact_sensitive_text(&self.read_json_or("/run/zwrt/net-state.json", "{}"));
        let wifi = redact_sensitive_text(&self.read_json_or("/run/zwrt/wifi-state.json", "{}"));
        let mesh = redact_sensitive_text(&self.get_mesh());
        let fttr = redact_sensitive_text(&self.get_fttr());
        let boot = self.read_json_or("/run/zwrt/boot-timing.json", "{}");
        let board = fs::read_to_string(self.resolve("/proc/device-tree/compatible"))
            .ok()
            .map(|s| s.split('\0').next().unwrap_or("unknown").trim().to_string())
            .unwrap_or_else(|| "zte,g100s-17n3".to_string());

        let mut w = JsonWriter::with_capacity(4096);
        w.begin_obj();
        w.kv_bool("redacted", true);
        w.kv_u64("exported_epoch", libc_ffi::realtime_sec());
        w.kv_str("board", &board);
        w.kv_str("config_toml", &redacted_cfg);
        w.kv_raw("boot_timing", &boot);
        if is_plausible_json_container(&flight) {
            w.kv_raw("flight", &flight);
        } else {
            w.kv_str("flight_text", &flight);
        }
        if is_plausible_json_container(&net) {
            w.kv_raw("net", &net);
        }
        if is_plausible_json_container(&wifi) {
            w.kv_raw("wifi", &wifi);
        }
        if is_plausible_json_container(&mesh) {
            w.kv_raw("mesh", &mesh);
        }
        if is_plausible_json_container(&fttr) {
            w.kv_raw("fttr", &fttr);
        }
        w.end_obj();
        w.into_string()
    }

    fn get_mesh(&self) -> String {
        self.read_json_or(
            "/run/zwrt/mesh-state.json",
            r#"{"role":"standalone","nodes":[],"steering_events":0}"#,
        )
    }

    fn get_fttr(&self) -> String {
        self.read_json_or(
            "/run/zwrt/fttr-state.json",
            r#"{"present":false,"laser_interlock":"safe","slaves":[]}"#,
        )
    }

    fn get_sandbox(&self) -> String {
        let state_raw = self.read_json_or("/run/zwrt/sandbox-state.json", "{}");
        let core_cur = fs::read_to_string(self.resolve("/sys/fs/cgroup/system-core/memory.current"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|b| b / 1024);
        let apps_cur = fs::read_to_string(self.resolve("/sys/fs/cgroup/apps-optional/memory.current"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|b| b / 1024);
        let apps_max = fs::read_to_string(self.resolve("/sys/fs/cgroup/apps-optional/memory.max"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|b| b / 1024);

        let mut discovered_apps = Vec::new();
        let apps_dir = self.resolve("/overlay/zwrt-apps");
        if let Ok(entries) = fs::read_dir(apps_dir) {
            for ent in entries.flatten() {
                if ent.path().is_dir() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    let has_manifest = ent.path().join("manifest.toml").exists();
                    discovered_apps.push((name, has_manifest));
                }
            }
        }
        discovered_apps.sort_by(|a, b| a.0.cmp(&b.0));

        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.key_obj("cgroups");
        match core_cur {
            Some(v) => w.kv_u64("system_core_kb", v),
            None => w.kv_null("system_core_kb"),
        }
        match apps_cur {
            Some(v) => w.kv_u64("apps_optional_kb", v),
            None => w.kv_null("apps_optional_kb"),
        }
        match apps_max {
            Some(v) => w.kv_u64("apps_optional_max_kb", v),
            None => w.kv_null("apps_optional_max_kb"),
        }
        w.end_obj();
        w.key_arr("installed_apps");
        for (name, has_manifest) in &discovered_apps {
            w.begin_obj();
            w.kv_str("name", name);
            w.kv_bool("has_manifest", *has_manifest);
            w.end_obj();
        }
        w.end_arr();
        w.kv_raw("state", &state_raw);
        w.end_obj();
        w.into_string()
    }

    fn inspect_sysupgrade(&self, payload: &[u8], content_type: &str) -> Result<String, String> {
        let raw_bytes: Vec<u8> = if content_type.to_ascii_lowercase().contains("multipart/form-data")
        {
            extract_multipart_first_file(payload, content_type)
                .ok_or_else(|| "Failed to extract firmware file from multipart/form-data".to_string())?
        } else if content_type.contains("application/json") || payload.starts_with(b"{") {
            let text = std::str::from_utf8(payload)
                .map_err(|_| "Invalid UTF-8 in sysupgrade JSON body".to_string())?;
            let path_str = extract_json_string(text, "path")
                .ok_or_else(|| "JSON body requires 'path' field pointing to .bin tarball".to_string())?;
            fs::read(&path_str).map_err(|e| format!("Failed to read '{}': {e}", path_str))?
        } else {
            payload.to_vec()
        };

        let board = fs::read_to_string(self.resolve("/proc/device-tree/compatible"))
            .ok()
            .map(|s| s.split('\0').next().unwrap_or("").trim().to_string())
            .filter(|s| !s.is_empty());

        inspect_sysupgrade_tar(&raw_bytes, board.as_deref())
    }
}

/// Inspects a POSIX ustar OpenWrt/ZWRT-OS sysupgrade `.bin` tarball in memory.
pub fn inspect_sysupgrade_tar(bytes: &[u8], local_board: Option<&str>) -> Result<String, String> {
    if bytes.len() < 512 {
        return Err("Sysupgrade image too small (<512 bytes)".to_string());
    }
    let digest = bytes_to_hex(&sha256(bytes), false);
    let mut off = 0usize;
    let mut control_board = String::new();
    let mut compat_version = String::new();
    let mut kernel_size: usize = 0;
    let mut kernel_fit_magic = false;
    let mut root_size: usize = 0;
    let mut root_squashfs_magic = false;
    let mut entries = Vec::new();

    while off + 512 <= bytes.len() {
        let hdr = &bytes[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&hdr[..name_end]).unwrap_or("").to_string();
        let size_str = std::str::from_utf8(&hdr[124..136])
            .unwrap_or("")
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
        let size = usize::from_str_radix(size_str, 8)
            .map_err(|_| format!("Invalid ustar octal size at offset {off}"))?;
        let data_start = off + 512;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| "Tar entry size overflow".to_string())?;
        if data_end > bytes.len() {
            return Err(format!("Truncated tar entry '{name}'"));
        }
        let data = &bytes[data_start..data_end];
        let base = name.rsplit('/').next().unwrap_or(&name);
        if !name.is_empty() {
            entries.push((name.clone(), size));
        }
        match base {
            "CONTROL" => {
                if let Ok(txt) = std::str::from_utf8(data) {
                    for line in txt.lines() {
                        if let Some((k, v)) = line.split_once('=') {
                            match k.trim() {
                                "BOARD" => control_board = v.trim().to_string(),
                                "compat_version" | "COMPAT_VERSION" => {
                                    compat_version = v.trim().to_string()
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            "kernel" => {
                kernel_size = size;
                kernel_fit_magic = data.len() >= 4 && data[0..4] == [0xd0, 0x0d, 0xfe, 0xed];
            }
            "root" => {
                root_size = size;
                root_squashfs_magic = data.len() >= 4 && &data[0..4] == b"hsqs";
            }
            _ => {}
        }
        let padded = (size + 511) & !511;
        off = data_start.saturating_add(padded);
    }

    let board_match = match (local_board, control_board.is_empty()) {
        (Some(lb), false) => {
            let norm_local = lb.replace(',', "_");
            let norm_ctrl = control_board.replace(',', "_");
            norm_local == norm_ctrl
        }
        (_, false) => true,
        _ => false,
    };
    let valid = !control_board.is_empty()
        && kernel_size > 0
        && kernel_fit_magic
        && root_size > 0
        && root_squashfs_magic;

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_bool("ok", valid);
    w.kv_u64("total_bytes", bytes.len() as u64);
    w.kv_str("sha256", &digest);
    w.kv_str("board", &control_board);
    w.kv_str("compat_version", &compat_version);
    w.kv_bool("board_match", board_match);
    w.kv_u64("kernel_bytes", kernel_size as u64);
    w.kv_bool("kernel_fit_magic", kernel_fit_magic);
    w.kv_u64("root_bytes", root_size as u64);
    w.kv_bool("root_squashfs_magic", root_squashfs_magic);
    w.key_arr("entries");
    for (n, sz) in &entries {
        w.begin_obj();
        w.kv_str("name", n);
        w.kv_u64("bytes", *sz as u64);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    Ok(w.into_string())
}

/// Standalone fallback `McpHandler` when `zte-agentd` runs without Wave 2 `zte-mcp` injection.
pub struct StandaloneMcpHandler {
    sysroot: Option<PathBuf>,
    bearer_tokens: Vec<String>,
    allow_loopback_noauth: bool,
}

impl StandaloneMcpHandler {
    pub fn new(sysroot: Option<PathBuf>) -> Self {
        let cfg_path = match &sysroot {
            Some(r) => r.join("etc/zwrt/config.toml"),
            None => sysfs::resolve_path("/etc/zwrt/config.toml"),
        };
        let auth_cfg = crate::auth::AuthConfig::load_from_toml(&cfg_path);
        Self {
            sysroot,
            bearer_tokens: auth_cfg.bearer_tokens,
            allow_loopback_noauth: auth_cfg.allow_loopback_bypass,
        }
    }

    fn authorize(&self, req: &McpHttpRequest<'_>) -> bool {
        if req.is_loopback && self.allow_loopback_noauth {
            return true;
        }
        let Some(tok) = req.bearer_token else {
            return false;
        };
        self.bearer_tokens
            .iter()
            .any(|expected| crate::auth::ct_eq(expected.as_bytes(), tok.as_bytes()))
    }
}

impl McpHandler for StandaloneMcpHandler {
    fn handle_mcp(&self, req: &McpHttpRequest<'_>) -> McpHttpResponse {
        if !self.authorize(req) {
            return McpHttpResponse {
                status: 401,
                content_type: "application/json",
                body: r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Unauthorized: valid Bearer token required"}}"#.to_string(),
                session_id: None,
            };
        }
        if req.method == "GET" {
            return McpHttpResponse {
                status: 200,
                content_type: "application/json",
                body: r#"{"server":"zwrt-mcp-standalone","version":"2.0.0","protocolVersions":["2025-03-26","2024-11-05"],"allow_writes":false}"#.to_string(),
                session_id: req.session_id.map(|s| s.to_string()),
            };
        }
        if req.method == "DELETE" {
            return McpHttpResponse {
                status: 204,
                content_type: "application/json",
                body: String::new(),
                session_id: None,
            };
        }
        if req.method != "POST" {
            return McpHttpResponse {
                status: 405,
                content_type: "application/json",
                body: r#"{"error":"Method Not Allowed"}"#.to_string(),
                session_id: None,
            };
        }

        let body = req.body.trim();
        let method = extract_json_string(body, "method").unwrap_or_default();
        let id_raw = extract_json_id_raw(body);

        if id_raw.is_none() && method.starts_with("notifications/") {
            return McpHttpResponse {
                status: 202,
                content_type: "application/json",
                body: String::new(),
                session_id: req.session_id.map(|s| s.to_string()),
            };
        }
        let id = id_raw.unwrap_or_else(|| "null".to_string());

        match method.as_str() {
            "initialize" => {
                let ver = if body.contains("2024-11-05") {
                    "2024-11-05"
                } else {
                    "2025-03-26"
                };
                let resp = format!(
                    r#"{{"jsonrpc":"2.0","id":{id},"result":{{"protocolVersion":"{ver}","capabilities":{{"tools":{{"listChanged":false}},"resources":{{"subscribe":false,"listChanged":false}}}},"serverInfo":{{"name":"zwrt-mcp","version":"2.0.0"}}}}}}"#
                );
                McpHttpResponse {
                    status: 200,
                    content_type: "application/json",
                    body: resp,
                    session_id: Some(format!("zwrt-standalone-{}", libc_ffi::monotonic_ns())),
                }
            }
            "ping" => McpHttpResponse {
                status: 200,
                content_type: "application/json",
                body: format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{}}}}"#),
                session_id: req.session_id.map(|s| s.to_string()),
            },
            "tools/list" => {
                let mut w = JsonWriter::with_capacity(2048);
                w.begin_obj();
                w.kv_str("jsonrpc", "2.0");
                w.kv_raw("id", &id);
                w.key_obj("result");
                w.key_arr("tools");
                for name in [
                    "get_pipeline_xray",
                    "get_npu_zcam_stats",
                    "get_wifi_woe_clients",
                    "get_optical_health",
                    "get_fttr_topology",
                    "get_flight_recorder_events",
                    "get_sqm_bufferbloat",
                    "get_memory_budget",
                    "get_mesh_nodes",
                    "apply_intent_policy",
                    "pin_gaming_client",
                    "switch_wan_policy",
                    "trigger_wifi_channel_opt",
                    "quarantine_client",
                    "confirm_transaction",
                    "rollback_transaction",
                ] {
                    w.begin_obj();
                    w.kv_str("name", name);
                    w.kv_str("description", "ZWRT-OS 2.0 MCP tool");
                    w.kv_raw("inputSchema", r#"{"type":"object","properties":{}}"#);
                    w.end_obj();
                }
                w.end_arr();
                w.end_obj();
                w.end_obj();
                McpHttpResponse {
                    status: 200,
                    content_type: "application/json",
                    body: w.into_string(),
                    session_id: req.session_id.map(|s| s.to_string()),
                }
            }
            "tools/call" => {
                let tool_name = extract_json_string(body, "name").unwrap_or_default();
                let mut sampler = TelemetrySampler::new(self.sysroot.clone());
                sampler.sample_now(0, r#"{"pending":false}"#);
                let (is_err, payload) = match tool_name.as_str() {
                    "get_pipeline_xray" | "get_npu_zcam_stats" | "get_wifi_woe_clients"
                    | "get_optical_health" | "get_fttr_topology" | "get_flight_recorder_events"
                    | "get_sqm_bufferbloat" | "get_mesh_nodes" => {
                        (false, sampler.cached_xray().to_string())
                    }
                    "get_memory_budget" => (false, sampler.sample_memory_json()),
                    "apply_intent_policy"
                    | "pin_gaming_client"
                    | "switch_wan_policy"
                    | "trigger_wifi_channel_opt"
                    | "quarantine_client"
                    | "confirm_transaction"
                    | "rollback_transaction" => (
                        true,
                        r#"{"ok":false,"error":"Write tools are disabled by policy in standalone mode"}"#
                            .to_string(),
                    ),
                    _ => {
                        return McpHttpResponse {
                            status: 200,
                            content_type: "application/json",
                            body: format!(
                                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32601,"message":"Unknown tool"}}}}"#
                            ),
                            session_id: req.session_id.map(|s| s.to_string()),
                        };
                    }
                };
                let mut w = JsonWriter::with_capacity(payload.len() + 128);
                w.begin_obj();
                w.kv_str("jsonrpc", "2.0");
                w.kv_raw("id", &id);
                w.key_obj("result");
                w.key_arr("content");
                w.begin_obj();
                w.kv_str("type", "text");
                w.kv_str("text", &payload);
                w.end_obj();
                w.end_arr();
                w.kv_bool("isError", is_err);
                w.end_obj();
                w.end_obj();
                McpHttpResponse {
                    status: 200,
                    content_type: "application/json",
                    body: w.into_string(),
                    session_id: req.session_id.map(|s| s.to_string()),
                }
            }
            _ => McpHttpResponse {
                status: 200,
                content_type: "application/json",
                body: format!(
                    r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32601,"message":"Method not found"}}}}"#
                ),
                session_id: req.session_id.map(|s| s.to_string()),
            },
        }
    }
}

// --- Zero-dep TOML & JSON field helpers ---

fn parse_flat_toml(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let full_key = if section.is_empty() {
                k.trim().to_string()
            } else {
                format!("{section}.{}", k.trim())
            };
            map.insert(full_key, v.trim().to_string());
        }
    }
    map
}

pub fn preflight_validate_toml(toml: &str) -> Vec<String> {
    let mut errs = Vec::new();
    let map = parse_flat_toml(toml);
    if let Some(w2g) = map
        .get("wifi.radio2g.width_mhz")
        .or_else(|| map.get("wifi.2g.width_mhz"))
    {
        if let Ok(mhz) = w2g.parse::<u32>() {
            if mhz > 40 {
                errs.push(format!(
                    "2.4 GHz channel width {mhz} MHz exceeds legal 40 MHz maximum"
                ));
            }
        }
    }
    if let Some(cidr) = map.get("lan.cidr") {
        let clean = cidr.trim_matches('"');
        let valid_cidr = clean
            .split_once('/')
            .and_then(|(ip, mask)| {
                let m = mask.parse::<u8>().ok()?;
                let parts: Vec<&str> = ip.split('.').collect();
                let ip_ok = parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok());
                Some(ip_ok && (8..=30).contains(&m))
            })
            .unwrap_or(false);
        if !valid_cidr {
            errs.push(format!("Invalid LAN CIDR '{clean}'"));
        }
    }
    if let Some(host) = map.get("system.hostname") {
        if host.trim_matches('"').is_empty() {
            errs.push("system.hostname must not be empty".to_string());
        }
    }
    errs
}

pub fn compute_toml_diff_json(old_toml: &str, new_toml: &str) -> String {
    let old_map = parse_flat_toml(old_toml);
    let new_map = parse_flat_toml(new_toml);

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    let mut changes = 0u64;

    w.key_arr("added");
    for (k, v) in &new_map {
        if !old_map.contains_key(k) {
            w.begin_obj();
            w.kv_str("key", k);
            w.kv_str("value", v);
            w.end_obj();
            changes += 1;
        }
    }
    w.end_arr();

    w.key_arr("removed");
    for (k, v) in &old_map {
        if !new_map.contains_key(k) {
            w.begin_obj();
            w.kv_str("key", k);
            w.kv_str("value", v);
            w.end_obj();
            changes += 1;
        }
    }
    w.end_arr();

    w.key_arr("changed");
    for (k, new_v) in &new_map {
        if let Some(old_v) = old_map.get(k) {
            if old_v != new_v {
                w.begin_obj();
                w.kv_str("key", k);
                w.kv_str("old", old_v);
                w.kv_str("new", new_v);
                w.end_obj();
                changes += 1;
            }
        }
    }
    w.end_arr();
    w.kv_u64("change_count", changes);
    w.end_obj();
    w.into_string()
}

fn merge_toml_sections(base: &str, patch: &str) -> String {
    let mut map = parse_flat_toml(base);
    for (k, v) in parse_flat_toml(patch) {
        map.insert(k, v);
    }
    let mut by_sec: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (full, v) in map {
        if let Some((sec, k)) = full.rsplit_once('.') {
            by_sec
                .entry(sec.to_string())
                .or_default()
                .push((k.to_string(), v));
        } else {
            by_sec.entry(String::new()).or_default().push((full, v));
        }
    }
    let mut out = String::new();
    for (sec, kvs) in by_sec {
        if !sec.is_empty() {
            out.push('[');
            out.push_str(&sec);
            out.push_str("]\n");
        }
        for (k, v) in kvs {
            out.push_str(&k);
            out.push_str(" = ");
            out.push_str(&v);
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

/// Redacts sensitive fields (SN, LOID, RegID, PSK, passwords, bearer tokens) and public IPv4s.
pub fn redact_sensitive_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for line in input.split_inclusive('\n') {
        let lower = line.to_ascii_lowercase();
        let is_secret_line = [
            "password",
            "psk",
            "secret",
            "bearer_token",
            "loid",
            "regid",
            "r0kh",
            "r1kh",
            "active_sn",
            "fac_sn",
        ]
        .iter()
        .any(|pat| lower.contains(pat));
        if is_secret_line {
            if let Some(eq) = line.find('=') {
                out.push_str(&line[..=eq]);
                out.push_str(" \"<REDACTED>\"\n");
                continue;
            }
        }
        out.push_str(&redact_public_ipv4s(line));
    }
    out
}

fn redact_public_ipv4s(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let tok = &s[start..i];
            if is_public_ipv4(tok) {
                out.push_str("<PUBLIC_IP>");
            } else {
                out.push_str(tok);
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_public_ipv4(tok: &str) -> bool {
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let mut octs = [0u8; 4];
    for (idx, p) in parts.iter().enumerate() {
        let Ok(v) = p.parse::<u8>() else {
            return false;
        };
        octs[idx] = v;
    }
    let private_or_local = octs[0] == 10
        || octs[0] == 127
        || octs[0] == 0
        || (octs[0] == 172 && (16..=31).contains(&octs[1]))
        || (octs[0] == 192 && octs[1] == 168)
        || (octs[0] == 169 && octs[1] == 254)
        || (octs[0] == 100 && (64..=127).contains(&octs[1]));
    !private_or_local
}

fn extract_toml_from_body(body: &str) -> Result<String, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("Empty configuration body".to_string());
    }
    if trimmed.starts_with('{') {
        extract_json_string(trimmed, "toml")
            .or_else(|| extract_json_string(trimmed, "config_toml"))
            .ok_or_else(|| "JSON body must contain string field 'toml' or 'config_toml'".to_string())
    } else {
        Ok(body.to_string())
    }
}

fn extract_multipart_first_file(payload: &[u8], content_type: &str) -> Option<Vec<u8>> {
    let boundary = content_type
        .split(';')
        .find_map(|part| {
            let t = part.trim();
            t.strip_prefix("boundary=")
                .or_else(|| t.strip_prefix("BOUNDARY="))
                .map(|b| b.trim_matches('"'))
        })?;
    let marker = format!("--{boundary}");
    let mb = marker.as_bytes();
    let end_marker = format!("\r\n--{boundary}");
    let emb = end_marker.as_bytes();

    let mut pos = 0usize;
    let mut first_part: Option<Vec<u8>> = None;
    while let Some(rel) = payload[pos..].windows(mb.len()).position(|w| w == mb) {
        let after_marker = pos + rel + mb.len();
        if payload[after_marker..].starts_with(b"--") {
            break;
        }
        let part_start = if payload[after_marker..].starts_with(b"\r\n") {
            after_marker + 2
        } else {
            after_marker
        };
        let Some(hdr_rel) = payload[part_start..].windows(4).position(|w| w == b"\r\n\r\n") else {
            break;
        };
        let hdr_str = std::str::from_utf8(&payload[part_start..part_start + hdr_rel]).unwrap_or("");
        let body_start = part_start + hdr_rel + 4;
        let body_len = payload[body_start..]
            .windows(emb.len())
            .position(|w| w == emb)
            .unwrap_or(payload.len().saturating_sub(body_start));
        let body_slice = &payload[body_start..body_start + body_len];
        let lower_hdr = hdr_str.to_ascii_lowercase();
        if lower_hdr.contains("filename=") || lower_hdr.contains("name=\"firmware\"") {
            return Some(body_slice.to_vec());
        }
        if first_part.is_none() {
            first_part = Some(body_slice.to_vec());
        }
        pos = body_start + body_len;
    }
    first_part
}

/// Lightweight RFC 8259 JSON string extractor for a named key (supports escaped newlines/quotes).
pub fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let mut pos = search_from + rel + needle.len();
        let bytes = json.as_bytes();
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b':') {
            search_from = pos;
            continue;
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'"') {
            return None;
        }
        pos += 1;
        let mut out = String::new();
        while pos < bytes.len() {
            let b = bytes[pos];
            pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' if pos < bytes.len() => {
                    let esc = bytes[pos];
                    pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => out.push(esc as char),
                    }
                }
                c if c < 0x80 => out.push(c as char),
                _ => {
                    let start = pos - 1;
                    let ch = json[start..].chars().next()?;
                    out.push(ch);
                    pos = start + ch.len_utf8();
                }
            }
        }
        return None;
    }
    None
}

pub fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let rel = json.find(&needle)?;
    let mut pos = rel + needle.len();
    let bytes = json.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b':') {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let start = pos;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        pos += 1;
    }
    json[start..pos].parse::<u64>().ok()
}

fn extract_json_id_raw(json: &str) -> Option<String> {
    let needle = "\"id\"";
    let rel = json.find(needle)?;
    let mut pos = rel + needle.len();
    let bytes = json.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b':') {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if bytes.get(pos) == Some(&b'"') {
        let start = pos;
        pos += 1;
        while pos < bytes.len() {
            if bytes[pos] == b'\\' {
                pos += 2;
                continue;
            }
            if bytes[pos] == b'"' {
                return Some(json[start..=pos].to_string());
            }
            pos += 1;
        }
        None
    } else {
        let start = pos;
        while pos < bytes.len()
            && !matches!(bytes[pos], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n')
        {
            pos += 1;
        }
        let s = &json[start..pos];
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    }
}

/// Expose path helper for tests.
pub fn resolve_default_path(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(r) => r.join(abs.trim_start_matches('/')),
        None => sysfs::resolve_path(abs),
    }
}
