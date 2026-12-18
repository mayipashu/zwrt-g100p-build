// SPDX-License-Identifier: GPL-2.0-only
//! Atomic RAM-only (`/var/run/zte-ota/`) state & check cache persistence,
//! worker/curl PID tracking, and staged file cleanup (zero SPI-NAND wear).

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::raw::c_int;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{kill, pid_t};

use crate::board::{resolve_sysroot, RAM_GUARD_HEADROOM_BYTES};
use crate::json::{parse_json, JsonValue};

pub const RUNTIME_DIR: &str = "/var/run/zte-ota";
pub const CHECK_CACHE_PATH: &str = "/var/run/zte-ota/check.json";
pub const STATE_FILE_PATH: &str = "/var/run/zte-ota/state.json";
pub const STAGING_DIR: &str = "/tmp/zte-ota";
pub const FIRMWARE_PART_PATH: &str = "/tmp/zte-ota/firmware.bin.part";
pub const FIRMWARE_READY_PATH: &str = "/tmp/zte-ota/firmware.bin";

const EPERM: c_int = 1;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically write `content` to `path` via sibling temp file + rename.
pub fn atomic_write(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("zte-ota");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = match path.parent() {
        Some(p) => p.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> io::Result<()> {
        let mut f = File::options().write(true).create_new(true).open(&tmp_path)?;
        f.write_all(content)?;
        f.flush()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Check if a PID is currently alive via `/proc/<pid>` (supports test `sysroot`).
pub fn is_pid_alive(sysroot: Option<&Path>, pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let proc_dir = resolve_sysroot(sysroot, &format!("/proc/{pid}"));
    if proc_dir.exists() {
        let stat_path = proc_dir.join("stat");
        if let Ok(stat) = fs::read_to_string(&stat_path) {
            if let Some(after_comm) = stat.rsplit_once(')') {
                if let Some(state_ch) = after_comm.1.trim_start().chars().next() {
                    if state_ch == 'Z' || state_ch == 'X' {
                        return false;
                    }
                }
            }
        }
        return true;
    }
    // In explicit sysroot test mode, rely solely on synthetic /proc/<pid> fixtures.
    if sysroot.is_some() {
        return false;
    }
    // Live fallback when /proc is unavailable.
    let rc = unsafe { kill(pid as pid_t, 0) };
    if rc == 0 {
        return true;
    }
    let err = io::Error::last_os_error();
    err.raw_os_error() == Some(EPERM)
}

/// Delete `/tmp/zte-ota/firmware.bin*` staging artifacts.
pub fn cleanup_staged_files(sysroot: Option<&Path>) -> io::Result<()> {
    let dir = resolve_sysroot(sysroot, STAGING_DIR);
    if !dir.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(&dir)?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(s) = name.to_str() {
            if s.starts_with("firmware.bin") {
                fs::remove_file(entry.path())?;
            }
        }
    }
    Ok(())
}

/// OTA state machine phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Downloading,
    Verifying,
    Ready,
    Flashing,
    Confirmed,
    Error,
}

impl Default for Phase {
    fn default() -> Self {
        Phase::Idle
    }
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Downloading => "downloading",
            Phase::Verifying => "verifying",
            Phase::Ready => "ready",
            Phase::Confirmed => "confirmed",
            Phase::Flashing => "flashing",
            Phase::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "downloading" => Phase::Downloading,
            "verifying" => Phase::Verifying,
            "ready" => Phase::Ready,
            "confirmed" => Phase::Confirmed,
            "flashing" => Phase::Flashing,
            "error" => Phase::Error,
            _ => Phase::Idle,
        }
    }
}

/// Cached manifest check result stored in `/var/run/zte-ota/check.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckCache {
    pub checked_at: u64,
    pub channel: String,
    pub source: String,
    pub manifest_url: String,
    pub manifest_generated_at: String,
    pub board: String,
    pub compat_version: Option<String>,
    pub current_version: String,
    pub update_available: bool,
    pub latest_version: Option<String>,
    pub published_at: Option<String>,
    pub notes: Option<String>,
    pub min_version: Option<String>,
    pub filename: Option<String>,
    pub size: u64,
    pub sha256: Option<String>,
    pub artifact_compat_version: Option<String>,
    pub download_url: Option<String>,
    pub board_supported: bool,
    pub compat_matched: bool,
    pub min_version_ok: bool,
    pub enough_ram: bool,
    pub ram_required_bytes: u64,
    pub ram_available_bytes: u64,
    pub ram_message: String,
    pub error: Option<String>,
}

impl CheckCache {
    pub fn write_json(&self, jw: &mut JsonWriter) {
        jw.begin_obj();
        jw.kv_u64("checked_at", self.checked_at);
        jw.kv_str("channel", &self.channel);
        jw.kv_str("source", &self.source);
        jw.kv_str("manifest_url", &self.manifest_url);
        jw.kv_str("manifest_generated_at", &self.manifest_generated_at);
        jw.kv_str("board", &self.board);
        jw.kv_opt_str("compat_version", self.compat_version.as_deref());
        jw.kv_str("current_version", &self.current_version);
        jw.kv_bool("update_available", self.update_available);
        jw.kv_opt_str("latest_version", self.latest_version.as_deref());
        jw.kv_opt_str("published_at", self.published_at.as_deref());
        jw.kv_opt_str("notes", self.notes.as_deref());
        jw.kv_opt_str("min_version", self.min_version.as_deref());
        jw.kv_opt_str("filename", self.filename.as_deref());
        jw.kv_u64("size", self.size);
        jw.kv_opt_str("sha256", self.sha256.as_deref());
        jw.kv_opt_str(
            "artifact_compat_version",
            self.artifact_compat_version.as_deref(),
        );
        jw.kv_opt_str("download_url", self.download_url.as_deref());
        jw.kv_bool("board_supported", self.board_supported);
        jw.kv_bool("compat_matched", self.compat_matched);
        jw.kv_bool("min_version_ok", self.min_version_ok);

        jw.key_obj("ram_guard");
        jw.kv_bool("enough_ram", self.enough_ram);
        jw.kv_u64("mem_available_bytes", self.ram_available_bytes);
        jw.kv_u64("required_bytes", self.ram_required_bytes);
        jw.kv_u64("headroom_bytes", RAM_GUARD_HEADROOM_BYTES);
        jw.kv_u64("image_size_bytes", self.size);
        jw.kv_str("message", &self.ram_message);
        jw.end_obj();

        jw.kv_opt_str("error", self.error.as_deref());
        jw.end_obj();
    }

    pub fn to_json(&self) -> String {
        let mut jw = JsonWriter::with_capacity(1024);
        self.write_json(&mut jw);
        jw.into_string()
    }

    pub fn from_json(text: &str) -> Result<Self, String> {
        let root = parse_json(text)?;
        let obj = root
            .as_object()
            .ok_or_else(|| "check.json root must be an object".to_string())?;
        let ram = obj.get("ram_guard").and_then(JsonValue::as_object);

        Ok(Self {
            checked_at: obj.get("checked_at").and_then(JsonValue::as_u64).unwrap_or(0),
            channel: opt_str(obj.get("channel")).unwrap_or_default(),
            source: opt_str(obj.get("source")).unwrap_or_default(),
            manifest_url: opt_str(obj.get("manifest_url")).unwrap_or_default(),
            manifest_generated_at: opt_str(obj.get("manifest_generated_at")).unwrap_or_default(),
            board: opt_str(obj.get("board")).unwrap_or_default(),
            compat_version: opt_str(obj.get("compat_version")),
            current_version: opt_str(obj.get("current_version")).unwrap_or_default(),
            update_available: obj
                .get("update_available")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            latest_version: opt_str(obj.get("latest_version")),
            published_at: opt_str(obj.get("published_at")),
            notes: opt_str(obj.get("notes")),
            min_version: opt_str(obj.get("min_version")),
            filename: opt_str(obj.get("filename")),
            size: obj.get("size").and_then(JsonValue::as_u64).unwrap_or(0),
            sha256: opt_str(obj.get("sha256")),
            artifact_compat_version: opt_str(obj.get("artifact_compat_version")),
            download_url: opt_str(obj.get("download_url")),
            board_supported: obj
                .get("board_supported")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            compat_matched: obj
                .get("compat_matched")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            min_version_ok: obj
                .get("min_version_ok")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            enough_ram: ram
                .and_then(|r| r.get("enough_ram"))
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            ram_required_bytes: ram
                .and_then(|r| r.get("required_bytes"))
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            ram_available_bytes: ram
                .and_then(|r| r.get("mem_available_bytes"))
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            ram_message: ram
                .and_then(|r| opt_str(r.get("message")))
                .unwrap_or_default(),
            error: opt_str(obj.get("error")),
        })
    }

    pub fn load(sysroot: Option<&Path>) -> Option<Self> {
        let path = resolve_sysroot(sysroot, CHECK_CACHE_PATH);
        let text = fs::read_to_string(&path).ok()?;
        Self::from_json(&text).ok()
    }

    pub fn save(&self, sysroot: Option<&Path>) -> io::Result<()> {
        let path = resolve_sysroot(sysroot, CHECK_CACHE_PATH);
        atomic_write(&path, self.to_json().as_bytes())
    }
}

/// Live OTA operation state stored in `/var/run/zte-ota/state.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtaState {
    pub phase: Phase,
    pub transaction_id: Option<String>,
    pub updated_at: u64,
    pub version: Option<String>,
    pub filename: Option<String>,
    pub expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub percent: u8,
    pub speed_bps: u64,
    pub eta_sec: Option<u64>,
    pub active_source: Option<String>,
    pub active_url: Option<String>,
    pub keep_config: bool,
    pub ready_to_flash: bool,
    pub sysupgrade_tested: bool,
    pub worker_pid: Option<u32>,
    pub curl_pid: Option<u32>,
    pub error: Option<String>,
    pub message: Option<String>,
}

impl Default for OtaState {
    fn default() -> Self {
        Self::idle(0, None)
    }
}

impl OtaState {
    pub fn idle(now: u64, message: Option<String>) -> Self {
        Self {
            phase: Phase::Idle,
            transaction_id: None,
            updated_at: now,
            version: None,
            filename: None,
            expected_sha256: None,
            actual_sha256: None,
            bytes_done: 0,
            bytes_total: 0,
            percent: 0,
            speed_bps: 0,
            eta_sec: None,
            active_source: None,
            active_url: None,
            keep_config: true,
            ready_to_flash: false,
            sysupgrade_tested: false,
            worker_pid: None,
            curl_pid: None,
            error: None,
            message,
        }
    }

    pub fn write_json(&self, jw: &mut JsonWriter) {
        jw.begin_obj();
        jw.kv_str("phase", self.phase.as_str());
        jw.kv_opt_str("transaction_id", self.transaction_id.as_deref());
        jw.kv_u64("updated_at", self.updated_at);
        jw.kv_opt_str("version", self.version.as_deref());
        jw.kv_opt_str("filename", self.filename.as_deref());
        jw.kv_opt_str("expected_sha256", self.expected_sha256.as_deref());
        jw.kv_opt_str("actual_sha256", self.actual_sha256.as_deref());
        jw.kv_u64("bytes_done", self.bytes_done);
        jw.kv_u64("bytes_total", self.bytes_total);
        jw.kv_u64("percent", self.percent as u64);
        jw.kv_u64("speed_bps", self.speed_bps);
        match self.eta_sec {
            Some(sec) => jw.kv_u64("eta_sec", sec),
            None => jw.kv_null("eta_sec"),
        }
        jw.kv_opt_str("active_source", self.active_source.as_deref());
        jw.kv_opt_str("active_url", self.active_url.as_deref());
        jw.kv_bool("keep_config", self.keep_config);
        jw.kv_bool("ready_to_flash", self.ready_to_flash);
        jw.kv_bool("sysupgrade_tested", self.sysupgrade_tested);
        match self.worker_pid {
            Some(pid) => jw.kv_u64("worker_pid", pid as u64),
            None => jw.kv_null("worker_pid"),
        }
        match self.curl_pid {
            Some(pid) => jw.kv_u64("curl_pid", pid as u64),
            None => jw.kv_null("curl_pid"),
        }
        jw.kv_opt_str("error", self.error.as_deref());
        jw.kv_opt_str("message", self.message.as_deref());
        jw.end_obj();
    }

    pub fn to_json(&self) -> String {
        let mut jw = JsonWriter::with_capacity(1024);
        self.write_json(&mut jw);
        jw.into_string()
    }

    pub fn from_json(text: &str) -> Result<Self, String> {
        let root = parse_json(text)?;
        let obj = root
            .as_object()
            .ok_or_else(|| "state.json root must be an object".to_string())?;
        Ok(Self {
            transaction_id: opt_str(obj.get("transaction_id")),
            phase: opt_str(obj.get("phase"))
                .map(|s| Phase::parse(&s))
                .unwrap_or(Phase::Idle),
            updated_at: obj.get("updated_at").and_then(JsonValue::as_u64).unwrap_or(0),
            version: opt_str(obj.get("version")),
            filename: opt_str(obj.get("filename")),
            expected_sha256: opt_str(obj.get("expected_sha256")),
            actual_sha256: opt_str(obj.get("actual_sha256")),
            bytes_done: obj.get("bytes_done").and_then(JsonValue::as_u64).unwrap_or(0),
            bytes_total: obj.get("bytes_total").and_then(JsonValue::as_u64).unwrap_or(0),
            percent: obj
                .get("percent")
                .and_then(JsonValue::as_u64)
                .map(|v| v.min(100) as u8)
                .unwrap_or(0),
            speed_bps: obj.get("speed_bps").and_then(JsonValue::as_u64).unwrap_or(0),
            eta_sec: obj.get("eta_sec").and_then(JsonValue::as_u64),
            active_source: opt_str(obj.get("active_source")),
            active_url: opt_str(obj.get("active_url")),
            keep_config: obj
                .get("keep_config")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true),
            ready_to_flash: obj
                .get("ready_to_flash")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            sysupgrade_tested: obj
                .get("sysupgrade_tested")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            worker_pid: obj
                .get("worker_pid")
                .and_then(JsonValue::as_u64)
                .map(|v| v as u32),
            curl_pid: obj
                .get("curl_pid")
                .and_then(JsonValue::as_u64)
                .map(|v| v as u32),
            error: opt_str(obj.get("error")),
            message: opt_str(obj.get("message")),
        })
    }

    /// Load `state.json`, returning `Idle` if missing or unreadable.
    pub fn load(sysroot: Option<&Path>) -> Self {
        let path = resolve_sysroot(sysroot, STATE_FILE_PATH);
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        Self::from_json(&text).unwrap_or_default()
    }

    /// Atomically persist `state.json`.
    pub fn save(&self, sysroot: Option<&Path>) -> io::Result<()> {
        let path = resolve_sysroot(sysroot, STATE_FILE_PATH);
        atomic_write(&path, self.to_json().as_bytes())
    }

    /// Reconcile stale worker PIDs or missing staged firmware file without blocking.
    /// Returns true if the state was adjusted.
    pub fn reconcile_liveness(&mut self, sysroot: Option<&Path>, now: u64) -> bool {
        let mut changed = false;
        if matches!(self.phase, Phase::Downloading | Phase::Verifying) {
            if let Some(pid) = self.worker_pid {
                if !is_pid_alive(sysroot, pid) {
                    self.phase = Phase::Error;
                    self.updated_at = now;
                    self.worker_pid = None;
                    self.curl_pid = None;
                    self.ready_to_flash = false;
                    self.speed_bps = 0;
                    self.eta_sec = None;
                    self.error = Some(
                        "上一次下载意外停止，请重试。"
                            .to_string(),
                    );
                    changed = true;
                }
            }
        }
        if self.phase == Phase::Ready {
            let ready_path = resolve_sysroot(sysroot, FIRMWARE_READY_PATH);
            if !ready_path.is_file() {
                *self = Self::idle(now, None);
                changed = true;
            }
        }
        changed
    }
}

/// Called only under the writer lock. Remove `/tmp/zte-ota/firmware.bin*`, and reset `state.json` to `idle`.
pub fn cancel(
    sysroot: Option<&Path>,
    now: u64,
) -> Result<OtaState, String> {
    let cur = OtaState::load(sysroot);
    if cur.phase == Phase::Flashing {
        return Err("Cannot cancel while firmware flashing is already underway.".to_string());
    }
    cleanup_staged_files(sysroot)
        .map_err(|e| format!("failed to remove staged firmware files: {e}"))?;
    let idle = OtaState::idle(now, Some("已取消升级。".to_string()));
    idle.save(sysroot)
        .map_err(|e| format!("failed to persist idle state: {e}"))?;
    Ok(idle)
}

fn opt_str(v: Option<&JsonValue>) -> Option<String> {
    v.and_then(JsonValue::as_str).map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zte-ota-state-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_check_and_state_roundtrip() {
        let root = temp_root("roundtrip");

        let check = CheckCache {
            checked_at: 1_734_200_000,
            channel: "stable".to_string(),
            source: "direct".to_string(),
            manifest_url: "https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json".to_string(),
            manifest_generated_at: "2026-12-15T12:00:00Z".to_string(),
            board: "zte,g100s-17n3".to_string(),
            compat_version: Some("2.0".to_string()),
            current_version: "2.0.0".to_string(),
            update_available: true,
            latest_version: Some("2.0.1".to_string()),
            published_at: Some("2026-12-15T12:00:00Z".to_string()),
            notes: Some("Bug fixes".to_string()),
            min_version: Some("1.0.0".to_string()),
            filename: Some("fw.bin".to_string()),
            size: 34_970_271,
            sha256: Some("a".repeat(64)),
            artifact_compat_version: Some("2.0".to_string()),
            download_url: Some("https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/fw.bin".to_string()),
            board_supported: true,
            compat_matched: true,
            min_version_ok: true,
            enough_ram: true,
            ram_required_bytes: 85_000_000,
            ram_available_bytes: 250_000_000,
            ram_message: "OK".to_string(),
            error: None,
        };
        check.save(Some(&root)).unwrap();
        assert_eq!(CheckCache::load(Some(&root)), Some(check));

        let mut st = OtaState::idle(100, None);
        st.phase = Phase::Downloading;
        st.bytes_done = 512;
        st.bytes_total = 1024;
        st.percent = 50;
        st.speed_bps = 1024;
        st.eta_sec = Some(1);
        st.worker_pid = Some(4321);
        st.curl_pid = Some(4322);
        st.save(Some(&root)).unwrap();
        assert_eq!(OtaState::load(Some(&root)), st);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pid_liveness_and_cancel_cleanup() {
        let root = temp_root("cancel");
        fs::create_dir_all(root.join("proc/4321")).unwrap();
        fs::write(root.join("proc/4321/stat"), "4321 (zte-ota) S 1 1 1").unwrap();
        fs::create_dir_all(root.join("proc/4322")).unwrap();
        fs::write(root.join("proc/4322/stat"), "4322 (curl) Z 4321 1 1").unwrap();

        assert!(is_pid_alive(Some(&root), 4321));
        assert!(!is_pid_alive(Some(&root), 4322)); // zombie treated as dead
        assert!(!is_pid_alive(Some(&root), 9999));

        let staged_dir = root.join("tmp/zte-ota");
        fs::create_dir_all(&staged_dir).unwrap();
        fs::write(staged_dir.join("firmware.bin.part"), b"partial").unwrap();
        fs::write(staged_dir.join("firmware.bin"), b"old").unwrap();

        let mut st = OtaState::idle(200, None);
        st.phase = Phase::Downloading;
        st.worker_pid = Some(4321);
        st.curl_pid = Some(5555);
        st.save(Some(&root)).unwrap();

        let after = cancel(Some(&root), 205).unwrap();
        assert_eq!(after.phase, Phase::Idle);
        assert!(!after.ready_to_flash);
        assert!(!staged_dir.join("firmware.bin.part").exists());
        assert!(!staged_dir.join("firmware.bin").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reconciles_dead_worker_and_missing_ready_firmware() {
        let root = temp_root("reconcile");

        // Dead worker PID transitions Downloading -> Error
        let mut st = OtaState::idle(100, None);
        st.phase = Phase::Downloading;
        st.worker_pid = Some(99_999);
        assert!(st.reconcile_liveness(Some(&root), 150));
        assert_eq!(st.phase, Phase::Error);
        assert!(st.worker_pid.is_none());
        assert!(st.error.is_some());

        // Ready state without /tmp/zte-ota/firmware.bin resets to Idle
        let mut ready = OtaState::idle(200, None);
        ready.phase = Phase::Ready;
        ready.ready_to_flash = true;
        assert!(ready.reconcile_liveness(Some(&root), 250));
        assert_eq!(ready.phase, Phase::Idle);
        assert!(!ready.ready_to_flash);

        let _ = fs::remove_dir_all(&root);
    }
}
