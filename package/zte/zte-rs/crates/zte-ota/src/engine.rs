// SPDX-License-Identifier: GPL-2.0-only
//! 5-layer anti-brick OTA upgrade state machine (`idle|downloading|verifying|ready|flashing|error`)
//! with mockable `OtaOps` trait and zero-idle-RAM execution model.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use zte_sys::json::JsonWriter;

use crate::board::{
    detect_device, evaluate_ram_guard, resolve_sysroot, DeviceInfo, RAM_GUARD_HEADROOM_BYTES,
};
use crate::config::{validate_channel, validate_mirror_mode, validate_url, OtaConfig};
use crate::json::{JsonValue, OtaManifest};
use crate::semver::SemVer;
use crate::sha256::{is_valid_sha256_hex, sha256_file, sha256_hex_eq};
use crate::state::{
    cancel as cancel_state, cleanup_staged_files, is_pid_alive, CheckCache,
    OtaState, Phase, FIRMWARE_PART_PATH, FIRMWARE_READY_PATH,
};

use crate::{transaction, transport};

/// Live download progress context passed into `OtaOps::download_file`.
pub struct DownloadProgressContext<'a> {
    pub sysroot: Option<&'a Path>,
    pub state: &'a mut OtaState,
    pub expected_bytes: u64,
}

/// Platform/IO operations abstraction so every OTA transition is deterministically testable.
pub trait OtaOps {
    fn now_sec(&self) -> u64;

    fn allow_http(&self) -> bool {
        false
    }

    fn fetch_text(&self, url: &str) -> Result<String, String>;

    fn download_file(
        &self,
        url: &str,
        dest_path: &Path,
        ctx: &mut DownloadProgressContext<'_>,
    ) -> Result<(), String>;

    fn run_sysupgrade_test(&self, image_path: &Path, keep_config: bool) -> Result<(), String>;

    fn spawn_sysupgrade_flash(&self, image_path: &Path, keep_config: bool) -> Result<(), String>;

    fn spawn_background_worker(&self, worker_args: &[String]) -> Result<u32, String>;

    fn authenticate(&self, body: &Path, signature: &Path) -> Result<(), String>;
}

/// Production Linux/OpenWrt implementation invoking `curl` and `/sbin/sysupgrade` directly via `execve`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxOtaOps;

impl OtaOps for LinuxOtaOps {
    fn now_sec(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn fetch_text(&self, url: &str) -> Result<String, String> {
        transport::fetch_text(url)
    }

    fn authenticate(&self, body: &Path, signature: &Path) -> Result<(), String> {
        transaction::usign(body, signature)
    }

    fn download_file(&self, url: &str, dest: &Path, ctx: &mut DownloadProgressContext<'_>) -> Result<(), String> {
        transport::download(url, dest, ctx)
    }

    fn run_sysupgrade_test(&self, image_path: &Path, keep_config: bool) -> Result<(), String> {
        transaction::regular_image(image_path)?;
        let mut cmd = Command::new("/sbin/sysupgrade");
        cmd.arg("-T");
        if !keep_config {
            cmd.arg("-n");
        }
        cmd.arg(image_path).stdin(Stdio::null());

        let out = cmd
            .output()
            .map_err(|e| format!("failed to run sysupgrade image validation: {e}"))?;

        if out.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("sysupgrade -T exited with status {}", out.status)
        };
        Err(detail)
    }

    fn spawn_sysupgrade_flash(&self, _image_path: &Path, _keep_config: bool) -> Result<(), String> {
        let id = OtaState::load(None).transaction_id.ok_or("缺少升级凭据")?;
        self.spawn_background_worker(&["_apply-worker".into(), id]).map(|_| ())
    }

    fn spawn_background_worker(&self, worker_args: &[String]) -> Result<u32, String> {
        let exe = if Path::new("/usr/sbin/zte-ota").exists() {
            PathBuf::from("/usr/sbin/zte-ota")
        } else {
            std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/sbin/zte-ota"))
        };
        let base = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let mut cmd = Command::new(&exe);
        if base == "zte-core" || base == "zwrt-core" {
            cmd.arg("zte-ota");
        }
        cmd.args(worker_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn background OTA worker: {e}"))?;
        Ok(child.id())
    }

}

/// Request options for `check`.
#[derive(Debug, Clone, Default)]
pub struct CheckRequest {
    pub force: bool,
    pub background: bool,
    pub channel: Option<String>,
}

/// Request options for `download`.
#[derive(Debug, Clone)]
pub struct DownloadRequest {
    pub background: bool,
    pub source: Option<String>,
    pub keep_config: bool,
    pub is_worker: bool,
}

impl Default for DownloadRequest {
    fn default() -> Self {
        Self {
            background: false,
            source: None,
            keep_config: true,
            is_worker: false,
        }
    }
}

/// Request options for `verify`.
#[derive(Debug, Clone)]
pub struct VerifyRequest {
    pub keep_config: bool,
}

impl Default for VerifyRequest {
    fn default() -> Self {
        Self { keep_config: true }
    }
}

/// Request options for `apply`.
#[derive(Debug, Clone)]
pub struct ApplyRequest {
    pub keep_config: bool,
}

impl Default for ApplyRequest {
    fn default() -> Self {
        Self { keep_config: true }
    }
}

/// Format a standardized structured JSON error response.
pub fn json_error(msg: &str) -> String {
    let mut jw = JsonWriter::with_capacity(msg.len() + 32);
    jw.begin_obj();
    jw.kv_bool("ok", false);
    jw.kv_str("error", msg);
    jw.end_obj();
    jw.into_string()
}

fn write_device_json(jw: &mut JsonWriter, dev: &DeviceInfo) {
    jw.begin_obj();
    jw.kv_str("board", &dev.board);
    jw.kv_str("board_label", &dev.board_label);
    jw.kv_opt_str("compat_version", dev.compat_version.as_deref());
    jw.kv_str("layout", &dev.layout_description);
    jw.kv_str("current_version", &dev.current_version);
    jw.kv_u64("mem_total_bytes", dev.mem_total_bytes);
    jw.kv_u64("mem_available_bytes", dev.mem_available_bytes);
    jw.end_obj();
}

/// Read-only status, without network I/O or a resident daemon.
pub fn status(sysroot: Option<&Path>, ops: &dyn OtaOps) -> Result<String, String> {
    let now = ops.now_sec();
    let device = detect_device(sysroot);
    let config = OtaConfig::load(sysroot);
    let check = CheckCache::load(sysroot);
    let mut state = OtaState::load(sysroot);

    // Status is a reader; never let a stale poll overwrite a live writer.
    state.reconcile_liveness(sysroot, now);

    let latest_version = check.as_ref().and_then(|c| c.latest_version.as_deref());
    let update_available = check.as_ref().map(|c| c.update_available).unwrap_or(false);

    let mut jw = JsonWriter::with_capacity(2048);
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.key("device");
    write_device_json(&mut jw, &device);
    jw.key("config");
    config.write_json(&mut jw);
    jw.key("check");
    match &check {
        Some(c) => c.write_json(&mut jw),
        None => jw.val_null(),
    }
    jw.key("state");
    state.write_json(&mut jw);

    // Top-level convenience fields for fast UI polling.
    jw.kv_str("phase", state.phase.as_str());
    jw.kv_str("current_version", &device.current_version);
    jw.kv_opt_str("latest_version", latest_version);
    jw.kv_bool("update_available", update_available);
    jw.kv_bool("ready_to_flash", state.ready_to_flash);
    jw.end_obj();

    Ok(jw.into_string())
}

fn is_cache_fresh(
    cache: &CheckCache,
    device: &DeviceInfo,
    channel: &str,
    interval_hours: u32,
    now: u64,
) -> bool {
    if cache.error.is_some() || cache.checked_at == 0 {
        return false;
    }
    if cache.channel != channel
        || cache.board != device.board
        || cache.compat_version != device.compat_version
        || cache.current_version != device.current_version
    {
        return false;
    }
    let ttl_sec = (interval_hours as u64).saturating_mul(3600);
    now >= cache.checked_at && now - cache.checked_at < ttl_sec
}

fn format_check_response(device: &DeviceInfo, cache: &CheckCache, cached: bool) -> String {
    let mut jw = JsonWriter::with_capacity(1536);
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.kv_bool("cached", cached);
    jw.kv_bool("update_available", cache.update_available);
    jw.kv_str("current_version", &device.current_version);
    jw.kv_opt_str("latest_version", cache.latest_version.as_deref());
    jw.key("device");
    write_device_json(&mut jw, device);
    jw.key("check");
    cache.write_json(&mut jw);
    jw.end_obj();
    jw.into_string()
}

/// Passive update check against `ota/latest.json` (NEVER downloads or flashes).
pub fn check(sysroot: Option<&Path>, ops: &dyn OtaOps, req: CheckRequest) -> Result<String, String> {
    let _guard = transaction::writable(sysroot)?;
    let config = OtaConfig::load(sysroot);
    let eff_channel = match req.channel.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(ch) => {
            validate_channel(ch)?;
            ch.to_string()
        }
        None => config.channel.clone(),
    };
    let device = detect_device(sysroot);
    let now = ops.now_sec();

    if !req.force {
        if !config.enabled {
            let mut cache = CheckCache::load(sysroot).unwrap_or_else(|| CheckCache {
                channel: eff_channel.clone(),
                board: device.board.clone(),
                compat_version: device.compat_version.clone(),
                current_version: device.current_version.clone(),
                ..CheckCache::default()
            });
            if cache.channel != eff_channel
                || cache.board != device.board
                || cache.current_version != device.current_version
            {
                cache.update_available = false;
            }
            return Ok(format_check_response(&device, &cache, true));
        }
        if let Some(existing) = CheckCache::load(sysroot) {
            if is_cache_fresh(
                &existing,
                &device,
                &eff_channel,
                config.check_interval_hours,
                now,
            ) && transaction::release(sysroot, ops, &existing).is_ok() {
                return Ok(format_check_response(&device, &existing, true));
            }
        }
    }

    if req.background {
        let mut worker_args = vec![
            "_check-worker".to_string(),
            "--channel".to_string(),
            eff_channel.clone(),
        ];
        if req.force {
            worker_args.push("--force".to_string());
        }
        let pid = ops.spawn_background_worker(&worker_args)?;
        let mut jw = JsonWriter::with_capacity(256);
        jw.begin_obj();
        jw.kv_bool("ok", true);
        jw.kv_bool("started", true);
        jw.kv_bool("background", true);
        jw.kv_str("channel", &eff_channel);
        jw.kv_u64("worker_pid", pid as u64);
        jw.end_obj();
        return Ok(jw.into_string());
    }

    let cache = run_check_sync(sysroot, ops, &config, &device, &eff_channel)?;
    Ok(format_check_response(&device, &cache, false))
}

/// Synchronous manifest fetch, board/compat match, semver comparison, and RAM guard evaluation.
fn run_check_sync(
    sysroot: Option<&Path>,
    ops: &dyn OtaOps,
    config: &OtaConfig,
    device: &DeviceInfo,
    channel: &str,
) -> Result<CheckCache, String> {
    config.validate(ops.allow_http())?;
    let candidates = config.manifest_candidates(None);
    if candidates.is_empty() {
        return Err("No valid manifest URL configured.".to_string());
    }

    transaction::invalidate(sysroot)?;
    let now = ops.now_sec();
    let mut fetched: Option<(String, String, OtaManifest)> = None;
    let mut errors: Vec<String> = Vec::new();
    for cand in &candidates {
        if let Err(e) = validate_url(&cand.url, ops.allow_http()) {
            errors.push(format!("{}: {e}", cand.source));
            continue;
        }
        match transaction::fetch(sysroot, ops, &cand.url) {
            Ok(body) => {
                if let Some(release) = body.channel(channel) {
                    if let Err(reason) = transaction::check_release(sysroot, release, now) {
                        errors.push(format!("{}: {reason}", cand.source));
                        continue;
                    }
                }
                fetched = Some((cand.source.clone(), cand.url.clone(), body));
                break;
            }
            Err(e) => {
                errors.push(e);
            }
        }
    }

    let Some((source, manifest_url, manifest)) = fetched else {
        let err_msg = format!(
            "未能取得可信的更新信息：{}",
            errors.join("; ")
        );
        let err_cache = CheckCache {
            checked_at: now,
            channel: channel.to_string(),
            source: config.mirror_mode.clone(),
            manifest_url: config.manifest_url.clone(),
            board: device.board.clone(),
            compat_version: device.compat_version.clone(),
            current_version: device.current_version.clone(),
            error: Some(err_msg.clone()),
            ..CheckCache::default()
        };
        let _ = err_cache.save(sysroot);
        return Err(err_msg);
    };

    let mut cache = CheckCache {
        checked_at: now,
        channel: channel.to_string(),
        source,
        manifest_url,
        manifest_generated_at: manifest.generated_at.clone(),
        board: device.board.clone(),
        compat_version: device.compat_version.clone(),
        current_version: device.current_version.clone(),
        ram_available_bytes: device.mem_available_bytes,
        ..CheckCache::default()
    };

    let Some(release) = manifest.channel(channel) else {
        cache.ram_message = "此频道尚未发布固件。".to_string();
        cache
            .save(sysroot)
            .map_err(|e| format!("failed to persist check cache: {e}"))?;
        return Ok(cache);
    };

    if let Err(reason) = transaction::check_release(sysroot, release, now) {
        cache.error = Some(reason.clone());
        cache.save(sysroot).map_err(|e| e.to_string())?;
        return Err(reason);
    }
    cache.latest_version = Some(release.version.clone());
    cache.published_at = Some(release.published_at.clone());
    cache.notes = Some(release.notes.clone());
    cache.min_version = Some(release.min_version.clone());

    let Some(artifact) = release.boards.get(&device.board) else {
        cache.board_supported = false;
        cache.compat_matched = false;
        cache.update_available = false;
        cache.error = Some(format!(
            "This device model ({}) is not supported by the release manifest.",
            device.board
        ));
        cache
            .save(sysroot)
            .map_err(|e| format!("failed to persist check cache: {e}"))?;
        return Ok(cache);
    };

    cache.board_supported = true;
    cache.filename = Some(artifact.filename.clone());
    cache.size = artifact.size;
    cache.sha256 = Some(artifact.sha256.clone());
    cache.artifact_compat_version = Some(artifact.compat_version.clone());
    cache.download_url = Some(artifact.url.clone());

    let ram = evaluate_ram_guard(device.mem_total_bytes, device.mem_available_bytes, artifact.size);
    cache.enough_ram = ram.enough_ram;
    cache.ram_required_bytes = ram.required_bytes;
    cache.ram_available_bytes = ram.mem_available_bytes;
    cache.ram_message = ram.message;

    // Layer 2: Exact MTD layout compat_version check
    match device.compat_version.as_deref() {
        Some(local_compat) if local_compat == artifact.compat_version => {
            cache.compat_matched = true;
        }
        Some(local_compat) => {
            cache.compat_matched = false;
            cache.update_available = false;
            cache.error = Some(format!(
                "Flash partition layout mismatch: device requires compat {local_compat}, release provides compat {}. Upgrade blocked for safety.",
                artifact.compat_version
            ));
            cache
                .save(sysroot)
                .map_err(|e| format!("failed to persist check cache: {e}"))?;
            return Ok(cache);
        }
        None => {
            cache.compat_matched = false;
            cache.update_available = false;
            cache.error = Some(
                "Unable to verify local flash partition layout; OTA upgrade blocked for safety."
                    .to_string(),
            );
            cache
                .save(sysroot)
                .map_err(|e| format!("failed to persist check cache: {e}"))?;
            return Ok(cache);
        }
    }

    // SemVer comparison & min_version check
    let cur_ver = SemVer::parse(&device.current_version)?;
    let min_ver = SemVer::parse(&release.min_version)?;
    let latest_ver = SemVer::parse(&release.version)
        .map_err(|e| format!("invalid release version in manifest: {e}"))?;

    cache.min_version_ok = cur_ver >= min_ver;
    if !cache.min_version_ok {
        cache.update_available = false;
        cache.error = Some(format!(
            "Current firmware ({cur_ver}) is older than the minimum required version ({min_ver}) for direct OTA upgrade."
        ));
    } else {
        cache.update_available = latest_ver > cur_ver;
    }

    cache
        .save(sysroot)
        .map_err(|e| format!("failed to persist check cache: {e}"))?;
    Ok(cache)
}

/// Download firmware release to `/tmp/zte-ota/firmware.bin.part`, stream-verify size + SHA-256 +
/// `sysupgrade -T`, and atomically promote to `/tmp/zte-ota/firmware.bin` (`phase="ready"`).
pub fn download(
    sysroot: Option<&Path>,
    ops: &dyn OtaOps,
    req: DownloadRequest,
) -> Result<String, String> {
    let _guard = transaction::writable(sysroot)?;
    let config = OtaConfig::load(sysroot);
    let source_override = match req.source.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(src) => {
            validate_mirror_mode(src)?;
            Some(src.to_string())
        }
        None => None,
    };

    let now = ops.now_sec();
    let mut cur_state = OtaState::load(sysroot);
    if req.is_worker && (cur_state.phase != Phase::Downloading ||
        cur_state.worker_pid != Some(std::process::id())) {
        return Err("下载请求已取消或被替换".into());
    }
    let _ = cur_state.reconcile_liveness(sysroot, now);
    if matches!(
        cur_state.phase,
        Phase::Downloading | Phase::Verifying | Phase::Flashing
    ) {
        let my_pid = std::process::id();
        let alive = match cur_state.worker_pid {
            Some(p) if req.is_worker && p == my_pid => false,
            Some(p) => is_pid_alive(sysroot, p),
            None => cur_state.phase == Phase::Flashing || !req.is_worker,
        };
        if alive {
            return Err(format!(
                "An upgrade operation is already in progress (phase: {}).",
                cur_state.phase.as_str()
            ));
        }
    }

    let device = detect_device(sysroot);

    if !req.is_worker {
        transaction::reset_cancel(sysroot)?;
    }
    // Ensure we have a check cache matching the live device.
    let cache = match CheckCache::load(sysroot) {
        Some(c) if is_cache_fresh(&c, &device, &config.channel, config.check_interval_hours, now)
            && transaction::release(sysroot, ops, &c).is_ok() => c,
        _ => {
            if req.background {
                // Save initial handoff state BEFORE spawning so worker never races parent's save.
                let mut st = OtaState::idle(
                    now,
                    Some("正在检查更新并准备下载…".to_string()),
                );
                st.phase = Phase::Downloading;
                st.keep_config = req.keep_config;
                st.worker_pid = None;
                st.save(sysroot).map_err(|e| e.to_string())?;

                let pid = match spawn_download_worker(
                    ops,
                    source_override.as_deref(),
                    req.keep_config,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        record_worker_preflight_error(sysroot, ops.now_sec(), &e);
                        return Err(e);
                    }
                };
                let mut cur = OtaState::load(sysroot);
                if cur.phase == Phase::Downloading && cur.worker_pid.is_none() {
                    cur.worker_pid = Some(pid);
                    cur.save(sysroot).map_err(|e| e.to_string())?;
                }
                return Ok(format_bg_download_response(pid, &st));
            }
            match run_check_sync(sysroot, ops, &config, &device, &config.channel) {
                Ok(c) => c,
                Err(e) => {
                    if req.is_worker {
                        record_worker_preflight_error(sysroot, ops.now_sec(), &e);
                    }
                    return Err(e);
                }
            }
        }
    };

    // Never download an older/equal release, including when check.json was edited.
    if cache.error.is_none() {
        let signed = transaction::release(sysroot, ops, &cache)?;
        let current = SemVer::parse(&device.current_version)?;
        if current < SemVer::parse(&signed.min_version)? || current >= SemVer::parse(&signed.version)? {
            let msg = "此版本不能用于在线升级";
            if req.is_worker {
                record_worker_preflight_error(sysroot, ops.now_sec(), msg);
            }
            return Err(msg.into());
        }
    }
    // Enforce Layers 1-3 before touching `/tmp` or spawning a background download.
    let validated = match validate_cache_for_download(&cache, &device, ops.allow_http()) {
        Ok(v) => v,
        Err(e) => {
            if req.is_worker {
                record_worker_preflight_error(sysroot, ops.now_sec(), &e);
            }
            return Err(e);
        }
    };

    if req.background {
        let mut st = OtaState::idle(now, Some("准备下载固件…".to_string()));
        st.phase = Phase::Downloading;
        st.version = validated.version.clone();
        st.filename = Some(validated.filename.clone());
        st.expected_sha256 = Some(validated.sha256.clone());
        st.bytes_total = validated.size;
        st.keep_config = req.keep_config;
        st.worker_pid = None;
        st.save(sysroot)
            .map_err(|e| format!("failed to persist downloading state: {e}"))?;

        let pid = match spawn_download_worker(ops, source_override.as_deref(), req.keep_config) {
            Ok(p) => p,
            Err(e) => {
                record_worker_preflight_error(sysroot, ops.now_sec(), &e);
                return Err(e);
            }
        };
        let mut cur = OtaState::load(sysroot);
        if cur.phase == Phase::Downloading && cur.worker_pid.is_none() {
            cur.worker_pid = Some(pid);
            cur.save(sysroot).map_err(|e| e.to_string())?;
        }
        return Ok(format_bg_download_response(pid, &st));
    }

    if transaction::cancelled(sysroot) {
        cancel_state(sysroot, ops.now_sec())?;
        return Err("下载已取消".into());
    }
    let final_state = execute_download_and_verify(
        sysroot,
        ops,
        &config,
        &validated,
        source_override.as_deref(),
        req.keep_config,
    )?;

    let mut jw = JsonWriter::with_capacity(1024);
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.kv_str("phase", final_state.phase.as_str());
    jw.kv_bool("ready_to_flash", final_state.ready_to_flash);
    jw.key("state");
    final_state.write_json(&mut jw);
    jw.end_obj();
    Ok(jw.into_string())
}

fn record_worker_preflight_error(sysroot: Option<&Path>, now: u64, err_msg: &str) {
    let mut st = OtaState::load(sysroot);
    st.phase = Phase::Error;
    st.updated_at = now;
    st.ready_to_flash = false;
    st.sysupgrade_tested = false;
    st.worker_pid = None;
    st.curl_pid = None;
    st.error = Some(err_msg.to_string());
    st.message = None;
    let _ = st.save(sysroot);
}

fn spawn_download_worker(
    ops: &dyn OtaOps,
    source_override: Option<&str>,
    keep_config: bool,
) -> Result<u32, String> {
    let mut args = vec!["_download-worker".to_string()];
    if let Some(src) = source_override {
        args.push("--source".to_string());
        args.push(src.to_string());
    }
    if keep_config {
        args.push("--keep-config".to_string());
    } else {
        args.push("--no-keep-config".to_string());
    }
    ops.spawn_background_worker(&args)
}

fn format_bg_download_response(pid: u32, st: &OtaState) -> String {
    let mut jw = JsonWriter::with_capacity(512);
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.kv_bool("started", true);
    jw.kv_bool("background", true);
    jw.kv_str("phase", st.phase.as_str());
    jw.kv_u64("worker_pid", pid as u64);
    jw.kv_bool("keep_config", st.keep_config);
    jw.end_obj();
    jw.into_string()
}

struct ValidatedReleaseTarget {
    version: Option<String>,
    filename: String,
    size: u64,
    sha256: String,
    download_url: String,
}

fn validate_cache_for_download(
    cache: &CheckCache,
    device: &DeviceInfo,
    allow_http: bool,
) -> Result<ValidatedReleaseTarget, String> {
    if !cache.board_supported || cache.board != device.board {
        return Err(format!(
            "Firmware package does not match this device board ({}). Upgrade blocked for safety.",
            device.board
        ));
    }
    if !cache.compat_matched
        || device.compat_version.is_none()
        || device.compat_version != cache.artifact_compat_version
    {
        return Err(
            "Flash partition layout does not match this firmware package; upgrade blocked for safety."
                .to_string(),
        );
    }
    if !cache.min_version_ok {
        return Err(cache.error.clone().unwrap_or_else(|| {
            "Current firmware version does not meet the minimum version required for this upgrade."
                .to_string()
        }));
    }
    let Some(url) = cache.download_url.clone() else {
        return Err("No downloadable firmware URL found in release manifest.".to_string());
    };
    validate_url(&url, allow_http)?;
    let Some(sha256) = cache.sha256.clone().filter(|h| is_valid_sha256_hex(h)) else {
        return Err("Release manifest is missing a valid SHA-256 checksum.".to_string());
    };
    if cache.size == 0 {
        return Err("Release manifest reported an invalid zero-byte firmware size.".to_string());
    }
    let filename = cache
        .filename
        .clone()
        .unwrap_or_else(|| "firmware.bin".to_string());

    // Live Layer 3 RAM headroom check
    let ram = evaluate_ram_guard(device.mem_total_bytes, device.mem_available_bytes, cache.size);
    if !ram.enough_ram {
        return Err(ram.message);
    }

    Ok(ValidatedReleaseTarget {
        version: cache.latest_version.clone(),
        filename,
        size: cache.size,
        sha256,
        download_url: url,
    })
}

fn fail_download_state(
    sysroot: Option<&Path>,
    part_path: &Path,
    state: &mut OtaState,
    now: u64,
    err_msg: String,
) -> String {
    let _ = fs::remove_file(part_path);
    state.phase = Phase::Error;
    state.updated_at = now;
    state.ready_to_flash = false;
    state.sysupgrade_tested = false;
    state.worker_pid = None;
    state.curl_pid = None;
    state.speed_bps = 0;
    state.eta_sec = None;
    state.error = Some(err_msg.clone());
    state.message = None;
    let _ = state.save(sysroot);
    err_msg
}

fn execute_download_and_verify(
    sysroot: Option<&Path>,
    ops: &dyn OtaOps,
    config: &OtaConfig,
    target: &ValidatedReleaseTarget,
    source_override: Option<&str>,
    keep_config: bool,
) -> Result<OtaState, String> {
    cleanup_staged_files(sysroot)
        .map_err(|e| format!("failed to clear previous staged firmware files: {e}"))?;

    let part_path = resolve_sysroot(sysroot, FIRMWARE_PART_PATH);
    let ready_path = resolve_sysroot(sysroot, FIRMWARE_READY_PATH);

    let candidates = config.artifact_candidates(&target.download_url, source_override);
    if candidates.is_empty() {
        return Err("No candidate download sources available.".to_string());
    }

    let mut state = OtaState {
        phase: Phase::Downloading,
        transaction_id: None,
        updated_at: ops.now_sec(),
        version: target.version.clone(),
        filename: Some(target.filename.clone()),
        expected_sha256: Some(target.sha256.clone()),
        actual_sha256: None,
        bytes_done: 0,
        bytes_total: target.size,
        percent: 0,
        speed_bps: 0,
        eta_sec: None,
        active_source: None,
        active_url: None,
        keep_config,
        ready_to_flash: false,
        sysupgrade_tested: false,
        worker_pid: Some(std::process::id()),
        curl_pid: None,
        error: None,
        message: Some("正在下载固件…".to_string()),
    };
    state
        .save(sysroot)
        .map_err(|e| format!("failed to persist initial download state: {e}"))?;

    let mut downloaded = false;
    let mut dl_errors: Vec<String> = Vec::new();
    for cand in &candidates {
        if let Err(e) = validate_url(&cand.url, ops.allow_http()) {
            dl_errors.push(format!("{}: {e}", cand.source));
            continue;
        }
        state.active_source = Some(cand.source.clone());
        state.active_url = Some(cand.url.clone());
        state.bytes_done = 0;
        state.percent = 0;
        state.speed_bps = 0;
        state.eta_sec = None;
        state.updated_at = ops.now_sec();
        let _ = state.save(sysroot);

        let mut ctx = DownloadProgressContext {
            sysroot,
            state: &mut state,
            expected_bytes: target.size,
        };
        match ops.download_file(&cand.url, &part_path, &mut ctx) {
            Ok(()) => {
                downloaded = true;
                break;
            }
            Err(e) => {
                // If user cancelled mid-download, respect Idle state and stop trying mirrors.
                if transaction::cancelled(sysroot) {
                    cancel_state(sysroot, ops.now_sec())?;
                    let _ = fs::remove_file(&part_path);
                    return Err("Download cancelled.".to_string());
                }
                let _ = fs::remove_file(&part_path);
                dl_errors.push(format!("{}: {e}", cand.source));
            }
        }
    }

    if !downloaded {
        let msg = format!(
            "Failed to download firmware from all sources: {}",
            dl_errors.join("; ")
        );
        return Err(fail_download_state(
            sysroot,
            &part_path,
            &mut state,
            ops.now_sec(),
            msg,
        ));
    }

    if transaction::cancelled(sysroot) {
        cancel_state(sysroot, ops.now_sec())?;
        return Err("下载已取消".into());
    }
    // Layer 4: Streaming exact size + SHA-256 + `sysupgrade -T`
    state.phase = Phase::Verifying;
    state.curl_pid = None;
    state.percent = 100;
    state.speed_bps = 0;
    state.eta_sec = Some(0);
    state.updated_at = ops.now_sec();
    state.message = Some("正在检查固件完整性…".to_string());
    let _ = state.save(sysroot);

    let (actual_sha256, actual_size) = match sha256_file(&part_path) {
        Ok(res) => res,
        Err(e) => {
            let msg = format!("Failed to read downloaded firmware for verification: {e}");
            return Err(fail_download_state(
                sysroot,
                &part_path,
                &mut state,
                ops.now_sec(),
                msg,
            ));
        }
    };

    if actual_size != target.size {
        let msg = format!(
            "Downloaded firmware size mismatch (expected {} bytes, got {} bytes). Partial file removed.",
            target.size, actual_size
        );
        return Err(fail_download_state(
            sysroot,
            &part_path,
            &mut state,
            ops.now_sec(),
            msg,
        ));
    }

    if !sha256_hex_eq(&actual_sha256, &target.sha256) {
        let msg = "Firmware SHA-256 checksum mismatch. Corrupted download has been deleted."
            .to_string();
        return Err(fail_download_state(
            sysroot,
            &part_path,
            &mut state,
            ops.now_sec(),
            msg,
        ));
    }

    if let Err(reason) = ops.run_sysupgrade_test(&part_path, keep_config) {
        let msg = format!(
            "Firmware image failed system compatibility check (sysupgrade -T): {reason}"
        );
        return Err(fail_download_state(
            sysroot,
            &part_path,
            &mut state,
            ops.now_sec(),
            msg,
        ));
    }

    if let Err(reason) = transaction::target(sysroot, ops, &state) {
        return Err(fail_download_state(sysroot, &part_path, &mut state, ops.now_sec(), reason));
    }

    // Atomic rename `.part` -> `firmware.bin` ONLY after all checks pass!
    if let Err(e) = fs::rename(&part_path, &ready_path) {
        let msg = format!("Failed to finalize verified firmware image: {e}");
        return Err(fail_download_state(
            sysroot,
            &part_path,
            &mut state,
            ops.now_sec(),
            msg,
        ));
    }

    state.phase = Phase::Ready;
    state.updated_at = ops.now_sec();
    state.actual_sha256 = Some(actual_sha256);
    state.bytes_done = actual_size;
    state.bytes_total = target.size;
    state.percent = 100;
    state.speed_bps = 0;
    state.eta_sec = Some(0);
    state.keep_config = keep_config;
    state.ready_to_flash = true;
    state.sysupgrade_tested = true;
    state.worker_pid = None;
    state.curl_pid = None;
    state.error = None;
    state.message = Some("Firmware verified and ready to install.".to_string());
    state
        .save(sysroot)
        .map_err(|e| format!("failed to persist ready state: {e}"))?;

    Ok(state)
}

/// Re-run exact byte size, streaming SHA-256, and `sysupgrade -T` on `/tmp/zte-ota/firmware.bin`.
pub fn verify(
    sysroot: Option<&Path>,
    ops: &dyn OtaOps,
    req: VerifyRequest,
) -> Result<String, String> {
    let _guard = transaction::writable(sysroot)?;
    let ready_path = resolve_sysroot(sysroot, FIRMWARE_READY_PATH);
    if !fs::symlink_metadata(&ready_path).is_ok_and(|m| m.is_file()) {
        return Err("No downloaded firmware file found to verify.".to_string());
    }

    let mut state = OtaState::load(sysroot);
    transaction::target(sysroot, ops, &state)?;
    let expected_sha256 = state.expected_sha256.clone().ok_or("缺少固件校验记录")?;
    let expected_size = state.bytes_total;

    state.phase = Phase::Verifying;
    state.updated_at = ops.now_sec();
    state.ready_to_flash = false;
    state.error = None;
    state.message = Some("正在重新校验固件…".to_string());
    let _ = state.save(sysroot);

    let (actual_sha256, actual_size) = sha256_file(&ready_path).map_err(|e| {
        let msg = format!("Failed to read staged firmware file: {e}");
        state.phase = Phase::Error;
        state.updated_at = ops.now_sec();
        state.error = Some(msg.clone());
        let _ = state.save(sysroot);
        msg
    })?;

    if expected_size > 0 && actual_size != expected_size {
        let _ = fs::remove_file(&ready_path);
        let msg = format!(
            "Staged firmware size mismatch (expected {expected_size} bytes, got {actual_size} bytes)."
        );
        state.phase = Phase::Error;
        state.updated_at = ops.now_sec();
        state.ready_to_flash = false;
        state.sysupgrade_tested = false;
        state.error = Some(msg.clone());
        let _ = state.save(sysroot);
        return Err(msg);
    }

    if !sha256_hex_eq(&actual_sha256, &expected_sha256) {
        let _ = fs::remove_file(&ready_path);
        let msg = "Staged firmware SHA-256 checksum mismatch; file removed for safety.".to_string();
        state.phase = Phase::Error;
        state.updated_at = ops.now_sec();
        state.ready_to_flash = false;
        state.sysupgrade_tested = false;
        state.error = Some(msg.clone());
        let _ = state.save(sysroot);
        return Err(msg);
    }

    if let Err(reason) = ops.run_sysupgrade_test(&ready_path, req.keep_config) {
        let msg = format!(
            "Staged firmware failed system compatibility check (sysupgrade -T): {reason}"
        );
        state.phase = Phase::Error;
        state.updated_at = ops.now_sec();
        state.ready_to_flash = false;
        state.sysupgrade_tested = false;
        state.error = Some(msg.clone());
        let _ = state.save(sysroot);
        return Err(msg);
    }

    state.phase = Phase::Ready;
    state.updated_at = ops.now_sec();
    state.expected_sha256 = Some(expected_sha256);
    state.actual_sha256 = Some(actual_sha256.clone());
    state.bytes_done = actual_size;
    if state.bytes_total == 0 {
        state.bytes_total = actual_size;
    }
    state.percent = 100;
    state.keep_config = req.keep_config;
    state.ready_to_flash = true;
    state.sysupgrade_tested = true;
    state.error = None;
    state.message = Some("固件校验通过。".to_string());
    state
        .save(sysroot)
        .map_err(|e| format!("failed to persist verified state: {e}"))?;

    let mut jw = JsonWriter::with_capacity(1024);
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.kv_str("phase", state.phase.as_str());
    jw.kv_bool("ready_to_flash", true);
    jw.kv_bool("keep_config", req.keep_config);
    jw.kv_u64("size", actual_size);
    jw.kv_str("sha256", &actual_sha256);
    jw.key("state");
    state.write_json(&mut jw);
    jw.end_obj();
    Ok(jw.into_string())
}

/// Layer 5: Final SHA-256 re-verification + detached `/sbin/sysupgrade` flash trigger.
pub fn apply(sysroot: Option<&Path>, ops: &dyn OtaOps, req: ApplyRequest) -> Result<String, String> {
    let _guard = transaction::writable(sysroot)?;
    let mut state = OtaState::load(sysroot);
    if state.phase != Phase::Ready || !state.ready_to_flash {
        return Err(format!(
            "Firmware is not ready to flash (current phase: {}). Download and verify first.",
            state.phase.as_str()
        ));
    }

    let ready_path = resolve_sysroot(sysroot, FIRMWARE_READY_PATH);
    if !fs::symlink_metadata(&ready_path).is_ok_and(|m| m.is_file()) {
        state.phase = Phase::Error;
        state.ready_to_flash = false;
        state.updated_at = ops.now_sec();
        state.error = Some("Verified firmware file is no longer present in temporary storage.".to_string());
        let _ = state.save(sysroot);
        return Err("Verified firmware file is missing; please download again.".to_string());
    }

    let Some(expected_sha256) = state
        .expected_sha256
        .clone()
        .filter(|h| is_valid_sha256_hex(h))
    else {
        return Err("Missing expected SHA-256 checksum; refusing to flash.".to_string());
    };

    let signed = transaction::target(sysroot, ops, &state)?;
    // Mandatory immediate pre-flash SHA-256 & size re-verification
    let (actual_sha256, actual_size) = sha256_file(&ready_path)
        .map_err(|e| format!("Failed to read firmware prior to flashing: {e}"))?;
    if state.bytes_total > 0 && actual_size != state.bytes_total {
        state.phase = Phase::Error;
        state.ready_to_flash = false;
        state.updated_at = ops.now_sec();
        state.error = Some("Pre-flash size verification failed; upgrade aborted.".to_string());
        let _ = state.save(sysroot);
        return Err("Pre-flash firmware size mismatch; upgrade aborted.".to_string());
    }
    if !sha256_hex_eq(&actual_sha256, &expected_sha256) {
        state.phase = Phase::Error;
        state.ready_to_flash = false;
        state.updated_at = ops.now_sec();
        state.error = Some("Pre-flash SHA-256 verification failed; upgrade aborted.".to_string());
        let _ = state.save(sysroot);
        return Err("Pre-flash firmware SHA-256 mismatch; upgrade aborted.".to_string());
    }

    // Confirm stage2 ramroot headroom (firmware is already stored in /tmp tmpfs)
    let device = detect_device(sysroot);
    // The archive is resident, but the RAM writer still extracts both members.
    let required = actual_size.saturating_add(RAM_GUARD_HEADROOM_BYTES);
    if device.mem_total_bytes == 0 || device.mem_available_bytes < required {
        let avail_mib = device.mem_available_bytes / (1024 * 1024);
        return Err(format!(
            "可用内存仅 {avail_mib} MiB，无法同时容纳固件解包和 48 MiB 系统预留。"
        ));
    }

    ops.run_sysupgrade_test(&ready_path, req.keep_config)?;
    transaction::check_release(sysroot, &signed, ops.now_sec())?;
    let (id, boot) = transaction::handoff(sysroot, &signed, &actual_sha256, req.keep_config)?;
    state.transaction_id = Some(id.clone());
    let message = if req.keep_config {
        "正在启动升级，将保留当前设置。请勿断电。"
    } else {
        "正在启动升级，将恢复默认设置。请勿断电。"
    };

    state.phase = Phase::Flashing;
    state.updated_at = ops.now_sec();
    state.keep_config = req.keep_config;
    state.ready_to_flash = false;
    state.error = None;
    state.message = Some(message.to_string());
    if let Err(e) = state.save(sysroot) {
        transaction::remove(sysroot, transaction::HANDOFF)?;
        return Err(e.to_string());
    }

    if let Err(e) = ops.spawn_sysupgrade_flash(&ready_path, req.keep_config) {
        transaction::remove(sysroot, transaction::HANDOFF)?;
        state.phase = Phase::Error;
        state.updated_at = ops.now_sec();
        state.ready_to_flash = false;
        state.error = Some(e.clone());
        let _ = state.save(sysroot);
        return Err(e);
    }

    let mut jw = JsonWriter::with_capacity(256);
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.kv_str("phase", "flashing");
    jw.kv_str("transaction_id", &id);
    jw.kv_str("boot_id_before", &boot);
    jw.kv_str("target_version", &signed.version);
    jw.kv_str("target_build_id", &signed.build_id);
    jw.kv_u64("release_sequence", signed.release_sequence);
    jw.kv_bool("keep_config", req.keep_config);
    jw.kv_str("message", message);
    jw.end_obj();
    Ok(jw.into_string())
}

/// Ask the lock owner to cancel its child, or delete `/tmp/zte-ota/firmware.bin*`, and reset `state.json` to `idle`.
pub fn cancel(sysroot: Option<&Path>, ops: &dyn OtaOps) -> Result<String, String> {
    let _guard = match transaction::lock(sysroot) {
        Ok(g) => g,
        Err(e) if OtaState::load(sysroot).phase == Phase::Downloading => {
            transaction::request_cancel(sysroot).map_err(|_| e)?;
            return Ok(r#"{"ok":true,"phase":"downloading","cancel_requested":true}"#.into());
        }
        Err(e) => return Err(e),
    };
    if resolve_sysroot(sysroot, transaction::HANDOFF).exists() {
        return Err("固件正在写入，无法取消".into());
    }
    let idle = cancel_state(sysroot, ops.now_sec())?;
    transaction::reset_cancel(sysroot)?;
    let mut jw = JsonWriter::with_capacity(512);
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.kv_str("phase", idle.phase.as_str());
    jw.kv_str("message", "已取消升级。");
    jw.key("state");
    idle.write_json(&mut jw);
    jw.end_obj();
    Ok(jw.into_string())
}

/// Read `/etc/config/zte_ota` and emit structured JSON.
pub fn config_get(sysroot: Option<&Path>) -> Result<String, String> {
    let cfg = OtaConfig::load(sysroot);
    let mut jw = JsonWriter::with_capacity(512);
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.key("config");
    cfg.write_json(&mut jw);
    jw.end_obj();
    Ok(jw.into_string())
}

/// Validate and atomically update `/etc/config/zte_ota` from a JSON object patch.
pub fn config_set(
    sysroot: Option<&Path>,
    ops: &dyn OtaOps,
    patch: &BTreeMap<String, JsonValue>,
) -> Result<String, String> {
    let _guard = transaction::writable(sysroot)?;
    let mut cfg = OtaConfig::load(sysroot);
    cfg.apply_json_patch(patch, ops.allow_http())?;
    transaction::invalidate(sysroot)?;
    cleanup_staged_files(sysroot).map_err(|e| e.to_string())?;
    OtaState::idle(ops.now_sec(), None).save(sysroot).map_err(|e| e.to_string())?;
    cfg.save(sysroot)
        .map_err(|e| format!("failed to write OTA configuration: {e}"))?;

    let mut jw = JsonWriter::with_capacity(512);
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.key("config");
    cfg.write_json(&mut jw);
    jw.end_obj();
    Ok(jw.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;
    use crate::sha256::sha256_hex;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestFixture {
        root: PathBuf,
    }

    impl TestFixture {
        fn new(tag: &str, board: &str, mtd: &str, mem_avail_kib: u64, cur_ver: &str) -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "zte-ota-eng-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("proc/device-tree")).unwrap();
            fs::create_dir_all(root.join("etc/config")).unwrap();
            fs::create_dir_all(root.join("var/run/zte-ota")).unwrap();
            fs::create_dir_all(root.join("tmp/zte-ota")).unwrap();

            let mut dt = board.as_bytes().to_vec();
            dt.push(0);
            fs::write(root.join("proc/device-tree/compatible"), dt).unwrap();
            fs::write(root.join("proc/mtd"), mtd).unwrap();
            fs::write(
                root.join("proc/meminfo"),
                format!("MemTotal:        475136 kB\nMemAvailable:    {mem_avail_kib} kB\n"),
            )
            .unwrap();
            fs::write(root.join("etc/zwrt_version"), format!("{cur_ver}\n")).unwrap();
            fs::create_dir_all(root.join("rom/etc")).unwrap();
            fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
            fs::copy(root.join("etc/zwrt_version"), root.join("rom/etc/zwrt_version")).unwrap();
            fs::write(root.join("rom/etc/zwrt_sequence"), "200").unwrap();
            fs::write(root.join("proc/sys/kernel/random/boot_id"), "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").unwrap();
            fs::write(root.join("proc/sys/kernel/random/uuid"), "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb").unwrap();
            Self { root }
        }
    }

    impl Drop for TestFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    const MTD_G100S_464M: &str = "dev:    size   erasesize  name\n\
        mtd4: 01000000 00020000 \"kernel\"\n\
        mtd5: 1d000000 00020000 \"ubi\"\n";

    const MTD_G100P_256M: &str = "dev:    size   erasesize  name\n\
        mtd4: 01000000 00020000 \"kernel\"\n\
        mtd5: 0d500000 00020000 \"ubi\"\n";

    struct MockOtaOps {
        now: RefCell<u64>,
        manifests: RefCell<BTreeMap<String, Result<String, String>>>,
        downloads: RefCell<BTreeMap<String, Result<Vec<u8>, String>>>,
        sysupgrade_test_ok: RefCell<Result<(), String>>,
        flash_calls: RefCell<Vec<(PathBuf, bool)>>,
        bg_calls: RefCell<Vec<Vec<String>>>,
        fetch_calls: RefCell<Vec<String>>,
    }

    impl MockOtaOps {
        fn new(now: u64) -> Self {
            Self {
                now: RefCell::new(now),
                manifests: RefCell::new(BTreeMap::new()),
                downloads: RefCell::new(BTreeMap::new()),
                sysupgrade_test_ok: RefCell::new(Ok(())),
                flash_calls: RefCell::new(Vec::new()),
                bg_calls: RefCell::new(Vec::new()),
                fetch_calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl OtaOps for MockOtaOps {
        fn now_sec(&self) -> u64 {
            *self.now.borrow()
        }

        fn fetch_text(&self, url: &str) -> Result<String, String> {
            self.fetch_calls.borrow_mut().push(url.to_string());
            if url.ends_with(".sig") { return Ok("test-signature".into()); }
            match self.manifests.borrow().get(url) {
                Some(Ok(s)) => Ok(s.clone()),
                Some(Err(e)) => Err(e.clone()),
                None => Err(format!("mock 404 for {url}")),
            }
        }

        fn download_file(
            &self,
            url: &str,
            dest_path: &Path,
            ctx: &mut DownloadProgressContext<'_>,
        ) -> Result<(), String> {
            match self.downloads.borrow().get(url) {
                Some(Ok(bytes)) => {
                    if let Some(parent) = dest_path.parent() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                    fs::write(dest_path, bytes).map_err(|e| e.to_string())?;
                    ctx.state.bytes_done = bytes.len() as u64;
                    ctx.state.percent = 100;
                    ctx.state.speed_bps = 10_000_000;
                    ctx.state.eta_sec = Some(0);
                    let _ = ctx.state.save(ctx.sysroot);
                    Ok(())
                }
                Some(Err(e)) => Err(e.clone()),
                None => Err(format!("mock 404 download for {url}")),
            }
        }

        fn run_sysupgrade_test(&self, _image_path: &Path, _keep_config: bool) -> Result<(), String> {
            self.sysupgrade_test_ok.borrow().clone()
        }

        fn spawn_sysupgrade_flash(
            &self,
            image_path: &Path,
            keep_config: bool,
        ) -> Result<(), String> {
            self.flash_calls
                .borrow_mut()
                .push((image_path.to_path_buf(), keep_config));
            Ok(())
        }

        fn spawn_background_worker(&self, worker_args: &[String]) -> Result<u32, String> {
            self.bg_calls.borrow_mut().push(worker_args.to_vec());
            Ok(7777)
        }

        fn authenticate(&self, _body: &Path, sig: &Path) -> Result<(), String> {
            if fs::read(sig).unwrap() == b"test-signature" { Ok(()) } else { Err("bad signature".into()) }
        }
    }

    fn sample_manifest(
        version: &str,
        board: &str,
        compat: &str,
        size: u64,
        sha256: &str,
        url: &str,
    ) -> String {
        format!(
            r#"{{
              "schema": "zwrt-ota-manifest/v1",
              "generated_at": "2026-12-15T12:00:00Z",
              "channels": {{
                "stable": {{
                  "release_sequence": 202, "expires_at": 2000000000,
                  "build_id": "123456789abcdef0123456789abcdef012345678",
                  "version": "{version}",
                  "published_at": "2026-12-15T12:00:00Z",
                  "notes": "General stability improvements.",
                  "min_version": "1.0.0",
                  "boards": {{
                    "{board}": {{
                      "filename": "zwrt-sysupgrade.bin",
                      "size": {size},
                      "sha256": "{sha256}",
                      "compat_version": "{compat}",
                      "url": "{url}"
                    }}
                  }}
                }},
                "beta": null
              }}
            }}"#
        )
    }

    #[test]
    fn full_lifecycle_check_auto_fallback_download_verify_apply() {
        let fx = TestFixture::new("full", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let ops = MockOtaOps::new(1_734_200_000);
        let fw_bytes = vec![0x5Au8; 65_536 + 123];
        let fw_sha = sha256_hex(&fw_bytes);
        let direct_manifest = crate::config::DEFAULT_MANIFEST_URL.to_string();
        let proxy_manifest = format!(
            "https://ghfast.top/{}",
            crate::config::proxy_target_url(&direct_manifest)
        );
        let direct_fw =
            "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/zwrt-sysupgrade.bin"
                .to_string();
        let proxy_fw = format!("https://ghfast.top/{direct_fw}");

        // Direct manifest fails -> auto mode transparently falls back to China mirror proxy!
        ops.manifests
            .borrow_mut()
            .insert(direct_manifest.clone(), Err("timeout".to_string()));
        ops.manifests.borrow_mut().insert(
            proxy_manifest.clone(),
            Ok(sample_manifest(
                "2.0.1",
                "zte,g100s-17n3",
                "2.0",
                fw_bytes.len() as u64,
                &fw_sha,
                &direct_fw,
            )),
        );
        // Direct firmware fails -> falls back to proxy!
        ops.downloads
            .borrow_mut()
            .insert(direct_fw.clone(), Err("connection reset".to_string()));
        ops.downloads
            .borrow_mut()
            .insert(proxy_fw.clone(), Ok(fw_bytes.clone()));

        // 1. Check
        let chk_json = check(Some(&fx.root), &ops, CheckRequest::default()).unwrap();
        let chk = parse_json(&chk_json).unwrap();
        assert_eq!(chk.get_bool("ok"), Some(true));
        assert_eq!(chk.get_bool("cached"), Some(false));
        assert_eq!(chk.get_bool("update_available"), Some(true));
        assert_eq!(chk.get_str("latest_version"), Some("2.0.1"));
        assert_eq!(
            chk.get("check").and_then(|c| c.get_str("source")),
            Some("proxy")
        );

        // 2. Cached check hits cache without extra network call
        let fetch_count_before = ops.fetch_calls.borrow().len();
        let chk2 = parse_json(&check(Some(&fx.root), &ops, CheckRequest::default()).unwrap()).unwrap();
        assert_eq!(chk2.get_bool("cached"), Some(true));
        assert_eq!(ops.fetch_calls.borrow().len(), fetch_count_before);

        // 3. Apply before download is refused
        assert!(apply(Some(&fx.root), &ops, ApplyRequest::default()).is_err());

        // 4. Download + automatic verify -> phase="ready"
        let dl_json = download(Some(&fx.root), &ops, DownloadRequest::default()).unwrap();
        let dl = parse_json(&dl_json).unwrap();
        assert_eq!(dl.get_bool("ok"), Some(true));
        assert_eq!(dl.get_str("phase"), Some("ready"));
        assert_eq!(dl.get_bool("ready_to_flash"), Some(true));
        assert!(fx.root.join("tmp/zte-ota/firmware.bin").is_file());
        assert!(!fx.root.join("tmp/zte-ota/firmware.bin.part").exists());

        // 5. Explicit re-verify
        let ver = parse_json(&verify(Some(&fx.root), &ops, VerifyRequest { keep_config: true }).unwrap()).unwrap();
        assert_eq!(ver.get_str("phase"), Some("ready"));
        assert_eq!(ver.get_str("sha256"), Some(fw_sha.as_str()));

        // 6. Status reports ready_to_flash=true with zero network I/O
        let st = parse_json(&status(Some(&fx.root), &ops).unwrap()).unwrap();
        assert_eq!(st.get_str("phase"), Some("ready"));
        assert_eq!(st.get_bool("ready_to_flash"), Some(true));

        // 7. Apply with keep_config=true
        let ap = parse_json(&apply(Some(&fx.root), &ops, ApplyRequest { keep_config: true }).unwrap()).unwrap();
        assert_eq!(ap.get_bool("ok"), Some(true));
        assert_eq!(ap.get_str("phase"), Some("flashing"));
        assert_eq!(ap.get_bool("keep_config"), Some(true));
        assert_eq!(ops.flash_calls.borrow().len(), 1);
        assert!(ops.flash_calls.borrow()[0].1);
    }

    #[test]
    fn n6_and_n3_are_not_interchangeable_even_with_compat_2_0() {
        let shared_mtd = MTD_G100S_464M.replace("00020000", "00040000");
        let n6 = "zte,g100p-17n6";
        let n3 = "zte,g100s-17n3";
        for (local, other) in [(n6, n3), (n3, n6)] {
            let fx = TestFixture::new("same-layout", local, &shared_mtd, 260_000, "2.0.0");
            let ops = MockOtaOps::new(1000);
            let url =
                "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/firmware.bin";
            ops.manifests.borrow_mut().insert(
                crate::config::DEFAULT_MANIFEST_URL.to_string(),
                Ok(sample_manifest(
                    "2.0.1",
                    other,
                    "2.0",
                    512,
                    &"a".repeat(64),
                    url,
                )),
            );
            let chk =
                parse_json(&check(Some(&fx.root), &ops, CheckRequest::default()).unwrap()).unwrap();
            assert_eq!(
                chk.get("check").and_then(|c| c.get_bool("board_supported")),
                Some(false)
            );
            assert!(download(Some(&fx.root), &ops, DownloadRequest::default()).is_err());
            assert!(ops.flash_calls.borrow().is_empty());
        }
    }

    #[test]
    fn cross_board_and_compat_mismatch_rejected() {
        // Running on G100P (compat 1.0), manifest only provides G100S (compat 2.0)
        let fx = TestFixture::new(
            "crossboard",
            "zte,g100p-17n3-256m",
            MTD_G100P_256M,
            160_000,
            "2.0.0",
        );
        let ops = MockOtaOps::new(1000);
        let url = "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/g100s.bin";
        ops.manifests.borrow_mut().insert(
            crate::config::DEFAULT_MANIFEST_URL.to_string(),
            Ok(sample_manifest(
                "2.0.1",
                "zte,g100s-17n3",
                "2.0",
                34_000_000,
                &"a".repeat(64),
                url,
            )),
        );

        let chk = parse_json(&check(Some(&fx.root), &ops, CheckRequest::default()).unwrap()).unwrap();
        assert_eq!(chk.get_bool("update_available"), Some(false));
        assert_eq!(
            chk.get("check").and_then(|c| c.get_bool("board_supported")),
            Some(false)
        );
        // Download must refuse!
        assert!(download(Some(&fx.root), &ops, DownloadRequest::default()).is_err());

        // Now manifest lists G100P but with wrong compat_version "2.0" (device is "1.0")
        ops.manifests.borrow_mut().insert(
            crate::config::DEFAULT_MANIFEST_URL.to_string(),
            Ok(sample_manifest(
                "2.0.1",
                "zte,g100p-17n3-256m",
                "2.0",
                34_000_000,
                &"a".repeat(64),
                url,
            )),
        );
        let chk2 = parse_json(
            &check(
                Some(&fx.root),
                &ops,
                CheckRequest {
                    force: true,
                    ..CheckRequest::default()
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(chk2.get_bool("update_available"), Some(false));
        assert_eq!(
            chk2.get("check").and_then(|c| c.get_bool("compat_matched")),
            Some(false)
        );
        assert!(download(Some(&fx.root), &ops, DownloadRequest::default()).is_err());
    }

    #[test]
    fn bad_sha256_deletes_part_and_sets_error_state() {
        let fx = TestFixture::new("badsha", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let ops = MockOtaOps::new(2000);
        let fw_bytes = vec![0x11u8; 4096];
        let wrong_sha = "f".repeat(64);
        let fw_url = "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/fw.bin";

        ops.manifests.borrow_mut().insert(
            crate::config::DEFAULT_MANIFEST_URL.to_string(),
            Ok(sample_manifest(
                "2.0.1",
                "zte,g100s-17n3",
                "2.0",
                fw_bytes.len() as u64,
                &wrong_sha,
                fw_url,
            )),
        );
        ops.downloads
            .borrow_mut()
            .insert(fw_url.to_string(), Ok(fw_bytes));

        let err = download(Some(&fx.root), &ops, DownloadRequest::default()).unwrap_err();
        assert!(err.contains("SHA-256"));
        assert!(!fx.root.join("tmp/zte-ota/firmware.bin.part").exists());
        assert!(!fx.root.join("tmp/zte-ota/firmware.bin").exists());

        let st = OtaState::load(Some(&fx.root));
        assert_eq!(st.phase, Phase::Error);
        assert!(!st.ready_to_flash);
        assert!(st.error.unwrap().contains("SHA-256"));
    }

    #[test]
    fn sysupgrade_test_failure_deletes_part_and_refuses_ready() {
        let fx = TestFixture::new("sysupfail", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let ops = MockOtaOps::new(3000);
        let fw_bytes = b"corrupt-tar-header".to_vec();
        let fw_sha = sha256_hex(&fw_bytes);
        let fw_url = "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/fw.bin";

        ops.manifests.borrow_mut().insert(
            crate::config::DEFAULT_MANIFEST_URL.to_string(),
            Ok(sample_manifest(
                "2.0.1",
                "zte,g100s-17n3",
                "2.0",
                fw_bytes.len() as u64,
                &fw_sha,
                fw_url,
            )),
        );
        ops.downloads
            .borrow_mut()
            .insert(fw_url.to_string(), Ok(fw_bytes));
        *ops.sysupgrade_test_ok.borrow_mut() = Err("Invalid image metadata".to_string());

        let err = download(Some(&fx.root), &ops, DownloadRequest::default()).unwrap_err();
        assert!(err.contains("sysupgrade -T"));
        assert!(!fx.root.join("tmp/zte-ota/firmware.bin.part").exists());
        assert!(!fx.root.join("tmp/zte-ota/firmware.bin").exists());
        let st = OtaState::load(Some(&fx.root));
        assert_eq!(st.phase, Phase::Error);
        assert!(!st.ready_to_flash);
    }

    #[test]
    fn apply_detects_tampering_after_ready_and_refuses_flash() {
        let fx = TestFixture::new("tamper", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let ops = MockOtaOps::new(4000);
        let fw_bytes = vec![0x42u8; 8192];
        let fw_sha = sha256_hex(&fw_bytes);
        let fw_url = "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/fw.bin";

        ops.manifests.borrow_mut().insert(
            crate::config::DEFAULT_MANIFEST_URL.to_string(),
            Ok(sample_manifest(
                "2.0.1",
                "zte,g100s-17n3",
                "2.0",
                fw_bytes.len() as u64,
                &fw_sha,
                fw_url,
            )),
        );
        ops.downloads
            .borrow_mut()
            .insert(fw_url.to_string(), Ok(fw_bytes));

        download(Some(&fx.root), &ops, DownloadRequest::default()).unwrap();

        // Tamper with /tmp/zte-ota/firmware.bin after verification (same size, flipped byte!)
        let mut tampered = vec![0x42u8; 8192];
        tampered[100] ^= 0xff;
        fs::write(fx.root.join("tmp/zte-ota/firmware.bin"), tampered).unwrap();

        let err = apply(Some(&fx.root), &ops, ApplyRequest::default()).unwrap_err();
        assert!(err.contains("SHA-256"));
        assert!(ops.flash_calls.borrow().is_empty());
        assert_eq!(OtaState::load(Some(&fx.root)).phase, Phase::Error);
    }

    #[test]
    fn low_ram_blocks_download_before_touching_tmp() {
        // 50 MiB available, 35 MiB image -> needs 83 MiB -> blocked!
        let fx = TestFixture::new(
            "lowram",
            "zte,g100p-17n3-256m",
            MTD_G100P_256M,
            50 * 1024,
            "2.0.0",
        );
        let ops = MockOtaOps::new(5000);
        let fw_url = "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/fw.bin";
        ops.manifests.borrow_mut().insert(
            crate::config::DEFAULT_MANIFEST_URL.to_string(),
            Ok(sample_manifest(
                "2.0.1",
                "zte,g100p-17n3-256m",
                "1.0",
                35 * 1024 * 1024,
                &"b".repeat(64),
                fw_url,
            )),
        );

        let err = download(Some(&fx.root), &ops, DownloadRequest::default()).unwrap_err();
        assert!(err.contains("48 MiB"));
    }

    #[test]
    fn cancel_does_not_signal_recycled_pids_and_wipes_staging() {
        let fx = TestFixture::new("cancel", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let ops = MockOtaOps::new(6000);
        fs::write(fx.root.join("tmp/zte-ota/firmware.bin.part"), b"abc").unwrap();

        let mut st = OtaState::idle(5999, None);
        st.phase = Phase::Downloading;
        st.worker_pid = Some(1234);
        st.curl_pid = Some(1235);
        st.save(Some(&fx.root)).unwrap();

        let out = parse_json(&cancel(Some(&fx.root), &ops).unwrap()).unwrap();
        assert_eq!(out.get_bool("ok"), Some(true));
        assert_eq!(out.get_str("phase"), Some("idle"));
        assert!(!fx.root.join("tmp/zte-ota/firmware.bin.part").exists());
    }

    #[test]
    fn background_check_and_download_spawn_workers_cleanly() {
        let fx = TestFixture::new("bg", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let ops = MockOtaOps::new(7000);

        let chk_bg = parse_json(
            &check(
                Some(&fx.root),
                &ops,
                CheckRequest {
                    force: true,
                    background: true,
                    channel: Some("beta".to_string()),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(chk_bg.get_bool("started"), Some(true));
        assert_eq!(chk_bg.get_u64("worker_pid"), Some(7777));
        let expected_chk: Vec<String> = ["_check-worker", "--channel", "beta", "--force"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(ops.bg_calls.borrow()[0], expected_chk);

        let dl_bg = parse_json(
            &download(
                Some(&fx.root),
                &ops,
                DownloadRequest {
                    background: true,
                    source: Some("proxy".to_string()),
                    keep_config: false,
                    is_worker: false,
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(dl_bg.get_bool("started"), Some(true));
        assert_eq!(dl_bg.get_bool("keep_config"), Some(false));
        let expected_dl: Vec<String> = ["_download-worker", "--source", "proxy", "--no-keep-config"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(ops.bg_calls.borrow()[1], expected_dl);
    }

    #[test]
    fn download_worker_handoff_resumes_cleanly_without_self_conflict() {
        let fx = TestFixture::new("handoff", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let ops = MockOtaOps::new(7100);
        let fw = vec![0x33u8; 4096];
        let sha = sha256_hex(&fw);
        let fw_url = "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/fw.bin";

        ops.manifests.borrow_mut().insert(
            crate::config::DEFAULT_MANIFEST_URL.to_string(),
            Ok(sample_manifest(
                "2.0.1",
                "zte,g100s-17n3",
                "2.0",
                fw.len() as u64,
                &sha,
                fw_url,
            )),
        );
        ops.downloads.borrow_mut().insert(fw_url.to_string(), Ok(fw));

        // Simulate parent writing handoff state with our own PID before worker executes.
        let mut st = OtaState::idle(7099, None);
        st.phase = Phase::Downloading;
        st.worker_pid = Some(std::process::id());
        st.save(Some(&fx.root)).unwrap();
        fs::create_dir_all(fx.root.join(format!("proc/{}", std::process::id()))).unwrap();

        let res = parse_json(
            &download(
                Some(&fx.root),
                &ops,
                DownloadRequest {
                    background: false,
                    source: None,
                    keep_config: true,
                    is_worker: true,
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(res.get_str("phase"), Some("ready"));
        assert_eq!(res.get_bool("ready_to_flash"), Some(true));
    }

    #[test]
    fn size_mismatch_deletes_part_and_sets_error_state() {
        let fx = TestFixture::new("badsize", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let ops = MockOtaOps::new(7200);
        let actual_bytes = vec![0x77u8; 1024];
        let sha = sha256_hex(&actual_bytes);
        let fw_url = "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/fw.bin";

        // Manifest claims 2048 bytes, server returns truncated 1024 bytes.
        ops.manifests.borrow_mut().insert(
            crate::config::DEFAULT_MANIFEST_URL.to_string(),
            Ok(sample_manifest(
                "2.0.1",
                "zte,g100s-17n3",
                "2.0",
                2048,
                &sha,
                fw_url,
            )),
        );
        ops.downloads
            .borrow_mut()
            .insert(fw_url.to_string(), Ok(actual_bytes));

        let err = download(Some(&fx.root), &ops, DownloadRequest::default()).unwrap_err();
        assert!(err.contains("size mismatch"));
        assert!(!fx.root.join("tmp/zte-ota/firmware.bin.part").exists());
        assert_eq!(OtaState::load(Some(&fx.root)).phase, Phase::Error);
    }

    #[test]
    fn min_version_gate_blocks_incompatible_old_firmware() {
        let fx = TestFixture::new("minver", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "1.5.0");
        let ops = MockOtaOps::new(7300);
        let fw_url = "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.0/fw.bin";
        let manifest = format!(
            r#"{{
              "schema": "zwrt-ota-manifest/v1",
              "generated_at": "2026-12-15T12:00:00Z",
              "channels": {{
                "stable": {{
                  "release_sequence": 300, "expires_at": 2000000000,
                  "build_id": "123456789abcdef0123456789abcdef012345678",
                  "version": "3.0.0",
                  "published_at": "2026-12-15T12:00:00Z",
                  "notes": "Major release.",
                  "min_version": "2.0.0",
                  "boards": {{
                    "zte,g100s-17n3": {{
                      "filename": "zwrt-3.0.0.bin",
                      "size": 4096,
                      "sha256": "{}",
                      "compat_version": "2.0",
                      "url": "{fw_url}"
                    }}
                  }}
                }},
                "beta": null
              }}
            }}"#,
            "c".repeat(64)
        );
        ops.manifests
            .borrow_mut()
            .insert(crate::config::DEFAULT_MANIFEST_URL.to_string(), Ok(manifest));

        let chk = parse_json(&check(Some(&fx.root), &ops, CheckRequest::default()).unwrap()).unwrap();
        assert_eq!(chk.get_bool("update_available"), Some(false));
        assert_eq!(
            chk.get("check").and_then(|c| c.get_bool("min_version_ok")),
            Some(false)
        );
        assert!(download(Some(&fx.root), &ops, DownloadRequest::default()).is_err());
    }

    #[test]
    fn beta_channel_and_custom_manifest_mode_work_end_to_end() {
        let fx = TestFixture::new("custombeta", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let ops = MockOtaOps::new(7400);
        let custom_manifest = "https://ota.internal.example/latest.json";
        let fw = vec![0x99u8; 2048];
        let sha = sha256_hex(&fw);
        let fw_url = "https://ota.internal.example/zwrt-2.1.0-rc1.bin";

        let patch = crate::json::parse_rpc_input(&format!(
            r#"{{"channel":"beta","mirror_mode":"custom","custom_manifest_url":"{custom_manifest}"}}"#
        ))
        .unwrap();
        config_set(Some(&fx.root), &ops, &patch).unwrap();

        let manifest = format!(
            r#"{{
              "schema": "zwrt-ota-manifest/v1",
              "generated_at": "2026-12-15T12:00:00Z",
              "channels": {{
                "stable": null,
                "beta": {{
                  "release_sequence": 202, "expires_at": 2000000000,
                  "build_id": "123456789abcdef0123456789abcdef012345678",
                  "version": "2.1.0-rc1",
                  "published_at": "2026-12-15T12:00:00Z",
                  "notes": "Beta preview.",
                  "min_version": "2.0.0",
                  "boards": {{
                    "zte,g100s-17n3": {{
                      "filename": "zwrt-2.1.0-rc1.bin",
                      "size": {},
                      "sha256": "{sha}",
                      "compat_version": "2.0",
                      "url": "{fw_url}"
                    }}
                  }}
                }}
              }}
            }}"#,
            fw.len()
        );
        ops.manifests
            .borrow_mut()
            .insert(custom_manifest.to_string(), Ok(manifest));
        ops.downloads.borrow_mut().insert(fw_url.to_string(), Ok(fw));

        let chk = parse_json(&check(Some(&fx.root), &ops, CheckRequest::default()).unwrap()).unwrap();
        assert_eq!(chk.get_bool("update_available"), Some(true));
        assert_eq!(chk.get_str("latest_version"), Some("2.1.0-rc1"));
        assert_eq!(
            chk.get("check").and_then(|c| c.get_str("source")),
            Some("custom")
        );

        let dl = parse_json(&download(Some(&fx.root), &ops, DownloadRequest::default()).unwrap()).unwrap();
        assert_eq!(dl.get_str("phase"), Some("ready"));
        assert_eq!(
            dl.get("state").and_then(|s| s.get_str("active_source")),
            Some("direct")
        );
    }

    #[test]
    fn invalid_signatures_expired_manifests_and_rollback_never_authorize_apply() {
        let fx = TestFixture::new("signed", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let root = Some(fx.root.as_path());
        let ops = MockOtaOps::new(100);
        let url = "https://example.org/fw.bin";
        let fw = vec![5u8; 512];
        let body = sample_manifest("2.0.2", "zte,g100s-17n3", "2.0", 512, &sha256_hex(&fw), url);
        ops.manifests.borrow_mut().insert(crate::config::DEFAULT_MANIFEST_URL.into(), Ok(body.clone()));
        ops.downloads.borrow_mut().insert(url.into(), Ok(fw));
        download(root, &ops, DownloadRequest::default()).unwrap();
        let sig = fx.root.join("tmp/zte-ota/latest.json.sig");
        fs::write(&sig, b"tampered").unwrap();
        assert!(apply(root, &ops, ApplyRequest::default()).is_err());
        fs::write(&sig, b"test-signature").unwrap();
        *ops.now.borrow_mut() = 2_000_000_000;
        assert!(apply(root, &ops, ApplyRequest::default()).is_err());
        *ops.now.borrow_mut() = 101;
        fs::write(fx.root.join("rom/etc/zwrt_sequence"), b"203").unwrap();
        assert!(apply(root, &ops, ApplyRequest::default()).is_err());
        assert!(ops.flash_calls.borrow().is_empty());
        assert!(!fx.root.join("tmp/zte-ota/handoff.json").exists());
        assert!(OtaManifest::parse(&body.replace("/v1", "/v0"), false).is_err());
        assert!(OtaManifest::parse(&body.replace("\"release_sequence\": 202,", ""), false).is_err());
        assert!(OtaManifest::parse(&body.replace("\"size\": 512", "\"size\": 67108865"), false).is_err());
    }

    #[test]
    fn exclusive_writer_and_config_update_invalidate_staged_authority() {
        let fx = TestFixture::new("config-lock", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let root = Some(fx.root.as_path());
        let ops = MockOtaOps::new(600);
        let patch = crate::json::parse_rpc_input(r#"{"channel":"beta"}"#).unwrap();
        let guard = transaction::lock(root).unwrap();
        assert!(config_set(root, &ops, &patch).is_err());
        drop(guard);
        CheckCache::default().save(root).unwrap();
        for name in ["latest.json", "latest.json.sig", "firmware.bin"] {
            fs::write(fx.root.join("tmp/zte-ota").join(name), b"stale").unwrap();
        }
        config_set(root, &ops, &patch).unwrap();
        assert_eq!(OtaConfig::load(root).channel, "beta");
        assert!(CheckCache::load(root).is_none());
        for name in ["latest.json", "latest.json.sig", "firmware.bin"] {
            assert!(!fx.root.join("tmp/zte-ota").join(name).exists());
        }
        assert!(fx.root.join("tmp/zte-ota/transaction.lock").exists());
    }

    #[test]
    fn boot_requires_new_id_rom_identity_rw_mounts_and_config_restore() {
        let fx = TestFixture::new("boot", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.1");
        let root = Some(fx.root.as_path());
        let ops = MockOtaOps::new(601);
        let plan = sample_manifest("2.0.1", "zte,g100s-17n3", "2.0", 512, &"a".repeat(64),
                                   "https://example.org/fw.bin");
        let signed = OtaManifest::parse(&plan, false).unwrap().stable.unwrap();
        let (id, _) = transaction::handoff(root, &signed, &"a".repeat(64), true).unwrap();
        let handoff = fx.root.join("tmp/zte-ota/handoff.json");
        let raw = fs::read_to_string(&handoff).unwrap();
        fs::remove_file(handoff).unwrap();
        fs::create_dir_all(fx.root.join("overlay/.zwrt")).unwrap();
        let receipt = fx.root.join("overlay/.zwrt/upgrade-receipt.json");
        fs::write(&receipt, format!("{},\"backup_verified\":true}}", raw.trim_end_matches('}'))).unwrap();
        for etc in ["rom/etc", "etc"] {
            fs::write(fx.root.join(etc).join("zwrt_build"), &signed.build_id).unwrap();
            fs::write(fx.root.join(etc).join("zwrt_sequence"), "202").unwrap();
        }
        fs::write(fx.root.join("proc/mounts"), "overlay / overlay rw 0 0\nubi0:rootfs_data /overlay ubifs rw 0 0\n").unwrap();
        fs::write(fx.root.join("tmp/zwrt-config-restored"), "ok").unwrap();
        assert!(transaction::confirm_attempt(root, &ops, false).is_err());
        assert_eq!(OtaState::load(root).phase, Phase::Idle); // early probe cannot publish terminal failure
        assert!(transaction::boot_confirm(root, &ops).is_err()); // same boot
        fs::write(fx.root.join("proc/sys/kernel/random/boot_id"), "cccccccc-cccc-cccc-cccc-cccccccccccc").unwrap();
        fs::write(fx.root.join("tmp/zwrt-config-restored"), "failed").unwrap();
        assert!(transaction::boot_confirm(root, &ops).is_err());
        fs::write(fx.root.join("tmp/zwrt-config-restored"), "ok").unwrap();
        fs::write(fx.root.join("rom/etc/zwrt_version"), "2.0.0").unwrap();
        assert!(transaction::boot_confirm(root, &ops).is_err());
        fs::write(fx.root.join("rom/etc/zwrt_version"), "2.0.1").unwrap();
        transaction::boot_confirm(root, &ops).unwrap();
        let state = OtaState::load(root);
        assert_eq!(state.phase, Phase::Confirmed);
        assert_eq!(state.transaction_id, Some(id));
        assert!(!receipt.exists());
    }

    #[test]
    fn passive_check_respects_disabled_config_while_force_overrides() {
        let fx = TestFixture::new("disabled-check", "zte,g100s-17n3", MTD_G100S_464M, 260_000, "2.0.0");
        let root = Some(fx.root.as_path());
        let ops = MockOtaOps::new(1_736_000_000);
        let mut cfg = OtaConfig::load(root);
        cfg.enabled = false;
        cfg.save(root).unwrap();

        let passive = parse_json(
            &check(root, &ops, CheckRequest { force: false, background: true, channel: None }).unwrap(),
        )
        .unwrap();
        assert_eq!(passive.get_bool("ok"), Some(true));
        assert_eq!(passive.get_bool("cached"), Some(true));
        assert_eq!(ops.fetch_calls.borrow().len(), 0);
        assert_eq!(ops.bg_calls.borrow().len(), 0);

        let fw_sha = sha256_hex(b"fw");
        let direct_manifest = crate::config::DEFAULT_MANIFEST_URL.to_string();
        ops.manifests.borrow_mut().insert(
            direct_manifest,
            Ok(sample_manifest(
                "2.0.1",
                "zte,g100s-17n3",
                "2.0",
                2,
                &fw_sha,
                "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/fw.bin",
            )),
        );
        let forced = parse_json(
            &check(root, &ops, CheckRequest { force: true, background: false, channel: None }).unwrap(),
        )
        .unwrap();
        assert_eq!(forced.get_bool("ok"), Some(true));
        assert_eq!(forced.get_bool("cached"), Some(false));
        assert_eq!(forced.get_bool("update_available"), Some(true));
        assert_eq!(ops.fetch_calls.borrow().len(), 2);
    }

}
