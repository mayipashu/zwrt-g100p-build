// SPDX-License-Identifier: GPL-2.0-only
//! One writer, signed bytes as authority, explicit handoff and post-reboot receipt.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use zte_sys::json::JsonWriter;
use crate::board::{detect_device, resolve_sysroot};
use crate::config::OtaConfig;
use crate::engine::OtaOps;
use crate::json::{parse_json, ChannelRelease, JsonValue, OtaManifest};
use crate::semver::SemVer;
use crate::sha256::is_valid_sha256_hex;
use crate::state::{atomic_write, CheckCache, OtaState, Phase, CHECK_CACHE_PATH, RUNTIME_DIR, STAGING_DIR};
use crate::transport::{MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES};

const LOCK: &str = "/tmp/zte-ota/transaction.lock";
const CANCEL: &str = "/tmp/zte-ota/cancel";
pub const HANDOFF: &str = "/tmp/zte-ota/handoff.json";
const RECEIPT: &str = "/overlay/.zwrt/upgrade-receipt.json";
const MANIFEST: &str = "/tmp/zte-ota/latest.json";
const SIGNATURE: &str = "/tmp/zte-ota/latest.json.sig";
const PUBKEY: &str = "/rom/usr/share/zte-ota/keys/release-current.pub";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// sysupgrade canonicalizes image paths before selecting online/local policy.
/// Refuse a symlink rather than allowing /tmp/zte-ota/... to turn into a local upload.
pub fn regular_image(image: &Path) -> Result<(), String> {
    if !matches!(image.to_str(), Some(crate::state::FIRMWARE_PART_PATH | crate::state::FIRMWARE_READY_PATH))
        || !fs::symlink_metadata(image).is_ok_and(|meta| meta.is_file() && meta.uid() == 0)
        || fs::canonicalize(image).map_err(|e| e.to_string())? != image {
        return Err("在线固件路径或文件类型异常".into());
    }
    Ok(())
}

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

/// Closing the file releases the lock. Never unlink this inode, including during cancellation.
pub fn lock(root: Option<&Path>) -> Result<File, String> {
    for dir in [STAGING_DIR, RUNTIME_DIR] {
        let path = resolve_sysroot(root, dir);
        fs::DirBuilder::new().mode(0o700).recursive(true).create(&path).map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !meta.is_dir() || (root.is_none() && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
            return Err("升级目录权限不安全".into());
        }
    }
    let file = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600)
        .open(resolve_sysroot(root, LOCK)).map_err(|e| e.to_string())?;
    // The just-spawned worker may run before its parent has saved the handoff PID.
    for _ in 0..20 {
        if unsafe { flock(file.as_raw_fd(), 2 | 4) } == 0 { // LOCK_EX | LOCK_NB
            return Ok(file);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(err.to_string());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err("已有升级操作正在进行，请稍后重试".into())
}

pub fn writable(root: Option<&Path>) -> Result<File, String> {
    let guard = lock(root)?;
    if resolve_sysroot(root, HANDOFF).exists() || OtaState::load(root).phase == Phase::Flashing {
        return Err("正在写入固件，无法执行其他操作".into());
    }
    Ok(guard)
}

pub fn remove(root: Option<&Path>, path: &str) -> Result<(), String> {
    match fs::remove_file(resolve_sysroot(root, path)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

pub fn invalidate(root: Option<&Path>) -> Result<(), String> {
    // Invalidate before committing settings; a crash can cause a cache miss, not stale authority.
    for path in [CHECK_CACHE_PATH, MANIFEST, SIGNATURE] {
        remove(root, path)?;
    }
    Ok(())
}

pub fn request_cancel(root: Option<&Path>) -> Result<(), String> {
    if OtaState::load(root).phase != Phase::Downloading {
        return Err("当前没有可取消的下载".into());
    }
    // Only a notification. The owning process closes its own pipe, kills and reaps its child.
    atomic_write(&resolve_sysroot(root, CANCEL), b"1").map_err(|e| e.to_string())
}
pub fn cancelled(root: Option<&Path>) -> bool {
    resolve_sysroot(root, CANCEL).exists()
}
pub fn reset_cancel(root: Option<&Path>) -> Result<(), String> {
    remove(root, CANCEL)
}

fn read(root: Option<&Path>, path: &str, max: u64) -> Result<String, String> {
    let mut data = String::new();
    File::open(resolve_sysroot(root, path)).and_then(|file| file.take(max + 1).read_to_string(&mut data))
        .map_err(|_| format!("无法读取升级凭据：{path}"))?;
    if data.is_empty() || data.len() as u64 > max {
        return Err("升级凭据长度错误".into());
    }
    Ok(data)
}

fn line(root: Option<&Path>, path: &str) -> Result<String, String> {
    Ok(read(root, path, 256)?.trim().to_string())
}

pub fn usign(body: &Path, signature: &Path) -> Result<(), String> {
    let ok = Command::new("/usr/bin/usign").args(["-V", "-p", PUBKEY, "-m"])
        .arg(body).arg("-x").arg(signature).stdin(Stdio::null())
        .stdout(Stdio::null()).stderr(Stdio::null())
        .status().map_err(|_| "无法启动签名验证".to_string())?;
    if !ok.success() {
        return Err("更新签名无效或设备未安装正式密钥".into());
    }
    Ok(())
}

pub fn fetch(root: Option<&Path>, ops: &dyn OtaOps, url: &str) -> Result<OtaManifest, String> {
    let body = ops.fetch_text(url)?;
    let signature = ops.fetch_text(&format!("{url}.sig"))?;
    if body.len() as u64 > MAX_MANIFEST_BYTES || signature.len() as u64 > MAX_SIGNATURE_BYTES {
        return Err("更新信息过大".into());
    }
    atomic_write(&resolve_sysroot(root, MANIFEST), body.as_bytes()).map_err(|e| e.to_string())?;
    atomic_write(&resolve_sysroot(root, SIGNATURE), signature.as_bytes()).map_err(|e| e.to_string())?;
    authenticated(root, ops)
}

fn authenticated(root: Option<&Path>, ops: &dyn OtaOps) -> Result<OtaManifest, String> {
    let body = read(root, MANIFEST, MAX_MANIFEST_BYTES)?;
    let _ = read(root, SIGNATURE, MAX_SIGNATURE_BYTES)?;
    ops.authenticate(&resolve_sysroot(root, MANIFEST), &resolve_sysroot(root, SIGNATURE))?;
    OtaManifest::parse(&body, ops.allow_http())
}

pub fn check_release(root: Option<&Path>, release: &ChannelRelease, now: u64) -> Result<(), String> {
    let installed = line(root, "/rom/etc/zwrt_sequence")?.parse::<u64>()
        .map_err(|_| "当前固件序号无效".to_string())?;
    let version = line(root, "/rom/etc/zwrt_version")?;
    if installed == 0 || SemVer::parse(&version).is_err() || version != line(root, "/etc/zwrt_version")?
        || release.release_sequence < installed
        || (release.release_sequence == installed &&
            (release.version != version || release.build_id != line(root, "/rom/etc/zwrt_build")?))
    {
        return Err("更新版本过旧或与当前安装记录冲突".into());
    }
    if now >= release.expires_at || (root.is_none() && now < 1_735_689_600) {
        return Err("更新信息已过期或设备时间未同步".into());
    }
    Ok(())
}

/// Cached JSON is UI data, never a trust anchor. Re-verify the exact signed bytes at
/// each privilege boundary, even if a previous invocation just verified them.
pub fn release(root: Option<&Path>, ops: &dyn OtaOps, cache: &CheckCache) -> Result<ChannelRelease, String> {
    let config = OtaConfig::load(root);
    let manifest = authenticated(root, ops)?;
    let entry = manifest.channel(&cache.channel).ok_or("此频道暂无更新")?;
    check_release(root, entry, ops.now_sec())?;
    let device = detect_device(root);
    let board = entry.boards.get(&device.board).ok_or("设备型号不匹配")?;
    if cache.channel != config.channel || cache.board != device.board
        || cache.current_version != device.current_version || cache.checked_at > ops.now_sec()
        || !config.manifest_candidates(None).iter().any(|c| c.url == cache.manifest_url)
        || cache.latest_version.as_ref() != Some(&entry.version)
        || cache.sha256.as_ref() != Some(&board.sha256) || cache.size != board.size
        || cache.filename.as_ref() != Some(&board.filename)
        || cache.download_url.as_ref() != Some(&board.url)
        || device.compat_version.as_ref() != Some(&board.compat_version)
        || cache.artifact_compat_version.as_ref() != Some(&board.compat_version)
    {
        return Err("缓存与已签名的更新信息不一致，请重新检查".into());
    }
    Ok(entry.clone())
}

pub fn target(root: Option<&Path>, ops: &dyn OtaOps, state: &OtaState) -> Result<ChannelRelease, String> {
    let cache = CheckCache::load(root).ok_or("请重新检查更新")?;
    let release = release(root, ops, &cache)?;
    let current = SemVer::parse(&cache.current_version)?;
    if current < SemVer::parse(&release.min_version)? || current >= SemVer::parse(&release.version)?
        || state.version != cache.latest_version || state.bytes_total != cache.size
        || state.expected_sha256 != cache.sha256
    {
        return Err("已下载的固件与目标版本不一致，请重新下载".into());
    }
    Ok(release)
}

fn uuid(s: &str) -> bool {
    s.len() == 36 && s.bytes().enumerate().all(|(i,b)| {
        if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
    })
}

pub fn handoff(root: Option<&Path>, release: &ChannelRelease, image_hash: &str,
               keep: bool) -> Result<(String,String), String> {
    let id = line(root, "/proc/sys/kernel/random/uuid")?;
    let boot = line(root, BOOT_ID)?;
    if !uuid(&id) || !uuid(&boot) || id == boot {
        return Err("系统启动标识无效".into());
    }
    let mut json = JsonWriter::with_capacity(512);
    json.begin_obj();
    json.kv_str("transaction_id", &id);
    json.kv_str("boot_id_before", &boot);
    json.kv_str("target_version", &release.version);
    json.kv_str("target_build_id", &release.build_id);
    json.kv_u64("release_sequence", release.release_sequence);
    json.kv_str("image_sha256", image_hash);
    json.kv_bool("keep_config", keep);
    json.end_obj();
    atomic_write(&resolve_sysroot(root, HANDOFF), json.into_string().as_bytes()).map_err(|e| e.to_string())?;
    Ok((id,boot))
}

fn check_receipt(root: Option<&Path>, receipt: &JsonValue) -> Result<(), String> {
    let boot = line(root, BOOT_ID)?;
    let before = receipt.get_str("boot_id_before").filter(|s| uuid(s)).ok_or("缺少原系统启动标识")?;
    let target = receipt.get_str("target_version").ok_or("缺少目标版本")?;
    let build = receipt.get_str("target_build_id").ok_or("缺少构建记录")?;
    let seq = receipt.get_u64("release_sequence").filter(|&v| v != 0).ok_or("缺少升级序号")?;
    let keep = receipt.get_bool("keep_config").ok_or("缺少配置恢复记录")?;
    if !uuid(&boot) || boot == before || receipt.get_str("transaction_id").filter(|s| uuid(s)).is_none()
        || !receipt.get_str("image_sha256").is_some_and(is_valid_sha256_hex)
        || build.len() != 40 || !build.bytes().all(|b| b.is_ascii_hexdigit())
        || SemVer::parse(target).is_err()
    {
        return Err("未能确认本次升级的启动记录".into());
    }
    for prefix in ["/rom/etc", "/etc"] {
        if target != line(root, &format!("{prefix}/zwrt_version"))?
            || build != line(root, &format!("{prefix}/zwrt_build"))?
            || seq.to_string() != line(root, &format!("{prefix}/zwrt_sequence"))? {
            return Err("设备未进入预期的新固件".into());
        }
    }
    let mounts = read(root, "/proc/mounts", 65536)?;
    let mounted = |point: &str, kind: &str| mounts.lines().any(|row| {
        let mut parts = row.split_whitespace().skip(1);
        parts.next() == Some(point) && parts.next() == Some(kind)
            && parts.next().is_some_and(|opts| opts.split(',').any(|s| s == "rw"))
    });
    if !mounted("/overlay", "ubifs") || !mounted("/", "overlay") {
        return Err("新系统的配置存储区未正常挂载".into());
    }
    if keep && (receipt.get_bool("backup_verified") != Some(true) ||
                line(root, "/tmp/zwrt-config-restored")? != "ok") {
        return Err("新固件已启动，但原有配置未确认恢复".into());
    }
    // Confirm that the management plane has actually registered, not merely that an HTTP port answers.
    if root.is_none() {
        for object in ["luci.zte-ota", "zte.pon"] {
            let status = Command::new("/bin/ubus").args(["-t", "3", "list", object])
                .stdin(Stdio::null()).stderr(Stdio::null()).output().map_err(|e| e.to_string())?;
            if !status.status.success() || String::from_utf8_lossy(&status.stdout).trim() != object {
                return Err("管理服务尚未就绪".into());
            }
        }
    }
    Ok(())
}

pub fn boot_confirm(root: Option<&Path>, ops: &dyn OtaOps) -> Result<String, String> {
    confirm_attempt(root, ops, true)
}

pub fn confirm_attempt(root: Option<&Path>, ops: &dyn OtaOps, final_attempt: bool) -> Result<String, String> {
    let _guard = writable(root)?;
    if !matches!(OtaState::load(root).phase, Phase::Idle | Phase::Error | Phase::Confirmed) {
        return Err("当前已有新的升级任务".into());
    }
    let receipt = parse_json(&read(root, RECEIPT, 4096)?)?;
    let mut state = OtaState::idle(ops.now_sec(), None);
    state.transaction_id = receipt.get_str("transaction_id").map(str::to_owned);
    state.version = receipt.get_str("target_version").map(str::to_owned);
    match check_receipt(root, &receipt) {
        Ok(()) => {
            state.phase = Phase::Confirmed;
            state.message = Some("新固件已启动，升级确认完成".into());
            state.save(root).map_err(|e| e.to_string())?;
            remove(root, RECEIPT)?;
            Ok(state.to_json())
        }
        // Early rcS probes are not terminal failures. A client must not stop
        // waiting just because rpcd is still bringing up its objects.
        Err(e) if !final_attempt => Err(e),
        Err(e) => {
            state.phase = Phase::Error;
            state.error = Some(e.clone());
            state.save(root).map_err(|e| e.to_string())?;
            Err(e)
        }
    }
}

/// A short-lived child lets rpcd acknowledge the transaction before sysupgrade
/// tears down management. An early sysupgrade failure must not leave a stuck lockout.
pub fn launch_flash(id: &str, ops: &dyn OtaOps) -> Result<String, String> {
    use crate::state::FIRMWARE_READY_PATH;

    let _guard = lock(None)?;
    let mut state = OtaState::load(None);
    if !uuid(id) || state.phase != Phase::Flashing || state.transaction_id.as_deref() != Some(id) {
        return Err("当前没有匹配的升级事务".into());
    }
    let result = (|| -> Result<(), String> {
        let plan = parse_json(&read(None, HANDOFF, 4096)?)?;
        let signed = target(None, ops, &state)?;
        if plan.get_str("transaction_id") != Some(id)
            || plan.get_str("target_version") != Some(signed.version.as_str())
            || plan.get_str("target_build_id") != Some(signed.build_id.as_str())
            || plan.get_u64("release_sequence") != Some(signed.release_sequence)
            || plan.get_bool("keep_config") != Some(state.keep_config)
            || plan.get_str("image_sha256") != state.expected_sha256.as_deref() {
            return Err("升级凭据已发生变化".into());
        }
        thread::sleep(Duration::from_secs(2));
        check_release(None, &signed, ops.now_sec())?;
        regular_image(Path::new(FIRMWARE_READY_PATH))?;
        let mut cmd = Command::new("/sbin/sysupgrade");
        if !state.keep_config {
            cmd.arg("-n");
        }
        let status = cmd.arg(FIRMWARE_READY_PATH).stdin(Stdio::null())
            .stdout(Stdio::null()).stderr(Stdio::null()).status().map_err(|e| e.to_string())?;
        if !status.success() {
            return Err("系统未能接管升级，请检查固件和配置备份".into());
        }
        Ok(())
    })();
    if let Err(reason) = result {
        state.phase = Phase::Error;
        state.error = Some(reason.clone());
        state.updated_at = ops.now_sec();
        state.save(None).map_err(|e| e.to_string())?;
        remove(None, HANDOFF)?;
        return Err(reason);
    }
    Ok(state.to_json())
}
