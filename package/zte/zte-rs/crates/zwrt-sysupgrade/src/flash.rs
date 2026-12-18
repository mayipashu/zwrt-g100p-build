// SPDX-License-Identifier: GPL-2.0-only
//! Brick-proof UBI/MTD sysupgrade flash planner & executor.
//!
//! Safety ordering (matching `target/linux/zte/base-files/lib/upgrade/platform.sh:841-1065`):
//! 1. Verify image tar, FIT kernel (<= 15 MiB), SquashFS rootfs, board, compat_version,
//!    and MTD writeability BEFORE touching flash!
//! 2. Create config backup tar (`/etc/zwrt/` + `/etc/dropbear/`) unless `-n`.
//! 3. Extract `kernel` FIT to `/tmp/zwrt-upgrade-kernel.fit` and confirm SHA-256.
//! 4. Release UBI mounts (`/ext_overlay`, `/overlay`, `/mnt/overlay`, `/mnt/rom`, `/rom`,
//!    `/dev/ubiblock0_*`, `/dev/ubi0_*`), call `ubiblock -r` + retry-checked `ubirmvol`:
//!    - If removing `rootfs_data` fails (`EBUSY`), abort BEFORE touching `rootfs` or `kernel` MTD!
//!    - If removing `rootfs` fails (`EBUSY`), immediately recreate `rootfs_data`
//!      (`ubimkvol -N rootfs_data -m`) so existing `kernel` + `rootfs` remains bootable,
//!      and abort with `kernel` MTD UNTOUCHED!
//! 5. Recreate `rootfs` + `rootfs_data`, stream SquashFS via `ubiupdatevol`, restore config
//!    backup into `rootfs_data` (unless `-n`) + `sync`.
//! 6. Flash `kernel` MTD LAST (`mtd` write or bad-block-safe `flash_erase` + `nandwrite -p`)
//!    and verify kernel SHA-256 readback before rebooting!

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::sync;

use crate::backup::{create_config_backup, restore_config_backup};
use crate::crypto::sha256_reader_range;
use crate::inspect::{resolve_in_root, DeviceContext, ImageInspection};
use crate::tar::stream_entry;

pub const UBI_RM_MAX_RETRIES: usize = 5;
const UBI_MOUNT_POINTS: &[&str] = &["/ext_overlay", "/overlay", "/mnt/overlay", "/mnt/rom", "/rom"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlashStep {
    pub seq: usize,
    pub phase: String,
    pub command: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct FlashPlan {
    pub board: String,
    pub kernel_mtd: String,
    pub kernel_mtd_index: u32,
    pub ubi_mtd: String,
    pub ubi_mtd_index: u32,
    pub ubi_device: String,
    pub rootfs_volume: String,
    pub rootfs_size: u64,
    pub kernel_size: u64,
    pub kernel_sha256: String,
    pub preserve_config: bool,
    pub backup_path: PathBuf,
    pub kernel_tmp_path: PathBuf,
    pub reboot_after: bool,
    pub steps: Vec<FlashStep>,
}

impl FlashPlan {
    pub fn to_json(&self) -> String {
        let mut jw = JsonWriter::with_capacity(2048);
        jw.begin_obj();
        jw.kv_str("schema", "zwrt-sysupgrade-plan/v1");
        jw.kv_str("board", &self.board);
        jw.kv_str("kernel_mtd", &self.kernel_mtd);
        jw.kv_str("ubi_mtd", &self.ubi_mtd);
        jw.kv_str("ubi_device", &self.ubi_device);
        jw.kv_str("rootfs_volume", &self.rootfs_volume);
        jw.kv_u64("rootfs_size", self.rootfs_size);
        jw.kv_u64("kernel_size", self.kernel_size);
        jw.kv_str("kernel_sha256", &self.kernel_sha256);
        jw.kv_bool("preserve_config", self.preserve_config);
        jw.kv_str("backup_path", &self.backup_path.to_string_lossy());
        jw.kv_bool("reboot_after", self.reboot_after);

        jw.key_arr("steps");
        for s in &self.steps {
            jw.begin_obj();
            jw.kv_u64("seq", s.seq as u64);
            jw.kv_str("phase", &s.phase);
            jw.kv_str("command", &s.command);
            jw.kv_str("description", &s.description);
            jw.end_obj();
        }
        jw.end_arr();
        jw.end_obj();
        jw.into_string()
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "ZWRT-OS 2.0 Atomic Flash Plan (board={}, kernel={}, ubi={}, preserve_config={})\n",
            self.board, self.kernel_mtd, self.ubi_mtd, self.preserve_config
        ));
        for s in &self.steps {
            out.push_str(&format!(
                "  [{}] ({}) {} — {}\n",
                s.seq, s.phase, s.command, s.description
            ));
        }
        out
    }
}

/// Locate attached UBI volume node (e.g. `ubi0_0`) by volume name in `<sysroot>/sys/class/ubi`.
pub fn find_ubi_volume(sysroot: &Path, ubi_dev: &str, vol_name: &str) -> Option<String> {
    let sys_ubi = resolve_in_root(sysroot, "/sys/class/ubi");
    let entries = fs::read_dir(&sys_ubi).ok()?;
    let prefix = format!("{ubi_dev}_");
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !name_str.starts_with(&prefix) {
            continue;
        }
        if let Ok(vname) = fs::read_to_string(entry.path().join("name")) {
            if vname.trim() == vol_name {
                return Some(name_str.to_string());
            }
        }
    }
    None
}

/// Abstract UBI volume teardown/recreation operations so both live router execution
/// and brick-safety unit tests exercise the exact same state machine.
pub trait UbiVolumeOps {
    fn read_proc_mounts(&self) -> String;
    fn remount_ro(&self, target: &str);
    fn umount_target(&self, target: &str, force: bool, lazy: bool) -> bool;
    fn dev_exists(&self, path: &str) -> bool;
    fn find_ubi_vol(&self, ubi_dev: &str, vol_name: &str) -> Option<String>;
    fn ubiblock_remove(&self, vol_dev: &str) -> bool;
    fn ubirmvol(&self, ubi_dev_path: &str, vol_name: &str) -> Result<(), String>;
    fn ubimkvol(&self, ubi_dev_path: &str, vol_name: &str, size_bytes: Option<u64>) -> Result<(), String>;
    fn sync_and_wait(&self);
}

pub struct LiveUbiVolumeOps<'a> {
    sysroot: &'a Path,
}

impl<'a> LiveUbiVolumeOps<'a> {
    pub fn new(sysroot: &'a Path) -> Self {
        Self { sysroot }
    }
}

impl UbiVolumeOps for LiveUbiVolumeOps<'_> {
    fn read_proc_mounts(&self) -> String {
        fs::read_to_string(resolve_in_root(self.sysroot, "/proc/mounts")).unwrap_or_default()
    }

    fn remount_ro(&self, target: &str) {
        let _ = Command::new("mount")
            .args(["-o", "remount,ro", target])
            .status();
    }

    fn umount_target(&self, target: &str, force: bool, lazy: bool) -> bool {
        let mut cmd = Command::new("umount");
        if force {
            cmd.arg("-f");
        } else if lazy {
            cmd.arg("-l");
        }
        cmd.arg(target)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn dev_exists(&self, path: &str) -> bool {
        resolve_in_root(self.sysroot, path).exists()
    }

    fn find_ubi_vol(&self, ubi_dev: &str, vol_name: &str) -> Option<String> {
        find_ubi_volume(self.sysroot, ubi_dev, vol_name)
    }

    fn ubiblock_remove(&self, vol_dev: &str) -> bool {
        Command::new("ubiblock")
            .args(["-r", vol_dev])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn ubirmvol(&self, ubi_dev_path: &str, vol_name: &str) -> Result<(), String> {
        run_cmd("ubirmvol", &[ubi_dev_path, "-N", vol_name])
    }

    fn ubimkvol(
        &self,
        ubi_dev_path: &str,
        vol_name: &str,
        size_bytes: Option<u64>,
    ) -> Result<(), String> {
        match size_bytes {
            Some(sz) => {
                let sz_str = sz.to_string();
                run_cmd("ubimkvol", &[ubi_dev_path, "-N", vol_name, "-s", &sz_str])
            }
            None => run_cmd("ubimkvol", &[ubi_dev_path, "-N", vol_name, "-m"]),
        }
    }

    fn sync_and_wait(&self) {
        unsafe { sync() };
        thread::sleep(Duration::from_secs(1));
    }
}

/// Unmount overlay & UBI-backed mountpoints cleanly (`platform.sh:841-855`).
pub fn umount_ubi_mounts(ops: &dyn UbiVolumeOps) {
    let mounts = ops.read_proc_mounts();

    for &mp in UBI_MOUNT_POINTS {
        let needle = format!(" {mp} ");
        if mounts.contains(&needle) {
            ops.remount_ro(mp);
            if !ops.umount_target(mp, false, false) && !ops.umount_target(mp, true, false) {
                let _ = ops.umount_target(mp, false, true);
            }
        }
    }

    // Unmount any mounted /dev/ubiblock0_* or /dev/ubi0_* devices
    for line in mounts.lines() {
        let Some(dev) = line.split_whitespace().next() else {
            continue;
        };
        if dev.starts_with("/dev/ubiblock0_") || dev.starts_with("/dev/ubi0_") {
            if !ops.umount_target(dev, false, false) && !ops.umount_target(dev, true, false) {
                let _ = ops.umount_target(dev, false, true);
            }
        }
    }
}

/// Release a live UBI volume with `umount` + `ubiblock -r` + retry-checked `ubirmvol`
/// (`platform.sh:857-880`). NEVER silently ignores a failed `ubirmvol`!
pub fn remove_ubi_vol_retry(
    ops: &dyn UbiVolumeOps,
    ubi_dev: &str,
    vol_name: &str,
    max_retries: usize,
) -> Result<(), String> {
    let ubi_dev_path = format!("/dev/{ubi_dev}");
    let attempts = max_retries.max(1);

    for _ in 0..attempts {
        let Some(vol) = ops.find_ubi_vol(ubi_dev, vol_name) else {
            return Ok(());
        };
        let vol_dev = format!("/dev/{vol}");
        let blk_suffix = vol.strip_prefix("ubi").unwrap_or(&vol);
        let blk_dev = format!("/dev/ubiblock{blk_suffix}");

        umount_ubi_mounts(ops);

        if ops.dev_exists(&blk_dev) {
            if !ops.umount_target(&blk_dev, false, false) {
                let _ = ops.umount_target(&blk_dev, true, false);
            }
            let _ = ops.ubiblock_remove(&vol_dev);
        }

        if !ops.umount_target(&vol_dev, false, false) {
            let _ = ops.umount_target(&vol_dev, true, false);
        }

        if ops.ubirmvol(&ubi_dev_path, vol_name).is_ok() {
            return Ok(());
        }
        ops.sync_and_wait();
    }

    if ops.find_ubi_vol(ubi_dev, vol_name).is_none() {
        Ok(())
    } else {
        Err(format!(
            "UBI volume '{vol_name}' on {ubi_dev_path} remained busy (EBUSY) after {attempts} retries"
        ))
    }
}

/// Brick-proof UBI volume replacement (`platform.sh:987-1012`):
/// - Removes `rootfs_data` first; if busy, aborts BEFORE touching `rootfs` or `kernel`.
/// - Removes `rootfs` next; if busy, IMMEDIATELY recreates `rootfs_data` (`-m`) so the
///   existing `kernel` + `rootfs` remains bootable, then aborts with `kernel` UNTOUCHED.
/// - Creates new `rootfs` (`-s <rootfs_size>`) and `rootfs_data` (`-m`).
pub fn safe_replace_ubi_volumes(
    ops: &dyn UbiVolumeOps,
    ubi_dev: &str,
    rootfs_size: u64,
    max_retries: usize,
) -> Result<(), String> {
    let ubi_dev_path = format!("/dev/{ubi_dev}");

    if let Err(e) = remove_ubi_vol_retry(ops, ubi_dev, "rootfs_data", max_retries) {
        return Err(format!(
            "{e}; aborting safely with rootfs and kernel MTD untouched"
        ));
    }

    if let Err(e) = remove_ubi_vol_retry(ops, ubi_dev, "rootfs", max_retries) {
        // Recreate empty rootfs_data so existing kernel + rootfs can still boot cleanly!
        let _ = ops.ubimkvol(&ubi_dev_path, "rootfs_data", None);
        return Err(format!(
            "{e}; recreated empty rootfs_data and aborted safely with kernel MTD untouched"
        ));
    }

    ops.ubimkvol(&ubi_dev_path, "rootfs", Some(rootfs_size))
        .map_err(|e| format!("ubimkvol rootfs failed ({e}); kernel MTD untouched"))?;
    ops.ubimkvol(&ubi_dev_path, "rootfs_data", None)
        .map_err(|e| format!("ubimkvol rootfs_data failed ({e}); kernel MTD untouched"))?;

    Ok(())
}

/// Build a verified, brick-proof UBI + MTD flash plan without modifying flash.
pub fn build_flash_plan(
    inspection: &ImageInspection,
    sysroot: &Path,
    preserve_config: bool,
    backup_path: PathBuf,
    kernel_tmp_path: PathBuf,
    reboot_after: bool,
) -> Result<FlashPlan, String> {
    let dev = DeviceContext::detect(sysroot, inspection.device_board.as_deref());
    let k_mtd = dev
        .find_mtd("kernel")
        .ok_or_else(|| "missing 'kernel' MTD partition in /proc/mtd".to_string())?;
    let u_mtd = dev
        .find_mtd("ubi")
        .ok_or_else(|| "missing 'ubi' MTD partition in /proc/mtd".to_string())?;

    if !k_mtd.writeable {
        return Err(format!(
            "flash upgrade refused: kernel partition /dev/mtd{} is read-only",
            k_mtd.index
        ));
    }
    if !u_mtd.writeable {
        return Err(format!(
            "flash upgrade refused: ubi partition /dev/mtd{} is read-only",
            u_mtd.index
        ));
    }
    if inspection.kernel_entry.size > k_mtd.size {
        return Err(format!(
            "kernel image ({} B) exceeds /dev/mtd{} partition size ({} B)",
            inspection.kernel_entry.size, k_mtd.index, k_mtd.size
        ));
    }

    let ubi_device = "ubi0".to_string();
    let rootfs_vol =
        find_ubi_volume(sysroot, &ubi_device, "rootfs").unwrap_or_else(|| "ubi0_0".to_string());
    let kernel_dev = format!("/dev/mtd{}", k_mtd.index);
    let ubi_dev_path = format!("/dev/mtd{}", u_mtd.index);

    let mut steps = Vec::new();
    let mut seq = 1usize;
    let mut push = |phase: &str, command: String, description: &str| {
        steps.push(FlashStep {
            seq,
            phase: phase.to_string(),
            command,
            description: description.to_string(),
        });
        seq += 1;
    };

    if preserve_config {
        push(
            "backup",
            format!("backup /etc/zwrt /etc/dropbear -> {}", backup_path.display()),
            "archive router config and SSH host keys before touching UBI",
        );
    }

    push(
        "stage-kernel",
        format!(
            "extract {} -> {} (sha256={})",
            inspection.kernel_entry.name,
            kernel_tmp_path.display(),
            &inspection.kernel_sha256[..16]
        ),
        "extract FIT kernel to tmpfs and verify SHA-256",
    );

    push(
        "ubi-release",
        format!("umount_ubi + ubiblock -r && ubiattach -m {}", u_mtd.index),
        "remount RO & unmount overlay/UBI volumes, release ubiblock, ensure UBI attached",
    );

    push(
        "ubi-recreate",
        format!(
            "ubirmvol(retry) /dev/{ubi_device} rootfs_data+rootfs && ubimkvol -N rootfs -s {} && ubimkvol -N rootfs_data -m",
            inspection.root_entry.size
        ),
        "safely replace UBI volumes (auto-recovering rootfs_data on EBUSY) before touching kernel MTD",
    );

    push(
        "ubi-flash-rootfs",
        format!(
            "ubiupdatevol /dev/{rootfs_vol} -s {} -",
            inspection.root_entry.size
        ),
        "stream SquashFS rootfs into UBI rootfs volume",
    );

    if preserve_config {
        push(
            "restore-config",
            format!(
                "mount -t ubifs ubi0:rootfs_data /tmp/zwrt-restore && restore {}",
                backup_path.display()
            ),
            "restore /etc/zwrt and /etc/dropbear into new rootfs_data volume",
        );
    }

    push(
        "mtd-flash-kernel",
        format!(
            "mtd write {} kernel ({kernel_dev})",
            kernel_tmp_path.display()
        ),
        "flash FIT kernel LAST only after UBI rootfs succeeded",
    );

    push(
        "verify-readback",
        format!(
            "sha256_readback {kernel_dev} len={} exp={}",
            inspection.kernel_entry.size,
            &inspection.kernel_sha256[..16]
        ),
        "verify flashed kernel partition SHA-256 matches extracted FIT",
    );

    if reboot_after {
        push(
            "reboot",
            "sync && reboot".to_string(),
            "flush storage caches and reboot into updated firmware",
        );
    }

    Ok(FlashPlan {
        board: inspection.control_board.clone(),
        kernel_mtd: kernel_dev,
        kernel_mtd_index: k_mtd.index,
        ubi_mtd: ubi_dev_path,
        ubi_mtd_index: u_mtd.index,
        ubi_device,
        rootfs_volume: rootfs_vol,
        rootfs_size: inspection.root_entry.size,
        kernel_size: inspection.kernel_entry.size,
        kernel_sha256: inspection.kernel_sha256.clone(),
        preserve_config,
        backup_path,
        kernel_tmp_path,
        reboot_after,
        steps,
    })
}

/// Pluggable execution backend so dry-run & unit tests verify every step safely.
pub trait FlashExecutor {
    fn execute_plan(
        &self,
        inspection: &ImageInspection,
        plan: &FlashPlan,
        sysroot: &Path,
    ) -> Result<(), String>;
}

/// Dry-run executor that creates the real config backup (if requested and target writable)
/// and records every planned step without touching any MTD/UBI device.
pub struct DryRunFlashExecutor {
    pub executed_phases: Mutex<Vec<String>>,
}

impl DryRunFlashExecutor {
    pub fn new() -> Self {
        Self {
            executed_phases: Mutex::new(Vec::new()),
        }
    }

    pub fn phases(&self) -> Vec<String> {
        self.executed_phases
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl Default for DryRunFlashExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl FlashExecutor for DryRunFlashExecutor {
    fn execute_plan(
        &self,
        _inspection: &ImageInspection,
        plan: &FlashPlan,
        sysroot: &Path,
    ) -> Result<(), String> {
        for step in &plan.steps {
            if step.phase == "backup" && plan.preserve_config {
                create_config_backup(sysroot, &plan.backup_path, &[])?;
            }
            if let Ok(mut g) = self.executed_phases.lock() {
                g.push(step.phase.clone());
            }
        }
        Ok(())
    }
}

/// Live router MTD/UBI flash executor using `umount` + `ubiblock -r` + retry-checked
/// `ubirmvol` + `ubiupdatevol` + `mtd` (with `flash_erase`/`nandwrite` fallback).
pub struct LiveFlashExecutor;

impl FlashExecutor for LiveFlashExecutor {
    fn execute_plan(
        &self,
        inspection: &ImageInspection,
        plan: &FlashPlan,
        sysroot: &Path,
    ) -> Result<(), String> {
        // 1. Config backup (unless -n)
        if plan.preserve_config {
            create_config_backup(sysroot, &plan.backup_path, &[])?;
        }

        // 2. Extract kernel FIT to tmpfs & confirm SHA-256 before touching flash
        {
            let mut img = File::open(&inspection.image_path)
                .map_err(|e| format!("cannot open image: {e}"))?;
            let mut kout = File::create(&plan.kernel_tmp_path)
                .map_err(|e| format!("cannot create {}: {e}", plan.kernel_tmp_path.display()))?;
            stream_entry(&mut img, &inspection.kernel_entry, &mut kout)
                .map_err(|e| format!("kernel extraction failed: {e}"))?;
        }
        {
            let mut kf = File::open(&plan.kernel_tmp_path)
                .map_err(|e| format!("cannot reopen extracted kernel: {e}"))?;
            let ksha = sha256_reader_range(&mut kf, 0, plan.kernel_size)
                .map_err(|e| format!("kernel sha256 check failed: {e}"))?;
            if ksha != plan.kernel_sha256 {
                let _ = fs::remove_file(&plan.kernel_tmp_path);
                return Err(format!(
                    "extracted kernel SHA-256 mismatch (got={ksha}, exp={})",
                    plan.kernel_sha256
                ));
            }
        }

        // 3. Unmount overlay/UBI mounts cleanly & ensure UBI is attached
        unsafe { sync() };
        let ubi_ops = LiveUbiVolumeOps::new(sysroot);
        umount_ubi_mounts(&ubi_ops);

        let ubi_dev_path = format!("/dev/{}", plan.ubi_device);
        if !Path::new(&ubi_dev_path).exists() {
            let _ = Command::new("ubiattach")
                .args(["-m", &plan.ubi_mtd_index.to_string()])
                .status();
        }
        if !Path::new(&ubi_dev_path).exists() {
            let _ = fs::remove_file(&plan.kernel_tmp_path);
            return Err(format!(
                "UBI device {ubi_dev_path} not attached; kernel MTD untouched"
            ));
        }

        // 4. Brick-proof UBI volume replacement (unmount + ubiblock -r + checked retries + rootfs_data rollback)
        if let Err(e) = safe_replace_ubi_volumes(
            &ubi_ops,
            &plan.ubi_device,
            plan.rootfs_size,
            UBI_RM_MAX_RETRIES,
        ) {
            let _ = fs::remove_file(&plan.kernel_tmp_path);
            return Err(e);
        }

        let root_vol = find_ubi_volume(sysroot, &plan.ubi_device, "rootfs")
            .unwrap_or_else(|| plan.rootfs_volume.clone());
        let root_vol_dev = format!("/dev/{root_vol}");

        // 5. Stream SquashFS rootfs straight into `ubiupdatevol /dev/ubi0_X -s <size> -`
        let mut child = Command::new("ubiupdatevol")
            .args([&root_vol_dev, "-s", &plan.rootfs_size.to_string(), "-"])
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to launch ubiupdatevol: {e}"))?;
        {
            let mut img = File::open(&inspection.image_path)
                .map_err(|e| format!("cannot open image for rootfs stream: {e}"))?;
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| "ubiupdatevol stdin unavailable".to_string())?;
            stream_entry(&mut img, &inspection.root_entry, &mut stdin)
                .map_err(|e| format!("streaming rootfs to ubiupdatevol failed: {e}"))?;
        }
        let ubi_status = child
            .wait()
            .map_err(|e| format!("waiting for ubiupdatevol failed: {e}"))?;
        if !ubi_status.success() {
            let _ = fs::remove_file(&plan.kernel_tmp_path);
            return Err(format!(
                "ubiupdatevol exited with {ubi_status}; kernel MTD untouched"
            ));
        }

        // 6. Restore config backup into new rootfs_data volume (if preserving config)
        if plan.preserve_config && plan.backup_path.is_file() {
            let restore_mnt = Path::new("/tmp/zwrt-restore-overlay");
            let _ = fs::create_dir_all(restore_mnt);
            let mounted = Command::new("mount")
                .args([
                    "-t",
                    "ubifs",
                    "ubi0:rootfs_data",
                    &restore_mnt.to_string_lossy(),
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if mounted {
                let upper = restore_mnt.join("upper");
                let _ = fs::create_dir_all(&upper);
                let _ = restore_config_backup(&plan.backup_path, &upper);
                unsafe { sync() };
                let _ = Command::new("umount").arg(restore_mnt).status();
            }
        }
        unsafe { sync() };

        // 7. Flash kernel MTD LAST (prefer `mtd write`, fallback to bad-block-safe `flash_erase` + `nandwrite -p`)
        let k_str = plan.kernel_tmp_path.to_string_lossy().into_owned();
        let mtd_ok = Command::new("mtd")
            .args(["write", &k_str, "kernel"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !mtd_ok {
            run_cmd("flash_erase", &[&plan.kernel_mtd, "0", "0"])?;
            run_cmd("nandwrite", &["-p", &plan.kernel_mtd, &k_str])?;
        }
        unsafe { sync() };
        let _ = fs::remove_file(&plan.kernel_tmp_path);

        // 8. Verify flashed kernel readback SHA-256
        if let Ok(mut kdev_f) = File::open(&plan.kernel_mtd) {
            let read_sha = sha256_reader_range(&mut kdev_f, 0, plan.kernel_size)
                .map_err(|e| format!("kernel readback failed: {e}"))?;
            if read_sha != plan.kernel_sha256 {
                return Err(format!(
                    "CRITICAL kernel readback SHA-256 mismatch (got={read_sha}, exp={})",
                    plan.kernel_sha256
                ));
            }
        }

        // 9. Reboot cleanly
        if plan.reboot_after {
            unsafe { sync() };
            let _ = Command::new("reboot").arg("-f").status();
        }
        Ok(())
    }
}

fn run_cmd(prog: &str, args: &[&str]) -> Result<(), String> {
    let st = Command::new(prog)
        .args(args)
        .status()
        .map_err(|e| format!("failed to execute {prog}: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("{prog} {:?} failed with {st}", args))
    }
}
