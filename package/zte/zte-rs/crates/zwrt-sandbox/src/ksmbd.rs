// SPDX-License-Identifier: GPL-2.0-only
//! USB block hotplug `ksmbd` zero-RAM-when-idle controller.
//!
//! Guarantees:
//! - 0 B RAM when zero USB storage devices are mounted (`ksmbd.mountd` stopped,
//!   `ksmbd.ko` unloaded, runtime config removed).
//! - Automatically loads `ksmbd.ko`, generates `/run/zwrt/ksmbd.conf`, and starts
//!   `ksmbd.mountd` bounded inside `apps-optional/ksmbd` when a USB disk attaches.
//! - Cleanly removes shares, unmounts, stops `ksmbd.mountd`, and unloads `ksmbd.ko`
//!   when the final USB disk ejects.

use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::raw::{c_char, c_long};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{
    close, kill, open, EEXIST, EINVAL, ENOENT, O_CLOEXEC, O_NONBLOCK, O_RDONLY, SIGTERM,
};

use crate::apps::is_pid_alive;
use crate::cgroup::{AppCgroupLimits, CgroupFortress};

#[cfg(target_arch = "aarch64")]
const SYS_FINIT_MODULE: c_long = 273;
#[cfg(target_arch = "aarch64")]
const SYS_DELETE_MODULE: c_long = 106;

#[cfg(target_arch = "x86_64")]
const SYS_FINIT_MODULE: c_long = 313;
#[cfg(target_arch = "x86_64")]
const SYS_DELETE_MODULE: c_long = 176;

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const SYS_FINIT_MODULE: c_long = 273;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const SYS_DELETE_MODULE: c_long = 106;

extern "C" {
    fn syscall(num: c_long, ...) -> c_long;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbShare {
    pub dev: String,
    pub share_name: String,
    pub mountpoint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsmbdState {
    pub active: bool,
    pub module_loaded: bool,
    pub daemon_pid: Option<i32>,
    pub ram_bytes: u64,
    pub shares: Vec<UsbShare>,
}

impl KsmbdState {
    pub fn to_json(&self) -> String {
        let mut jw = JsonWriter::with_capacity(512);
        jw.begin_obj();
        jw.kv_str("schema", "zwrt-ksmbd/v1");
        jw.kv_str("state", if self.active { "active" } else { "idle" });
        jw.kv_bool("active", self.active);
        jw.kv_bool("module_loaded", self.module_loaded);
        match self.daemon_pid {
            Some(p) => jw.kv_i64("daemon_pid", p as i64),
            None => jw.kv_null("daemon_pid"),
        }
        jw.kv_u64("ram_bytes", self.ram_bytes);
        jw.key_arr("shares");
        for sh in &self.shares {
            jw.begin_obj();
            jw.kv_str("dev", &sh.dev);
            jw.kv_str("share_name", &sh.share_name);
            jw.kv_str("mountpoint", &sh.mountpoint);
            jw.end_obj();
        }
        jw.end_arr();
        jw.end_obj();
        jw.into_string()
    }
}

/// Abstract kernel/daemon operations for `ksmbd` so tests can verify the complete
/// zero-RAM lifecycle deterministically without needing root or a real USB stick.
pub trait KsmbdOps {
    fn mount_device(&self, dev: &str, mountpoint: &Path) -> io::Result<()>;
    fn umount_path(&self, mountpoint: &Path) -> io::Result<()>;
    fn load_ksmbd_module(&self) -> io::Result<()>;
    fn unload_ksmbd_module(&self) -> io::Result<()>;
    fn is_ksmbd_module_loaded(&self) -> bool;
    fn start_mountd(&self, conf_path: &Path, fortress: &CgroupFortress) -> io::Result<i32>;
    fn reload_mountd(&self, pid: i32) -> io::Result<()>;
    fn stop_mountd(&self, pid: i32) -> io::Result<()>;
    fn daemon_ram_bytes(&self, pid: i32) -> u64;
}

/// Live Linux implementation driving `ksmbd.ko` + `ksmbd.mountd`.
pub struct LiveKsmbdOps;

impl KsmbdOps for LiveKsmbdOps {
    fn mount_device(&self, dev: &str, mountpoint: &Path) -> io::Result<()> {
        fs::create_dir_all(mountpoint)?;
        let st = Command::new("mount")
            .args([dev, &mountpoint.to_string_lossy()])
            .status()?;
        if st.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "mount {dev} -> {} failed",
                mountpoint.display()
            )))
        }
    }

    fn umount_path(&self, mountpoint: &Path) -> io::Result<()> {
        let st = Command::new("umount")
            .arg(mountpoint)
            .status()?;
        if st.success() {
            Ok(())
        } else {
            let _ = Command::new("umount").args(["-l"]).arg(mountpoint).status();
            Ok(())
        }
    }

    fn load_ksmbd_module(&self) -> io::Result<()> {
        if self.is_ksmbd_module_loaded() {
            return Ok(());
        }
        // Recursively load ELF .modinfo depends= prerequisites (libmd5, libarc4,
        // oid_registry, nls_ucs2_utils, smb_compress, libsha512, asn1_decoder, etc.)
        // before ksmbd.ko so zero-modprobe minimal rootfs works cleanly.
        let mut loaded = HashSet::new();
        let mut visiting = HashSet::new();
        if load_ko_recursive(Path::new("/lib/modules"), "ksmbd", &mut loaded, &mut visiting).is_ok()
        {
            return Ok(());
        }
        // Fallback to modprobe if available
        let ok = Command::new("modprobe")
            .arg("ksmbd")
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(ENOENT))
        }
    }

    fn unload_ksmbd_module(&self) -> io::Result<()> {
        if !self.is_ksmbd_module_loaded() {
            return Ok(());
        }
        let c_name = CString::new("ksmbd").unwrap();
        let rc = unsafe {
            syscall(
                SYS_DELETE_MODULE,
                c_name.as_ptr(),
                O_NONBLOCK as c_long,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let _ = Command::new("rmmod").arg("ksmbd").status();
        Ok(())
    }

    fn is_ksmbd_module_loaded(&self) -> bool {
        if let Ok(mods) = fs::read_to_string("/proc/modules") {
            return mods.lines().any(|l| l.starts_with("ksmbd "));
        }
        false
    }

    fn start_mountd(&self, conf_path: &Path, fortress: &CgroupFortress) -> io::Result<i32> {
        let ksmbd_limits = AppCgroupLimits {
            memory_high_bytes: 24 * 1024 * 1024,
            memory_max_bytes: 32 * 1024 * 1024,
            cpu_quota_us: 25_000,
            cpu_period_us: 100_000,
            pids_max: 24,
        };
        let _ = fortress.configure_app("ksmbd", &ksmbd_limits, &AppCgroupLimits::default());

        let child = Command::new("ksmbd.mountd")
            .args(["-n", "-c", &conf_path.to_string_lossy()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id() as i32;
        std::mem::forget(child);
        let _ = fortress.attach_app_pid("ksmbd", pid);
        Ok(pid)
    }

    fn reload_mountd(&self, pid: i32) -> io::Result<()> {
        if is_pid_alive(pid) {
            unsafe {
                kill(pid, zte_sys::libc_ffi::SIGHUP);
            }
        }
        Ok(())
    }

    fn stop_mountd(&self, pid: i32) -> io::Result<()> {
        if is_pid_alive(pid) {
            unsafe {
                kill(pid, SIGTERM);
            }
            for _ in 0..40 {
                if !is_pid_alive(pid) {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            unsafe {
                kill(pid, 9);
            }
        }
        Ok(())
    }

    fn daemon_ram_bytes(&self, pid: i32) -> u64 {
        let Ok(statm) = fs::read_to_string(format!("/proc/{pid}/statm")) else {
            return 0;
        };
        statm
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_mul(4096)
    }
}

/// Simulated `ksmbd` backend for `--dry-run` and deterministic unit testing.
pub struct SimKsmbdOps {
    inner: Mutex<SimKsmbdInner>,
}

struct SimKsmbdInner {
    module_loaded: bool,
    running_pid: Option<i32>,
    next_pid: i32,
    events: Vec<String>,
}

impl SimKsmbdOps {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SimKsmbdInner {
                module_loaded: false,
                running_pid: None,
                next_pid: 4100,
                events: Vec::new(),
            }),
        }
    }

    pub fn events(&self) -> Vec<String> {
        self.inner
            .lock()
            .map(|g| g.events.clone())
            .unwrap_or_default()
    }
}

impl Default for SimKsmbdOps {
    fn default() -> Self {
        Self::new()
    }
}

impl KsmbdOps for SimKsmbdOps {
    fn mount_device(&self, dev: &str, mountpoint: &Path) -> io::Result<()> {
        fs::create_dir_all(mountpoint)?;
        if let Ok(mut g) = self.inner.lock() {
            g.events
                .push(format!("mount:{dev}->{}", mountpoint.display()));
        }
        Ok(())
    }

    fn umount_path(&self, mountpoint: &Path) -> io::Result<()> {
        if let Ok(mut g) = self.inner.lock() {
            g.events.push(format!("umount:{}", mountpoint.display()));
        }
        Ok(())
    }

    fn load_ksmbd_module(&self) -> io::Result<()> {
        if let Ok(mut g) = self.inner.lock() {
            g.module_loaded = true;
            g.events.push("modprobe:ksmbd".to_string());
        }
        Ok(())
    }

    fn unload_ksmbd_module(&self) -> io::Result<()> {
        if let Ok(mut g) = self.inner.lock() {
            g.module_loaded = false;
            g.events.push("rmmod:ksmbd".to_string());
        }
        Ok(())
    }

    fn is_ksmbd_module_loaded(&self) -> bool {
        self.inner.lock().map(|g| g.module_loaded).unwrap_or(false)
    }

    fn start_mountd(&self, conf_path: &Path, fortress: &CgroupFortress) -> io::Result<i32> {
        let mut g = self.inner.lock().unwrap();
        let pid = g.next_pid;
        g.next_pid += 1;
        g.running_pid = Some(pid);
        g.events
            .push(format!("start:ksmbd.mountd:pid={pid}:conf={}", conf_path.display()));
        let _ = fortress.attach_app_pid("ksmbd", pid);
        Ok(pid)
    }

    fn reload_mountd(&self, pid: i32) -> io::Result<()> {
        if let Ok(mut g) = self.inner.lock() {
            g.events.push(format!("reload:ksmbd.mountd:pid={pid}"));
        }
        Ok(())
    }

    fn stop_mountd(&self, pid: i32) -> io::Result<()> {
        if let Ok(mut g) = self.inner.lock() {
            g.running_pid = None;
            g.events.push(format!("stop:ksmbd.mountd:pid={pid}"));
        }
        Ok(())
    }

    fn daemon_ram_bytes(&self, pid: i32) -> u64 {
        let g = self.inner.lock().unwrap();
        if g.running_pid == Some(pid) {
            1_835_008 // ~1.75 MiB active ksmbd.mountd RSS
        } else {
            0
        }
    }
}

/// Manages USB hotplug shares + zero-RAM `ksmbd` lifecycle.
pub struct KsmbdController<'a> {
    run_dir: PathBuf,
    mount_base: PathBuf,
    fortress: CgroupFortress,
    ops: &'a dyn KsmbdOps,
}

impl<'a> KsmbdController<'a> {
    pub fn new(
        run_dir: PathBuf,
        mount_base: PathBuf,
        fortress: CgroupFortress,
        ops: &'a dyn KsmbdOps,
    ) -> Self {
        Self {
            run_dir,
            mount_base,
            fortress,
            ops,
        }
    }

    fn registry_path(&self) -> PathBuf {
        self.run_dir.join("ksmbd-shares.tsv")
    }

    fn pid_path(&self) -> PathBuf {
        self.run_dir.join("ksmbd.pid")
    }

    pub fn conf_path(&self) -> PathBuf {
        self.run_dir.join("ksmbd.conf")
    }

    fn load_registry(&self) -> BTreeMap<String, UsbShare> {
        let mut map = BTreeMap::new();
        if let Ok(text) = fs::read_to_string(self.registry_path()) {
            for line in text.lines() {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() == 3 && !parts[0].is_empty() {
                    map.insert(
                        parts[0].to_string(),
                        UsbShare {
                            dev: parts[0].to_string(),
                            share_name: parts[1].to_string(),
                            mountpoint: parts[2].to_string(),
                        },
                    );
                }
            }
        }
        map
    }

    fn save_registry(&self, map: &BTreeMap<String, UsbShare>) -> io::Result<()> {
        fs::create_dir_all(&self.run_dir)?;
        let mut out = String::new();
        for sh in map.values() {
            out.push_str(&format!("{}\t{}\t{}\n", sh.dev, sh.share_name, sh.mountpoint));
        }
        fs::write(self.registry_path(), out)
    }

    fn read_pid(&self) -> Option<i32> {
        fs::read_to_string(self.pid_path())
            .ok()?
            .trim()
            .parse::<i32>()
            .ok()
    }

    /// Generate `/run/zwrt/ksmbd.conf` for all active USB shares.
    pub fn write_ksmbd_conf(&self, shares: &[UsbShare]) -> io::Result<()> {
        fs::create_dir_all(&self.run_dir)?;
        let mut conf = String::from(
            "[global]\n\
             \tnetbios name = ZWRT-G100S\n\
             \tserver string = ZWRT-OS 2.0 USB Storage\n\
             \tworkgroup = WORKGROUP\n\
             \tserver min protocol = SMB2_10\n\
             \tserver max protocol = SMB3_11\n\
             \tmap to guest = bad user\n",
        );
        for sh in shares {
            conf.push_str(&format!(
                "\n[{}]\n\
                 \tpath = {}\n\
                 \tread only = no\n\
                 \tbrowseable = yes\n\
                 \tguest ok = yes\n\
                 \tcreate mask = 0644\n\
                 \tdirectory mask = 0755\n",
                sh.share_name, sh.mountpoint
            ));
        }
        fs::write(self.conf_path(), conf)
    }

    /// Attach a USB storage block device (e.g. `sda1` or `/dev/sda1`):
    /// mounts it, generates `ksmbd.conf`, loads `ksmbd.ko`, and starts/reloads `ksmbd.mountd`.
    pub fn on_usb_attach(
        &self,
        dev: &str,
        explicit_mountpoint: Option<&str>,
    ) -> Result<KsmbdState, String> {
        self.attach_share(dev, explicit_mountpoint, false)
    }

    fn attach_share(
        &self,
        dev: &str,
        explicit_mountpoint: Option<&str>,
        already_mounted: bool,
    ) -> Result<KsmbdState, String> {
        let dev_path = normalize_dev_path(dev)?;
        let base_name = dev_path
            .rsplit('/')
            .next()
            .unwrap_or("usb0")
            .to_string();
        let mountpoint = match explicit_mountpoint {
            Some(mp) => PathBuf::from(mp),
            None => self.mount_base.join(&base_name),
        };

        if !already_mounted {
            self.ops
                .mount_device(&dev_path, &mountpoint)
                .map_err(|e| format!("failed to mount {dev_path}: {e}"))?;
        }

        let mut reg = self.load_registry();
        reg.insert(
            dev_path.clone(),
            UsbShare {
                dev: dev_path,
                share_name: format!("usb-{base_name}"),
                mountpoint: mountpoint.to_string_lossy().into_owned(),
            },
        );
        self.save_registry(&reg)
            .map_err(|e| format!("failed to save ksmbd share registry: {e}"))?;

        let shares: Vec<UsbShare> = reg.values().cloned().collect();
        self.write_ksmbd_conf(&shares)
            .map_err(|e| format!("failed to write ksmbd.conf: {e}"))?;

        self.ops
            .load_ksmbd_module()
            .map_err(|e| format!("failed to load ksmbd.ko: {e}"))?;

        let pid = match self.read_pid() {
            Some(existing) if self.ops.daemon_ram_bytes(existing) > 0 => {
                let _ = self.ops.reload_mountd(existing);
                existing
            }
            _ => {
                let new_pid = self
                    .ops
                    .start_mountd(&self.conf_path(), &self.fortress)
                    .map_err(|e| format!("failed to start ksmbd.mountd: {e}"))?;
                let _ = fs::write(self.pid_path(), format!("{new_pid}\n"));
                new_pid
            }
        };

        Ok(self.build_state(shares, Some(pid)))
    }

    /// Eject a USB storage block device: unmounts it, updates config, and if ZERO
    /// USB disks remain, stops `ksmbd.mountd` AND unloads `ksmbd.ko` (returning to 0 B RAM!).
    pub fn on_usb_eject(&self, dev: &str) -> Result<KsmbdState, String> {
        let dev_path = normalize_dev_path(dev)?;
        let mut reg = self.load_registry();
        if let Some(removed) = reg.remove(&dev_path) {
            let _ = self.ops.umount_path(Path::new(&removed.mountpoint));
        }
        self.save_registry(&reg)
            .map_err(|e| format!("failed to update ksmbd share registry: {e}"))?;

        let shares: Vec<UsbShare> = reg.values().cloned().collect();
        if shares.is_empty() {
            if let Some(pid) = self.read_pid() {
                let _ = self.ops.stop_mountd(pid);
            }
            let _ = fs::remove_file(self.pid_path());
            let _ = fs::remove_file(self.conf_path());
            let _ = self.ops.unload_ksmbd_module();
            let _ = self.fortress.remove_app_cgroup("ksmbd");
            return Ok(self.build_state(Vec::new(), None));
        }

        // Remaining USB devices stay shared cleanly
        self.write_ksmbd_conf(&shares)
            .map_err(|e| format!("failed to update ksmbd.conf: {e}"))?;
        let pid = self.read_pid();
        if let Some(p) = pid {
            let _ = self.ops.reload_mountd(p);
        }
        Ok(self.build_state(shares, pid))
    }

    /// Reconcile live USB storage mounts from `<sysroot>/proc/mounts` + `/sys/block`.
    pub fn sync_from_sysroot(&self, sysroot: &Path) -> Result<KsmbdState, String> {
        let discovered = discover_mounted_usb_devs(sysroot);
        let reg = self.load_registry();

        // Eject stale shares no longer present
        for old_dev in reg.keys() {
            if !discovered.iter().any(|(d, _)| d == old_dev) {
                let _ = self.on_usb_eject(old_dev);
            }
        }
        // Attach newly discovered already-mounted USB partitions
        for (dev, mp) in &discovered {
            if !reg.contains_key(dev) {
                self.attach_share(dev, Some(mp), true)?;
            }
        }
        Ok(self.status())
    }

    pub fn status(&self) -> KsmbdState {
        let reg = self.load_registry();
        let shares: Vec<UsbShare> = reg.values().cloned().collect();
        let pid = self.read_pid();
        self.build_state(shares, pid)
    }

    fn build_state(&self, shares: Vec<UsbShare>, pid: Option<i32>) -> KsmbdState {
        let module_loaded = self.ops.is_ksmbd_module_loaded();
        let ram_bytes = match pid {
            Some(p) => self.ops.daemon_ram_bytes(p),
            None => 0,
        };
        let active = !shares.is_empty() && module_loaded && ram_bytes > 0;
        KsmbdState {
            active,
            module_loaded,
            daemon_pid: if ram_bytes > 0 { pid } else { None },
            ram_bytes,
            shares,
        }
    }
}

fn normalize_dev_path(dev: &str) -> Result<String, String> {
    let trimmed = dev.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\t') {
        return Err(format!("invalid block device path: {dev:?}"));
    }
    if trimmed.starts_with("/dev/") {
        Ok(trimmed.to_string())
    } else if !trimmed.contains('/') {
        Ok(format!("/dev/{trimmed}"))
    } else {
        Err(format!("expected /dev/<name> or <name>, got: {dev:?}"))
    }
}

fn find_ko_by_name(base: &Path, mod_name: &str) -> Option<PathBuf> {
    let cands = [
        format!("{mod_name}.ko"),
        format!("{}.ko", mod_name.replace('-', "_")),
        format!("{}.ko", mod_name.replace('_', "-")),
    ];
    let entries = fs::read_dir(base).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                if cands.iter().any(|c| c == fname) {
                    return Some(p);
                }
            }
        } else if p.is_dir() {
            if let Some(found) = find_ko_by_name(&p, mod_name) {
                return Some(found);
            }
        }
    }
    None
}

/// Extract `.modinfo` `depends=` entries from an ELF64 `.ko` binary.
pub fn parse_ko_depends(bytes: &[u8]) -> Vec<String> {
    let slice = extract_elf64_modinfo(bytes).unwrap_or(bytes);
    let mut deps = Vec::new();
    for entry in slice.split(|&b| b == 0) {
        if let Some(rest) = entry.strip_prefix(b"depends=") {
            if let Ok(text) = std::str::from_utf8(rest) {
                for tok in text.split(',') {
                    let name = tok.trim();
                    if !name.is_empty() && !deps.iter().any(|d| d == name) {
                        deps.push(name.to_string());
                    }
                }
            }
        }
    }
    deps
}

fn extract_elf64_modinfo(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 64 || &bytes[0..6] != b"\x7fELF\x02\x01" {
        return None;
    }
    let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().ok()?) as usize;
    let e_shentsize = u16::from_le_bytes(bytes[58..60].try_into().ok()?) as usize;
    let e_shnum = u16::from_le_bytes(bytes[60..62].try_into().ok()?) as usize;
    let e_shstrndx = u16::from_le_bytes(bytes[62..64].try_into().ok()?) as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return None;
    }
    let shstr_hdr = e_shoff.checked_add(e_shstrndx.checked_mul(e_shentsize)?)?;
    if shstr_hdr + 64 > bytes.len() {
        return None;
    }
    let shstr_off = u64::from_le_bytes(bytes[shstr_hdr + 24..shstr_hdr + 32].try_into().ok()?) as usize;
    let shstr_sz = u64::from_le_bytes(bytes[shstr_hdr + 32..shstr_hdr + 40].try_into().ok()?) as usize;
    let shstr = bytes.get(shstr_off..shstr_off.checked_add(shstr_sz)?)?;
    for idx in 0..e_shnum {
        let hdr = e_shoff.checked_add(idx.checked_mul(e_shentsize)?)?;
        if hdr + 64 > bytes.len() {
            break;
        }
        let sh_name = u32::from_le_bytes(bytes[hdr..hdr + 4].try_into().ok()?) as usize;
        if sh_name >= shstr.len() {
            continue;
        }
        let end = shstr[sh_name..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| sh_name + p)
            .unwrap_or(shstr.len());
        if &shstr[sh_name..end] == b".modinfo" {
            let off = u64::from_le_bytes(bytes[hdr + 24..hdr + 32].try_into().ok()?) as usize;
            let sz = u64::from_le_bytes(bytes[hdr + 32..hdr + 40].try_into().ok()?) as usize;
            return bytes.get(off..off.checked_add(sz)?);
        }
    }
    None
}

fn finit_module_file(ko_path: &Path) -> io::Result<()> {
    let c_path = CString::new(ko_path.to_string_lossy().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let empty = CString::new("").unwrap();
    let fd = unsafe { open(c_path.as_ptr(), O_RDONLY | O_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe {
        syscall(
            SYS_FINIT_MODULE,
            fd as c_long,
            empty.as_ptr() as *const c_char,
            0 as c_long,
        )
    };
    let err = if rc == 0 {
        None
    } else {
        Some(io::Error::last_os_error())
    };
    unsafe { close(fd) };
    match err {
        None => Ok(()),
        Some(e) if e.raw_os_error() == Some(EEXIST) => Ok(()),
        Some(e) => Err(e),
    }
}

fn load_ko_recursive(
    modules_root: &Path,
    mod_name: &str,
    loaded: &mut HashSet<String>,
    visiting: &mut HashSet<String>,
) -> io::Result<()> {
    let key = mod_name.replace('-', "_");
    if loaded.contains(&key) || !visiting.insert(key.clone()) {
        return Ok(());
    }
    let Some(ko_path) = find_ko_by_name(modules_root, mod_name) else {
        visiting.remove(&key);
        return Err(io::Error::from_raw_os_error(ENOENT));
    };
    if let Ok(bytes) = fs::read(&ko_path) {
        for dep in parse_ko_depends(&bytes) {
            let _ = load_ko_recursive(modules_root, &dep, loaded, visiting);
        }
    }
    finit_module_file(&ko_path)?;
    visiting.remove(&key);
    loaded.insert(key);
    Ok(())
}

/// Discover mounted USB block devices (`/dev/sd*` backed by a removable/USB block device).
pub fn discover_mounted_usb_devs(sysroot: &Path) -> Vec<(String, String)> {
    let mounts_path = if sysroot == Path::new("/") {
        PathBuf::from("/proc/mounts")
    } else {
        sysroot.join("proc/mounts")
    };
    let Ok(mounts) = fs::read_to_string(mounts_path) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let (Some(dev), Some(mp)) = (parts.next(), parts.next()) else {
            continue;
        };
        if !dev.starts_with("/dev/sd") {
            continue;
        }
        // Derive parent block name (e.g. sda1 -> sda)
        let leaf = dev.trim_start_matches("/dev/");
        let parent: String = leaf.chars().take_while(|c| !c.is_ascii_digit()).collect();
        if parent.is_empty() {
            continue;
        }
        let removable_path = if sysroot == Path::new("/") {
            PathBuf::from(format!("/sys/block/{parent}/removable"))
        } else {
            sysroot.join(format!("sys/block/{parent}/removable"))
        };
        let is_usb = fs::read_to_string(&removable_path)
            .map(|s| s.trim() == "1")
            .unwrap_or(true);
        if is_usb {
            found.push((dev.to_string(), mp.to_string()));
        }
    }
    found
}
