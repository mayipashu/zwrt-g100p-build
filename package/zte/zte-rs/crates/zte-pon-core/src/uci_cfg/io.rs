// SPDX-License-Identifier: GPL-2.0-only
//! Linux filesystem, MTD/JFFS2, I2C BOSA DDM, and calibration lock I/O adapters
//! for `uci_cfg` (cleanly separated from pure parsers).

use crate::crypto::secure_zero;
use crate::sys_linux::{i2c_rdwr_read_chunk, EPERM};
#[cfg(target_os = "linux")]
use crate::sys_linux::{mknod_blk, mount_jffs2_ro, umount_path};
use crate::types::{FactoryInfo, UciCfg, ZTE_PON_CALIB_LOCK, ZTE_PON_FACTORY_CACHE};
use crate::uci_cfg::paramtag::parse_paramtag_buf;
use crate::uci_cfg::parser::{
    derive_hw_ver_from_model, finalize_uci_cfg, format_factory_cache, parse_factory_cache_str,
    parse_mtd_proc_text, parse_uci_text,
};
use std::fs;
use std::io::Read;
use std::path::Path;
use zte_sys::libc_ffi::{self, OwnedFd, EINVAL, EIO, ENOENT, O_CLOEXEC, O_RDWR};
use zte_sys::sysfs;

const PARAMTAG_MAX_READ: usize = 256 * 1024;

pub fn find_mtd_dev(part_name: &str) -> Option<(String, String)> {
    let text = sysfs::read_text("/proc/mtd")?;
    parse_mtd_proc_text(&text, part_name)
}

fn read_sysinfo_model() -> Option<String> {
    let text = sysfs::read_text("/tmp/sysinfo/model")?;
    let first = text.lines().next()?;
    let trimmed = first.trim_end_matches(['\r', '\n', ' ']);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn fill_fallback_hw_ver(out: &mut FactoryInfo) {
    if !out.hw_ver.is_empty() {
        return;
    }
    let dt_path = sysfs::resolve_path("/sys/firmware/devicetree/base/soc/bdinfo@0/board_info_name");
    if let Ok(bytes) = fs::read(dt_path) {
        if let Some(nul_pos) = bytes.iter().position(|&b| b == 0) {
            if nul_pos + 1 < bytes.len() && bytes[nul_pos + 1] != 0 {
                let tail = &bytes[nul_pos + 1..];
                let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                if let Ok(s) = std::str::from_utf8(&tail[..end]) {
                    if !s.is_empty() {
                        out.hw_ver = s.chars().take(31).collect();
                        return;
                    }
                }
            }
        }
    }
    if let Some(hw) = derive_hw_ver_from_model(&out.model) {
        out.hw_ver = hw;
    }
}

fn load_factory_cache(path: &str) -> Option<FactoryInfo> {
    let text = fs::read_to_string(path).ok()?;
    parse_factory_cache_str(&text)
}

fn save_factory_cache(path: &str, info: &FactoryInfo) {
    if !info.valid || path.is_empty() {
        return;
    }
    let pid = unsafe { libc_ffi::getpid() };
    let tmp_path = format!("{path}.tmp.{pid}");
    let content = format_factory_cache(info);

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
        {
            if f.write_all(content.as_bytes()).is_ok() {
                drop(f);
                let _ = fs::rename(&tmp_path, path);
                return;
            }
        }
        let _ = fs::remove_file(&tmp_path);
    }
    #[cfg(not(unix))]
    {
        let _ = fs::write(&tmp_path, content);
        let _ = fs::rename(&tmp_path, path);
    }
}

pub fn parse_paramtag_file(path: &str) -> Result<FactoryInfo, i32> {
    let mut f = fs::File::open(path).map_err(|e| -e.raw_os_error().unwrap_or(ENOENT))?;
    let mut buf = vec![0u8; PARAMTAG_MAX_READ];
    let mut total = 0usize;
    while total < buf.len() {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                secure_zero(&mut buf[..total]);
                return Err(-EIO);
            }
        }
    }
    if total == 0 {
        return Err(-EIO);
    }
    let res = parse_paramtag_buf(&buf[..total]);
    secure_zero(&mut buf[..total]);
    res
}

/// Loads factory identity from cache, `ZTE_PON_MTD4_PATH` override, `/tagparam/paramtag`,
/// read-only JFFS2 mount of `parameter tags`, or raw MTD device.
pub fn load_factory_info(force_refresh: bool) -> Result<FactoryInfo, i32> {
    let override_mtd = std::env::var("ZTE_PON_MTD4_PATH")
        .ok()
        .filter(|s| !s.is_empty());
    let cache_path = std::env::var("ZTE_PON_FACTORY_CACHE_PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ZTE_PON_FACTORY_CACHE.to_string());

    if !force_refresh && override_mtd.is_none() {
        if let Some(mut cached) = load_factory_cache(&cache_path) {
            if cached.model.is_empty() {
                if let Some(m) = read_sysinfo_model() {
                    cached.model = m;
                }
            }
            fill_fallback_hw_ver(&mut cached);
            return Ok(cached);
        }
    }

    if let Some(mtd_path) = override_mtd {
        match parse_paramtag_file(&mtd_path) {
            Ok(mut out) => {
                out.param_part = String::from("mtd4");
                if out.model.is_empty() {
                    if let Some(m) = read_sysinfo_model() {
                        out.model = m;
                    }
                }
                fill_fallback_hw_ver(&mut out);
                return Ok(out);
            }
            Err(e) => return Err(e),
        }
    }

    const PART_NAMES: &[&str] = &["parameter tags", "parameter_tags", "tagparam"];
    let mut matched: Option<(&str, String, String)> = None;
    for &pname in PART_NAMES {
        if let Some((dev, idx)) = find_mtd_dev(pname) {
            matched = Some((pname, dev, idx));
            break;
        }
    }

    let (matched_part, dev_path, idx_name) = match matched {
        Some(m) => m,
        None => return Err(-ENOENT),
    };

    let mut res: Result<FactoryInfo, i32> = Err(-ENOENT);
    let direct_path = sysfs::resolve_path("/tagparam/paramtag");
    if direct_path.exists() {
        if let Some(s) = direct_path.to_str() {
            res = parse_paramtag_file(s);
        }
    }

    #[cfg(target_os = "linux")]
    if res.is_err() {
        if let Some(num_str) = idx_name.strip_prefix("mtd") {
            if let Ok(idx_num) = num_str.parse::<u32>() {
                let blk_dev = format!("/dev/mtdblock{idx_num}");
                if !Path::new(&blk_dev).exists() {
                    let _ = mknod_blk(&blk_dev, 31, idx_num);
                }
                let mtd_src = format!("mtd:{matched_part}");
                let pid = unsafe { libc_ffi::getpid() };
                let mnt_dir = format!("/tmp/zte-paramtag-{pid}");
                if fs::create_dir(&mnt_dir).is_ok() {
                    let mounted = mount_jffs2_ro(&blk_dev, &mnt_dir).is_ok()
                        || mount_jffs2_ro(&mtd_src, &mnt_dir).is_ok()
                        || mount_jffs2_ro(&idx_name, &mnt_dir).is_ok();
                    if mounted {
                        let p1 = format!("{mnt_dir}/tagparam/paramtag");
                        res = parse_paramtag_file(&p1);
                        if res.is_err() {
                            let p2 = format!("{mnt_dir}/paramtag");
                            res = parse_paramtag_file(&p2);
                        }
                        let _ = umount_path(&mnt_dir);
                    }
                    let _ = fs::remove_dir(&mnt_dir);
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = matched_part;

    if res.is_err() {
        res = parse_paramtag_file(&dev_path);
    }

    let mut out = res?;
    out.param_part = idx_name;
    if out.model.is_empty() {
        if let Some(m) = read_sysinfo_model() {
            out.model = m;
        }
    }
    fill_fallback_hw_ver(&mut out);
    save_factory_cache(&cache_path, &out);
    Ok(out)
}

fn detect_pon_netdev() -> Option<String> {
    let base = sysfs::resolve_path("/sys/bus/platform/drivers/zx279133-pon");
    let entries = fs::read_dir(base).ok()?;
    for dev_ent in entries.flatten() {
        let name = dev_ent.file_name();
        let name_s = name.to_string_lossy();
        if name_s.starts_with('.') {
            continue;
        }
        let net_dir = dev_ent.path().join("net");
        if let Ok(nets) = fs::read_dir(net_dir) {
            for net_ent in nets.flatten() {
                let n = net_ent.file_name().to_string_lossy().into_owned();
                if !n.starts_with('.') && n.len() < 16 {
                    return Some(n);
                }
            }
        }
    }
    None
}

/// Loads unified PON UCI configuration from `pon_cfg_path` (default `/etc/config/pon`)
/// and optional legacy fallback `legacy_zte_cfg_path` (default `/etc/config/zte-pon`).
pub fn load_uci_cfg(
    pon_cfg_path: Option<&str>,
    legacy_zte_cfg_path: Option<&str>,
    fac: Option<&FactoryInfo>,
) -> Result<UciCfg, i32> {
    let mut cfg = UciCfg::default();
    let detected = detect_pon_netdev();
    if let Some(ref det) = detected {
        cfg.netdev = det.clone();
    }

    let p1 = pon_cfg_path.unwrap_or("/etc/config/pon");
    let p2 = legacy_zte_cfg_path.unwrap_or("/etc/config/zte-pon");

    let r1 = match fs::read_to_string(sysfs::resolve_path(p1)) {
        Ok(text) => {
            parse_uci_text(&text, &mut cfg, false);
            Ok(())
        }
        Err(e) => Err(-e.raw_os_error().unwrap_or(ENOENT)),
    };
    let r2 = match fs::read_to_string(sysfs::resolve_path(p2)) {
        Ok(text) => {
            parse_uci_text(&text, &mut cfg, true);
            Ok(())
        }
        Err(e) => Err(-e.raw_os_error().unwrap_or(ENOENT)),
    };

    finalize_uci_cfg(&mut cfg, fac, detected.as_deref(), |dev| {
        sysfs::path_exists(&format!("/sys/class/net/{dev}"))
    });

    if r1.is_ok() || r2.is_ok() || fac.is_some_and(|f| f.valid) {
        Ok(cfg)
    } else {
        Err(r1.unwrap_err())
    }
}

/// Checks whether the BOSA calibration lock `/var/lock/zte-pon-calib.lock/pid` is held by a live PID.
pub fn is_calib_lock_active() -> bool {
    let path = format!("{ZTE_PON_CALIB_LOCK}/pid");
    let text = match sysfs::read_trimmed(&path) {
        Some(t) => t,
        None => return false,
    };
    let pid: i32 = match text.lines().next().and_then(|l| l.trim().parse().ok()) {
        Some(p) if p > 1 => p,
        _ => return false,
    };
    let rc = unsafe { libc_ffi::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    err == EPERM
}

/// Prefer hardware I2C0; GPIO expanders are not optical adapters.
pub fn find_pon_i2c_bus() -> Option<i32> {
    zte_sys::pon::optical_i2c_bus(&sysfs::resolve_path("/sys/bus/i2c/devices"))
}

/// Reads raw 10-byte SFF-8472 A2h DDM block (`0x51` reg `0x60..0x69`) from upstream BOSA.
/// Returns `(Some([u8; 10]), Some(bus))` on non-zero read, or `(None, bus_opt)` if unavailable/locked.
pub fn read_bosa_ddm_raw(bus_override: Option<i32>) -> (Option<[u8; 10]>, Option<i32>) {
    let mut bus: Option<i32> = None;
    if let Some(b) = bus_override.filter(|&b| b >= 0) {
        if Path::new(&format!("/dev/i2c-{b}")).exists() {
            bus = Some(b);
        }
    }
    if bus.is_none() {
        bus = find_pon_i2c_bus();
    }
    let bus_idx = match bus {
        Some(b) => b,
        None => return (None, None),
    };
    if is_calib_lock_active() {
        return (None, Some(bus_idx));
    }

    let dev = format!("/dev/i2c-{bus_idx}");
    let fd = match OwnedFd::open(&dev, O_RDWR | O_CLOEXEC, 0) {
        Ok(f) => f,
        Err(_) => return (None, Some(bus_idx)),
    };
    let mut a2 = [0u8; 10];
    if i2c_rdwr_read_chunk(fd.raw(), 0x51, 0x60, &mut a2).is_err() {
        return (None, Some(bus_idx));
    }
    if a2.iter().all(|&b| b == 0) {
        return (None, Some(bus_idx));
    }
    (Some(a2), Some(bus_idx))
}

#[allow(dead_code)]
fn _unused_einval_check() -> i32 {
    EINVAL
}
