// SPDX-License-Identifier: GPL-2.0-only
//! MTD partition discovery, read-only JFFS2 mounting, calibration lock directory,
//! and OEM source routing (UX3361/UX3360 INI, GN28L97/GN28L95 ASCII, 1028B/1024B binary).

use super::format::{
    find_mtd_in_proc_text, parse_bob_config_text, parse_oem_scalar_int_text, validate_bin_for_mode, CalibCfgMap,
};
use crate::common::{
    atomic_write_file, has_mock_root, mount_jffs2_ro, resolve_sys_path, sleep_us, umount_dir,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use zte_sys::libc_ffi;
use zte_sys::uapi_pon::{ZTE_PON_MODE_10GEPON_ASYM, ZTE_PON_MODE_EPON, ZTE_PON_MODE_GPON, ZTE_PON_MODE_XGPON};
use zte_sys::uci::UciPackage;

pub const ZTE_PON_CALIB_LOCK: &str = "/var/lock/zte-pon-calib.lock";
pub const ZTE_PON_CALIB_STATE: &str = "/var/run/zte-pon-calib.state";
pub const ZTE_FTTR_CTRL_PATH: &str = "/sys/devices/platform/soc/19000000.ethernet/zx279201_fttr_ctrl";

/* --- Directory Lock (compatible with zte_is_calib_lock_active) --- */

pub(crate) struct CalibLockGuard {
    lock_dir: Option<PathBuf>,
}

impl CalibLockGuard {
    pub(crate) fn acquire(root_override: Option<&Path>) -> Self {
        let lock_dir = resolve_sys_path(root_override, ZTE_PON_CALIB_LOCK);
        if let Some(parent) = lock_dir.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let pid_path = lock_dir.join("pid");
        for _ in 0..30 {
            if let Ok(md) = fs::symlink_metadata(&lock_dir) {
                if !md.is_dir() {
                    let _ = fs::remove_file(&lock_dir);
                }
            }
            match fs::create_dir(&lock_dir) {
                Ok(()) => {
                    let pid = unsafe { libc_ffi::getpid() };
                    let _ = fs::write(&pid_path, format!("{pid}\n"));
                    return Self {
                        lock_dir: Some(lock_dir),
                    };
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let stale = match fs::read_to_string(&pid_path) {
                        Ok(s) => {
                            let pid = s.trim().parse::<i32>().unwrap_or(0);
                            if pid > 1 {
                                let rc = unsafe { libc_ffi::kill(pid, 0) };
                                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                                !(rc == 0 || err == libc_ffi::EACCES || err == 1 /* EPERM */)
                            } else {
                                true
                            }
                        }
                        Err(_) => true,
                    };
                    if stale {
                        let _ = fs::remove_file(&pid_path);
                        let _ = fs::remove_dir(&lock_dir);
                        continue;
                    }
                    if has_mock_root() {
                        return Self { lock_dir: None };
                    }
                    sleep_us(200_000);
                }
                Err(_) => return Self { lock_dir: None },
            }
        }
        Self { lock_dir: None }
    }
}

impl Drop for CalibLockGuard {
    fn drop(&mut self) {
        if let Some(ref dir) = self.lock_dir {
            let _ = fs::remove_file(dir.join("pid"));
            let _ = fs::remove_dir(dir);
        }
    }
}

/* --- Hardware Discovery Helpers --- */

pub fn find_pon_i2c_bus(root_override: Option<&Path>) -> Option<i32> {
    zte_sys::pon::optical_i2c_bus(&resolve_sys_path(root_override, "/sys/bus/i2c/devices"))
}

pub fn find_mtd_dev(root_override: Option<&Path>, part_name: &str) -> Option<(String, String)> {
    let mtd_path = resolve_sys_path(root_override, "/proc/mtd");
    let text = fs::read_to_string(mtd_path).ok()?;
    find_mtd_in_proc_text(&text, part_name)
}

pub(crate) fn detect_pon_mode(root_override: Option<&Path>) -> u8 {
    let p = resolve_sys_path(root_override, "/etc/config/pon");
    if let Ok(text) = fs::read_to_string(p) {
        let pkg = UciPackage::parse(&text);
        if let Some(sec) = pkg
            .sections
            .iter()
            .find(|s| s.stype == "pon" && s.name.as_deref() == Some("main"))
        {
            return zte_sys::pon::parse_mode(sec.get("mode").unwrap_or("xgpon")).unwrap_or(u8::MAX);
        }
    }
    ZTE_PON_MODE_XGPON
}

/* --- Calibration Source Mounts (RAII Unmount Guard) --- */

pub(crate) struct CalibMount {
    pub(crate) dir: PathBuf,
    pub(crate) part_idx: String,
    pub(crate) part_name: String,
    pub(crate) mounted: bool,
}

pub(crate) struct CalibMountSet {
    pub(crate) mounts: Vec<CalibMount>,
}

impl CalibMountSet {
    pub(crate) fn mount_all(root_override: Option<&Path>) -> Self {
        let mut mounts = Vec::new();
        if let Ok(mock_dir) = std::env::var("ZTE_CALIB_MOCK_DIR") {
            if !mock_dir.is_empty() {
                mounts.push(CalibMount {
                    dir: PathBuf::from(mock_dir),
                    part_idx: "mock0".to_string(),
                    part_name: "GN25L95_datas".to_string(),
                    mounted: false,
                });
            }
        }
        if let Ok(mock_param) = std::env::var("ZTE_CALIB_MOCK_PARAM_DIR") {
            if !mock_param.is_empty() && mounts.len() < 4 {
                mounts.push(CalibMount {
                    dir: PathBuf::from(mock_param),
                    part_idx: "mock1".to_string(),
                    part_name: "parameter tags".to_string(),
                    mounted: false,
                });
            }
        }
        if !mounts.is_empty() {
            return Self { mounts };
        }

        const GROUPS: &[&[&str]] = &[
            &["GN25L95_datas", "GN25L95-datas"],
            &["parameter tags", "parameter_tags", "tagparam"],
            &["usercfg"],
        ];
        for group in GROUPS {
            if mounts.len() >= 4 {
                break;
            }
            let mut matched: Option<(&str, String)> = None;
            for &name in *group {
                if let Some((_dev, pidx)) = find_mtd_dev(root_override, name) {
                    matched = Some((name, pidx));
                    break;
                }
            }
            let Some((part_name, pidx)) = matched else {
                continue;
            };
            let idx_num = pidx.strip_prefix("mtd").unwrap_or(&pidx);
            let mnt_dir = PathBuf::from(format!("/tmp/.zte-pon-calib-mnt-{}", mounts.len()));
            let blk_dev = format!("/dev/mtdblock{idx_num}");
            let _ = fs::create_dir(&mnt_dir);
            if mount_jffs2_ro(&blk_dev, &mnt_dir.to_string_lossy()).is_ok() {
                mounts.push(CalibMount {
                    dir: mnt_dir,
                    part_idx: pidx,
                    part_name: part_name.to_string(),
                    mounted: true,
                });
            } else {
                let _ = fs::remove_dir(&mnt_dir);
            }
        }
        Self { mounts }
    }
}

impl Drop for CalibMountSet {
    fn drop(&mut self) {
        for m in &self.mounts {
            if m.mounted {
                umount_dir(&m.dir.to_string_lossy());
                let _ = fs::remove_dir(&m.dir);
            }
        }
    }
}

/* --- Source Discovery & Routing --- */

fn file_nonempty(dir: &Path, rel: &str) -> Option<(PathBuf, u64)> {
    let p = if rel == "." {
        dir.to_path_buf()
    } else {
        dir.join(rel)
    };
    let md = fs::metadata(&p).ok()?;
    if md.is_file() && md.len() > 0 {
        Some((p, md.len()))
    } else {
        None
    }
}

fn dir_exists_at(dir: &Path, rel: &str) -> Option<PathBuf> {
    let p = if rel.is_empty() || rel == "." {
        dir.to_path_buf()
    } else {
        dir.join(rel)
    };
    if fs::metadata(&p).ok().is_some_and(|m| m.is_dir()) {
        Some(p)
    } else {
        None
    }
}

fn is_param_mount_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("parameter tags")
        || name.eq_ignore_ascii_case("parameter_tags")
        || name.eq_ignore_ascii_case("tagparam")
}

fn scan_oem_bob_config_dir(dir: &Path, mnt_idx: i32, cfg: &mut CalibCfgMap) {
    const CHIP_SEL_PATHS: &[&str] = &[
        "GN28L95_datas_backup/BOB_CHIP_SELECT",
        "GN28L97_datas_backup/BOB_CHIP_SELECT",
        "GN28L95_datas/BOB_CHIP_SELECT",
        "GN28L97_datas/BOB_CHIP_SELECT",
        "BOB_CHIP_SELECT",
    ];
    const MCU_PATHS: &[(&str, u8)] = &[
        ("GN28L97_datas_backup/GN28L97_MCU_MODE", 3),
        ("GN28L97_datas/GN28L97_MCU_MODE", 3),
        ("GN28L97_MCU_MODE", 3),
        ("GN28L95_datas_backup/UX3361_MCU_MODE", 2),
        ("GN28L95_datas/UX3361_MCU_MODE", 2),
        ("UX3361_MCU_MODE", 2),
        ("GN28L95_datas_backup/UX3360_MCU_MODE", 0),
        ("GN28L95_datas/UX3360_MCU_MODE", 0),
        ("UX3360_MCU_MODE", 0),
        ("GN28L95_datas_backup/GN28L95_MCU_MODE", 1),
        ("GN28L95_datas/GN28L95_MCU_MODE", 1),
        ("GN28L95_MCU_MODE", 1),
        ("GN28L95_datas_backup/GN25L95_MCU_MODE", 1),
        ("GN25L95_MCU_MODE", 1),
    ];

    for &rel in CHIP_SEL_PATHS {
        if cfg.chip_sel >= 0 {
            break;
        }
        if let Some((fp, _)) = file_nonempty(dir, rel) {
            if let Ok(text) = fs::read_to_string(&fp) {
                if let Some(v) = parse_oem_scalar_int_text(&text) {
                    cfg.chip_sel = v;
                }
            }
        }
    }

    for &(rel, kind) in MCU_PATHS {
        let already = match kind {
            3 => cfg.gn97_mcu >= 0,
            2 => cfg.ux61_mcu >= 0,
            0 => cfg.ux60_mcu >= 0,
            _ => cfg.gn95_mcu >= 0,
        };
        if already {
            continue;
        }
        if let Some((fp, _)) = file_nonempty(dir, rel) {
            if let Ok(text) = fs::read_to_string(&fp) {
                if let Some(v) = parse_oem_scalar_int_text(&text) {
                    match kind {
                        3 => cfg.gn97_mcu = v,
                        2 => cfg.ux61_mcu = v,
                        0 => cfg.ux60_mcu = v,
                        _ => cfg.gn95_mcu = v,
                    }
                    if cfg.cfg_mnt_idx < 0 {
                        cfg.cfg_mnt_idx = mnt_idx;
                        cfg.cfg_path = fp.to_string_lossy().into_owned();
                    }
                }
            }
        }
    }

    for &cf in &["bob.cfg", "config.txt", "bob/bob.cfg"] {
        if let Some((fp, _)) = file_nonempty(dir, cf) {
            if let Ok(text) = fs::read_to_string(&fp) {
                parse_bob_config_text(&text, cfg, mnt_idx, &fp.to_string_lossy());
            }
        }
    }
}

pub(crate) fn scan_oem_bob_config(mounts: &[CalibMount], cfg: &mut CalibCfgMap) {
    for (i, m) in mounts.iter().enumerate() {
        if is_param_mount_name(&m.part_name) {
            scan_oem_bob_config_dir(&m.dir, i as i32, cfg);
        }
    }
    for (i, m) in mounts.iter().enumerate() {
        if !is_param_mount_name(&m.part_name) {
            scan_oem_bob_config_dir(&m.dir, i as i32, cfg);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CalibTargetKind {
    Ux3361Ini,
    Ux3360Ini,
    Gn28l97Ascii,
    Gn28l95Ascii,
    Bin,
}

pub(crate) struct CalibTarget {
    pub(crate) kind: CalibTargetKind,
    pub(crate) mnt_idx: usize,
    pub(crate) src_path: PathBuf,
}

pub(crate) fn find_ux_ini_in_mounts(mounts: &[CalibMount], is_ux3361: bool) -> Option<CalibTarget> {
    const UX61: &[&str] = &[
        "GN28L95_datas/UX3361.ini",
        "GN28L95_datas_backup/UX3361.ini",
        "UX3361.ini",
        "UX3361/UX3361.ini",
    ];
    const UX60: &[&str] = &[
        "GN28L95_datas/UX3360.ini",
        "GN28L95_datas_backup/UX3360.ini",
        "UX3360.ini",
        "UX3360/UX3360.ini",
    ];
    let cands = if is_ux3361 { UX61 } else { UX60 };
    for (m_idx, m) in mounts.iter().enumerate() {
        for &c in cands {
            if let Some((fp, _)) = file_nonempty(&m.dir, c) {
                return Some(CalibTarget {
                    kind: if is_ux3361 {
                        CalibTargetKind::Ux3361Ini
                    } else {
                        CalibTargetKind::Ux3360Ini
                    },
                    mnt_idx: m_idx,
                    src_path: fp,
                });
            }
        }
    }
    None
}

pub(crate) fn find_gn_ascii_in_mounts(mounts: &[CalibMount], is_gn97: bool) -> Option<CalibTarget> {
    const GN97_DIRS: &[&str] = &["GN28L97_datas", "GN28L97_datas_backup", "GN28L97", "."];
    const GN95_DIRS: &[&str] = &["GN28L95_datas", "GN28L95_datas_backup", "GN28L95", "."];
    let dirs = if is_gn97 { GN97_DIRS } else { GN95_DIRS };
    let (req2_a, req2_b) = if is_gn97 {
        ("A2_Table_80.txt", "Table_80.txt")
    } else {
        ("A2_Table_2.txt", "Table_02.txt")
    };
    for (m_idx, m) in mounts.iter().enumerate() {
        for &d in dirs {
            let Some(cand_dir) = dir_exists_at(&m.dir, d) else {
                continue;
            };
            if file_nonempty(&cand_dir, "A2_Lower.txt").is_none() {
                continue;
            }
            if file_nonempty(&cand_dir, req2_a).is_none()
                && file_nonempty(&cand_dir, req2_b).is_none()
            {
                continue;
            }
            return Some(CalibTarget {
                kind: if is_gn97 {
                    CalibTargetKind::Gn28l97Ascii
                } else {
                    CalibTargetKind::Gn28l95Ascii
                },
                mnt_idx: m_idx,
                src_path: cand_dir,
            });
        }
    }
    None
}

pub(crate) fn find_bin_in_mounts(mounts: &[CalibMount], mode: u8, n6: bool) -> Option<CalibTarget> {
    let mut names = Vec::new();
    if let Some((file, _)) = zte_sys::pon::gn28l96_profile(mode) {
        names.push(file);
    }
    if !n6 {
        match mode {
            ZTE_PON_MODE_EPON | ZTE_PON_MODE_10GEPON_ASYM => names.extend([
                "bob_GN28L96_epon.bin",
                "BOB_GN28L96_EPON.bin",
                "bob_GN28L95_epon.bin",
                "bob_GN25L95_epon.bin",
                "bobdefault_epon.bin",
            ]),
            ZTE_PON_MODE_GPON | ZTE_PON_MODE_XGPON => names.extend([
                "BOB_GN28L96_GPON.bin",
                "bob_GN28L95_gpon.bin",
                "bob_GN25L95_gpon.bin",
                "bobdefault_gpon.bin",
            ]),
            _ => {}
        }
        names.extend([
            "bob.bin",
            "GN28L95.bin",
            "gn28l95.bin",
            "GN25L95.bin",
            "gn25l95.bin",
            "bobdefault.bin",
        ]);
    }
    for name in names {
        for (mnt_idx, m) in mounts.iter().enumerate() {
            for base in [m.dir.clone(), m.dir.join("bob")] {
                let Some((path, 1024 | 1028)) = file_nonempty(&base, name) else {
                    continue;
                };
                let Ok(data) = fs::read(&path) else { continue };
                if validate_bin_for_mode(name, &data, mode, n6).is_ok() {
                    return Some(CalibTarget {
                        kind: CalibTargetKind::Bin,
                        mnt_idx,
                        src_path: path,
                    });
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_calib_state_file(
    root_override: Option<&Path>,
    mode: u8,
    status: &str,
    chip: &str,
    fmt: &str,
    part_idx: &str,
    part_name: &str,
    src_path: &str,
    bus: i32,
    wrote: u32,
    apd_head: &[u8; 4],
    a2_60: &[u8; 10],
    echo_stdout: bool,
) {
    let requested_mode = zte_sys::pon::mode_name(mode);
    let body = format!(
        "calib_requested_mode={requested_mode}\ncalib_status={status}\ncalib_chip={chip}\ncalib_format={fmt}\n\
         calib_part={}\ncalib_part_name={}\ncalib_source={}\n\
         calib_bus={bus}\ncalib_bytes={wrote}\n\
         apd_lut_head=0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x}\n\
         calib_a2_60=0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x}\n",
        if part_idx.is_empty() { "none" } else { part_idx },
        if part_name.is_empty() { "none" } else { part_name },
        if src_path.is_empty() { "none" } else { src_path },
        apd_head[0], apd_head[1], apd_head[2], apd_head[3],
        a2_60[0], a2_60[1], a2_60[2], a2_60[3], a2_60[4],
        a2_60[5], a2_60[6], a2_60[7], a2_60[8], a2_60[9],
    );
    let st_path = resolve_sys_path(root_override, ZTE_PON_CALIB_STATE);
    let _ = atomic_write_file(&st_path, body.as_bytes(), false);
    if echo_stdout {
        print!("{body}");
    }
}
