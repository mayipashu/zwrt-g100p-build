// SPDX-License-Identifier: GPL-2.0-only
//! ZX279201 companion hardware discovery (`/sys/bus/spi/drivers/zx279201`),
//! ARM32hf OEM runtime ELF validation, and UX3326S dual-register 1490nm laser safety interlock.
//!
//! Reuses `zte_pon_core::ux3326s_fttr` parsers, I2C DDM decoders, and dual-register
//! interlock coordinates (`0x004400` + `0x030400`).

use std::fs;
use std::path::{Path, PathBuf};
use zte_pon_core::ux3326s_fttr::{
    self, assert_laser_tx_disable_paths, parse_fttr_kv_text, parse_gpon_snapshot,
    parse_miniolt_runtime_json, parse_serdes_snapshot, parse_sysfs_file, probe_ux3326s,
    FttrStatus, Ux3326sState, Zx201State, ZTE_FTTR_I2C_BUS_DEFAULT, ZTE_FTTR_MINIOLT_STATE,
    ZTE_FTTR_UX3326S_ADDR, ZX201_REG_GPON_DTX_TX_CFG, ZX201_REG_MINIOLT_TX_DIS,
};
use zte_sys::sysfs;
use zte_sys::uapi_shm::{
    ZTE_FTTR_CDR_LOCKED, ZTE_FTTR_ENABLED, ZTE_FTTR_GPON_VALID, ZTE_FTTR_PLL_LOCKED,
    ZTE_FTTR_READY_VALID, ZTE_FTTR_RX_LOS, ZTE_FTTR_SERDES_VALID, ZTE_FTTR_TX_VALID,
};

pub const DEFAULT_SPI_DRIVER_ROOT: &str = "/sys/bus/spi/drivers/zx279201";
pub const DEFAULT_ETH_SYSFS: &str = "/sys/devices/platform/soc/19000000.ethernet";
pub const DEFAULT_NET_ROOT: &str = "/sys/class/net";
pub const DEFAULT_OEM_DIR: &str = "/etc/zte-miniolt";
pub const DEFAULT_SHIM_LIBDIR: &str = "/usr/libexec/zte-miniolt/lib";

// Class 1M / UX3326S optical safety envelopes for 1490nm downstream FTTR BOSA
pub const SAFE_TEMP_MIN_C: f64 = -10.0;
pub const SAFE_TEMP_MAX_C: f64 = 80.0;
pub const SAFE_VCC_MIN_V: f64 = 3.00;
pub const SAFE_VCC_MAX_V: f64 = 3.60;
pub const SAFE_TX_BIAS_MAX_MA: f64 = 90.0;
pub const SAFE_TX_POWER_MAX_DBM: f64 = 7.0;

/// Overridable filesystem paths matching `package/zte/zte-miniolt/files/{run-miniolt.sh,zte-miniolt-ctl}`.
#[derive(Clone, Debug)]
pub struct HardwarePaths {
    pub spi_driver_root: PathBuf,
    pub eth_sysfs: PathBuf,
    pub net_root: PathBuf,
    pub oem_dir: PathBuf,
    pub shim_libdir: PathBuf,
    pub runtime_state_json: PathBuf,
    pub i2c_bus: i32,
    pub skip_i2c_probe: bool,
}

impl Default for HardwarePaths {
    fn default() -> Self {
        Self {
            spi_driver_root: sysfs::resolve_path(
                &std::env::var("ZTE_MINIOLT_SPI_ROOT")
                    .unwrap_or_else(|_| DEFAULT_SPI_DRIVER_ROOT.to_string()),
            ),
            eth_sysfs: sysfs::resolve_path(
                &std::env::var("ZTE_MINIOLT_ETH_SYSFS")
                    .unwrap_or_else(|_| DEFAULT_ETH_SYSFS.to_string()),
            ),
            net_root: sysfs::resolve_path(
                &std::env::var("ZTE_MINIOLT_NET_ROOT")
                    .unwrap_or_else(|_| DEFAULT_NET_ROOT.to_string()),
            ),
            oem_dir: sysfs::resolve_path(
                &std::env::var("ZTE_MINIOLT_OEM_DIR")
                    .unwrap_or_else(|_| DEFAULT_OEM_DIR.to_string()),
            ),
            shim_libdir: sysfs::resolve_path(
                &std::env::var("ZTE_MINIOLT_SHIM_LIBDIR")
                    .unwrap_or_else(|_| DEFAULT_SHIM_LIBDIR.to_string()),
            ),
            runtime_state_json: sysfs::resolve_path(
                &std::env::var("ZTE_MINIOLT_STATE_JSON")
                    .unwrap_or_else(|_| ZTE_FTTR_MINIOLT_STATE.to_string()),
            ),
            i2c_bus: ZTE_FTTR_I2C_BUS_DEFAULT,
            skip_i2c_probe: false,
        }
    }
}

/// Discovered ZX279201 companion SPI sysfs directory & interface metrics.
#[derive(Clone, Debug, Default)]
pub struct MiniOltHardwareSnapshot {
    pub spi_dir: Option<PathBuf>,
    pub fttr_ctrl_path: Option<PathBuf>,
    pub fttr_status_path: Option<PathBuf>,
    pub fttr: FttrStatus,
    pub serdes_raw: String,
    pub gpon_raw: String,
    pub spi_stats_raw: String,
    pub gpon_counters_raw: String,
    pub miniolt_rx_packets: u64,
    pub miniolt_tx_packets: u64,
    pub fttr0_rx_packets: u64,
    pub fttr0_tx_packets: u64,
    pub fttr0_present: bool,
    pub miniolt_netdev_present: bool,
    pub fttr_gem_list: Vec<u16>,
    pub oem_runtime_ready: bool,
    pub shim_present: bool,
    pub runtime_state_active: bool,
}

/// Discovers the ZX279201 SPI device node under `spi_driver_root` (matching `find_miniolt_sysfs()`
/// in `run-miniolt.sh` and `zte-miniolt-ctl`: looks for `fttr_ctrl` or `miniolt_serdes`).
pub fn discover_zx279201_spi_dir(spi_driver_root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(spi_driver_root).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        if dir.join("fttr_ctrl").exists()
            || dir.join("miniolt_serdes").exists()
            || dir.join("fttr_status").exists()
        {
            return Some(dir);
        }
    }
    None
}

fn read_trimmed_path(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    Some(text.trim().to_string())
}

fn read_u64_path(path: &Path) -> u64 {
    read_trimmed_path(path)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Parses whitespace-separated active GEM Port IDs (`1..=4095`) from `fttr0/fttr_gem_list`.
pub fn parse_gem_list_text(text: &str) -> Vec<u16> {
    let mut gems = Vec::new();
    for tok in text.split_ascii_whitespace() {
        if let Ok(v) = tok.parse::<u16>() {
            if (1..=4095).contains(&v) && !gems.contains(&v) {
                gems.push(v);
            }
        }
    }
    gems
}

/// Validates a 32-bit little-endian ARM hard-float ELF header (`e_ident=7f454c460101`,
/// `e_machine=EM_ARM(40)`, `e_flags & 0x0400 EF_ARM_ABI_FLOAT_HARD`), matching `zte-miniolt-ctl`.
pub fn validate_armhf_elf_bytes(hdr: &[u8]) -> Result<(), &'static str> {
    if hdr.len() < 40 {
        return Err("file truncated (<40 bytes)");
    }
    if hdr[0..6] != [0x7f, b'E', b'L', b'F', 0x01, 0x01] {
        return Err("not a 32-bit little-endian ELF");
    }
    let e_machine = u16::from_le_bytes([hdr[18], hdr[19]]);
    if e_machine != 40 {
        return Err("not an ARM ELF (e_machine != EM_ARM)");
    }
    let e_flags = u32::from_le_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);
    if (e_flags & 0x0400) == 0 {
        return Err("missing EF_ARM_ABI_FLOAT_HARD (0x0400)");
    }
    Ok(())
}

pub fn validate_armhf_elf_file(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("{} must be a regular file (not symlink)", path.display()));
    }
    let data = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    validate_armhf_elf_bytes(&data).map_err(|e| format!("{}: {e}", path.display()))
}

/// Probes complete ZX279201 + UX3326S + netdev + runtime hardware snapshot.
pub fn probe_hardware(paths: &HardwarePaths) -> MiniOltHardwareSnapshot {
    let mut snap = MiniOltHardwareSnapshot::default();

    let spi_dir = discover_zx279201_spi_dir(&paths.spi_driver_root);
    let mut zx = Zx201State {
        tx_disable: true, // Fail-safe default: laser OFF until hardware confirms otherwise
        ..Default::default()
    };

    if let Some(ref dir) = spi_dir {
        snap.spi_dir = Some(dir.clone());
        let ctrl_p = dir.join("fttr_ctrl");
        if ctrl_p.exists() {
            snap.fttr_ctrl_path = Some(ctrl_p);
        }
        let status_p = dir.join("fttr_status");
        if status_p.exists() {
            snap.fttr_status_path = Some(status_p.clone());
            if let Ok(text) = fs::read_to_string(&status_p) {
                let _ = parse_fttr_kv_text(&text, &mut zx);
            }
        }
        if let Some(serdes) = read_trimmed_path(&dir.join("miniolt_serdes")) {
            if let Some(flags) = parse_serdes_snapshot(&serdes) {
                zx.flags |= flags;
            }
            snap.serdes_raw = serdes;
        }
        if let Some(gpon) = read_trimmed_path(&dir.join("miniolt_gpon")) {
            if let Some(flags) = parse_gpon_snapshot(&gpon) {
                zx.flags |= flags;
            }
            snap.gpon_raw = gpon;
        }
        snap.spi_stats_raw = read_trimmed_path(&dir.join("miniolt_spi_stats")).unwrap_or_default();
        snap.gpon_counters_raw =
            read_trimmed_path(&dir.join("miniolt_gpon_counters")).unwrap_or_default();
        zx.present = zx.flags != 0 || zx.chip_id != 0 || snap.fttr_ctrl_path.is_some();
    } else {
        // Fallback to legacy ethernet platform sysfs path
        let legacy_status = paths.eth_sysfs.join("zx279201_fttr");
        let legacy_ctrl = paths.eth_sysfs.join("zx279201_fttr_ctrl");
        if legacy_ctrl.exists() {
            snap.fttr_ctrl_path = Some(legacy_ctrl);
        }
        if let Some(st) = legacy_status
            .to_str()
            .and_then(parse_sysfs_file)
        {
            snap.fttr_status_path = Some(legacy_status);
            zx = st;
        }
    }

    // Probe UX3326S BOSA (read-only I2C or optional test override file `ux3326s_ddm.kv`)
    let mut bosa = if paths.skip_i2c_probe {
        Ux3326sState {
            i2c_bus: paths.i2c_bus,
            i2c_addr: ZTE_FTTR_UX3326S_ADDR,
            chip: ux3326s_fttr::UX3326S_CHIP_ID_MAGIC.to_string(),
            calib_status: "uncalibrated".to_string(),
            calib_part: "mtd3:parameter tags".to_string(),
            ..Default::default()
        }
    } else {
        probe_ux3326s(paths.i2c_bus, ZTE_FTTR_UX3326S_ADDR)
    };

    // Allow fixture-based BOSA DDM injection via `<spi_dir>/ux3326s_mock` for offline verification
    if !bosa.present {
        if let Some(ref dir) = spi_dir {
            if let Ok(mock_txt) = fs::read_to_string(dir.join("ux3326s_mock")) {
                parse_mock_bosa(&mock_txt, &mut bosa);
            }
        }
    }

    let mut fttr = FttrStatus {
        present: zx.present || bosa.present,
        zx201: zx,
        bosa,
        ..Default::default()
    };
    if fttr.bosa.calibrated {
        fttr.miniolt_phase = "calibrated".to_string();
    }
    if let Ok(text) = fs::read_to_string(&paths.runtime_state_json) {
        parse_miniolt_runtime_json(&text, &mut fttr);
        snap.runtime_state_active = text.contains("\"active\":true");
    }
    snap.fttr = fttr;

    // Netdevs & active GEM list
    let miniolt_dev = paths.net_root.join("mini-olt");
    let fttr0_dev = paths.net_root.join("fttr0");
    snap.miniolt_netdev_present = miniolt_dev.is_dir();
    snap.fttr0_present = fttr0_dev.is_dir();
    snap.miniolt_rx_packets = read_u64_path(&miniolt_dev.join("statistics/rx_packets"));
    snap.miniolt_tx_packets = read_u64_path(&miniolt_dev.join("statistics/tx_packets"));
    snap.fttr0_rx_packets = read_u64_path(&fttr0_dev.join("statistics/rx_packets"));
    snap.fttr0_tx_packets = read_u64_path(&fttr0_dev.join("statistics/tx_packets"));
    if let Some(gems_txt) = read_trimmed_path(&fttr0_dev.join("fttr_gem_list")) {
        snap.fttr_gem_list = parse_gem_list_text(&gems_txt);
    }

    let oem_bin = paths.oem_dir.join("xpondrvARM32.bin");
    let oem_ld = paths.oem_dir.join("lib/ld-linux-armhf.so.3");
    snap.oem_runtime_ready =
        validate_armhf_elf_file(&oem_bin).is_ok() && validate_armhf_elf_file(&oem_ld).is_ok();
    snap.shim_present = paths.shim_libdir.join("libctsgw.so").is_file();

    snap
}

fn parse_mock_bosa(text: &str, bosa: &mut Ux3326sState) {
    for line in text.lines() {
        for tok in line.split_ascii_whitespace() {
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            match k {
                "present" => bosa.present = v == "1" || v == "true",
                "calibrated" => {
                    bosa.calibrated = v == "1" || v == "true";
                    bosa.calib_status = if bosa.calibrated {
                        "calibrated".to_string()
                    } else {
                        "uncalibrated".to_string()
                    };
                }
                "valid_ddm" => bosa.valid_ddm = v == "1" || v == "true",
                "temp_c" => {
                    if let Ok(x) = v.parse::<f64>() {
                        bosa.temp_c = x;
                    }
                }
                "vcc_v" => {
                    if let Ok(x) = v.parse::<f64>() {
                        bosa.vcc_v = x;
                    }
                }
                "tx_bias_ma" => {
                    if let Ok(x) = v.parse::<f64>() {
                        bosa.tx_bias_ma = x;
                    }
                }
                "tx_power_dbm" => {
                    if let Ok(x) = v.parse::<f64>() {
                        bosa.tx_power_dbm = x;
                    }
                }
                "rx_power_dbm" => {
                    if let Ok(x) = v.parse::<f64>() {
                        bosa.rx_power_dbm = x;
                    }
                }
                _ => {}
            }
        }
    }
}

/// Complete multi-gate 1490nm downstream FTTR laser safety evaluation report.
#[derive(Clone, Debug, PartialEq)]
pub struct LaserSafetyReport {
    pub safe_to_enable: bool,
    pub laser_currently_enabled: bool,
    pub dual_reg_tx_dis_addr: u32,
    pub dual_reg_dtx_cfg_addr: u32,
    pub gate_zx279201_ready: bool,
    pub gate_serdes_pll_locked: bool,
    pub gate_bosa_calibrated: bool,
    pub gate_optical_ddm_safe: bool,
    pub gate_transceiver_seated: bool,
    pub gate_control_plane_ready: bool,
    pub failed_gates: Vec<String>,
}

/// Evaluates EVERY hardware & optical safety interlock gate before permitting 1490nm laser TX.
pub fn evaluate_laser_safety(snap: &MiniOltHardwareSnapshot) -> LaserSafetyReport {
    let zx = &snap.fttr.zx201;
    let bosa = &snap.fttr.bosa;
    let flags = zx.flags;

    let mut failed = Vec::new();

    let gate_zx279201_ready = zx.present
        && (((flags & ZTE_FTTR_READY_VALID) != 0 && zx.ready)
            || (zx.chip_id != 0 && (flags & ZTE_FTTR_TX_VALID) != 0));
    if !gate_zx279201_ready {
        failed.push("zx279201_not_ready".to_string());
    }

    let gate_serdes_pll_locked = (flags & ZTE_FTTR_SERDES_VALID) != 0
        && (flags & ZTE_FTTR_ENABLED) != 0
        && (flags & ZTE_FTTR_PLL_LOCKED) != 0;
    if !gate_serdes_pll_locked {
        failed.push("downstream_serdes_pll_unlocked".to_string());
    }

    let gate_bosa_calibrated = bosa.present && bosa.calibrated;
    if !gate_bosa_calibrated {
        failed.push("ux3326s_uncalibrated_or_missing".to_string());
    }

    let gate_transceiver_seated = if (flags & ZTE_FTTR_READY_VALID) != 0 {
        !zx.pon_abs && zx.bob_reset_n
    } else {
        !zx.pon_abs
    };
    if !gate_transceiver_seated {
        failed.push("optical_bosa_absent_or_in_reset".to_string());
    }

    let mut gate_optical_ddm_safe = true;
    if bosa.valid_ddm {
        if !(SAFE_TEMP_MIN_C..=SAFE_TEMP_MAX_C).contains(&bosa.temp_c) {
            gate_optical_ddm_safe = false;
            failed.push(format!("bosa_temp_out_of_range({:.1}C)", bosa.temp_c));
        }
        if !(SAFE_VCC_MIN_V..=SAFE_VCC_MAX_V).contains(&bosa.vcc_v) {
            gate_optical_ddm_safe = false;
            failed.push(format!("bosa_vcc_out_of_range({:.3}V)", bosa.vcc_v));
        }
        if bosa.tx_bias_ma < 0.0 || bosa.tx_bias_ma > SAFE_TX_BIAS_MAX_MA {
            gate_optical_ddm_safe = false;
            failed.push(format!("bosa_tx_bias_unsafe({:.1}mA)", bosa.tx_bias_ma));
        }
        if bosa.tx_power_dbm > SAFE_TX_POWER_MAX_DBM {
            gate_optical_ddm_safe = false;
            failed.push(format!("bosa_tx_power_exceeds_class1m({:.2}dBm)", bosa.tx_power_dbm));
        }
    } else if !bosa.calibrated {
        gate_optical_ddm_safe = false;
        failed.push("bosa_ddm_unavailable_uncalibrated".to_string());
    }

    let gate_control_plane_ready = snap.runtime_state_active || zx.fttr_ctrl_en;
    if !gate_control_plane_ready {
        failed.push("miniolt_control_plane_not_active".to_string());
    }

    let laser_currently_enabled = (flags & ZTE_FTTR_TX_VALID) != 0 && !zx.tx_disable;
    let safe_to_enable = failed.is_empty();

    LaserSafetyReport {
        safe_to_enable,
        laser_currently_enabled,
        dual_reg_tx_dis_addr: ZX201_REG_MINIOLT_TX_DIS,
        dual_reg_dtx_cfg_addr: ZX201_REG_GPON_DTX_TX_CFG,
        gate_zx279201_ready,
        gate_serdes_pll_locked,
        gate_bosa_calibrated,
        gate_optical_ddm_safe,
        gate_transceiver_seated,
        gate_control_plane_ready,
        failed_gates: failed,
    }
}

/// Unconditionally disables the 1490nm downstream FTTR laser (`tx_disable=1`) and verifies
/// the dual-register hardware readback via `zte_pon_core::ux3326s_fttr::assert_laser_tx_disable_paths`.
pub fn disable_laser_verified(paths: &HardwarePaths) -> Result<(), String> {
    let snap = probe_hardware(paths);
    let ctrl = snap
        .fttr_ctrl_path
        .as_ref()
        .and_then(|p| p.to_str())
        .ok_or_else(|| "zx279201 fttr_ctrl sysfs path not found".to_string())?;
    let status = snap
        .fttr_status_path
        .as_ref()
        .and_then(|p| p.to_str())
        .ok_or_else(|| "zx279201 fttr_status sysfs path not found".to_string())?;

    assert_laser_tx_disable_paths(ctrl, status)
        .map_err(|rc| format!("hardware dual-register tx_disable=1 verification failed (err={rc})"))
}

/// Enables the 1490nm downstream FTTR laser ONLY if EVERY hardware & optical safety interlock
/// gate passes. If ANY gate fails, re-asserts `tx_disable=1` and returns an error listing
/// every failed gate.
pub fn enable_laser_verified(paths: &HardwarePaths) -> Result<LaserSafetyReport, String> {
    let snap = probe_hardware(paths);
    let report = evaluate_laser_safety(&snap);

    let ctrl = snap
        .fttr_ctrl_path
        .as_ref()
        .ok_or_else(|| "zx279201 fttr_ctrl sysfs path not found".to_string())?;
    let status = snap
        .fttr_status_path
        .as_ref()
        .ok_or_else(|| "zx279201 fttr_status sysfs path not found".to_string())?;

    if !report.safe_to_enable {
        // Fail-safe: force laser OFF whenever an enable request fails safety interlock!
        let _ = fs::write(ctrl, "tx_disable=1\n");
        return Err(format!(
            "refusing to enable 1490nm laser; failed safety gates: {}",
            report.failed_gates.join(", ")
        ));
    }

    fs::write(ctrl, "tx_disable=0\n")
        .map_err(|e| format!("failed to write tx_disable=0 to {}: {e}", ctrl.display()))?;

    // Verify hardware readback
    let verify = status
        .to_str()
        .and_then(parse_sysfs_file)
        .ok_or_else(|| {
            let _ = fs::write(ctrl, "tx_disable=1\n");
            "failed to read back fttr_status after tx_disable=0; forced laser OFF".to_string()
        })?;
    if (verify.flags & ZTE_FTTR_TX_VALID) == 0 || verify.tx_disable {
        return Err("hardware readback did not confirm tx_disable=0".to_string());
    }

    let mut out = report;
    out.laser_currently_enabled = true;
    Ok(out)
}

/// Clears active downstream GEM port routing on `fttr0/fttr_gem_list` (matches `run-miniolt.sh`).
pub fn clear_fttr_gem_list(paths: &HardwarePaths) {
    let gem_path = paths.net_root.join("fttr0/fttr_gem_list");
    if gem_path.exists() {
        let _ = fs::write(gem_path, "");
    }
}

/// RAII fail-safe guard matching `run-miniolt.sh` `trap cleanup EXIT INT TERM HUP`:
/// unconditionally re-asserts `tx_disable=1` and clears `fttr0/fttr_gem_list` on drop!
pub struct LaserSafetyGuard {
    ctrl_path: Option<PathBuf>,
    gem_list_path: PathBuf,
    armed: bool,
}

impl LaserSafetyGuard {
    pub fn arm(paths: &HardwarePaths) -> Self {
        let spi_dir = discover_zx279201_spi_dir(&paths.spi_driver_root);
        let ctrl_path = spi_dir
            .map(|d| d.join("fttr_ctrl"))
            .filter(|p| p.exists())
            .or_else(|| {
                let p = paths.eth_sysfs.join("zx279201_fttr_ctrl");
                p.exists().then_some(p)
            });
        Self {
            ctrl_path,
            gem_list_path: paths.net_root.join("fttr0/fttr_gem_list"),
            armed: true,
        }
    }

    pub fn assert_off_now(&self) {
        if let Some(ref ctrl) = self.ctrl_path {
            let _ = fs::write(ctrl, "tx_disable=1\n");
        }
        if self.gem_list_path.exists() {
            let _ = fs::write(&self.gem_list_path, "");
        }
    }

    pub fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for LaserSafetyGuard {
    fn drop(&mut self) {
        if self.armed {
            self.assert_off_now();
        }
    }
}

/// Helper exposing `ZTE_FTTR_RX_LOS`, `ZTE_FTTR_CDR_LOCKED`, `ZTE_FTTR_GPON_VALID` summary flags.
pub fn serdes_flags_summary(flags: u16) -> (bool, bool, bool, bool, bool) {
    (
        (flags & ZTE_FTTR_ENABLED) != 0,
        (flags & ZTE_FTTR_PLL_LOCKED) != 0,
        (flags & ZTE_FTTR_RX_LOS) != 0,
        (flags & ZTE_FTTR_CDR_LOCKED) != 0,
        (flags & ZTE_FTTR_GPON_VALID) != 0,
    )
}
