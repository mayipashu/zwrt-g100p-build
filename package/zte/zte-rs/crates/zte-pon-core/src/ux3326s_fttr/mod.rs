// SPDX-License-Identifier: GPL-2.0-only
//! ZTE ZXEN G100S-17N3 FTTR Downstream Optical (UX3326S @ I2C-1 `0x60`) &
//! ZX279201 Mini-OLT Telemetry / Safe Calibration Module.
//!
//! Architecture:
//! - [`math`] — pure IEEE CRC32, 5744B blob validator, 10b/6b LUT packers, SFF-8472 DDM decoder
//! - [`parse`] — pure ZX279201 SPI/sysfs/JSON parsers and exact JSON serializer
//! - [`io`] — Linux SPI companion discovery, read-only UX3326S I2C probe, dual-register
//!   hardware laser safety interlock (`tx_disable=1`), paced I2C calibration, `mtd3` RO mount

pub mod io;
pub mod math;
pub mod parse;

pub const ZTE_FTTR_I2C_BUS_DEFAULT: i32 = 1;
pub const ZTE_FTTR_UX3326S_ADDR: u8 = 0x60;
pub const ZTE_ZX201_SPI_ROOT: &str = "/sys/bus/spi/devices";
pub const ZTE_FTTR_SYSFS_PATH: &str = "/sys/devices/platform/soc/19000000.ethernet/zx279201_fttr";
pub const ZTE_FTTR_CTRL_PATH: &str =
    "/sys/devices/platform/soc/19000000.ethernet/zx279201_fttr_ctrl";
pub const ZTE_FTTR_CALIB_STATE: &str = "/var/run/zte-fttr-calib.state";
pub const ZTE_FTTR_MINIOLT_STATE: &str = "/var/run/zte-miniolt/state.json";

/// Dual-register ZX279201 hardware laser TXDisable interlock coordinates (patch 765).
pub const ZX201_REG_MINIOLT_TX_DIS: u32 = 0x004400;
pub const ZX201_REG_GPON_DTX_TX_CFG: u32 = 0x030400;

/// Factory calibration blob: `mtd3` (`parameter tags`) `/bob_ux3326s.bin`.
pub const ZTE_FTTR_CALIB_FILE_SIZE: usize = 5744;
pub const ZTE_FTTR_CALIB_PAYLOAD_SIZE: usize = 5740;

// Verified bob_ux3326s.bin offsets (UX3326S.ko:load_A2_Table_to_UX3326S)
pub const UX3326S_OFF_LOWER_A2: usize = 0x0100;
pub const UX3326S_LEN_LOWER_A2: usize = 108;
pub const UX3326S_OFF_PAGE80: usize = 0x0200;
pub const UX3326S_LEN_PAGE80: usize = 44;
pub const UX3326S_OFF_PAGE81: usize = 0x0A00;
pub const UX3326S_CNT_PAGE81: usize = 84;
pub const UX3326S_LEN_PAGE81: usize = 105;
pub const UX3326S_OFF_PAGE82: usize = 0x0B00;
pub const UX3326S_CNT_PAGE82: usize = 84;
pub const UX3326S_LEN_PAGE82: usize = 105;
pub const UX3326S_OFF_PAGE84: usize = 0x0C00;
pub const UX3326S_CNT_PAGE84: usize = 42;
pub const UX3326S_LEN_PAGE84: usize = 53;
pub const UX3326S_OFF_PAGE83: usize = 0x0D00;
pub const UX3326S_CNT_PAGE83: usize = 42;
pub const UX3326S_LEN_PAGE83: usize = 53;
pub const UX3326S_OFF_PAGE85: usize = 0x0F00;
pub const UX3326S_CNT_PAGE85: usize = 42;
pub const UX3326S_LEN_PAGE85: usize = 32;

// UX3326S I2C register coordinates
pub const UX3326S_REG_CALIB_COEFF_START: u8 = 0x2c;
pub const UX3326S_REG_CALIB_COEFF_LEN: usize = 40;
pub const UX3326S_REG_DDM_START: u8 = 0x6d;
pub const UX3326S_REG_DDM_LEN: usize = 10;
pub const UX3326S_REG_PASSWD0: u8 = 0x7b;
pub const UX3326S_REG_PAGE_SEL: u8 = 0x7f;
pub const UX3326S_REG_P80_LATCH: u8 = 0x90;
pub const UX3326S_REG_P80_CHIP_ID: u8 = 0xc4;

pub const UX3326S_I2C_READ_CHUNK: usize = 16;
pub const UX3326S_CHIP_ID_LEN: usize = 7;
pub const UX3326S_CHIP_ID_MAGIC: &str = "UX3326S";
pub const UX3326S_DDM_FLOOR_DBM: f64 = -40.0;
pub const UX3326S_UNLOCK_SEQ: [u8; 4] = [0x66, 0x99, 0x55, 0xaa];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Zx201State {
    pub present: bool,
    pub ready: bool,
    pub flags: u16,
    pub chip_id: u32,
    pub uid: String,
    pub miniolt_status: u32,
    pub init_sta: u32,
    pub optical_state: u32,
    pub serdes_rst: u32,
    pub pon_abs: bool,
    pub bob_reset_n: bool,
    pub tx_disable: bool,
    pub fttr_ctrl_en: bool,
    pub pon_serdes_mode: u32,
    pub serdes_pll: u32,
    pub serdes_rxlos: u32,
    pub die_temp_efuse: u32,
    pub die_temp_raw: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ux3326sState {
    pub present: bool,
    pub i2c_bus: i32,
    pub i2c_addr: u8,
    pub chip: String,
    pub calibrated: bool,
    pub calib_status: String,
    pub calib_part: String,
    pub calib_bytes: u32,
    pub has_raw_ddm: bool,
    pub raw_ddm: [u8; UX3326S_REG_DDM_LEN],
    pub valid_ddm: bool,
    pub temp_c: f64,
    pub vcc_v: f64,
    pub tx_bias_ma: f64,
    pub tx_power_dbm: f64,
    pub rx_power_dbm: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FttrStatus {
    pub present: bool,
    pub mode: String,
    pub miniolt_phase: String,
    pub onu_counts_valid: bool,
    pub onu_online: u32,
    pub onu_total: u32,
    pub zx201: Zx201State,
    pub bosa: Ux3326sState,
}

impl Default for FttrStatus {
    fn default() -> Self {
        Self {
            present: false,
            mode: String::from("gpon_sym_2g5"),
            miniolt_phase: String::from("telemetry_only"),
            onu_counts_valid: false,
            onu_online: 0,
            onu_total: 0,
            zx201: Zx201State::default(),
            bosa: Ux3326sState::default(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FttrCalibResult {
    pub chip_id: String,
    pub crc_stored: u32,
    pub crc_computed: u32,
    pub bytes_written: u32,
    pub pages_verified: u32,
    pub already_calibrated: bool,
}

pub use io::{
    assert_laser_tx_disable, assert_laser_tx_disable_paths, calibrate_auto_mtd3,
    calibrate_from_file, collect_status, find_spi_attr, parse_sysfs_file, probe_ux3326s,
    read_spi, read_zx201_links,
};
pub use math::{
    coeffs_are_calibrated, crc32_ieee, decode_ddm, pack_10bit, pack_6bit, validate_calib_blob,
};
pub use parse::{
    format_json, of_compatible_matches_zx201, parse_calib_state_text, parse_fttr_kv_text,
    parse_gpon_snapshot, parse_miniolt_runtime_json, parse_serdes_snapshot, parse_sysfs_text,
    parse_u32_auto,
};
