// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust hardware utilities for ZTE ZX279133/ZX279132:
//! - `zte-fwslot`: SR1010 dual-slot & single-slot NAND firmware flasher/selector
//! - `zte-wlan-caldata`: Read-only MT7916/MT7915 raw/JFFS2 factory EEPROM extractor
//! - `zx-sec-ctl`: BTTL SEC zero-copy WC arena, `/dev/crypto`, and kTLS verifier/benchmark

pub mod caldata;
pub mod fwslot;
pub mod sec_ctl;

pub use caldata::main_zte_wlan_caldata;
pub use fwslot::main_zte_fwslot;
pub use sec_ctl::main_zx_sec_ctl;
