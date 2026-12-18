// SPDX-License-Identifier: GPL-2.0-only
//! ZTE ZX279133 / ZX279132 SQM Autorate Engine, BOSA Optical Calibration,
//! ZOAF v2 Binary Database, and Zero-NAND 24h MAC/App Ring History.
//!
//! Zero external crates — uses only `std` + `zte-sys`.

mod common;
pub mod autorate;
pub mod oaf_db;
pub mod pon_calibrate;
pub mod sqm_hist;

pub use autorate::main_sqm_npu_autorate;
pub use pon_calibrate::main_pon_calibrate;

#[cfg(test)]
mod tests;
