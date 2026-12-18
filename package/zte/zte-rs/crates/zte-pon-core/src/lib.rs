// SPDX-License-Identifier: GPL-2.0-only
//! Core PON subsystems for ZTE ZX279133 (`zte-pon-core`), rewritten cleanly in
//! memory-safe, zero-external-dependency Rust with 100% binary and wire-protocol parity:
//!
//! - [`pon_shm`] — C11-interoperable SeqLock mmap telemetry producer/reader (`/var/run/zte-pon.shm` v4)
//! - [`uci_cfg`] — Unified UCI `/etc/config/pon` loader + `TAGH0201` factory parameter parser
//! - [`epon_oam`] — IEEE 802.3ah Discovery + CTC 2.0/2.1/3.0 Extended OAM + LOID + Triple Churning
//! - [`ux3326s_fttr`] — FTTR Mini-OLT ZX279201 + UX3326S I2C DDM + safe calibration + laser interlock
//! - [`crypto`] — Pure AES-128, RFC 4493 AES-CMAC, FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA-256
//! - [`types`] — Shared PON domain structs, enum mappers, SN/MAC parsers, and runtime state

pub mod crypto;
pub mod epon_oam;
pub mod pon_shm;
pub mod sys_linux;
pub mod types;
pub mod uci_cfg;
pub mod ux3326s_fttr;
