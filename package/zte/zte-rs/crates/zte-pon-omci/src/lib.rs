// SPDX-License-Identifier: GPL-2.0-only
//! ZTE ZX279133 PON OMCI stack, `zte-ponctl` CLI, and `zte-pond` daemon.
//!
//! Built directly on `zte-pon-core` (zero duplicate crypto, UCI/TAGH0201,
//! EPON OAM, FTTR UX3326S, or SeqLock SHM code) and `zte-sys` only.

pub mod calib_bin;
pub mod ctx;
pub mod omci_flow;
pub mod omci_mib;
pub mod os_ffi;
pub mod ponctl;
pub mod pond;

pub use ponctl::main_zte_ponctl;
pub use pond::{main_zte_pond, main_zte_pondctl};
pub use zte_pon_core::{crypto, epon_oam, pon_shm as shm, uci_cfg as config, ux3326s_fttr as fttr};

#[cfg(test)]
mod tests;
