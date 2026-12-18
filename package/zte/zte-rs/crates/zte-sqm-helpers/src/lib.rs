// SPDX-License-Identifier: GPL-2.0-only
//! ZTE G100S-17N3 SQM & Wi-Fi 7 helpers (`zte-npu-status`, `zte-mru`, `zte-wifi7`).
//!
//! Zero external crates — pure Rust `std` + `zte-sys`.
//! Follows the `zte-core-bin` C-style `argv` contract: `args[0]` is the applet name
//! and `args[1..]` are the CLI subcommand arguments.

pub mod common;
pub mod diag;
pub mod mru;
pub mod npu_status;
pub mod uci_compat;
pub mod wifi7;

fn cli_args(args: &[String]) -> &[String] {
    if args.is_empty() {
        &[]
    } else {
        &args[1..]
    }
}

/// Entrypoint for `/usr/sbin/zte-npu-status`.
pub fn main_zte_npu_status(args: &[String]) -> i32 {
    npu_status::run(cli_args(args))
}

/// Entrypoint for `/usr/sbin/zte-mru`.
pub fn main_zte_mru(args: &[String]) -> i32 {
    mru::run(cli_args(args))
}

/// Entrypoint for `/usr/sbin/zte-wifi7`.
pub fn main_zte_wifi7(args: &[String]) -> i32 {
    wifi7::run(cli_args(args))
}

/// Entrypoint for `/usr/sbin/zte-diag`.
pub fn main_zte_diag(args: &[String]) -> i32 {
    diag::run(cli_args(args))
}
