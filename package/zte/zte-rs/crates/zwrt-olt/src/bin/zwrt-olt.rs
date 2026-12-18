// SPDX-License-Identifier: GPL-2.0-only
//! On-demand CLI binary for `zwrt-olt` (zero resident background daemon by default).

fn main() {
    let args: Vec<String> = std::env::args().collect();
    std::process::exit(zwrt_olt::run_cli(&args));
}
