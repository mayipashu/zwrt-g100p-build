// SPDX-License-Identifier: GPL-2.0-only
//! Pure, memory-safe Rust implementations of the 4 ZTE NPU control applets:
//! - `cpupin` (`main_cpupin`): multi-thread CPU affinity + nice pinning
//! - `npu-qos` (`main_npu_qos`): NPU hardware shaper, WRR scheduler, flags & tunnel control
//! - `client-limits` (`main_client_limits`): stateless per-MAC NPU rate limiter
//! - `zx279133-wan-ports` (`main_wan_ports`): UCI/netdev/DSA WAN topology sync

pub mod client_limits;
pub mod cpupin;
pub mod lowlat;
pub mod npu_ctl;
pub mod npu_qos;
pub mod wan_ports;

pub use client_limits::main_client_limits;
pub use cpupin::main_cpupin;
pub use lowlat::main_zte_lowlat;
pub use npu_qos::main_npu_qos;
pub use wan_ports::{collect_wan_phys_ports, is_companion_internal_port, main_wan_ports};
