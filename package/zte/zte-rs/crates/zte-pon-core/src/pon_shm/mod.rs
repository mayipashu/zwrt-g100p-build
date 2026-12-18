// SPDX-License-Identifier: GPL-2.0-only
//! Zero-copy C11-interoperable SeqLock mmap telemetry engine for `/var/run/zte-pon.shm` (ABI v4).
//!
//! Architecture:
//! - [`seqlock`] — safe RAII `ShmWriter` / `ShmReader`, EPON FEC flag calculator, FNV-1a static hash
//! - [`samplers`] — pure parsers & telemetry transformers (optical sparkline ring, FTTR, ZX201,
//!   bounded conntrack reader, firewall UCI, meminfo/swaps, port rate math)
//! - [`engine`] — Linux adaptive `ShmEngine` (2s viewer / 30s idle / `NETLINK_ROUTE` instant wakeup)

pub mod engine;
pub mod home;
pub mod samplers;
pub mod seqlock;

pub use engine::{
    ShmEngine, CPU_POL_DIR, ETH_SYS_DIR, L2BR_DBG_PATH, SHM_FAST_INTERVAL_MS,
    SHM_IDLE_INTERVAL_MS, SHM_SLOW_SUB_INTERVAL, SHM_VIEWER_LEASE_MS,
};
pub use samplers::{
    compute_port_rates, extract_kv_token, parse_firewall_uci, parse_meminfo_text, parse_swaps_text,
    parse_temp_x10, parse_zx201_bit, push_optical_ddm_sample, sample_conntrack_reader,
    sample_conntrack_text, sample_zx201_into, store_fttr_into, PortPrev,
};
pub use seqlock::{
    compute_epon_fec_flags, compute_static_hash, init_stage_shm, read_epon_fec, ShmReader,
    ShmWriter,
};
pub use zte_sys::uapi_shm::{
    shm_read_snapshot, shm_write_begin, shm_write_end, zte_pon_shm, zte_pon_shm_flow,
    zte_pon_shm_l2br_slot, zte_pon_shm_port, zte_pon_shm_vlan, ZTE_EPON_FEC_RX, ZTE_EPON_FEC_TX,
    ZTE_EPON_FEC_VALID, ZTE_FTTR_CDR_LOCKED, ZTE_FTTR_COUNTS_VALID, ZTE_FTTR_ENABLED,
    ZTE_FTTR_GPON_VALID, ZTE_FTTR_PLL_LOCKED, ZTE_FTTR_READY_VALID, ZTE_FTTR_RX_LOS,
    ZTE_FTTR_SERDES_VALID, ZTE_FTTR_TX_VALID, ZTE_FTTR_UDBR_DONE, ZTE_FTTR_URXR_DONE,
    ZTE_PON_SHM_DBM_INVALID, ZTE_PON_SHM_HIST_LEN, ZTE_PON_SHM_MAGIC, ZTE_PON_SHM_MAX_FLOWS,
    ZTE_PON_SHM_MAX_L2BR, ZTE_PON_SHM_MAX_PORTS, ZTE_PON_SHM_MAX_VLANS, ZTE_PON_SHM_PATH,
    ZTE_PON_SHM_VERSION, ZTE_ZX201_CPU_VALID, ZTE_ZX201_LAN1_INDEX, ZTE_ZX201_PHY_VALID,
    ZTE_ZX201_READY_VALID, ZTE_ZX201_SPI_LINKS, ZTE_ZX201_XMAC3_UP, ZTE_ZX201_XMAC3_VALID,
};
