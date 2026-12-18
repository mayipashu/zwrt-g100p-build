// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic 3-phase boot orchestrator for ZWRT-OS 2.0 PID 1:
//! - Phase 1: Early mounts, hardware watchdog, sysctl tuning, ZRAM kmods + LZ4/zstd swap
//! - Phase 2: Bulletproof UBIFS + OverlayFS on `/mnt` + `pivot_root("/mnt", "/mnt/rom")`
//!            + `MS_MOVE` of `/rom/{dev,proc,sys,run,tmp,overlay}` (with automatic tmpfs
//!            rescue fallback) and parallel dependency-ordered `.ko` loading with recursive
//!            ELF `.modinfo` `depends=` resolution
//! - Phase 3: Emergency LAN guarantee (`lo`, `eth0`, `br-lan` 192.168.1.1/24),
//!            Dropbear SSH (`-B` when root password is empty / rescue) + serial console,
//!            one-shot boot hooks (`zwrt-sandbox init-fortress`, `zwrt-netd apply`,
//!            `zwrt-fw apply`), BEFORE user daemons.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::os::raw::c_ulong;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use zte_sys::json::JsonWriter;

use crate::syscall::{
    boot_child_path, SysOps, MS_MOVE, MS_NOATIME, MS_NODEV, MS_NOEXEC, MS_NOSUID,
};
use crate::timing::{BootTimeline, StepStatus};
use crate::watchdog::{WatchdogController, DEFAULT_WDT_TIMEOUT_SECS};

#[derive(Debug, Clone, Copy)]
pub struct EarlyMountSpec {
    pub source: &'static str,
    pub target: &'static str,
    pub fstype: &'static str,
    pub flags: c_ulong,
    pub options: Option<&'static str>,
    pub required: bool,
}

/// Phase 1 deterministic kernel filesystem mount table.
pub const PHASE1_MOUNTS: &[EarlyMountSpec] = &[
    EarlyMountSpec {
        source: "devtmpfs",
        target: "/dev",
        fstype: "devtmpfs",
        flags: MS_NOSUID,
        options: Some("mode=0755,size=512k"),
        required: true,
    },
    EarlyMountSpec {
        source: "proc",
        target: "/proc",
        fstype: "proc",
        flags: MS_NOSUID | MS_NOEXEC | MS_NODEV,
        options: None,
        required: true,
    },
    EarlyMountSpec {
        source: "sysfs",
        target: "/sys",
        fstype: "sysfs",
        flags: MS_NOSUID | MS_NOEXEC | MS_NODEV,
        options: None,
        required: true,
    },
    EarlyMountSpec {
        source: "devpts",
        target: "/dev/pts",
        fstype: "devpts",
        flags: MS_NOSUID | MS_NOEXEC,
        options: Some("gid=5,mode=0620,ptmxmode=0666"),
        required: true,
    },
    EarlyMountSpec {
        source: "tmpfs",
        target: "/run",
        fstype: "tmpfs",
        flags: MS_NOSUID | MS_NODEV,
        options: Some("mode=0755,size=16m"),
        required: true,
    },
    EarlyMountSpec {
        source: "tmpfs",
        target: "/tmp",
        fstype: "tmpfs",
        flags: MS_NOSUID | MS_NODEV,
        options: Some("mode=1777,size=64m"),
        required: true,
    },
    EarlyMountSpec {
        source: "debugfs",
        target: "/sys/kernel/debug",
        fstype: "debugfs",
        flags: MS_NOSUID | MS_NOEXEC | MS_NODEV,
        options: None,
        required: false,
    },
    EarlyMountSpec {
        source: "cgroup2",
        target: "/sys/fs/cgroup",
        fstype: "cgroup2",
        flags: MS_NOSUID | MS_NOEXEC | MS_NODEV,
        options: Some("nsdelegate,memory_recursiveprot"),
        required: false,
    },
];

/// Phase 1 mounts moved from `/rom/<d>` -> `/<d>` via `MS_MOVE` immediately after `pivot_root`.
pub const PIVOT_MOVE_MOUNTS: &[&str] = &["dev", "proc", "sys", "run", "tmp", "overlay"];

/// Phase 1 early kernel modules required before `setup_zram` & BBR sysctl.
pub const PHASE1_EARLY_MODULES: &[ModuleSpec] = &[
    ModuleSpec {
        name: "zsmalloc",
        aliases: &[],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "lz4_compress",
        aliases: &["lz4-compress"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "lz4_decompress",
        aliases: &["lz4-decompress"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "lz4",
        aliases: &[],
        deps: &["lz4_compress", "lz4_decompress"],
        params: "",
    },
    ModuleSpec {
        name: "zram",
        aliases: &[],
        deps: &["zsmalloc", "lz4_compress", "lz4_decompress"],
        params: "",
    },
    ModuleSpec {
        name: "tcp_bbr",
        aliases: &["tcp-bbr"],
        deps: &[],
        params: "",
    },
];

/// Phase 1 router kernel sysctl tuning (low-latency + 512 MiB ZRAM memory profile).
pub const PHASE1_SYSCTLS: &[(&str, &str)] = &[
    ("kernel.panic", "10"),
    ("kernel.panic_on_oops", "1"),
    ("vm.swappiness", "100"),
    ("vm.vfs_cache_pressure", "150"),
    ("vm.min_free_kbytes", "8192"),
    ("net.core.rmem_max", "4194304"),
    ("net.core.wmem_max", "4194304"),
    ("net.core.netdev_max_backlog", "4096"),
    ("net.ipv4.ip_forward", "1"),
    ("net.ipv6.conf.all.forwarding", "1"),
    ("net.ipv4.tcp_low_latency", "1"),
    ("net.ipv4.tcp_fastopen", "3"),
    ("net.ipv4.tcp_tw_reuse", "1"),
    ("net.ipv4.tcp_timestamps", "1"),
    ("net.ipv4.tcp_sack", "1"),
    ("net.ipv4.tcp_no_metrics_save", "1"),
    ("net.core.default_qdisc", "fq_codel"),
    ("net.ipv4.tcp_congestion_control", "bbr"),
];

#[derive(Debug, Clone, Copy)]
pub struct ModuleSpec {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub deps: &'static [&'static str],
    pub params: &'static str,
}

/// Phase 2 dependency-ordered kernel module load graph for ZX279133 G100S/G100P (Linux 7.3.8).
/// Covers NPU, Ethernet (`zx279133-ge`), PON (`npu-pon`), companion (`zx279201`),
/// flow offload (`fnoffload`), `tun`, full nftables + flowtable stack, PPPoE, and MT7996E WOE.
pub const PHASE2_MODULES: &[ModuleSpec] = &[
    // Core NPU, Ethernet ports, SPI bus, TUN-XDP, and netfilter/PPP/Wi-Fi roots
    ModuleSpec {
        name: "zx279133-np",
        aliases: &["npu", "zx279133_np"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "zx279133-ge",
        aliases: &["zx279133_ge"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "spi-zx279133-ssp",
        aliases: &["spi_zx279133_ssp"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "tun",
        aliases: &[],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "nf_defrag_ipv4",
        aliases: &["nf-defrag-ipv4"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "nf_defrag_ipv6",
        aliases: &["nf-defrag-ipv6"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "nf_reject_ipv4",
        aliases: &["nf-reject-ipv4"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "nf_reject_ipv6",
        aliases: &["nf-reject-ipv6"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "nf_log_syslog",
        aliases: &["nf-log-syslog"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "nf_tables",
        aliases: &["nf-tables"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "crc-ccitt",
        aliases: &["crc_ccitt"],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "slhc",
        aliases: &[],
        deps: &[],
        params: "",
    },
    ModuleSpec {
        name: "compat",
        aliases: &[],
        deps: &[],
        params: "",
    },
    // Stage 1: Conntrack, PPP generic, cfg80211, PON, IPsec, ZX279201, basic nft
    ModuleSpec {
        name: "nf_conntrack",
        aliases: &["nf-conntrack"],
        deps: &["nf_defrag_ipv4", "nf_defrag_ipv6"],
        params: "",
    },
    ModuleSpec {
        name: "ppp_generic",
        aliases: &["ppp-generic"],
        deps: &["slhc"],
        params: "",
    },
    ModuleSpec {
        name: "cfg80211",
        aliases: &[],
        deps: &["compat"],
        params: "",
    },
    ModuleSpec {
        name: "zx279133-pon",
        aliases: &["npu-pon", "npu_pon", "zx279133_pon"],
        deps: &["zx279133-np"],
        params: "",
    },
    ModuleSpec {
        name: "zx279133-ipsec",
        aliases: &["zx279133_ipsec"],
        deps: &["zx279133-np"],
        params: "",
    },
    ModuleSpec {
        name: "zx279201",
        aliases: &[],
        deps: &["spi-zx279133-ssp", "zx279133-np"],
        params: "",
    },
    ModuleSpec {
        name: "nft_reject",
        aliases: &["nft-reject"],
        deps: &["nf_tables"],
        params: "",
    },
    ModuleSpec {
        name: "nft_fib",
        aliases: &["nft-fib"],
        deps: &["nf_tables"],
        params: "",
    },
    ModuleSpec {
        name: "nft_limit",
        aliases: &["nft-limit"],
        deps: &["nf_tables"],
        params: "",
    },
    ModuleSpec {
        name: "nft_log",
        aliases: &["nft-log"],
        deps: &["nf_tables", "nf_log_syslog"],
        params: "",
    },
    // Stage 2: NAT, flow table, pppox, mac80211, nft_ct/reject/fib
    ModuleSpec {
        name: "nf_nat",
        aliases: &["nf-nat"],
        deps: &["nf_conntrack"],
        params: "",
    },
    ModuleSpec {
        name: "nf_flow_table",
        aliases: &["nf-flow-table"],
        deps: &["nf_conntrack"],
        params: "",
    },
    ModuleSpec {
        name: "nft_ct",
        aliases: &["nft-ct"],
        deps: &["nf_tables", "nf_conntrack"],
        params: "",
    },
    ModuleSpec {
        name: "nft_reject_ipv4",
        aliases: &["nft-reject-ipv4"],
        deps: &["nf_tables", "nf_reject_ipv4", "nft_reject"],
        params: "",
    },
    ModuleSpec {
        name: "nft_reject_ipv6",
        aliases: &["nft-reject-ipv6"],
        deps: &["nf_tables", "nf_reject_ipv6", "nft_reject"],
        params: "",
    },
    ModuleSpec {
        name: "nft_reject_inet",
        aliases: &["nft-reject-inet"],
        deps: &["nf_tables", "nf_reject_ipv4", "nf_reject_ipv6", "nft_reject"],
        params: "",
    },
    ModuleSpec {
        name: "nft_fib_ipv4",
        aliases: &["nft-fib-ipv4"],
        deps: &["nf_tables", "nft_fib"],
        params: "",
    },
    ModuleSpec {
        name: "nft_fib_ipv6",
        aliases: &["nft-fib-ipv6"],
        deps: &["nf_tables", "nft_fib"],
        params: "",
    },
    ModuleSpec {
        name: "pppox",
        aliases: &[],
        deps: &["ppp_generic"],
        params: "",
    },
    ModuleSpec {
        name: "mac80211",
        aliases: &[],
        deps: &["cfg80211"],
        params: "",
    },
    // Stage 3: Flowtable inet/offload, fnoffload, nft_nat/masq/redir/chain_nat/fib_inet, pppoe, mt76
    ModuleSpec {
        name: "nf_flow_table_inet",
        aliases: &["nf-flow-table-inet"],
        deps: &["nf_flow_table"],
        params: "",
    },
    ModuleSpec {
        name: "nft_flow_offload",
        aliases: &["nft-flow-offload"],
        deps: &["nf_tables", "nf_conntrack", "nf_flow_table"],
        params: "",
    },
    ModuleSpec {
        name: "zx279133-fnoffload",
        aliases: &["fnoffload", "zx279133_fnoffload"],
        deps: &["zx279133-np", "nf_flow_table"],
        params: "",
    },
    ModuleSpec {
        name: "nft_nat",
        aliases: &["nft-nat"],
        deps: &["nf_tables", "nf_nat", "nf_conntrack"],
        params: "",
    },
    ModuleSpec {
        name: "nft_masq",
        aliases: &["nft-masq"],
        deps: &["nf_tables", "nf_nat", "nf_conntrack"],
        params: "",
    },
    ModuleSpec {
        name: "nft_redir",
        aliases: &["nft-redir"],
        deps: &["nf_tables", "nf_nat"],
        params: "",
    },
    ModuleSpec {
        name: "nft_chain_nat",
        aliases: &["nft-chain-nat"],
        deps: &["nf_tables", "nf_nat"],
        params: "",
    },
    ModuleSpec {
        name: "nft_fib_inet",
        aliases: &["nft-fib-inet"],
        deps: &["nf_tables", "nft_fib", "nft_fib_ipv4", "nft_fib_ipv6"],
        params: "",
    },
    ModuleSpec {
        name: "pppoe",
        aliases: &[],
        deps: &["pppox", "ppp_generic"],
        params: "",
    },
    ModuleSpec {
        name: "mt76",
        aliases: &[],
        deps: &["mac80211", "cfg80211"],
        params: "",
    },
    // Stage 4: mt76-connac-lib
    ModuleSpec {
        name: "mt76-connac-lib",
        aliases: &["mt76_connac_lib"],
        deps: &["mt76", "mac80211"],
        params: "",
    },
    // Stage 5: mt7996e (Wi-Fi 7 MT7993 WOE direct)
    ModuleSpec {
        name: "mt7996e",
        aliases: &[],
        deps: &[
            "zx279133-np",
            "zx279133-fnoffload",
            "cfg80211",
            "mac80211",
            "mt76",
            "mt76-connac-lib",
        ],
        params: "zte_woe_en=1 zte_mld5_direct=1 zte_mld5_all=1 zte_mld5_mlo=1 zte_mld2=1 zte_mru=1",
    },
];

/// Phase 2 pre-kmod caldata bootstrap step executed immediately after `overlayfs-pivot-root`
/// so `/lib/firmware/mediatek/mt7996/g100s-17n3-eeprom.bin` exists BEFORE `mt7996e.ko` loads
/// (eliminating the 64-second firmware request timeout `-110` on cold boot).
pub const PHASE2_CALDATA_STEP: &str = "caldata:mt7993";
pub const MT7993_CALDATA_PATH: &str = "/lib/firmware/mediatek/mt7996/g100s-17n3-eeprom.bin";

/// One-shot Phase 3 OS initialization hooks executed after Emergency LAN/SSH
/// and BEFORE core user daemons start.
#[derive(Debug, Clone, Copy)]
pub struct InitHookSpec {
    pub step_name: &'static str,
    pub program: &'static str,
    pub args: &'static [&'static str],
}

pub const PHASE3_INIT_HOOKS: &[InitHookSpec] = &[
    InitHookSpec {
        step_name: "init:sandbox-fortress",
        program: "/sbin/zwrt-core",
        args: &["zwrt-sandbox", "init-fortress"],
    },
    InitHookSpec {
        step_name: "init:netd-apply",
        program: "/sbin/zwrt-core",
        args: &["zwrt-netd", "apply"],
    },
    InitHookSpec {
        step_name: "init:fw-apply",
        program: "/sbin/zwrt-core",
        args: &["zwrt-fw", "apply"],
    },
];

/// Conditional Phase 3 PON initialization hooks executed ONLY when PON hardware
/// (`/dev/zte-pon` or `/sys/class/net/pon`) is present, BEFORE `zte-pond` starts.
pub const PHASE3_PON_INIT_HOOKS: &[InitHookSpec] = &[
    InitHookSpec {
        step_name: "init:pon-calibrate",
        program: "/sbin/zwrt-core",
        args: &["zte-pon-calibrate"],
    },
    InitHookSpec {
        step_name: "init:pon-apply",
        program: "/sbin/zwrt-core",
        args: &["zte-ponctl", "apply"],
    },
];

/// Detect whether upstream PON hardware (`/dev/zte-pon` or `/sys/class/net/pon`) is present.
pub fn has_pon_hardware(ops: &dyn SysOps) -> bool {
    ops.path_exists("/dev/zte-pon") || ops.path_exists("/sys/class/net/pon")
}

/// Detect whether ZX279201 FTTR Mini-OLT SPI companion hardware is present.
pub fn has_miniolt_hardware(ops: &dyn SysOps) -> bool {
    ops.path_exists("/sys/bus/spi/drivers/zx279201")
}

/// Compute parallelizable topological stages from `ModuleSpec` DAG.
/// Returns `Err` if a dependency is unknown or a cycle exists.
pub fn resolve_module_stages(specs: &[ModuleSpec]) -> Result<Vec<Vec<&ModuleSpec>>, String> {
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    for (idx, s) in specs.iter().enumerate() {
        if by_name.insert(s.name, idx).is_some() {
            return Err(format!("duplicate kernel module spec: {}", s.name));
        }
    }

    let n = specs.len();
    let mut indeg = vec![0usize; n];
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (idx, s) in specs.iter().enumerate() {
        for &dep in s.deps {
            let Some(&dep_idx) = by_name.get(dep) else {
                return Err(format!("module {} depends on unknown module {}", s.name, dep));
            };
            adj[dep_idx].push(idx);
            indeg[idx] += 1;
        }
    }

    let mut ready: VecDeque<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
    let mut stages: Vec<Vec<&ModuleSpec>> = Vec::new();
    let mut visited = 0usize;

    while !ready.is_empty() {
        let wave_len = ready.len();
        let mut wave = Vec::with_capacity(wave_len);
        let mut next_ready = Vec::new();
        for _ in 0..wave_len {
            let u = ready.pop_front().expect("wave_len > 0");
            visited += 1;
            wave.push(&specs[u]);
            for &v in &adj[u] {
                indeg[v] -= 1;
                if indeg[v] == 0 {
                    next_ready.push(v);
                }
            }
        }
        next_ready.sort_unstable();
        for v in next_ready {
            ready.push_back(v);
        }
        stages.push(wave);
    }

    if visited != n {
        return Err("cycle detected in kernel module dependency graph".to_string());
    }
    Ok(stages)
}

/// Extract module dependencies from an ELF64 `.ko` `.modinfo` section (`depends=a,b,c\0`).
/// Falls back to NUL-delimited scan when given a synthetic non-ELF test blob.
pub fn parse_elf_modinfo_depends(bytes: &[u8]) -> Vec<String> {
    if let Some(modinfo) = extract_elf64_section(bytes, ".modinfo") {
        return parse_modinfo_depends_slice(modinfo);
    }
    parse_modinfo_depends_slice(bytes)
}

fn extract_elf64_section<'a>(bytes: &'a [u8], section_name: &str) -> Option<&'a [u8]> {
    // ELF64 little-endian header is 64 bytes
    if bytes.len() < 64 || &bytes[0..6] != b"\x7fELF\x02\x01" {
        return None;
    }
    let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().ok()?) as usize;
    let e_shentsize = u16::from_le_bytes(bytes[58..60].try_into().ok()?) as usize;
    let e_shnum = u16::from_le_bytes(bytes[60..62].try_into().ok()?) as usize;
    let e_shstrndx = u16::from_le_bytes(bytes[62..64].try_into().ok()?) as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return None;
    }

    let shstr_hdr = e_shoff.checked_add(e_shstrndx.checked_mul(e_shentsize)?)?;
    if shstr_hdr + 64 > bytes.len() {
        return None;
    }
    let shstr_off = u64::from_le_bytes(bytes[shstr_hdr + 24..shstr_hdr + 32].try_into().ok()?) as usize;
    let shstr_sz = u64::from_le_bytes(bytes[shstr_hdr + 32..shstr_hdr + 40].try_into().ok()?) as usize;
    let shstr = bytes.get(shstr_off..shstr_off.checked_add(shstr_sz)?)?;

    for idx in 0..e_shnum {
        let hdr = e_shoff.checked_add(idx.checked_mul(e_shentsize)?)?;
        if hdr + 64 > bytes.len() {
            break;
        }
        let sh_name = u32::from_le_bytes(bytes[hdr..hdr + 4].try_into().ok()?) as usize;
        if sh_name >= shstr.len() {
            continue;
        }
        let end = shstr[sh_name..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| sh_name + p)
            .unwrap_or(shstr.len());
        if &shstr[sh_name..end] == section_name.as_bytes() {
            let off = u64::from_le_bytes(bytes[hdr + 24..hdr + 32].try_into().ok()?) as usize;
            let sz = u64::from_le_bytes(bytes[hdr + 32..hdr + 40].try_into().ok()?) as usize;
            return bytes.get(off..off.checked_add(sz)?);
        }
    }
    None
}

fn parse_modinfo_depends_slice(slice: &[u8]) -> Vec<String> {
    let mut deps = Vec::new();
    for entry in slice.split(|&b| b == 0) {
        if let Some(rest) = entry.strip_prefix(b"depends=") {
            if let Ok(text) = std::str::from_utf8(rest) {
                for tok in text.split(',') {
                    let name = tok.trim();
                    if !name.is_empty() && !deps.iter().any(|d| d == name) {
                        deps.push(name.to_string());
                    }
                }
            }
        }
    }
    deps
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayMode {
    Ubifs,
    TmpfsRescue,
}

impl OverlayMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ubifs => "ubifs",
            Self::TmpfsRescue => "tmpfs-rescue",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BootReport {
    pub overlay_mode: OverlayMode,
    pub hostname: String,
    pub zram_algo: String,
    pub zram_disksize: u64,
    pub modules_loaded: usize,
    pub modules_missing: usize,
    pub emergency_lan_ip: String,
    pub timing_path: PathBuf,
}

/// Read hostname from `/etc/zwrt/config.toml` if available, else default `"ZWRT-G100S"`.
fn detect_hostname(ops: &dyn SysOps) -> String {
    if let Ok(cfg) = ops.read_file("/etc/zwrt/config.toml") {
        let mut in_system = false;
        for raw in cfg.lines() {
            let line = raw.trim();
            if line.starts_with('[') && line.ends_with(']') {
                in_system = line == "[system]";
                continue;
            }
            if in_system && line.starts_with("hostname") {
                if let Some((_, rhs)) = line.split_once('=') {
                    let val = rhs.trim().trim_matches('"').trim_matches('\'');
                    if !val.is_empty() && val.len() <= 63 {
                        return val.to_string();
                    }
                }
            }
        }
    }
    "ZWRT-G100S".to_string()
}

/// Detect MemTotal in bytes from `/proc/meminfo` (defaults to 512 MiB on G100S).
fn detect_mem_total_bytes(ops: &dyn SysOps) -> u64 {
    if let Ok(text) = ops.read_file("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                if let Some(kb_str) = rest.split_whitespace().next() {
                    if let Ok(kb) = kb_str.parse::<u64>() {
                        return kb.saturating_mul(1024);
                    }
                }
            }
        }
    }
    512 * 1024 * 1024
}

/// Pick best ZRAM compression algorithm supported by `/sys/block/zram0/comp_algorithm`.
pub fn select_zram_algo(avail: &str) -> &'static str {
    let tokens: HashSet<&str> = avail
        .split_whitespace()
        .map(|t| t.trim_matches(|c| c == '[' || c == ']'))
        .collect();
    if tokens.contains("zstd") {
        "zstd"
    } else if tokens.contains("lz4") {
        "lz4"
    } else if tokens.contains("lzo-rle") {
        "lzo-rle"
    } else {
        "lz4"
    }
}

/// Format a minimal valid Linux v1 swap header (4096-byte page) directly in pure Rust
/// as a fallback if `/sbin/mkswap` is absent on the minimal rootfs.
pub fn write_linux_swap_v1_header(dev_path: &Path, disksize: u64) -> io::Result<()> {
    const PAGE_SIZE: usize = 4096;
    if disksize < (PAGE_SIZE as u64) * 10 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "zram disksize too small"));
    }
    let last_page = ((disksize / (PAGE_SIZE as u64)).saturating_sub(1)) as u32;
    let mut page = vec![0u8; PAGE_SIZE];
    page[1024..1028].copy_from_slice(&1u32.to_ne_bytes());
    page[1028..1032].copy_from_slice(&last_page.to_ne_bytes());
    page[1032..1036].copy_from_slice(&0u32.to_ne_bytes());
    page[PAGE_SIZE - 10..PAGE_SIZE].copy_from_slice(b"SWAPSPACE2");

    let mut f = fs::OpenOptions::new().write(true).open(dev_path)?;
    f.write_all(&page)?;
    f.flush()
}

fn normalize_mod_key(name: &str) -> String {
    name.trim().replace('-', "_")
}

/// Resolve a `.ko` file path under `<root>/lib/modules/<ver>/` matching canonical name or alias.
pub fn locate_module_file_by_names(
    ops: &dyn SysOps,
    name: &str,
    aliases: &[&str],
) -> Option<PathBuf> {
    let base = ops.resolve("/lib/modules");
    let mut search_dirs = Vec::new();
    if let Ok(entries) = fs::read_dir(&base) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                search_dirs.push(p);
            }
        }
    }
    search_dirs.sort();
    search_dirs.push(base);

    let mut candidates = Vec::with_capacity(3 + aliases.len() * 3);
    candidates.push(name.to_string());
    candidates.push(name.replace('-', "_"));
    candidates.push(name.replace('_', "-"));
    for &al in aliases {
        candidates.push(al.to_string());
        candidates.push(al.replace('-', "_"));
        candidates.push(al.replace('_', "-"));
    }

    for dir in &search_dirs {
        for cand in &candidates {
            let direct = dir.join(format!("{cand}.ko"));
            if direct.is_file() {
                return Some(direct);
            }
            if let Ok(subs) = fs::read_dir(dir) {
                for sub in subs.flatten() {
                    let sp = sub.path();
                    if sp.is_dir() {
                        let nested = sp.join(format!("{cand}.ko"));
                        if nested.is_file() {
                            return Some(nested);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Recursively resolve `.modinfo` `depends=` entries and load prerequisites BEFORE `finit_module`.
pub fn load_module_with_deps(
    ops: &dyn SysOps,
    name: &str,
    aliases: &[&str],
    params: &str,
    loaded: &Mutex<HashSet<String>>,
    visiting: &mut HashSet<String>,
) -> io::Result<Option<PathBuf>> {
    let key = normalize_mod_key(name);
    if loaded
        .lock()
        .map(|g| g.contains(&key))
        .unwrap_or(false)
    {
        return Ok(None);
    }
    if !visiting.insert(key.clone()) {
        return Ok(None); // Break any malformed dep cycle cleanly
    }

    let Some(mod_path) = locate_module_file_by_names(ops, name, aliases) else {
        visiting.remove(&key);
        return Ok(None);
    };

    // Parse ELF `.modinfo` `depends=` and recursively load every missing prerequisite first
    if let Ok(bytes) = fs::read(&mod_path) {
        let modinfo_deps = parse_elf_modinfo_depends(&bytes);
        for dep in modinfo_deps {
            let dep_key = normalize_mod_key(&dep);
            let already = loaded
                .lock()
                .map(|g| g.contains(&dep_key))
                .unwrap_or(false);
            if !already {
                let _ = load_module_with_deps(ops, &dep, &[], "", loaded, visiting);
            }
        }
    }

    ops.load_module(&mod_path, name, params)?;
    visiting.remove(&key);
    if let Ok(mut g) = loaded.lock() {
        g.insert(key);
        for &al in aliases {
            g.insert(normalize_mod_key(al));
        }
        if let Some(stem) = mod_path.file_stem().and_then(|s| s.to_str()) {
            g.insert(normalize_mod_key(stem));
        }
    }
    Ok(Some(mod_path))
}

/// Load `PHASE1_EARLY_MODULES` (`zsmalloc`, `lz4_*`, `zram`, `tcp_bbr`) before sysctl & ZRAM setup.
fn load_phase1_early_kmods(ops: &dyn SysOps, timeline: &BootTimeline) {
    let loaded = Mutex::new(HashSet::new());
    timeline.record_step(1, "kmod:early-zram-bbr", || {
        let mut count = 0usize;
        if let Ok(stages) = resolve_module_stages(PHASE1_EARLY_MODULES) {
            for stage in stages {
                for spec in stage {
                    let mut visiting = HashSet::new();
                    match load_module_with_deps(
                        ops,
                        spec.name,
                        spec.aliases,
                        spec.params,
                        &loaded,
                        &mut visiting,
                    ) {
                        Ok(Some(_)) => count += 1,
                        Ok(None) if ops.is_dry_run() => {
                            let syn = ops
                                .resolve("/lib/modules/7.3.8")
                                .join(format!("{}.ko", spec.name));
                            let _ = ops.load_module(&syn, spec.name, spec.params);
                            count += 1;
                        }
                        _ => {}
                    }
                }
            }
        }
        (
            StepStatus::Ok,
            format!("early modules loaded={count}"),
            (),
        )
    });
}

/// Candidate cpufreq scaling_governor sysfs nodes locked to `performance` in Phase 1
/// (safe fixed-rail 1200 MHz on ZX279133 instead of 1000 MHz `userspace` default).
pub const PHASE1_CPUFREQ_GOVERNOR_PATHS: &[&str] = &[
    "/sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
    "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
];

/// Set CPU frequency scaling governor to `performance` immediately after sysctl tuning
/// whenever cpufreq sysfs nodes are present.
fn setup_cpufreq_performance(ops: &dyn SysOps, timeline: &BootTimeline) {
    timeline.record_step(1, "cpufreq-performance", || {
        let mut targets: Vec<String> = Vec::new();
        let cpufreq_dir = ops.resolve("/sys/devices/system/cpu/cpufreq");
        if let Ok(entries) = fs::read_dir(&cpufreq_dir) {
            let mut policies: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(String::from))
                .filter(|n| n.starts_with("policy"))
                .collect();
            policies.sort();
            for pol in policies {
                let p = format!("/sys/devices/system/cpu/cpufreq/{pol}/scaling_governor");
                if ops.path_exists(&p) && !targets.contains(&p) {
                    targets.push(p);
                }
            }
        }
        if targets.is_empty() {
            for &cand in PHASE1_CPUFREQ_GOVERNOR_PATHS {
                if ops.path_exists(cand) {
                    targets.push(cand.to_string());
                    break;
                }
            }
        }

        if targets.is_empty() {
            return (
                StepStatus::Skipped,
                "cpufreq scaling_governor sysfs not present".to_string(),
                (),
            );
        }

        let mut updated = Vec::new();
        let mut last_err = None;
        for path in &targets {
            match ops.write_file(path, "performance\n") {
                Ok(()) => updated.push(path.as_str()),
                Err(e) => last_err = Some((path.as_str(), e)),
            }
        }

        if !updated.is_empty() {
            (
                StepStatus::Ok,
                format!("governor=performance applied to {}", updated.join(", ")),
                (),
            )
        } else if let Some((path, e)) = last_err {
            (
                StepStatus::Failed,
                format!("write performance to {path} failed: {e}"),
                (),
            )
        } else {
            (
                StepStatus::Skipped,
                "cpufreq scaling_governor sysfs not present".to_string(),
                (),
            )
        }
    });
}

/// Setup ZRAM swap on `/sys/block/zram0` (preferred zstd -> lz4).
fn setup_zram(ops: &dyn SysOps, timeline: &BootTimeline) -> (String, u64) {
    timeline.record_step(1, "zram0-setup", || {
        let mem_bytes = detect_mem_total_bytes(ops);
        let disksize = (mem_bytes / 2).clamp(64 * 1024 * 1024, 256 * 1024 * 1024);

        let zram_sys = "/sys/block/zram0";
        if !ops.is_dry_run() && !ops.path_exists(zram_sys) {
            return (
                StepStatus::Skipped,
                "zram0 sysfs node not present".to_string(),
                ("none".to_string(), 0),
            );
        }

        let avail = ops
            .read_file("/sys/block/zram0/comp_algorithm")
            .unwrap_or_else(|_| "lzo-rle [lz4] zstd".to_string());
        let algo = select_zram_algo(&avail).to_string();

        let _ = ops.write_file("/sys/block/zram0/reset", "1");
        if let Err(e) = ops.write_file("/sys/block/zram0/comp_algorithm", &algo) {
            return (
                StepStatus::Failed,
                format!("comp_algorithm={algo} failed: {e}"),
                (algo, 0),
            );
        }
        if let Err(e) = ops.write_file("/sys/block/zram0/disksize", &disksize.to_string()) {
            return (
                StepStatus::Failed,
                format!("disksize={disksize} failed: {e}"),
                (algo, 0),
            );
        }

        if ops.is_dry_run() {
            let _ = ops.swapon("/dev/zram0", 0);
            return (
                StepStatus::Ok,
                format!("zram0 algo={algo} disksize={}MiB (dry-run)", disksize >> 20),
                (algo, disksize),
            );
        }

        let mkswap_ok = Command::new("mkswap")
            .arg("/dev/zram0")
            .env("PATH", boot_child_path())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !mkswap_ok {
            if let Err(e) = write_linux_swap_v1_header(Path::new("/dev/zram0"), disksize) {
                return (
                    StepStatus::Failed,
                    format!("swap header init failed: {e}"),
                    (algo, disksize),
                );
            }
        }
        let swap_flags = 0x8000 | 100;
        match ops.swapon("/dev/zram0", swap_flags) {
            Ok(()) => (
                StepStatus::Ok,
                format!("zram0 active algo={algo} size={}MiB", disksize >> 20),
                (algo, disksize),
            ),
            Err(e) => (
                StepStatus::Failed,
                format!("swapon /dev/zram0 failed: {e}"),
                (algo, disksize),
            ),
        }
    })
}

/// Phase 1: Mount kernel pseudo-FS, start hardware watchdog, set hostname,
/// load early ZRAM/BBR modules, apply sysctl tuning, and initialize ZRAM swap.
pub fn run_phase1(
    ops: &dyn SysOps,
    timeline: &BootTimeline,
) -> (Option<WatchdogController>, String, String, u64) {
    timeline.record_phase(1, "early-fs-watchdog-sysctl-zram", || {
        for spec in PHASE1_MOUNTS {
            timeline.record_step(1, &format!("mount:{}", spec.target), || {
                // Only mkdir on writable filesystems (or sim-root); root SquashFS pre-creates /dev /proc /sys /run /tmp
                if ops.is_dry_run() || !ops.path_exists(spec.target) {
                    let _ = ops.ensure_dir(spec.target);
                }
                match ops.mount(
                    spec.source,
                    spec.target,
                    spec.fstype,
                    spec.flags,
                    spec.options,
                ) {
                    Ok(()) => (
                        StepStatus::Ok,
                        format!("{} on {}", spec.fstype, spec.target),
                        (),
                    ),
                    Err(e) if !spec.required => (
                        StepStatus::Skipped,
                        format!("optional {} skipped: {e}", spec.target),
                        (),
                    ),
                    Err(e) => (
                        StepStatus::Failed,
                        format!("mount {} failed: {e}", spec.target),
                        (),
                    ),
                }
            });
        }

        // Writable tmpfs subdirectories inside /run, /tmp, /dev
        for dir in ["/run/zwrt", "/tmp/run", "/dev/shm"] {
            let _ = ops.ensure_dir(dir);
        }

        let wdt = timeline.record_step(1, "watchdog0", || {
            match WatchdogController::start(DEFAULT_WDT_TIMEOUT_SECS, ops.is_dry_run()) {
                Ok(ctrl) => {
                    let msg = format!(
                        "{} armed timeout={}s",
                        ctrl.device(),
                        ctrl.timeout_secs()
                    );
                    (StepStatus::Ok, msg, Some(ctrl))
                }
                Err(e) => (
                    StepStatus::Skipped,
                    format!("watchdog unavailable: {e}"),
                    None,
                ),
            }
        });

        let hostname = detect_hostname(ops);
        timeline.record_step(1, "hostname", || match ops.sethostname(&hostname) {
            Ok(()) => (StepStatus::Ok, format!("hostname={hostname}"), ()),
            Err(e) => (StepStatus::Failed, format!("sethostname failed: {e}"), ()),
        });

        // Load zsmalloc + lz4_* + zram + tcp_bbr BEFORE sysctl & setup_zram!
        load_phase1_early_kmods(ops, timeline);

        timeline.record_step(1, "sysctl-tuning", || {
            let mut applied = 0usize;
            let mut skipped = 0usize;
            for &(key, val) in PHASE1_SYSCTLS {
                match ops.write_sysctl(key, val) {
                    Ok(()) => applied += 1,
                    Err(_) => {
                        if key == "net.ipv4.tcp_congestion_control" && val == "bbr" {
                            if ops.write_sysctl(key, "cubic").is_ok() {
                                applied += 1;
                                continue;
                            }
                        }
                        skipped += 1;
                    }
                }
            }
            (
                StepStatus::Ok,
                format!("applied={applied} skipped={skipped}"),
                (),
            )
        });

        setup_cpufreq_performance(ops, timeline);

        let (zram_algo, zram_size) = setup_zram(ops, timeline);
        (wdt, hostname, zram_algo, zram_size)
    })
}

/// Discover UBI `rootfs_data` device string (e.g. `/dev/ubi0_1` or `ubi0:rootfs_data`).
fn probe_ubifs_source(ops: &dyn SysOps) -> String {
    let sys_ubi = ops.resolve("/sys/class/ubi");
    if let Ok(entries) = fs::read_dir(&sys_ubi) {
        for entry in entries.flatten() {
            let name_path = entry.path().join("name");
            if let Ok(vol_name) = fs::read_to_string(name_path) {
                if vol_name.trim() == "rootfs_data" {
                    if let Some(fname) = entry.file_name().to_str() {
                        return format!("/dev/{fname}");
                    }
                }
            }
        }
    }
    "ubi0:rootfs_data".to_string()
}

/// Check whether a Phase 2 module is compiled built-in (`=y`) in `vmlinux`.
fn is_builtin_kernel_module(ops: &dyn SysOps, mod_name: &str) -> bool {
    mod_name == "zx279133-ipsec"
        && (ops.path_exists("/sys/kernel/debug/zx279133-ipsec")
            || ops.path_exists("/sys/module/zx279133_ipsec"))
}

/// Phase 2: Mount UBIFS `rootfs_data` + `overlayfs` onto pre-created `/mnt`,
/// `pivot_root("/mnt", "/mnt/rom")` + `MS_MOVE` `/rom/{dev,proc,sys,run,tmp,overlay}`,
/// with bulletproof automatic fallback to `tmpfs` rescue overlay, then load `.ko`
/// modules in parallel topological stages with recursive `.modinfo` `depends=` resolution.
pub fn run_phase2(ops: &dyn SysOps, timeline: &BootTimeline) -> (OverlayMode, usize, usize) {
    timeline.record_phase(2, "overlayfs-and-parallel-kmods", || {
        // Step 2a: Mount UBIFS rootfs_data with bulletproof fallback to tmpfs rescue overlay
        let overlay_mode = timeline.record_step(2, "overlay-storage", || {
            if ops.is_dry_run() {
                let _ = ops.ensure_dir("/overlay");
            }
            let ubi_src = probe_ubifs_source(ops);
            let ubifs_ok = ops
                .mount(&ubi_src, "/overlay", "ubifs", MS_NOATIME, Some("compr=zstd"))
                .or_else(|_| ops.mount(&ubi_src, "/overlay", "ubifs", MS_NOATIME, None));

            match ubifs_ok {
                Ok(()) => {
                    let _ = ops.ensure_dir("/overlay/upper");
                    let _ = ops.ensure_dir("/overlay/work");
                    timeline.set_overlay_mode(OverlayMode::Ubifs.as_str());
                    (
                        StepStatus::Ok,
                        format!("ubifs mounted from {ubi_src} onto /overlay"),
                        OverlayMode::Ubifs,
                    )
                }
                Err(ubi_err) => {
                    let fallback = ops.mount(
                        "tmpfs",
                        "/overlay",
                        "tmpfs",
                        MS_NOSUID | MS_NODEV,
                        Some("mode=0755,size=64m"),
                    );
                    let _ = ops.ensure_dir("/overlay/upper");
                    let _ = ops.ensure_dir("/overlay/work");
                    let _ = ops.write_file(
                        "/overlay/.rescue_mode",
                        &format!("ubifs_error={ubi_err}\n"),
                    );
                    timeline.set_overlay_mode(OverlayMode::TmpfsRescue.as_str());
                    match fallback {
                        Ok(()) => (
                            StepStatus::Fallback,
                            format!(
                                "ubifs failed ({ubi_err}); fell back to tmpfs rescue overlay"
                            ),
                            OverlayMode::TmpfsRescue,
                        ),
                        Err(tmp_err) => (
                            StepStatus::Failed,
                            format!("ubifs ({ubi_err}) AND tmpfs ({tmp_err}) failed"),
                            OverlayMode::TmpfsRescue,
                        ),
                    }
                }
            }
        });

        // Step 2b: Mount overlayfs onto pre-existing `/mnt` (NEVER mkdir on RO SquashFS `/`),
        // pivot_root("/mnt", "/mnt/rom"), and MS_MOVE `/rom/{dev,proc,sys,run,tmp,overlay}` -> `/<d>`!
        timeline.record_step(2, "overlayfs-pivot-root", || {
            if ops.is_dry_run() {
                let _ = ops.ensure_dir("/mnt");
                let _ = ops.ensure_dir("/rom");
            }
            let opts = "lowerdir=/,upperdir=/overlay/upper,workdir=/overlay/work";
            match ops.mount("overlayfs:/overlay", "/mnt", "overlay", MS_NOATIME, Some(opts)) {
                Ok(()) => {
                    let should_pivot =
                        ops.is_dry_run() || unsafe { zte_sys::libc_ffi::getpid() } == 1;
                    if should_pivot {
                        let _ = ops.ensure_dir("/mnt/rom");
                        if let Err(e) = ops.pivot_root("/mnt", "/mnt/rom") {
                            return (
                                StepStatus::Fallback,
                                format!("overlay mounted on /mnt but pivot_root deferred: {e}"),
                                (),
                            );
                        }
                        // Relocate all Phase 1 mounts & /overlay out of /rom into the new writable root
                        let mut moved = 0usize;
                        for &dir in PIVOT_MOVE_MOUNTS {
                            let src = format!("/rom/{dir}");
                            let dst = format!("/{dir}");
                            let _ = ops.ensure_dir(&dst);
                            if ops.mount(&src, &dst, "", MS_MOVE, None).is_ok() {
                                moved += 1;
                            }
                        }
                        return (
                            StepStatus::Ok,
                            format!(
                                "overlayfs pivoted on /mnt ({}); moved {moved}/{} mounts",
                                overlay_mode.as_str(),
                                PIVOT_MOVE_MOUNTS.len()
                            ),
                            (),
                        );
                    }
                    (
                        StepStatus::Ok,
                        format!("overlayfs mounted on /mnt ({})", overlay_mode.as_str()),
                        (),
                    )
                }
                Err(e) => (
                    StepStatus::Fallback,
                    format!("overlayfs mount deferred ({e}); staying on current root"),
                    (),
                ),
            }
        });

        // Step 2b+: Extract MT7993 factory EEPROM caldata onto writable overlay BEFORE mt7996e.ko loads.
        timeline.record_step(2, PHASE2_CALDATA_STEP, || {
            match ops.run_oneshot("/sbin/zwrt-core", &["zwrt-wifid", "caldata-only"]) {
                Ok(0) => (
                    StepStatus::Ok,
                    "/sbin/zwrt-core zwrt-wifid caldata-only".to_string(),
                    (),
                ),
                primary_res => match ops.run_oneshot(
                    "/sbin/zwrt-core",
                    &["zte-wlan-caldata", "-o", MT7993_CALDATA_PATH],
                ) {
                    Ok(0) => (
                        StepStatus::Fallback,
                        format!(
                            "/sbin/zwrt-core zte-wlan-caldata -o {MT7993_CALDATA_PATH} (fallback)"
                        ),
                        (),
                    ),
                    Ok(rc) => (
                        StepStatus::Fallback,
                        format!(
                            "caldata extraction returned non-zero (primary={primary_res:?}, fallback rc={rc})"
                        ),
                        (),
                    ),
                    Err(e) => (
                        StepStatus::Skipped,
                        format!("caldata extractor unavailable: {e}"),
                        (),
                    ),
                },
            }
        });

        // Step 2c: Parallel ordered kernel module loading across DAG stages + recursive .modinfo deps
        let stages = match resolve_module_stages(PHASE2_MODULES) {
            Ok(s) => s,
            Err(e) => {
                timeline.record_step(2, "kmod-dag", || (StepStatus::Failed, e, ()));
                return (overlay_mode, 0, PHASE2_MODULES.len());
            }
        };

        let loaded_set: Mutex<HashSet<String>> = Mutex::new(HashSet::new());
        let mut loaded = 0usize;
        let mut missing = 0usize;

        for (stage_idx, stage) in stages.iter().enumerate() {
            let results: Vec<(bool, bool)> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(stage.len());
                for &spec in stage {
                    let loaded_ref = &loaded_set;
                    handles.push(scope.spawn(move || {
                        let step_name = format!("kmod:s{stage_idx}:{}", spec.name);
                        timeline.record_step(2, &step_name, || {
                            if is_builtin_kernel_module(ops, spec.name) {
                                if let Ok(mut g) = loaded_ref.lock() {
                                    g.insert(normalize_mod_key(spec.name));
                                    for &al in spec.aliases {
                                        g.insert(normalize_mod_key(al));
                                    }
                                }
                                return (StepStatus::Ok, "built-in".to_string(), (true, false));
                            }
                            let mut visiting = HashSet::new();
                            match load_module_with_deps(
                                ops,
                                spec.name,
                                spec.aliases,
                                spec.params,
                                loaded_ref,
                                &mut visiting,
                            ) {
                                Ok(Some(mod_path)) => (
                                    StepStatus::Ok,
                                    format!("loaded {}", mod_path.display()),
                                    (true, false),
                                ),
                                Ok(None) if ops.is_dry_run() => {
                                    let synthetic = ops
                                        .resolve("/lib/modules/7.3.8")
                                        .join(format!("{}.ko", spec.name));
                                    let _ = ops.load_module(&synthetic, spec.name, spec.params);
                                    (
                                        StepStatus::Ok,
                                        format!("simulated load {} (stage {stage_idx})", spec.name),
                                        (true, false),
                                    )
                                }
                                Ok(None) => (
                                    StepStatus::Skipped,
                                    format!("module {}.ko not installed", spec.name),
                                    (false, true),
                                ),
                                Err(e) => (
                                    StepStatus::Failed,
                                    format!("load {} failed: {e}", spec.name),
                                    (false, false),
                                ),
                            }
                        })
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or((false, true)))
                    .collect()
            });

            for (is_loaded, is_missing) in results {
                if is_loaded {
                    loaded += 1;
                }
                if is_missing {
                    missing += 1;
                }
            }
        }

        (overlay_mode, loaded, missing)
    })
}

/// Phase 3 Emergency LAN Guarantee:
/// Bring up `lo`, `eth0`, and `br-lan` (`192.168.1.1/24`) BEFORE launching any daemon!
pub fn run_phase3_emergency_lan(ops: &dyn SysOps, timeline: &BootTimeline) -> String {
    let lan_ip = [192, 168, 1, 1];
    let lan_mask = [255, 255, 255, 0];
    let lan_cidr = "192.168.1.1/24".to_string();

    timeline.record_phase(3, "emergency-lan-and-core-services", || {
        timeline.record_step(3, "net:lo", || {
            let _ = ops.net_set_ipv4("lo", [127, 0, 0, 1], [255, 0, 0, 0]);
            match ops.net_link_up("lo") {
                Ok(()) => (StepStatus::Ok, "lo 127.0.0.1/8 UP".to_string(), ()),
                Err(e) => (StepStatus::Failed, format!("lo UP failed: {e}"), ()),
            }
        });

        timeline.record_step(3, "net:eth0", || match ops.net_link_up("eth0") {
            Ok(()) => (StepStatus::Ok, "eth0 UP".to_string(), ()),
            Err(e) => (
                StepStatus::Skipped,
                format!("eth0 unavailable: {e}"),
                (),
            ),
        });

        timeline.record_step(3, "net:br-lan", || {
            if let Err(e) = ops.net_create_bridge("br-lan") {
                return (StepStatus::Failed, format!("br-lan create failed: {e}"), ());
            }
            let mut enslaved = Vec::new();
            for port in ["eth0", "lan1", "lan2", "lan3", "lan4", "lan5"] {
                if ops.is_dry_run()
                    && port != "eth0"
                    && !ops.path_exists(&format!("/sys/class/net/{port}"))
                {
                    continue;
                }
                if ops.net_link_up(port).is_ok() && ops.net_bridge_add_if("br-lan", port).is_ok() {
                    enslaved.push(port);
                }
            }
            if let Err(e) = ops.net_set_ipv4("br-lan", lan_ip, lan_mask) {
                return (
                    StepStatus::Failed,
                    format!("br-lan set IP {lan_cidr} failed: {e}"),
                    (),
                );
            }
            match ops.net_link_up("br-lan") {
                Ok(()) => (
                    StepStatus::Ok,
                    format!("br-lan {lan_cidr} UP ports=[{}]", enslaved.join(",")),
                    (),
                ),
                Err(e) => (StepStatus::Failed, format!("br-lan UP failed: {e}"), ()),
            }
        });
    });

    lan_cidr
}

/// Phase 3 one-shot initialization hooks (`zwrt-sandbox init-fortress`, `zwrt-netd apply`,
/// `zwrt-fw apply`, plus conditional PON BOSA calibration & `zte-ponctl apply` when PON
/// hardware is present) executed after Emergency LAN/SSH and BEFORE CoreDaemons.
pub fn run_phase3_init_hooks(ops: &dyn SysOps, timeline: &BootTimeline) {
    for hook in PHASE3_INIT_HOOKS {
        timeline.record_step(3, hook.step_name, || match ops.run_oneshot(hook.program, hook.args) {
            Ok(0) => (
                StepStatus::Ok,
                format!("{} {}", hook.program, hook.args.join(" ")),
                (),
            ),
            Ok(rc) => (
                StepStatus::Fallback,
                format!("{} {} exited rc={rc}", hook.program, hook.args.join(" ")),
                (),
            ),
            Err(e) => (
                StepStatus::Skipped,
                format!("{} unavailable: {e}", hook.program),
                (),
            ),
        });
    }

    let pon_present = has_pon_hardware(ops);
    if pon_present && ops.path_exists("/sys/class/net/pon") {
        let _ = ops.net_link_up("pon");
    }

    for hook in PHASE3_PON_INIT_HOOKS {
        timeline.record_step(3, hook.step_name, || {
            if !pon_present {
                return (
                    StepStatus::Skipped,
                    "PON hardware absent (/dev/zte-pon and /sys/class/net/pon not found)"
                        .to_string(),
                    (),
                );
            }
            if hook.step_name == "init:pon-calibrate"
                && ops.path_exists("/var/run/zte-pon-calib.state")
            {
                return (
                    StepStatus::Ok,
                    "BOSA calibration state already present (/var/run/zte-pon-calib.state)"
                        .to_string(),
                    (),
                );
            }
            match ops.run_oneshot(hook.program, hook.args) {
                Ok(0) => (
                    StepStatus::Ok,
                    format!("{} {}", hook.program, hook.args.join(" ")),
                    (),
                ),
                Ok(rc) => (
                    StepStatus::Fallback,
                    format!("{} {} exited rc={rc}", hook.program, hook.args.join(" ")),
                    (),
                ),
                Err(e) => (
                    StepStatus::Skipped,
                    format!("{} unavailable: {e}", hook.program),
                    (),
                ),
            }
        });
    }
}

/// Format the static boot plan (`--check-plan`) in text or JSON.
pub fn render_boot_plan(service_order: &[&str], json: bool) -> Result<String, String> {
    let early_stages = resolve_module_stages(PHASE1_EARLY_MODULES)?;
    let stages = resolve_module_stages(PHASE2_MODULES)?;

    if json {
        let mut jw = JsonWriter::with_capacity(6144);
        jw.begin_obj();
        jw.kv_str("schema", "zwrt-boot-plan/v1");
        jw.kv_bool("valid", true);

        jw.key_arr("phase1_mounts");
        for m in PHASE1_MOUNTS {
            jw.begin_obj();
            jw.kv_str("source", m.source);
            jw.kv_str("target", m.target);
            jw.kv_str("fstype", m.fstype);
            jw.kv_bool("required", m.required);
            jw.end_obj();
        }
        jw.end_arr();

        jw.key_arr("phase1_early_modules");
        for st in &early_stages {
            for m in st {
                jw.val_str(m.name);
            }
        }
        jw.end_arr();

        jw.kv_u64("phase1_sysctl_count", PHASE1_SYSCTLS.len() as u64);
        jw.kv_str("phase1_cpufreq_governor", "performance");

        jw.key_arr("phase2_pivot_move_mounts");
        for d in PIVOT_MOVE_MOUNTS {
            jw.val_str(d);
        }
        jw.end_arr();

        jw.key_arr("phase2_pre_kmod_hooks");
        jw.begin_obj();
        jw.kv_str("step", PHASE2_CALDATA_STEP);
        jw.kv_str("command", "/sbin/zwrt-core zwrt-wifid caldata-only");
        jw.kv_str(
            "fallback",
            "/sbin/zwrt-core zte-wlan-caldata -o /lib/firmware/mediatek/mt7996/g100s-17n3-eeprom.bin",
        );
        jw.end_obj();
        jw.end_arr();

        jw.key_arr("phase2_module_stages");
        for (idx, stage) in stages.iter().enumerate() {
            jw.begin_obj();
            jw.kv_u64("stage", idx as u64);
            jw.key_arr("modules");
            for m in stage {
                jw.val_str(m.name);
            }
            jw.end_arr();
            jw.end_obj();
        }
        jw.end_arr();

        jw.key_arr("phase3_emergency_interfaces");
        for iface in ["lo", "eth0", "br-lan (192.168.1.1/24)"] {
            jw.val_str(iface);
        }
        jw.end_arr();

        jw.key_arr("phase3_init_hooks");
        for h in PHASE3_INIT_HOOKS {
            jw.val_str(&format!("{} {}", h.program, h.args.join(" ")));
        }
        jw.end_arr();

        jw.key_arr("phase3_pon_init_hooks");
        for h in PHASE3_PON_INIT_HOOKS {
            jw.val_str(&format!("{} {}", h.program, h.args.join(" ")));
        }
        jw.end_arr();

        jw.key_arr("phase3_service_order");
        for svc in service_order {
            jw.val_str(svc);
        }
        jw.end_arr();

        jw.end_obj();
        return Ok(jw.into_string());
    }

    let mut out = String::new();
    out.push_str("ZWRT-OS 2.0 Boot Plan (verified acyclic DAG)\n");
    out.push_str(&format!(
        "Phase 1: {} mounts, watchdog0, {} early kmods (ZRAM/BBR), {} sysctls, cpufreq=performance, ZRAM (zstd/lz4)\n",
        PHASE1_MOUNTS.len(),
        PHASE1_EARLY_MODULES.len(),
        PHASE1_SYSCTLS.len()
    ));
    out.push_str(&format!(
        "Phase 2: UBIFS rootfs_data + overlayfs on /mnt -> pivot_root(/mnt, /mnt/rom) -> MS_MOVE [{}] (auto tmpfs rescue fallback)\n",
        PIVOT_MOVE_MOUNTS.join(",")
    ));
    out.push_str(&format!(
        "  pre-kmod hook: {PHASE2_CALDATA_STEP} (/sbin/zwrt-core zwrt-wifid caldata-only; fallback zte-wlan-caldata)\n"
    ));
    for (idx, stage) in stages.iter().enumerate() {
        let names: Vec<&str> = stage.iter().map(|m| m.name).collect();
        out.push_str(&format!("  kmod stage {idx} (parallel): {}\n", names.join(", ")));
    }
    out.push_str("Phase 3: Emergency LAN (lo, eth0, br-lan 192.168.1.1/24) -> dropbear + console -> init hooks -> daemons\n");
    let hook_names: Vec<String> = PHASE3_INIT_HOOKS
        .iter()
        .map(|h| h.args.join(" "))
        .collect();
    out.push_str(&format!("  init hooks: {}\n", hook_names.join(" -> ")));
    let pon_hook_names: Vec<String> = PHASE3_PON_INIT_HOOKS
        .iter()
        .map(|h| h.args.join(" "))
        .collect();
    out.push_str(&format!(
        "  pon init hooks (when PON hw present): {}\n",
        pon_hook_names.join(" -> ")
    ));
    out.push_str(&format!("  service order: {}\n", service_order.join(" -> ")));
    Ok(out)
}
