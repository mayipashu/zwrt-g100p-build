// SPDX-License-Identifier: GPL-2.0-only
//! TUN-XDP (patch `286`) × IPsec/kTLS PD0 DMA (patch `258`) Hardware Turbo Controller.
//!
//! - Detects active `IFF_TUN | IFF_NO_PI` interfaces (`tun*`, `utun*`, `Meta`, `sing-box*`, `mihomo*`)
//! - Configures `286` XDP fastpath & `TUN_XDP_META_CSUM_VALID_MAGIC` via `/dev/zx279133-ctl` (`ZTE_NPU_CTL_IOC_TUN_OP`)
//! - Aligns CPU0 (NPU/IPsec) and CPU1 (MT7993 Wi-Fi 7 PCIe) IRQ affinity via `/proc/interrupts` & `/proc/irq/<n>/smp_affinity`
//! - Parses `258` hardware IPsec/kTLS PD0 DMA bounce pool & zero-copy counters from `/sys/kernel/debug/zx279133-ipsec/stats`

#![allow(dead_code)]

use crate::config::TurboCfg;
use std::fs;
use std::io;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{close, ioctl_ptr, open_path, O_RDONLY, O_RDWR};
use zte_sys::sysfs::{read_text, read_trimmed, resolve_path, write_text};
use zte_sys::uapi_npu::{
    zte_npu_tun_op_req, ZTE_NPU_CTL_DEV_PATH, ZTE_NPU_CTL_IOC_TUN_OP, ZTE_NPU_CTL_VERSION,
    ZTE_NPU_TUN_CMD_MAX, ZTE_NPU_TUN_OP_GET, ZTE_NPU_TUN_OP_SET_CMD,
};

// Exact constants from patch 286-net-tun-npu-direct-fastpath.patch
pub const TUN_XDP_META_CSUM_VALID_MAGIC: u32 = 0x5a58_5456;
pub const IFF_TUN: u32 = 0x0001;
pub const IFF_TAP: u32 = 0x0002;
pub const TUN_TYPE_MASK: u32 = 0x000f;
pub const IFF_MULTI_QUEUE: u32 = 0x0100;
pub const IFF_NO_PI: u32 = 0x1000;
pub const IFF_VNET_HDR: u32 = 0x4000;

pub const IPSEC_STATS_DBG_PATH: &str = "/sys/kernel/debug/zx279133-ipsec/stats";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunInterfaceInfo {
    pub name: String,
    pub tun_flags: u32,
    pub is_tun: bool,
    pub no_pi: bool,
    pub vnet_hdr: bool,
    pub xdp_fastpath_eligible: bool,
    pub operstate: String,
    pub tx_queue_len: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunFastpathStats {
    pub available: bool,
    pub enabled: bool,
    pub active: bool,
    pub auto_discover: bool,
    pub route_fib: bool,
    pub ppu_armed: bool,
    pub rss_isolated: bool,
    pub esp_rss_active: bool,
    pub dev_count: u8,
    pub rx_xmit_packets: u64,
    pub rx_xmit_bytes: u64,
    pub rx_csum_valid: u64,
    pub rx_route_hits: u64,
    pub rx_bypass_hits: u64,
    pub rx_ring_drops: u64,
    pub rx_fallbacks: u64,
    pub rx_esp_hash_packets: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct IpsecPd0Stats {
    pub available: bool,
    pub pd0_slots_free: u32,
    pub pd0_slots_total: u32,
    pub pd0_sw_enc: u32,
    pub pd0_sw_dec: u32,
    pub bpool_free: u32,
    pub bpool_total: u32,
    pub bpool_slot_kb: u32,
    pub gcm_zc_full: u64,
    pub gcm_zc_inplace: u64,
    pub gcm_zc_dual: u64,
    pub gcm_half_dst_zc: u64,
    pub gcm_half_src_zc: u64,
    pub gcm_pool_bounce: u64,
    pub gcm_kmalloc_bounce: u64,
    pub pd0_irqs: u64,
    pub pd0_tasklets: u64,
    pub pd0_ring_full: u64,
    pub pd1_open_fds: u32,
    pub pd1_active_sess: u32,
    pub cdev_ops: u64,
    pub cdev_bytes: u64,
    pub cdev_errors: u64,
}

impl IpsecPd0Stats {
    pub fn total_gcm_ops(&self) -> u64 {
        self.gcm_zc_full
            + self.gcm_zc_inplace
            + self.gcm_zc_dual
            + self.gcm_half_dst_zc
            + self.gcm_half_src_zc
            + self.gcm_pool_bounce
            + self.gcm_kmalloc_bounce
    }

    pub fn zero_copy_pct(&self) -> f64 {
        let total = self.total_gcm_ops();
        if total == 0 {
            return 0.0;
        }
        let zc = self.gcm_zc_full
            + self.gcm_zc_inplace
            + self.gcm_zc_dual
            + self.gcm_half_dst_zc
            + self.gcm_half_src_zc;
        (zc as f64) * 100.0 / (total as f64)
    }

    pub fn bpool_hit_pct(&self) -> f64 {
        let bounced = self.gcm_pool_bounce + self.gcm_kmalloc_bounce;
        if bounced == 0 {
            return 100.0;
        }
        (self.gcm_pool_bounce as f64) * 100.0 / (bounced as f64)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrqAffinityEntry {
    pub irq: u32,
    pub name: String,
    pub role: String,
    pub target_cpu: u32,
    pub current_mask: String,
    pub applied: bool,
}

#[derive(Clone, Debug)]
pub struct TurboSnapshot {
    pub csum_valid_magic: u32,
    pub tun_interfaces: Vec<TunInterfaceInfo>,
    pub tun_fastpath: TunFastpathStats,
    pub ipsec_pd0: IpsecPd0Stats,
    pub irq_affinity: Vec<IrqAffinityEntry>,
}

/// Detect active `IFF_TUN | IFF_NO_PI` interfaces from `/sys/class/net/*` (honors `ZTE_SYSROOT`).
pub fn discover_tun_interfaces() -> Vec<TunInterfaceInfo> {
    let mut out = Vec::new();
    let net_dir = resolve_path("/sys/class/net");
    let Ok(rd) = fs::read_dir(&net_dir) else {
        return out;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();

    for name in names {
        let tun_flags_path = format!("/sys/class/net/{name}/tun_flags");
        let tun_flags_opt = read_trimmed(&tun_flags_path).and_then(|s| parse_hex_or_dec(&s));
        let looks_like_tun = is_tun_name_candidate(&name);
        let Some(tun_flags) = tun_flags_opt.or(if looks_like_tun {
            Some(IFF_TUN | IFF_NO_PI)
        } else {
            None
        }) else {
            continue;
        };

        let is_tun = (tun_flags & TUN_TYPE_MASK) == IFF_TUN;
        if !is_tun {
            continue;
        }
        let no_pi = (tun_flags & IFF_NO_PI) != 0;
        let vnet_hdr = (tun_flags & IFF_VNET_HDR) != 0;
        let operstate = read_trimmed(&format!("/sys/class/net/{name}/operstate"))
            .unwrap_or_else(|| "unknown".to_string());
        let tx_queue_len = read_trimmed(&format!("/sys/class/net/{name}/tx_queue_len"))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);

        out.push(TunInterfaceInfo {
            name,
            tun_flags,
            is_tun,
            no_pi,
            vnet_hdr,
            xdp_fastpath_eligible: is_tun && no_pi,
            operstate,
            tx_queue_len,
        });
    }
    out
}

pub fn is_tun_name_candidate(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("tun")
        || lower.starts_with("utun")
        || name == "Meta"
        || lower.starts_with("mihomo")
        || lower.starts_with("sing-box")
        || lower.starts_with("singbox")
        || lower.starts_with("clash")
}

/// Build the exact command string accepted by `zx279133_tun_apply_cmd` in patch 406/768.
pub fn build_tun_fastpath_cmd(cfg: &TurboCfg, detected_tun: Option<&str>) -> String {
    if !cfg.enabled {
        return "disable".to_string();
    }
    let mut parts = vec![
        "enable=1".to_string(),
        format!("auto={}", u8::from(cfg.auto_discover)),
        format!("route={}", u8::from(cfg.route_fib)),
        format!("lan={}", cfg.lan_dev),
    ];
    if let Some(dev) = detected_tun {
        parts.push(format!("dev={dev}"));
    } else if cfg.auto_discover {
        parts.push("dev=auto".to_string());
    }
    if !cfg.fakeip4.is_empty() {
        parts.push(format!("fakeip4={}", cfg.fakeip4));
    }
    if !cfg.fakeip6.is_empty() {
        parts.push(format!("fakeip6={}", cfg.fakeip6));
    }
    parts.join(" ")
}

/// Query `286` TUN-XDP NPU fastpath status via `/dev/zx279133-ctl`.
pub fn query_tun_fastpath() -> TunFastpathStats {
    let dev_path = resolve_path(ZTE_NPU_CTL_DEV_PATH);
    if !dev_path.exists() {
        return TunFastpathStats::default();
    }
    let Ok(fd) = open_path(&dev_path.to_string_lossy(), O_RDONLY, 0) else {
        return TunFastpathStats::default();
    };
    let mut req = Box::new(zte_npu_tun_op_req::default());
    req.version = ZTE_NPU_CTL_VERSION;
    req.op = ZTE_NPU_TUN_OP_GET;
    let res = ioctl_ptr(fd, ZTE_NPU_CTL_IOC_TUN_OP, &mut *req);
    unsafe { close(fd) };
    match res {
        Ok(_) => tun_stats_from_uapi(&req),
        Err(_) => TunFastpathStats::default(),
    }
}

/// Apply `286` TUN-XDP fastpath command via `/dev/zx279133-ctl`.
pub fn configure_tun_fastpath(cmd: &str) -> io::Result<TunFastpathStats> {
    let bytes = cmd.as_bytes();
    if bytes.is_empty() || bytes.len() > ZTE_NPU_TUN_CMD_MAX || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN fastpath command string",
        ));
    }
    let dev_path = resolve_path(ZTE_NPU_CTL_DEV_PATH);
    let fd = open_path(&dev_path.to_string_lossy(), O_RDWR, 0)?;
    let mut req = Box::new(zte_npu_tun_op_req::default());
    req.version = ZTE_NPU_CTL_VERSION;
    req.op = ZTE_NPU_TUN_OP_SET_CMD;
    req.cmd_len = bytes.len() as u32;
    req.cmd[..bytes.len()].copy_from_slice(bytes);
    let res = ioctl_ptr(fd, ZTE_NPU_CTL_IOC_TUN_OP, &mut *req);
    req.cmd.fill(0);
    req.cmd_len = 0;
    unsafe { close(fd) };
    res?;
    Ok(tun_stats_from_uapi(&req))
}

fn tun_stats_from_uapi(req: &zte_npu_tun_op_req) -> TunFastpathStats {
    TunFastpathStats {
        available: true,
        enabled: req.enabled != 0,
        active: req.active != 0,
        auto_discover: req.auto_discover != 0,
        route_fib: req.route_fib != 0,
        ppu_armed: req.ppu_armed != 0,
        rss_isolated: req.rss_isolated != 0,
        esp_rss_active: req.esp_rss_active != 0,
        dev_count: req.dev_count,
        rx_xmit_packets: req.rx_xmit_packets,
        rx_xmit_bytes: req.rx_xmit_bytes,
        rx_csum_valid: req.rx_csum_valid,
        rx_route_hits: req.rx_route_hits,
        rx_bypass_hits: req.rx_bypass_hits,
        rx_ring_drops: req.rx_ring_drops,
        rx_fallbacks: req.rx_fallbacks,
        rx_esp_hash_packets: req.rx_esp_hash_packets,
    }
}

/// Parse `/sys/kernel/debug/zx279133-ipsec/stats` emitted by patch `257` + `258`.
pub fn parse_ipsec_pd0_stats(text: &str) -> IpsecPd0Stats {
    let mut st = IpsecPd0Stats {
        available: !text.trim().is_empty(),
        ..Default::default()
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("pd0_slots_free") {
            if let Some((_, val)) = rest.split_once(':') {
                let (free, total) = parse_slash_pair(val);
                st.pd0_slots_free = free;
                st.pd0_slots_total = total;
                st.pd0_sw_enc = extract_kv_u64(val, "sw_enc").unwrap_or(0) as u32;
                st.pd0_sw_dec = extract_kv_u64(val, "sw_dec").unwrap_or(0) as u32;
            }
        } else if let Some(rest) = line.strip_prefix("pd0_bpool") {
            if let Some((_, val)) = rest.split_once(':') {
                let (free, total) = parse_slash_pair(val);
                st.bpool_free = free;
                st.bpool_total = total;
                if let Some(paren) = val.split('(').nth(1) {
                    st.bpool_slot_kb = paren
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(20);
                }
            }
        } else if let Some(rest) = line.strip_prefix("gcm_dma_paths") {
            if let Some((_, val)) = rest.split_once(':') {
                st.gcm_zc_full = extract_kv_u64(val, "zc_full").unwrap_or(0);
                st.gcm_zc_inplace = extract_kv_u64(val, "zc_inpl").unwrap_or(0);
                st.gcm_zc_dual = extract_kv_u64(val, "zc_dual").unwrap_or(0);
                st.gcm_half_dst_zc = extract_kv_u64(val, "half_dst").unwrap_or(0);
                st.gcm_half_src_zc = extract_kv_u64(val, "half_src").unwrap_or(0);
                st.gcm_pool_bounce = extract_kv_u64(val, "pool").unwrap_or(0);
                st.gcm_kmalloc_bounce = extract_kv_u64(val, "kmalloc").unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix("pd0_hw_fifo") {
            if let Some((_, val)) = rest.split_once(':') {
                st.pd0_irqs = extract_kv_u64(val, "irqs").unwrap_or(0);
                st.pd0_tasklets = extract_kv_u64(val, "tasklets").unwrap_or(0);
                st.pd0_ring_full = extract_kv_u64(val, "full").unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix("pd1_dev_sec") {
            if let Some((_, val)) = rest.split_once(':') {
                st.pd1_open_fds = extract_kv_u64(val, "open_fds").unwrap_or(0) as u32;
                if let Some(s) = extract_kv_str(val, "active_sess") {
                    st.pd1_active_sess = s
                        .split('/')
                        .next()
                        .and_then(|n| n.parse::<u32>().ok())
                        .unwrap_or(0);
                }
            }
        } else if let Some(rest) = line.strip_prefix("cdev_crypto") {
            if let Some((_, val)) = rest.split_once(':') {
                st.cdev_ops = extract_kv_u64(val, "ops").unwrap_or(0);
                st.cdev_bytes = extract_kv_u64(val, "bytes").unwrap_or(0);
                st.cdev_errors = extract_kv_u64(val, "err").unwrap_or(0);
            }
        }
    }
    st
}

pub fn read_ipsec_pd0_stats() -> IpsecPd0Stats {
    match read_text(IPSEC_STATS_DBG_PATH) {
        Some(text) => parse_ipsec_pd0_stats(&text),
        None => IpsecPd0Stats::default(),
    }
}

/// Inspect (and optionally apply) CPU0/CPU1 IRQ affinity alignment from `/proc/interrupts`.
pub fn inspect_and_align_irqs(cfg: &TurboCfg, apply: bool) -> Vec<IrqAffinityEntry> {
    let mut entries = Vec::new();
    let Some(interrupts) = read_text("/proc/interrupts") else {
        return entries;
    };

    for line in interrupts.lines().skip(1) {
        let Some((irq_part, rest)) = line.split_once(':') else {
            continue;
        };
        let Ok(irq) = irq_part.trim().parse::<u32>() else {
            continue;
        };
        let lower = rest.to_ascii_lowercase();
        let (role, target_cpu) = if lower.contains("mt7996")
            || lower.contains("mt7993")
            || lower.contains("mt76")
            || lower.contains("pcie")
        {
            ("wifi7-pcie", cfg.wifi_irq_cpu)
        } else if lower.contains("zx279133-ipsec") || lower.contains("ipsec") {
            ("ipsec-pd0", cfg.ipsec_irq_cpu)
        } else if lower.contains("zx279133-np")
            || lower.contains("zx279133-eth")
            || lower.contains("19000000.ethernet")
        {
            ("npu-eth", cfg.npu_irq_cpu)
        } else {
            continue;
        };

        let name = rest
            .split_whitespace()
            .last()
            .unwrap_or(role)
            .to_string();
        let aff_path = format!("/proc/irq/{irq}/smp_affinity");
        let target_mask = format!("{:x}", 1u64 << (target_cpu.min(63)));
        let mut applied = false;
        if apply && write_text(&aff_path, &format!("{target_mask}\n")).is_ok() {
            applied = true;
        }
        let current_mask = read_trimmed(&aff_path).unwrap_or_else(|| "n/a".to_string());

        entries.push(IrqAffinityEntry {
            irq,
            name,
            role: role.to_string(),
            target_cpu,
            current_mask,
            applied,
        });
    }
    entries
}

pub fn collect_turbo_snapshot(cfg: &TurboCfg, apply: bool) -> TurboSnapshot {
    let tun_interfaces = discover_tun_interfaces();
    let eligible_dev = tun_interfaces
        .iter()
        .find(|t| t.xdp_fastpath_eligible)
        .map(|t| t.name.as_str());

    let tun_fastpath = if apply {
        let cmd = build_tun_fastpath_cmd(cfg, eligible_dev);
        configure_tun_fastpath(&cmd).unwrap_or_else(|_| query_tun_fastpath())
    } else {
        query_tun_fastpath()
    };

    let ipsec_pd0 = read_ipsec_pd0_stats();
    let irq_affinity = inspect_and_align_irqs(cfg, apply);

    TurboSnapshot {
        csum_valid_magic: TUN_XDP_META_CSUM_VALID_MAGIC,
        tun_interfaces,
        tun_fastpath,
        ipsec_pd0,
        irq_affinity,
    }
}

impl TurboSnapshot {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_str(
            "tun_xdp_meta_csum_valid_magic",
            &format!("0x{:08x}", self.csum_valid_magic),
        );
        w.key_arr("tun_interfaces");
        for t in &self.tun_interfaces {
            w.begin_obj();
            w.kv_str("name", &t.name);
            w.kv_str("tun_flags", &format!("0x{:04x}", t.tun_flags));
            w.kv_bool("is_tun", t.is_tun);
            w.kv_bool("no_pi", t.no_pi);
            w.kv_bool("vnet_hdr", t.vnet_hdr);
            w.kv_bool("xdp_fastpath_eligible", t.xdp_fastpath_eligible);
            w.kv_str("operstate", &t.operstate);
            w.kv_u64("tx_queue_len", t.tx_queue_len as u64);
            w.end_obj();
        }
        w.end_arr();

        w.key_obj("tun_fastpath");
        w.kv_bool("available", self.tun_fastpath.available);
        w.kv_bool("enabled", self.tun_fastpath.enabled);
        w.kv_bool("active", self.tun_fastpath.active);
        w.kv_bool("auto_discover", self.tun_fastpath.auto_discover);
        w.kv_bool("route_fib", self.tun_fastpath.route_fib);
        w.kv_bool("ppu_armed", self.tun_fastpath.ppu_armed);
        w.kv_bool("rss_isolated", self.tun_fastpath.rss_isolated);
        w.kv_bool("esp_rss_active", self.tun_fastpath.esp_rss_active);
        w.kv_u64("dev_count", self.tun_fastpath.dev_count as u64);
        w.kv_u64("rx_xmit_packets", self.tun_fastpath.rx_xmit_packets);
        w.kv_u64("rx_xmit_bytes", self.tun_fastpath.rx_xmit_bytes);
        w.kv_u64("rx_csum_valid", self.tun_fastpath.rx_csum_valid);
        w.kv_u64("rx_route_hits", self.tun_fastpath.rx_route_hits);
        w.kv_u64("rx_bypass_hits", self.tun_fastpath.rx_bypass_hits);
        w.kv_u64("rx_ring_drops", self.tun_fastpath.rx_ring_drops);
        w.kv_u64("rx_fallbacks", self.tun_fastpath.rx_fallbacks);
        w.kv_u64("rx_esp_hash_packets", self.tun_fastpath.rx_esp_hash_packets);
        w.end_obj();

        w.key_obj("ipsec_ktls_pd0");
        w.kv_bool("available", self.ipsec_pd0.available);
        w.kv_u64("pd0_slots_free", self.ipsec_pd0.pd0_slots_free as u64);
        w.kv_u64("pd0_slots_total", self.ipsec_pd0.pd0_slots_total as u64);
        w.kv_u64("bpool_free", self.ipsec_pd0.bpool_free as u64);
        w.kv_u64("bpool_total", self.ipsec_pd0.bpool_total as u64);
        w.kv_u64("bpool_slot_kb", self.ipsec_pd0.bpool_slot_kb as u64);
        w.kv_u64("gcm_zc_full", self.ipsec_pd0.gcm_zc_full);
        w.kv_u64("gcm_zc_inplace", self.ipsec_pd0.gcm_zc_inplace);
        w.kv_u64("gcm_zc_dual", self.ipsec_pd0.gcm_zc_dual);
        w.kv_u64("gcm_half_dst_zc", self.ipsec_pd0.gcm_half_dst_zc);
        w.kv_u64("gcm_half_src_zc", self.ipsec_pd0.gcm_half_src_zc);
        w.kv_u64("gcm_pool_bounce", self.ipsec_pd0.gcm_pool_bounce);
        w.kv_u64("gcm_kmalloc_bounce", self.ipsec_pd0.gcm_kmalloc_bounce);
        w.kv_f64("zero_copy_pct", self.ipsec_pd0.zero_copy_pct(), 2);
        w.kv_f64("bpool_hit_pct", self.ipsec_pd0.bpool_hit_pct(), 2);
        w.kv_u64("pd0_irqs", self.ipsec_pd0.pd0_irqs);
        w.kv_u64("pd0_tasklets", self.ipsec_pd0.pd0_tasklets);
        w.kv_u64("pd0_ring_full", self.ipsec_pd0.pd0_ring_full);
        w.kv_u64("cdev_ops", self.ipsec_pd0.cdev_ops);
        w.kv_u64("cdev_bytes", self.ipsec_pd0.cdev_bytes);
        w.end_obj();

        w.key_arr("irq_affinity");
        for irq in &self.irq_affinity {
            w.begin_obj();
            w.kv_u64("irq", irq.irq as u64);
            w.kv_str("name", &irq.name);
            w.kv_str("role", &irq.role);
            w.kv_u64("target_cpu", irq.target_cpu as u64);
            w.kv_str("current_mask", &irq.current_mask);
            w.kv_bool("applied", irq.applied);
            w.end_obj();
        }
        w.end_arr();

        w.end_obj();
        w.into_string()
    }
}

fn parse_hex_or_dec(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn parse_slash_pair(s: &str) -> (u32, u32) {
    let mut nums = Vec::new();
    for tok in s.split(|c: char| !c.is_ascii_digit()) {
        if !tok.is_empty() {
            if let Ok(v) = tok.parse::<u32>() {
                nums.push(v);
                if nums.len() == 2 {
                    break;
                }
            }
        }
    }
    (
        nums.first().copied().unwrap_or(0),
        nums.get(1).copied().unwrap_or(0),
    )
}

fn extract_kv_str<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}=");
    let pos = s.find(&needle)?;
    let rest = &s[pos + needle.len()..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == ')' || c == ',')
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

fn extract_kv_u64(s: &str, key: &str) -> Option<u64> {
    extract_kv_str(s, key)?.parse::<u64>().ok()
}
