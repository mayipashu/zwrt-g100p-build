// SPDX-License-Identifier: GPL-2.0-only
//! Exact ABI bindings for include/uapi/linux/zte_npu_ctl.h (+ patch 768).

#![allow(non_camel_case_types, dead_code)]

use crate::libc_ffi::{ior, iow, iowr};
use std::os::raw::c_ulong;

pub const ZTE_NPU_CTL_DEV_PATH: &str = "/dev/zx279133-ctl";
pub const ZTE_NPU_CTL_VERSION: u32 = 2;
pub const ZTE_NPU_CTL_MAX_CLIENTS: usize = 32;
pub const ZTE_NPU_CTL_MAX_FLOWS_BATCH: usize = 4096;
pub const ZTE_NPU_QOS_MAX_SHAPERS: usize = 64;
pub const ZTE_NPU_QOS_MAX_SCHEDS: usize = 8;
pub const ZTE_NPU_WAN_MAX_PORTS: usize = 8;

pub const ZTE_NPU_SQM_MAX_WL_BATCH: usize = 512;
pub const ZTE_NPU_SQM_MAX_APPHIT_BATCH: usize = 64;
pub const ZTE_NPU_SQM_MAX_FCAP_BATCH: usize = 1024;
pub const ZTE_NPU_SQM_MAX_CLIENT_BATCH: usize = 256;
pub const ZTE_NPU_SQM_MAX_PORT_BATCH: usize = 512;
pub const ZTE_NPU_SQM_MAX_MAC_BATCH: usize = 256;
pub const ZTE_NPU_SQM_MAC_TOP_APPS: usize = 24;
pub const ZTE_NPU_SQM_MAC_SLOTS_48: usize = 48;
pub const ZTE_NPU_SQM_MAX_MPOL_BATCH: usize = 64;
pub const ZTE_NPU_SQM_RULE_APPS_MAX: usize = 8;
pub const ZTE_NPU_SQM_MAX_AUDIT_BATCH: usize = 64;
pub const ZTE_NPU_SQM_MAX_CMD_BYTES: usize = 65536;

pub const ZTE_NPU_FLOW_F_UPSTREAM: u32 = 1 << 0;
pub const ZTE_NPU_FLOW_F_LAN_ROUTED: u32 = 1 << 1;
pub const ZTE_NPU_FLOW_F_IN_DDR: u32 = 1 << 2;
pub const ZTE_NPU_FLOW_F_HAS_STAT: u32 = 1 << 3;
pub const ZTE_NPU_FLOW_F_POLICE_SET: u32 = 1 << 4;
pub const ZTE_NPU_FLOW_F_STAT_SHARED: u32 = 1 << 5;

pub const ZTE_NPU_QOS_F_SQM_ENABLED: u32 = 1 << 0;
pub const ZTE_NPU_QOS_F_POLICE_ENABLED: u32 = 1 << 1;
pub const ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED: u32 = 1 << 2;
pub const ZTE_NPU_QOS_F_NAT66_ENABLED: u32 = 1 << 3;
pub const ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED: u32 = 1 << 4;
pub const ZTE_NPU_QOS_F_QUEUE_SPLIT: u32 = 1 << 5;
pub const ZTE_NPU_QOS_F_ALL_MASK: u32 = ZTE_NPU_QOS_F_SQM_ENABLED
    | ZTE_NPU_QOS_F_POLICE_ENABLED
    | ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED
    | ZTE_NPU_QOS_F_NAT66_ENABLED
    | ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED
    | ZTE_NPU_QOS_F_QUEUE_SPLIT;

pub const ZTE_NPU_QOS_OP_SET_SHAPER: u32 = 1;
pub const ZTE_NPU_QOS_OP_CLEAR_SHAPER: u32 = 2;
pub const ZTE_NPU_QOS_OP_SET_SCHED: u32 = 3;
pub const ZTE_NPU_QOS_OP_CLEAR_SCHED: u32 = 4;
pub const ZTE_NPU_QOS_OP_SET_FLAGS: u32 = 5;

pub const ZTE_NPU_WAN_OP_GET: u32 = 0;
pub const ZTE_NPU_WAN_OP_SYNC: u32 = 1;
pub const ZTE_NPU_WAN_OP_SET_ONE: u32 = 2;

pub const ZTE_NPU_TUN_OP_GET: u32 = 0;
pub const ZTE_NPU_TUN_OP_SET_CMD: u32 = 1;
pub const ZTE_NPU_TUN_CMD_MAX: usize = 512;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_client_entry {
    pub mac: [u8; 6],
    pub slot: u8,
    pub programmed: u8,
    pub error: i32,
    pub burst_bytes: u32,
    pub upload_bps: u64,
    pub download_bps: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_npu_clients_resp {
    pub version: u32,
    pub count: u32,
    pub capacity: u32,
    pub experimental_enabled: u32,
    pub entries: [zte_npu_client_entry; ZTE_NPU_CTL_MAX_CLIENTS],
}

impl Default for zte_npu_clients_resp {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_client_req {
    pub mac: [u8; 6],
    pub reserved: u16,
    pub burst_bytes: u32,
    pub reserved2: u32,
    pub upload_bps: u64,
    pub download_bps: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_flow_record {
    pub key: [u8; 16],
    pub flags: u32,
    pub queue: u16,
    pub meter_bucket: u16,
    pub packets: u64,
    pub bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_flows_req {
    pub version: u32,
    pub max_records: u32,
    pub count: u32,
    pub total_zcam: u32,
    pub total_ddr: u32,
    pub reserved: u32,
    pub records_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_qos_shaper_entry {
    pub ifname: [u8; 16],
    pub port: u8,
    pub queue: u8,
    pub applied: u8,
    pub uncertain: u8,
    pub bdp_red: u8,
    pub reserved: [u8; 3],
    pub rate_kbps: u32,
    pub nominal_kbps: u32,
    pub fill_time: u32,
    pub fill: u32,
    pub cap_raw: u32,
    pub owner: u64,
    pub clock_hz: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_qos_sched_entry {
    pub ifname: [u8; 16],
    pub port: u8,
    pub strict_queue: u8,
    pub applied: u8,
    pub uncertain: u8,
    pub reserved: u32,
    pub owner: u64,
    pub weights: [u32; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_npu_qos_status {
    pub version: u32,
    pub flags: u32,
    pub seddr_mb: u32,
    pub plcr_buckets: u32,
    pub shaper_count: u32,
    pub sched_count: u32,
    pub shapers: [zte_npu_qos_shaper_entry; ZTE_NPU_QOS_MAX_SHAPERS],
    pub scheds: [zte_npu_qos_sched_entry; ZTE_NPU_QOS_MAX_SCHEDS],
}

impl Default for zte_npu_qos_status {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_qos_op_req {
    pub version: u32,
    pub op: u32,
    pub ifname: [u8; 16],
    pub queue: u8,
    pub strict_queue: u8,
    pub reserved: u16,
    pub rate_kbps: u32,
    pub cap_raw: u32,
    pub flags_mask: u32,
    pub flags_val: u32,
    pub reserved2: u32,
    pub weights: [u32; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_wan_ports_req {
    pub version: u32,
    pub op: u32,
    pub count: u32,
    pub active_count: u32,
    pub wan_enable: u32,
    pub has_pon_port: u32,
    pub ifnames: [[u8; 16]; ZTE_NPU_WAN_MAX_PORTS],
    pub active_ifnames: [[u8; 16]; ZTE_NPU_WAN_MAX_PORTS],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_sqm_wl_entry {
    pub family: u8,
    pub prefixlen: u8,
    pub pad: u16,
    pub addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_npu_sqm_app_hit {
    pub kind: u8,
    pub queue: u8,
    pub app_id: u16,
    pub hits: u32,
    pub name: [u8; 64],
}

impl Default for zte_npu_sqm_app_hit {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_sqm_flow_cap_entry {
    pub id: u32,
    pub flows: u32,
    pub ttl_s: u32,
    pub scope: u8,
    pub family: u8,
    pub proto: u8,
    pub has_peer: u8,
    pub lport: u16,
    pub pport: u16,
    pub cat_id: u8,
    pub pad0: u8,
    pub app_id: u16,
    pub mac: [u8; 6],
    pub pad1: u16,
    pub lan_addr: [u8; 16],
    pub peer_addr: [u8; 16],
    pub up_kbps: u64,
    pub down_kbps: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_sqm_client_entry {
    pub family: u8,
    pub active: u8,
    pub reason: u8,
    pub pad: u8,
    pub fanout: u16,
    pub pad2: u16,
    pub bt_hits: u32,
    pub ttl_s: u32,
    pub addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_sqm_port_entry {
    pub family: u8,
    pub source: u8,
    pub port: u16,
    pub hits: u32,
    pub ttl_s: u32,
    pub pad: u32,
    pub addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_sqm_qstat {
    pub flows: i32,
    pub pad: u32,
    pub pkts: u64,
    pub bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_npu_sqm_snap_req {
    pub version: u32,
    pub enabled: u8,
    pub sensitivity: u8,
    pub ds_bt_mode: u8,
    pub ds_bt_active: u8,
    pub trust_dscp: u8,
    pub wash_dscp_up: u8,
    pub wash_dscp_down: u8,
    pub hi_prio_level: u8,
    pub obs_pkts: u32,
    pub fanout_thresh: u32,
    pub port_ttl: u32,
    pub p2p_ttl: u32,
    pub udp_game_max_pps: u32,
    pub ack_demote_ratio: u32,
    pub domain_rules: u32,
    pub sig_rules: u32,
    pub active_probes: i32,
    pub whitelist_count: u32,
    pub learned_ports: u32,
    pub active_p2p_clients: u32,
    pub policy_gen: u32,
    pub flow_caps: u32,
    pub cap_buckets: u32,
    pub cap_buckets_max: u32,
    pub seddr_mb: u32,
    pub probes_max: u32,
    pub custom_rules: u32,
    pub ds_bt_rate_kbps: u64,
    pub ds_bulk_rate_kbps: u64,
    pub elephant_mb: u64,
    pub port_hw_hits: u64,
    pub wan_dev: [u8; 16],
    pub counters: [u64; 16],
    pub queues: [zte_npu_sqm_qstat; 8],
    pub max_whitelist: u32,
    pub out_whitelist: u32,
    pub whitelist_ptr: u64,
    pub max_app_hits: u32,
    pub out_app_hits: u32,
    pub app_hits_ptr: u64,
    pub max_flow_caps: u32,
    pub out_flow_caps: u32,
    pub flow_caps_ptr: u64,
    pub max_clients: u32,
    pub out_clients: u32,
    pub clients_ptr: u64,
    pub max_ports: u32,
    pub out_ports: u32,
    pub ports_ptr: u64,
}

impl Default for zte_npu_sqm_snap_req {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_sqm_cmd_req {
    pub version: u32,
    pub flags: u32,
    pub len: u32,
    pub reserved: u32,
    pub buf_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_sqm_mac_app {
    pub cat_id: u8,
    pub queue: u8,
    pub app_id: u16,
    pub hits: u32,
    pub active_sec: u32,
    pub pad: u32,
    pub bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_npu_sqm_mac_rec {
    pub mac: [u8; 6],
    pub policy_state: u8,
    pub is_p2p: u8,
    pub ipv4_be: u32,
    pub idle_sec: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_pkts: u64,
    pub tx_pkts: u64,
    pub slot_bytes: [u64; ZTE_NPU_SQM_MAC_SLOTS_48],
    pub apps: [zte_npu_sqm_mac_app; ZTE_NPU_SQM_MAC_TOP_APPS],
}

impl Default for zte_npu_sqm_mac_rec {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_sqm_mac_rule_rec {
    pub mac: [u8; 6],
    pub action: u8,
    pub days_mask: u8,
    pub start_min: u16,
    pub end_min: u16,
    pub active_now: u8,
    pub flags: u8,
    pub cat_mask: u16,
    pub app_ids: [u16; ZTE_NPU_SQM_RULE_APPS_MAX],
    pub quota_min: u32,
    pub quota_mb: u32,
    pub used_sec: u32,
    pub used_mb: u32,
    pub up_kbps: u64,
    pub down_kbps: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_sqm_audit_rec {
    pub age_sec: u32,
    pub mac: [u8; 6],
    pub event: u8,
    pub cat_id: u8,
    pub app_id: u16,
    pub action_val: u16,
    pub bytes_or_lim: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_npu_sqm_mac_snap_req {
    pub version: u32,
    pub tz_offset_min: i32,
    pub cur_slot: u16,
    pub cur_wday: u16,
    pub cur_min_of_day: u32,
    pub max_macs: u32,
    pub out_macs: u32,
    pub macs_ptr: u64,
    pub max_rules: u32,
    pub out_rules: u32,
    pub rules_ptr: u64,
    pub max_audits: u32,
    pub out_audits: u32,
    pub audits_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_npu_tun_op_req {
    pub version: u32,
    pub op: u32,
    pub flags: u32,
    pub reserved0: u32,
    pub enabled: u8,
    pub active: u8,
    pub auto_discover: u8,
    pub route_fib: u8,
    pub ppu_armed: u8,
    pub rss_isolated: u8,
    pub esp_rss_active: u8,
    pub dev_count: u8,
    pub rx_xmit_packets: u64,
    pub rx_xmit_bytes: u64,
    pub rx_csum_valid: u64,
    pub rx_route_hits: u64,
    pub rx_bypass_hits: u64,
    pub rx_ring_drops: u64,
    pub rx_fallbacks: u64,
    pub rx_esp_hash_packets: u64,
    pub cmd_len: u32,
    pub reserved: u32,
    pub cmd: [u8; ZTE_NPU_TUN_CMD_MAX],
}

impl Default for zte_npu_tun_op_req {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

pub const ZTE_NPU_WAN_BIND_F_FLUSH: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct zte_npu_wan_binding_req {
    pub version: u32,
    pub flags: u32,
    pub ifindex: u32,
    pub vlan_id: u16,
    pub pppoe_sid: u16,
    pub wanid_mask: u32,
    pub matched: u32,
    pub flushed: u32,
    pub reserved: u32,
}

const _: () = assert!(std::mem::size_of::<zte_npu_wan_binding_req>() == 32);

/// Resolve an exact physical name or a single tagged child; never guess a
/// hardware slot from the ordering of interfaces in the configuration file.
pub fn wan_binding_device(name: &str) -> Option<(&str, u16)> {
    if name.is_empty() || name.len() >= 16 || !name.bytes().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')
    }) {
        return None;
    }
    match name.split_once('.') {
        Some((base, tag)) if !base.is_empty() => {
            let vid = tag.parse::<u16>().ok()?;
            (1..=4094).contains(&vid).then_some((base, vid))
        }
        Some(_) => None,
        None => Some((name, 0)),
    }
}

pub const ZTE_NPU_CTL_IOC_MAGIC: u8 = b'N';
pub const ZTE_NPU_CTL_IOC_GET_CLIENTS: c_ulong = ior::<zte_npu_clients_resp>(ZTE_NPU_CTL_IOC_MAGIC, 0x01);
pub const ZTE_NPU_CTL_IOC_SET_CLIENT: c_ulong = iow::<zte_npu_client_req>(ZTE_NPU_CTL_IOC_MAGIC, 0x02);
pub const ZTE_NPU_CTL_IOC_DUMP_FLOWS: c_ulong = iowr::<zte_npu_flows_req>(ZTE_NPU_CTL_IOC_MAGIC, 0x03);
pub const ZTE_NPU_CTL_IOC_GET_QOS_STATUS: c_ulong = ior::<zte_npu_qos_status>(ZTE_NPU_CTL_IOC_MAGIC, 0x04);
pub const ZTE_NPU_CTL_IOC_QOS_OP: c_ulong = iow::<zte_npu_qos_op_req>(ZTE_NPU_CTL_IOC_MAGIC, 0x05);
pub const ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS: c_ulong = iowr::<zte_npu_wan_ports_req>(ZTE_NPU_CTL_IOC_MAGIC, 0x06);
pub const ZTE_NPU_CTL_IOC_SQM_SNAP: c_ulong = iowr::<zte_npu_sqm_snap_req>(ZTE_NPU_CTL_IOC_MAGIC, 0x07);
pub const ZTE_NPU_CTL_IOC_SQM_CMD: c_ulong = iow::<zte_npu_sqm_cmd_req>(ZTE_NPU_CTL_IOC_MAGIC, 0x08);
pub const ZTE_NPU_CTL_IOC_SQM_MAC_SNAP: c_ulong = iowr::<zte_npu_sqm_mac_snap_req>(ZTE_NPU_CTL_IOC_MAGIC, 0x09);
pub const ZTE_NPU_CTL_IOC_TUN_OP: c_ulong = iowr::<zte_npu_tun_op_req>(ZTE_NPU_CTL_IOC_MAGIC, 0x0a);
pub const ZTE_NPU_CTL_IOC_WAN_BINDING: c_ulong = iowr::<zte_npu_wan_binding_req>(ZTE_NPU_CTL_IOC_MAGIC, 0x0b);
