// SPDX-License-Identifier: GPL-2.0-only
//! Exact ABI bindings for include/uapi/linux/zte_pon.h.

#![allow(non_camel_case_types, dead_code)]

use crate::libc_ffi::{ior, iow};
use std::os::raw::c_ulong;

pub const ZTE_PON_ABI_VERSION: u32 = 2;
pub const ZTE_PON_IOC_MAGIC: u8 = b'Z';
pub const ZTE_PON_DEV_PATH: &str = "/dev/zte-pon";

pub const ZTE_PON_MAX_FLOWS: usize = 32;
pub const ZTE_PON_OMCI_CAP_RING_SIZE: usize = 32;
pub const ZTE_PON_OMCI_MAX_PDU: usize = 1980;
pub const ZTE_PON_DIAG_SNAP_VERSION: u32 = 1;
pub const ZTE_PON_DIAG_SCALAR_COUNT: usize = 176;
pub const ZTE_PON_L2BR_STATUS_VERSION: u32 = 2;
pub const ZTE_PON_MAX_L2BR_SLOTS: usize = 4;
pub const ZTE_PON_EPON_INFO_VERSION: u32 = 2;

pub const ZTE_PON_VLAN_UNSPEC: u16 = 0xffff;
pub const ZTE_PON_VLAN_UNTAGGED: u16 = 0xfffe;

pub const ZTE_PON_MODE_EPON: u8 = 0;
pub const ZTE_PON_MODE_10GEPON_ASYM: u8 = 1;
pub const ZTE_PON_MODE_10GEPON_SYM: u8 = 4;
pub const ZTE_PON_MODE_GPON: u8 = 6;
pub const ZTE_PON_MODE_XGPON: u8 = 7;
pub const ZTE_PON_MODE_XGSPON: u8 = 8;

pub const ZTE_PON_VLAN_PASS: u8 = 0;
pub const ZTE_PON_VLAN_TRANSLATE: u8 = 1;
pub const ZTE_PON_VLAN_PUSH_ANI: u8 = 2;

pub const ZTE_PON_CFG_F_SET_MODE: u32 = 1 << 0;
pub const ZTE_PON_CFG_F_SET_CRED: u32 = 1 << 1;
pub const ZTE_PON_CFG_F_FORCE_REINIT: u32 = 1 << 2;
pub const ZTE_PON_CFG_F_REREGISTER: u32 = 1 << 3;
pub const ZTE_PON_CFG_F_STOP_LASER: u32 = 1 << 4;
pub const ZTE_PON_CFG_F_SET_TUNING: u32 = 1 << 5;

pub const ZTE_PON_IK_IMMEDIATE: u8 = 0;
pub const ZTE_PON_IK_AFTER_NEXT_TX: u8 = 1;
pub const ZTE_PON_IK_AFTER_TWO_TX: u8 = 2;

pub const ZTE_PON_EPON_CTRL_F_FEC_TX: u32 = 1 << 0;
pub const ZTE_PON_EPON_CTRL_F_FEC_RX: u32 = 1 << 1;
pub const ZTE_PON_EPON_CTRL_F_SILENCE: u32 = 1 << 2;
pub const ZTE_PON_EPON_CTRL_F_WAN_EN: u32 = 1 << 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_pon_info {
    pub abi_version: u32,
    pub pon_mode: u8,
    pub onu_state: u8,
    pub initialized: u8,
    pub tx_enabled: u8,
    pub rx_los: u8,
    pub cdr_locked: u8,
    pub pll_locked: u8,
    pub ds_synced: u8,
    pub keys_derived: u8,
    pub omci_mic_verified: u8,
    pub service_ready: u8,
    pub loid_auth_status: u8,
    pub onu_id: u16,
    pub flow_count: u16,
    pub eqd: u32,
    pub state_seq: u32,
    pub ploam_rx_cnt: u32,
    pub ploam_tx_cnt: u32,
    pub omci_rx_cnt: u32,
    pub omci_tx_cnt: u32,
    pub omci_fifo_recoveries: u32,
    pub deactivate_cnt: u32,
    pub disable_sn_cnt: u32,
    pub o5_stall_recoveries: u32,
    pub ugem_omcc_tx_pkts: u32,
    pub serdes_pll_reg: u32,
    pub serdes_rx_reg: u32,
    pub active_tx_path: u8,
    pub omci_tx_mode: u8,
    pub omci_ik_mode: u8,
    pub bosa_opsd: u8,
    pub sn: [u8; 20],
    pub loid: [u8; 28],
    pub pon_tag: [u8; 8],
}

impl Default for zte_pon_info {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_pon_config {
    pub flags: u32,
    pub pon_mode: u8,
    pub omci_tx_mode: u8,
    pub omci_ik_mode: u8,
    pub reserved: u8,
    pub sn: [u8; 20],
    pub loid: [u8; 28],
    pub loid_passwd: [u8; 16],
    pub regid: [u8; 76],
}

impl Default for zte_pon_config {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_pon_msk {
    pub msk: [u8; 16],
    pub ik_mode: u8,
    pub reserved: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_pon_flow {
    pub alloc_id: u16,
    pub gem_id: u16,
    pub uni_vid: u16,
    pub ani_vid: u16,
    pub pbit_mask: u8,
    pub vlan_act: u8,
    pub multicast: u8,
    pub aes_enable: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_pon_datapath {
    pub count: u32,
    pub service_ready: u8,
    pub reserved: [u8; 3],
    pub flows: [zte_pon_flow; ZTE_PON_MAX_FLOWS],
}

impl Default for zte_pon_datapath {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_pon_omci_cap_entry {
    pub mono_ns: u64,
    pub len: u16,
    pub dir: u8,
    pub mic_ok: u8,
    pub pdu: [u8; 64],
    pub reserved: [u8; 4],
}

impl Default for zte_pon_omci_cap_entry {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_pon_omci_cap {
    pub total_captured: u32,
    pub count: u32,
    pub entries: [zte_pon_omci_cap_entry; ZTE_PON_OMCI_CAP_RING_SIZE],
}

impl Default for zte_pon_omci_cap {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_pon_diag_flow {
    pub alloc_id: u16,
    pub gem_id: u16,
    pub uni_vid: u16,
    pub ani_vid: u16,
    pub vlan_act: u8,
    pub tcont_idx: u8,
    pub multicast: u8,
    pub aes_enable: u8,
    pub tx_slot: i16,
    pub rx_slot: i16,
    pub ugem_cnt: [u32; 4],
    pub drsmt_cnt: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_pon_diag_snap {
    pub version: u32,
    pub flags: u32,
    pub irq_cnt: u64,
    pub omci_tx_packets: u64,
    pub omci_tx_drops: u64,
    pub flow_count: u32,
    pub scalar_count: u32,
    pub last_omci_hdr: [u8; 8],
    pub scalars: [u32; ZTE_PON_DIAG_SCALAR_COUNT],
    pub flows: [zte_pon_diag_flow; ZTE_PON_MAX_FLOWS],
}

impl Default for zte_pon_diag_snap {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_pon_l2br_slot_info {
    pub active: u8,
    pub vlan_filtered: u8,
    pub vlan_act: u8,
    pub pon_pcp: u8,
    pub lan_pcp: u8,
    pub tcont_idx: u8,
    pub lan_port_mask: u8,
    pub lan_tag_mask: u8,
    pub br_vid: u16,
    pub uni_vid: u16,
    pub wire_vid: u16,
    pub mcast_vid: u16,
    pub lan_vid: u16,
    pub gem_id: u16,
    pub usch_qid: u16,
    pub pon_tci: u16,
    pub lan_tci: u16,
    pub fdb_learned: u16,
    pub fdb_hw_active: u16,
    pub tx_mon_slot: i16,
    pub rx_mon_slot: i16,
    pub reserved: u16,
    pub ugem_cnt: [u32; 4],
    pub drsmt_cnt: [u32; 2],
    pub br_name: [u8; 16],
    pub pon_ifname: [u8; 16],
    pub mcast_ifname: [u8; 16],
    pub lan_ports: [u8; 64],
}

impl Default for zte_pon_l2br_slot_info {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_pon_l2br_status {
    pub version: u32,
    pub ppu_armed: u8,
    pub vid_key_active: u8,
    pub active_wan_port: u8,
    pub active_count: u8,
    pub fdb_cache_used: u16,
    pub fdb_hw_programmed: u16,
    pub sdet_pon_in_ok: u32,
    pub sdet_pon_eop_out: u32,
    pub pon_sta_tx_pkts: u32,
    pub pon_sta_rx_pkts: u32,
    pub slots: [zte_pon_l2br_slot_info; ZTE_PON_MAX_L2BR_SLOTS],
}

impl Default for zte_pon_l2br_status {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_pon_epon_churning {
    pub llid_idx: u8,
    pub key_idx: u8,
    pub key_len: u8,
    pub mode: u8,
    pub key: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_pon_epon_ctrl {
    pub flags: u32,
    pub fec_tx: u8,
    pub fec_rx: u8,
    pub wan_en: u8,
    pub reserved: u8,
    pub silence_sec: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_pon_epon_info {
    pub version: u32,
    pub pon_mode: u8,
    pub llid_idx: u8,
    pub registered: u8,
    pub ds_sync: u8,
    pub fec_rx_en: u8,
    pub fec_tx_en: u8,
    pub churning_active: u8,
    pub churning_key_idx: u8,
    pub assigned_llid: u16,
    pub reserved: u16,
    pub mac_addr: [u8; 6],
    pub pad: [u8; 2],
    pub mpcp_rx_disgate: u32,
    pub mpcp_rx_norgate: u32,
    pub mpcp_rx_register: u32,
    pub mpcp_tx_reg_req: u32,
    pub mpcp_tx_reg_ack: u32,
    pub mpcp_tx_report: u32,
    pub fec_ok_blocks: u32,
    pub fec_corr_cwds: u32,
    pub fec_uncorr_blks: u32,
    pub rx_crc32_errs: u32,
    pub rx_oam_cnt: u32,
    pub tx_oam_cnt: u32,
    pub mpcp_nack_cnt: u32,
    pub mpcp_dereg_cnt: u32,
    pub churning_keys_set: u32,
    pub reg_state_reg: u32,
    pub dn_sync_reg: u32,
    pub los_reg: u32,
    pub eop_err_cnt: u32,
    pub l1_recov_cnt: u32,
    pub l2_recov_cnt: u32,
    pub uopc_pre_gap: u32,
    pub uopc_fifo_sel0: u32,
    pub red_fec_en: u32,
}

pub const ZTE_PON_IOC_GET_INFO: c_ulong = ior::<zte_pon_info>(ZTE_PON_IOC_MAGIC, 0x01);
pub const ZTE_PON_IOC_SET_CONFIG: c_ulong = iow::<zte_pon_config>(ZTE_PON_IOC_MAGIC, 0x02);
pub const ZTE_PON_IOC_SET_MSK: c_ulong = iow::<zte_pon_msk>(ZTE_PON_IOC_MAGIC, 0x03);
pub const ZTE_PON_IOC_SET_DATAPATH: c_ulong = iow::<zte_pon_datapath>(ZTE_PON_IOC_MAGIC, 0x04);
pub const ZTE_PON_IOC_SET_AUTH_STATE: c_ulong = iow::<u32>(ZTE_PON_IOC_MAGIC, 0x05);
pub const ZTE_PON_IOC_GET_OMCI_CAP: c_ulong = ior::<zte_pon_omci_cap>(ZTE_PON_IOC_MAGIC, 0x06);
pub const ZTE_PON_IOC_GET_DIAG_SNAP: c_ulong = ior::<zte_pon_diag_snap>(ZTE_PON_IOC_MAGIC, 0x07);
pub const ZTE_PON_IOC_GET_L2BR: c_ulong = ior::<zte_pon_l2br_status>(ZTE_PON_IOC_MAGIC, 0x08);
pub const ZTE_PON_IOC_SET_EPON_CHURNING: c_ulong = iow::<zte_pon_epon_churning>(ZTE_PON_IOC_MAGIC, 0x09);
pub const ZTE_PON_IOC_SET_EPON_CTRL: c_ulong = iow::<zte_pon_epon_ctrl>(ZTE_PON_IOC_MAGIC, 0x0a);
pub const ZTE_PON_IOC_GET_EPON_INFO: c_ulong = ior::<zte_pon_epon_info>(ZTE_PON_IOC_MAGIC, 0x0b);
