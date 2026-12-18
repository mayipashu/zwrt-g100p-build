// SPDX-License-Identifier: GPL-2.0-only
//! Exact ABI bindings for zte_pon_shm.h (SeqLock mmap shared telemetry page v4).

#![allow(non_camel_case_types, dead_code)]

use std::sync::atomic::{fence, AtomicU32, Ordering};

pub const ZTE_PON_SHM_MAGIC: u32 = 0x5a50_4f4e; // "ZPON"
pub const ZTE_PON_SHM_VERSION: u32 = 4;
pub const ZTE_PON_SHM_PATH: &str = "/var/run/zte-pon.shm";

pub const ZTE_PON_SHM_HIST_LEN: usize = 60;
pub const ZTE_PON_SHM_MAX_PORTS: usize = 6;
pub const ZTE_PON_SHM_MAX_VLANS: usize = 8;
pub const ZTE_PON_SHM_MAX_FLOWS: usize = 16;
pub const ZTE_PON_SHM_MAX_L2BR: usize = 4;
pub const ZTE_PON_SHM_DBM_INVALID: i16 = -32768;

pub const ZTE_EPON_FEC_VALID: u8 = 0x80;
pub const ZTE_EPON_FEC_RX: u8 = 0x01;
pub const ZTE_EPON_FEC_TX: u8 = 0x02;

pub const ZTE_ZX201_READY_VALID: u16 = 0x01;
pub const ZTE_ZX201_CPU_VALID: u16 = 0x02;
pub const ZTE_ZX201_PHY_VALID: u16 = 0x04;
pub const ZTE_ZX201_XMAC3_VALID: u16 = 0x08;
pub const ZTE_ZX201_XMAC3_UP: u16 = 0x10;
pub const ZTE_ZX201_SPI_LINKS: u16 = 0x20;
pub const ZTE_ZX201_LAN1_INDEX: usize = 1;

pub const ZTE_FTTR_COUNTS_VALID: u16 = 0x0001;
pub const ZTE_FTTR_TX_VALID: u16 = 0x0002;
pub const ZTE_FTTR_SERDES_VALID: u16 = 0x0004;
pub const ZTE_FTTR_ENABLED: u16 = 0x0008;
pub const ZTE_FTTR_PLL_LOCKED: u16 = 0x0010;
pub const ZTE_FTTR_RX_LOS: u16 = 0x0020;
pub const ZTE_FTTR_CDR_LOCKED: u16 = 0x0040;
pub const ZTE_FTTR_GPON_VALID: u16 = 0x0080;
pub const ZTE_FTTR_URXR_DONE: u16 = 0x0100;
pub const ZTE_FTTR_UDBR_DONE: u16 = 0x0200;
pub const ZTE_FTTR_READY_VALID: u16 = 0x0400;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_pon_shm_port {
    pub name: [u8; 8],
    pub cap: [u8; 12],
    pub duplex: [u8; 12],
    pub operstate: [u8; 12],
    pub present: u8,
    pub up: u8,
    pub pad0: u16,
    pub speed_mbps: i32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_pon_shm_vlan {
    pub name: [u8; 24],
    pub operstate: [u8; 12],
    pub present: u8,
    pub carrier: u8,
    pub vid: u16,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zte_pon_shm_flow {
    pub alloc_id: u16,
    pub gem_id: u16,
    pub uni_vid: u16,
    pub ani_vid: u16,
    pub vlan_act: u8,
    pub pbit_mask: u8,
    pub multicast: u8,
    pub aes_enable: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_pon_shm_l2br_slot {
    pub active: u8,
    pub vlan_filtered: u8,
    pub vlan_act: u8,
    pub pon_pcp: u8,
    pub uni_vid: u16,
    pub wire_vid: u16,
    pub mcast_vid: u16,
    pub lan_vid: u16,
    pub gem_id: u16,
    pub usch_qid: u16,
    pub fdb_learned: u16,
    pub fdb_hw_active: u16,
    pub rx_pkts: u32,
    pub tx_pkts: u32,
    pub bridge: [u8; 16],
    pub pon_ifname: [u8; 16],
    pub mcast_ifname: [u8; 16],
    pub lan_ports: [u8; 48],
}

impl Default for zte_pon_shm_l2br_slot {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zte_pon_shm {
    pub seq: u32,
    pub magic: u32,
    pub version: u32,
    pub static_gen: u32,
    pub mono_ms: u64,
    pub last_viewer_ms: u64,
    pub sample_interval_ms: u32,
    pub pid: u32,

    pub drv_present: u8,
    pub pon_mode_id: u8,
    pub onu_state_num: u8,
    pub initialized: u8,
    pub tx_enabled: u8,
    pub rx_los: u8,
    pub bosa_opsd: u8,
    pub pll_locked: u8,
    pub cdr_locked: u8,
    pub ds_synced: u8,
    pub keys_derived: u8,
    pub omci_mic_verified: u8,
    pub service_ready: u8,
    pub regid_set: u8,
    pub loid_auth_status: u8,
    pub omci_tx_mode: u8,
    pub omci_ik_mode: u8,
    pub epon_fec_flags: u8,
    pub onu_id: u16,
    pub eqd: u32,
    pub drv_flow_count: u32,
    pub ploam_rx_cnt: u32,
    pub ploam_tx_cnt: u32,
    pub omci_rx_cnt: u32,
    pub omci_tx_cnt: u32,
    pub omci_fifo_recoveries: u32,
    pub deactivate_cnt: u32,
    pub disable_sn_cnt: u32,
    pub o5_stall_recoveries: u32,
    pub ugem_omcc_tx_pkts: u32,
    pub irq_cnt: u64,
    pub mode_str: [u8; 16],
    pub onu_state_str: [u8; 28],
    pub onu_id_str: [u8; 20],
    pub pon_netdev: [u8; 16],
    pub active_sn: [u8; 20],
    pub active_loid: [u8; 28],
    pub pon_tag_hex: [u8; 20],
    pub serdes_seq: [u8; 24],
    pub init_stage: [u8; 20],

    pub pond_channel_avail: u8,
    pub pond_loid_cfg: u8,
    pub pond_enh_sec: u8,
    pub pond_enh_state: u8,
    pub pond_msk_active: u8,
    pub pond_omcc_ver: u8,
    pub pond_auth_status: i16,
    pub active_alloc_id: u16,
    pub active_gem_id: u16,
    pub mib_count: u16,
    pub tcont_count: u16,
    pub gem_port_count: u16,
    pub vlan_rule_count: u16,
    pub vlan_id_cnt: u8,
    pub mcast_vid_cnt: u8,
    pub vlan_ids: [u16; 16],
    pub mcast_vids: [u16; 16],
    pub pond_rx_msgs: u64,
    pub pond_tx_msgs: u64,
    pub pond_parse_errs: u64,
    pub pond_version: [u8; 16],
    pub pond_protocol: [u8; 8],
    pub pond_state: [u8; 24],
    pub pond_auth_meaning: [u8; 24],
    pub pond_enh_mode: [u8; 12],
    pub olt_vendor_id: [u8; 8],
    pub olt_equip_id: [u8; 24],
    pub olt_version: [u8; 18],

    pub fac_has_loid_pw: u8,
    pub fac_has_regid: u8,
    pub pad_fac: u16,
    pub fac_param_part: [u8; 16],
    pub fac_model: [u8; 48],
    pub fac_hw_ver: [u8; 20],
    pub fac_sn: [u8; 20],
    pub fac_vendor_id: [u8; 8],
    pub fac_vssn: [u8; 16],
    pub fac_mac: [u8; 20],
    pub fac_loid: [u8; 28],

    pub opt_valid_ddm: u8,
    pub opt_calib_busy: u8,
    pub opt_ring_head: u16,
    pub opt_ring_count: u16,
    pub pad_opt: u16,
    pub opt_calib_bytes: u32,
    pub opt_temp_x100: i32,
    pub opt_vcc_mv: i32,
    pub opt_bias_ua10: i32,
    pub opt_tx_dbm_x100: i32,
    pub opt_rx_dbm_x100: i32,
    pub rx_dbm_ring: [i16; ZTE_PON_SHM_HIST_LEN],
    pub tx_dbm_ring: [i16; ZTE_PON_SHM_HIST_LEN],
    pub opt_i2c_bus: [u8; 12],
    pub opt_chip: [u8; 16],
    pub opt_calib_part: [u8; 16],
    pub opt_calib_status: [u8; 24],
    pub opt_a2_status: [u8; 16],

    pub fttr_present: u8,
    pub fttr_zx201_ready: u8,
    pub fttr_pon_abs: u8,
    pub fttr_bob_rst_n: u8,
    pub fttr_tx_disable: u8,
    pub fttr_ctrl_en: u8,
    pub fttr_bosa_present: u8,
    pub fttr_bosa_calibrated: u8,
    pub fttr_bosa_valid_ddm: u8,
    pub fttr_bosa_bus: u8,
    pub fttr_bosa_addr: u16,
    pub fttr_zx201_chip_id: u32,
    pub fttr_die_temp_raw: u32,
    pub fttr_onu_online: u32,
    pub fttr_onu_total: u32,
    pub fttr_temp_x100: i32,
    pub fttr_vcc_mv: i32,
    pub fttr_bias_ua10: i32,
    pub fttr_tx_dbm_x100: i32,
    pub fttr_rx_dbm_x100: i32,
    pub fttr_raw_ddm: [u8; 10],
    pub fttr_flags: u16,
    pub fttr_mode: [u8; 24],
    pub fttr_phase: [u8; 24],
    pub fttr_bosa_chip: [u8; 16],
    pub fttr_calib_part: [u8; 24],

    pub npu_flow_offload: u8,
    pub npu_flow_offload_hw: u8,
    pub npu_fullcone: u8,
    pub npu_fullcone_active: u8,
    pub npu_ready: u8,
    pub npu_qos_enabled: u8,
    pub npu_l2br_armed: u8,
    pub npu_zx201_ready: u8,
    pub npu_zx201_10g_link: u8,
    pub npu_zx201_phy_link: u8,
    pub npu_api: u16,
    pub npu_seddr_mb: u32,
    pub npu_ddr_mb: u32,
    pub npu_zcam_used: u32,
    pub npu_conntrack_total: u32,
    pub npu_conntrack_offload: u32,
    pub npu_tcp_cc: [u8; 16],
    pub npu_wan_ports: [u8; 32],
    pub npu_zx201_id: [u8; 16],

    pub sys_cpu_cur_khz: u32,
    pub sys_cpu_max_khz: u32,
    pub sys_temp_cpu_x10: i32,
    pub sys_temp_wifi24_x10: i32,
    pub sys_temp_wifi5_x10: i32,
    pub sys_mem_total_kb: u32,
    pub sys_mem_used_kb: u32,
    pub sys_mem_avail_kb: u32,
    pub sys_zram_total_kb: u32,
    pub sys_zram_used_kb: u32,
    pub sys_uptime_sec: u32,
    pub sys_cpu_gov: [u8; 20],
    pub sys_load1: [u8; 12],

    pub port_count: u8,
    pub vlan_count: u8,
    pub flow_count: u8,
    pub l2br_supported: u8,
    pub l2br_ppu_armed: u8,
    pub l2br_slot_count: u8,
    pub l2br_fdb_hw: u16,
    pub l2br_fdb_used: u16,
    pub npu_zx201_flags: u16,
    pub l2br_pon_rx_pkts: u32,
    pub l2br_pon_tx_pkts: u32,
    pub ports: [zte_pon_shm_port; ZTE_PON_SHM_MAX_PORTS],
    pub vlans: [zte_pon_shm_vlan; ZTE_PON_SHM_MAX_VLANS],
    pub flows: [zte_pon_shm_flow; ZTE_PON_SHM_MAX_FLOWS],
    pub l2br_slots: [zte_pon_shm_l2br_slot; ZTE_PON_SHM_MAX_L2BR],
}

impl Default for zte_pon_shm {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

/// Lock-free SeqLock write begin (exact C11 memory ordering parity).
pub unsafe fn shm_write_begin(shm: *mut zte_pon_shm) {
    let seq_ptr = &(*shm).seq as *const u32 as *const AtomicU32;
    let s = (*seq_ptr).load(Ordering::Relaxed);
    (*seq_ptr).store((s.wrapping_add(1)) | 1, Ordering::Release);
    fence(Ordering::AcqRel);
}

/// Lock-free SeqLock write end.
pub unsafe fn shm_write_end(shm: *mut zte_pon_shm) {
    let seq_ptr = &(*shm).seq as *const u32 as *const AtomicU32;
    let s = (*seq_ptr).load(Ordering::Relaxed);
    fence(Ordering::Release);
    (*seq_ptr).store((s.wrapping_add(1)) & !1, Ordering::Release);
}

/// Lock-free SeqLock reader snapshot (up to 12 retries).
pub unsafe fn shm_read_snapshot(shm: *const zte_pon_shm) -> Option<zte_pon_shm> {
    if shm.is_null() {
        return None;
    }
    let seq_ptr = &(*shm).seq as *const u32 as *const AtomicU32;
    for _ in 0..12 {
        let s1 = (*seq_ptr).load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            continue;
        }
        let mut out = zte_pon_shm::default();
        std::ptr::copy_nonoverlapping(shm as *const u8, &mut out as *mut zte_pon_shm as *mut u8, std::mem::size_of::<zte_pon_shm>());
        fence(Ordering::Acquire);
        let s2 = (*seq_ptr).load(Ordering::Acquire);
        if s1 == s2 && out.magic == ZTE_PON_SHM_MAGIC && out.version == ZTE_PON_SHM_VERSION {
            out.seq = s1;
            return Some(out);
        }
    }
    None
}

// Frozen v4 layout. Independent cross-language probe: tests/abi_parity.rs.
const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(ZTE_PON_SHM_VERSION == 4);
    assert!(size_of::<zte_pon_shm_port>() == 88 && align_of::<zte_pon_shm_port>() == 8);
    assert!(offset_of!(zte_pon_shm_port, name) == 0);
    assert!(offset_of!(zte_pon_shm_port, cap) == 8);
    assert!(offset_of!(zte_pon_shm_port, duplex) == 20);
    assert!(offset_of!(zte_pon_shm_port, operstate) == 32);
    assert!(offset_of!(zte_pon_shm_port, present) == 44);
    assert!(offset_of!(zte_pon_shm_port, up) == 45);
    assert!(offset_of!(zte_pon_shm_port, pad0) == 46);
    assert!(offset_of!(zte_pon_shm_port, speed_mbps) == 48);
    assert!(offset_of!(zte_pon_shm_port, rx_bytes) == 56);
    assert!(offset_of!(zte_pon_shm_port, tx_bytes) == 64);
    assert!(offset_of!(zte_pon_shm_port, rx_bps) == 72);
    assert!(offset_of!(zte_pon_shm_port, tx_bps) == 80);
    assert!(size_of::<zte_pon_shm_vlan>() == 72 && align_of::<zte_pon_shm_vlan>() == 8);
    assert!(offset_of!(zte_pon_shm_vlan, name) == 0);
    assert!(offset_of!(zte_pon_shm_vlan, operstate) == 24);
    assert!(offset_of!(zte_pon_shm_vlan, present) == 36);
    assert!(offset_of!(zte_pon_shm_vlan, carrier) == 37);
    assert!(offset_of!(zte_pon_shm_vlan, vid) == 38);
    assert!(offset_of!(zte_pon_shm_vlan, rx_packets) == 40);
    assert!(offset_of!(zte_pon_shm_vlan, rx_bytes) == 48);
    assert!(offset_of!(zte_pon_shm_vlan, tx_packets) == 56);
    assert!(offset_of!(zte_pon_shm_vlan, tx_bytes) == 64);
    assert!(size_of::<zte_pon_shm_flow>() == 12 && align_of::<zte_pon_shm_flow>() == 2);
    assert!(offset_of!(zte_pon_shm_flow, alloc_id) == 0);
    assert!(offset_of!(zte_pon_shm_flow, gem_id) == 2);
    assert!(offset_of!(zte_pon_shm_flow, uni_vid) == 4);
    assert!(offset_of!(zte_pon_shm_flow, ani_vid) == 6);
    assert!(offset_of!(zte_pon_shm_flow, vlan_act) == 8);
    assert!(offset_of!(zte_pon_shm_flow, pbit_mask) == 9);
    assert!(offset_of!(zte_pon_shm_flow, multicast) == 10);
    assert!(offset_of!(zte_pon_shm_flow, aes_enable) == 11);
    assert!(size_of::<zte_pon_shm_l2br_slot>() == 124 && align_of::<zte_pon_shm_l2br_slot>() == 4);
    assert!(offset_of!(zte_pon_shm_l2br_slot, active) == 0);
    assert!(offset_of!(zte_pon_shm_l2br_slot, vlan_filtered) == 1);
    assert!(offset_of!(zte_pon_shm_l2br_slot, vlan_act) == 2);
    assert!(offset_of!(zte_pon_shm_l2br_slot, pon_pcp) == 3);
    assert!(offset_of!(zte_pon_shm_l2br_slot, uni_vid) == 4);
    assert!(offset_of!(zte_pon_shm_l2br_slot, wire_vid) == 6);
    assert!(offset_of!(zte_pon_shm_l2br_slot, mcast_vid) == 8);
    assert!(offset_of!(zte_pon_shm_l2br_slot, lan_vid) == 10);
    assert!(offset_of!(zte_pon_shm_l2br_slot, gem_id) == 12);
    assert!(offset_of!(zte_pon_shm_l2br_slot, usch_qid) == 14);
    assert!(offset_of!(zte_pon_shm_l2br_slot, fdb_learned) == 16);
    assert!(offset_of!(zte_pon_shm_l2br_slot, fdb_hw_active) == 18);
    assert!(offset_of!(zte_pon_shm_l2br_slot, rx_pkts) == 20);
    assert!(offset_of!(zte_pon_shm_l2br_slot, tx_pkts) == 24);
    assert!(offset_of!(zte_pon_shm_l2br_slot, bridge) == 28);
    assert!(offset_of!(zte_pon_shm_l2br_slot, pon_ifname) == 44);
    assert!(offset_of!(zte_pon_shm_l2br_slot, mcast_ifname) == 60);
    assert!(offset_of!(zte_pon_shm_l2br_slot, lan_ports) == 76);
    assert!(size_of::<zte_pon_shm>() == 3224 && align_of::<zte_pon_shm>() == 8);
    assert!(offset_of!(zte_pon_shm, seq) == 0);
    assert!(offset_of!(zte_pon_shm, magic) == 4);
    assert!(offset_of!(zte_pon_shm, version) == 8);
    assert!(offset_of!(zte_pon_shm, static_gen) == 12);
    assert!(offset_of!(zte_pon_shm, mono_ms) == 16);
    assert!(offset_of!(zte_pon_shm, last_viewer_ms) == 24);
    assert!(offset_of!(zte_pon_shm, sample_interval_ms) == 32);
    assert!(offset_of!(zte_pon_shm, pid) == 36);
    assert!(offset_of!(zte_pon_shm, drv_present) == 40);
    assert!(offset_of!(zte_pon_shm, pon_mode_id) == 41);
    assert!(offset_of!(zte_pon_shm, onu_state_num) == 42);
    assert!(offset_of!(zte_pon_shm, initialized) == 43);
    assert!(offset_of!(zte_pon_shm, tx_enabled) == 44);
    assert!(offset_of!(zte_pon_shm, rx_los) == 45);
    assert!(offset_of!(zte_pon_shm, bosa_opsd) == 46);
    assert!(offset_of!(zte_pon_shm, pll_locked) == 47);
    assert!(offset_of!(zte_pon_shm, cdr_locked) == 48);
    assert!(offset_of!(zte_pon_shm, ds_synced) == 49);
    assert!(offset_of!(zte_pon_shm, keys_derived) == 50);
    assert!(offset_of!(zte_pon_shm, omci_mic_verified) == 51);
    assert!(offset_of!(zte_pon_shm, service_ready) == 52);
    assert!(offset_of!(zte_pon_shm, regid_set) == 53);
    assert!(offset_of!(zte_pon_shm, loid_auth_status) == 54);
    assert!(offset_of!(zte_pon_shm, omci_tx_mode) == 55);
    assert!(offset_of!(zte_pon_shm, omci_ik_mode) == 56);
    assert!(offset_of!(zte_pon_shm, epon_fec_flags) == 57);
    assert!(offset_of!(zte_pon_shm, onu_id) == 58);
    assert!(offset_of!(zte_pon_shm, eqd) == 60);
    assert!(offset_of!(zte_pon_shm, drv_flow_count) == 64);
    assert!(offset_of!(zte_pon_shm, ploam_rx_cnt) == 68);
    assert!(offset_of!(zte_pon_shm, ploam_tx_cnt) == 72);
    assert!(offset_of!(zte_pon_shm, omci_rx_cnt) == 76);
    assert!(offset_of!(zte_pon_shm, omci_tx_cnt) == 80);
    assert!(offset_of!(zte_pon_shm, omci_fifo_recoveries) == 84);
    assert!(offset_of!(zte_pon_shm, deactivate_cnt) == 88);
    assert!(offset_of!(zte_pon_shm, disable_sn_cnt) == 92);
    assert!(offset_of!(zte_pon_shm, o5_stall_recoveries) == 96);
    assert!(offset_of!(zte_pon_shm, ugem_omcc_tx_pkts) == 100);
    assert!(offset_of!(zte_pon_shm, irq_cnt) == 104);
    assert!(offset_of!(zte_pon_shm, mode_str) == 112);
    assert!(offset_of!(zte_pon_shm, onu_state_str) == 128);
    assert!(offset_of!(zte_pon_shm, onu_id_str) == 156);
    assert!(offset_of!(zte_pon_shm, pon_netdev) == 176);
    assert!(offset_of!(zte_pon_shm, active_sn) == 192);
    assert!(offset_of!(zte_pon_shm, active_loid) == 212);
    assert!(offset_of!(zte_pon_shm, pon_tag_hex) == 240);
    assert!(offset_of!(zte_pon_shm, serdes_seq) == 260);
    assert!(offset_of!(zte_pon_shm, init_stage) == 284);
    assert!(offset_of!(zte_pon_shm, pond_channel_avail) == 304);
    assert!(offset_of!(zte_pon_shm, pond_loid_cfg) == 305);
    assert!(offset_of!(zte_pon_shm, pond_enh_sec) == 306);
    assert!(offset_of!(zte_pon_shm, pond_enh_state) == 307);
    assert!(offset_of!(zte_pon_shm, pond_msk_active) == 308);
    assert!(offset_of!(zte_pon_shm, pond_omcc_ver) == 309);
    assert!(offset_of!(zte_pon_shm, pond_auth_status) == 310);
    assert!(offset_of!(zte_pon_shm, active_alloc_id) == 312);
    assert!(offset_of!(zte_pon_shm, active_gem_id) == 314);
    assert!(offset_of!(zte_pon_shm, mib_count) == 316);
    assert!(offset_of!(zte_pon_shm, tcont_count) == 318);
    assert!(offset_of!(zte_pon_shm, gem_port_count) == 320);
    assert!(offset_of!(zte_pon_shm, vlan_rule_count) == 322);
    assert!(offset_of!(zte_pon_shm, vlan_id_cnt) == 324);
    assert!(offset_of!(zte_pon_shm, mcast_vid_cnt) == 325);
    assert!(offset_of!(zte_pon_shm, vlan_ids) == 326);
    assert!(offset_of!(zte_pon_shm, mcast_vids) == 358);
    assert!(offset_of!(zte_pon_shm, pond_rx_msgs) == 392);
    assert!(offset_of!(zte_pon_shm, pond_tx_msgs) == 400);
    assert!(offset_of!(zte_pon_shm, pond_parse_errs) == 408);
    assert!(offset_of!(zte_pon_shm, pond_version) == 416);
    assert!(offset_of!(zte_pon_shm, pond_protocol) == 432);
    assert!(offset_of!(zte_pon_shm, pond_state) == 440);
    assert!(offset_of!(zte_pon_shm, pond_auth_meaning) == 464);
    assert!(offset_of!(zte_pon_shm, pond_enh_mode) == 488);
    assert!(offset_of!(zte_pon_shm, olt_vendor_id) == 500);
    assert!(offset_of!(zte_pon_shm, olt_equip_id) == 508);
    assert!(offset_of!(zte_pon_shm, olt_version) == 532);
    assert!(offset_of!(zte_pon_shm, fac_has_loid_pw) == 550);
    assert!(offset_of!(zte_pon_shm, fac_has_regid) == 551);
    assert!(offset_of!(zte_pon_shm, pad_fac) == 552);
    assert!(offset_of!(zte_pon_shm, fac_param_part) == 554);
    assert!(offset_of!(zte_pon_shm, fac_model) == 570);
    assert!(offset_of!(zte_pon_shm, fac_hw_ver) == 618);
    assert!(offset_of!(zte_pon_shm, fac_sn) == 638);
    assert!(offset_of!(zte_pon_shm, fac_vendor_id) == 658);
    assert!(offset_of!(zte_pon_shm, fac_vssn) == 666);
    assert!(offset_of!(zte_pon_shm, fac_mac) == 682);
    assert!(offset_of!(zte_pon_shm, fac_loid) == 702);
    assert!(offset_of!(zte_pon_shm, opt_valid_ddm) == 730);
    assert!(offset_of!(zte_pon_shm, opt_calib_busy) == 731);
    assert!(offset_of!(zte_pon_shm, opt_ring_head) == 732);
    assert!(offset_of!(zte_pon_shm, opt_ring_count) == 734);
    assert!(offset_of!(zte_pon_shm, pad_opt) == 736);
    assert!(offset_of!(zte_pon_shm, opt_calib_bytes) == 740);
    assert!(offset_of!(zte_pon_shm, opt_temp_x100) == 744);
    assert!(offset_of!(zte_pon_shm, opt_vcc_mv) == 748);
    assert!(offset_of!(zte_pon_shm, opt_bias_ua10) == 752);
    assert!(offset_of!(zte_pon_shm, opt_tx_dbm_x100) == 756);
    assert!(offset_of!(zte_pon_shm, opt_rx_dbm_x100) == 760);
    assert!(offset_of!(zte_pon_shm, rx_dbm_ring) == 764);
    assert!(offset_of!(zte_pon_shm, tx_dbm_ring) == 884);
    assert!(offset_of!(zte_pon_shm, opt_i2c_bus) == 1004);
    assert!(offset_of!(zte_pon_shm, opt_chip) == 1016);
    assert!(offset_of!(zte_pon_shm, opt_calib_part) == 1032);
    assert!(offset_of!(zte_pon_shm, opt_calib_status) == 1048);
    assert!(offset_of!(zte_pon_shm, opt_a2_status) == 1072);
    assert!(offset_of!(zte_pon_shm, fttr_present) == 1088);
    assert!(offset_of!(zte_pon_shm, fttr_zx201_ready) == 1089);
    assert!(offset_of!(zte_pon_shm, fttr_pon_abs) == 1090);
    assert!(offset_of!(zte_pon_shm, fttr_bob_rst_n) == 1091);
    assert!(offset_of!(zte_pon_shm, fttr_tx_disable) == 1092);
    assert!(offset_of!(zte_pon_shm, fttr_ctrl_en) == 1093);
    assert!(offset_of!(zte_pon_shm, fttr_bosa_present) == 1094);
    assert!(offset_of!(zte_pon_shm, fttr_bosa_calibrated) == 1095);
    assert!(offset_of!(zte_pon_shm, fttr_bosa_valid_ddm) == 1096);
    assert!(offset_of!(zte_pon_shm, fttr_bosa_bus) == 1097);
    assert!(offset_of!(zte_pon_shm, fttr_bosa_addr) == 1098);
    assert!(offset_of!(zte_pon_shm, fttr_zx201_chip_id) == 1100);
    assert!(offset_of!(zte_pon_shm, fttr_die_temp_raw) == 1104);
    assert!(offset_of!(zte_pon_shm, fttr_onu_online) == 1108);
    assert!(offset_of!(zte_pon_shm, fttr_onu_total) == 1112);
    assert!(offset_of!(zte_pon_shm, fttr_temp_x100) == 1116);
    assert!(offset_of!(zte_pon_shm, fttr_vcc_mv) == 1120);
    assert!(offset_of!(zte_pon_shm, fttr_bias_ua10) == 1124);
    assert!(offset_of!(zte_pon_shm, fttr_tx_dbm_x100) == 1128);
    assert!(offset_of!(zte_pon_shm, fttr_rx_dbm_x100) == 1132);
    assert!(offset_of!(zte_pon_shm, fttr_raw_ddm) == 1136);
    assert!(offset_of!(zte_pon_shm, fttr_flags) == 1146);
    assert!(offset_of!(zte_pon_shm, fttr_mode) == 1148);
    assert!(offset_of!(zte_pon_shm, fttr_phase) == 1172);
    assert!(offset_of!(zte_pon_shm, fttr_bosa_chip) == 1196);
    assert!(offset_of!(zte_pon_shm, fttr_calib_part) == 1212);
    assert!(offset_of!(zte_pon_shm, npu_flow_offload) == 1236);
    assert!(offset_of!(zte_pon_shm, npu_flow_offload_hw) == 1237);
    assert!(offset_of!(zte_pon_shm, npu_fullcone) == 1238);
    assert!(offset_of!(zte_pon_shm, npu_fullcone_active) == 1239);
    assert!(offset_of!(zte_pon_shm, npu_ready) == 1240);
    assert!(offset_of!(zte_pon_shm, npu_qos_enabled) == 1241);
    assert!(offset_of!(zte_pon_shm, npu_l2br_armed) == 1242);
    assert!(offset_of!(zte_pon_shm, npu_zx201_ready) == 1243);
    assert!(offset_of!(zte_pon_shm, npu_zx201_10g_link) == 1244);
    assert!(offset_of!(zte_pon_shm, npu_zx201_phy_link) == 1245);
    assert!(offset_of!(zte_pon_shm, npu_api) == 1246);
    assert!(offset_of!(zte_pon_shm, npu_seddr_mb) == 1248);
    assert!(offset_of!(zte_pon_shm, npu_ddr_mb) == 1252);
    assert!(offset_of!(zte_pon_shm, npu_zcam_used) == 1256);
    assert!(offset_of!(zte_pon_shm, npu_conntrack_total) == 1260);
    assert!(offset_of!(zte_pon_shm, npu_conntrack_offload) == 1264);
    assert!(offset_of!(zte_pon_shm, npu_tcp_cc) == 1268);
    assert!(offset_of!(zte_pon_shm, npu_wan_ports) == 1284);
    assert!(offset_of!(zte_pon_shm, npu_zx201_id) == 1316);
    assert!(offset_of!(zte_pon_shm, sys_cpu_cur_khz) == 1332);
    assert!(offset_of!(zte_pon_shm, sys_cpu_max_khz) == 1336);
    assert!(offset_of!(zte_pon_shm, sys_temp_cpu_x10) == 1340);
    assert!(offset_of!(zte_pon_shm, sys_temp_wifi24_x10) == 1344);
    assert!(offset_of!(zte_pon_shm, sys_temp_wifi5_x10) == 1348);
    assert!(offset_of!(zte_pon_shm, sys_mem_total_kb) == 1352);
    assert!(offset_of!(zte_pon_shm, sys_mem_used_kb) == 1356);
    assert!(offset_of!(zte_pon_shm, sys_mem_avail_kb) == 1360);
    assert!(offset_of!(zte_pon_shm, sys_zram_total_kb) == 1364);
    assert!(offset_of!(zte_pon_shm, sys_zram_used_kb) == 1368);
    assert!(offset_of!(zte_pon_shm, sys_uptime_sec) == 1372);
    assert!(offset_of!(zte_pon_shm, sys_cpu_gov) == 1376);
    assert!(offset_of!(zte_pon_shm, sys_load1) == 1396);
    assert!(offset_of!(zte_pon_shm, port_count) == 1408);
    assert!(offset_of!(zte_pon_shm, vlan_count) == 1409);
    assert!(offset_of!(zte_pon_shm, flow_count) == 1410);
    assert!(offset_of!(zte_pon_shm, l2br_supported) == 1411);
    assert!(offset_of!(zte_pon_shm, l2br_ppu_armed) == 1412);
    assert!(offset_of!(zte_pon_shm, l2br_slot_count) == 1413);
    assert!(offset_of!(zte_pon_shm, l2br_fdb_hw) == 1414);
    assert!(offset_of!(zte_pon_shm, l2br_fdb_used) == 1416);
    assert!(offset_of!(zte_pon_shm, npu_zx201_flags) == 1418);
    assert!(offset_of!(zte_pon_shm, l2br_pon_rx_pkts) == 1420);
    assert!(offset_of!(zte_pon_shm, l2br_pon_tx_pkts) == 1424);
    assert!(offset_of!(zte_pon_shm, ports) == 1432);
    assert!(offset_of!(zte_pon_shm, vlans) == 1960);
    assert!(offset_of!(zte_pon_shm, flows) == 2536);
    assert!(offset_of!(zte_pon_shm, l2br_slots) == 2728);
};
