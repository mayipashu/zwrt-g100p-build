// SPDX-License-Identifier: GPL-2.0-only
//! Pure formatting, JSON encoding, and MAC arithmetic helpers for `zte-ponctl`.
//!
//! Zero OS/ioctl/filesystem calls — 100% unit-testable with in-memory fixtures.

#![allow(dead_code)]

use zte_pon_core::crypto::bytes_to_hex;
use zte_pon_core::epon_oam::{
    decode_epon_oam, oam_flag_names, oam_flags_short, DecodedOamFrame,
};
use zte_pon_core::types::{
    auth_meaning_str, enh_mode_to_str, mode_to_str, omci_action_name, omci_me_name, onu_state_str,
};
use crate::ctx::{FactoryInfo, UciCfg};
use crate::os_ffi::cstr_from_buf;
use std::fmt::Write as _;
use zte_sys::json::JsonWriter;
use zte_sys::uapi_pon::{
    zte_pon_diag_snap, zte_pon_epon_info, zte_pon_info, zte_pon_l2br_status, zte_pon_omci_cap,
    ZTE_PON_MAX_FLOWS, ZTE_PON_MAX_L2BR_SLOTS, ZTE_PON_OMCI_CAP_RING_SIZE, ZTE_PON_VLAN_PUSH_ANI,
    ZTE_PON_VLAN_TRANSLATE,
};
use zte_sys::uapi_shm::{ZTE_EPON_FEC_RX, ZTE_EPON_FEC_TX, ZTE_EPON_FEC_VALID};

#[derive(Clone, Debug)]
pub struct SysfsExtra {
    pub irq_cnt: u64,
    pub sn_burst_tx_cnt: u32,
    pub key_ctrl_rx: u32,
    pub key_report_tx: u32,
    pub xgmac_sn_reg: String,
    pub last_ploam_id: String,
    pub serdes_sequence: String,
    pub init_stage: String,
    pub regid_set: bool,
}

impl Default for SysfsExtra {
    fn default() -> Self {
        Self {
            irq_cnt: 0,
            sn_burst_tx_cnt: 0,
            key_ctrl_rx: 0,
            key_report_tx: 0,
            xgmac_sn_reg: String::new(),
            last_ploam_id: String::new(),
            serdes_sequence: String::from("native"),
            init_stage: String::from("ready"),
            regid_set: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct OpticalTelemetry {
    pub i2c_bus: String,
    pub chip: String,
    pub calib_status: String,
    pub calib_part: String,
    pub calib_bytes: u32,
    pub calib_busy: bool,
    pub a2_status: String,
    pub a2_page: String,
    pub apd_lut_head: String,
    pub valid_ddm: bool,
    pub temp_c: f64,
    pub vcc_v: f64,
    pub tx_bias_ma: f64,
    pub tx_power_dbm: f64,
    pub rx_power_dbm: f64,
}

impl Default for OpticalTelemetry {
    fn default() -> Self {
        Self {
            i2c_bus: String::from("unavailable"),
            chip: String::from("GN28L96/97"),
            calib_status: String::from("missing"),
            calib_part: String::from("missing"),
            calib_bytes: 0,
            calib_busy: false,
            a2_status: String::from("unavailable"),
            a2_page: String::from("unavailable"),
            apd_lut_head: String::from("readonly"),
            valid_ddm: false,
            temp_c: 0.0,
            vcc_v: 0.0,
            tx_bias_ma: 0.0,
            tx_power_dbm: -40.0,
            rx_power_dbm: -40.0,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct NetdevStat {
    pub name: String,
    pub mac: String,
    pub present: bool,
    pub operstate: String,
    pub carrier: i32,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
}

pub struct StatusInputs<'a> {
    pub have_drv: bool,
    pub info: &'a zte_pon_info,
    pub fec: u8,
    pub fac: &'a FactoryInfo,
    pub ucfg: &'a UciCfg,
    pub ex: &'a SysfsExtra,
    pub opt: &'a OpticalTelemetry,
    pub pon_nd: &'a NetdevStat,
    pub vlans: &'a [NetdevStat],
    pub pond_json: Option<&'a str>,
    pub datapath_json: Option<&'a str>,
    pub l2br: &'a zte_pon_l2br_status,
    pub have_l2br: bool,
    pub fttr_json: &'a str,
}

pub fn l2br_vlan_act_str(act: u8) -> &'static str {
    match act {
        ZTE_PON_VLAN_TRANSLATE => "translate",
        ZTE_PON_VLAN_PUSH_ANI => "push_ani",
        _ => "pass",
    }
}

pub fn mac_add_offset(base: &[u8; 6], offset: u32) -> [u8; 6] {
    let nic = (((base[3] as u32) << 16) | ((base[4] as u32) << 8) | (base[5] as u32))
        .wrapping_add(offset)
        & 0x00ff_ffff;
    [
        base[0],
        base[1],
        base[2],
        ((nic >> 16) & 0xff) as u8,
        ((nic >> 8) & 0xff) as u8,
        (nic & 0xff) as u8,
    ]
}

pub fn parse_lan_index(ifname: &str) -> Option<usize> {
    let rest = ifname.strip_prefix("lan")?;
    if rest.is_empty() || rest.starts_with('0') {
        return None;
    }
    if !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val: usize = rest.parse().ok()?;
    if (1..=15).contains(&val) {
        Some(val)
    } else {
        None
    }
}

pub fn format_lan_ports_mask(
    port_mask: u8,
    tag_mask: u8,
    lan_vid: u16,
    vlan_filtered: bool,
) -> String {
    let mut out = String::new();
    for p in 1u8..=6 {
        let bit = 1u8 << p;
        if (port_mask & bit) == 0 {
            continue;
        }
        if !out.is_empty() {
            out.push(',');
        }
        if (tag_mask & bit) != 0 {
            if vlan_filtered {
                let _ = write!(out, "lan{p}:t({lan_vid})");
            } else {
                let _ = write!(out, "lan{p}.{lan_vid}");
            }
        } else {
            let _ = write!(out, "lan{p}");
        }
    }
    if out.is_empty() {
        out.push('-');
    }
    out
}

pub fn write_netdev_json(j: &mut JsonWriter, st: &NetdevStat, include_name: bool) {
    j.begin_obj();
    if include_name {
        j.kv_str("name", &st.name);
    }
    if !st.mac.is_empty() {
        j.kv_str("mac", &st.mac);
    }
    j.kv_bool("present", st.present);
    j.kv_str(
        "operstate",
        if st.operstate.is_empty() {
            "down"
        } else {
            &st.operstate
        },
    );
    j.kv_i64("carrier", st.carrier as i64);
    j.kv_u64("rx_packets", st.rx_packets);
    j.kv_u64("rx_bytes", st.rx_bytes);
    j.kv_u64("tx_packets", st.tx_packets);
    j.kv_u64("tx_bytes", st.tx_bytes);
    j.end_obj();
}

pub fn write_l2br_json(j: &mut JsonWriter, l2: &zte_pon_l2br_status, supported: bool) {
    let sdet_in = l2.sdet_pon_in_ok & 0xffff;
    let sdet_ok = (l2.sdet_pon_in_ok >> 16) & 0xffff;
    let sdet_eop = l2.sdet_pon_eop_out & 0xffff;
    let sdet_out = (l2.sdet_pon_eop_out >> 16) & 0xffff;

    j.begin_obj();
    j.kv_bool("supported", supported);
    j.kv_u64("version", l2.version as u64);
    j.kv_bool("ppu_armed", l2.ppu_armed != 0);
    j.kv_bool("vid_key_active", l2.vid_key_active != 0);
    j.kv_u64("active_wan_port", l2.active_wan_port as u64);
    j.kv_u64("active_count", l2.active_count as u64);
    j.kv_u64("fdb_cache_used", l2.fdb_cache_used as u64);
    j.kv_u64("fdb_hw_programmed", l2.fdb_hw_programmed as u64);
    j.kv_u64("pon_sta_tx_pkts", l2.pon_sta_tx_pkts as u64);
    j.kv_u64("pon_sta_rx_pkts", l2.pon_sta_rx_pkts as u64);
    j.kv_u64("sdet_rx_in", sdet_in as u64);
    j.kv_u64("sdet_rx_ok", sdet_ok as u64);
    j.kv_u64("sdet_rx_eop", sdet_eop as u64);
    j.kv_u64("sdet_rx_out", sdet_out as u64);
    j.key_arr("slots");

    for k in 0..ZTE_PON_MAX_L2BR_SLOTS {
        let s = &l2.slots[k];
        if s.active == 0 {
            continue;
        }
        let lan_ports_raw = cstr_from_buf(&s.lan_ports);
        let lan_str = if l2.version >= 2 && !lan_ports_raw.is_empty() {
            lan_ports_raw.to_string()
        } else {
            format_lan_ports_mask(
                s.lan_port_mask,
                s.lan_tag_mask,
                s.lan_vid,
                s.vlan_filtered != 0,
            )
        };
        let br_name = cstr_from_buf(&s.br_name);
        let pon_ifname = cstr_from_buf(&s.pon_ifname);
        let mcast_ifname = cstr_from_buf(&s.mcast_ifname);

        j.begin_obj();
        j.kv_u64("slot", k as u64);
        j.kv_str("bridge", if br_name.is_empty() { "-" } else { br_name });
        j.kv_str(
            "pon_ifname",
            if pon_ifname.is_empty() { "-" } else { pon_ifname },
        );
        j.kv_str("mcast_ifname", mcast_ifname);
        j.kv_str("lan_ports", &lan_str);
        j.kv_bool("vlan_filtered", s.vlan_filtered != 0);
        j.kv_u64("br_vid", s.br_vid as u64);
        j.kv_u64("uni_vid", s.uni_vid as u64);
        j.kv_u64("wire_vid", s.wire_vid as u64);
        j.kv_u64("mcast_vid", s.mcast_vid as u64);
        j.kv_u64("lan_vid", s.lan_vid as u64);
        j.kv_str("vlan_act", l2br_vlan_act_str(s.vlan_act));
        j.kv_u64("pon_pcp", s.pon_pcp as u64);
        j.kv_u64("lan_pcp", s.lan_pcp as u64);
        j.kv_u64("gem_id", s.gem_id as u64);
        j.kv_u64("tcont_idx", s.tcont_idx as u64);
        j.kv_u64("usch_qid", s.usch_qid as u64);
        j.kv_u64("lan_port_mask", s.lan_port_mask as u64);
        j.kv_u64("lan_tag_mask", s.lan_tag_mask as u64);
        j.kv_u64("fdb_learned", s.fdb_learned as u64);
        j.kv_u64("fdb_hw_active", s.fdb_hw_active as u64);
        j.kv_i64("tx_mon_slot", s.tx_mon_slot as i64);
        j.kv_i64("rx_mon_slot", s.rx_mon_slot as i64);
        j.kv_u64("ugem_tx_pkts", s.ugem_cnt[1] as u64);
        j.kv_u64("ugem_tx_bytes", s.ugem_cnt[0] as u64);
        j.kv_u64("drsmt_rx_pkts", s.drsmt_cnt[0] as u64);
        j.kv_u64("drsmt_rx_bytes", s.drsmt_cnt[1] as u64);
        j.end_obj();
    }

    j.end_arr();
    j.end_obj();
}

pub fn format_l2br_json(l2: &zte_pon_l2br_status, supported: bool) -> String {
    let mut j = JsonWriter::with_capacity(1024);
    write_l2br_json(&mut j, l2, supported);
    j.into_string()
}

pub fn format_l2br_human(l2: &zte_pon_l2br_status, header: bool) -> String {
    let mut out = String::with_capacity(512);
    if header {
        out.push_str("=== 光口桥接加速 ===\n");
    }
    let _ = writeln!(
        out,
        "L2 Bridge Offload  : ppu_armed={} active_bridges={} fdb_hw={}/{} wan_port={} pon_pkts(rx={},tx={})",
        l2.ppu_armed,
        l2.active_count,
        l2.fdb_hw_programmed,
        l2.fdb_cache_used,
        l2.active_wan_port,
        l2.pon_sta_rx_pkts,
        l2.pon_sta_tx_pkts
    );
    for k in 0..ZTE_PON_MAX_L2BR_SLOTS {
        let s = &l2.slots[k];
        if s.active == 0 {
            continue;
        }
        let lan_ports_raw = cstr_from_buf(&s.lan_ports);
        let lan_str = if l2.version >= 2 && !lan_ports_raw.is_empty() {
            lan_ports_raw.to_string()
        } else {
            format_lan_ports_mask(
                s.lan_port_mask,
                s.lan_tag_mask,
                s.lan_vid,
                s.vlan_filtered != 0,
            )
        };
        let br_name = cstr_from_buf(&s.br_name);
        let pon_if = cstr_from_buf(&s.pon_ifname);
        let mc_if = cstr_from_buf(&s.mcast_ifname);
        let _ = write!(
            out,
            "  L2B Slot[{}]      : {} ({}{}{} <-> {}) uni={} wire={}({},pcp={}) gem={} tcont={} usch={} fdb={}/{}",
            k,
            if br_name.is_empty() { "-" } else { br_name },
            if pon_if.is_empty() { "-" } else { pon_if },
            if mc_if.is_empty() { "" } else { "+" },
            mc_if,
            lan_str,
            s.uni_vid,
            s.wire_vid,
            l2br_vlan_act_str(s.vlan_act),
            s.pon_pcp,
            s.gem_id,
            s.tcont_idx,
            s.usch_qid,
            s.fdb_hw_active,
            s.fdb_learned
        );
        if s.tx_mon_slot >= 0 || s.rx_mon_slot >= 0 {
            let _ = write!(
                out,
                " hw_gem(tx={}/{}B,rx={}/{}B)",
                s.ugem_cnt[1], s.ugem_cnt[0], s.drsmt_cnt[0], s.drsmt_cnt[1]
            );
        }
        out.push('\n');
    }
    out
}

pub fn format_kernel_datapath_json(info: &zte_pon_info, snap: &zte_pon_diag_snap) -> String {
    let cnt = (snap.flow_count as usize).min(ZTE_PON_MAX_FLOWS);
    let mut j = JsonWriter::with_capacity(512);
    j.begin_obj();
    j.kv_bool("service_ready", info.service_ready != 0);
    j.kv_str("source", "kernel");
    j.kv_u64("count", cnt as u64);
    j.key_arr("candidates");
    for f in &snap.flows[..cnt] {
        let compat_vid = if (1..=4094).contains(&f.uni_vid) {
            f.uni_vid
        } else if (1..=4094).contains(&f.ani_vid) {
            f.ani_vid
        } else {
            4096
        };
        j.begin_obj();
        j.kv_u64("alloc_id", f.alloc_id as u64);
        j.kv_u64("gem_id", f.gem_id as u64);
        j.kv_u64("tcont", f.tcont_idx as u64);
        j.kv_u64("vlan_id", compat_vid as u64);
        j.kv_u64("uni_vid", f.uni_vid as u64);
        j.kv_u64("ani_vid", f.ani_vid as u64);
        j.kv_u64("vlan_act", f.vlan_act as u64);
        j.kv_str("vlan_act_str", l2br_vlan_act_str(f.vlan_act));
        j.kv_null("pbit_mask");
        j.kv_bool("multicast", f.multicast != 0);
        j.kv_bool("aes_enable", f.aes_enable != 0);
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
    j.into_string()
}

pub fn format_status_json(inp: &StatusInputs<'_>) -> String {
    let info = inp.info;
    let fac = inp.fac;
    let ucfg = inp.ucfg;
    let ex = inp.ex;
    let opt = inp.opt;

    let onu_id_buf = if !inp.have_drv || info.onu_id >= 0x3fe {
        String::from("-")
    } else {
        format!("{} (0x{:03x})", info.onu_id, info.onu_id)
    };
    let tag_hex = bytes_to_hex(&info.pon_tag, false);
    let info_sn = cstr_from_buf(&info.sn);
    let info_loid = cstr_from_buf(&info.loid);
    let alarm_loss = !inp.have_drv || info.rx_los != 0;

    let mut j = JsonWriter::with_capacity(4096);
    j.begin_obj();
    j.kv_u64("schema_version", 2);

    j.key_obj("driver");
    j.kv_bool("present", inp.have_drv);
    if (inp.fec & ZTE_EPON_FEC_VALID) != 0 {
        j.kv_bool("fec_rx_en", (inp.fec & ZTE_EPON_FEC_RX) != 0);
        j.kv_bool("fec_tx_en", (inp.fec & ZTE_EPON_FEC_TX) != 0);
    }
    j.kv_str("mode", mode_to_str(info.pon_mode));
    j.kv_u64("mode_id", info.pon_mode as u64);
    j.kv_str(
        "onu_state",
        if inp.have_drv {
            onu_state_str(info.onu_state, info.pon_mode)
        } else {
            "Driver Unloaded"
        },
    );
    j.kv_u64("onu_state_num", info.onu_state as u64);
    j.kv_str("initialized", if info.initialized != 0 { "1" } else { "0" });
    j.kv_str("init_stage", &ex.init_stage);
    j.kv_str("tx_enabled", if info.tx_enabled != 0 { "1" } else { "0" });
    j.kv_str("rx_los", if alarm_loss { "1" } else { "0" });
    j.kv_bool("alarm_loss", alarm_loss);
    j.kv_str("bosa_opsd", if info.bosa_opsd != 0 { "1" } else { "0" });
    j.kv_str("pll_locked", if info.pll_locked != 0 { "1" } else { "0" });
    j.kv_str("cdr_locked", if info.cdr_locked != 0 { "1" } else { "0" });
    j.kv_str("ds_synced", if info.ds_synced != 0 { "1" } else { "0" });
    j.kv_str("keys_derived", if info.keys_derived != 0 { "1" } else { "0" });
    j.kv_str(
        "omci_mic_verified",
        if info.omci_mic_verified != 0 { "1" } else { "0" },
    );
    j.kv_str(
        "service_ready",
        if info.service_ready != 0 { "1" } else { "0" },
    );
    j.kv_str(
        "regid_set",
        if ex.regid_set || !ucfg.regid.is_empty() {
            "1"
        } else {
            "0"
        },
    );
    if info.loid_auth_status != 0xff {
        j.kv_str("loid_auth_status", &info.loid_auth_status.to_string());
    } else {
        j.kv_str("loid_auth_status", "");
    }
    j.kv_str("onu_id", &onu_id_buf);
    j.kv_u64("onu_id_num", info.onu_id as u64);
    j.kv_u64("flow_count", info.flow_count as u64);
    j.kv_str("eqd", &info.eqd.to_string());
    j.kv_str("ploam_rx_cnt", &info.ploam_rx_cnt.to_string());
    j.kv_str("ploam_tx_cnt", &info.ploam_tx_cnt.to_string());
    j.kv_str(
        "last_ploam_id",
        if ex.last_ploam_id.is_empty() {
            "-"
        } else {
            &ex.last_ploam_id
        },
    );
    j.kv_str("omci_rx_cnt", &info.omci_rx_cnt.to_string());
    j.kv_str("omci_tx_cnt", &info.omci_tx_cnt.to_string());
    j.kv_str(
        "fifo_recoveries",
        &info.omci_fifo_recoveries.to_string(),
    );
    j.kv_u64("omci_fifo_recoveries", info.omci_fifo_recoveries as u64);
    j.kv_str("deactivate_cnt", &info.deactivate_cnt.to_string());
    j.kv_str("disable_sn_cnt", &info.disable_sn_cnt.to_string());
    j.kv_u64("o5_stall_recoveries", info.o5_stall_recoveries as u64);
    j.kv_u64("ugem_omcc_tx_pkts", info.ugem_omcc_tx_pkts as u64);
    j.kv_u64("irq_cnt", ex.irq_cnt);
    j.kv_u64("sn_burst_tx_cnt", ex.sn_burst_tx_cnt as u64);
    j.kv_u64("key_ctrl_rx", ex.key_ctrl_rx as u64);
    j.kv_u64("key_report_tx", ex.key_report_tx as u64);
    j.kv_u64("active_tx_path", info.active_tx_path as u64);
    j.kv_u64("omci_tx_mode", info.omci_tx_mode as u64);
    j.kv_u64("omci_ik_mode", info.omci_ik_mode as u64);
    j.kv_str("serdes_sequence", &ex.serdes_sequence);
    j.kv_str(
        "xgmac_sn_reg",
        if !ex.xgmac_sn_reg.is_empty() {
            &ex.xgmac_sn_reg
        } else {
            info_sn
        },
    );
    j.kv_str("sn", if !info_sn.is_empty() { info_sn } else { &ucfg.sn });
    j.kv_str(
        "loid",
        if !info_loid.is_empty() {
            info_loid
        } else {
            &ucfg.loid
        },
    );
    j.kv_str("pon_tag", &tag_hex);
    j.end_obj();

    /* Factory section — NEVER leak loid_passwd */
    j.key_obj("factory");
    j.kv_str(
        "param_partition",
        if fac.param_part.is_empty() {
            "missing"
        } else {
            &fac.param_part
        },
    );
    j.kv_str("model", &fac.model);
    j.kv_str("hw_ver", &fac.hw_ver);
    j.kv_str("sn", &fac.sn);
    j.kv_str("vendor_id", &fac.vendor_id);
    j.kv_str("vssn", &fac.vssn);
    j.kv_str("mac", &fac.mac);
    j.kv_str("regid", &fac.regid);
    j.kv_str("loid", &fac.loid);
    j.kv_bool("has_loid_password", !fac.loid_passwd.is_empty());
    j.end_obj();

    /* Optical section */
    j.key_obj("optical");
    j.kv_str("i2c_bus", &opt.i2c_bus);
    j.kv_str("chip", &opt.chip);
    j.kv_str("calib_partition", &opt.calib_part);
    j.kv_str("calib_status", &opt.calib_status);
    j.kv_u64("calib_bytes", opt.calib_bytes as u64);
    j.kv_bool("calib_busy", opt.calib_busy);
    j.kv_str("a2_status", &opt.a2_status);
    j.kv_str("a2_page", &opt.a2_page);
    j.kv_str("apd_lut_head", &opt.apd_lut_head);
    if opt.valid_ddm {
        j.kv_f64("temp_c", opt.temp_c, 2);
        j.kv_f64("vcc_v", opt.vcc_v, 3);
        j.kv_f64("tx_bias_ma", opt.tx_bias_ma, 2);
        j.kv_f64("tx_power_dbm", opt.tx_power_dbm, 2);
        j.kv_f64("rx_power_dbm", opt.rx_power_dbm, 2);
    } else {
        j.kv_null("temp_c");
        j.kv_null("vcc_v");
        j.kv_null("tx_bias_ma");
        j.kv_null("tx_power_dbm");
        j.kv_null("rx_power_dbm");
    }
    j.end_obj();

    /* Netdevs */
    j.key_obj("netdevs");
    j.key("pon");
    write_netdev_json(&mut j, inp.pon_nd, true);
    j.key_arr("vlans");
    for v in inp.vlans {
        write_netdev_json(&mut j, v, true);
    }
    j.end_arr();
    j.end_obj();

    /* Sysfs summary */
    j.key_obj("sysfs");
    j.kv_str("service_ready", if info.service_ready != 0 { "1" } else { "0" });
    j.kv_str("omci_tx_mode", &info.omci_tx_mode.to_string());
    j.kv_str("omci_ik_mode", &info.omci_ik_mode.to_string());
    j.end_obj();

    /* Pond & datapath embedded JSON */
    j.key("pond");
    match inp.pond_json {
        Some(raw) => j.val_raw(raw),
        None => j.val_null(),
    }
    j.key("datapath");
    match inp.datapath_json {
        Some(raw) => j.val_raw(raw),
        None => j.val_null(),
    }

    j.key("l2br");
    write_l2br_json(&mut j, inp.l2br, inp.have_l2br);

    j.key("fttr");
    if inp.fttr_json.starts_with('{') && inp.fttr_json.ends_with('}') {
        j.val_raw(inp.fttr_json);
    } else {
        j.val_raw("{\"present\":false}");
    }

    j.end_obj();
    j.into_string()
}

fn write_epon_oam_json_fields(j: &mut JsonWriter, oam: &DecodedOamFrame) {
    j.kv_str("protocol", "epon_oam");
    j.kv_str("framing", oam.framing.as_str());
    if let Some(et) = oam.ethertype {
        j.kv_str("ethertype", &format!("0x{et:04x}"));
    }
    if let Some(dst) = oam.dst_mac {
        j.kv_str(
            "dst_mac",
            &format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                dst[0], dst[1], dst[2], dst[3], dst[4], dst[5]
            ),
        );
    }
    if let Some(src) = oam.src_mac {
        j.kv_str(
            "src_mac",
            &format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                src[0], src[1], src[2], src[3], src[4], src[5]
            ),
        );
    }
    j.kv_u64("subtype", oam.subtype as u64);
    j.kv_str("flags", &format!("0x{:04x}", oam.flags));
    j.kv_u64("flags_num", oam.flags as u64);
    j.key_arr("flag_names");
    for name in oam_flag_names(oam.flags) {
        j.val_str(name);
    }
    j.end_arr();
    j.kv_str("oam_code", &format!("0x{:02x}", oam.code));
    j.kv_u64("oam_code_num", oam.code as u64);
    j.kv_str("oam_code_name", oam.code_name);
    if let Some(oui) = oam.oui {
        j.kv_str("oui", &format!("{:02x}:{:02x}:{:02x}", oui[0], oui[1], oui[2]));
        j.kv_str("vendor", if oam.is_ctc { "CTC" } else { "unknown" });
    }
    if let Some(ext_op) = oam.ext_opcode {
        j.kv_str("ext_opcode", &format!("0x{ext_op:02x}"));
        j.kv_u64("ext_opcode_num", ext_op as u64);
        if let Some(name) = oam.ext_opcode_name {
            j.kv_str("ext_opcode_name", name);
        }
    }
    if !oam.variables.is_empty() {
        j.key_arr("variables");
        for v in &oam.variables {
            j.begin_obj();
            j.kv_str("branch", &format!("0x{:02x}", v.branch));
            j.kv_str("leaf", &format!("0x{:04x}", v.leaf));
            j.kv_str("name", v.name);
            if let Some(w) = v.width {
                j.kv_u64("width", w as u64);
            }
            if let Some(ind) = v.indication {
                j.kv_str("indication", &format!("0x{ind:02x}"));
                if let Some(iname) = v.indication_name {
                    j.kv_str("indication_name", iname);
                }
            }
            j.kv_bool("truncated", v.truncated);
            j.kv_str("detail", &v.detail);
            j.end_obj();
        }
        j.end_arr();
    }
    j.kv_str("summary", &oam.summary);
}

pub fn format_omci_cap_json(cap: &zte_pon_omci_cap) -> String {
    let mut j = JsonWriter::with_capacity(4096);
    let cnt = (cap.count as usize).min(ZTE_PON_OMCI_CAP_RING_SIZE);
    j.begin_obj();
    j.kv_u64("total_captured", cap.total_captured as u64);
    j.kv_u64("count", cap.count as u64);
    j.key_arr("frames");
    for e in &cap.entries[..cnt] {
        let hex_len = (e.len as usize).min(64);
        let hex = bytes_to_hex(&e.pdu[..hex_len], false);
        j.begin_obj();
        j.kv_u64("mono_ns", e.mono_ns);
        j.kv_str("dir", if e.dir == 1 { "RX" } else { "TX" });
        j.kv_u64("len", e.len as u64);
        if let Some(oam) = decode_epon_oam(&e.pdu[..hex_len]) {
            write_epon_oam_json_fields(&mut j, &oam);
        } else {
            let (tci, mt, act, dev_id, cid, eid) = if hex_len >= 8 {
                let tci = u16::from_be_bytes([e.pdu[0], e.pdu[1]]);
                let mt = e.pdu[2];
                let act = mt & 0x1f;
                let dev_id = e.pdu[3];
                let cid = u16::from_be_bytes([e.pdu[4], e.pdu[5]]);
                let eid = u16::from_be_bytes([e.pdu[6], e.pdu[7]]);
                (tci, mt, act, dev_id, cid, eid)
            } else {
                (0, 0, 0, 0, 0, 0)
            };
            j.kv_str("protocol", "omci");
            j.kv_bool("mic_ok", e.mic_ok != 0);
            j.kv_u64("tci", tci as u64);
            j.kv_str("dev_id", &format!("0x{dev_id:02x}"));
            j.kv_u64("class_id", cid as u64);
            j.kv_str("me_name", omci_me_name(cid));
            j.kv_u64("entity_id", eid as u64);
            j.kv_u64("action", act as u64);
            j.kv_str("action_name", omci_action_name(act));
            j.kv_bool("ak", (mt & 0x20) != 0);
        }
        j.kv_str("hex", &hex);
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
    j.into_string()
}

pub fn format_omci_cap_human(cap: &zte_pon_omci_cap) -> String {
    let mut out = String::with_capacity(1024);
    let cnt = (cap.count as usize).min(ZTE_PON_OMCI_CAP_RING_SIZE);
    let mut has_oam = false;
    let mut has_omci = false;
    let mut decoded: Vec<Option<DecodedOamFrame>> = Vec::with_capacity(cnt);
    for e in &cap.entries[..cnt] {
        let cap_len = (e.len as usize).min(64);
        let d = decode_epon_oam(&e.pdu[..cap_len]);
        if d.is_some() {
            has_oam = true;
        } else {
            has_omci = true;
        }
        decoded.push(d);
    }
    let header_kind = match (has_oam, has_omci) {
        (true, false) => "EPON OAM Ring Snapshot",
        (true, true) => "PON Control Ring Snapshot",
        _ => "OMCI Ring Snapshot",
    };
    let _ = writeln!(
        out,
        "=== {header_kind} (captured={}, showing={}) ===",
        cap.total_captured, cap.count
    );
    for (i, (e, oam_opt)) in cap.entries[..cnt].iter().zip(decoded.iter()).enumerate() {
        let hex_len = (e.len as usize).min(24);
        let hex = bytes_to_hex(&e.pdu[..hex_len], false);
        if let Some(oam) = oam_opt {
            let framing_tag = if oam.ethertype.is_some() {
                "0x8809"
            } else {
                "bare"
            };
            let _ = writeln!(
                out,
                "[{:02}] {:9.3}s {:<2} len={:<3} EPON-OAM {} flags=0x{:04x}({}) code=0x{:02x}({}) {} {}",
                i,
                (e.mono_ns as f64) / 1e9,
                if e.dir == 1 { "RX" } else { "TX" },
                e.len,
                framing_tag,
                oam.flags,
                oam_flags_short(oam.flags),
                oam.code,
                oam.code_name,
                oam.summary,
                hex
            );
        } else {
            let (tci, mt, act, dev_id, cid, eid) = if e.len >= 8 {
                let tci = u16::from_be_bytes([e.pdu[0], e.pdu[1]]);
                let mt = e.pdu[2];
                let act = mt & 0x1f;
                let dev_id = e.pdu[3];
                let cid = u16::from_be_bytes([e.pdu[4], e.pdu[5]]);
                let eid = u16::from_be_bytes([e.pdu[6], e.pdu[7]]);
                (tci, mt, act, dev_id, cid, eid)
            } else {
                (0, 0, 0, 0, 0, 0)
            };
            let _ = writeln!(
                out,
                "[{:02}] {:9.3}s {:<2} len={:<3} mic={} TCI=0x{:04x} dev=0x{:02x} {}{} {}({}):0x{:04x} {}",
                i,
                (e.mono_ns as f64) / 1e9,
                if e.dir == 1 { "RX" } else { "TX" },
                e.len,
                e.mic_ok,
                tci,
                dev_id,
                omci_action_name(act),
                if (mt & 0x20) != 0 { "Resp" } else { "" },
                omci_me_name(cid),
                cid,
                eid,
                hex
            );
        }
    }
    out
}

pub fn format_epon_json(
    epon: &zte_pon_epon_info,
    oam_churning_cnt: u32,
    alarm_loss: bool,
) -> String {
    let mut j = JsonWriter::with_capacity(768);
    let mac = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        epon.mac_addr[0],
        epon.mac_addr[1],
        epon.mac_addr[2],
        epon.mac_addr[3],
        epon.mac_addr[4],
        epon.mac_addr[5]
    );
    j.begin_obj();
    j.kv_u64("version", epon.version as u64);
    j.kv_str("mode", mode_to_str(epon.pon_mode));
    j.kv_u64("mode_id", epon.pon_mode as u64);
    j.kv_u64("llid_idx", epon.llid_idx as u64);
    j.kv_u64("assigned_llid", epon.assigned_llid as u64);
    j.kv_bool("registered", epon.registered != 0);
    j.kv_bool("ds_sync", epon.ds_sync != 0);
    j.kv_bool("alarm_loss", alarm_loss);
    j.kv_bool("fec_rx_en", epon.fec_rx_en != 0);
    j.kv_bool("fec_tx_en", epon.fec_tx_en != 0);
    j.kv_bool("churning_active", epon.churning_active != 0);
    j.kv_u64("churning_key_idx", epon.churning_key_idx as u64);
    j.kv_u64("churning_keys_set", epon.churning_keys_set as u64);
    j.kv_u64("oam_churning_cnt", oam_churning_cnt as u64);
    j.kv_str("mac_addr", &mac);
    j.kv_u64("mpcp_rx_disgate", epon.mpcp_rx_disgate as u64);
    j.kv_u64("mpcp_rx_norgate", epon.mpcp_rx_norgate as u64);
    j.kv_u64("mpcp_rx_register", epon.mpcp_rx_register as u64);
    j.kv_u64("mpcp_tx_reg_req", epon.mpcp_tx_reg_req as u64);
    j.kv_u64("mpcp_tx_reg_ack", epon.mpcp_tx_reg_ack as u64);
    j.kv_u64("mpcp_tx_report", epon.mpcp_tx_report as u64);
    j.kv_u64("mpcp_nack_cnt", epon.mpcp_nack_cnt as u64);
    j.kv_u64("mpcp_dereg_cnt", epon.mpcp_dereg_cnt as u64);
    j.kv_u64("rx_oam_cnt", epon.rx_oam_cnt as u64);
    j.kv_u64("tx_oam_cnt", epon.tx_oam_cnt as u64);
    j.kv_u64("fec_ok_blocks", epon.fec_ok_blocks as u64);
    j.kv_u64("fec_corr_cwds", epon.fec_corr_cwds as u64);
    j.kv_u64("fec_uncorr_blks", epon.fec_uncorr_blks as u64);
    j.kv_u64("rx_crc32_errs", epon.rx_crc32_errs as u64);
    j.kv_u64("eop_err_cnt", epon.eop_err_cnt as u64);
    j.kv_u64("l1_recov_cnt", epon.l1_recov_cnt as u64);
    j.kv_u64("l2_recov_cnt", epon.l2_recov_cnt as u64);
    j.end_obj();
    j.into_string()
}

pub fn format_epon_human(
    epon: &zte_pon_epon_info,
    oam_churning_cnt: u32,
    alarm_loss: bool,
) -> String {
    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "=== ZTE ZX279133 EPON / 10G-EPON Status (v{}) ===", epon.version);
    let _ = writeln!(
        out,
        "Mode / LLID        : {} | registered={} ds_sync={} alarm_loss={} llid=0x{:04x} (idx={})",
        mode_to_str(epon.pon_mode),
        epon.registered,
        epon.ds_sync,
        u8::from(alarm_loss),
        epon.assigned_llid,
        epon.llid_idx
    );
    let _ = writeln!(
        out,
        "MAC / FEC / Churn  : {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} | FEC(rx={},tx={}) | Churn(act={},idx={},keys={},oam_cnt={})",
        epon.mac_addr[0],
        epon.mac_addr[1],
        epon.mac_addr[2],
        epon.mac_addr[3],
        epon.mac_addr[4],
        epon.mac_addr[5],
        epon.fec_rx_en,
        epon.fec_tx_en,
        epon.churning_active,
        epon.churning_key_idx,
        epon.churning_keys_set,
        oam_churning_cnt
    );
    let _ = writeln!(
        out,
        "MPCP Counters      : disgate={} norgate={} reg={} req={} ack={} report={} nack={} dereg={}",
        epon.mpcp_rx_disgate,
        epon.mpcp_rx_norgate,
        epon.mpcp_rx_register,
        epon.mpcp_tx_reg_req,
        epon.mpcp_tx_reg_ack,
        epon.mpcp_tx_report,
        epon.mpcp_nack_cnt,
        epon.mpcp_dereg_cnt
    );
    let _ = writeln!(
        out,
        "OAM / FEC Stats    : oam(rx={},tx={}) fec(ok={},corr={},uncorr={}) crc_err={} eop_err={}",
        epon.rx_oam_cnt,
        epon.tx_oam_cnt,
        epon.fec_ok_blocks,
        epon.fec_corr_cwds,
        epon.fec_uncorr_blks,
        epon.rx_crc32_errs,
        epon.eop_err_cnt
    );
    out
}

pub fn format_diag_json(snap: &zte_pon_diag_snap) -> String {
    let mut j = JsonWriter::with_capacity(1024);
    let cnt = (snap.flow_count as usize).min(ZTE_PON_MAX_FLOWS);
    j.begin_obj();
    j.kv_u64("version", snap.version as u64);
    j.kv_u64("flags", snap.flags as u64);
    j.kv_u64("irq_cnt", snap.irq_cnt);
    j.kv_u64("omci_tx_packets", snap.omci_tx_packets);
    j.kv_u64("omci_tx_drops", snap.omci_tx_drops);
    j.kv_u64("flow_count", cnt as u64);
    j.kv_u64("scalar_count", snap.scalar_count as u64);
    j.kv_str("last_omci_hdr", &bytes_to_hex(&snap.last_omci_hdr, false));
    j.key_arr("flows");
    for f in &snap.flows[..cnt] {
        j.begin_obj();
        j.kv_u64("alloc_id", f.alloc_id as u64);
        j.kv_u64("gem_id", f.gem_id as u64);
        j.kv_u64("uni_vid", f.uni_vid as u64);
        j.kv_u64("ani_vid", f.ani_vid as u64);
        j.kv_str("vlan_act", l2br_vlan_act_str(f.vlan_act));
        j.kv_u64("tcont_idx", f.tcont_idx as u64);
        j.kv_bool("multicast", f.multicast != 0);
        j.kv_bool("aes_enable", f.aes_enable != 0);
        j.kv_i64("tx_slot", f.tx_slot as i64);
        j.kv_i64("rx_slot", f.rx_slot as i64);
        j.kv_u64("ugem_tx_pkts", f.ugem_cnt[1] as u64);
        j.kv_u64("ugem_tx_bytes", f.ugem_cnt[0] as u64);
        j.kv_u64("drsmt_rx_pkts", f.drsmt_cnt[0] as u64);
        j.kv_u64("drsmt_rx_bytes", f.drsmt_cnt[1] as u64);
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
    j.into_string()
}

pub fn format_config_json(ucfg: &UciCfg) -> String {
    let mut j = JsonWriter::with_capacity(512);
    j.begin_obj();
    j.kv_bool("enabled", ucfg.enabled);
    j.kv_str("mode", &ucfg.mode_str);
    j.kv_u64("mode_id", ucfg.pon_mode as u64);
    j.kv_str("netdev", &ucfg.netdev);
    j.kv_str("sn", &ucfg.sn);
    j.kv_str("pon_mac", &ucfg.pon_mac);
    j.kv_bool("pon_mac_set", ucfg.pon_mac_set);
    j.kv_str("loid", &ucfg.loid);
    j.kv_bool("has_loid_password", !ucfg.loid_passwd.is_empty());
    j.kv_bool("has_regid", !ucfg.regid.is_empty());
    j.kv_str("vendor_id", &ucfg.vendor_id);
    j.kv_str("equipment_id", &ucfg.equipment_id);
    j.kv_str("hw_ver", &ucfg.hw_ver);
    j.kv_str("operator_id", &ucfg.operator_id);
    j.kv_u64("omcc_ver", ucfg.omcc_ver as u64);
    j.kv_u64("omci_tx_mode", ucfg.omci_tx_mode as u64);
    j.kv_u64("omci_ik_mode", ucfg.omci_ik_mode as u64);
    j.kv_bool("enh_sec_enable", ucfg.enh_sec_enable);
    j.kv_str("enh_row_mode", enh_mode_to_str(ucfg.enh_row_mode));
    j.kv_str("oam_profile", &ucfg.oam_profile);
    j.kv_str("epon_auth_mode", &ucfg.epon_auth_mode);
    j.kv_u64("ge_ports", ucfg.ge_ports as u64);
    j.end_obj();
    j.into_string()
}

pub fn format_status_human(inp: &StatusInputs<'_>) -> String {
    let info = inp.info;
    let fac = inp.fac;
    let ucfg = inp.ucfg;
    let ex = inp.ex;
    let opt = inp.opt;
    let info_sn = cstr_from_buf(&info.sn);
    let info_loid = cstr_from_buf(&info.loid);

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "=== ZTE ZX279133 Native PON Status (ABI v{}) ===",
        info.abi_version
    );
    let _ = writeln!(
        out,
        "Model / Factory SN : {} ({}) / {}",
        if !fac.model.is_empty() {
            &fac.model
        } else {
            &ucfg.equipment_id
        },
        if !fac.hw_ver.is_empty() {
            &fac.hw_ver
        } else {
            &ucfg.hw_ver
        },
        if !fac.sn.is_empty() { &fac.sn } else { "-" }
    );
    let _ = writeln!(
        out,
        "PON Mode / State   : {} -> {} (init={}, tx_laser={})",
        mode_to_str(info.pon_mode),
        onu_state_str(info.onu_state, info.pon_mode),
        info.initialized,
        info.tx_enabled
    );
    let _ = writeln!(
        out,
        "Signal / SerDes    : LOS={} OPSD={} PLL={} CDR={} SYNC={} ({})",
        info.rx_los,
        info.bosa_opsd,
        info.pll_locked,
        info.cdr_locked,
        info.ds_synced,
        ex.serdes_sequence
    );
    let _ = writeln!(
        out,
        "ONU-ID / EqD       : {} ({:#x}) / {}",
        info.onu_id, info.onu_id, info.eqd
    );
    let _ = writeln!(
        out,
        "Active SN / LOID   : {} / {} (auth={})",
        if !info_sn.is_empty() { info_sn } else { "-" },
        if !info_loid.is_empty() { info_loid } else { "-" },
        if info.loid_auth_status == 0xff {
            "unreported"
        } else {
            auth_meaning_str(info.loid_auth_status as i32)
        }
    );
    let _ = writeln!(
        out,
        "PLOAM / OMCI Cnts  : PLOAM rx={} tx={} | OMCI rx={} tx={} ugem_tx={} mic_ok={}",
        info.ploam_rx_cnt,
        info.ploam_tx_cnt,
        info.omci_rx_cnt,
        info.omci_tx_cnt,
        info.ugem_omcc_tx_pkts,
        info.omci_mic_verified
    );
    let _ = writeln!(
        out,
        "IRQ / Recoveries   : irq={} fifo_recov={} o5_recov={} deact={} dis_sn={}",
        ex.irq_cnt,
        info.omci_fifo_recoveries,
        info.o5_stall_recoveries,
        info.deactivate_cnt,
        info.disable_sn_cnt
    );
    if opt.valid_ddm {
        let _ = writeln!(
            out,
            "Optical {}    : RX={:.2} dBm TX={:.2} dBm Bias={:.2} mA Temp={:.2} C Vcc={:.3} V ({})",
            if opt.chip.is_empty() { "BOSA" } else { &opt.chip },
            opt.rx_power_dbm,
            opt.tx_power_dbm,
            opt.tx_bias_ma,
            opt.temp_c,
            opt.vcc_v,
            opt.calib_status
        );
    } else {
        let _ = writeln!(
            out,
            "Optical {}    : DDM={} calib={} (bus={})",
            if opt.chip.is_empty() { "BOSA" } else { &opt.chip },
            opt.a2_status,
            opt.calib_status,
            opt.i2c_bus
        );
    }
    let _ = writeln!(
        out,
        "Datapath / Netdevs : service_ready={} flows={} | {}({}, mac={}, carrier={}, rx={}, tx={})",
        info.service_ready,
        info.flow_count,
        inp.pon_nd.name,
        inp.pon_nd.operstate,
        if inp.pon_nd.mac.is_empty() {
            "-"
        } else {
            &inp.pon_nd.mac
        },
        inp.pon_nd.carrier,
        inp.pon_nd.rx_packets,
        inp.pon_nd.tx_packets
    );
    for v in inp.vlans {
        let _ = writeln!(
            out,
            "  VLAN Subif       : {} ({}, carrier={}, rx={}, tx={})",
            v.name, v.operstate, v.carrier, v.rx_packets, v.tx_packets
        );
    }
    if inp.have_l2br {
        out.push_str(&format_l2br_human(inp.l2br, false));
    }
    if let Some(p) = inp.pond_json {
        let _ = writeln!(out, "Daemon Status      : {p}");
    }
    if let Some(d) = inp.datapath_json {
        let label = if d.contains("\"source\":\"kernel\"") {
            "Kernel Datapath"
        } else {
            "Daemon Datapath"
        };
        let _ = writeln!(out, "{label:<18} : {d}");
    }
    out
}
