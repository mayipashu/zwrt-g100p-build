// SPDX-License-Identifier: GPL-2.0-only
//! OMCI datapath flow solver (`omci_flow.c` parity) and pond JSON formatters.
//!
//! Traverses ITU-T G.988 MEs (ME 262 T-CONT -> ME 268 GEM Port Network CTP ->
//! ME 266 GEM IWTP / ME 281 Multicast GEM IWTP -> ME 130 802.1p Mapper ->
//! ME 47 MAC Bridge Port + ME 84 VLAN Filter -> ME 171 EVTOCD ->
//! ME 309/310 Multicast Operations Profile / Subscriber Config) to synthesize
//! `zte_pon_datapath` flows for the kernel PON datapath driver.

#![allow(dead_code)]

use zte_pon_core::types::{auth_meaning_str, enh_mode_to_str, mode_is_epon};
use crate::ctx::{OmciTable, PondCtx, ZTE_MAX_EVENTS, ZTE_POND_VERSION};
use crate::omci_mib::{find_me_const, get_table};
use std::env;
use std::fs;
use std::path::PathBuf;
use zte_sys::json::JsonWriter;
use zte_sys::sysfs::resolve_path;
use zte_sys::uapi_pon::{
    zte_pon_datapath, zte_pon_flow, ZTE_PON_DEV_PATH, ZTE_PON_MAX_FLOWS, ZTE_PON_VLAN_PASS,
    ZTE_PON_VLAN_PUSH_ANI, ZTE_PON_VLAN_TRANSLATE, ZTE_PON_VLAN_UNSPEC, ZTE_PON_VLAN_UNTAGGED,
};

#[inline]
fn flow_be16(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[0], p[1]])
}

#[inline]
fn flow_be32(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

fn add_vid_unique(vec: &mut Vec<u16>, cap: usize, vid: u16) {
    if !(1..=4094).contains(&vid) {
        return;
    }
    if vec.contains(&vid) {
        return;
    }
    if vec.len() < cap {
        vec.push(vid);
    }
}

fn sys_net_root() -> PathBuf {
    if let Ok(root) = env::var("ZTE_PON_SYS_NET_DIR") {
        if !root.is_empty() {
            return PathBuf::from(root);
        }
    }
    resolve_path("/sys/class/net")
}

pub fn vlan_subif_exists(netdev: &str, vid: u16) -> bool {
    if netdev.is_empty() || !(1..=4094).contains(&vid) {
        return false;
    }
    let path = sys_net_root().join(format!("{netdev}.{vid}"));
    path.exists()
}

pub fn scan_subif_hash(netdev: &str) -> u32 {
    let mut h: u32 = 2166136261;
    if netdev.is_empty() {
        return h;
    }
    let prefix = format!("{netdev}.");
    let Ok(entries) = fs::read_dir(sys_net_root()) else {
        return h;
    };
    let mut vids: Vec<u16> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix(&prefix) {
            if let Ok(v) = rest.parse::<u32>() {
                if (1..=4094).contains(&v) {
                    vids.push(v as u16);
                }
            }
        }
    }
    vids.sort_unstable();
    for v in vids {
        h ^= v as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ExtVlanMap {
    pub uni_vid: u16,
    pub ani_vid: u16,
    pub vlan_act: u8,
    pub flt_pbit_mask: u8,
}

pub fn parse_me171_rules<F>(
    netdev: &str,
    tbl: &OmciTable,
    uni_vids: &mut Vec<u16>,
    subif_exists: &F,
) -> Vec<ExtVlanMap>
where
    F: Fn(&str, u16) -> bool,
{
    let mut out: Vec<ExtVlanMap> = Vec::new();

    for row_entry in &tbl.rows {
        if row_entry.data_len != 16 {
            continue;
        }
        let row = &row_entry.data[..16];
        let w0 = flow_be32(&row[0..4]);
        let w1 = flow_be32(&row[4..8]);
        let w2 = flow_be32(&row[8..12]);
        let w3 = flow_be32(&row[12..16]);

        let flt_out_prio = ((w0 >> 28) & 0xf) as u8;
        let flt_in_prio = ((w1 >> 28) & 0xf) as u8;
        let flt_in_vid = ((w1 >> 15) & 0x1fff) as u16;
        let rm_tags = ((w2 >> 30) & 0x3) as u8;
        let trt_out_prio = ((w2 >> 16) & 0xf) as u8;
        let trt_out_vid = ((w2 >> 3) & 0x1fff) as u16;
        let trt_in_prio = ((w3 >> 16) & 0xf) as u8;
        let trt_in_vid = ((w3 >> 3) & 0x1fff) as u16;

        /* Skip discard rules and default catch-all no-op rules */
        if rm_tags == 3 {
            continue;
        }
        if flt_out_prio == 14 || flt_in_prio == 14 {
            continue;
        }

        let mut m = ExtVlanMap {
            uni_vid: 0,
            ani_vid: 0,
            vlan_act: ZTE_PON_VLAN_PASS,
            flt_pbit_mask: if flt_in_prio <= 7 {
                1u8 << flt_in_prio
            } else {
                0xff
            },
        };

        if flt_out_prio == 15 && flt_in_prio == 15 {
            /* Untagged UNI rule -> Push single tag V */
            let target_v = if trt_in_prio != 15 {
                trt_in_vid
            } else if trt_out_prio != 15 {
                trt_out_vid
            } else {
                0
            };

            if rm_tags == 0 && (1..=4094).contains(&target_v) {
                add_vid_unique(uni_vids, 16, target_v);
                if subif_exists(netdev, target_v) {
                    m.uni_vid = target_v;
                    m.ani_vid = target_v;
                    m.vlan_act = ZTE_PON_VLAN_PASS;
                } else {
                    m.uni_vid = ZTE_PON_VLAN_UNTAGGED;
                    m.ani_vid = target_v;
                    m.vlan_act = ZTE_PON_VLAN_PUSH_ANI;
                }
            } else {
                continue;
            }
        } else if flt_out_prio == 15 && (1..=4094).contains(&flt_in_vid) {
            /* Single-tagged UNI rule (VID = flt_in_vid) */
            let u = flt_in_vid;
            let a = if rm_tags == 1 && trt_in_prio != 15 {
                if (1..=4094).contains(&trt_in_vid) {
                    trt_in_vid
                } else if trt_in_vid == 4096 || trt_in_vid == 4097 {
                    u
                } else {
                    continue;
                }
            } else if rm_tags == 1 && trt_out_prio != 15 && (1..=4094).contains(&trt_out_vid) {
                trt_out_vid
            } else if rm_tags == 0 && trt_in_prio == 15 && trt_out_prio == 15 {
                u
            } else {
                continue;
            };

            add_vid_unique(uni_vids, 16, u);
            add_vid_unique(uni_vids, 16, a);
            m.uni_vid = u;
            m.ani_vid = a;
            m.vlan_act = if u == a {
                ZTE_PON_VLAN_PASS
            } else {
                ZTE_PON_VLAN_TRANSLATE
            };
        } else {
            continue;
        }

        let mut dup = false;
        for existing in &mut out {
            if existing.uni_vid == m.uni_vid
                && existing.ani_vid == m.ani_vid
                && existing.vlan_act == m.vlan_act
            {
                existing.flt_pbit_mask |= m.flt_pbit_mask;
                dup = true;
                break;
            }
        }
        if !dup && out.len() < 16 {
            out.push(m);
        }
    }

    out
}

fn add_resolved_flow(
    flows: &mut [zte_pon_flow; ZTE_PON_MAX_FLOWS],
    cnt: &mut u32,
    f: zte_pon_flow,
    dropped: &mut u32,
) -> bool {
    for existing in flows.iter_mut().take(*cnt as usize) {
        if existing.multicast == f.multicast
            && existing.alloc_id == f.alloc_id
            && existing.gem_id == f.gem_id
            && existing.uni_vid == f.uni_vid
            && existing.ani_vid == f.ani_vid
            && existing.vlan_act == f.vlan_act
        {
            existing.pbit_mask |= f.pbit_mask;
            existing.aes_enable |= f.aes_enable;
            return true;
        }
    }
    if (*cnt as usize) < ZTE_PON_MAX_FLOWS {
        flows[*cnt as usize] = f;
        *cnt += 1;
        return true;
    }
    *dropped = dropped.saturating_add(1);
    false
}

#[derive(Clone, Copy, Debug, Default)]
struct TcontEntry {
    eid: u16,
    alloc: u16,
}

#[derive(Clone, Copy, Debug, Default)]
struct CtpEntry {
    eid: u16,
    gem: u16,
    alloc: u16,
    bidir: bool,
    ds_ok: bool,
    aes_us: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct IwtpEntry {
    eid: u16,
    gem: u16,
    alloc: u16,
    aes_us: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct McIwtpEntry {
    eid: u16,
    gem: u16,
    bound_171: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct McAclRule {
    gem: u16,
    mvlan: u16,
}

#[derive(Clone, Debug, Default)]
struct McProfInfo {
    eid: u16,
    up_vid: u16,
    up_tag_ctrl: u8,
    dn_tag_ctrl: u8,
    dn_vid: u16,
    acls: Vec<McAclRule>,
}

#[derive(Clone, Debug, Default)]
struct McSubInfo {
    eid: u16,
    me_type: u8,
    prof_eids: Vec<u16>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Bridge171Map {
    bridge_id: u16,
    uni_vid: u16,
    ani_vid: u16,
    vlan_act: u8,
    flt_pbit_mask: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct MapperEntry {
    mapper_eid: u16,
    tp_ptr: u16,
    gem: u16,
    alloc: u16,
    pbit_mask: u8,
    aes_us: bool,
}

#[derive(Clone, Debug, Default)]
struct BpEntry {
    bp_eid: u16,
    bridge_id: u16,
    tp_type: u8,
    tp_ptr: u16,
    vf_vids: Vec<u16>,
}

fn add_mc_iwtp_unique(list: &mut Vec<McIwtpEntry>, cap: usize, eid: u16, gem: u16) {
    if gem == 0 || gem == 0xffff {
        return;
    }
    for entry in list.iter_mut() {
        if entry.gem == gem && (entry.eid == eid || eid == 0) {
            return;
        }
        if entry.gem == gem && entry.eid == 0 && eid != 0 {
            entry.eid = eid;
            return;
        }
    }
    if list.len() < cap {
        list.push(McIwtpEntry {
            eid,
            gem,
            bound_171: false,
        });
    }
}

fn parse_me309_acl_table(
    tbl: &OmciTable,
    prof: &mut McProfInfo,
    mc_iwtps: &mut Vec<McIwtpEntry>,
    mcast_vids: &mut Vec<u16>,
) {
    for row in &tbl.rows {
        if row.data_len < 6 {
            continue;
        }
        let d = &row.data[..row.data_len as usize];
        /*
         * ITU-T G.988 §9.3.27 ME 309 Dynamic/Static ACL table (24B):
         *   byte 0 [5:3] = row part ID (0=part 0 carrying GEM+VID; 1/2=IPv6 parts)
         *   bytes 2..3   = GEM port-ID
         *   bytes 4..5   = VLAN ID (12-bit MVLAN)
         */
        let row_part = (d[0] >> 3) & 0x07;
        if row_part != 0 {
            continue;
        }
        let mut gem = flow_be16(&d[2..4]);
        if gem == 0xffff {
            gem = 0;
        }
        let raw_mvlan = flow_be16(&d[4..6]) & 0x0fff;
        let mvlan = if (1..=4094).contains(&raw_mvlan) {
            add_vid_unique(mcast_vids, 16, raw_mvlan);
            raw_mvlan
        } else {
            ZTE_PON_VLAN_UNSPEC
        };

        if gem > 0 {
            add_mc_iwtp_unique(mc_iwtps, 32, 0, gem);
        }

        if gem == 0 && mvlan == ZTE_PON_VLAN_UNSPEC {
            continue;
        }
        let dup = prof.acls.iter().any(|a| a.gem == gem && a.mvlan == mvlan);
        if !dup && prof.acls.len() < 32 {
            prof.acls.push(McAclRule { gem, mvlan });
        }
    }
}

fn has_mc_flow_for_ani(
    flows: &[zte_pon_flow; ZTE_PON_MAX_FLOWS],
    cnt: u32,
    gem: u16,
    ani_vid: u16,
) -> bool {
    flows
        .iter()
        .take(cnt as usize)
        .any(|f| f.multicast != 0 && f.gem_id == gem && f.ani_vid == ani_vid)
}

#[allow(clippy::too_many_arguments)]
fn emit_mc_mvlan_flow<F>(
    netdev: &str,
    subif_exists: &F,
    out_flows: &mut [zte_pon_flow; ZTE_PON_MAX_FLOWS],
    nflows: &mut u32,
    dropped: &mut u32,
    gem: u16,
    mvlan: u16,
    prof: Option<&McProfInfo>,
    b171: &[Bridge171Map],
    has_bridge: bool,
    bridge_id: u16,
) -> bool
where
    F: Fn(&str, u16) -> bool,
{
    if !(1..=4094).contains(&mvlan) {
        return false;
    }

    let mut f = zte_pon_flow {
        alloc_id: 0,
        gem_id: gem,
        uni_vid: mvlan,
        ani_vid: mvlan,
        pbit_mask: 0xff,
        vlan_act: ZTE_PON_VLAN_PASS,
        multicast: 1,
        aes_enable: 0,
    };

    /*
     * ITU-T G.988 §9.3.27 ME 309 Attr 16 Downstream IGMP & multicast TCI:
     *   0 = pass unchanged
     *   1 = strip outer VLAN tag
     *   2 = add tag (not applicable to single-tag MVLAN->UNI)
     *   3/4/5 = replace outer TCI/VID with dn_vid
     */
    if let Some(p) = prof.filter(|p| p.dn_tag_ctrl == 1) {
        let _ = p;
        if !subif_exists(netdev, mvlan) {
            f.uni_vid = ZTE_PON_VLAN_UNTAGGED;
            f.vlan_act = ZTE_PON_VLAN_PUSH_ANI;
        }
    } else if let Some(p) = prof.filter(|p| {
        matches!(p.dn_tag_ctrl, 3..=5) && (1..=4094).contains(&p.dn_vid)
    }) {
        f.uni_vid = p.dn_vid;
        f.vlan_act = if f.uni_vid == mvlan {
            ZTE_PON_VLAN_PASS
        } else {
            ZTE_PON_VLAN_TRANSLATE
        };
    } else {
        /* Cross-reference ME 171 if OLT left ME 309 attr 16 in pass mode */
        let mut matched = false;
        for b in b171 {
            if has_bridge && b.bridge_id != bridge_id {
                continue;
            }
            if b.ani_vid == mvlan && b.vlan_act != ZTE_PON_VLAN_PASS {
                f.uni_vid = b.uni_vid;
                f.vlan_act = b.vlan_act;
                matched = true;
                break;
            }
        }
        if !matched && has_bridge {
            for b in b171 {
                if b.ani_vid == mvlan && b.vlan_act != ZTE_PON_VLAN_PASS {
                    f.uni_vid = b.uni_vid;
                    f.vlan_act = b.vlan_act;
                    break;
                }
            }
        }
    }

    if f.vlan_act == ZTE_PON_VLAN_PASS && has_mc_flow_for_ani(out_flows, *nflows, gem, mvlan) {
        return true;
    }
    add_resolved_flow(out_flows, nflows, f, dropped)
}

fn is_veip_alias_eid(eid: u16) -> bool {
    matches!(eid, 0x0601 | 0x0101 | 0x0001 | 0x0a01)
}

pub fn resolve_flows(ctx: &mut PondCtx) {
    resolve_flows_with_subif_check(ctx, vlan_subif_exists);
}

pub fn resolve_flows_with_subif_check<F>(ctx: &mut PondCtx, subif_exists: F)
where
    F: Fn(&str, u16) -> bool,
{
    let mut tconts: Vec<TcontEntry> = Vec::new();
    let mut ctps: Vec<CtpEntry> = Vec::new();
    let mut iwtps: Vec<IwtpEntry> = Vec::new();
    let mut mc_iwtps: Vec<McIwtpEntry> = Vec::new();
    let mut mc_profs: Vec<McProfInfo> = Vec::new();
    let mut mc_subs: Vec<McSubInfo> = Vec::new();
    let mut b171_maps: Vec<Bridge171Map> = Vec::new();
    let mut mappers: Vec<MapperEntry> = Vec::new();
    let mut bps: Vec<BpEntry> = Vec::new();

    let mut out_flows = [zte_pon_flow::default(); ZTE_PON_MAX_FLOWS];
    let mut nflows: u32 = 0;
    let mut dropped_flows: u32 = 0;
    let mut bound_from_171 = false;

    ctx.tcont_count = 0;
    ctx.gem_port_count = 0;
    ctx.gem_iwtp_count = 0;
    ctx.vlan_rule_count = 0;
    ctx.unicast_vids.clear();
    ctx.mcast_vids.clear();
    ctx.igmp_vids.clear();

    let mut unicast_vids: Vec<u16> = Vec::new();
    let mut mcast_vids: Vec<u16> = Vec::new();
    let mut igmp_vids: Vec<u16> = Vec::new();
    let mut vlan_rule_count: u16 = 0;
    let netdev = ctx.cfg.netdev.clone();

    /* 1. Active T-CONTs (ME 262) */
    for e in &ctx.mibs {
        if !e.used || e.class_id != 262 {
            continue;
        }
        let alloc = flow_be16(&e.attrs[1].val[0..2]);
        if alloc != 0 && alloc != 0x00ff && alloc != 0xffff && tconts.len() < 32 {
            tconts.push(TcontEntry {
                eid: e.entity_id,
                alloc,
            });
        }
    }
    ctx.tcont_count = tconts.len() as u16;

    /* 2. GEM Port Network CTP (ME 268) */
    for e in &ctx.mibs {
        if !e.used || e.class_id != 268 {
            continue;
        }
        ctx.rt.gem_port_count = ctx.rt.gem_port_count.saturating_add(1);
        let gem = flow_be16(&e.attrs[1].val[0..2]);
        let tc_ptr = flow_be16(&e.attrs[2].val[0..2]);
        let dir = e.attrs[3].val[0];
        let ring = e.attrs[10].val[0];

        let mut alloc = 0u16;
        let mut has_tc = false;
        for tc in &tconts {
            if tc.eid == tc_ptr {
                alloc = tc.alloc;
                has_tc = true;
                break;
            }
        }
        if ctps.len() < 64 {
            /* ITU-T G.988 §9.2.3: 1=UNI-to-ANI (US), 2=ANI-to-UNI (DS), 3=Bidir */
            ctps.push(CtpEntry {
                eid: e.entity_id,
                gem,
                alloc,
                bidir: has_tc && (dir == 1 || dir == 3),
                ds_ok: dir == 2 || dir == 3,
                aes_us: ring == 1,
            });
        }
    }

    /* 3. GEM IWTP (ME 266) & Multicast GEM IWTP (ME 281) */
    for e in &ctx.mibs {
        if !e.used {
            continue;
        }
        if e.class_id == 266 {
            ctx.rt.gem_iwtp_count = ctx.rt.gem_iwtp_count.saturating_add(1);
            let ctp_ptr = flow_be16(&e.attrs[1].val[0..2]);
            for ctp in &ctps {
                if ctp.eid == ctp_ptr && ctp.bidir && iwtps.len() < 64 {
                    iwtps.push(IwtpEntry {
                        eid: e.entity_id,
                        gem: ctp.gem,
                        alloc: ctp.alloc,
                        aes_us: ctp.aes_us,
                    });
                }
            }
        } else if e.class_id == 281 {
            let ctp_ptr = flow_be16(&e.attrs[1].val[0..2]);
            for ctp in &ctps {
                if ctp.eid == ctp_ptr && ctp.ds_ok {
                    add_mc_iwtp_unique(&mut mc_iwtps, 32, e.entity_id, ctp.gem);
                }
            }
            if let Some(mt4) = get_table(ctx, e, 9) {
                for row in &mt4.rows {
                    if row.data_len >= 2 {
                        add_mc_iwtp_unique(
                            &mut mc_iwtps,
                            32,
                            e.entity_id,
                            flow_be16(&row.data[0..2]),
                        );
                    }
                }
            }
            if let Some(mt6) = get_table(ctx, e, 10) {
                for row in &mt6.rows {
                    if row.data_len >= 2 {
                        add_mc_iwtp_unique(
                            &mut mc_iwtps,
                            32,
                            e.entity_id,
                            flow_be16(&row.data[0..2]),
                        );
                    }
                }
            }
        }
    }

    /* 4. IEEE 802.1p Mapper Service Profile (ME 130) */
    for e in &ctx.mibs {
        if !e.used || e.class_id != 130 {
            continue;
        }
        for pbit in 0u8..8 {
            let iw_ptr = flow_be16(&e.attrs[2 + pbit as usize].val[0..2]);
            if iw_ptr == 0 || iw_ptr == 0xffff {
                continue;
            }
            for iw in &iwtps {
                if iw.eid != iw_ptr {
                    continue;
                }
                if let Some(existing) = mappers.iter_mut().find(|m| {
                    m.mapper_eid == e.entity_id && m.gem == iw.gem && m.alloc == iw.alloc
                }) {
                    existing.pbit_mask |= 1u8 << pbit;
                } else if mappers.len() < 64 {
                    mappers.push(MapperEntry {
                        mapper_eid: e.entity_id,
                        tp_ptr: flow_be16(&e.attrs[1].val[0..2]),
                        gem: iw.gem,
                        alloc: iw.alloc,
                        pbit_mask: 1u8 << pbit,
                        aes_us: iw.aes_us,
                    });
                }
            }
        }
    }

    /* 5. MAC Bridge Port Config Data (ME 47) + VLAN Tagging Filter Data (ME 84) */
    for e in &ctx.mibs {
        if bps.len() >= 64 {
            break;
        }
        if !e.used || e.class_id != 47 {
            continue;
        }
        let mut bp = BpEntry {
            bp_eid: e.entity_id,
            bridge_id: flow_be16(&e.attrs[1].val[0..2]),
            tp_type: e.attrs[3].val[0],
            tp_ptr: flow_be16(&e.attrs[4].val[0..2]),
            vf_vids: Vec::new(),
        };

        if let Some(vf) = find_me_const(ctx, 84, e.entity_id) {
            let nent = (vf.attrs[3].val[0] as usize).min(12);
            for j in 0..nent {
                let vid = flow_be16(&vf.attrs[1].val[j * 2..j * 2 + 2]) & 0x0fff;
                if (1..=4094).contains(&vid) {
                    bp.vf_vids.push(vid);
                    if bp.tp_type == 6 {
                        add_vid_unique(&mut mcast_vids, 16, vid);
                    } else {
                        add_vid_unique(&mut unicast_vids, 16, vid);
                    }
                }
            }
        }
        bps.push(bp);
    }

    /* 6. Multicast Operations Profile (ME 309) & Subscriber Config Info (ME 310) */
    for e in &ctx.mibs {
        if !e.used {
            continue;
        }
        if e.class_id == 309 && mc_profs.len() < 16 {
            let mut prof = McProfInfo {
                eid: e.entity_id,
                up_tag_ctrl: e.attrs[5].val[0],
                dn_tag_ctrl: e.attrs[16].val[0],
                ..McProfInfo::default()
            };
            let up_vid = flow_be16(&e.attrs[4].val[0..2]) & 0x0fff;
            if (1..=4094).contains(&up_vid) {
                prof.up_vid = up_vid;
                add_vid_unique(&mut igmp_vids, 16, up_vid);
            }
            let dn_vid = flow_be16(&e.attrs[16].val[1..3]) & 0x0fff;
            if (1..=4094).contains(&dn_vid) {
                prof.dn_vid = dn_vid;
            }

            if let Some(t7) = get_table(ctx, e, 7) {
                parse_me309_acl_table(t7, &mut prof, &mut mc_iwtps, &mut mcast_vids);
            }
            if let Some(t8) = get_table(ctx, e, 8) {
                parse_me309_acl_table(t8, &mut prof, &mut mc_iwtps, &mut mcast_vids);
            }
            if prof.acls.is_empty() && prof.dn_tag_ctrl != 0 && (1..=4094).contains(&prof.dn_vid) {
                add_vid_unique(&mut mcast_vids, 16, prof.dn_vid);
            }
            mc_profs.push(prof);
        } else if e.class_id == 310 && mc_subs.len() < 16 {
            let mut sub = McSubInfo {
                eid: e.entity_id,
                me_type: e.attrs[1].val[0],
                prof_eids: Vec::new(),
            };
            let p_eid = flow_be16(&e.attrs[2].val[0..2]);
            if let Some(t6) = get_table(ctx, e, 6) {
                for row in &t6.rows {
                    if sub.prof_eids.len() >= 16 {
                        break;
                    }
                    if row.data_len >= 12 {
                        let pkg_peid = flow_be16(&row.data[10..12]);
                        if pkg_peid == 0 || pkg_peid == 0xffff {
                            continue;
                        }
                        if !sub.prof_eids.contains(&pkg_peid) {
                            sub.prof_eids.push(pkg_peid);
                        }
                    }
                }
            }
            if p_eid != 0 && p_eid != 0xffff && sub.prof_eids.len() < 16 && !sub.prof_eids.contains(&p_eid) {
                sub.prof_eids.push(p_eid);
            }
            mc_subs.push(sub);
        }
    }

    /* 7. ME 171 (Extended VLAN Tagging Operation) 3-mode VLAN solver */
    for e in &ctx.mibs {
        if !e.used || e.class_id != 171 {
            continue;
        }
        let Some(tbl) = get_table(ctx, e, 6) else {
            continue;
        };
        if tbl.rows.is_empty() {
            continue;
        }
        vlan_rule_count = vlan_rule_count.saturating_add(tbl.rows.len() as u16);
        let maps = parse_me171_rules(&netdev, tbl, &mut unicast_vids, &subif_exists);
        if maps.is_empty() {
            continue;
        }

        let assoc_type = e.attrs[1].val[0];
        let assoc_ptr = flow_be16(&e.attrs[7].val[0..2]);

        /*
         * ITU-T G.988 §9.3.13 ME 171 Association type:
         *   0 = MAC bridge port config data (ME 47)
         *   1 = IEEE 802.1p mapper service profile (ME 130)
         *   2 = PPTP Ethernet UNI (ME 11 -> ME 47 tp_type 1 or direct ME 130 tp_ptr)
         *   5 = GEM interworking TP (ME 266)
         *  10 = VEIP (ME 329 -> ME 47 tp_type 11 or direct ME 130 tp_ptr)
         */
        if assoc_type == 1 {
            for mp in &mappers {
                if mp.mapper_eid != assoc_ptr {
                    continue;
                }
                for m in &maps {
                    let mut pbit = mp.pbit_mask & m.flt_pbit_mask;
                    if pbit == 0 {
                        pbit = mp.pbit_mask;
                    }
                    let f = zte_pon_flow {
                        alloc_id: mp.alloc,
                        gem_id: mp.gem,
                        uni_vid: m.uni_vid,
                        ani_vid: m.ani_vid,
                        pbit_mask: pbit,
                        vlan_act: m.vlan_act,
                        multicast: 0,
                        aes_enable: if mp.aes_us { 1 } else { 0 },
                    };
                    add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
                    bound_from_171 = true;
                }
            }
        } else if assoc_type == 5 {
            for iw in &iwtps {
                if iw.eid != assoc_ptr {
                    continue;
                }
                for m in &maps {
                    let f = zte_pon_flow {
                        alloc_id: iw.alloc,
                        gem_id: iw.gem,
                        uni_vid: m.uni_vid,
                        ani_vid: m.ani_vid,
                        pbit_mask: m.flt_pbit_mask,
                        vlan_act: m.vlan_act,
                        multicast: 0,
                        aes_enable: if iw.aes_us { 1 } else { 0 },
                    };
                    add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
                    bound_from_171 = true;
                }
            }
        } else {
            let is_veip = assoc_type == 10 || assoc_type == 11;
            let is_pptp = assoc_type == 2;
            let mut matched_via_bp = false;

            for bp in &bps {
                let bp_match = if assoc_type == 0 && bp.bp_eid == assoc_ptr {
                    true
                } else if (is_veip && bp.tp_type == 11) || (is_pptp && bp.tp_type == 1) {
                    bp.tp_ptr == assoc_ptr
                        || (is_veip && is_veip_alias_eid(assoc_ptr) && is_veip_alias_eid(bp.tp_ptr))
                } else {
                    false
                };
                if !bp_match {
                    continue;
                }

                /* Record ME 171 maps on this bridge for Step 9 MC cross-reference */
                for m in &maps {
                    if b171_maps.len() >= 32 {
                        break;
                    }
                    let dup = b171_maps.iter().any(|r| {
                        r.bridge_id == bp.bridge_id
                            && r.uni_vid == m.uni_vid
                            && r.ani_vid == m.ani_vid
                            && r.vlan_act == m.vlan_act
                    });
                    if !dup {
                        b171_maps.push(Bridge171Map {
                            bridge_id: bp.bridge_id,
                            uni_vid: m.uni_vid,
                            ani_vid: m.ani_vid,
                            vlan_act: m.vlan_act,
                            flt_pbit_mask: m.flt_pbit_mask,
                        });
                    }
                }

                /* Find ANI-side Bridge Ports (3=Mapper, 5=GEM IWTP, 6=MC GEM IWTP) */
                for ani_bp in &bps {
                    if ani_bp.bridge_id != bp.bridge_id {
                        continue;
                    }
                    if !matches!(ani_bp.tp_type, 3 | 5 | 6) {
                        continue;
                    }

                    for m in &maps {
                        /* If ANI BP has ME 84 filter list, intersect with ani_vid */
                        if !ani_bp.vf_vids.is_empty() && !ani_bp.vf_vids.contains(&m.ani_vid) {
                            continue;
                        }

                        if ani_bp.tp_type == 3 {
                            for mp in &mappers {
                                if mp.mapper_eid != ani_bp.tp_ptr {
                                    continue;
                                }
                                let mut pbit = mp.pbit_mask & m.flt_pbit_mask;
                                if pbit == 0 {
                                    pbit = mp.pbit_mask;
                                }
                                let f = zte_pon_flow {
                                    alloc_id: mp.alloc,
                                    gem_id: mp.gem,
                                    uni_vid: m.uni_vid,
                                    ani_vid: m.ani_vid,
                                    pbit_mask: pbit,
                                    vlan_act: m.vlan_act,
                                    multicast: 0,
                                    aes_enable: if mp.aes_us { 1 } else { 0 },
                                };
                                add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
                                bound_from_171 = true;
                                matched_via_bp = true;
                            }
                        } else if ani_bp.tp_type == 5 {
                            for iw in &iwtps {
                                if iw.eid != ani_bp.tp_ptr {
                                    continue;
                                }
                                let f = zte_pon_flow {
                                    alloc_id: iw.alloc,
                                    gem_id: iw.gem,
                                    uni_vid: m.uni_vid,
                                    ani_vid: m.ani_vid,
                                    pbit_mask: m.flt_pbit_mask,
                                    vlan_act: m.vlan_act,
                                    multicast: 0,
                                    aes_enable: if iw.aes_us { 1 } else { 0 },
                                };
                                add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
                                bound_from_171 = true;
                                matched_via_bp = true;
                            }
                        } else if ani_bp.tp_type == 6 {
                            for mc in &mut mc_iwtps {
                                if mc.eid != ani_bp.tp_ptr {
                                    continue;
                                }
                                let f = zte_pon_flow {
                                    alloc_id: 0,
                                    gem_id: mc.gem,
                                    uni_vid: m.uni_vid,
                                    ani_vid: m.ani_vid,
                                    pbit_mask: m.flt_pbit_mask,
                                    vlan_act: m.vlan_act,
                                    multicast: 1,
                                    aes_enable: 0,
                                };
                                add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
                                mc.bound_171 = true;
                                add_vid_unique(&mut mcast_vids, 16, m.ani_vid);
                                matched_via_bp = true;
                            }
                        }
                    }
                }
            }

            /* Direct bridge-less VEIP/PPTP -> ME 130 (802.1p Mapper TP pointer) topology */
            if !matched_via_bp && (is_veip || is_pptp) {
                for mp in &mappers {
                    let tp = mp.tp_ptr;
                    let tp_match = tp == assoc_ptr
                        || (is_veip && is_veip_alias_eid(assoc_ptr) && is_veip_alias_eid(tp));
                    if !tp_match {
                        continue;
                    }
                    for m in &maps {
                        let mut pbit = mp.pbit_mask & m.flt_pbit_mask;
                        if pbit == 0 {
                            pbit = mp.pbit_mask;
                        }
                        let f = zte_pon_flow {
                            alloc_id: mp.alloc,
                            gem_id: mp.gem,
                            uni_vid: m.uni_vid,
                            ani_vid: m.ani_vid,
                            pbit_mask: pbit,
                            vlan_act: m.vlan_act,
                            multicast: 0,
                            aes_enable: if mp.aes_us { 1 } else { 0 },
                        };
                        add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
                        bound_from_171 = true;
                    }
                }
            }
        }
    }

    /* 8. Fallback when OLT provisions Bridge + ME 84 or direct Mapper/IWTP without ME 171 */
    if !bound_from_171 {
        for bp in &bps {
            if bp.tp_type == 3 {
                for mp in &mappers {
                    if mp.mapper_eid != bp.tp_ptr {
                        continue;
                    }
                    if !bp.vf_vids.is_empty() {
                        for &vid in &bp.vf_vids {
                            let f = zte_pon_flow {
                                alloc_id: mp.alloc,
                                gem_id: mp.gem,
                                uni_vid: vid,
                                ani_vid: vid,
                                pbit_mask: mp.pbit_mask,
                                vlan_act: ZTE_PON_VLAN_PASS,
                                multicast: 0,
                                aes_enable: if mp.aes_us { 1 } else { 0 },
                            };
                            add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
                        }
                    } else {
                        let f = zte_pon_flow {
                            alloc_id: mp.alloc,
                            gem_id: mp.gem,
                            uni_vid: ZTE_PON_VLAN_UNSPEC,
                            ani_vid: ZTE_PON_VLAN_UNSPEC,
                            pbit_mask: mp.pbit_mask,
                            vlan_act: ZTE_PON_VLAN_PASS,
                            multicast: 0,
                            aes_enable: if mp.aes_us { 1 } else { 0 },
                        };
                        add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
                    }
                }
            } else if bp.tp_type == 5 {
                for iw in &iwtps {
                    if iw.eid != bp.tp_ptr {
                        continue;
                    }
                    if !bp.vf_vids.is_empty() {
                        for &vid in &bp.vf_vids {
                            let f = zte_pon_flow {
                                alloc_id: iw.alloc,
                                gem_id: iw.gem,
                                uni_vid: vid,
                                ani_vid: vid,
                                pbit_mask: 0xff,
                                vlan_act: ZTE_PON_VLAN_PASS,
                                multicast: 0,
                                aes_enable: if iw.aes_us { 1 } else { 0 },
                            };
                            add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
                        }
                    } else {
                        let f = zte_pon_flow {
                            alloc_id: iw.alloc,
                            gem_id: iw.gem,
                            uni_vid: ZTE_PON_VLAN_UNSPEC,
                            ani_vid: ZTE_PON_VLAN_UNSPEC,
                            pbit_mask: 0xff,
                            vlan_act: ZTE_PON_VLAN_PASS,
                            multicast: 0,
                            aes_enable: if iw.aes_us { 1 } else { 0 },
                        };
                        add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
                    }
                }
            }
        }

        /* Pure L3 / VEIP direct GEM IWTP without MAC Bridge */
        if nflows == 0 {
            for iw in &iwtps {
                let f = zte_pon_flow {
                    alloc_id: iw.alloc,
                    gem_id: iw.gem,
                    uni_vid: ZTE_PON_VLAN_UNSPEC,
                    ani_vid: ZTE_PON_VLAN_UNSPEC,
                    pbit_mask: 0xff,
                    vlan_act: ZTE_PON_VLAN_PASS,
                    multicast: 0,
                    aes_enable: if iw.aes_us { 1 } else { 0 },
                };
                add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
            }
        }
    }

    /* 9. Append Multicast GEM flows (ME 309 ACL/Attr16 + ME 310 + ME 84 + ME 171) */
    for mc in &mc_iwtps {
        let mut emitted = mc.bound_171;
        let mut has_bridge = false;
        let mut mc_bridge_id = 0u16;

        /* Locate bridge carrying this Multicast GEM IWTP (ME 47 tp_type=6) */
        for bp in &bps {
            if bp.tp_type == 6 && mc.eid != 0 && bp.tp_ptr == mc.eid {
                has_bridge = true;
                mc_bridge_id = bp.bridge_id;
                break;
            }
        }

        /* Resolve linked ME 309 profile via ME 310 on same bridge (or sole ME 309) */
        let mut linked_prof: Option<&McProfInfo> = None;
        if has_bridge && !mc_subs.is_empty() && !mc_profs.is_empty() {
            'outer: for bp in &bps {
                if bp.bridge_id != mc_bridge_id || bp.tp_type == 6 {
                    continue;
                }
                for sub in &mc_subs {
                    if sub.me_type == 0 && sub.eid != bp.bp_eid {
                        continue;
                    }
                    for &peid in &sub.prof_eids {
                        if let Some(p) = mc_profs.iter().find(|p| p.eid == peid) {
                            linked_prof = Some(p);
                            break 'outer;
                        }
                    }
                }
            }
        }
        if linked_prof.is_none() && mc_profs.len() == 1 {
            linked_prof = Some(&mc_profs[0]);
        }

        /* Priority 1: ME 309 Dynamic/Static ACL rows */
        if let Some(p) = linked_prof {
            for ar in &p.acls {
                if ar.mvlan == ZTE_PON_VLAN_UNSPEC {
                    continue;
                }
                if ar.gem != 0 && ar.gem != mc.gem {
                    continue;
                }
                if emit_mc_mvlan_flow(
                    &netdev,
                    &subif_exists,
                    &mut out_flows,
                    &mut nflows,
                    &mut dropped_flows,
                    mc.gem,
                    ar.mvlan,
                    Some(p),
                    &b171_maps,
                    has_bridge,
                    mc_bridge_id,
                ) {
                    emitted = true;
                }
            }
        } else {
            for p in &mc_profs {
                for ar in &p.acls {
                    if ar.mvlan == ZTE_PON_VLAN_UNSPEC {
                        continue;
                    }
                    if ar.gem != 0 && ar.gem != mc.gem {
                        continue;
                    }
                    if emit_mc_mvlan_flow(
                        &netdev,
                        &subif_exists,
                        &mut out_flows,
                        &mut nflows,
                        &mut dropped_flows,
                        mc.gem,
                        ar.mvlan,
                        Some(p),
                        &b171_maps,
                        has_bridge,
                        mc_bridge_id,
                    ) {
                        emitted = true;
                    }
                }
            }
        }

        /* Priority 2: ME 47 (tp_type=6) + ME 84 filter VLANs on this MC IWTP */
        for bp in &bps {
            if bp.tp_type != 6 || mc.eid == 0 || bp.tp_ptr != mc.eid {
                continue;
            }
            for &vid in &bp.vf_vids {
                if emit_mc_mvlan_flow(
                    &netdev,
                    &subif_exists,
                    &mut out_flows,
                    &mut nflows,
                    &mut dropped_flows,
                    mc.gem,
                    vid,
                    linked_prof,
                    &b171_maps,
                    true,
                    bp.bridge_id,
                ) {
                    emitted = true;
                }
            }
        }

        /* Priority 3: Generic discovered multicast VLANs */
        if !emitted && !mcast_vids.is_empty() {
            for &vid in &mcast_vids {
                if emit_mc_mvlan_flow(
                    &netdev,
                    &subif_exists,
                    &mut out_flows,
                    &mut nflows,
                    &mut dropped_flows,
                    mc.gem,
                    vid,
                    linked_prof,
                    &b171_maps,
                    has_bridge,
                    mc_bridge_id,
                ) {
                    emitted = true;
                }
            }
        }

        /* Priority 4: Unspecified MVLAN fallback (enables XGMAC MC GEM CAM) */
        if !emitted {
            let f = zte_pon_flow {
                alloc_id: 0,
                gem_id: mc.gem,
                uni_vid: ZTE_PON_VLAN_UNSPEC,
                ani_vid: ZTE_PON_VLAN_UNSPEC,
                pbit_mask: 0xff,
                vlan_act: ZTE_PON_VLAN_PASS,
                multicast: 1,
                aes_enable: 0,
            };
            add_resolved_flow(&mut out_flows, &mut nflows, f, &mut dropped_flows);
        }
    }

    ctx.vlan_rule_count = vlan_rule_count;
    ctx.unicast_vids = unicast_vids;
    ctx.mcast_vids = mcast_vids;
    ctx.igmp_vids = igmp_vids;

    if dropped_flows > 0 {
        ctx.log_event(
            "datapath",
            format!(
                "flow table capacity ({ZTE_PON_MAX_FLOWS}) exceeded: dropped {dropped_flows} flow(s)"
            ),
        );
    }

    ctx.rt.flows = out_flows[..nflows as usize].to_vec();
    ctx.rt.active_alloc_id = 0;
    ctx.rt.active_gem_id = 0;
    ctx.rt.service_ready = false;

    for f in out_flows.iter().take(nflows as usize) {
        if f.multicast == 0 {
            ctx.rt.active_alloc_id = f.alloc_id;
            ctx.rt.active_gem_id = f.gem_id;
            ctx.rt.service_ready = ctx.rt.last_onu_state == 5;
            break;
        }
    }

    ctx.log_event(
        "datapath",
        format!(
            "Solved {} flow(s) (tcont={} ctp={} iwtp={} mc={} map={} bp={} ready={})",
            nflows,
            tconts.len(),
            ctps.len(),
            iwtps.len(),
            mc_iwtps.len(),
            mappers.len(),
            bps.len(),
            u8::from(ctx.service_ready)
        ),
    );
}

pub fn build_datapath(ctx: &PondCtx) -> zte_pon_datapath {
    let n = ctx.flows.len().min(ZTE_PON_MAX_FLOWS);
    let mut dp = zte_pon_datapath {
        count: n as u32,
        service_ready: u8::from(ctx.service_ready),
        reserved: [0; 3],
        flows: [zte_pon_flow::default(); ZTE_PON_MAX_FLOWS],
    };
    dp.flows[..n].copy_from_slice(&ctx.flows[..n]);
    dp
}

pub fn vlan_act_label(act: u8) -> &'static str {
    match act {
        ZTE_PON_VLAN_TRANSLATE => "translate",
        ZTE_PON_VLAN_PUSH_ANI => "push_ani",
        _ => "pass",
    }
}

pub fn format_status_json(ctx: &PondCtx) -> String {
    let is_epon = mode_is_epon(ctx.cfg.pon_mode);
    let mut j = JsonWriter::with_capacity(1024);
    j.begin_obj();
    j.kv_str("version", ZTE_POND_VERSION);
    j.kv_str("protocol", if is_epon { "oam" } else { "omci" });
    j.kv_str(
        "interface",
        if is_epon {
            &ctx.cfg.netdev
        } else {
            ZTE_PON_DEV_PATH
        },
    );
    j.kv_str("pon_netdev", &ctx.cfg.netdev);
    j.kv_str(
        "backend_state",
        if ctx.backend_state.is_empty() {
            "idle"
        } else {
            &ctx.backend_state
        },
    );
    j.kv_bool("channel_available", ctx.channel_available);
    j.kv_bool("alarm_loss", ctx.alarm_loss);
    j.kv_u64("omcc_version", ctx.cfg.omcc_ver as u64);
    j.kv_str("oam_profile", &ctx.cfg.oam_profile);
    j.kv_str(
        "epon_auth_mode",
        if ctx.cfg.epon_auth_mode.is_empty() {
            "auto"
        } else {
            &ctx.cfg.epon_auth_mode
        },
    );
    j.kv_bool("oam_discovery_complete", ctx.oam_discovery_complete);
    j.kv_bool("oam_ctc_supported", ctx.oam_ctc_supported);
    j.kv_str(
        "oam_ctc_version",
        &format!("0x{:02x}", ctx.oam_ctc_version),
    );
    j.kv_u64("oam_churning_cnt", ctx.oam_churning_cnt as u64);
    j.kv_bool("loid_configured", !ctx.cfg.loid.is_empty());

    if ctx.auth_status >= 0 {
        j.kv_i64("authentication_status", ctx.auth_status as i64);
    } else {
        j.kv_null("authentication_status");
    }
    j.kv_str("authentication_meaning", auth_meaning_str(ctx.auth_status));

    j.kv_bool("enhanced_security", ctx.cfg.enh_sec_enable);
    j.kv_bool("enh_sec_enabled", ctx.cfg.enh_sec_enable);
    j.kv_str("enhanced_security_mode", enh_mode_to_str(ctx.esc_active_mode));
    j.kv_str("enh_sec_mode", enh_mode_to_str(ctx.esc_active_mode));
    j.kv_u64("enhanced_security_state", ctx.esc_auth_state as u64);
    j.kv_u64("enh_sec_state", ctx.esc_auth_state as u64);
    j.kv_bool("msk_active", ctx.esc_msk_active);

    j.kv_str("olt_vendor_id", &ctx.olt_vendor_id);
    j.kv_str("olt_equipment_id", &ctx.olt_equipment_id);
    j.kv_str("olt_version", &ctx.olt_version);

    if ctx.active_alloc_id != 0 {
        j.kv_u64("active_alloc_id", ctx.active_alloc_id as u64);
    } else {
        j.kv_null("active_alloc_id");
    }
    if ctx.active_gem_id != 0 {
        j.kv_u64("active_gem_id", ctx.active_gem_id as u64);
    } else {
        j.kv_null("active_gem_id");
    }

    let used_mibs = if is_epon { 0 } else { ctx.used_mib_count() };
    j.kv_u64("mib_count", used_mibs as u64);
    j.kv_u64("tcont_count", ctx.tcont_count as u64);
    j.kv_u64("gem_port_count", ctx.gem_port_count as u64);
    j.kv_u64("gem_iwtp_count", ctx.gem_iwtp_count as u64);
    j.kv_u64("vlan_rule_count", ctx.vlan_rule_count as u64);

    j.key_arr("vlan_ids");
    for &v in &ctx.unicast_vids {
        j.val_u64(v as u64);
    }
    j.end_arr();

    j.key_arr("multicast_vlan_ids");
    for &v in &ctx.mcast_vids {
        j.val_u64(v as u64);
    }
    j.end_arr();

    j.key_arr("igmp_upstream_vlan_ids");
    for &v in &ctx.igmp_vids {
        j.val_u64(v as u64);
    }
    j.end_arr();

    j.kv_u64("rx_messages", ctx.rx_messages);
    j.kv_u64("tx_messages", ctx.tx_messages);
    j.kv_u64("parse_errors", ctx.parse_errors);

    if ctx.last_tx.valid {
        j.key_obj("last_transaction");
        j.kv_u64("tci", ctx.last_tx.tci as u64);
        j.kv_u64("class_id", ctx.last_tx.class_id as u64);
        j.kv_u64("entity_id", ctx.last_tx.entity_id as u64);
        j.kv_u64("action", ctx.last_tx.action as u64);
        j.kv_u64("result", ctx.last_tx.result as u64);
        j.end_obj();
    } else {
        j.kv_null("last_transaction");
    }

    j.end_obj();
    j.into_string()
}

pub fn format_datapath_json(ctx: &PondCtx) -> String {
    let mut j = JsonWriter::with_capacity(512);
    j.begin_obj();
    j.kv_bool("service_ready", ctx.service_ready);
    j.kv_u64("count", ctx.flows.len() as u64);
    j.key_arr("candidates");
    for f in &ctx.flows {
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
        j.kv_u64("vlan_id", compat_vid as u64);
        j.kv_u64("uni_vid", f.uni_vid as u64);
        j.kv_u64("ani_vid", f.ani_vid as u64);
        j.kv_u64("vlan_act", f.vlan_act as u64);
        j.kv_str("vlan_act_str", vlan_act_label(f.vlan_act));
        j.kv_u64("pbit_mask", f.pbit_mask as u64);
        j.kv_bool("multicast", f.multicast != 0);
        j.kv_bool("aes_enable", f.aes_enable != 0);
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
    j.into_string()
}

pub fn format_events_json(ctx: &PondCtx, after_seq: u32) -> String {
    let mut j = JsonWriter::with_capacity(512);
    j.begin_arr();
    if ctx.event_seq > 0 && after_seq < ctx.event_seq {
        let max_ev = ZTE_MAX_EVENTS as u32;
        let mut oldest = if ctx.event_seq > max_ev {
            ctx.event_seq - max_ev + 1
        } else {
            1
        };
        let next_after = after_seq.saturating_add(1);
        if next_after > oldest {
            oldest = next_after;
        }
        for s in oldest..=ctx.event_seq {
            let slot = ((s - 1) as usize) % ZTE_MAX_EVENTS;
            let Some(ev) = ctx.events.get(slot) else {
                continue;
            };
            if ev.seq != s {
                continue;
            }
            j.begin_obj();
            j.kv_u64("sequence", ev.seq as u64);
            j.kv_u64("timestamp_ms", ev.ts_ms);
            j.kv_str("kind", &ev.kind);
            j.kv_str("message", &ev.detail);
            j.end_obj();
        }
    }
    j.end_arr();
    j.into_string()
}
