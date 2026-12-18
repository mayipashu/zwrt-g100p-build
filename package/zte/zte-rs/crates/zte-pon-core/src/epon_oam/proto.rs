// SPDX-License-Identifier: GPL-2.0-only
//! Pure IEEE 802.3ah Discovery, OAMPDU framing, and periodic timer engine
//! (100% wire-level parity with `epon_oam.c` & `tests/pon/epon_oam_test.c`).

use crate::crypto::secure_zero;
use crate::epon_oam::ctc::{ctc_reset_state, handle_ctc_ext_oam};
use crate::types::{PonRuntimeState, LOG_NOTICE, LOG_WARNING};
use zte_sys::uapi_pon::{zte_pon_epon_churning, zte_pon_epon_ctrl, zte_pon_epon_info};

pub const SLOW_PROTO_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x02];
pub const OAM_ETHERTYPE_HI: u8 = 0x88;
pub const OAM_ETHERTYPE_LO: u8 = 0x09;
pub const OAM_SUBTYPE: u8 = 0x03;

/// Decoupled hardware/transport abstraction allowing the OAM protocol state machine
/// to run identically over `/dev/zte-pon` + `AF_PACKET` or in-memory test harnesses.
pub trait OamTransport {
    fn send_frame(&mut self, ctx: &mut PonRuntimeState, frame: &[u8]) -> Result<(), i32>;
    fn set_churning(&mut self, ctx: &PonRuntimeState, ch: &zte_pon_epon_churning) -> Result<(), i32>;
    fn set_epon_ctrl(&mut self, ctx: &PonRuntimeState, ctrl: &zte_pon_epon_ctrl) -> Result<(), i32>;
    fn get_epon_info(&mut self, ctx: &PonRuntimeState) -> Option<zte_pon_epon_info>;
    /// Reads raw 10-byte SFF-8472 A2h (`0x60..0x69`) upstream optical DDM telemetry
    /// for CTC `0xC7/0x0005` (`OpticalTransceiverDiagnosis`). Returns `None` when
    /// hardware/SHM telemetry is unavailable so the handler safely falls back.
    fn get_optical_ddm_raw(&mut self, _ctx: &PonRuntimeState) -> Option<[u8; 10]> {
        None
    }
    fn trigger_reregister(&mut self, ctx: &PonRuntimeState) -> Result<(), i32>;
    fn fill_random(&mut self, buf: &mut [u8]);
    fn mono_ms(&self) -> u64;
}

#[inline]
pub(crate) fn rd_be16(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[0], p[1]])
}

#[inline]
pub(crate) fn rd_be32(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

#[inline]
pub(crate) fn put_be16(p: &mut [u8], v: u16) {
    let b = v.to_be_bytes();
    p[0] = b[0];
    p[1] = b[1];
}

#[inline]
pub(crate) fn put_be32(p: &mut [u8], v: u32) {
    let b = v.to_be_bytes();
    p[0..4].copy_from_slice(&b);
}

pub(crate) fn pad_fixed_ascii(dst: &mut [u8], src: &str) {
    dst.fill(0);
    let bytes = src.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
}

pub fn oam_profile_is_ieee_only(ctx: &PonRuntimeState) -> bool {
    ctx.cfg.oam_profile.eq_ignore_ascii_case("ieee")
        || ctx.cfg.oam_profile.eq_ignore_ascii_case("standard")
}

pub fn epon_auth_is_mac_only(ctx: &PonRuntimeState) -> bool {
    ctx.cfg.epon_auth_mode == "mac"
}

pub fn epon_auth_skip_loid(ctx: &PonRuntimeState) -> bool {
    if ctx.cfg.epon_auth_mode == "mac" {
        return true;
    }
    if ctx.cfg.epon_auth_mode == "loid" {
        return false;
    }
    ctx.cfg.loid.is_empty()
}

/// Resets EPON OAM discovery/session state (preserves cumulative `oam_churning_cnt`).
pub fn oam_reset_state(ctx: &mut PonRuntimeState) {
    ctx.oam_remote_seen = false;
    ctx.oam_remote_stable = false;
    ctx.oam_discovery_complete = false;
    ctx.oam_ctc_supported = false;
    ctx.oam_ctc_version = 0;
    ctx.oam_olt_mac = [0u8; 6];
    ctx.oam_peer_local = [0u8; 16];
    ctx.oam_peer_local_valid = false;
    ctx.oam_local_rev = 4;
    ctx.oam_churning_valid = false;
    ctx.oam_churning_last_req_idx = 0xff;
    ctx.oam_churning_key_idx = 0;
    secure_zero(&mut ctx.oam_churning_key);
    ctx.oam_disc_done_ms = 0;
    ctx.oam_remote_stable_ms = 0;
    ctx.oam_last_rx_ms = 0;
    ctx.next_oam_keepalive_ms = 0;
    ctx.vlan_rule_count = 0;
    ctx.unicast_vids.clear();
    ctx.mcast_vids.clear();
    ctc_reset_state();
}

/// Builds a complete IEEE 802.3ah Slow Protocol OAMPDU Ethernet frame (padded to >= 64B).
pub fn build_oam_frame(
    local_mac: &[u8; 6],
    flags: u16,
    code: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let raw_len = 18usize.checked_add(payload.len())?;
    if raw_len > 1518 {
        return None;
    }
    let total_len = raw_len.max(64);
    let mut frame = vec![0u8; total_len];
    frame[0..6].copy_from_slice(&SLOW_PROTO_MAC);
    frame[6..12].copy_from_slice(local_mac);
    frame[12] = OAM_ETHERTYPE_HI;
    frame[13] = OAM_ETHERTYPE_LO;
    frame[14] = OAM_SUBTYPE;
    put_be16(&mut frame[15..17], flags);
    frame[17] = code;
    frame[18..18 + payload.len()].copy_from_slice(payload);
    Some(frame)
}

/// Builds an IEEE 802.3ah Information OAMPDU body (Code `0x00`):
/// - `ext_mode == 0`: Local (+ optional Remote) Info TLV only
/// - `ext_mode == 1`: append 19-byte CTC Extended OAM Offer (`0x30` / `0x21` / `0x20`)
/// - `ext_mode == 2`: append 7-byte CTC Extended OAM Confirm ACK (`ext_ver`)
pub fn build_info_pdu_body(
    ctx: &PonRuntimeState,
    flags: u16,
    remote_tlv: Option<&[u8]>,
    ext_mode: u8,
    ext_ver: u8,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(64);

    let mut local = [0u8; 16];
    local[0] = 0x01;
    local[1] = 16;
    local[2] = 0x01;
    put_be16(&mut local[3..5], ctx.oam_local_rev);
    local[5] = if (flags & 0x0010) != 0 { 0x00 } else { 0x06 };
    local[6] = 0x14;
    put_be16(&mut local[7..9], 1518);
    local[9..12].copy_from_slice(&ctx.cfg.ctc_oui);
    local[12] = b'O';
    local[13] = b'P';
    local[14] = b'L';
    local[15] = 0x00;
    body.extend_from_slice(&local);

    if let Some(rtlv) = remote_tlv {
        if rtlv.len() >= 16 {
            let mut rem = [0u8; 16];
            rem[0] = 0x02;
            rem[1] = 16;
            rem[2..16].copy_from_slice(&rtlv[2..16]);
            body.extend_from_slice(&rem);
        }
    }

    if !oam_profile_is_ieee_only(ctx) {
        if ext_mode == 1 {
            let mut ext = [0u8; 19];
            ext[0] = 0xfe;
            ext[1] = 19;
            ext[2..5].copy_from_slice(&ctx.cfg.ctc_oui);
            ext[5] = 0x01;
            ext[6] = 0x00;
            ext[7..10].copy_from_slice(&ctx.cfg.ctc_oui);
            ext[10] = 0x30;
            ext[11..14].copy_from_slice(&ctx.cfg.ctc_oui);
            ext[14] = 0x21;
            ext[15..18].copy_from_slice(&ctx.cfg.ctc_oui);
            ext[18] = 0x20;
            body.extend_from_slice(&ext);
        } else if ext_mode == 2 && ext_ver != 0 {
            let mut ext = [0u8; 7];
            ext[0] = 0xfe;
            ext[1] = 7;
            ext[2..5].copy_from_slice(&ctx.cfg.ctc_oui);
            ext[5] = 0x01;
            ext[6] = ext_ver;
            body.extend_from_slice(&ext);
        }
    }

    body.push(0x00);
    body
}

pub(crate) fn send_oam_pdu<T: OamTransport>(
    ctx: &mut PonRuntimeState,
    tx: &mut T,
    flags: u16,
    code: u8,
    payload: &[u8],
) {
    if let Some(mut frame) = build_oam_frame(&ctx.local_mac, flags, code, payload) {
        let _ = tx.send_frame(ctx, &frame);
        secure_zero(&mut frame);
    }
}

fn send_info_pdu<T: OamTransport>(
    ctx: &mut PonRuntimeState,
    tx: &mut T,
    flags: u16,
    remote_tlv: Option<&[u8]>,
    ext_mode: u8,
    ext_ver: u8,
) {
    let body = build_info_pdu_body(ctx, flags, remote_tlv, ext_mode, ext_ver);
    send_oam_pdu(ctx, tx, flags, 0x00, &body);
}

pub(crate) fn epon_maybe_mark_service_ready<T: OamTransport>(
    ctx: &mut PonRuntimeState,
    tx: &T,
    reason: &str,
) {
    if ctx.service_ready
        || !ctx.oam_discovery_complete
        || ctx.auth_status == 0
        || (ctx.auth_status >= 2 && !epon_auth_is_mac_only(ctx))
    {
        return;
    }
    let now = tx.mono_ms();
    ctx.service_ready = true;
    ctx.datapath_dirty = true;
    ctx.datapath_due_ms = now;
    ctx.backend_state = String::from("ready");
    ctx.log_event_prio(
        LOG_NOTICE,
        "oam",
        format!("EPON service ready ({reason})"),
        now,
    );
}

/// Processes a single incoming Slow Protocol (`0x8809` / subtype `0x03`) Ethernet OAM frame.
pub fn oam_process_frame_with<T: OamTransport>(
    ctx: &mut PonRuntimeState,
    tx: &mut T,
    buf: &[u8],
) {
    if buf.len() < 18 {
        return;
    }
    if buf[12] != OAM_ETHERTYPE_HI || buf[13] != OAM_ETHERTYPE_LO || buf[14] != OAM_SUBTYPE {
        return;
    }
    if buf[6..12] == ctx.local_mac {
        return;
    }

    let now = tx.mono_ms();
    ctx.rx_messages = ctx.rx_messages.wrapping_add(1);
    ctx.oam_olt_mac.copy_from_slice(&buf[6..12]);
    ctx.oam_last_rx_ms = now;
    let rx_flags = rd_be16(&buf[15..17]);
    let code = buf[17];

    if code == 0x00 {
        let mut p = &buf[18..];
        let mut peer_local: Option<[u8; 16]> = None;
        let mut peer_ext: Option<(u8, u8, usize)> = None;

        while p.len() >= 2 && p[0] != 0x00 {
            let t = p[0];
            let l = p[1] as usize;
            if l < 2 || l > p.len() {
                break;
            }
            if t == 0x01 && l >= 16 {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&p[..16]);
                peer_local = Some(arr);
            } else if t == 0xfe && l >= 7 && p[2..5] == ctx.cfg.ctc_oui {
                peer_ext = Some((p[5], p[6], l));
            }
            p = &p[l..];
        }

        let peer_local_arr = match peer_local {
            Some(a) => a,
            None => return,
        };

        ctx.oam_remote_seen = true;
        ctx.oam_peer_local = peer_local_arr;
        ctx.oam_peer_local_valid = true;

        // Step 1-2: OLT in Local Evaluating (Flags BIT(4) == 0)
        if (rx_flags & 0x0010) == 0 {
            let remote_bits: u16 = if (rx_flags & 0x0008) != 0 { 0x0020 } else { 0 };
            let local_bits: u16 = if (rx_flags & 0x0060) != 0 { 0x0010 } else { 0x0008 };
            let tx_flags = local_bits | remote_bits;

            if ctx.oam_remote_stable
                || ctx.oam_discovery_complete
                || ctx.service_ready
                || ctx.oam_ctc_supported
                || !ctx.flows.is_empty()
            {
                ctx.oam_remote_stable = false;
                ctx.oam_discovery_complete = false;
                ctx.oam_ctc_supported = false;
                ctx.oam_ctc_version = 0;
                ctx.channel_available = false;
                ctx.service_ready = false;
                ctx.flows.clear();
                ctx.vlan_rule_count = 0;
                ctx.unicast_vids.clear();
                ctx.mcast_vids.clear();
                ctc_reset_state();
                ctx.oam_churning_valid = false;
                ctx.oam_churning_last_req_idx = 0xff;
                ctx.auth_status = -1;
                ctx.auth_status_dirty = false;
                ctx.oam_disc_done_ms = 0;
                ctx.oam_remote_stable_ms = 0;
                ctx.datapath_dirty = true;
                ctx.datapath_due_ms = now;
                ctx.backend_state = String::from("oam_discovery");
                ctx.log_event_prio(
                    LOG_NOTICE,
                    "oam",
                    format!(
                        "OLT restarted OAM discovery (rx_flags=0x{rx_flags:04x}), replying 0x{tx_flags:04x}"
                    ),
                    now,
                );
            } else {
                if (rx_flags & 0x0008) != 0 {
                    ctc_reset_state();
                }
                if ctx.backend_state.is_empty()
                    || ctx.backend_state == "starting"
                    || ctx.backend_state == "waiting_link"
                {
                    ctx.backend_state = String::from("oam_discovery");
                }
            }

            if let Some(ei) = tx.get_epon_info(ctx) {
                ctx.last_epon_reg_ack = ei.mpcp_tx_reg_ack;
                ctx.last_epon_dereg_cnt = ei.mpcp_dereg_cnt;
                ctx.last_epon_cnt_valid = true;
            }

            ctx.oam_local_rev = ctx.oam_local_rev.wrapping_add(1);
            send_info_pdu(ctx, tx, tx_flags, Some(&peer_local_arr), 0, 0);
            ctx.next_oam_keepalive_ms = now.saturating_add(1000);
            return;
        }

        // Step 3-4: OLT Local Stable -> IEEE 802.3ah stable
        if !ctx.oam_remote_stable {
            ctx.oam_remote_stable = true;
            ctx.oam_remote_stable_ms = now;
            ctx.channel_available = true;
            ctx.oam_local_rev = ctx.oam_local_rev.wrapping_add(1);
        }

        // Step 5-8: CTC Extended OAM Discovery Offer / Confirm
        if let (Some((ext_sup, ext_ver, peer_ext_len)), false) =
            (peer_ext, oam_profile_is_ieee_only(ctx))
        {
            if peer_ext_len > 7 || ext_ver == 0x00 {
                ctx.oam_local_rev = ctx.oam_local_rev.wrapping_add(1);
                send_info_pdu(ctx, tx, 0x0050, Some(&peer_local_arr), 1, 0);
            } else if ext_sup == 0x01 && ext_ver != 0x00 {
                let first = !ctx.oam_discovery_complete || ctx.oam_ctc_version != ext_ver;
                ctx.oam_ctc_supported = true;
                ctx.oam_ctc_version = ext_ver;
                ctx.oam_discovery_complete = true;
                if first {
                    ctx.oam_disc_done_ms = now;
                    ctx.oam_local_rev = ctx.oam_local_rev.wrapping_add(1);
                    ctx.backend_state = if ctx.auth_status == 1 {
                        String::from("ready")
                    } else {
                        String::from("oam_auth")
                    };
                    ctx.log_event_prio(
                        LOG_NOTICE,
                        "oam",
                        format!("CTC Ext OAM discovery complete (ver=0x{ext_ver:02x})"),
                        now,
                    );
                }
                send_info_pdu(ctx, tx, 0x0050, Some(&peer_local_arr), 2, ext_ver);
            } else {
                send_info_pdu(ctx, tx, 0x0050, Some(&peer_local_arr), 0, 0);
            }
        } else {
            if oam_profile_is_ieee_only(ctx) && !ctx.oam_discovery_complete {
                ctx.oam_discovery_complete = true;
                ctx.service_ready = true;
                ctx.datapath_dirty = true;
                ctx.datapath_due_ms = now;
                ctx.backend_state = String::from("ready");
                ctx.log_event_prio(
                    LOG_NOTICE,
                    "oam",
                    "IEEE 802.3ah OAM discovery complete",
                    now,
                );
            }
            send_info_pdu(ctx, tx, 0x0050, Some(&peer_local_arr), 0, 0);
        }
        ctx.next_oam_keepalive_ms = now.saturating_add(1000);
    } else if code == 0xfe && buf.len() >= 22 {
        handle_ctc_ext_oam(ctx, tx, &buf[18..]);
    }
}

/// Runs periodic IEEE 802.3ah / CTC timers (`lost_link_timer`, Zombie-O5 guard,
/// pure IEEE fallback, MAC-auth fallback, 1-second keepalive).
pub fn oam_periodic_with<T: OamTransport>(
    ctx: &mut PonRuntimeState,
    tx: &mut T,
    now_ms: u64,
) {
    // IEEE 802.3ah Clause 57.3.2.1 lost_link_timer (5 seconds silence)
    if ctx.oam_remote_seen
        && ctx.oam_last_rx_ms != 0
        && now_ms >= ctx.oam_last_rx_ms.saturating_add(5000)
    {
        ctx.channel_available = false;
        ctx.service_ready = false;
        ctx.flows.clear();
        ctx.auth_status = -1;
        ctx.auth_status_dirty = false;
        oam_reset_state(ctx);
        ctx.datapath_dirty = true;
        ctx.datapath_due_ms = now_ms;
        ctx.backend_state = String::from("oam_discovery");
        ctx.log_event_prio(
            LOG_WARNING,
            "oam",
            "IEEE 802.3ah OAM lost_link_timer expired (5s silence), resetting OAM",
            now_ms,
        );
        return;
    }

    // Zombie-O5 guard: MPCP O5 for >= 15s with 0 OLT OAM frames
    if ctx.last_onu_state >= 5
        && !ctx.oam_remote_seen
        && !ctx.service_ready
        && ctx.epon_o5_since_ms != 0
        && now_ms >= ctx.epon_o5_since_ms.saturating_add(15000)
        && now_ms >= ctx.next_epon_rereg_ms
    {
        if tx.trigger_reregister(ctx).is_ok() {
            ctx.epon_o5_since_ms = now_ms;
            ctx.next_epon_rereg_ms = now_ms.saturating_add(30000);
            ctx.log_event_prio(
                LOG_WARNING,
                "oam",
                "EPON O5 with 0 OLT OAM frames for 15s (stale LLID), triggered EMAC soft-reset re-registration",
                now_ms,
            );
            return;
        }
        ctx.next_epon_rereg_ms = now_ms.saturating_add(30000);
    }

    if !ctx.channel_available {
        return;
    }

    // Pure IEEE 802.3ah OLT under default "ctc" profile (3s fallback)
    if ctx.oam_remote_stable
        && !ctx.oam_discovery_complete
        && !ctx.oam_ctc_supported
        && ctx.oam_remote_stable_ms != 0
        && now_ms >= ctx.oam_remote_stable_ms.saturating_add(3000)
    {
        ctx.oam_discovery_complete = true;
        ctx.oam_disc_done_ms = now_ms;
        epon_maybe_mark_service_ready(ctx, tx, "ieee_fallback");
    }

    if !ctx.oam_discovery_complete {
        return;
    }

    // MAC-auth / no-0x05 OLT fallback (2s mac-only / 3s empty LOID / 5s LOID configured)
    if !ctx.service_ready
        && (ctx.auth_status == -1 || epon_auth_is_mac_only(ctx))
        && ctx.oam_disc_done_ms != 0
    {
        let wait_ms = if epon_auth_is_mac_only(ctx) {
            2000
        } else if !ctx.cfg.loid.is_empty() {
            5000
        } else {
            3000
        };
        if now_ms >= ctx.oam_disc_done_ms.saturating_add(wait_ms) {
            let reason = if epon_auth_is_mac_only(ctx) {
                "mac_auth_mode"
            } else if !ctx.cfg.loid.is_empty() {
                "mac_auth_fallback"
            } else {
                "mac_auth"
            };
            epon_maybe_mark_service_ready(ctx, tx, reason);
        }
    }

    // True 1-second IEEE 802.3ah safety keepalive when OLT is quiet
    if ctx.next_oam_keepalive_ms != 0 && now_ms >= ctx.next_oam_keepalive_ms {
        let peer_copy = ctx.oam_peer_local;
        let peer_opt = ctx.oam_peer_local_valid.then_some(peer_copy.as_slice());
        send_info_pdu(ctx, tx, 0x0050, peer_opt, 0, 0);
        ctx.next_oam_keepalive_ms = now_ms.saturating_add(1000);
    }
}
