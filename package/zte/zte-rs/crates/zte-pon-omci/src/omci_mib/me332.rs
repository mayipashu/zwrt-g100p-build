// SPDX-License-Identifier: GPL-2.0-only
//! ITU-T G.988 §9.13.11 ME 332 Enhanced Security Control (MSK/IK mutual auth).

use super::{
    ensure_attr_table_by_me_idx, get_table_cloned, mib_queue_avc, set_u8, tbl_insert_sorted,
};
use super::specs::attr_bit;
use zte_pon_core::crypto::{aes128_cmac, hmac_sha256, secure_zero};
use crate::ctx::{
    EnhPskSrc, EnhRowMode, EscCrypto, OmciMe, OmciTable, PondCtx, UciCfg, ZTE_MAX_TABLE_ROWS,
};
use crate::os_ffi::fill_urandom;

const MSK_NAME_PEER_ID: [u8; 16] = [
    0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93, 0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
];

pub fn derive_active_psk(cfg: &UciCfg) -> [u8; 16] {
    match cfg.enh_psk_src {
        EnhPskSrc::Zero => [0u8; 16],
        EnhPskSrc::Custom => cfg.enh_custom_psk,
        EnhPskSrc::SnSn => {
            let mut psk = [0u8; 16];
            psk[..8].copy_from_slice(&cfg.sn_bytes);
            psk[8..16].copy_from_slice(&cfg.sn_bytes);
            psk
        }
    }
}

pub fn compute_auth_result(
    psk: &[u8; 16],
    olt_tbl: &OmciTable,
    onu_tbl: &OmciTable,
    mode: EnhRowMode,
    crypto: EscCrypto,
    trailer8: &[u8; 8],
    olt_first: bool,
) -> Option<([u8; 32], usize)> {
    if olt_tbl.rows.is_empty()
        || onu_tbl.rows.is_empty()
        || olt_tbl.rows.len() > ZTE_MAX_TABLE_ROWS
        || onu_tbl.rows.len() > ZTE_MAX_TABLE_ROWS
    {
        return None;
    }

    let mut msg = Vec::with_capacity(1 + olt_tbl.rows.len() * 17 + onu_tbl.rows.len() * 16 + 8);
    msg.push(if crypto == EscCrypto::HmacSha256 {
        0x02
    } else {
        0x01
    });

    let push_olt = |buf: &mut Vec<u8>| -> bool {
        for r in &olt_tbl.rows {
            if r.data_len != 17 {
                return false;
            }
            if mode == EnhRowMode::Zte17 {
                buf.extend_from_slice(&r.data[..17]);
            } else {
                buf.extend_from_slice(&r.data[1..17]);
            }
        }
        true
    };
    let push_onu = |buf: &mut Vec<u8>| -> bool {
        for r in &onu_tbl.rows {
            if r.data_len != 16 {
                return false;
            }
            buf.extend_from_slice(&r.data[..16]);
        }
        true
    };

    let ok = if olt_first {
        push_olt(&mut msg) && push_onu(&mut msg)
    } else {
        push_onu(&mut msg) && push_olt(&mut msg)
    };
    if !ok {
        secure_zero(&mut msg);
        return None;
    }
    msg.extend_from_slice(trailer8);

    let mut out_mac = [0u8; 32];
    let out_len = if crypto == EscCrypto::HmacSha256 {
        out_mac = hmac_sha256(psk, &msg);
        32
    } else {
        let cm = aes128_cmac(psk, &msg);
        out_mac[..16].copy_from_slice(&cm);
        16
    };
    secure_zero(&mut msg);
    Some((out_mac, out_len))
}

pub fn compute_msk_and_name(
    psk: &[u8; 16],
    olt_tbl: &OmciTable,
    onu_tbl: &OmciTable,
    mode: EnhRowMode,
    crypto: EscCrypto,
) -> Option<([u8; 16], [u8; 16])> {
    if olt_tbl.rows.is_empty()
        || onu_tbl.rows.is_empty()
        || olt_tbl.rows.len() > ZTE_MAX_TABLE_ROWS
        || onu_tbl.rows.len() > ZTE_MAX_TABLE_ROWS
    {
        return None;
    }

    let mut msg = Vec::with_capacity(olt_tbl.rows.len() * 17 + onu_tbl.rows.len() * 16 + 16);
    for r in &olt_tbl.rows {
        if r.data_len != 17 {
            return None;
        }
        if mode == EnhRowMode::Zte17 {
            msg.extend_from_slice(&r.data[..17]);
        } else {
            msg.extend_from_slice(&r.data[1..17]);
        }
    }
    for r in &onu_tbl.rows {
        if r.data_len != 16 {
            return None;
        }
        msg.extend_from_slice(&r.data[..16]);
    }
    let out_msk = if crypto == EscCrypto::HmacSha256 {
        let mut d = hmac_sha256(psk, &msg);
        let mut m = [0u8; 16];
        m.copy_from_slice(&d[..16]);
        secure_zero(&mut d);
        m
    } else {
        aes128_cmac(psk, &msg)
    };
    secure_zero(&mut msg);
    msg.clear();

    for r in &onu_tbl.rows {
        msg.extend_from_slice(&r.data[..16]);
    }
    for r in &olt_tbl.rows {
        if mode == EnhRowMode::Zte17 {
            msg.extend_from_slice(&r.data[..17]);
        } else {
            msg.extend_from_slice(&r.data[1..17]);
        }
    }
    msg.extend_from_slice(&MSK_NAME_PEER_ID);
    let out_name = if crypto == EscCrypto::HmacSha256 {
        let mut d = hmac_sha256(psk, &msg);
        let mut n = [0u8; 16];
        n.copy_from_slice(&d[..16]);
        secure_zero(&mut d);
        n
    } else {
        aes128_cmac(psk, &msg)
    };
    secure_zero(&mut msg);
    Some((out_msk, out_name))
}

fn olt_crypto_caps(esc: &OmciMe) -> u8 {
    if !esc.attrs[1].present {
        return 0;
    }
    let cap = esc.attrs[1].val[15];
    if cap != 0 {
        return cap;
    }
    let b0 = esc.attrs[1].val[0];
    if (b0 & 0x07) != 0 {
        return b0 & 0x07;
    }
    let mut out = 0u8;
    if (b0 & 0xe0) != 0 {
        if (b0 & 0x80) != 0 {
            out |= 0x01;
        }
        if (b0 & 0x40) != 0 {
            out |= 0x02;
        }
        if (b0 & 0x20) != 0 {
            out |= 0x04;
        }
    }
    out
}

pub fn resolve_mode_and_crypto(ctx: &PondCtx, esc: &OmciMe) -> (EnhRowMode, EscCrypto) {
    let cap = olt_crypto_caps(esc);
    match ctx.cfg.enh_row_mode {
        EnhRowMode::ItuHmacSha256 => return (EnhRowMode::ItuHmacSha256, EscCrypto::HmacSha256),
        EnhRowMode::Itu16 => return (EnhRowMode::Itu16, EscCrypto::AesCmac128),
        EnhRowMode::Zte17 => return (EnhRowMode::Zte17, EscCrypto::AesCmac128),
        EnhRowMode::Auto => {}
    }

    if (cap & 0x02) != 0
        && ((cap & 0x01) == 0
            || ctx
                .olt_vendor_id
                .as_bytes()
                .get(..4)
                .is_some_and(|b| b.eq_ignore_ascii_case(b"HWTC")))
    {
        return (EnhRowMode::ItuHmacSha256, EscCrypto::HmacSha256);
    }
    if ctx
        .olt_vendor_id
        .as_bytes()
        .get(..4)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"ZTEG"))
    {
        return (EnhRowMode::Zte17, EscCrypto::AesCmac128);
    }
    (EnhRowMode::Itu16, EscCrypto::AesCmac128)
}

pub fn run_step1(ctx: &mut PondCtx, esc_idx: usize) -> bool {
    let Some(olt_tbl) = get_table_cloned(ctx, esc_idx, 2) else {
        set_u8(&mut ctx.mibs[esc_idx], 9, 5);
        ctx.esc_auth_state = 5;
        mib_queue_avc(ctx, 332, 0, attr_bit(9), &[5]);
        return false;
    };
    let Some(onu_tidx) = ensure_attr_table_by_me_idx(ctx, esc_idx, 5) else {
        set_u8(&mut ctx.mibs[esc_idx], 9, 5);
        ctx.esc_auth_state = 5;
        mib_queue_avc(ctx, 332, 0, attr_bit(9), &[5]);
        return false;
    };
    let Some(res_tidx) = ensure_attr_table_by_me_idx(ctx, esc_idx, 6) else {
        set_u8(&mut ctx.mibs[esc_idx], 9, 5);
        ctx.esc_auth_state = 5;
        mib_queue_avc(ctx, 332, 0, attr_bit(9), &[5]);
        return false;
    };
    if olt_tbl.rows.is_empty() {
        set_u8(&mut ctx.mibs[esc_idx], 9, 5);
        ctx.esc_auth_state = 5;
        mib_queue_avc(ctx, 332, 0, attr_bit(9), &[5]);
        return false;
    }
    if let Some(olt_res_tidx) = ensure_attr_table_by_me_idx(ctx, esc_idx, 7) {
        ctx.tables[olt_res_tidx].rows.clear();
    }

    let n = olt_tbl.rows.len();
    for (i, row) in olt_tbl.rows.iter().enumerate() {
        if row.data_len != 17 || row.data[0] != (i + 1) as u8 {
            set_u8(&mut ctx.mibs[esc_idx], 9, 5);
            ctx.esc_auth_state = 5;
            mib_queue_avc(ctx, 332, 0, attr_bit(9), &[5]);
            return false;
        }
    }

    ctx.tables[onu_tidx].rows.clear();
    for (i, row) in olt_tbl.rows.iter().enumerate() {
        let mut rnd = [0u8; 16];
        if fill_urandom(&mut rnd).is_err() {
            return false;
        }
        let mut onu_chal = [0u8; 16];
        for b in 0..16 {
            let sum = row.data[1 + b].wrapping_add(rnd[b]);
            onu_chal[b] = if sum == 0 { 1 } else { sum };
        }
        secure_zero(&mut rnd);
        let key1 = (i + 1) as u8;
        tbl_insert_sorted(&mut ctx.tables[onu_tidx], &[key1], &onu_chal);
        secure_zero(&mut onu_chal);
    }

    let onu_tbl_clone = ctx.tables[onu_tidx].clone();
    let mut psk = derive_active_psk(&ctx.cfg);
    let (mode, crypto) = resolve_mode_and_crypto(ctx, &ctx.mibs[esc_idx]);
    ctx.esc_active_mode = mode;
    ctx.esc_active_crypto = crypto;

    let zero8 = [0u8; 8];
    let auth_opt = compute_auth_result(&psk, &olt_tbl, &onu_tbl_clone, mode, crypto, &zero8, true);
    secure_zero(&mut psk);
    let Some((mut auth_res, res_len)) = auth_opt else {
        return false;
    };

    ctx.tables[res_tidx].rows.clear();
    tbl_insert_sorted(&mut ctx.tables[res_tidx], &[1], &auth_res[..16]);
    if res_len == 32 {
        tbl_insert_sorted(&mut ctx.tables[res_tidx], &[2], &auth_res[16..32]);
    }
    secure_zero(&mut auth_res);

    set_u8(&mut ctx.mibs[esc_idx], 4, crypto as u8);
    let state_val = if crypto == EscCrypto::HmacSha256 {
        2
    } else {
        0
    };
    set_u8(&mut ctx.mibs[esc_idx], 9, state_val);
    ctx.esc_auth_state = state_val;

    let onu_len_be = ((n * 16) as u32).to_be_bytes();
    mib_queue_avc(ctx, 332, 0, attr_bit(5), &onu_len_be);
    let res_len_be = (res_len as u32).to_be_bytes();
    mib_queue_avc(ctx, 332, 0, attr_bit(6), &res_len_be);

    let olt_disp = if ctx.olt_vendor_id.is_empty() {
        String::from("unknown")
    } else {
        ctx.olt_vendor_id.clone()
    };
    if crypto == EscCrypto::HmacSha256 {
        mib_queue_avc(ctx, 332, 0, attr_bit(9), &[state_val]);
        ctx.log_event(
            "me332",
            format!("Step1 challenge response ready(ITU-HMAC) ({n} row(s), olt={olt_disp})"),
        );
    } else {
        let mode_s = if mode == EnhRowMode::Itu16 {
            "itu16"
        } else {
            "zte17"
        };
        ctx.log_event(
            "me332",
            format!("Step 1 challenge response ready ({n} row(s), mode={mode_s}, olt={olt_disp})"),
        );
    }
    true
}

pub fn run_step2(ctx: &mut PondCtx, esc_idx: usize) -> bool {
    let olt_tbl = get_table_cloned(ctx, esc_idx, 2);
    let onu_tbl = get_table_cloned(ctx, esc_idx, 5);
    let olt_res = get_table_cloned(ctx, esc_idx, 7);

    let (Some(olt_tbl), Some(onu_tbl), Some(olt_res)) = (olt_tbl, onu_tbl, olt_res) else {
        set_u8(&mut ctx.mibs[esc_idx], 9, 4);
        ctx.esc_auth_state = 4;
        mib_queue_avc(ctx, 332, 0, attr_bit(9), &[4]);
        return true;
    };
    if olt_res.rows.is_empty() {
        set_u8(&mut ctx.mibs[esc_idx], 9, 4);
        ctx.esc_auth_state = 4;
        mib_queue_avc(ctx, 332, 0, attr_bit(9), &[4]);
        return true;
    }
    for (r, row) in olt_res.rows.iter().enumerate() {
        if row.data_len != 17 || row.data[0] != (r + 1) as u8 {
            set_u8(&mut ctx.mibs[esc_idx], 9, 4);
            ctx.esc_auth_state = 4;
            mib_queue_avc(ctx, 332, 0, attr_bit(9), &[4]);
            return true;
        }
    }

    let mut rx_mac = [0u8; 32];
    let mut cands: Vec<(EnhRowMode, EscCrypto, usize)> = Vec::with_capacity(4);
    let rx_len = if olt_res.rows.len() >= 2 {
        rx_mac[..16].copy_from_slice(&olt_res.rows[0].data[1..17]);
        rx_mac[16..32].copy_from_slice(&olt_res.rows[1].data[1..17]);
        cands.push((EnhRowMode::ItuHmacSha256, EscCrypto::HmacSha256, 32));
        cands.push((EnhRowMode::Zte17, EscCrypto::HmacSha256, 32));
        32
    } else {
        rx_mac[..16].copy_from_slice(&olt_res.rows[0].data[1..17]);
        let pri = if ctx.esc_active_mode == EnhRowMode::Zte17 {
            EnhRowMode::Zte17
        } else {
            EnhRowMode::Itu16
        };
        let alt = if pri == EnhRowMode::Zte17 {
            EnhRowMode::Itu16
        } else {
            EnhRowMode::Zte17
        };
        if ctx.esc_active_crypto == EscCrypto::HmacSha256 {
            cands.push((EnhRowMode::ItuHmacSha256, EscCrypto::HmacSha256, 16));
            cands.push((pri, EscCrypto::AesCmac128, 16));
            cands.push((alt, EscCrypto::AesCmac128, 16));
        } else {
            cands.push((pri, EscCrypto::AesCmac128, 16));
            cands.push((alt, EscCrypto::AesCmac128, 16));
            cands.push((EnhRowMode::ItuHmacSha256, EscCrypto::HmacSha256, 16));
        }
        16
    };

    let mut psk_cfg = derive_active_psk(&ctx.cfg);
    let psk_zero = [0u8; 16];
    let psks = [&psk_cfg, &psk_zero];

    let mut matched: Option<(EnhRowMode, EscCrypto, [u8; 16])> = None;
    'outer: for psk in psks {
        for &(mode, crypto, cmp_len) in &cands {
            if let Some((mut exp_mac, _)) = compute_auth_result(
                psk,
                &olt_tbl,
                &onu_tbl,
                mode,
                crypto,
                &ctx.cfg.sn_bytes,
                false,
            ) {
                let eq = rx_mac[..cmp_len] == exp_mac[..cmp_len];
                secure_zero(&mut exp_mac);
                if eq {
                    matched = Some((mode, crypto, *psk));
                    break 'outer;
                }
            }
        }
    }

    secure_zero(&mut psk_cfg);
    secure_zero(&mut rx_mac[..rx_len]);

    let Some((matched_mode, matched_crypto, mut matched_psk)) = matched else {
        set_u8(&mut ctx.mibs[esc_idx], 9, 4);
        ctx.esc_auth_state = 4;
        mib_queue_avc(ctx, 332, 0, attr_bit(9), &[4]);
        ctx.log_event("me332", "Step 2 OLT mutual auth mismatch (state=4)");
        return true;
    };

    let derived = compute_msk_and_name(
        &matched_psk,
        &olt_tbl,
        &onu_tbl,
        matched_mode,
        matched_crypto,
    );
    secure_zero(&mut matched_psk);
    let Some((mut msk, mut msk_name)) = derived else {
        return false;
    };

    ctx.mibs[esc_idx].attrs[10].val[..16].copy_from_slice(&msk_name);
    ctx.esc_msk_name = msk_name;
    ctx.esc_pending_msk = msk;
    ctx.esc_pending_msk_push = true;
    ctx.esc_msk_active = true;
    ctx.esc_active_mode = matched_mode;
    ctx.esc_active_crypto = matched_crypto;
    set_u8(&mut ctx.mibs[esc_idx], 4, matched_crypto as u8);

    set_u8(&mut ctx.mibs[esc_idx], 9, 3);
    ctx.esc_auth_state = 3;

    mib_queue_avc(ctx, 332, 0, attr_bit(10), &msk_name);
    mib_queue_avc(ctx, 332, 0, attr_bit(9), &[3]);
    let tag = if matched_crypto == EscCrypto::HmacSha256 {
        "ITU-HMAC-SHA256"
    } else if matched_mode == EnhRowMode::Zte17 {
        "ZTE-17B"
    } else {
        "ITU-16B"
    };
    ctx.log_event("me332", format!("Step2 mutual auth OK, MSK derived ({tag})"));

    secure_zero(&mut msk);
    secure_zero(&mut msk_name);
    true
}
