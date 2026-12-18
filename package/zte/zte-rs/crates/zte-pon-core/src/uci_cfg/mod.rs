// SPDX-License-Identifier: GPL-2.0-only
//! UCI PON configuration loader and `TAGH0201` factory parameter partition parser.
//!
//! Architecture:
//! - [`paramtag`] — pure bounds-checked `TAGH0201` binary TLV parser
//! - [`parser`] — pure UCI config text parser, factory cache formatter, `/proc/mtd` parser
//! - [`io`] — Linux MTD/JFFS2, factory cache, BOSA I2C DDM, and calib-lock I/O adapters

pub mod io;
pub mod paramtag;
pub mod parser;

pub use crate::crypto::{
    aes128_cmac, aes128_encrypt, bytes_to_hex, bytes_to_hex_buf, hex_to_bytes, hmac_sha256,
    secure_zero, sha256,
};
pub use crate::types::{
    auth_meaning_str, enh_mode_to_str, ik_mode_from_str, ik_mode_to_str, mode_from_str,
    mode_is_epon, mode_to_str, omci_action_name, omci_me_name, onu_state_str, parse_mac_str,
    parse_sn_8b, tx_mode_from_str, tx_mode_to_str, EnhPskSrc, EnhRowMode, EscCrypto, FactoryInfo,
    UciCfg,
};
pub use io::{
    find_mtd_dev, find_pon_i2c_bus, is_calib_lock_active, load_factory_info, load_uci_cfg,
    parse_paramtag_file, read_bosa_ddm_raw,
};
pub use paramtag::{is_valid_gpon_sn12, is_valid_vendor_vssn, parse_paramtag_buf};
pub use parser::{
    apply_common_pon_opt, apply_uci_option, derive_hw_ver_from_model, derive_model_short_id,
    finalize_uci_cfg, format_factory_cache, is_enh_mode_token, parse_enh_mode_opt,
    parse_enh_psk_opt, parse_factory_cache_str, parse_mtd_proc_text, parse_uci_text,
};
