// SPDX-License-Identifier: GPL-2.0-only
//! Thin `CtlIo` adapter over `zte_sqm_engine::oaf_db` (ZOAF v1/v2 binary DB,
//! `custom_oaf.cfg` parser, Chinese app catalog tmpfs cache, and SQM/dnsmasq
//! rule emitter).

use std::path::Path;

use zte_sys::libc_ffi::EIO;

pub use zte_sqm_engine::oaf_db::{
    cat_name as oaf_cat_name, normalize_custom_dict, sanitize_app_display_name, OafCatalog,
    OafError, OafLoadStats, ResolvedLabel, ZoafDb, ZTE_CUSTOM_OAF_DEFAULT_PATH,
    ZTE_OAF_DB_DEFAULT_PATH, ZTE_SQM_APPS_JSON_PATH, ZTE_SQM_APPS_MAP_PATH,
};

use crate::io_adapter::{secure_zero, CtlIo, E2BIG, EBADMSG};

/// Map `zte_sqm_engine::oaf_db::OafError` to POSIX errno matching `oaf_db.c`.
pub fn oaf_error_to_errno(err: OafError) -> i32 {
    match err {
        OafError::TooLarge | OafError::LimitExceeded => E2BIG,
        OafError::Io => EIO,
        OafError::TooShort
        | OafError::InvalidMagicOrHeader
        | OafError::BadCrc { .. }
        | OafError::InvalidRecord => EBADMSG,
    }
}

/// Load built-in hardware apps + tmpfs `/tmp/run/sqm-npu-apps.map` via `CtlIo` sysroot.
pub fn load_oaf_catalog_tmpfs(io: &dyn CtlIo) -> OafCatalog {
    OafCatalog::load_tmpfs(io.root_prefix().map(Path::new))
}

/// Build staged transactional SQM kernel OAF commands (`oaf begin` ... `oaf commit`) +
/// dnsmasq nftset config + refresh tmpfs Chinese app catalog by delegating directly to
/// `zte_sqm_engine::oaf_db::custom::build_staged_sqm_cmds_with_root`.
pub fn oaf_build_sqm_cmds(
    io: &dyn CtlIo,
    db_path: Option<&str>,
    enable_builtin: bool,
    custom_path: Option<&str>,
    enable_custom: bool,
    cmd_out: &mut String,
    dnsmasq_out: Option<&mut String>,
) -> Result<OafLoadStats, i32> {
    let mut built = zte_sqm_engine::oaf_db::custom::build_staged_sqm_cmds_with_root(
        io.root_prefix().map(Path::new),
        db_path,
        enable_builtin,
        custom_path,
        enable_custom,
        true,
    )
    .map_err(oaf_error_to_errno)?;

    cmd_out.push_str(&built.cmd_text);
    unsafe { secure_zero(built.cmd_text.as_bytes_mut()) };

    if let Some(d_out) = dnsmasq_out {
        d_out.push_str(&built.dnsmasq_text);
    }
    Ok(built.stats)
}
