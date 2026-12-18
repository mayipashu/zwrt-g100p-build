// SPDX-License-Identifier: GPL-2.0-only
//! Thin `CtlIo` adapter over `zte_sqm_engine::sqm_hist` (`.zbh` v1/v2/v3 sparse
//! binary daily UBIFS history, tmpfs delta base, RTC-less NTP guard, cross-midnight
//! rollover protection, and shared re-entrant `.zbh.lock` flock).

use std::collections::BTreeMap;
use std::path::Path;

use zte_sys::libc_ffi::EIO;
use zte_sys::uapi_npu::zte_npu_sqm_mac_rec;
use zte_sys::uci::{UciPackage, UciSection};

pub use zte_sqm_engine::sqm_hist::{
    acquire_hist_lock, decode_zbh, encode_zbh_v3, format_ymd, hist_compute_live_delta, parse_ymd,
    prev_ymd, write_history_meta_json, write_mac_apps_cat_json, HistClock, HistLockGuard,
    HistStore, SqmHistDaySum as HistDaySum, SqmHistMac as HistMac, SqmHistMeta as HistMeta,
    SqmHistTable as HistTable, ZbhError, SQM_HIST_BASE_PATH, SQM_HIST_DIR_PATH,
    SQM_HIST_FLAG_PATH, SQM_HIST_LOCK_PATH, SQM_HIST_MAX_DAYS, SQM_HIST_MAX_MACS,
    SQM_HIST_MIN_DIRTY_BYTES, SQM_HIST_NTP_MARKER,
};

use crate::io_adapter::CtlIo;
use crate::uci::UciDoc;

/// Bridge `&dyn CtlIo` into `zte_sqm_engine::sqm_hist::HistClock`.
/// `CtlIo::clock_synced()` already encapsulates `adjtimex(STA_UNSYNC)` + plausible epoch +
/// `/var/run/sqm-npu-time-synced` (on `LinuxCtlIo`) or deterministic mock sync state.
struct CtlHistClock<'a>(&'a dyn CtlIo);

impl HistClock for CtlHistClock<'_> {
    fn now_epoch(&self) -> i64 {
        self.0.now_epoch()
    }

    fn kernel_adjtimex_synced(&self) -> bool {
        self.0.clock_synced()
    }

    fn ntp_marker_exists(&self, _root_override: Option<&Path>) -> bool {
        false
    }
}

fn hist_store(io: &dyn CtlIo) -> HistStore {
    match io.root_prefix() {
        Some(root) => HistStore::with_root(root),
        None => HistStore::system(),
    }
}

/// Convert only the `wan` section's history options from `UciDoc` into a lightweight `UciPackage`
/// so `zte_sqm_engine::sqm_hist` reuses the already-parsed UCI config without extra disk I/O.
fn uci_doc_to_hist_pkg(doc: &UciDoc) -> UciPackage {
    let mut pkg = UciPackage::default();
    if let Some(wan) = doc.find_named(Some("wan"), Some("wan")) {
        let mut options = BTreeMap::new();
        for key in ["history_enabled", "history_flush_min", "history_retain_days"] {
            if let Some(val) = wan.get_opt(key) {
                options.insert(key.to_string(), val.to_string());
            }
        }
        pkg.sections.push(UciSection {
            stype: "wan".to_string(),
            name: Some("wan".to_string()),
            options,
            lists: BTreeMap::new(),
        });
    }
    pkg
}

pub fn hist_today_ymd(io: &dyn CtlIo) -> (u32, i64) {
    let clock = CtlHistClock(io);
    zte_sqm_engine::sqm_hist::today_ymd_with(&clock, io.root_prefix().map(Path::new))
}

pub fn hist_load_uci_cfg(io: &dyn CtlIo, opt_doc: Option<&UciDoc>) -> (bool, u32, u32) {
    let pkg = opt_doc.map(uci_doc_to_hist_pkg);
    let cfg = zte_sqm_engine::sqm_hist::load_uci_cfg(io.root_prefix().map(Path::new), pkg.as_ref());
    (cfg.enabled, cfg.flush_min, cfg.retain_days)
}

pub fn hist_lock_acquire(io: &dyn CtlIo) -> Result<HistLockGuard, i32> {
    acquire_hist_lock(io.root_prefix().map(Path::new))
        .map_err(|e| e.raw_os_error().unwrap_or(EIO))
}

pub fn hist_flush_live(
    io: &dyn CtlIo,
    live: &[zte_npu_sqm_mac_rec],
    opt_doc: Option<&UciDoc>,
    lookup_fn: Option<&dyn Fn(&[u8; 6]) -> String>,
    force: bool,
) -> Result<bool, i32> {
    let store = hist_store(io);
    let clock = CtlHistClock(io);
    let pkg = opt_doc.map(uci_doc_to_hist_pkg);
    store
        .flush_live(
            &clock,
            live,
            pkg.as_ref(),
            |mac| lookup_fn.map(|f| f(mac)).filter(|s| !s.is_empty()),
            force,
        )
        .map_err(|e| e.raw_os_error().unwrap_or(EIO))
}

pub fn hist_query_range(
    io: &dyn CtlIo,
    live: &[zte_npu_sqm_mac_rec],
    opt_doc: Option<&UciDoc>,
    start_ymd: u32,
    end_ymd: u32,
) -> (HistTable, HistMeta) {
    let store = hist_store(io);
    let clock = CtlHistClock(io);
    let pkg = opt_doc.map(uci_doc_to_hist_pkg);
    store
        .query_range(&clock, live, pkg.as_ref(), start_ymd, end_ymd)
        .unwrap_or_default()
}

pub fn hist_clear_range(
    io: &dyn CtlIo,
    start_ymd: u32,
    end_ymd: u32,
) -> Result<(u32, u64, bool), i32> {
    let store = hist_store(io);
    let clock = CtlHistClock(io);
    let res = store
        .clear_range(&clock, start_ymd, end_ymd)
        .map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
    Ok((res.deleted_files, res.freed_bytes, res.includes_today))
}

pub fn hist_clear_today_mac(io: &dyn CtlIo, mac: &[u8; 6]) -> Result<(), i32> {
    let store = hist_store(io);
    let clock = CtlHistClock(io);
    store
        .clear_today_mac(&clock, mac)
        .map_err(|e| e.raw_os_error().unwrap_or(EIO))
}
