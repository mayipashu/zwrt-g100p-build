// SPDX-License-Identifier: GPL-2.0-only
//! Linux filesystem, flock, UCI config, and RTC-less NTP trust guard adapter for sqm_hist.

use super::codec::{
    decode_zbh, encode_zbh_v3, epoch_plausible, format_ymd, hist_build_base_from_live,
    hist_compute_live_delta, hist_merge_mac_entry, is_valid_ymd, parse_ymd, ymd_to_days,
    SqmHistDaySum, SqmHistMeta, SqmHistTable, ZbhError, SQM_HIST_MAX_DAYS, SQM_HIST_MAX_MACS,
    SQM_HIST_MIN_DIRTY_BYTES,
};
use crate::common::{
    atomic_write_file, epoch_to_local, fsync_parent_dir, kernel_ntp_synced, parse_uci_bool,
    parse_uci_u32, resolve_sys_path,
};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zte_sys::libc_ffi;
use zte_sys::uapi_npu::zte_npu_sqm_mac_rec;
use zte_sys::uci::UciPackage;

pub const SQM_HIST_DIR_PATH: &str = "/etc/sqm-npu/history";
pub const SQM_HIST_LOCK_PATH: &str = "/etc/sqm-npu/history/.zbh.lock";
pub const SQM_HIST_BASE_PATH: &str = "/var/run/sqm-npu-hist.base";
pub const SQM_HIST_FLAG_PATH: &str = "/var/run/sqm-npu-hist.flag";
/// NTP hotplug trust marker (tmpfs, recreated after each boot+NTP sync).
pub const SQM_HIST_NTP_MARKER: &str = "/var/run/sqm-npu-time-synced";
pub const SQM_UCI_PATH: &str = "/etc/config/sqm-npu";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqmHistConfig {
    pub enabled: bool,
    pub flush_min: u32,
    pub retain_days: u32,
}

impl Default for SqmHistConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            flush_min: 360,
            retain_days: 30,
        }
    }
}

/// Abstract clock + NTP sync source so RTC-less clock guards are deterministically testable.
pub trait HistClock {
    fn now_epoch(&self) -> i64;
    fn kernel_adjtimex_synced(&self) -> bool;
    fn ntp_marker_exists(&self, root_override: Option<&Path>) -> bool;
}

/// Real Linux system clock + `adjtimex(STA_UNSYNC)` + `/var/run/sqm-npu-time-synced` guard.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemHistClock;

impl HistClock for SystemHistClock {
    fn now_epoch(&self) -> i64 {
        if let Ok(ov) = std::env::var("ZTE_HIST_NOW_EPOCH") {
            if let Ok(v) = ov.trim().parse::<i64>() {
                if v > 0 {
                    return v;
                }
            }
        }
        libc_ffi::realtime_sec() as i64
    }

    fn kernel_adjtimex_synced(&self) -> bool {
        if let Ok(mock) = std::env::var("ZTE_HIST_MOCK_NTP") {
            if !mock.is_empty() {
                return mock != "0";
            }
        }
        kernel_ntp_synced()
    }

    fn ntp_marker_exists(&self, root_override: Option<&Path>) -> bool {
        resolve_sys_path(root_override, SQM_HIST_NTP_MARKER).exists()
    }
}

/// RTC-less clock sync verification matching C `sqm_hist_clock_synced()`:
/// 1. If `adjtimex()` reports `STA_UNSYNC == 0`, clock is synced.
/// 2. Otherwise (RTC-less OpenWrt boards using `sysfixtime` + `sysntpd`), require BOTH
///    a plausible wall clock (`2024-01-01 .. 2100-01-01`) AND `/var/run/sqm-npu-time-synced`.
pub fn clock_synced_with(clock: &dyn HistClock, root_override: Option<&Path>) -> bool {
    if clock.kernel_adjtimex_synced() {
        return true;
    }
    let now = clock.now_epoch();
    if !epoch_plausible(now) {
        return false;
    }
    clock.ntp_marker_exists(root_override)
}

pub fn clock_synced() -> bool {
    clock_synced_with(&SystemHistClock, None)
}

/// Return current synced local `YYYYMMDD` (or `0` when clock is unsynced / out of window).
pub fn today_ymd_with(clock: &dyn HistClock, root_override: Option<&Path>) -> (u32, i64) {
    let now = clock.now_epoch();
    if !clock_synced_with(clock, root_override) {
        return (0, now);
    }
    let Some(lt) = epoch_to_local(now) else {
        return (0, now);
    };
    if !(2024..=2099).contains(&lt.year) {
        return (0, now);
    }
    let ymd = (lt.year as u32) * 10_000 + lt.month * 100 + lt.day;
    if !is_valid_ymd(ymd) || !(2024_01_01..=2099_12_31).contains(&ymd) {
        return (0, now);
    }
    (ymd, now)
}

pub fn today_ymd() -> (u32, i64) {
    today_ymd_with(&SystemHistClock, None)
}

/// Parse `history_enabled`, `history_flush_min`, `history_retain_days` from UCI `sqm-npu`.
pub fn load_uci_cfg(root_override: Option<&Path>, opt_pkg: Option<&UciPackage>) -> SqmHistConfig {
    let loaded;
    let pkg = match opt_pkg {
        Some(p) => Some(p),
        None => {
            let path = resolve_sys_path(root_override, SQM_UCI_PATH);
            loaded = fs::read_to_string(&path).ok().map(|s| UciPackage::parse(&s));
            loaded.as_ref()
        }
    };
    let wan = pkg.and_then(|p| {
        p.sections
            .iter()
            .find(|s| s.stype == "wan" && s.name.as_deref() == Some("wan"))
    });
    let enabled = wan
        .map(|s| parse_uci_bool(s.get("history_enabled"), true))
        .unwrap_or(true);
    let mut flush_min = wan
        .map(|s| parse_uci_u32(s.get("history_flush_min"), 360))
        .unwrap_or(360);
    let mut retain_days = wan
        .map(|s| parse_uci_u32(s.get("history_retain_days"), 30))
        .unwrap_or(30);
    if flush_min > 1440 {
        flush_min = 1440;
    }
    retain_days = retain_days.clamp(1, 365);
    SqmHistConfig {
        enabled,
        flush_min,
        retain_days,
    }
}

/* --- Re-entrant Process Flock (.zbh.lock) --- */

struct LockState {
    fd: i32,
    pid: i32,
    depth: u32,
}

static HIST_LOCK_STATE: Mutex<LockState> = Mutex::new(LockState {
    fd: -1,
    pid: -1,
    depth: 0,
});

pub struct HistLockGuard {
    active: bool,
}

impl Drop for HistLockGuard {
    fn drop(&mut self) {
        if self.active {
            release_hist_lock();
        }
    }
}

pub fn acquire_hist_lock(root_override: Option<&Path>) -> io::Result<HistLockGuard> {
    let me = unsafe { libc_ffi::getpid() };
    let mut st = HIST_LOCK_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if st.fd >= 0 && st.pid != me {
        unsafe {
            let _ = libc_ffi::close(st.fd);
        }
        st.fd = -1;
        st.depth = 0;
    }
    if st.fd >= 0 && st.depth > 0 {
        st.depth += 1;
        return Ok(HistLockGuard { active: true });
    }

    let dir = resolve_sys_path(root_override, SQM_HIST_DIR_PATH);
    let _ = fs::create_dir_all(&dir);
    let lock_path = resolve_sys_path(root_override, SQM_HIST_LOCK_PATH);
    let lock_str = lock_path
        .to_str()
        .ok_or_else(|| io::Error::from_raw_os_error(libc_ffi::EINVAL))?;
    let fd = libc_ffi::open_path(
        lock_str,
        libc_ffi::O_CREAT | libc_ffi::O_RDWR | libc_ffi::O_CLOEXEC,
        0o600,
    )?;

    loop {
        let rc = unsafe { libc_ffi::flock(fd, libc_ffi::LOCK_EX) };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc_ffi::EINTR) {
            continue;
        }
        unsafe {
            let _ = libc_ffi::close(fd);
        }
        return Err(err);
    }

    st.fd = fd;
    st.pid = me;
    st.depth = 1;
    Ok(HistLockGuard { active: true })
}

fn release_hist_lock() {
    let me = unsafe { libc_ffi::getpid() };
    let mut st = HIST_LOCK_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if st.fd < 0 || st.pid != me {
        return;
    }
    if st.depth > 1 {
        st.depth -= 1;
        return;
    }
    st.depth = 0;
    unsafe {
        let _ = libc_ffi::flock(st.fd, libc_ffi::LOCK_UN);
        let _ = libc_ffi::close(st.fd);
    }
    st.fd = -1;
    st.pid = -1;
}

/* --- Zero-NAND UBIFS History Store --- */

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClearRangeResult {
    pub deleted_files: u32,
    pub freed_bytes: u64,
    pub includes_today: bool,
}

enum LoadResult {
    Ok(SqmHistTable),
    NotFound,
    Corrupt,
    IoErr(io::Error),
}

/// Filesystem-backed history store with optional sysroot isolation for deterministic tests.
#[derive(Clone, Debug, Default)]
pub struct HistStore {
    root_override: Option<PathBuf>,
}

impl HistStore {
    pub fn system() -> Self {
        Self {
            root_override: None,
        }
    }

    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self {
            root_override: Some(root.into()),
        }
    }

    fn root(&self) -> Option<&Path> {
        self.root_override.as_deref()
    }

    fn day_path(&self, ymd: u32) -> PathBuf {
        let abs = format!("{}/{}.zbh", SQM_HIST_DIR_PATH, format_ymd(ymd));
        resolve_sys_path(self.root(), &abs)
    }

    fn base_path(&self) -> PathBuf {
        resolve_sys_path(self.root(), SQM_HIST_BASE_PATH)
    }

    fn hist_dir(&self) -> PathBuf {
        resolve_sys_path(self.root(), SQM_HIST_DIR_PATH)
    }

    fn load_zbh_file(path: &Path) -> LoadResult {
        match fs::read(path) {
            Ok(bytes) => match decode_zbh(&bytes) {
                Ok(tbl) => LoadResult::Ok(tbl),
                Err(ZbhError::TooShort | ZbhError::TooLarge | ZbhError::BadMagic | ZbhError::UnsupportedVersion(_) | ZbhError::BadCrc { .. } | ZbhError::InvalidData) => {
                    LoadResult::Corrupt
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => LoadResult::NotFound,
            Err(e) => LoadResult::IoErr(e),
        }
    }

    fn save_zbh_file(path: &Path, tbl: &SqmHistTable) -> io::Result<()> {
        let bytes = encode_zbh_v3(tbl);
        atomic_write_file(path, &bytes, true)
    }

    fn cleanup_stale_tmps(&self, abs_dir: &str, needle: &str) {
        let dir = resolve_sys_path(self.root(), abs_dir);
        let Ok(rd) = fs::read_dir(&dir) else { return };
        for ent in rd.flatten() {
            let name = ent.file_name();
            let Some(ns) = name.to_str() else { continue };
            if !ns.starts_with('.') && ns.contains(needle) {
                let _ = fs::remove_file(ent.path());
            }
        }
    }

    fn prune_expired(&self, clock: &dyn HistClock, today_ymd: u32, retain_days: u32) {
        // Strict real-NTP guard: NEVER delete historical .zbh files when clock is unsynced!
        if !clock_synced_with(clock, self.root())
            || !is_valid_ymd(today_ymd)
            || !(2024_01_01..=2099_12_31).contains(&today_ymd)
            || retain_days == 0
        {
            return;
        }
        let hist_dir = self.hist_dir();
        let Ok(rd) = fs::read_dir(&hist_dir) else { return };
        let today_d = ymd_to_days(today_ymd);
        let mut rem = Vec::new();
        let mut unlinked_any = false;

        for ent in rd.flatten() {
            let name = ent.file_name();
            let Some(ns) = name.to_str() else { continue };
            if ns.len() != 14 || !ns.ends_with(".zbh") {
                continue;
            }
            let Some(ymd) = parse_ymd(&ns[..10]) else { continue };
            let age = today_d - ymd_to_days(ymd);
            if age >= retain_days as i64 {
                if fs::remove_file(self.day_path(ymd)).is_ok() {
                    unlinked_any = true;
                }
                continue;
            }
            rem.push(ymd);
        }

        if rem.len() > SQM_HIST_MAX_DAYS {
            rem.sort_unstable();
            let drop_n = rem.len() - SQM_HIST_MAX_DAYS;
            for &ymd in &rem[..drop_n] {
                if fs::remove_file(self.day_path(ymd)).is_ok() {
                    unlinked_any = true;
                }
            }
        }
        if unlinked_any {
            fsync_parent_dir(&hist_dir.join(".sync"));
        }
    }

    /// Flush live kernel MAC telemetry delta to UBIFS `.zbh` and tmpfs `.base`.
    /// Returns `Ok(true)` if flash was written, `Ok(false)` if skipped (zero-NAND guard / unsynced / disabled).
    pub fn flush_live<F>(
        &self,
        clock: &dyn HistClock,
        live: &[zte_npu_sqm_mac_rec],
        opt_pkg: Option<&UciPackage>,
        mut lookup_host: F,
        force: bool,
    ) -> io::Result<bool>
    where
        F: FnMut(&[u8; 6]) -> Option<String>,
    {
        let cfg = load_uci_cfg(self.root(), opt_pkg);
        if !cfg.enabled {
            return Ok(false);
        }

        let (today_ymd, now_epoch) = today_ymd_with(clock, self.root());
        if !clock_synced_with(clock, self.root()) || !(2024_01_01..=2099_12_31).contains(&today_ymd)
        {
            return Ok(false);
        }

        let _lock = acquire_hist_lock(self.root())?;

        self.cleanup_stale_tmps(SQM_HIST_DIR_PATH, ".zbh.tmp.");
        self.cleanup_stale_tmps("/var/run", "sqm-npu-hist.base.tmp.");

        let base_path = self.base_path();
        let base_opt = match Self::load_zbh_file(&base_path) {
            LoadResult::Ok(tbl) => Some(tbl),
            LoadResult::NotFound | LoadResult::Corrupt => None,
            LoadResult::IoErr(e) => return Err(e),
        };

        // Cross-midnight 00:00:00..59 skew alignment (<=120s old base -> yesterday tail)
        let mut target_ymd = today_ymd;
        let mut rollover_tail = false;
        if let Some(ref b) = base_opt {
            if is_valid_ymd(b.date_ymd)
                && b.date_ymd < today_ymd
                && (ymd_to_days(today_ymd) - ymd_to_days(b.date_ymd)) == 1
            {
                if let Some(lt) = epoch_to_local(now_epoch) {
                    if lt.hour == 0 && lt.min == 0 {
                        let now_u = now_epoch.max(0) as u64;
                        if b.updated_ts == 0
                            || (now_u >= b.updated_ts && now_u - b.updated_ts <= 120)
                        {
                            target_ymd = b.date_ymd;
                            rollover_tail = true;
                        }
                    }
                }
            }
        }

        let (delta, delta_bytes) =
            hist_compute_live_delta(live, base_opt.as_ref(), target_ymd, &mut lookup_host);

        let now_ts = now_epoch.max(0) as u64;
        let should_write =
            delta_bytes > 0 && (force || rollover_tail || delta_bytes >= SQM_HIST_MIN_DIRTY_BYTES);
        let mut wrote = false;

        if should_write {
            let _ = fs::create_dir_all(self.hist_dir());
            let day_path = self.day_path(target_ymd);
            let (mut day_tbl, prev_day) = match Self::load_zbh_file(&day_path) {
                LoadResult::Ok(tbl) => {
                    let backup = tbl.clone();
                    (tbl, Some(backup))
                }
                LoadResult::NotFound | LoadResult::Corrupt => (SqmHistTable::default(), None),
                LoadResult::IoErr(e) => return Err(e),
            };

            day_tbl.date_ymd = target_ymd;
            day_tbl.updated_ts = now_ts;
            for entry in &delta.entries {
                hist_merge_mac_entry(&mut day_tbl, entry);
            }
            day_tbl.sort_desc();

            Self::save_zbh_file(&day_path, &day_tbl)?;

            let new_base = hist_build_base_from_live(live, today_ymd, now_ts, &mut lookup_host);
            match Self::save_zbh_file(&base_path, &new_base) {
                Ok(()) => wrote = true,
                Err(e) => {
                    // Roll back day_path so base and day never desync or double-count
                    if let Some(prev) = prev_day {
                        let _ = Self::save_zbh_file(&day_path, &prev);
                    } else {
                        let _ = fs::remove_file(&day_path);
                    }
                    return Err(e);
                }
            }
        } else if let Some(ref b) = base_opt {
            if b.date_ymd != today_ymd {
                // Re-anchor tmpfs base across idle midnight rollover (zero NAND writes!)
                let new_base = hist_build_base_from_live(live, today_ymd, now_ts, &mut lookup_host);
                let _ = Self::save_zbh_file(&base_path, &new_base);
            }
        }

        self.prune_expired(clock, today_ymd, cfg.retain_days);
        Ok(wrote)
    }

    /// Read exactly two files, never enumerate historical days. The caller
    /// holds the history writer's lock across the live snapshot and both reads.
    pub fn query_today(&self, live: &[zte_npu_sqm_mac_rec], today: u32) -> io::Result<SqmHistTable> {
        let load = |path: &Path| match Self::load_zbh_file(path) {
            LoadResult::Ok(table) => Ok(Some(table)),
            LoadResult::NotFound => Ok(None),
            LoadResult::Corrupt => Err(io::Error::from(io::ErrorKind::InvalidData)),
            LoadResult::IoErr(err) => Err(err),
        };
        let mut result = load(&self.day_path(today))?.unwrap_or_default();
        let base = load(&self.base_path())?;
        let (delta, _) = hist_compute_live_delta(live, base.as_ref(), today, |_| None);
        for row in delta.entries.iter().take(SQM_HIST_MAX_MACS) {
            hist_merge_mac_entry(&mut result, row);
        }
        Ok(result)
    }

    /// Query historical `.zbh` range merged with live kernel delta (bounded single-day streaming).
    pub fn query_range(
        &self,
        clock: &dyn HistClock,
        live: &[zte_npu_sqm_mac_rec],
        opt_pkg: Option<&UciPackage>,
        mut start_ymd: u32,
        mut end_ymd: u32,
    ) -> io::Result<(SqmHistTable, SqmHistMeta)> {
        let cfg = load_uci_cfg(self.root(), opt_pkg);
        let (today_ymd, _) = today_ymd_with(clock, self.root());

        let default_today_query = start_ymd == 0 && end_ymd == 0;
        if default_today_query {
            start_ymd = today_ymd;
            end_ymd = today_ymd;
        } else if start_ymd > 0 && end_ymd == 0 {
            end_ymd = start_ymd;
        } else if start_ymd == 0 && end_ymd > 0 {
            start_ymd = end_ymd;
        }
        if start_ymd > end_ymd {
            std::mem::swap(&mut start_ymd, &mut end_ymd);
        }

        let mut meta = SqmHistMeta {
            enabled: cfg.enabled,
            flush_min: cfg.flush_min,
            retain_days: cfg.retain_days,
            today_ymd,
            range_start_ymd: start_ymd,
            range_end_ymd: end_ymd,
            ..SqmHistMeta::default()
        };
        let mut out_tbl = SqmHistTable::default();

        let mut all_dates = Vec::new();
        if let Ok(rd) = fs::read_dir(self.hist_dir()) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                let Some(ns) = name.to_str() else { continue };
                if ns.len() != 14 || !ns.ends_with(".zbh") {
                    continue;
                }
                let Some(ymd) = parse_ymd(&ns[..10]) else { continue };
                let fp = self.day_path(ymd);
                if let Ok(md) = fs::metadata(&fp) {
                    if md.is_file() {
                        meta.storage_bytes = meta.storage_bytes.saturating_add(md.len());
                        let mtime = md.mtime().max(0) as u64;
                        if mtime > meta.last_flush_ts {
                            meta.last_flush_ts = mtime;
                        }
                        all_dates.push(ymd);
                    }
                }
            }
        }
        all_dates.sort_unstable();
        let keep_off = all_dates.len().saturating_sub(SQM_HIST_MAX_DAYS);
        meta.dates = all_dates[keep_off..].to_vec();
        meta.days_count = meta.dates.len() as u32;

        // Stream matching day files one at a time
        for &ymd in &meta.dates {
            if ymd < start_ymd || ymd > end_ymd {
                continue;
            }
            let fp = self.day_path(ymd);
            if let LoadResult::Ok(day_tbl) = Self::load_zbh_file(&fp) {
                if day_tbl.updated_ts > meta.last_flush_ts {
                    meta.last_flush_ts = day_tbl.updated_ts;
                }
                let mut drx = 0u64;
                let mut dtx = 0u64;
                for m in day_tbl.entries.iter().take(SQM_HIST_MAX_MACS) {
                    drx = drx.saturating_add(m.rx_bytes);
                    dtx = dtx.saturating_add(m.tx_bytes);
                    hist_merge_mac_entry(&mut out_tbl, m);
                }
                if meta.daily.len() < SQM_HIST_MAX_DAYS {
                    meta.daily.push(SqmHistDaySum {
                        date_ymd: ymd,
                        rx_bytes: drx,
                        tx_bytes: dtx,
                    });
                }
            }
        }

        let incl_today = if default_today_query {
            true
        } else {
            (2024_01_01..=2099_12_31).contains(&today_ymd)
                && start_ymd <= today_ymd
                && today_ymd <= end_ymd
        };

        if incl_today && !live.is_empty() {
            let base_opt = match Self::load_zbh_file(&self.base_path()) {
                LoadResult::Ok(tbl) => Some(tbl),
                _ => None,
            };
            let (delta, _) = hist_compute_live_delta(live, base_opt.as_ref(), today_ymd, |_| None);

            let mut lrx = 0u64;
            let mut ltx = 0u64;
            for entry in delta.entries.iter().take(SQM_HIST_MAX_MACS) {
                lrx = lrx.saturating_add(entry.rx_bytes);
                ltx = ltx.saturating_add(entry.tx_bytes);
                hist_merge_mac_entry(&mut out_tbl, entry);
            }

            // Overlay live policy_state / is_p2p / idle_sec / ipv4_be
            for lr in live.iter().take(SQM_HIST_MAX_MACS) {
                if let Some(dst) = out_tbl.entries.iter_mut().find(|e| e.mac == lr.mac) {
                    dst.policy_state = lr.policy_state;
                    dst.is_p2p = lr.is_p2p;
                    dst.idle_sec = lr.idle_sec;
                    if lr.ipv4_be != 0 {
                        dst.ipv4_be = lr.ipv4_be;
                    }
                }
            }

            if (2024_01_01..=2099_12_31).contains(&today_ymd) && (lrx > 0 || ltx > 0) {
                if let Some(day) = meta.daily.iter_mut().find(|d| d.date_ymd == today_ymd) {
                    day.rx_bytes = day.rx_bytes.saturating_add(lrx);
                    day.tx_bytes = day.tx_bytes.saturating_add(ltx);
                } else if meta.daily.len() < SQM_HIST_MAX_DAYS {
                    meta.daily.push(SqmHistDaySum {
                        date_ymd: today_ymd,
                        rx_bytes: lrx,
                        tx_bytes: ltx,
                    });
                }
            }
        }

        out_tbl.sort_desc();
        Ok((out_tbl, meta))
    }

    pub fn clear_range(
        &self,
        clock: &dyn HistClock,
        mut start_ymd: u32,
        mut end_ymd: u32,
    ) -> io::Result<ClearRangeResult> {
        let _lock = acquire_hist_lock(self.root())?;
        let (today_ymd, _) = today_ymd_with(clock, self.root());
        if start_ymd > end_ymd {
            std::mem::swap(&mut start_ymd, &mut end_ymd);
        }
        let clear_all = start_ymd <= 2000_01_01 && end_ymd >= 2099_12_31;
        let incl_today = clear_all
            || ((2024_01_01..=2099_12_31).contains(&today_ymd)
                && start_ymd <= today_ymd
                && today_ymd <= end_ymd);

        let mut del_cnt = 0u32;
        let mut freed = 0u64;
        let hist_dir = self.hist_dir();
        if let Ok(rd) = fs::read_dir(&hist_dir) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                let Some(ns) = name.to_str() else { continue };
                if ns.len() != 14 || !ns.ends_with(".zbh") {
                    continue;
                }
                let Some(ymd) = parse_ymd(&ns[..10]) else { continue };
                if ymd < start_ymd || ymd > end_ymd {
                    continue;
                }
                let fp = self.day_path(ymd);
                let sz = fs::metadata(&fp).ok().filter(|m| m.is_file()).map(|m| m.len()).unwrap_or(0);
                if fs::remove_file(&fp).is_ok() {
                    del_cnt += 1;
                    freed = freed.saturating_add(sz);
                }
            }
            if del_cnt > 0 {
                fsync_parent_dir(&hist_dir.join(".sync"));
            }
        }

        if incl_today {
            let _ = fs::remove_file(self.base_path());
        }

        Ok(ClearRangeResult {
            deleted_files: del_cnt,
            freed_bytes: freed,
            includes_today: incl_today,
        })
    }

    fn remove_mac_from_file(path: &Path, mac: &[u8; 6]) -> bool {
        let mut tbl = match Self::load_zbh_file(path) {
            LoadResult::Ok(t) => t,
            _ => return false,
        };
        let prev_len = tbl.entries.len();
        tbl.entries.retain(|e| &e.mac != mac);
        if tbl.entries.len() == prev_len {
            return false;
        }
        if tbl.entries.is_empty() {
            let _ = fs::remove_file(path);
            fsync_parent_dir(path);
        } else {
            let _ = Self::save_zbh_file(path, &tbl);
        }
        true
    }

    pub fn clear_today_mac(&self, clock: &dyn HistClock, mac: &[u8; 6]) -> io::Result<()> {
        let _lock = acquire_hist_lock(self.root())?;
        let _ = Self::remove_mac_from_file(&self.base_path(), mac);
        let (today_ymd, _) = today_ymd_with(clock, self.root());
        if today_ymd >= 2024_01_01 {
            let _ = Self::remove_mac_from_file(&self.day_path(today_ymd), mac);
        }
        Ok(())
    }
}
