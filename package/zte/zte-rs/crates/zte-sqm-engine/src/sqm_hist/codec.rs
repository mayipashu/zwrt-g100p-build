// SPDX-License-Identifier: GPL-2.0-only
//! Pure .zbh v1/v2/v3 sparse binary codec, YMD calendar math, monotonic delta/merge engine,
//! and RFC 8259 JSON serialization for 24h MAC/app traffic history (exact parity with sqm_hist.c).

use crate::common::{crc32_ieee, crc32_step};
use crate::oaf_db::{cat_name, OafCatalog};
use std::cmp::Ordering;
use std::fmt;
use zte_sys::json::JsonWriter;
use zte_sys::uapi_npu::{
    zte_npu_sqm_mac_app, zte_npu_sqm_mac_rec, ZTE_NPU_SQM_MAC_SLOTS_48, ZTE_NPU_SQM_MAC_TOP_APPS,
};

pub const ZBH_MAGIC: &[u8; 4] = b"ZBH1";
pub const ZBH_VERSION_V1: u16 = 1;
pub const ZBH_VERSION_V2: u16 = 2;
pub const ZBH_VERSION_V3: u16 = 3;
pub const ZBH_HDR_LEN: usize = 28;
pub const ZBH_CRC_OFF: usize = 24;
pub const ZBH_MAC_FIX_LEN: usize = 68;
pub const ZBH_SLOT_LEN: usize = 9;
pub const ZBH_APP_LEN: usize = 16;
pub const ZBH_APP_LEN_V3: usize = 20;
pub const ZBH_MAX_FILE: usize = 512 * 1024;

pub const SQM_HIST_MAX_MACS: usize = 128;
pub const SQM_HIST_MAX_DAYS: usize = 366;
pub const SQM_HIST_MIN_DIRTY_BYTES: u64 = 65_536;

/// Plausible wall-clock epoch window: 2024-01-01 00:00:00 UTC .. 2100-01-01 00:00:00 UTC.
pub const HIST_EPOCH_MIN: i64 = 1_704_067_200;
pub const HIST_EPOCH_MAX: i64 = 4_102_444_800;

#[inline]
pub fn epoch_plausible(epoch_sec: i64) -> bool {
    (HIST_EPOCH_MIN..HIST_EPOCH_MAX).contains(&epoch_sec)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZbhError {
    TooShort,
    TooLarge,
    BadMagic,
    UnsupportedVersion(u16),
    BadCrc { expected: u32, actual: u32 },
    InvalidData,
}

impl fmt::Display for ZbhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZbhError::TooShort => write!(f, "ZBH file truncated"),
            ZbhError::TooLarge => write!(f, "ZBH file exceeds 512 KiB"),
            ZbhError::BadMagic => write!(f, "invalid ZBH1 magic"),
            ZbhError::UnsupportedVersion(v) => write!(f, "unsupported ZBH version {v}"),
            ZbhError::BadCrc { expected, actual } => {
                write!(f, "ZBH CRC32 mismatch (got 0x{actual:08x}, expected 0x{expected:08x})")
            }
            ZbhError::InvalidData => write!(f, "corrupt ZBH payload"),
        }
    }
}

#[derive(Clone)]
pub struct SqmHistMac {
    pub mac: [u8; 6],
    pub policy_state: u8,
    pub is_p2p: u8,
    pub ipv4_be: u32,
    pub idle_sec: u32,
    pub hostname: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_pkts: u64,
    pub tx_pkts: u64,
    pub slot_bytes: [u64; ZTE_NPU_SQM_MAC_SLOTS_48],
    pub apps: [zte_npu_sqm_mac_app; ZTE_NPU_SQM_MAC_TOP_APPS],
}

impl fmt::Debug for SqmHistMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqmHistMac")
            .field("mac", &format_mac_colon(&self.mac))
            .field("hostname", &self.hostname)
            .field("rx_bytes", &self.rx_bytes)
            .field("tx_bytes", &self.tx_bytes)
            .finish()
    }
}

impl Default for SqmHistMac {
    fn default() -> Self {
        Self {
            mac: [0; 6],
            policy_state: 0,
            is_p2p: 0,
            ipv4_be: 0,
            idle_sec: 0,
            hostname: String::new(),
            rx_bytes: 0,
            tx_bytes: 0,
            rx_pkts: 0,
            tx_pkts: 0,
            slot_bytes: [0; ZTE_NPU_SQM_MAC_SLOTS_48],
            apps: [zte_npu_sqm_mac_app::default(); ZTE_NPU_SQM_MAC_TOP_APPS],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SqmHistDaySum {
    pub date_ymd: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SqmHistMeta {
    pub enabled: bool,
    pub flush_min: u32,
    pub retain_days: u32,
    pub today_ymd: u32,
    pub range_start_ymd: u32,
    pub range_end_ymd: u32,
    pub days_count: u32,
    pub storage_bytes: u64,
    pub last_flush_ts: u64,
    pub dates: Vec<u32>,
    pub daily: Vec<SqmHistDaySum>,
}

#[derive(Clone, Debug, Default)]
pub struct SqmHistTable {
    pub date_ymd: u32,
    pub updated_ts: u64,
    pub entries: Vec<SqmHistMac>,
}

impl SqmHistTable {
    pub fn clear(&mut self) {
        self.date_ymd = 0;
        self.updated_ts = 0;
        self.entries.clear();
    }

    pub fn sort_desc(&mut self) {
        self.entries.sort_by(|a, b| {
            let ta = a.rx_bytes.saturating_add(a.tx_bytes);
            let tb = b.rx_bytes.saturating_add(b.tx_bytes);
            match tb.cmp(&ta) {
                Ordering::Equal => a.mac.cmp(&b.mac),
                other => other,
            }
        });
    }
}

/* --- Calendar YMD arithmetic (exact parity with sqm_hist.c) --- */

pub fn days_in_month(y: u32, m: u32) -> u32 {
    const MDAYS: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&m) {
        return 0;
    }
    if m == 2 {
        let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        return if leap { 29 } else { 28 };
    }
    MDAYS[(m - 1) as usize]
}

pub fn is_valid_ymd(ymd: u32) -> bool {
    let y = ymd / 10_000;
    let m = (ymd / 100) % 100;
    let d = ymd % 100;
    if !(2000..=2099).contains(&y) || !(1..=12).contains(&m) || d < 1 {
        return false;
    }
    d <= days_in_month(y, m)
}

pub fn prev_ymd(ymd: u32) -> u32 {
    if !is_valid_ymd(ymd) || ymd <= 2000_01_01 {
        return 0;
    }
    let y = ymd / 10_000;
    let m = (ymd / 100) % 100;
    let d = ymd % 100;
    if d > 1 {
        return y * 10_000 + m * 100 + (d - 1);
    }
    if m > 1 {
        let pm = m - 1;
        return y * 10_000 + pm * 100 + days_in_month(y, pm);
    }
    (y - 1) * 10_000 + 1231
}

pub fn parse_ymd(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    for (i, &c) in b.iter().enumerate() {
        if i == 4 || i == 7 {
            continue;
        }
        if !c.is_ascii_digit() {
            return None;
        }
    }
    let y: u32 = s[0..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    let ymd = y * 10_000 + m * 100 + d;
    if is_valid_ymd(ymd) {
        Some(ymd)
    } else {
        None
    }
}

pub fn format_ymd(ymd: u32) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        ymd / 10_000,
        (ymd / 100) % 100,
        ymd % 100
    )
}

pub fn ymd_to_days(ymd: u32) -> i64 {
    let mut y = (ymd / 10_000) as i64;
    let m = ((ymd / 100) % 100) as i64;
    let d = (ymd % 100) as i64;
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/* --- .zbh v1/v2/v3 Sparse Binary Codec --- */

pub fn zbh_crc32_v2(buf: &[u8]) -> u32 {
    let mut crc = crc32_step(0xffff_ffffu32, &buf[..ZBH_CRC_OFF]);
    if buf.len() > ZBH_HDR_LEN {
        crc = crc32_step(crc, &buf[ZBH_HDR_LEN..]);
    }
    !crc
}

pub fn decode_zbh(buf: &[u8]) -> Result<SqmHistTable, ZbhError> {
    if buf.len() < ZBH_HDR_LEN {
        return Err(ZbhError::TooShort);
    }
    if buf.len() > ZBH_MAX_FILE {
        return Err(ZbhError::TooLarge);
    }
    if &buf[0..4] != ZBH_MAGIC {
        return Err(ZbhError::BadMagic);
    }
    let ver = u16::from_le_bytes([buf[4], buf[5]]);
    let stored_crc = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);

    match ver {
        ZBH_VERSION_V1 => {
            let actual = crc32_ieee(&buf[ZBH_HDR_LEN..]);
            if actual != stored_crc {
                return Err(ZbhError::BadCrc {
                    expected: stored_crc,
                    actual,
                });
            }
        }
        ZBH_VERSION_V2 | ZBH_VERSION_V3 => {
            let actual = zbh_crc32_v2(buf);
            if actual != stored_crc {
                return Err(ZbhError::BadCrc {
                    expected: stored_crc,
                    actual,
                });
            }
        }
        other => return Err(ZbhError::UnsupportedVersion(other)),
    }

    let date_ymd = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let mac_cnt = u16::from_le_bytes([buf[12], buf[13]]) as usize;
    if !is_valid_ymd(date_ymd) || mac_cnt > SQM_HIST_MAX_MACS {
        return Err(ZbhError::InvalidData);
    }
    let updated_ts = u64::from_le_bytes(buf[16..24].try_into().unwrap());

    let mut tbl = SqmHistTable {
        date_ymd,
        updated_ts,
        entries: Vec::with_capacity(mac_cnt),
    };

    let app_rec_len = if ver >= ZBH_VERSION_V3 {
        ZBH_APP_LEN_V3
    } else {
        ZBH_APP_LEN
    };
    let mut off = ZBH_HDR_LEN;
    for _ in 0..mac_cnt {
        if off + ZBH_MAC_FIX_LEN > buf.len() {
            return Err(ZbhError::InvalidData);
        }
        let p = &buf[off..off + ZBH_MAC_FIX_LEN];
        off += ZBH_MAC_FIX_LEN;

        let app_cnt = p[6] as usize;
        let slot_cnt = p[7] as usize;
        if slot_cnt > ZTE_NPU_SQM_MAC_SLOTS_48
            || app_cnt > ZTE_NPU_SQM_MAC_TOP_APPS
            || off + slot_cnt * ZBH_SLOT_LEN + app_cnt * app_rec_len > buf.len()
        {
            return Err(ZbhError::InvalidData);
        }

        let mut rec = SqmHistMac::default();
        rec.mac.copy_from_slice(&p[0..6]);
        rec.ipv4_be = u32::from_le_bytes(p[8..12].try_into().unwrap());
        let host_slice = &p[12..35];
        let host_end = host_slice.iter().position(|&b| b == 0).unwrap_or(host_slice.len());
        rec.hostname = String::from_utf8_lossy(&host_slice[..host_end]).into_owned();
        rec.rx_bytes = u64::from_le_bytes(p[36..44].try_into().unwrap());
        rec.tx_bytes = u64::from_le_bytes(p[44..52].try_into().unwrap());
        rec.rx_pkts = u64::from_le_bytes(p[52..60].try_into().unwrap());
        rec.tx_pkts = u64::from_le_bytes(p[60..68].try_into().unwrap());

        for _ in 0..slot_cnt {
            let idx = buf[off] as usize;
            let val = u64::from_le_bytes(buf[off + 1..off + 9].try_into().unwrap());
            off += ZBH_SLOT_LEN;
            if idx < ZTE_NPU_SQM_MAC_SLOTS_48 {
                rec.slot_bytes[idx] = val;
            }
        }
        for a in 0..app_cnt {
            rec.apps[a].cat_id = buf[off];
            rec.apps[a].queue = buf[off + 1];
            rec.apps[a].app_id = u16::from_le_bytes([buf[off + 2], buf[off + 3]]);
            rec.apps[a].hits = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap());
            rec.apps[a].bytes = u64::from_le_bytes(buf[off + 8..off + 16].try_into().unwrap());
            rec.apps[a].active_sec = if ver >= ZBH_VERSION_V3 {
                u32::from_le_bytes(buf[off + 16..off + 20].try_into().unwrap())
            } else {
                0
            };
            off += app_rec_len;
        }
        if tbl.entries.len() < SQM_HIST_MAX_MACS {
            tbl.entries.push(rec);
        }
    }

    if off != buf.len() {
        return Err(ZbhError::InvalidData);
    }
    Ok(tbl)
}

pub fn encode_zbh_v3(tbl: &SqmHistTable) -> Vec<u8> {
    let mut payload_sz = 0usize;
    let mut active_cnt = 0u16;
    for m in tbl.entries.iter().take(SQM_HIST_MAX_MACS) {
        if m.rx_bytes == 0 && m.tx_bytes == 0 {
            continue;
        }
        active_cnt += 1;
        let sc = m.slot_bytes.iter().filter(|&&v| v > 0).count();
        let ac = m
            .apps
            .iter()
            .filter(|a| a.bytes > 0 || a.hits > 0)
            .count();
        payload_sz += ZBH_MAC_FIX_LEN + sc * ZBH_SLOT_LEN + ac * ZBH_APP_LEN_V3;
    }

    let total_sz = ZBH_HDR_LEN + payload_sz;
    let mut buf = vec![0u8; total_sz];
    let mut off = ZBH_HDR_LEN;

    for m in tbl.entries.iter().take(SQM_HIST_MAX_MACS) {
        if m.rx_bytes == 0 && m.tx_bytes == 0 {
            continue;
        }
        let sc = m.slot_bytes.iter().filter(|&&v| v > 0).count() as u8;
        let ac = m
            .apps
            .iter()
            .filter(|a| a.bytes > 0 || a.hits > 0)
            .count() as u8;

        let p = &mut buf[off..off + ZBH_MAC_FIX_LEN];
        p[0..6].copy_from_slice(&m.mac);
        p[6] = ac;
        p[7] = sc;
        p[8..12].copy_from_slice(&m.ipv4_be.to_le_bytes());
        let hb = m.hostname.as_bytes();
        let hlen = hb.len().min(23);
        p[12..12 + hlen].copy_from_slice(&hb[..hlen]);
        p[35] = 0;
        p[36..44].copy_from_slice(&m.rx_bytes.to_le_bytes());
        p[44..52].copy_from_slice(&m.tx_bytes.to_le_bytes());
        p[52..60].copy_from_slice(&m.rx_pkts.to_le_bytes());
        p[60..68].copy_from_slice(&m.tx_pkts.to_le_bytes());
        off += ZBH_MAC_FIX_LEN;

        for (s, &val) in m.slot_bytes.iter().enumerate() {
            if val > 0 {
                buf[off] = s as u8;
                buf[off + 1..off + 9].copy_from_slice(&val.to_le_bytes());
                off += ZBH_SLOT_LEN;
            }
        }
        for app in &m.apps {
            if app.bytes > 0 || app.hits > 0 {
                buf[off] = app.cat_id;
                buf[off + 1] = app.queue;
                buf[off + 2..off + 4].copy_from_slice(&app.app_id.to_le_bytes());
                buf[off + 4..off + 8].copy_from_slice(&app.hits.to_le_bytes());
                buf[off + 8..off + 16].copy_from_slice(&app.bytes.to_le_bytes());
                buf[off + 16..off + 20].copy_from_slice(&app.active_sec.to_le_bytes());
                off += ZBH_APP_LEN_V3;
            }
        }
    }

    buf[0..4].copy_from_slice(ZBH_MAGIC);
    buf[4..6].copy_from_slice(&ZBH_VERSION_V3.to_le_bytes());
    buf[6..8].copy_from_slice(&0u16.to_le_bytes());
    buf[8..12].copy_from_slice(&tbl.date_ymd.to_le_bytes());
    buf[12..14].copy_from_slice(&active_cnt.to_le_bytes());
    buf[14..16].copy_from_slice(&0u16.to_le_bytes());
    buf[16..24].copy_from_slice(&tbl.updated_ts.to_le_bytes());
    let crc = zbh_crc32_v2(&buf);
    buf[ZBH_CRC_OFF..ZBH_CRC_OFF + 4].copy_from_slice(&crc.to_le_bytes());
    buf
}

/* --- Pure Merge & Monotonic Delta Engine --- */

fn find_or_add_mac<'a>(tbl: &'a mut SqmHistTable, mac: &[u8; 6]) -> &'a mut SqmHistMac {
    if let Some(pos) = tbl.entries.iter().position(|e| &e.mac == mac) {
        return &mut tbl.entries[pos];
    }
    if tbl.entries.len() < SQM_HIST_MAX_MACS {
        tbl.entries.push(SqmHistMac {
            mac: *mac,
            ..SqmHistMac::default()
        });
        return tbl.entries.last_mut().unwrap();
    }
    // Evict lowest-byte entry when table is saturated (128 MACs)
    let mut vic = 0usize;
    let mut min_b = u64::MAX;
    for (i, e) in tbl.entries.iter().enumerate() {
        let b = e.rx_bytes.saturating_add(e.tx_bytes);
        if b < min_b {
            min_b = b;
            vic = i;
        }
    }
    tbl.entries[vic] = SqmHistMac {
        mac: *mac,
        ..SqmHistMac::default()
    };
    &mut tbl.entries[vic]
}

pub fn hist_merge_app(dst: &mut SqmHistMac, src: &zte_npu_sqm_mac_app) {
    if src.bytes == 0 && src.hits == 0 {
        return;
    }
    let mut free_idx: Option<usize> = None;
    let mut min_idx = 0usize;
    let mut min_b = u64::MAX;

    for (i, a) in dst.apps.iter_mut().enumerate() {
        if a.bytes == 0 && a.hits == 0 {
            if free_idx.is_none() {
                free_idx = Some(i);
            }
            continue;
        }
        if a.cat_id == src.cat_id && a.app_id == src.app_id {
            a.bytes = a.bytes.saturating_add(src.bytes);
            a.hits = a.hits.saturating_add(src.hits);
            a.active_sec = a.active_sec.saturating_add(src.active_sec);
            a.queue = src.queue;
            return;
        }
        if a.bytes < min_b {
            min_b = a.bytes;
            min_idx = i;
        }
    }

    if let Some(idx) = free_idx {
        dst.apps[idx] = *src;
    } else if src.bytes > min_b {
        dst.apps[min_idx] = *src;
    }
}

pub fn hist_merge_mac_entry(dst: &mut SqmHistTable, src: &SqmHistMac) {
    if src.rx_bytes == 0 && src.tx_bytes == 0 && src.rx_pkts == 0 && src.tx_pkts == 0 {
        return;
    }
    let m = find_or_add_mac(dst, &src.mac);
    if src.ipv4_be != 0 {
        m.ipv4_be = src.ipv4_be;
    }
    if !src.hostname.is_empty() {
        m.hostname = truncate_str_bytes(&src.hostname, 23);
    }
    m.rx_bytes = m.rx_bytes.saturating_add(src.rx_bytes);
    m.tx_bytes = m.tx_bytes.saturating_add(src.tx_bytes);
    m.rx_pkts = m.rx_pkts.saturating_add(src.rx_pkts);
    m.tx_pkts = m.tx_pkts.saturating_add(src.tx_pkts);
    for s in 0..ZTE_NPU_SQM_MAC_SLOTS_48 {
        m.slot_bytes[s] = m.slot_bytes[s].saturating_add(src.slot_bytes[s]);
    }
    for app in &src.apps {
        hist_merge_app(m, app);
    }
}

/// Compute monotonic delta `live - base` matching `hist_compute_live_delta` in `sqm_hist.c`.
pub fn hist_compute_live_delta<F>(
    live: &[zte_npu_sqm_mac_rec],
    base: Option<&SqmHistTable>,
    today_ymd: u32,
    mut lookup_host: F,
) -> (SqmHistTable, u64)
where
    F: FnMut(&[u8; 6]) -> Option<String>,
{
    let mut tot = 0u64;
    let same_day = base.map(|b| b.date_ymd == today_ymd).unwrap_or(false);
    let mut delta = SqmHistTable {
        date_ymd: today_ymd,
        updated_ts: 0,
        entries: Vec::with_capacity(live.len().min(SQM_HIST_MAX_MACS)),
    };

    for lr in live.iter().take(SQM_HIST_MAX_MACS) {
        let bm = base.and_then(|b| b.entries.iter().find(|e| e.mac == lr.mac));

        let mut dm = SqmHistMac {
            mac: lr.mac,
            policy_state: lr.policy_state,
            is_p2p: lr.is_p2p,
            ipv4_be: lr.ipv4_be,
            idle_sec: lr.idle_sec,
            hostname: lookup_host(&lr.mac)
                .filter(|s| !s.is_empty())
                .or_else(|| bm.filter(|b| !b.hostname.is_empty()).map(|b| b.hostname.clone()))
                .map(|s| truncate_str_bytes(&s, 23))
                .unwrap_or_default(),
            ..SqmHistMac::default()
        };

        let monotonic = bm
            .map(|b| lr.rx_bytes >= b.rx_bytes && lr.tx_bytes >= b.tx_bytes)
            .unwrap_or(false);

        if monotonic {
            let b = bm.unwrap();
            dm.rx_bytes = lr.rx_bytes - b.rx_bytes;
            dm.tx_bytes = lr.tx_bytes - b.tx_bytes;
            dm.rx_pkts = if lr.rx_pkts >= b.rx_pkts {
                lr.rx_pkts - b.rx_pkts
            } else {
                lr.rx_pkts
            };
            dm.tx_pkts = if lr.tx_pkts >= b.tx_pkts {
                lr.tx_pkts - b.tx_pkts
            } else {
                lr.tx_pkts
            };

            if dm.rx_bytes == 0 && dm.tx_bytes == 0 {
                continue;
            }

            let dm_tot = dm.rx_bytes.saturating_add(dm.tx_bytes);
            let slot_sum = if !same_day {
                lr.slot_bytes
                    .iter()
                    .fold(0u64, |acc, &v| acc.saturating_add(v))
            } else {
                0
            };

            for s in 0..ZTE_NPU_SQM_MAC_SLOTS_48 {
                if same_day {
                    dm.slot_bytes[s] = if lr.slot_bytes[s] >= b.slot_bytes[s] {
                        lr.slot_bytes[s] - b.slot_bytes[s]
                    } else {
                        lr.slot_bytes[s]
                    };
                } else if slot_sum <= dm_tot {
                    dm.slot_bytes[s] = lr.slot_bytes[s];
                } else {
                    dm.slot_bytes[s] = lr.slot_bytes[s].saturating_sub(b.slot_bytes[s]);
                }
            }

            for la in &lr.apps {
                if la.bytes == 0 && la.hits == 0 {
                    continue;
                }
                let ba = b.apps.iter().find(|k| {
                    k.cat_id == la.cat_id && k.app_id == la.app_id && (k.bytes > 0 || k.hits > 0)
                });
                let mut da = *la;
                if let Some(prev) = ba {
                    da.bytes = if la.bytes >= prev.bytes {
                        la.bytes - prev.bytes
                    } else {
                        la.bytes
                    };
                    da.hits = if la.hits >= prev.hits {
                        la.hits - prev.hits
                    } else {
                        la.hits
                    };
                    da.active_sec = if la.active_sec >= prev.active_sec {
                        la.active_sec - prev.active_sec
                    } else {
                        la.active_sec
                    };
                }
                if da.bytes > 0 || da.hits > 0 {
                    hist_merge_app(&mut dm, &da);
                }
            }
        } else {
            dm.rx_bytes = lr.rx_bytes;
            dm.tx_bytes = lr.tx_bytes;
            dm.rx_pkts = lr.rx_pkts;
            dm.tx_pkts = lr.tx_pkts;
            if dm.rx_bytes == 0 && dm.tx_bytes == 0 {
                continue;
            }
            dm.slot_bytes = lr.slot_bytes;
            dm.apps = lr.apps;
        }

        tot = tot.saturating_add(dm.rx_bytes.saturating_add(dm.tx_bytes));
        if delta.entries.len() < SQM_HIST_MAX_MACS {
            delta.entries.push(dm);
        }
    }

    (delta, tot)
}

pub fn hist_build_base_from_live<F>(
    live: &[zte_npu_sqm_mac_rec],
    today_ymd: u32,
    now_ts: u64,
    mut lookup_host: F,
) -> SqmHistTable
where
    F: FnMut(&[u8; 6]) -> Option<String>,
{
    let mut out = SqmHistTable {
        date_ymd: today_ymd,
        updated_ts: now_ts,
        entries: Vec::with_capacity(live.len().min(SQM_HIST_MAX_MACS)),
    };
    for lr in live {
        if out.entries.len() >= SQM_HIST_MAX_MACS {
            break;
        }
        if lr.rx_bytes == 0 && lr.tx_bytes == 0 {
            continue;
        }
        let host = lookup_host(&lr.mac)
            .map(|s| truncate_str_bytes(&s, 23))
            .unwrap_or_default();
        out.entries.push(SqmHistMac {
            mac: lr.mac,
            policy_state: 0,
            is_p2p: 0,
            ipv4_be: lr.ipv4_be,
            idle_sec: 0,
            hostname: host,
            rx_bytes: lr.rx_bytes,
            tx_bytes: lr.tx_bytes,
            rx_pkts: lr.rx_pkts,
            tx_pkts: lr.tx_pkts,
            slot_bytes: lr.slot_bytes,
            apps: lr.apps,
        });
    }
    out
}

fn truncate_str_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string()
}

/* --- RFC 8259 JSON Serialization (1:1 parity with sqm_ctl.c) --- */

pub fn format_mac_colon(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn format_ipv4_be(ipv4_be: u32) -> String {
    if ipv4_be == 0 {
        return String::new();
    }
    let b = ipv4_be.to_ne_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

pub fn mac_policy_state_str(state: u8) -> &'static str {
    match state {
        1 => "block",
        2 => "limit",
        3 => "qos",
        4 => "bypass",
        _ => "normal",
    }
}

/// Write `"apps":[...],"cat_summary":[...]` fields into an open JSON object (exact parity with
/// `zc_sqm_append_mac_apps_cat_json` in `sqm_ctl.c`).
pub fn write_mac_apps_cat_json(app_cat: &OafCatalog, mr: &SqmHistMac, jw: &mut JsonWriter) {
    let mut cat_bytes = [0u64; 13];
    let mut cat_sec = [0u32; 13];
    let mut cat_apps = [0u32; 13];
    let mut accounted_app_bytes = 0u64;

    jw.key_arr("apps");
    for ap in &mr.apps {
        if ap.bytes == 0 && ap.hits == 0 {
            continue;
        }
        let (cid, app_n, full_n) = if ap.app_id == 0 && ap.cat_id == 0 {
            (0u8, "未归类流量".to_string(), format!("{} · 未归类流量", cat_name(0)))
        } else if ap.cat_id == 0 && ap.app_id >= 50_000 {
            let an = format!("扩展应用#{}", ap.app_id);
            let fn_s = format!("{} · {an}", cat_name(0));
            (0u8, an, fn_s)
        } else {
            let res = app_cat.resolve_label(ap.app_id, ap.cat_id, None);
            (res.cat_id, res.app_name, res.full_label)
        };

        let asec = if ap.active_sec == 0 && ap.bytes > 0 {
            1
        } else {
            ap.active_sec
        };
        if cid <= 12 {
            cat_bytes[cid as usize] = cat_bytes[cid as usize].saturating_add(ap.bytes);
            cat_sec[cid as usize] = cat_sec[cid as usize].saturating_add(asec);
            cat_apps[cid as usize] += 1;
        }
        accounted_app_bytes = accounted_app_bytes.saturating_add(ap.bytes);

        jw.begin_obj();
        jw.kv_u64("app_id", ap.app_id as u64);
        jw.kv_u64("cat_id", cid as u64);
        jw.kv_str("cat_name", cat_name(cid));
        jw.kv_str("app_name", &app_n);
        jw.kv_str("label", &full_n);
        jw.kv_bool("custom", false);
        jw.kv_u64("queue", (ap.queue & 7) as u64);
        jw.kv_u64("hits", ap.hits as u64);
        jw.kv_u64("active_sec", asec as u64);
        jw.kv_u64("bytes", ap.bytes);
        jw.end_obj();
    }

    let total_b = mr.rx_bytes.saturating_add(mr.tx_bytes);
    if total_b > accounted_app_bytes {
        let rem_b = total_b - accounted_app_bytes;
        cat_bytes[0] = cat_bytes[0].saturating_add(rem_b);
        cat_apps[0] += 1;
        jw.begin_obj();
        jw.kv_u64("app_id", 0);
        jw.kv_u64("cat_id", 0);
        jw.kv_str("cat_name", "其他流量");
        jw.kv_str("app_name", "未归类流量");
        jw.kv_str("label", "其他流量 · 未归类流量");
        jw.kv_bool("custom", false);
        jw.kv_u64("queue", 4);
        jw.kv_u64("hits", 1);
        jw.kv_u64("active_sec", 0);
        jw.kv_u64("bytes", rem_b);
        jw.end_obj();
    }
    jw.end_arr();

    jw.key_arr("cat_summary");
    for c in 0u8..=12 {
        if cat_bytes[c as usize] == 0 {
            continue;
        }
        jw.begin_obj();
        jw.kv_u64("cat_id", c as u64);
        jw.kv_str("name", cat_name(c));
        jw.kv_u64("active_sec", cat_sec[c as usize] as u64);
        jw.kv_u64("app_count", cat_apps[c as usize] as u64);
        jw.kv_u64("bytes", cat_bytes[c as usize]);
        jw.end_obj();
    }
    jw.end_arr();
}

/// Write the `"history":{...}` object into an open JSON object (exact parity with `sqm_ctl.c`).
pub fn write_history_meta_json(meta: &SqmHistMeta, jw: &mut JsonWriter) {
    jw.key_obj("history");
    jw.kv_bool("enabled", meta.enabled);
    jw.kv_u64("flush_min", meta.flush_min as u64);
    jw.kv_u64("retain_days", meta.retain_days as u64);
    jw.kv_str("today", &format_ymd(meta.today_ymd));
    jw.kv_str("range_start", &format_ymd(meta.range_start_ymd));
    jw.kv_str("range_end", &format_ymd(meta.range_end_ymd));
    jw.kv_u64("days_count", meta.days_count as u64);
    jw.kv_u64("storage_bytes", meta.storage_bytes);
    jw.kv_u64("last_flush_ts", meta.last_flush_ts);

    jw.key_arr("dates");
    for &d in meta.dates.iter().take(SQM_HIST_MAX_DAYS) {
        jw.val_str(&format_ymd(d));
    }
    jw.end_arr();

    jw.key_arr("daily");
    for d in meta.daily.iter().take(SQM_HIST_MAX_DAYS) {
        jw.begin_obj();
        jw.kv_str("date", &format_ymd(d.date_ymd));
        jw.kv_u64("rx_bytes", d.rx_bytes);
        jw.kv_u64("tx_bytes", d.tx_bytes);
        jw.end_obj();
    }
    jw.end_arr();
    jw.end_obj();
}

/// Serialize a complete MAC history table + metadata into RFC 8259 JSON.
pub fn format_hist_query_json(
    app_cat: &OafCatalog,
    tbl: &SqmHistTable,
    meta: &SqmHistMeta,
) -> String {
    let mut jw = JsonWriter::with_capacity(4096);
    jw.begin_obj();
    jw.kv_bool("available", !tbl.entries.is_empty());

    jw.key_arr("categories");
    for c in 0u8..=12 {
        jw.begin_obj();
        jw.kv_u64("id", c as u64);
        jw.kv_str("name", cat_name(c));
        jw.end_obj();
    }
    jw.end_arr();

    jw.key_arr("clients");
    for mr in tbl.entries.iter().take(SQM_HIST_MAX_MACS) {
        jw.begin_obj();
        jw.kv_str("mac", &format_mac_colon(&mr.mac));
        jw.kv_str("ip", &format_ipv4_be(mr.ipv4_be));
        jw.kv_str("hostname", &mr.hostname);
        jw.kv_str("policy", mac_policy_state_str(mr.policy_state));
        jw.kv_bool("is_p2p", (mr.is_p2p & 1) != 0);
        jw.kv_bool("is_pcdn", (mr.is_p2p & 2) != 0);
        jw.kv_bool("quota_hit", (mr.is_p2p & 4) != 0);
        jw.kv_u64("idle_sec", mr.idle_sec as u64);
        jw.kv_u64("rx_bytes", mr.rx_bytes);
        jw.kv_u64("tx_bytes", mr.tx_bytes);
        jw.kv_u64("rx_pkts", mr.rx_pkts);
        jw.kv_u64("tx_pkts", mr.tx_pkts);

        jw.key_arr("slots");
        for &s in &mr.slot_bytes {
            jw.val_u64(s);
        }
        jw.end_arr();

        write_mac_apps_cat_json(app_cat, mr, &mut jw);
        jw.end_obj();
    }
    jw.end_arr();

    write_history_meta_json(meta, &mut jw);
    jw.end_obj();
    jw.into_string()
}
