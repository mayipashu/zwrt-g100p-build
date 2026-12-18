// SPDX-License-Identifier: GPL-2.0-only
//! Pure telemetry parsing, sparkline ring updates, FTTR/ZX201 mapping, and
//! conntrack/firewall/system metric computation.

use crate::ux3326s_fttr::FttrStatus;
use std::io::BufRead;
use zte_sys::libc_ffi::copy_str_to_buf;
use zte_sys::uapi_shm::{
    zte_pon_shm, ZTE_FTTR_COUNTS_VALID, ZTE_PON_SHM_DBM_INVALID, ZTE_PON_SHM_HIST_LEN,
    ZTE_ZX201_CPU_VALID, ZTE_ZX201_LAN1_INDEX, ZTE_ZX201_PHY_VALID, ZTE_ZX201_READY_VALID,
    ZTE_ZX201_SPI_LINKS, ZTE_ZX201_XMAC3_UP, ZTE_ZX201_XMAC3_VALID,
};

const PORT_RATE_HIST_CAP: usize = 16;
const PORT_RATE_WIN_MS: u64 = 6_000;
const PORT_RATE_MIN_DT_MS: u64 = 1_000;
const PORT_RATE_MED_STEP_MS: u64 = 1_500;
const PORT_RATE_STALE_MS: u64 = 90_000;
const PORT_RATE_PRUNE_MS: u64 = 45_000;

#[derive(Clone, Copy, Debug, Default)]
struct PortRateSample {
    ts_ms: u64,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PortPrev {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub sample_ms: u64,
    pub valid: bool,
    hist: [PortRateSample; PORT_RATE_HIST_CAP],
    hist_len: usize,
    w_rx_bps: [u64; 3],
    w_tx_bps: [u64; 3],
    w_count: usize,
    w_last_ms: u64,
    rx_bps: u64,
    tx_bps: u64,
}

impl PortPrev {
    fn reset_with(&mut self, rx_bytes: u64, tx_bytes: u64, now_ms: u64) {
        *self = Self::default();
        self.rx_bytes = rx_bytes;
        self.tx_bytes = tx_bytes;
        self.sample_ms = now_ms;
        self.valid = true;
        self.hist[0] = PortRateSample {
            ts_ms: now_ms,
            rx_bytes,
            tx_bytes,
        };
        self.hist_len = 1;
    }
}

/// Extracts `key=value` from whitespace-separated text (matches `shm_extract_kv_token`).
pub fn extract_kv_token<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    if key.is_empty() {
        return None;
    }
    for tok in text.split_ascii_whitespace() {
        if let Some(rest) = tok.strip_prefix(key) {
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val);
            }
        }
    }
    None
}

/// Converts millidegrees C to 0.1 degC with symmetric half-away-from-zero rounding.
pub fn parse_temp_x10(raw_millideg: i32) -> i32 {
    if raw_millideg <= -999_999 {
        -1000
    } else if raw_millideg >= 0 {
        (raw_millideg + 50) / 100
    } else {
        (raw_millideg - 50) / 100
    }
}

/// Parses `/etc/config/firewall` `config defaults` section for `(flow_sw, flow_hw, fullcone)`.
pub fn parse_firewall_uci(text: &str) -> (u8, u8, u8) {
    let mut in_defaults = false;
    let mut flow_sw = 0u8;
    let mut flow_hw = 0u8;
    let mut fullcone = 0u8;

    for raw in text.lines() {
        let p = raw.trim_start();
        if p.is_empty() || p.starts_with('#') {
            continue;
        }
        if let Some(rest) = p.strip_prefix("config") {
            if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                let sec = rest.trim_start();
                in_defaults = sec == "defaults"
                    || sec
                        .strip_prefix("defaults")
                        .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_whitespace()));
                continue;
            }
        }
        if !in_defaults {
            continue;
        }
        let rest = match p.strip_prefix("option") {
            Some(r) if r.starts_with(|c: char| c.is_ascii_whitespace()) => r.trim_start(),
            _ => continue,
        };
        if let Some(v) = rest.strip_prefix("flow_offloading_hw") {
            if v.starts_with(|c: char| c.is_ascii_whitespace()) {
                flow_hw = u8::from(v.contains('1'));
            }
        } else if let Some(v) = rest.strip_prefix("flow_offloading") {
            if v.starts_with(|c: char| c.is_ascii_whitespace()) {
                flow_sw = u8::from(v.contains('1'));
            }
        } else if let Some(v) = rest.strip_prefix("fullcone") {
            if v.starts_with(|c: char| c.is_ascii_whitespace()) {
                if v.contains('2') {
                    fullcone = 2;
                } else if v.contains('1') {
                    fullcone = 1;
                }
            }
        }
    }
    (flow_sw, flow_hw, fullcone)
}

/// One kernel entry counts once, even if both flags are present.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Conntrack {
    pub total: u32,
    pub hw: u32,
    pub sw: u32,
}

pub fn scan_conntrack<R: BufRead>(mut r: R, limit: u32) -> Option<Conntrack> {
    use std::io::Read;
    let mut counts = Conntrack::default();
    let mut line = Vec::with_capacity(512);
    loop {
        line.clear();
        // A corrupt row must not grow the read buffer or yield partial percentages.
        if (&mut r).take(4096).read_until(b'\n', &mut line).ok()? == 0 {
            return Some(counts);
        }
        if !line.ends_with(b"\n") || counts.total >= limit {
            return None;
        }
        let mut sw = false;
        let mut hw = false;
        for word in line.split(|c| c.is_ascii_whitespace()) {
            sw |= word == b"[OFFLOAD]";
            hw |= word == b"[HW_OFFLOAD]";
        }
        counts.total += 1;
        counts.hw += u32::from(hw);
        counts.sw += u32::from(sw && !hw);
    }
}

/// ABI v4 exposes the historical combined count, never a hardware hit ratio.
pub fn sample_conntrack_reader<R: BufRead>(reader: R) -> (u32, u32) {
    scan_conntrack(reader, 1_048_576)
        .map(|c| (c.total, c.hw + c.sw))
        .unwrap_or((u32::MAX, u32::MAX))
}

pub fn parse_offload_summary(line: &str) -> Option<u32> {
    let value = |key: &str| -> Option<u64> {
        let mut values = line.split_ascii_whitespace().filter_map(|t| {
            let (k, v) = t.split_once('=')?;
            (k == key).then_some(v)
        });
        let v = values.next()?.parse().ok()?;
        values.next().is_none().then_some(v)
    };
    if value("version")? != 1 || value("ready")? != 1 {
        return None;
    }
    value("generation")?;
    let used = value("zcam_used")?;
    let capacity = value("zcam_capacity")?;
    (capacity > 0 && used <= capacity && capacity < u32::MAX as u64).then_some(used as u32)
}

/// Convenience wrapper over [`sample_conntrack_reader`] for in-memory text fixtures.
pub fn sample_conntrack_text(text: &str) -> (u32, u32) {
    sample_conntrack_reader(std::io::Cursor::new(text.as_bytes()))
}

/// Parses `/proc/meminfo` for `(total_kb, used_kb, avail_kb)`.
pub fn parse_meminfo_text(text: &str) -> (u32, u32, u32) {
    let mut mtot = 0u32;
    let mut mavail = 0u32;
    let mut got = 0u8;
    for line in text.lines() {
        if got >= 2 {
            break;
        }
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(num) = rest.split_ascii_whitespace().next() {
                mtot = num.parse().unwrap_or(0);
            }
            got += 1;
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            if let Some(num) = rest.split_ascii_whitespace().next() {
                mavail = num.parse().unwrap_or(0);
            }
            got += 1;
        }
    }
    let used = mtot.saturating_sub(mavail);
    (mtot, used, mavail)
}

/// Parses `/proc/swaps` summing all zram devices into `(zram_total_kb, zram_used_kb)`.
pub fn parse_swaps_text(text: &str) -> (u32, u32) {
    let mut ztot = 0u32;
    let mut zused = 0u32;
    for line in text.lines() {
        if !line.contains("zram") {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let (_dev, _ty, sz, su) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
            _ => continue,
        };
        if let (Ok(s), Ok(u)) = (sz.parse::<u32>(), su.parse::<u32>()) {
            ztot = ztot.saturating_add(s);
            zused = zused.saturating_add(u);
        }
    }
    (ztot, zused)
}

fn bytes_to_bps(bytes: u64, dt_ms: u64) -> u64 {
    if dt_ms == 0 || bytes == 0 {
        return 0;
    }
    let bps = ((bytes as u128) * 8_000u128 + (dt_ms as u128) / 2u128) / (dt_ms as u128);
    bps.min(u64::MAX as u128) as u64
}

fn interp_u64(v0: u64, v1: u64, num: u64, den: u64) -> u64 {
    if den == 0 || num == 0 || v1 <= v0 {
        return v0;
    }
    if num >= den {
        return v1;
    }
    let dv = (v1 - v0) as u128;
    let off = (dv * (num as u128) + (den as u128) / 2u128) / (den as u128);
    v0.saturating_add(off.min(u64::MAX as u128) as u64)
}

fn median3_u64(mut a: u64, mut b: u64, mut c: u64) -> u64 {
    if a > b {
        std::mem::swap(&mut a, &mut b);
    }
    if b > c {
        std::mem::swap(&mut b, &mut c);
    }
    if a > b {
        std::mem::swap(&mut a, &mut b);
    }
    b
}

/// Computes live port `rx_bps` and `tx_bps` using a 6.0 s linearly-interpolated
/// sliding window + 3-sample median filter to eliminate 1s/3s NPU/DSA staircase
/// aliasing spikes and zero-dropouts.
pub fn compute_port_rates(prev: &mut PortPrev, rx_bytes: u64, tx_bytes: u64, now_ms: u64) -> (u64, u64) {
    if !prev.valid || prev.hist_len == 0 {
        prev.reset_with(rx_bytes, tx_bytes, now_ms);
        return (0, 0);
    }

    let last = prev.hist[prev.hist_len - 1];
    if now_ms < last.ts_ms
        || now_ms - last.ts_ms > PORT_RATE_STALE_MS
        || rx_bytes < last.rx_bytes
        || tx_bytes < last.tx_bytes
    {
        prev.reset_with(rx_bytes, tx_bytes, now_ms);
        return (0, 0);
    }

    if now_ms - last.ts_ms < PORT_RATE_MIN_DT_MS {
        return (prev.rx_bps, prev.tx_bps);
    }

    if prev.hist_len >= PORT_RATE_HIST_CAP {
        prev.hist.copy_within(1..PORT_RATE_HIST_CAP, 0);
        prev.hist_len = PORT_RATE_HIST_CAP - 1;
    }
    prev.hist[prev.hist_len] = PortRateSample {
        ts_ms: now_ms,
        rx_bytes,
        tx_bytes,
    };
    prev.hist_len += 1;
    prev.rx_bytes = rx_bytes;
    prev.tx_bytes = tx_bytes;
    prev.sample_ms = now_ms;
    prev.valid = true;

    while prev.hist_len > 2
        && now_ms.saturating_sub(prev.hist[1].ts_ms) >= PORT_RATE_WIN_MS
        && now_ms.saturating_sub(prev.hist[0].ts_ms) > PORT_RATE_PRUNE_MS
    {
        let len = prev.hist_len;
        prev.hist.copy_within(1..len, 0);
        prev.hist_len -= 1;
    }

    let target = now_ms.saturating_sub(PORT_RATE_WIN_MS);
    let mut full_win = false;
    let mut w_rx = 0u64;
    let mut w_tx = 0u64;

    if prev.hist[0].ts_ms >= target {
        let dt_ms = now_ms - prev.hist[0].ts_ms;
        w_rx = bytes_to_bps(rx_bytes.saturating_sub(prev.hist[0].rx_bytes), dt_ms);
        w_tx = bytes_to_bps(tx_bytes.saturating_sub(prev.hist[0].tx_bytes), dt_ms);
    } else {
        full_win = true;
        for j in (1..prev.hist_len).rev() {
            let s0 = prev.hist[j - 1];
            let s1 = prev.hist[j];
            if s0.ts_ms <= target {
                let span = s1.ts_ms - s0.ts_ms;
                let off = target - s0.ts_ms;
                let rx_a = interp_u64(s0.rx_bytes, s1.rx_bytes, off, span);
                let tx_a = interp_u64(s0.tx_bytes, s1.tx_bytes, off, span);
                w_rx = bytes_to_bps(rx_bytes.saturating_sub(rx_a), PORT_RATE_WIN_MS);
                w_tx = bytes_to_bps(tx_bytes.saturating_sub(tx_a), PORT_RATE_WIN_MS);
                break;
            }
        }
    }

    if prev.w_count == 0 || now_ms.saturating_sub(prev.w_last_ms) >= PORT_RATE_MED_STEP_MS {
        if prev.w_count < 3 {
            prev.w_rx_bps[prev.w_count] = w_rx;
            prev.w_tx_bps[prev.w_count] = w_tx;
            prev.w_count += 1;
        } else {
            prev.w_rx_bps[0] = prev.w_rx_bps[1];
            prev.w_rx_bps[1] = prev.w_rx_bps[2];
            prev.w_rx_bps[2] = w_rx;
            prev.w_tx_bps[0] = prev.w_tx_bps[1];
            prev.w_tx_bps[1] = prev.w_tx_bps[2];
            prev.w_tx_bps[2] = w_tx;
        }
        prev.w_last_ms = now_ms;
    } else {
        let idx = prev.w_count - 1;
        prev.w_rx_bps[idx] = w_rx;
        prev.w_tx_bps[idx] = w_tx;
    }

    prev.rx_bps = if full_win && w_rx == 0 {
        0
    } else if prev.w_count == 1 {
        prev.w_rx_bps[0]
    } else if prev.w_count == 2 {
        prev.w_rx_bps[0] / 2 + prev.w_rx_bps[1] / 2
    } else {
        median3_u64(prev.w_rx_bps[0], prev.w_rx_bps[1], prev.w_rx_bps[2])
    };

    prev.tx_bps = if full_win && w_tx == 0 {
        0
    } else if prev.w_count == 1 {
        prev.w_tx_bps[0]
    } else if prev.w_count == 2 {
        prev.w_tx_bps[0] / 2 + prev.w_tx_bps[1] / 2
    } else {
        median3_u64(prev.w_tx_bps[0], prev.w_tx_bps[1], prev.w_tx_bps[2])
    };

    (prev.rx_bps, prev.tx_bps)
}

/// Parses a single strict `0` or `1` bit from ZX279201 key=value snapshot.
pub fn parse_zx201_bit(buf: &str, key: &str) -> i32 {
    match extract_kv_token(buf, key) {
        Some("0") => 0,
        Some("1") => 1,
        _ => -1,
    }
}

/// Populates ZX279201 companion link fields & `lan1` copper status in `st`
/// (100% exact parity with `shm_sample_zx201` in `pon_shm.c` & `tests/pon/links.c`).
pub fn sample_zx201_into(st: &mut zte_pon_shm, spi_links: Option<&str>, legacy: Option<&str>) {
    let mut flags = 0u16;
    let ready: i32;
    let cpu: i32;
    let phy: i32;

    st.npu_zx201_id[0] = 0;

    if let Some(buf) = spi_links {
        let pll = parse_zx201_bit(buf, "cpu_10g_pll_locked");
        let cdr = parse_zx201_bit(buf, "cpu_10g_cdr_locked");
        let inner = parse_zx201_bit(buf, "innerport_xmac0_link");
        let mac = parse_zx201_bit(buf, "rj45_xmac3_link");
        let base = parse_zx201_bit(buf, "rj45_2500basex_pll_locked");

        flags = ZTE_ZX201_SPI_LINKS;
        ready = if pll >= 0 && cdr >= 0 && inner >= 0 {
            1
        } else {
            -1
        };
        cpu = if ready == 1 {
            i32::from(pll != 0 && cdr != 0 && inner != 0)
        } else {
            -1
        };
        if mac >= 0 && base >= 0 {
            flags |= ZTE_ZX201_XMAC3_VALID;
            if mac != 0 && base != 0 {
                flags |= ZTE_ZX201_XMAC3_UP;
            }
        }
        phy = parse_zx201_bit(buf, "rj45_link");

        let lan = &mut st.ports[ZTE_ZX201_LAN1_INDEX];
        lan.up = u8::from(phy == 1);
        lan.speed_mbps = -1;
        lan.duplex[0] = 0;
        if phy == 1 {
            if let Some(tok) = extract_kv_token(buf, "rj45_speed_mbps") {
                if matches!(tok, "10" | "100" | "1000" | "2500") {
                    lan.speed_mbps = tok.parse().unwrap_or(-1);
                }
            }
            if let Some(tok) = extract_kv_token(buf, "rj45_duplex") {
                if matches!(tok, "full" | "half") {
                    copy_str_to_buf(&mut lan.duplex, tok);
                }
            }
        }
    } else if let Some(buf) = legacy {
        ready = parse_zx201_bit(buf, "ready");
        cpu = parse_zx201_bit(buf, "xmac2_10g_link");
        phy = parse_zx201_bit(buf, "xmac3_phy_link");
        if let Some(cid) = extract_kv_token(buf, "chip_id") {
            copy_str_to_buf(&mut st.npu_zx201_id, cid);
        }
    } else {
        ready = -1;
        cpu = -1;
        phy = -1;
    }

    st.npu_zx201_ready = u8::from(ready == 1);
    st.npu_zx201_10g_link = u8::from(cpu == 1);
    st.npu_zx201_phy_link = u8::from(phy == 1);
    st.npu_zx201_flags = flags
        | if ready >= 0 { ZTE_ZX201_READY_VALID } else { 0 }
        | if cpu >= 0 { ZTE_ZX201_CPU_VALID } else { 0 }
        | if phy >= 0 { ZTE_ZX201_PHY_VALID } else { 0 };
}

/// Copies `FttrStatus` into `zte_pon_shm` (100% parity with `shm_store_fttr` & `tests/pon/links.c`).
pub fn store_fttr_into(st: &mut zte_pon_shm, ft: &FttrStatus) {
    st.fttr_present = u8::from(ft.present);
    st.fttr_flags = 0;
    st.fttr_onu_online = 0;
    st.fttr_onu_total = 0;
    if !ft.present {
        return;
    }

    copy_str_to_buf(&mut st.fttr_mode, &ft.mode);
    copy_str_to_buf(&mut st.fttr_phase, &ft.miniolt_phase);
    st.fttr_flags = ft.zx201.flags;
    if ft.onu_counts_valid && ft.onu_online <= ft.onu_total {
        st.fttr_flags |= ZTE_FTTR_COUNTS_VALID;
        st.fttr_onu_online = ft.onu_online;
        st.fttr_onu_total = ft.onu_total;
    }
    st.fttr_zx201_ready = u8::from(ft.zx201.ready);
    st.fttr_zx201_chip_id = ft.zx201.chip_id;
    st.fttr_pon_abs = u8::from(ft.zx201.pon_abs);
    st.fttr_bob_rst_n = u8::from(ft.zx201.bob_reset_n);
    st.fttr_tx_disable = u8::from(ft.zx201.tx_disable);
    st.fttr_ctrl_en = u8::from(ft.zx201.fttr_ctrl_en);
    st.fttr_die_temp_raw = ft.zx201.die_temp_raw;

    st.fttr_bosa_present = u8::from(ft.bosa.present);
    st.fttr_bosa_calibrated = u8::from(ft.bosa.calibrated);
    st.fttr_bosa_valid_ddm = u8::from(ft.bosa.valid_ddm);
    st.fttr_bosa_bus = if ft.bosa.i2c_bus >= 0 {
        ft.bosa.i2c_bus as u8
    } else {
        1
    };
    st.fttr_bosa_addr = ft.bosa.i2c_addr as u16;
    copy_str_to_buf(
        &mut st.fttr_bosa_chip,
        if ft.bosa.chip.is_empty() {
            "UX3326S"
        } else {
            &ft.bosa.chip
        },
    );
    copy_str_to_buf(&mut st.fttr_calib_part, &ft.bosa.calib_part);
    st.fttr_raw_ddm = ft.bosa.raw_ddm;
    if ft.bosa.valid_ddm {
        st.fttr_temp_x100 = (ft.bosa.temp_c * 100.0).round() as i32;
        st.fttr_vcc_mv = (ft.bosa.vcc_v * 1000.0).round() as i32;
        st.fttr_bias_ua10 = (ft.bosa.tx_bias_ma * 100.0).round() as i32;
        st.fttr_tx_dbm_x100 = (ft.bosa.tx_power_dbm * 100.0).round() as i32;
        st.fttr_rx_dbm_x100 = (ft.bosa.rx_power_dbm * 100.0).round() as i32;
    }
}

/// Decodes raw 10-byte upstream BOSA SFF-8472 A2h DDM registers and appends to the
/// 60-point circular optical sparkline ring (100% exact parity with `shm_sample_optical`).
pub fn push_optical_ddm_sample(st: &mut zte_pon_shm, a2: &[u8; 10], bus: i32) {
    let temp_raw = i16::from_be_bytes([a2[0], a2[1]]);
    let vcc_raw = u16::from_be_bytes([a2[2], a2[3]]);
    let bias_raw = u16::from_be_bytes([a2[4], a2[5]]);
    let tx_raw = u16::from_be_bytes([a2[6], a2[7]]);
    let rx_raw = u16::from_be_bytes([a2[8], a2[9]]);

    let tx_mw = (tx_raw as f64) * 0.0001;
    let rx_mw = (rx_raw as f64) * 0.0001;
    let tx_dbm = if tx_mw > 0.0001 {
        10.0 * tx_mw.log10()
    } else {
        -40.0
    };
    let rx_dbm = if rx_mw > 0.0001 {
        10.0 * rx_mw.log10()
    } else {
        -40.0
    };
    let rx_x100 = (rx_dbm * 100.0).round() as i32;
    let tx_x100 = (tx_dbm * 100.0).round() as i32;

    copy_str_to_buf(&mut st.opt_i2c_bus, &bus.to_string());
    copy_str_to_buf(&mut st.opt_a2_status, "raw");
    st.opt_valid_ddm = 1;
    st.opt_temp_x100 = (((temp_raw as f64) / 256.0) * 100.0).round() as i32;
    st.opt_vcc_mv = (((vcc_raw as u32) + 5) / 10) as i32;
    st.opt_bias_ua10 = ((bias_raw as u32) / 5) as i32;
    st.opt_tx_dbm_x100 = tx_x100;
    st.opt_rx_dbm_x100 = rx_x100;

    let rx_clamped = rx_x100.clamp(-32000, 32000) as i16;
    let tx_clamped = tx_x100.clamp(-32000, 32000) as i16;
    let head = (st.opt_ring_head as usize) % ZTE_PON_SHM_HIST_LEN;
    st.rx_dbm_ring[head] = if st.rx_los != 0 {
        ZTE_PON_SHM_DBM_INVALID
    } else {
        rx_clamped
    };
    st.tx_dbm_ring[head] = tx_clamped;
    st.opt_ring_head = ((head + 1) % ZTE_PON_SHM_HIST_LEN) as u16;
    if (st.opt_ring_count as usize) < ZTE_PON_SHM_HIST_LEN {
        st.opt_ring_count += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn staircase_bytes(rate_bps: u64, t_ms: u64, hw_step_ms: u64) -> u64 {
        let snapped = if hw_step_ms == 0 {
            t_ms
        } else {
            (t_ms / hw_step_ms) * hw_step_ms
        };
        ((rate_bps as u128) * (snapped as u128) / 8_000u128) as u64
    }

    #[test]
    fn port_rates_eliminate_3s_and_1s_staircase_sawtooth() {
        let true_bps: u64 = 371_000_000;
        for hw_step in [3_000u64, 1_000u64, 0u64] {
            let mut prev = PortPrev::default();
            let mut t = 10_000u64;
            for step in 0..30 {
                let rx = staircase_bytes(true_bps, t, hw_step);
                let tx = staircase_bytes(35_000_000, t, hw_step);
                let (rx_bps, tx_bps) = compute_port_rates(&mut prev, rx, tx, t);
                if step >= 5 {
                    assert!(
                        rx_bps >= 360_000_000 && rx_bps <= 382_000_000,
                        "hw_step={hw_step} step={step}: rx_bps={rx_bps}"
                    );
                    assert!(
                        tx_bps >= 33_000_000 && tx_bps <= 37_000_000,
                        "hw_step={hw_step} step={step}: tx_bps={tx_bps}"
                    );
                }
                t += 2_000;
            }
        }
    }

    #[test]
    fn port_rates_handle_jitter_burst_idle_reset_and_zero_decay() {
        let true_bps: u64 = 371_000_000;
        let mut prev = PortPrev::default();
        // Transition from 30s idle cadence to 2s active cadence with jitter and bursts
        let mut t = 10_000u64;
        let _ = compute_port_rates(&mut prev, staircase_bytes(true_bps, t, 1_000), 0, t);
        t += 30_000;
        let (idle_rx, _) = compute_port_rates(&mut prev, staircase_bytes(true_bps, t, 1_000), 0, t);
        assert!(
            idle_rx >= 355_000_000 && idle_rx <= 385_000_000,
            "30s idle rate should remain accurate, got {idle_rx}"
        );

        let jitter: [i64; 8] = [-180, 190, -150, 170, -120, 140, -190, 160];
        for i in 0..24usize {
            t = (t as i64 + 2_000 + jitter[i % jitter.len()]) as u64;
            let rx = staircase_bytes(true_bps, t, 1_000);
            let (rx_bps, _) = compute_port_rates(&mut prev, rx, 0, t);
            // Rapid netlink burst (< 1000 ms) must not spike or zero out
            let (burst_rx, _) = compute_port_rates(&mut prev, rx, 0, t + 250);
            assert_eq!(burst_rx, rx_bps);
            if i >= 5 {
                assert!(
                    rx_bps >= 315_000_000 && rx_bps <= 425_000_000,
                    "jitter i={i}: rx_bps={rx_bps}"
                );
            }
        }

        // Traffic stops -> full 6s window of 0 drops immediately to 0
        let stop_rx = prev.rx_bytes;
        for _ in 0..4 {
            t += 2_000;
            let _ = compute_port_rates(&mut prev, stop_rx, 0, t);
        }
        assert_eq!(compute_port_rates(&mut prev, stop_rx, 0, t + 2_000).0, 0);

        // Counter wrap / interface reset drops cleanly without huge spike
        let (wrap_rx, _) = compute_port_rates(&mut prev, 1024, 0, t + 4_000);
        assert_eq!(wrap_rx, 0);

        // Invalidated PortPrev (absent interface) resets internal history
        prev.valid = false;
        let (reinit_rx, _) = compute_port_rates(&mut prev, 999_999_999, 0, t + 6_000);
        assert_eq!(reinit_rx, 0);
        assert_eq!(prev.hist_len, 1);
    }
}
