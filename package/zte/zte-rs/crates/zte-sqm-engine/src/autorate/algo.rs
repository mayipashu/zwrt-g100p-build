// SPDX-License-Identifier: GPL-2.0-only
//! Pure zero-alloc autorate control algorithm, RTT/OWD EWMA baseline tracking,
//! 10 Gbps hardware shaper ceiling clamp, ICMP packet codec, and state serialization.

use crate::common::{parse_uci_u32, resolve_sys_path};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::Path;
use zte_sys::json::JsonWriter;
use zte_sys::uci::UciPackage;

pub const ZTE_SEDDR_TELEMETRY_MAGIC: u32 = 0x5a53_514d; // "ZSQM"
pub const ZTE_SEDDR_TELEMETRY_VERSION: u32 = 1;
pub const MAX_PORTS: usize = 8;
pub const MAX_REFLECTORS: usize = 8;
/// Hardware NPU QoS shaper hard ceiling (10 Gbps = 10,000,000 kbps).
pub const NPU_QOS_MAX_RATE_KBPS: u32 = 10_000_000;
pub const DEFAULT_REFLECTORS: &str = "223.5.5.5 119.29.29.29 114.114.114.114";

/// Exact kernel ABI layout of `struct zte_seddr_sqm_telemetry` (104 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ZteSeddrSqmTelemetry {
    pub magic: u32,
    pub version: u32,
    pub seq: u32,
    pub flags: u32,
    pub mono_ns: u64,
    pub ul_tx_bytes: u64,
    pub dl_tx_bytes: u64,
    pub usch_red_qlen_max: u32,
    pub ssch_red_qlen_max: u32,
    pub usch_red_qlen_sum: u32,
    pub ssch_red_qlen_sum: u32,
    pub plcr_active_buckets: u32,
    pub plcr_max_buckets: u32,
    pub rx_sqm_port_hints: u64,
    pub usch_q_blocks: [u16; 8],
    pub ssch_q_blocks: [u16; 8],
}

const _: [(); 104] = [(); std::mem::size_of::<ZteSeddrSqmTelemetry>()];

/// Trait abstracting `/dev/zx279133-ctl` QoS shaper and SQM command ioctls for unit testing.
pub trait QosActuator {
    fn is_ready(&self) -> bool;
    fn set_shaper(&mut self, ifname: &str, queue: u8, rate_kbps: u32) -> bool;
    fn send_sqm_cmd(&mut self, cmd: &str) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReflectorAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl ReflectorAddr {
    pub fn is_v6(&self) -> bool {
        matches!(self, ReflectorAddr::V6(_))
    }
}

/// Parse space/comma/semicolon-separated IPv4 & IPv6 reflectors into a fixed stack array.
pub fn parse_reflector_list(
    arg: &str,
) -> ([Option<ReflectorAddr>; MAX_REFLECTORS], usize, bool, bool) {
    let mut out = [None; MAX_REFLECTORS];
    let mut cnt = 0usize;
    let mut has_v4 = false;
    let mut has_v6 = false;

    for tok in arg.split(|c: char| matches!(c, ' ' | ',' | '\t' | '\r' | '\n' | ';')) {
        if cnt >= MAX_REFLECTORS {
            break;
        }
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(ip) = t.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    out[cnt] = Some(ReflectorAddr::V4(v4.octets()));
                    cnt += 1;
                    has_v4 = true;
                }
                IpAddr::V6(v6) => {
                    out[cnt] = Some(ReflectorAddr::V6(v6.octets()));
                    cnt += 1;
                    has_v6 = true;
                }
            }
        }
    }
    (out, cnt, has_v4, has_v6)
}

/// Compute clamped `(base_kbps, min_kbps, max_kbps)` respecting the 10 Gbps NPU hard ceiling.
#[inline]
pub fn calc_rate_bounds(base: u32, min_pct: u32, max_pct: u32) -> (u32, u32, u32) {
    let base_c = base.min(NPU_QOS_MAX_RATE_KBPS);
    let mut mn = ((base_c as u64 * min_pct as u64) / 100u64) as u32;
    let mut mx = ((base_c as u64 * max_pct as u64) / 100u64) as u32;
    if mx > NPU_QOS_MAX_RATE_KBPS {
        mx = NPU_QOS_MAX_RATE_KBPS;
    }
    if mn > mx {
        mn = mx;
    }
    (base_c, mn, mx)
}

#[inline]
pub fn clamp_target_rate(target_kbps: u32) -> u32 {
    target_kbps.min(NPU_QOS_MAX_RATE_KBPS)
}

/// Check rate hysteresis before issuing hardware shaper ioctls (3% or >=200 kbps, or exact edge).
#[inline]
pub fn should_apply_rate(
    target_kbps: u32,
    current_kbps: u32,
    base_kbps: u32,
    min_kbps: u32,
    max_kbps: u32,
) -> bool {
    let target = clamp_target_rate(target_kbps);
    let force_edge = target != current_kbps
        && ((base_kbps > 0 && target == base_kbps)
            || (min_kbps > 0 && target == min_kbps)
            || (max_kbps > 0 && target == max_kbps));
    if force_edge {
        return true;
    }
    let diff = target.abs_diff(current_kbps);
    let thresh = ((current_kbps as u64 * 3) / 100).max(200) as u32;
    diff >= thresh
}

/// Compute optional Q0 voice/control priority queue cap (floor 64 kbps).
#[inline]
pub fn calc_q0_kbps(target_kbps: u32, base_kbps: u32, q0_pct: u32) -> u32 {
    if q0_pct > 0 && base_kbps > 0 && ((base_kbps as u64 * q0_pct as u64) / 100) >= 64 {
        let q0 = ((target_kbps as u64 * q0_pct as u64) / 100) as u32;
        q0.max(64)
    } else {
        0
    }
}

/// Write shaper rate across all interfaces in `ifnames` with hysteresis + 10 Gbps clamp + Q0 sync.
/// Returns `1` if hardware was updated, `0` if suppressed by hysteresis, `-1` on error/unavailable.
#[allow(clippy::too_many_arguments)]
pub fn write_npu_qos_rate(
    act: &mut dyn QosActuator,
    ifnames: &[&str],
    target_kbps: u32,
    current_kbps: u32,
    base_kbps: u32,
    min_kbps: u32,
    max_kbps: u32,
    q0_pct: u32,
) -> i32 {
    if ifnames.is_empty() || target_kbps == 0 || !act.is_ready() {
        return -1;
    }
    let target = clamp_target_rate(target_kbps);
    if !should_apply_rate(target, current_kbps, base_kbps, min_kbps, max_kbps) {
        return 0;
    }
    let q0_kbps = calc_q0_kbps(target, base_kbps, q0_pct);
    let mut any_ok = false;
    for &ifn in ifnames {
        if ifn.is_empty() {
            continue;
        }
        if act.set_shaper(ifn, 8, target) {
            any_ok = true;
            if q0_kbps >= 64 {
                let _ = act.set_shaper(ifn, 0, q0_kbps);
            }
        }
    }
    if any_ok { 1 } else { -1 }
}

/// Compute downstream BT/bulk PLCR cap update (15% diff & 15s throttle, 64 kbps floor).
#[allow(clippy::too_many_arguments)]
pub fn sync_plcr_caps(
    act: &mut dyn QosActuator,
    ds_mode: u32,
    ds_bt_pct: u32,
    ds_bulk_pct: u32,
    applied_down: u32,
    last_plcr_down: &mut u32,
    last_plcr_ns: &mut u64,
    now_ns: u64,
) -> bool {
    if !act.is_ready() || applied_down == 0 || (ds_mode != 1 && ds_mode != 3) {
        return false;
    }
    if *last_plcr_down > 0 {
        let diff = applied_down.abs_diff(*last_plcr_down);
        if (diff as u64) * 100 < (*last_plcr_down as u64) * 15 {
            return false;
        }
        if *last_plcr_ns > 0 && now_ns >= *last_plcr_ns && (now_ns - *last_plcr_ns) < 15_000_000_000
        {
            return false;
        }
    }
    let bt_kbps = (((applied_down as u64) * (ds_bt_pct as u64)) / 100).max(64) as u32;
    let bulk_kbps = (((applied_down as u64) * (ds_bulk_pct as u64)) / 100).max(64) as u32;
    let mut buf = [0u8; 128];
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    if write!(
        cur,
        "config ds_bt_rate_kbps={bt_kbps} ds_bulk_rate_kbps={bulk_kbps}\n"
    )
    .is_err()
    {
        return false;
    }
    let len = cur.position() as usize;
    let Ok(cmd) = std::str::from_utf8(&buf[..len]) else {
        return false;
    };
    if act.send_sqm_cmd(cmd) {
        *last_plcr_down = applied_down;
        *last_plcr_ns = now_ns;
        return true;
    }
    false
}

/// RFC 1071 ones-complement ICMP checksum, returned in network (big-endian) byte order as u16
/// stored into the packet's checksum bytes via `to_ne_bytes` (or directly `be_bytes`).
pub fn icmp_checksum_be(data: &[u8]) -> [u8; 2] {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += ((data[i] as u32) << 8) | (data[i + 1] as u32);
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

/// Build a 16-byte ICMP / ICMPv6 Echo Request packet on stack (zero alloc).
pub fn build_icmp_echo_packet(is_v6: bool, ident: u16, seq: u16, sent_ns: u64) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = if is_v6 { 128 } else { 8 };
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(&sent_ns.to_ne_bytes());
    if !is_v6 {
        let csum = icmp_checksum_be(&pkt);
        pkt[2..4].copy_from_slice(&csum);
    }
    pkt
}

/// Verify an ICMP / ICMPv6 Echo Reply payload matches expected `ident`/`seq`.
pub fn match_icmp_echo_reply(
    rbuf: &[u8],
    is_v6: bool,
    is_raw: bool,
    ident: u16,
    seq: u16,
) -> bool {
    let off = if !is_v6 && is_raw {
        if rbuf.len() < 28 {
            return false;
        }
        ((rbuf[0] & 0x0f) as usize) * 4
    } else {
        0
    };
    if rbuf.len() < off + 8 {
        return false;
    }
    let expected_type = if is_v6 { 129 } else { 0 };
    if rbuf[off] != expected_type {
        return false;
    }
    let rseq = u16::from_be_bytes([rbuf[off + 6], rbuf[off + 7]]);
    if !is_raw {
        return rseq == seq;
    }
    let rid = u16::from_be_bytes([rbuf[off + 4], rbuf[off + 5]]);
    rid == ident && rseq == seq
}

#[derive(Clone, Debug)]
pub struct AutorateConfig {
    pub wan_arg: String,
    pub lan_arg: String,
    pub base_up: u32,
    pub base_down: u32,
    pub min_up: u32,
    pub max_up: u32,
    pub min_down: u32,
    pub max_down: u32,
    pub reflectors: [Option<ReflectorAddr>; MAX_REFLECTORS],
    pub refl_cnt: usize,
    pub has_v4: bool,
    pub has_v6: bool,
    pub inc_ms: u32,
    pub dec_ms: u32,
    pub min_pct: u32,
    pub max_pct: u32,
    pub ds_mode: u32,
    pub ds_bt_pct: u32,
    pub ds_bulk_pct: u32,
    pub q0_pct: u32,
}

impl AutorateConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        wan_arg: &str,
        lan_arg: &str,
        raw_base_up: u32,
        raw_base_down: u32,
        refl_arg: &str,
        raw_inc_ms: u32,
        raw_dec_ms: u32,
        raw_min_pct: u32,
        raw_max_pct: u32,
        ds_mode: u32,
        raw_ds_bt_pct: u32,
        raw_ds_bulk_pct: u32,
        raw_q0_pct: u32,
    ) -> Self {
        let inc_ms = raw_inc_ms.clamp(1, 500);
        let dec_ms = raw_dec_ms.clamp(inc_ms, 1000);
        let min_pct = raw_min_pct.clamp(10, 100);
        let max_pct = raw_max_pct.clamp(min_pct, 120);
        let ds_bt_pct = raw_ds_bt_pct.clamp(10, 95);
        let ds_bulk_pct = raw_ds_bulk_pct.clamp(20, 98);
        let q0_pct = raw_q0_pct.min(100);

        let (base_up, min_up, max_up) = calc_rate_bounds(raw_base_up, min_pct, max_pct);
        let (base_down, min_down, max_down) = calc_rate_bounds(raw_base_down, min_pct, max_pct);

        let (mut reflectors, mut refl_cnt, mut has_v4, mut has_v6) =
            parse_reflector_list(refl_arg);
        if refl_cnt == 0 {
            let fallback = parse_reflector_list(DEFAULT_REFLECTORS);
            reflectors = fallback.0;
            refl_cnt = fallback.1;
            has_v4 = fallback.2;
            has_v6 = fallback.3;
        }

        Self {
            wan_arg: wan_arg.to_string(),
            lan_arg: lan_arg.to_string(),
            base_up,
            base_down,
            min_up,
            max_up,
            min_down,
            max_down,
            reflectors,
            refl_cnt,
            has_v4,
            has_v6,
            inc_ms,
            dec_ms,
            min_pct,
            max_pct,
            ds_mode,
            ds_bt_pct,
            ds_bulk_pct,
            q0_pct,
        }
    }

    /// Load autorate config directly from `/etc/config/sqm-npu` UCI `wan` section.
    pub fn from_uci(pkg: &UciPackage) -> Option<Self> {
        let wan = pkg
            .sections
            .iter()
            .find(|s| s.stype == "wan" && s.name.as_deref() == Some("wan"))?;
        let wan_if = wan
            .get("wan_ifname")
            .filter(|s| !s.is_empty())
            .unwrap_or("none");
        let lan_if = wan
            .get("lan_ifname")
            .filter(|s| !s.is_empty())
            .unwrap_or("none");
        let base_up = parse_uci_u32(wan.get("upload"), 0);
        let base_down = parse_uci_u32(wan.get("download"), 0);
        let refl = wan
            .get("autorate_reflectors")
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_REFLECTORS);
        let inc_ms = parse_uci_u32(wan.get("autorate_inc_ms"), 5);
        let dec_ms = parse_uci_u32(wan.get("autorate_dec_ms"), 12);
        let min_pct = parse_uci_u32(wan.get("autorate_min_pct"), 35);
        let max_pct = parse_uci_u32(wan.get("autorate_max_pct"), 105);
        let ds_mode = match wan.get("ds_bt_mode").unwrap_or("off") {
            "auto" | "1" => 1,
            "strict" | "2" => 2,
            "always" | "3" => 3,
            _ => 0,
        };
        let ds_bt_pct = parse_uci_u32(wan.get("ds_bt_percent"), 65);
        let ds_bulk_pct = parse_uci_u32(wan.get("ds_bulk_percent"), 85);
        let q0_pct = parse_uci_u32(wan.get("q0_cap_percent"), 0);

        Some(Self::build(
            wan_if, lan_if, base_up, base_down, refl, inc_ms, dec_ms, min_pct, max_pct, ds_mode,
            ds_bt_pct, ds_bulk_pct, q0_pct,
        ))
    }

    pub fn load_uci_file(root_override: Option<&Path>) -> Option<Self> {
        let p = resolve_sys_path(root_override, "/etc/config/sqm-npu");
        let text = std::fs::read_to_string(p).ok()?;
        Self::from_uci(&UciPackage::parse(&text))
    }
}

/// Core autorate loop state — fixed-size struct, zero heap allocations per tick.
#[derive(Clone, Debug)]
pub struct AutorateController {
    pub cur_up: u32,
    pub cur_down: u32,
    pub applied_up: u32,
    pub applied_down: u32,
    pub last_plcr_down: u32,
    pub last_plcr_ns: u64,
    pub refl_base_rtt_us: [u32; MAX_REFLECTORS],
    pub refl_idx: usize,
    pub consec_timeouts: u32,
    pub alarm_score: u32,
    pub last_cut_ns: u64,
    pub last_idle_probe_ns: u64,
    pub have_seddr: bool,
    pub prev_seddr_ns: u64,
    pub prev_ul_b: u64,
    pub prev_dl_b: u64,
    pub prev_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterDelta {
    pub dt_ns: u64,
    pub d_ul: u64,
    pub d_dl: u64,
    pub ul_qlen: u32,
    pub dl_qlen: u32,
}

impl AutorateController {
    pub fn new(
        cfg: &AutorateConfig,
        initial_seddr: Option<ZteSeddrSqmTelemetry>,
        now_ns: u64,
        fallback_ul_b: u64,
        fallback_dl_b: u64,
    ) -> Self {
        let (have_seddr, prev_seddr_ns, prev_ul_b, prev_dl_b) = match initial_seddr {
            Some(s) => (true, s.mono_ns, s.ul_tx_bytes, s.dl_tx_bytes),
            None => (false, 0, fallback_ul_b, fallback_dl_b),
        };
        Self {
            cur_up: cfg.base_up,
            cur_down: cfg.base_down,
            applied_up: cfg.base_up,
            applied_down: cfg.base_down,
            last_plcr_down: cfg.base_down,
            last_plcr_ns: 0,
            refl_base_rtt_us: [0; MAX_REFLECTORS],
            refl_idx: 0,
            consec_timeouts: 0,
            alarm_score: 0,
            last_cut_ns: 0,
            last_idle_probe_ns: 0,
            have_seddr,
            prev_seddr_ns,
            prev_ul_b,
            prev_dl_b,
            prev_ns: now_ns,
        }
    }

    /// Sample counters from SE-DDR telemetry snapshot or fallback port sysfs counters.
    /// Rejects duplicate/stale SE-DDR snapshots (`mono_ns <= prev_seddr_ns`) exactly like C.
    pub fn sample_counters<F>(
        &mut self,
        seddr_present: bool,
        seddr_snap: Option<ZteSeddrSqmTelemetry>,
        now_ns: u64,
        mut read_fallback: F,
    ) -> Option<CounterDelta>
    where
        F: FnMut() -> (u64, u64),
    {
        let mut ul_qlen = 0u32;
        let mut dl_qlen = 0u32;
        let (dt_ns, ul_b, dl_b) = if seddr_present {
            if let Some(snap) = seddr_snap {
                if !self.have_seddr || snap.mono_ns == 0 {
                    self.have_seddr = true;
                    self.prev_seddr_ns = snap.mono_ns;
                    self.prev_ul_b = snap.ul_tx_bytes;
                    self.prev_dl_b = snap.dl_tx_bytes;
                    self.prev_ns = now_ns;
                    return None;
                }
                if snap.mono_ns <= self.prev_seddr_ns {
                    return None;
                }
                let dt = snap.mono_ns - self.prev_seddr_ns;
                self.prev_seddr_ns = snap.mono_ns;
                ul_qlen = snap.usch_red_qlen_max;
                dl_qlen = snap.ssch_red_qlen_max;
                (dt, snap.ul_tx_bytes, snap.dl_tx_bytes)
            } else if self.have_seddr {
                return None;
            } else {
                let dt = if now_ns > self.prev_ns {
                    now_ns - self.prev_ns
                } else {
                    1_000_000_000
                };
                let (u, d) = read_fallback();
                (dt, u, d)
            }
        } else {
            let dt = if now_ns > self.prev_ns {
                now_ns - self.prev_ns
            } else {
                1_000_000_000
            };
            let (u, d) = read_fallback();
            (dt, u, d)
        };

        let dt_safe = if dt_ns == 0 { 1_000_000_000 } else { dt_ns };
        let d_ul = ul_b.saturating_sub(self.prev_ul_b);
        let d_dl = dl_b.saturating_sub(self.prev_dl_b);
        self.prev_ul_b = ul_b;
        self.prev_dl_b = dl_b;
        self.prev_ns = now_ns;

        Some(CounterDelta {
            dt_ns: dt_safe,
            d_ul,
            d_dl,
            ul_qlen,
            dl_qlen,
        })
    }

    /// Idle recovery step toward configured `base_up` / `base_down`.
    pub fn idle_recover_step(
        &mut self,
        cfg: &AutorateConfig,
        act: &mut dyn QosActuator,
        wan_ifs: &[&str],
        lan_ifs: &[&str],
    ) {
        if cfg.base_up > 0 && (self.cur_up != cfg.base_up || self.applied_up != cfg.base_up) {
            let next_up = if self.cur_up < cfg.base_up {
                (self.cur_up + (cfg.base_up - self.cur_up + 3) / 4).min(cfg.base_up)
            } else {
                cfg.base_up
            };
            let wr = write_npu_qos_rate(
                act,
                wan_ifs,
                next_up,
                self.applied_up,
                cfg.base_up,
                cfg.min_up,
                cfg.max_up,
                cfg.q0_pct,
            );
            if wr >= 0 {
                self.cur_up = next_up;
                if wr > 0 {
                    self.applied_up = next_up;
                }
            }
        }
        if cfg.base_down > 0
            && (self.cur_down != cfg.base_down || self.applied_down != cfg.base_down)
        {
            let next_down = if self.cur_down < cfg.base_down {
                (self.cur_down + (cfg.base_down - self.cur_down + 3) / 4).min(cfg.base_down)
            } else {
                cfg.base_down
            };
            let wr = write_npu_qos_rate(
                act,
                lan_ifs,
                next_down,
                self.applied_down,
                cfg.base_down,
                cfg.min_down,
                cfg.max_down,
                0,
            );
            if wr >= 0 {
                self.cur_down = next_down;
                if wr > 0 {
                    self.applied_down = next_down;
                }
            }
        }
    }

    /// Update idle reflector RTT EWMA baseline (30% fast down, 1% slow up within `dec_ms`).
    pub fn update_idle_baseline(&mut self, idx: usize, idle_rtt_us: u32, dec_ms: u32) {
        if idle_rtt_us == 0 || idx >= MAX_REFLECTORS {
            return;
        }
        let mut b = self.refl_base_rtt_us[idx];
        if b == 0 {
            b = idle_rtt_us;
        } else if idle_rtt_us < b {
            b = ((b as u64 * 70 + idle_rtt_us as u64 * 30) / 100) as u32;
        } else if idle_rtt_us - b <= dec_ms.saturating_mul(1000) {
            b = ((b as u64 * 990 + idle_rtt_us as u64 * 10) / 1000) as u32;
        }
        self.refl_base_rtt_us[idx] = b;
    }

    pub fn min_reflector_baseline(&self, refl_cnt: usize) -> u32 {
        let mut rep_base = 0u32;
        for ri in 0..refl_cnt.min(MAX_REFLECTORS) {
            let v = self.refl_base_rtt_us[ri];
            if v > 0 && (rep_base == 0 || v < rep_base) {
                rep_base = v;
            }
        }
        rep_base
    }

    /// Evaluate loaded-tick RTT/loss congestion control and adjust UL/DL shapers.
    /// Returns `(zone, cur_base_us, delta_us)`.
    #[allow(clippy::too_many_arguments)]
    pub fn step_loaded(
        &mut self,
        cfg: &AutorateConfig,
        act: &mut dyn QosActuator,
        wan_ifs: &[&str],
        lan_ifs: &[&str],
        now_ns: u64,
        cur_idx: usize,
        load_pct: u32,
        ul_load_pct: u32,
        dl_load_pct: u32,
        ul_qlen: u32,
        dl_qlen: u32,
        rtt_us: u32,
        has_icmp_sock: bool,
    ) -> (&'static str, u32, u32) {
        let mut zone: &'static str = "hold";
        let mut delta_us = 0u32;
        let mut cur_base = self.refl_base_rtt_us[cur_idx];
        let mut trigger_alarm = false;
        let mut alarm_from_loss = false;
        let dec_us = cfg.dec_ms.saturating_mul(1000);
        let inc_us = cfg.inc_ms.saturating_mul(1000);

        if rtt_us > 0 {
            self.consec_timeouts = 0;
            if cur_base == 0 {
                cur_base = rtt_us;
                self.refl_base_rtt_us[cur_idx] = cur_base;
                delta_us = 0;
                self.alarm_score = 0;
            } else {
                delta_us = rtt_us.saturating_sub(cur_base);
                if rtt_us < cur_base {
                    cur_base = ((cur_base as u64 * 95 + rtt_us as u64 * 5) / 100) as u32;
                    self.refl_base_rtt_us[cur_idx] = cur_base;
                } else if delta_us <= dec_us {
                    cur_base = ((cur_base as u64 * 995 + rtt_us as u64 * 5) / 1000) as u32;
                    self.refl_base_rtt_us[cur_idx] = cur_base;
                }
                if delta_us > dec_us {
                    self.alarm_score += 1;
                    if self.alarm_score >= 2 {
                        trigger_alarm = true;
                    }
                } else {
                    self.alarm_score = 0;
                }
            }
        } else if has_icmp_sock {
            let loss_thresh = if cfg.refl_cnt > 1 { 2u32 } else { 1u32 };
            self.consec_timeouts += 1;
            if self.consec_timeouts >= loss_thresh && (load_pct >= 55 || ul_qlen >= 4 || dl_qlen >= 4)
            {
                trigger_alarm = true;
                alarm_from_loss = true;
                delta_us = dec_us.saturating_add(1000);
            }
        }

        if trigger_alarm {
            let in_cooldown = self.last_cut_ns != 0
                && now_ns > self.last_cut_ns
                && (now_ns - self.last_cut_ns) < 2_500_000_000;
            if in_cooldown {
                zone = "hold";
            } else {
                let mut ul_busy = cfg.base_up > 0 && (ul_load_pct >= 55 || ul_qlen >= 4);
                let mut dl_busy = cfg.base_down > 0 && (dl_load_pct >= 55 || dl_qlen >= 4);
                if !ul_busy && !dl_busy {
                    if cfg.base_up > 0 && ul_load_pct >= dl_load_pct {
                        ul_busy = true;
                    }
                    if cfg.base_down > 0 && dl_load_pct >= ul_load_pct {
                        dl_busy = true;
                    }
                }

                zone = if alarm_from_loss {
                    "alarm_loss"
                } else if ul_busy && !dl_busy {
                    "alarm_ul"
                } else if !ul_busy && dl_busy {
                    "alarm_dl"
                } else {
                    "alarm"
                };

                if ul_busy {
                    let next_up = (((self.cur_up as u64) * 85) / 100) as u32;
                    let next_up = next_up.max(cfg.min_up);
                    let wr = write_npu_qos_rate(
                        act,
                        wan_ifs,
                        next_up,
                        self.applied_up,
                        cfg.base_up,
                        cfg.min_up,
                        cfg.max_up,
                        cfg.q0_pct,
                    );
                    if wr >= 0 {
                        self.cur_up = next_up;
                        if wr > 0 {
                            self.applied_up = next_up;
                        }
                    }
                }
                if dl_busy {
                    let next_down = (((self.cur_down as u64) * 85) / 100) as u32;
                    let next_down = next_down.max(cfg.min_down);
                    let wr = write_npu_qos_rate(
                        act,
                        lan_ifs,
                        next_down,
                        self.applied_down,
                        cfg.base_down,
                        cfg.min_down,
                        cfg.max_down,
                        0,
                    );
                    if wr >= 0 {
                        self.cur_down = next_down;
                        if wr > 0 {
                            self.applied_down = next_down;
                        }
                    }
                }
                self.last_cut_ns = now_ns;
                self.alarm_score = 0;
            }
        } else if rtt_us > 0 && delta_us <= dec_us {
            let rtt_clean = delta_us <= inc_us;

            if cfg.base_up > 0 {
                let (cap_up, step_num) = if rtt_clean && ul_load_pct >= 65 {
                    zone = "safe";
                    (cfg.max_up, 105u64)
                } else if (self.cur_up < cfg.base_up || self.applied_up < cfg.base_up)
                    && (rtt_clean || ul_load_pct < 55)
                {
                    zone = "safe";
                    (cfg.base_up, 106u64)
                } else {
                    (0, 100)
                };
                if cap_up > 0 && (self.cur_up < cap_up || self.applied_up < cap_up) {
                    let mut next_up = (((self.cur_up as u64) * step_num) / 100) as u32;
                    if next_up <= self.cur_up {
                        next_up = self.cur_up.saturating_add(1);
                    }
                    if next_up > cap_up {
                        next_up = cap_up;
                    }
                    let wr = write_npu_qos_rate(
                        act,
                        wan_ifs,
                        next_up,
                        self.applied_up,
                        cfg.base_up,
                        cfg.min_up,
                        cfg.max_up,
                        cfg.q0_pct,
                    );
                    if wr >= 0 {
                        self.cur_up = next_up;
                        if wr > 0 {
                            self.applied_up = next_up;
                        }
                    }
                }
            }

            if cfg.base_down > 0 {
                let (cap_down, step_num) = if rtt_clean && dl_load_pct >= 65 {
                    zone = "safe";
                    (cfg.max_down, 105u64)
                } else if (self.cur_down < cfg.base_down || self.applied_down < cfg.base_down)
                    && (rtt_clean || dl_load_pct < 55)
                {
                    zone = "safe";
                    (cfg.base_down, 106u64)
                } else {
                    (0, 100)
                };
                if cap_down > 0 && (self.cur_down < cap_down || self.applied_down < cap_down) {
                    let mut next_down = (((self.cur_down as u64) * step_num) / 100) as u32;
                    if next_down <= self.cur_down {
                        next_down = self.cur_down.saturating_add(1);
                    }
                    if next_down > cap_down {
                        next_down = cap_down;
                    }
                    let wr = write_npu_qos_rate(
                        act,
                        lan_ifs,
                        next_down,
                        self.applied_down,
                        cfg.base_down,
                        cfg.min_down,
                        cfg.max_down,
                        0,
                    );
                    if wr >= 0 {
                        self.cur_down = next_down;
                        if wr > 0 {
                            self.applied_down = next_down;
                        }
                    }
                }
            }
        }

        (zone, cur_base, delta_us)
    }
}

/* --- Zero-Alloc State Formatting & Status JSON --- */

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AutorateStateSnapshot {
    pub running: bool,
    pub state: String,
    pub load_pct: u32,
    pub ach_kbps: u32,
    pub ul_kbps: u32,
    pub dl_kbps: u32,
    pub rtt_ms: f64,
    pub base_ms: f64,
    pub delta_ms: f64,
    pub ul_load_pct: u32,
    pub dl_load_pct: u32,
    pub ul_qlen: u32,
    pub dl_qlen: u32,
    pub seddr: bool,
}

/// Zero-alloc stack formatting matching exact C `/var/run/sqm-npu-autorate.state` line.
#[allow(clippy::too_many_arguments)]
pub fn format_state_kv_stack(
    buf: &mut [u8; 320],
    zone: &str,
    load_pct: u32,
    ul_load_pct: u32,
    dl_load_pct: u32,
    ach_kbps: u32,
    ul_kbps: u32,
    dl_kbps: u32,
    rtt_us: u32,
    base_us: u32,
    delta_us: u32,
    ul_qlen: u32,
    dl_qlen: u32,
    seddr_ok: bool,
) -> usize {
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    let _ = writeln!(
        cur,
        "running=1 state={zone} load_pct={load_pct} ach_kbps={ach_kbps} ul_kbps={ul_kbps} dl_kbps={dl_kbps} rtt_ms={:.1} base_ms={:.1} delta_ms={:.1} ul_load_pct={ul_load_pct} dl_load_pct={dl_load_pct} ul_qlen={ul_qlen} dl_qlen={dl_qlen} seddr={}",
        rtt_us as f64 / 1000.0,
        base_us as f64 / 1000.0,
        delta_us as f64 / 1000.0,
        if seddr_ok { 1 } else { 0 }
    );
    cur.position() as usize
}

/// Parse `/var/run/sqm-npu-autorate.state` key=value line into `AutorateStateSnapshot`.
pub fn parse_state_kv(line: &str) -> AutorateStateSnapshot {
    let mut st = AutorateStateSnapshot {
        state: "idle".to_string(),
        ..AutorateStateSnapshot::default()
    };
    for tok in line.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        match k {
            "running" => st.running = v.parse::<i32>().unwrap_or(0) != 0,
            "state" => st.state = v.to_string(),
            "load_pct" => st.load_pct = v.parse().unwrap_or(0),
            "ul_load_pct" => st.ul_load_pct = v.parse().unwrap_or(0),
            "dl_load_pct" => st.dl_load_pct = v.parse().unwrap_or(0),
            "ach_kbps" => st.ach_kbps = v.parse().unwrap_or(0),
            "ul_kbps" => st.ul_kbps = v.parse().unwrap_or(0),
            "dl_kbps" => st.dl_kbps = v.parse().unwrap_or(0),
            "rtt_ms" => st.rtt_ms = v.parse().unwrap_or(0.0),
            "base_ms" => st.base_ms = v.parse().unwrap_or(0.0),
            "delta_ms" => st.delta_ms = v.parse().unwrap_or(0.0),
            "ul_qlen" => st.ul_qlen = v.parse().unwrap_or(0),
            "dl_qlen" => st.dl_qlen = v.parse().unwrap_or(0),
            "seddr" => st.seddr = v.parse::<i32>().unwrap_or(0) != 0,
            _ => {}
        }
    }
    st
}

/// Format autorate state as RFC 8259 JSON.
pub fn format_state_json(st: &AutorateStateSnapshot) -> String {
    let mut jw = JsonWriter::with_capacity(256);
    jw.begin_obj();
    jw.kv_bool("running", st.running);
    jw.kv_str("state", &st.state);
    jw.kv_u64("load_pct", st.load_pct as u64);
    jw.kv_u64("ul_load_pct", st.ul_load_pct as u64);
    jw.kv_u64("dl_load_pct", st.dl_load_pct as u64);
    jw.kv_u64("ach_kbps", st.ach_kbps as u64);
    jw.kv_u64("ul_kbps", st.ul_kbps as u64);
    jw.kv_u64("dl_kbps", st.dl_kbps as u64);
    jw.kv_f64("rtt_ms", st.rtt_ms, 1);
    jw.kv_f64("base_ms", st.base_ms, 1);
    jw.kv_f64("delta_ms", st.delta_ms, 1);
    jw.kv_u64("ul_qlen", st.ul_qlen as u64);
    jw.kv_u64("dl_qlen", st.dl_qlen as u64);
    jw.kv_bool("seddr", st.seddr);
    jw.end_obj();
    jw.into_string()
}
