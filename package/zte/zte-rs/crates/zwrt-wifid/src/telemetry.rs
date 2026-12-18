// SPDX-License-Identifier: GPL-2.0-only
//! Unified MT7993 / ZX279133 Wi-Fi 7 + WOE + hostapd telemetry collector and
//! atomic `/run/zwrt/wifi-state.json` exporter.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::realtime_sec;
use zte_sys::sysfs::resolve_path;

use crate::caldata::CaldataReport;
use crate::config::{normalize_mac, WifiConfig};
use crate::ctrl_iface::{list_ctrl_sockets, HostapdCtrlClient, HostapdStation, HostapdStatus};
use crate::hw_tune::{read_aql_status, read_woe_module_state, PhyAqlReport, WoeModuleState};

pub const ZX_WIFI_DEBUGFS: &str = "/sys/kernel/debug/zx279133_wifi";
pub const ZX_WOE_DEBUGFS: &str = "/sys/kernel/debug/zx279133_woe";

/// Parsed header of `/sys/kernel/debug/zx279133_wifi`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZxWifiDebug {
    pub mode: Option<String>,
    pub woe_enabled: Option<bool>,
    pub stas: Option<u64>,
    pub zcam: Option<u64>,
}

/// Per-band WOE hardware offload counters from `/sys/kernel/debug/zx279133_woe`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZxWoeBandStats {
    pub band: u8,
    pub enabled: Option<bool>,
    pub batches: Option<u64>,
    pub hw_free: Option<u64>,
}

/// Per-station WOE hardware offload entry parsed from `phy*/mt76/woe_tx`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WoePeerRecord {
    pub mac: String,
    pub wcid: u64,
    pub band: u8,
    pub sta_hw: u64,
    pub sta_host: u64,
    pub peer_mlo: bool,
    pub link_valid: bool,
    pub link_id: u8,
    pub valid_links: u16,
    pub woe_vport: u16,
}

/// Merged station record combining live `hostapd` `ALL_STA` stats with WOE hardware counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnifiedStation {
    pub mac: String,
    pub iface: String,
    pub aid: u16,
    pub authorized: bool,
    pub he: bool,
    pub eht: bool,
    pub signal_dbm: Option<i32>,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub connected_time_secs: u64,
    pub inactive_msec: u64,
    pub tx_rate_info: Option<String>,
    pub rx_rate_info: Option<String>,
    pub mld_addr: Option<String>,
    pub link_id: Option<u8>,
    // WOE hardware offload overlay
    pub woe_offloaded: bool,
    pub woe_vport: Option<u16>,
    pub woe_wcid: Option<u64>,
    pub woe_hw_packets: u64,
    pub woe_host_packets: u64,
    pub peer_mlo: bool,
}

/// Complete unified Wi-Fi 7 state snapshot exported to `/run/zwrt/wifi-state.json`.
#[derive(Clone, Debug, Default)]
pub struct WifiStateSnapshot {
    pub timestamp: u64,
    pub caldata: Option<CaldataReport>,
    pub zx_wifi: ZxWifiDebug,
    pub woe_bands: Vec<ZxWoeBandStats>,
    pub woe_module: WoeModuleState,
    pub aql_phys: Vec<PhyAqlReport>,
    pub radios: Vec<HostapdStatus>,
    pub stations: Vec<UnifiedStation>,
    pub mlo_enabled: bool,
    pub mlo_ifname: String,
    pub mlo_mld_addr: String,
}

impl WifiStateSnapshot {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_u64("timestamp", self.timestamp);

        w.key_obj("mlo");
        w.kv_bool("enabled", self.mlo_enabled);
        w.kv_str("ifname", &self.mlo_ifname);
        w.kv_str("mld_addr", &self.mlo_mld_addr);
        w.end_obj();

        if let Some(ref cd) = self.caldata {
            w.key("caldata");
            cd.write_json(&mut w);
        } else {
            w.kv_null("caldata");
        }

        w.key_obj("zx279133_wifi");
        w.kv_opt_str("mode", self.zx_wifi.mode.as_deref());
        match self.zx_wifi.woe_enabled {
            Some(b) => w.kv_bool("woe_enabled", b),
            None => w.kv_null("woe_enabled"),
        }
        match self.zx_wifi.stas {
            Some(v) => w.kv_u64("stas", v),
            None => w.kv_null("stas"),
        }
        match self.zx_wifi.zcam {
            Some(v) => w.kv_u64("zcam", v),
            None => w.kv_null("zcam"),
        }
        w.key_arr("woe_bands");
        for b in &self.woe_bands {
            w.begin_obj();
            w.kv_u64("band", b.band as u64);
            match b.enabled {
                Some(en) => w.kv_bool("enabled", en),
                None => w.kv_null("enabled"),
            }
            match b.batches {
                Some(v) => w.kv_u64("batches", v),
                None => w.kv_null("batches"),
            }
            match b.hw_free {
                Some(v) => w.kv_u64("hw_free", v),
                None => w.kv_null("hw_free"),
            }
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();

        w.key("woe_module");
        self.woe_module.write_json(&mut w);

        w.key_arr("aql");
        for p in &self.aql_phys {
            w.begin_obj();
            w.kv_str("phy", &p.phy);
            match p.current_threshold {
                Some(v) => w.kv_u64("threshold_us", v as u64),
                None => w.kv_null("threshold_us"),
            }
            w.kv_opt_str("txq_limit", p.current_txq_limit.as_deref());
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("radios");
        for r in &self.radios {
            w.begin_obj();
            w.kv_str("interface", &r.interface);
            w.kv_str("state", &r.state);
            w.kv_str("phy", &r.phy);
            w.kv_u64("freq_mhz", r.freq_mhz as u64);
            w.kv_u64("channel", r.channel as u64);
            w.kv_i64("secondary_channel", r.secondary_channel as i64);
            w.kv_u64("vht_oper_chwidth", r.vht_oper_chwidth as u64);
            match r.eht_oper_chwidth {
                Some(v) => w.kv_u64("eht_oper_chwidth", v as u64),
                None => w.kv_null("eht_oper_chwidth"),
            }
            w.kv_str("bssid", &r.bssid);
            w.kv_str("ssid", &r.ssid);
            w.kv_u64("num_sta", r.num_sta as u64);
            w.kv_opt_str("mld_addr", r.mld_addr.as_deref());
            match r.link_id {
                Some(id) => w.kv_u64("link_id", id as u64),
                None => w.kv_null("link_id"),
            }
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("stations");
        for s in &self.stations {
            w.begin_obj();
            w.kv_str("mac", &s.mac);
            w.kv_str("interface", &s.iface);
            w.kv_u64("aid", s.aid as u64);
            w.kv_bool("authorized", s.authorized);
            w.kv_bool("he", s.he);
            w.kv_bool("eht", s.eht);
            match s.signal_dbm {
                Some(sig) => w.kv_i64("signal_dbm", sig as i64),
                None => w.kv_null("signal_dbm"),
            }
            w.kv_u64("rx_packets", s.rx_packets);
            w.kv_u64("tx_packets", s.tx_packets);
            w.kv_u64("rx_bytes", s.rx_bytes);
            w.kv_u64("tx_bytes", s.tx_bytes);
            w.kv_u64("connected_time_secs", s.connected_time_secs);
            w.kv_u64("inactive_msec", s.inactive_msec);
            w.kv_opt_str("tx_rate_info", s.tx_rate_info.as_deref());
            w.kv_opt_str("rx_rate_info", s.rx_rate_info.as_deref());
            w.kv_opt_str("mld_addr", s.mld_addr.as_deref());
            match s.link_id {
                Some(id) => w.kv_u64("link_id", id as u64),
                None => w.kv_null("link_id"),
            }
            w.kv_bool("woe_offloaded", s.woe_offloaded);
            match s.woe_vport {
                Some(vp) => w.kv_u64("woe_vport", vp as u64),
                None => w.kv_null("woe_vport"),
            }
            match s.woe_wcid {
                Some(wc) => w.kv_u64("woe_wcid", wc),
                None => w.kv_null("woe_wcid"),
            }
            w.kv_u64("woe_hw_packets", s.woe_hw_packets);
            w.kv_u64("woe_host_packets", s.woe_host_packets);
            w.kv_bool("peer_mlo", s.peer_mlo);
            w.end_obj();
        }
        w.end_arr();

        w.kv_u64("station_count", self.stations.len() as u64);
        w.end_obj();
        w.into_string()
    }
}

/// Pure parser for `/sys/kernel/debug/zx279133_wifi`.
pub fn parse_zx279133_wifi(text: &str) -> ZxWifiDebug {
    let mut out = ZxWifiDebug::default();
    let Some(first_line) = text.lines().next() else {
        return out;
    };
    for tok in first_line.split_ascii_whitespace() {
        if let Some(rest) = tok.strip_prefix("stas=") {
            if let Some((stas_s, after)) = rest.split_once("(zcam=") {
                if let Some((zcam_s, _)) = after.split_once([',', ')']) {
                    out.stas = stas_s.parse().ok();
                    out.zcam = zcam_s.parse().ok();
                }
            } else {
                out.stas = rest.parse().ok();
            }
        } else if let Some((k, v)) = tok.split_once('=') {
            match k {
                "mode" => out.mode = Some(v.to_string()),
                "woe_enabled" => {
                    out.woe_enabled = match v {
                        "1" => Some(true),
                        "0" => Some(false),
                        _ => None,
                    };
                }
                _ => {}
            }
        }
    }
    out
}

/// Pure parser for `/sys/kernel/debug/zx279133_woe`.
pub fn parse_zx279133_woe(text: &str) -> Vec<ZxWoeBandStats> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut toks = line.split_ascii_whitespace();
        let Some(first) = toks.next() else {
            continue;
        };
        let band = match first {
            "woe0:" => 0u8,
            "woe1:" => 1u8,
            _ => continue,
        };
        let mut row = ZxWoeBandStats {
            band,
            ..Default::default()
        };
        for tok in toks {
            if let Some((k, v)) = tok.split_once('=') {
                match k {
                    "en" => {
                        row.enabled = match v {
                            "1" => Some(true),
                            "0" => Some(false),
                            _ => None,
                        };
                    }
                    "batches" => row.batches = v.parse().ok(),
                    "hw_free" => row.hw_free = v.parse().ok(),
                    _ => {}
                }
            }
        }
        out.push(row);
    }
    out
}

/// Pure parser for `/sys/kernel/debug/ieee80211/phy*/mt76/woe_tx` per-STA offload rows.
pub fn parse_woe_tx_peers(text: &str) -> Vec<WoePeerRecord> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let toks: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        let Some(mac) = toks.first().and_then(|t| normalize_mac(t)) else {
            continue;
        };
        let mut rec = WoePeerRecord {
            mac,
            ..Default::default()
        };
        for tok in &toks[1..] {
            if let Some((k, v)) = tok.split_once('=') {
                match k {
                    "wcid" => rec.wcid = v.parse().unwrap_or(0),
                    "band" => rec.band = v.parse().unwrap_or(0),
                    "sta_hw" => rec.sta_hw = v.parse().unwrap_or(0),
                    "sta_host" => rec.sta_host = v.parse().unwrap_or(0),
                    "peer_mlo" => rec.peer_mlo = v == "1",
                    "link_valid" => rec.link_valid = v == "1",
                    "link_id" => rec.link_id = v.parse().unwrap_or(0),
                    "valid_links" => rec.valid_links = v.parse().unwrap_or(0),
                    "woe_vport" => rec.woe_vport = v.parse().unwrap_or(0),
                    _ => {}
                }
            }
        }
        out.push(rec);
    }
    out
}

/// Merge `hostapd` `ALL_STA` entries with kernel WOE per-STA counters by MAC address.
pub fn merge_stations(
    hostapd_stas: Vec<HostapdStation>,
    woe_peers: &[WoePeerRecord],
) -> Vec<UnifiedStation> {
    let mut woe_by_mac: BTreeMap<String, &WoePeerRecord> = BTreeMap::new();
    for p in woe_peers {
        // Prefer active WOE vport entry when a multi-link peer has two rows
        woe_by_mac
            .entry(p.mac.clone())
            .and_modify(|cur| {
                if p.woe_vport != 0 && cur.woe_vport == 0 {
                    *cur = p;
                }
            })
            .or_insert(p);
    }

    let mut out = Vec::with_capacity(hostapd_stas.len());
    for st in hostapd_stas {
        let lookup_mac = st.mld_addr.as_deref().unwrap_or(&st.mac);
        let woe = woe_by_mac.get(&st.mac).or_else(|| woe_by_mac.get(lookup_mac));
        let (woe_offloaded, woe_vport, woe_wcid, woe_hw, woe_host, peer_mlo) = match woe {
            Some(p) => (
                p.woe_vport != 0 || p.sta_hw > 0,
                if p.woe_vport != 0 {
                    Some(p.woe_vport)
                } else {
                    None
                },
                Some(p.wcid),
                p.sta_hw,
                p.sta_host,
                p.peer_mlo,
            ),
            None => (false, None, None, 0, 0, st.mld_addr.is_some()),
        };

        out.push(UnifiedStation {
            mac: st.mac,
            iface: st.iface,
            aid: st.aid,
            authorized: st.authorized,
            he: st.he,
            eht: st.eht,
            signal_dbm: st.signal_dbm,
            rx_packets: st.rx_packets,
            tx_packets: st.tx_packets,
            rx_bytes: st.rx_bytes,
            tx_bytes: st.tx_bytes,
            connected_time_secs: st.connected_time_secs,
            inactive_msec: st.inactive_msec,
            tx_rate_info: st.tx_rate_info,
            rx_rate_info: st.rx_rate_info,
            mld_addr: st.mld_addr,
            link_id: st.link_id,
            woe_offloaded,
            woe_vport,
            woe_wcid,
            woe_hw_packets: woe_hw,
            woe_host_packets: woe_host,
            peer_mlo,
        });
    }
    out
}

/// Collect unified telemetry from debugfs (`/sys/kernel/debug/zx279133_wifi`, `zx279133_woe`,
/// `phy*/mt76/woe_tx`, AQL) and direct `hostapd` `ctrl_iface` sockets.
pub fn collect_telemetry(
    cfg: &WifiConfig,
    caldata: Option<CaldataReport>,
    debugfs_ieee80211_override: Option<&Path>,
) -> WifiStateSnapshot {
    let zx_wifi = fs::read_to_string(resolve_path(ZX_WIFI_DEBUGFS))
        .map(|t| parse_zx279133_wifi(&t))
        .unwrap_or_default();
    let woe_bands = fs::read_to_string(resolve_path(ZX_WOE_DEBUGFS))
        .map(|t| parse_zx279133_woe(&t))
        .unwrap_or_default();

    let ieee_root: PathBuf = debugfs_ieee80211_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_path("/sys/kernel/debug/ieee80211"));
    let mut woe_peers = Vec::new();
    if let Ok(rd) = fs::read_dir(&ieee_root) {
        for entry in rd.flatten() {
            let p = entry.path().join("mt76/woe_tx");
            if let Ok(txt) = fs::read_to_string(&p) {
                woe_peers.extend(parse_woe_tx_peers(&txt));
            }
        }
    }

    let ctrl_dir = Path::new(&cfg.ctrl_dir);
    let mut radios = Vec::new();
    let mut hostapd_stas = Vec::new();
    for iface in list_ctrl_sockets(ctrl_dir) {
        if let Ok(client) = HostapdCtrlClient::connect(ctrl_dir, &iface) {
            if let Ok(st) = client.status() {
                radios.push(st);
            }
            if let Ok(stas) = client.all_sta() {
                hostapd_stas.extend(stas);
            }
        }
    }

    let stations = merge_stations(hostapd_stas, &woe_peers);

    WifiStateSnapshot {
        timestamp: realtime_sec(),
        caldata,
        zx_wifi,
        woe_bands,
        woe_module: read_woe_module_state(None, None),
        aql_phys: read_aql_status(debugfs_ieee80211_override),
        radios,
        stations,
        mlo_enabled: cfg.mlo.enabled,
        mlo_ifname: cfg.mlo.ifname.clone(),
        mlo_mld_addr: cfg.mlo.mld_addr.clone(),
    }
}

/// Atomically write unified Wi-Fi 7 telemetry JSON to `/run/zwrt/wifi-state.json`.
pub fn write_state_json(path: &Path, snap: &WifiStateSnapshot) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, snap.to_json())?;
    fs::rename(&tmp, path)
}
