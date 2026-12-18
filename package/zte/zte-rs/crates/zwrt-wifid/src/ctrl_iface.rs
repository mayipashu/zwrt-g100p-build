// SPDX-License-Identifier: GPL-2.0-only
//! Direct `hostapd` Unix `ctrl_iface` client (`AF_UNIX` `SOCK_DGRAM`, zero shell calls!).
//!
//! Uses a unique per-connection client socket path with `0600` permissions and RAII cleanup,
//! skipping unsolicited `<N>` event messages per `wpa_ctrl_request()` semantics.
//! Supports `PING`, `STATUS`, `ALL_STA` (and `STA-FIRST`/`STA-NEXT`), `BSS_TM_REQ`,
//! `RELOAD`, `CHAN_SWITCH`, `DISASSOCIATE`, and `DEAUTHENTICATE`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::config::{
    compute_5g_center_seg0, freq_mhz_to_band_channel, normalize_mac, Band, ChannelWidth,
};

static CLIENT_SEQ: AtomicU64 = AtomicU64::new(1);

const DEFAULT_TIMEOUT_MS: u64 = 2000;
const RECV_BUF_SIZE: usize = 65_536;

/// Parsed response to `hostapd` `STATUS` command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostapdStatus {
    pub interface: String,
    pub state: String,
    pub phy: String,
    pub freq_mhz: u32,
    pub channel: u16,
    pub secondary_channel: i8,
    pub vht_oper_chwidth: u8,
    pub eht_oper_chwidth: Option<u8>,
    pub bssid: String,
    pub ssid: String,
    pub num_sta: u32,
    pub mld_addr: Option<String>,
    pub link_id: Option<u8>,
    pub raw: BTreeMap<String, String>,
}

/// Parsed per-station record from `hostapd` `ALL_STA` or `STA-FIRST`/`STA-NEXT`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostapdStation {
    pub mac: String,
    pub iface: String,
    pub aid: u16,
    pub flags: String,
    pub authorized: bool,
    pub wmm: bool,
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
}

/// 802.11v `BSS_TM_REQ` steering payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BssTmRequest {
    pub sta_mac: String,
    pub preferred_candidate: bool,
    pub abridged: bool,
    pub disassoc_imminent: bool,
    pub disassoc_timer: u16,
    pub valid_int: u16,
    /// Neighbor report tuples formatted as `<bssid>,<bssid_info>,<op_class>,<channel>,<phy_type>`.
    pub neighbors: Vec<String>,
}

/// Validated `CHAN_SWITCH` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChanSwitchRequest {
    pub cs_count: u8,
    pub freq_mhz: u32,
    pub width_mhz: u16,
    pub blocktx: bool,
}

impl ChanSwitchRequest {
    /// Format and validate the exact `hostapd` `CHAN_SWITCH` command string,
    /// strictly enforcing 2.4 GHz `<= 40 MHz` and valid 5 GHz center frequencies.
    pub fn to_command(&self) -> Result<String, String> {
        let Some((band, ch)) = freq_mhz_to_band_channel(self.freq_mhz) else {
            return Err(format!(
                "invalid Wi-Fi frequency {} MHz (not a standard 2.4/5 GHz channel)",
                self.freq_mhz
            ));
        };
        let count = self.cs_count.max(1);
        let mut cmd = format!("CHAN_SWITCH {count} {}", self.freq_mhz);

        match band {
            Band::Band2G => {
                if self.width_mhz > 40 || (self.width_mhz != 20 && self.width_mhz != 40) {
                    return Err(format!(
                        "2.4 GHz channel switch rejected: illegal width {} MHz (strictly capped <= 40 MHz)",
                        self.width_mhz
                    ));
                }
                if self.width_mhz == 40 {
                    let sec_off = if ch <= 7 { 1 } else { -1 };
                    let cf1 = (self.freq_mhz as i32) + sec_off * 10;
                    cmd.push_str(&format!(
                        " sec_channel_offset={sec_off} center_freq1={cf1} bandwidth=40 ht he eht"
                    ));
                } else {
                    cmd.push_str(" bandwidth=20 ht he eht");
                }
            }
            Band::Band5G => {
                let width = match self.width_mhz {
                    20 => ChannelWidth::Mhz20,
                    40 => ChannelWidth::Mhz40,
                    80 => ChannelWidth::Mhz80,
                    160 => ChannelWidth::Mhz160,
                    other => {
                        return Err(format!(
                            "5 GHz channel switch rejected: unsupported width {other} MHz"
                        ));
                    }
                };
                let Some(seg0) = compute_5g_center_seg0(ch, width) else {
                    return Err(format!(
                        "5 GHz channel {ch} cannot operate at {} MHz width",
                        self.width_mhz
                    ));
                };
                let cf1 = 5000u32 + (seg0 as u32) * 5;
                let sec_off = if width == ChannelWidth::Mhz20 {
                    0
                } else if matches!(
                    ch,
                    36 | 44 | 52 | 60 | 100 | 108 | 116 | 124 | 132 | 140 | 149 | 157
                ) {
                    1
                } else {
                    -1
                };
                cmd.push_str(&format!(" center_freq1={cf1} bandwidth={}", self.width_mhz));
                if sec_off != 0 {
                    cmd.push_str(&format!(" sec_channel_offset={sec_off}"));
                }
                cmd.push_str(" ht vht he eht");
            }
        }

        if self.blocktx {
            cmd.push_str(" blocktx");
        }
        Ok(cmd)
    }
}

/// Direct `AF_UNIX` `SOCK_DGRAM` connection to a single `hostapd` control interface socket.
pub struct HostapdCtrlClient {
    sock: UnixDatagram,
    local_path: PathBuf,
    iface: String,
    timeout: Duration,
}

impl Drop for HostapdCtrlClient {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.local_path);
    }
}

impl HostapdCtrlClient {
    /// Open a direct `AF_UNIX` `SOCK_DGRAM` connection to `<ctrl_dir>/<iface>` using a unique
    /// client socket path (zero shell calls).
    pub fn connect(ctrl_dir: &Path, iface: &str) -> Result<Self, String> {
        Self::connect_with_timeout(ctrl_dir, iface, Duration::from_millis(DEFAULT_TIMEOUT_MS))
    }

    pub fn connect_with_timeout(
        ctrl_dir: &Path,
        iface: &str,
        timeout: Duration,
    ) -> Result<Self, String> {
        let server_path = ctrl_dir.join(iface);
        if !server_path.exists() {
            return Err(format!(
                "hostapd ctrl_iface socket not found: {}",
                server_path.display()
            ));
        }

        let seq = CLIENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let local_path = std::env::temp_dir().join(format!("zwrt-wifid-ctrl-{pid}-{seq}.sock"));
        let _ = fs::remove_file(&local_path);

        let sock = UnixDatagram::bind(&local_path).map_err(|e| {
            format!(
                "failed to bind client AF_UNIX socket '{}': {e}",
                local_path.display()
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&local_path, fs::Permissions::from_mode(0o600));
        }

        if let Err(e) = sock.connect(&server_path) {
            let _ = fs::remove_file(&local_path);
            return Err(format!(
                "failed to connect to hostapd ctrl_iface '{}': {e}",
                server_path.display()
            ));
        }
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));

        Ok(Self {
            sock,
            local_path,
            iface: iface.to_string(),
            timeout,
        })
    }

    /// Client socket path (useful for verifying RAII cleanup in tests).
    pub fn local_socket_path(&self) -> &Path {
        &self.local_path
    }

    /// Send a raw command over `AF_UNIX` `SOCK_DGRAM` and return the synchronous response,
    /// transparently skipping any unsolicited `<N>...` event frames.
    pub fn request(&self, cmd: &str) -> Result<String, String> {
        self.sock
            .send(cmd.as_bytes())
            .map_err(|e| format!("ctrl_iface send '{cmd}' failed: {e}"))?;

        let deadline = Instant::now() + self.timeout;
        let mut buf = vec![0u8; RECV_BUF_SIZE];

        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(format!("ctrl_iface timeout waiting for reply to '{cmd}'"));
            }
            let remaining = deadline.saturating_duration_since(now);
            let _ = self.sock.set_read_timeout(Some(remaining));

            match self.sock.recv(&mut buf) {
                Ok(n) => {
                    let reply = String::from_utf8_lossy(&buf[..n]).into_owned();
                    // hostapd/wpa_supplicant unsolicited events begin with `<level>` (e.g. `<3>AP-STA-CONNECTED ...`)
                    if is_unsolicited_event(&reply) {
                        continue;
                    }
                    return Ok(reply);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(format!("ctrl_iface recv for '{cmd}' failed: {e}"));
                }
            }
        }
    }

    pub fn ping(&self) -> Result<bool, String> {
        let rep = self.request("PING")?;
        Ok(rep.trim() == "PONG")
    }

    pub fn status(&self) -> Result<HostapdStatus, String> {
        let rep = self.request("STATUS")?;
        Ok(parse_hostapd_status(&self.iface, &rep))
    }

    pub fn all_sta(&self) -> Result<Vec<HostapdStation>, String> {
        let rep = self.request("ALL_STA")?;
        if rep.trim().is_empty() {
            return Ok(Vec::new());
        }
        if rep.trim() == "FAIL" || rep.trim().starts_with("UNKNOWN COMMAND") {
            return self.all_sta_paginated();
        }
        Ok(parse_all_sta(&self.iface, &rep))
    }

    fn all_sta_paginated(&self) -> Result<Vec<HostapdStation>, String> {
        let mut out = Vec::new();
        let first = self.request("STA-FIRST")?;
        let mut cur = parse_single_sta_block(&self.iface, &first);
        let mut guard = 0usize;
        while let Some(sta) = cur {
            let mac = sta.mac.clone();
            out.push(sta);
            guard += 1;
            if guard >= 512 {
                break;
            }
            let next_raw = self.request(&format!("STA-NEXT {mac}"))?;
            if next_raw.trim().is_empty() || next_raw.trim() == "FAIL" {
                break;
            }
            cur = parse_single_sta_block(&self.iface, &next_raw);
        }
        Ok(out)
    }

    pub fn bss_tm_req(&self, req: &BssTmRequest) -> Result<String, String> {
        let mac = normalize_mac(&req.sta_mac)
            .ok_or_else(|| format!("BSS_TM_REQ: invalid station MAC '{}'", req.sta_mac))?;
        let mut cmd = format!(
            "BSS_TM_REQ {mac} pref={} abridged={} disassoc_imminent={} disassoc_timer={} valid_int={}",
            if req.preferred_candidate { 1 } else { 0 },
            if req.abridged { 1 } else { 0 },
            if req.disassoc_imminent { 1 } else { 0 },
            req.disassoc_timer,
            req.valid_int.max(1)
        );
        for nbr in &req.neighbors {
            if nbr.bytes().any(|b| b < 0x20 || b == b' ') {
                return Err(format!("BSS_TM_REQ: invalid neighbor token '{nbr}'"));
            }
            cmd.push_str(" neighbor=");
            cmd.push_str(nbr);
        }
        let rep = self.request(&cmd)?;
        if rep.trim().starts_with("FAIL") {
            return Err(format!("hostapd rejected BSS_TM_REQ: {}", rep.trim()));
        }
        Ok(rep.trim().to_string())
    }

    pub fn reload(&self) -> Result<(), String> {
        let rep = self.request("RELOAD")?;
        if rep.trim() == "OK" {
            Ok(())
        } else {
            Err(format!("hostapd RELOAD failed: {}", rep.trim()))
        }
    }

    pub fn chan_switch(&self, req: &ChanSwitchRequest) -> Result<(), String> {
        let cmd = req.to_command()?;
        let rep = self.request(&cmd)?;
        if rep.trim() == "OK" {
            Ok(())
        } else {
            Err(format!("hostapd CHAN_SWITCH failed: {}", rep.trim()))
        }
    }

    pub fn disassociate(&self, sta_mac: &str, reason: u16) -> Result<(), String> {
        let mac = normalize_mac(sta_mac)
            .ok_or_else(|| format!("DISASSOCIATE: invalid station MAC '{sta_mac}'"))?;
        let cmd = if reason > 0 {
            format!("DISASSOCIATE {mac} reason={reason}")
        } else {
            format!("DISASSOCIATE {mac}")
        };
        let rep = self.request(&cmd)?;
        if rep.trim() == "OK" {
            Ok(())
        } else {
            Err(format!("hostapd DISASSOCIATE failed: {}", rep.trim()))
        }
    }

    pub fn deauthenticate(&self, sta_mac: &str, reason: u16) -> Result<(), String> {
        let mac = normalize_mac(sta_mac)
            .ok_or_else(|| format!("DEAUTHENTICATE: invalid station MAC '{sta_mac}'"))?;
        let cmd = if reason > 0 {
            format!("DEAUTHENTICATE {mac} reason={reason}")
        } else {
            format!("DEAUTHENTICATE {mac}")
        };
        let rep = self.request(&cmd)?;
        if rep.trim() == "OK" {
            Ok(())
        } else {
            Err(format!("hostapd DEAUTHENTICATE failed: {}", rep.trim()))
        }
    }
}

/// Discover active `hostapd` control sockets inside `ctrl_dir` (e.g., `/var/run/hostapd`).
pub fn list_ctrl_sockets(ctrl_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(ctrl_dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name == "global" || name.starts_with('.') {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if let Ok(ft) = entry.file_type() {
                if ft.is_socket() {
                    out.push(name.to_string());
                }
            }
        }
    }
    out.sort();
    out
}

fn is_unsolicited_event(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0] == b'<' && b[1].is_ascii_digit() && b[2] == b'>'
}

/// Pure parser for `hostapd` `STATUS` key=value output.
pub fn parse_hostapd_status(iface: &str, text: &str) -> HostapdStatus {
    let mut st = HostapdStatus {
        interface: iface.to_string(),
        ..Default::default()
    };

    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        st.raw.insert(k.to_string(), v.to_string());
        match k {
            "state" => st.state = v.to_string(),
            "phy" => st.phy = v.to_string(),
            "freq" => st.freq_mhz = v.parse().unwrap_or(0),
            "channel" => st.channel = v.parse().unwrap_or(0),
            "secondary_channel" => st.secondary_channel = v.parse().unwrap_or(0),
            "vht_oper_chwidth" => st.vht_oper_chwidth = v.parse().unwrap_or(0),
            "eht_oper_chwidth" => st.eht_oper_chwidth = v.parse().ok(),
            "bssid[0]" => st.bssid = v.to_ascii_lowercase(),
            "ssid[0]" => st.ssid = v.to_string(),
            "num_sta[0]" => st.num_sta = v.parse().unwrap_or(0),
            "mld_addr" | "mld_addr[0]" => st.mld_addr = normalize_mac(v),
            "link_id" | "mld_link_id" => st.link_id = v.parse().ok(),
            _ => {}
        }
    }
    st
}

/// Pure parser for multi-station `ALL_STA` output.
pub fn parse_all_sta(iface: &str, text: &str) -> Vec<HostapdStation> {
    let mut out = Vec::new();
    let mut cur: Option<HostapdStation> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if !line.contains('=') {
            if let Some(mac) = normalize_mac(line) {
                if let Some(prev) = cur.take() {
                    out.push(prev);
                }
                cur = Some(HostapdStation {
                    mac,
                    iface: iface.to_string(),
                    ..Default::default()
                });
                continue;
            }
        }
        if let Some(sta) = cur.as_mut() {
            apply_sta_kv(sta, line);
        }
    }
    if let Some(last) = cur {
        out.push(last);
    }
    out
}

fn parse_single_sta_block(iface: &str, text: &str) -> Option<HostapdStation> {
    parse_all_sta(iface, text).into_iter().next()
}

fn apply_sta_kv(sta: &mut HostapdStation, line: &str) {
    let Some((k, v)) = line.split_once('=') else {
        return;
    };
    let k = k.trim();
    let v = v.trim();
    match k {
        "aid" => sta.aid = v.parse().unwrap_or(0),
        "flags" => {
            sta.flags = v.to_string();
            sta.authorized = v.contains("[AUTHORIZED]");
            sta.wmm = v.contains("[WMM]");
            sta.he = v.contains("[HE]");
            sta.eht = v.contains("[EHT]");
        }
        "signal" => sta.signal_dbm = v.parse().ok(),
        "rx_packets" => sta.rx_packets = v.parse().unwrap_or(0),
        "tx_packets" => sta.tx_packets = v.parse().unwrap_or(0),
        "rx_bytes" => sta.rx_bytes = v.parse().unwrap_or(0),
        "tx_bytes" => sta.tx_bytes = v.parse().unwrap_or(0),
        "connected_time" => sta.connected_time_secs = v.parse().unwrap_or(0),
        "inactive_msec" => sta.inactive_msec = v.parse().unwrap_or(0),
        "tx_rate_info" => sta.tx_rate_info = Some(v.to_string()),
        "rx_rate_info" => sta.rx_rate_info = Some(v.to_string()),
        "mld_addr" => sta.mld_addr = normalize_mac(v),
        "link_id" | "mld_link_id" => sta.link_id = v.parse().ok(),
        _ => {}
    }
}
