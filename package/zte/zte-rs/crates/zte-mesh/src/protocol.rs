// SPDX-License-Identifier: GPL-2.0-only
//! Zero-cloud authenticated & encrypted Mesh peer sync protocol:
//! - UDP discovery & heartbeat beacons (`ZMSH` v2, HMAC-SHA-256 + 16B replay nonce)
//! - TCP Master -> Slave encrypted configuration sync (SSID, PSK, VLAN, Guest network,
//!   802.11r mobility domain & R0KH/R1KH keys) protected by SHA-256-CTR + HMAC-SHA-256

use crate::crypto::{
    bytes_to_hex, ct_eq, generate_nonce, hex_to_bytes, hmac_sha256, open_payload, seal_payload,
    secure_zero, ReplayGuard,
};
use crate::topology::{
    BackhaulType, ClientSnapshot, MeshPeer, NodeModel, NodeRole, RadioNode,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

pub const MESH_MAGIC: [u8; 4] = *b"ZMSH";
pub const MESH_PROTO_VERSION: u8 = 2;
pub const DEFAULT_UDP_PORT: u16 = 19051;
pub const DEFAULT_TCP_PORT: u16 = 19052;
pub const MAX_FRAME_PAYLOAD: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Heartbeat = 1,
    PairRequest = 2,
    PairAck = 3,
    ConfigSyncPush = 4,
    ConfigSyncAck = 5,
    ElectionClaim = 6,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Heartbeat),
            2 => Some(Self::PairRequest),
            3 => Some(Self::PairAck),
            4 => Some(Self::ConfigSyncPush),
            5 => Some(Self::ConfigSyncAck),
            6 => Some(Self::ElectionClaim),
            _ => None,
        }
    }
}

/// 802.11r Fast Transition R0KH / R1KH key holder entry (per-peer unique keys, never hardcoded).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtKeyHolder {
    pub bssid: [u8; 6],
    pub nas_id: String,
    pub key_hex: String, // 32 hex chars (128-bit) or 64 hex chars (256-bit)
}

/// Complete Wi-Fi & Mesh configuration bundle synced from Master -> Slave over encrypted TCP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshConfigBundle {
    pub config_version: u64,
    pub ssid: String,
    pub psk: String,
    pub vlan_id: u16,
    pub guest_enabled: bool,
    pub guest_ssid: String,
    pub guest_psk: String,
    pub guest_vlan_id: u16,
    /// 802.11r Fast Transition (default `false` to protect Wi-Fi 7 MLO on `zte-mld0`).
    pub ft_enabled: bool,
    pub mobility_domain: [u8; 2],
    pub r0kh_list: Vec<FtKeyHolder>,
    pub r1kh_list: Vec<FtKeyHolder>,
    pub roam_profile: String,
}

impl Default for MeshConfigBundle {
    fn default() -> Self {
        Self {
            config_version: 1,
            ssid: String::from("ZWRT-WiFi7"),
            psk: String::new(),
            vlan_id: 1,
            guest_enabled: false,
            guest_ssid: String::from("ZWRT-Guest"),
            guest_psk: String::new(),
            guest_vlan_id: 100,
            ft_enabled: false,
            mobility_domain: [0x4f, 0x57],
            r0kh_list: Vec::new(),
            r1kh_list: Vec::new(),
            roam_profile: String::from("balanced"),
        }
    }
}

impl Drop for MeshConfigBundle {
    fn drop(&mut self) {
        // SAFETY: zeroing owned UTF-8 strings before drop (valid UTF-8 NUL bytes).
        unsafe {
            secure_zero(self.psk.as_bytes_mut());
            secure_zero(self.guest_psk.as_bytes_mut());
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtoError {
    BadMagic,
    UnsupportedVersion(u8),
    Truncated,
    InvalidMsgType(u8),
    AuthFailed,
    ReplayDetected,
    PayloadTooLarge,
    MalformedPayload,
    Io(String),
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMagic => f.write_str("bad ZMSH magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version {v}"),
            Self::Truncated => f.write_str("truncated frame"),
            Self::InvalidMsgType(t) => write!(f, "invalid msg type {t}"),
            Self::AuthFailed => f.write_str("HMAC-SHA256 authentication failed"),
            Self::ReplayDetected => f.write_str("replayed or out-of-window nonce"),
            Self::PayloadTooLarge => f.write_str("payload exceeds limit"),
            Self::MalformedPayload => f.write_str("malformed payload"),
            Self::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

// --- Binary TLV / Length-prefixed encoding helpers ---

fn put_str(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let len = b.len().min(u16::MAX as usize) as u16;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&b[..len as usize]);
}

fn take_u8(cur: &mut &[u8]) -> Option<u8> {
    let (&v, rest) = cur.split_first()?;
    *cur = rest;
    Some(v)
}

fn take_u16(cur: &mut &[u8]) -> Option<u16> {
    if cur.len() < 2 {
        return None;
    }
    let v = u16::from_be_bytes([cur[0], cur[1]]);
    *cur = &cur[2..];
    Some(v)
}

fn take_u32(cur: &mut &[u8]) -> Option<u32> {
    if cur.len() < 4 {
        return None;
    }
    let v = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Some(v)
}

fn take_u64(cur: &mut &[u8]) -> Option<u64> {
    if cur.len() < 8 {
        return None;
    }
    let v = u64::from_be_bytes([
        cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7],
    ]);
    *cur = &cur[8..];
    Some(v)
}

fn take_i16(cur: &mut &[u8]) -> Option<i16> {
    take_u16(cur).map(|v| v as i16)
}

fn take_bytes<'a>(cur: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if cur.len() < n {
        return None;
    }
    let (head, rest) = cur.split_at(n);
    *cur = rest;
    Some(head)
}

fn take_str(cur: &mut &[u8]) -> Option<String> {
    let len = take_u16(cur)? as usize;
    let bytes = take_bytes(cur, len)?;
    std::str::from_utf8(bytes).ok().map(|s| s.to_string())
}

impl MeshConfigBundle {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.config_version.to_be_bytes());
        put_str(&mut out, &self.ssid);
        put_str(&mut out, &self.psk);
        out.extend_from_slice(&self.vlan_id.to_be_bytes());
        out.push(u8::from(self.guest_enabled));
        put_str(&mut out, &self.guest_ssid);
        put_str(&mut out, &self.guest_psk);
        out.extend_from_slice(&self.guest_vlan_id.to_be_bytes());
        out.push(u8::from(self.ft_enabled));
        out.extend_from_slice(&self.mobility_domain);

        out.extend_from_slice(&(self.r0kh_list.len().min(64) as u16).to_be_bytes());
        for kh in self.r0kh_list.iter().take(64) {
            out.extend_from_slice(&kh.bssid);
            put_str(&mut out, &kh.nas_id);
            put_str(&mut out, &kh.key_hex);
        }
        out.extend_from_slice(&(self.r1kh_list.len().min(64) as u16).to_be_bytes());
        for kh in self.r1kh_list.iter().take(64) {
            out.extend_from_slice(&kh.bssid);
            put_str(&mut out, &kh.nas_id);
            put_str(&mut out, &kh.key_hex);
        }
        put_str(&mut out, &self.roam_profile);
        out
    }

    pub fn decode(mut raw: &[u8]) -> Result<Self, ProtoError> {
        let config_version = take_u64(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let ssid = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let psk = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let vlan_id = take_u16(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let guest_enabled = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)? != 0;
        let guest_ssid = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let guest_psk = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let guest_vlan_id = take_u16(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let ft_enabled = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)? != 0;
        let md_bytes = take_bytes(&mut raw, 2).ok_or(ProtoError::MalformedPayload)?;
        let mobility_domain = [md_bytes[0], md_bytes[1]];

        let r0_cnt = take_u16(&mut raw).ok_or(ProtoError::MalformedPayload)? as usize;
        if r0_cnt > 64 {
            return Err(ProtoError::MalformedPayload);
        }
        let mut r0kh_list = Vec::with_capacity(r0_cnt);
        for _ in 0..r0_cnt {
            let b = take_bytes(&mut raw, 6).ok_or(ProtoError::MalformedPayload)?;
            let mut bssid = [0u8; 6];
            bssid.copy_from_slice(b);
            let nas_id = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let key_hex = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            r0kh_list.push(FtKeyHolder {
                bssid,
                nas_id,
                key_hex,
            });
        }

        let r1_cnt = take_u16(&mut raw).ok_or(ProtoError::MalformedPayload)? as usize;
        if r1_cnt > 64 {
            return Err(ProtoError::MalformedPayload);
        }
        let mut r1kh_list = Vec::with_capacity(r1_cnt);
        for _ in 0..r1_cnt {
            let b = take_bytes(&mut raw, 6).ok_or(ProtoError::MalformedPayload)?;
            let mut bssid = [0u8; 6];
            bssid.copy_from_slice(b);
            let nas_id = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let key_hex = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            r1kh_list.push(FtKeyHolder {
                bssid,
                nas_id,
                key_hex,
            });
        }

        let roam_profile = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        Ok(Self {
            config_version,
            ssid,
            psk,
            vlan_id,
            guest_enabled,
            guest_ssid,
            guest_psk,
            guest_vlan_id,
            ft_enabled,
            mobility_domain,
            r0kh_list,
            r1kh_list,
            roam_profile,
        })
    }
}

/// Wire payload for UDP discovery & heartbeat beacons.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatPayload {
    pub node_id: String,
    pub hostname: String,
    pub model: NodeModel,
    pub role: NodeRole,
    pub ha_priority: u16,
    pub election_term: u64,
    pub tcp_sync_port: u16,
    pub backhaul_type: BackhaulType,
    pub backhaul_speed_mbps: u32,
    pub config_version: u64,
    pub radios: Vec<RadioNode>,
    pub clients: Vec<ClientSnapshot>,
}

impl HeartbeatPayload {
    pub fn from_peer(p: &MeshPeer) -> Self {
        Self {
            node_id: p.node_id.clone(),
            hostname: p.hostname.clone(),
            model: p.model.clone(),
            role: p.role,
            ha_priority: p.ha_priority,
            election_term: p.election_term,
            tcp_sync_port: p.tcp_sync_port,
            backhaul_type: p.backhaul_type,
            backhaul_speed_mbps: p.backhaul_speed_mbps,
            config_version: p.config_version,
            radios: p.radios.clone(),
            clients: p.clients.clone(),
        }
    }

    pub fn into_peer(self, ip_addr: String, now_ms: u64) -> MeshPeer {
        MeshPeer {
            node_id: self.node_id,
            hostname: self.hostname,
            model: self.model,
            ip_addr,
            tcp_sync_port: self.tcp_sync_port,
            role: self.role,
            ha_priority: self.ha_priority,
            election_term: self.election_term,
            backhaul_type: self.backhaul_type,
            backhaul_speed_mbps: self.backhaul_speed_mbps,
            config_version: self.config_version,
            last_seen_ms: now_ms,
            rtt_ms: 1,
            is_local: false,
            radios: self.radios,
            clients: self.clients,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        put_str(&mut out, &self.node_id);
        put_str(&mut out, &self.hostname);
        put_str(&mut out, self.model.as_str());
        out.push(self.role as u8);
        out.extend_from_slice(&self.ha_priority.to_be_bytes());
        out.extend_from_slice(&self.election_term.to_be_bytes());
        out.extend_from_slice(&self.tcp_sync_port.to_be_bytes());
        out.push(self.backhaul_type as u8);
        out.extend_from_slice(&self.backhaul_speed_mbps.to_be_bytes());
        out.extend_from_slice(&self.config_version.to_be_bytes());

        out.push(self.radios.len().min(16) as u8);
        for r in self.radios.iter().take(16) {
            put_str(&mut out, &r.ifname);
            out.extend_from_slice(&r.bssid);
            put_str(&mut out, &r.ssid);
            out.extend_from_slice(&r.freq_mhz.to_be_bytes());
            out.push(r.channel);
            out.push(r.op_class);
            out.extend_from_slice(&r.width_mhz.to_be_bytes());
            out.push(r.load_pct);
            out.extend_from_slice(&r.n_assoc.to_be_bytes());
            out.extend_from_slice(&r.max_assoc.to_be_bytes());
            let mut flags = 0u8;
            if r.link_usable {
                flags |= 0x01;
            }
            if r.is_mld {
                flags |= 0x02;
            }
            if r.woe_direct_available {
                flags |= 0x04;
            }
            if r.rrm_neighbor_ready {
                flags |= 0x08;
            }
            out.push(flags);
            out.extend_from_slice(&r.aql_backlog_us.to_be_bytes());
        }

        out.extend_from_slice(&(self.clients.len().min(128) as u16).to_be_bytes());
        for c in self.clients.iter().take(128) {
            out.extend_from_slice(&c.mac);
            out.extend_from_slice(&c.bssid);
            out.extend_from_slice(&c.rssi.to_be_bytes());
            out.push(c.mcs_index);
            out.push(c.retry_rate_pct);
            out.extend_from_slice(&c.inactive_ms.to_be_bytes());
            out.extend_from_slice(&c.connected_age_ms.to_be_bytes());
            let mut cflags = 0u8;
            if c.mld_sta {
                cflags |= 0x01;
            }
            if c.bss_transition {
                cflags |= 0x02;
            }
            if c.mbo {
                cflags |= 0x04;
            }
            if c.woe_direct {
                cflags |= 0x08;
            }
            out.push(cflags);
            out.push(c.rrm_caps);
        }
        out
    }

    pub fn decode(mut raw: &[u8]) -> Result<Self, ProtoError> {
        let node_id = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let hostname = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let model = NodeModel::parse(&take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?);
        let role = NodeRole::from_u8(take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)?);
        let ha_priority = take_u16(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let election_term = take_u64(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let tcp_sync_port = take_u16(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let backhaul_type =
            BackhaulType::from_u8(take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)?);
        let backhaul_speed_mbps = take_u32(&mut raw).ok_or(ProtoError::MalformedPayload)?;
        let config_version = take_u64(&mut raw).ok_or(ProtoError::MalformedPayload)?;

        let r_cnt = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)? as usize;
        let mut radios = Vec::with_capacity(r_cnt);
        for _ in 0..r_cnt {
            let ifname = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let b = take_bytes(&mut raw, 6).ok_or(ProtoError::MalformedPayload)?;
            let mut bssid = [0u8; 6];
            bssid.copy_from_slice(b);
            let ssid = take_str(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let freq_mhz = take_u32(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let channel = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let op_class = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let width_mhz = take_u16(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let load_pct = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let n_assoc = take_u16(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let max_assoc = take_u16(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let flags = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let aql_backlog_us = take_u32(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            radios.push(RadioNode {
                ifname,
                bssid,
                ssid,
                freq_mhz,
                channel,
                op_class,
                width_mhz,
                load_pct,
                n_assoc,
                max_assoc,
                link_usable: (flags & 0x01) != 0,
                is_mld: (flags & 0x02) != 0,
                ifindex: 0,
                aql_backlog_us,
                woe_direct_available: (flags & 0x04) != 0,
                rrm_neighbor_ready: (flags & 0x08) != 0,
            });
        }

        let c_cnt = take_u16(&mut raw).ok_or(ProtoError::MalformedPayload)? as usize;
        if c_cnt > 128 {
            return Err(ProtoError::MalformedPayload);
        }
        let mut clients = Vec::with_capacity(c_cnt);
        for _ in 0..c_cnt {
            let mb = take_bytes(&mut raw, 6).ok_or(ProtoError::MalformedPayload)?;
            let bb = take_bytes(&mut raw, 6).ok_or(ProtoError::MalformedPayload)?;
            let mut mac = [0u8; 6];
            let mut bssid = [0u8; 6];
            mac.copy_from_slice(mb);
            bssid.copy_from_slice(bb);
            let rssi = take_i16(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let mcs_index = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let retry_rate_pct = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let inactive_ms = take_u32(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let connected_age_ms = take_u32(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let cflags = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            let rrm_caps = take_u8(&mut raw).ok_or(ProtoError::MalformedPayload)?;
            clients.push(ClientSnapshot {
                mac,
                bssid,
                rssi,
                mcs_index,
                retry_rate_pct,
                inactive_ms,
                connected_age_ms,
                mld_sta: (cflags & 0x01) != 0,
                legacy_authorized: (cflags & 0x01) == 0,
                link_confirmed: true,
                bss_transition: (cflags & 0x02) != 0,
                rrm_caps,
                mbo: (cflags & 0x04) != 0,
                woe_direct: (cflags & 0x08) != 0,
            });
        }

        Ok(Self {
            node_id,
            hostname,
            model,
            role,
            ha_priority,
            election_term,
            tcp_sync_port,
            backhaul_type,
            backhaul_speed_mbps,
            config_version,
            radios,
            clients,
        })
    }
}

/// Authenticated/encrypted wire envelope for both UDP discovery and TCP config sync.
///
/// Layout:
/// - `[0..4]`   Magic `ZMSH`
/// - `[4]`      Version (`2`)
/// - `[5]`      MsgType
/// - `[6..8]`   Flags (`0x0001` = payload encrypted via SHA-256-CTR)
/// - `[8..16]`  Timestamp ms (big-endian u64)
/// - `[16..32]` 16-byte cryptographic replay nonce
/// - `[32..34]` Sender node_id len
/// - `[34..34+S]` Sender node_id UTF-8
/// - `[..+2]`   Payload length (u16)
/// - `[..+P]`   Payload (plaintext or ciphertext)
/// - `[..+32]`  HMAC-SHA-256 tag
pub const FLAG_ENCRYPTED: u16 = 0x0001;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshFrame {
    pub msg_type: MsgType,
    pub encrypted: bool,
    pub timestamp_ms: u64,
    pub nonce: [u8; 16],
    pub sender_id: String,
    pub payload: Vec<u8>,
}

impl MeshFrame {
    pub fn seal(&self, cluster_secret: &[u8]) -> Result<Vec<u8>, ProtoError> {
        if self.payload.len() > MAX_FRAME_PAYLOAD || self.sender_id.len() > 64 {
            return Err(ProtoError::PayloadTooLarge);
        }
        let flags = if self.encrypted { FLAG_ENCRYPTED } else { 0u16 };
        let mut header = Vec::with_capacity(40 + self.sender_id.len());
        header.extend_from_slice(&MESH_MAGIC);
        header.push(MESH_PROTO_VERSION);
        header.push(self.msg_type as u8);
        header.extend_from_slice(&flags.to_be_bytes());
        header.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        header.extend_from_slice(&self.nonce);
        put_str(&mut header, &self.sender_id);

        let (body, tag) = if self.encrypted {
            seal_payload(cluster_secret, &self.nonce, &header, &self.payload)
        } else {
            let mut mac_in = Vec::with_capacity(header.len() + 2 + self.payload.len());
            mac_in.extend_from_slice(&header);
            mac_in.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
            mac_in.extend_from_slice(&self.payload);
            let mac = hmac_sha256(cluster_secret, &mac_in);
            (self.payload.clone(), mac)
        };

        let mut wire = Vec::with_capacity(header.len() + 2 + body.len() + 32);
        wire.extend_from_slice(&header);
        wire.extend_from_slice(&(body.len() as u16).to_be_bytes());
        wire.extend_from_slice(&body);
        wire.extend_from_slice(&tag);
        Ok(wire)
    }

    pub fn open(
        wire: &[u8],
        cluster_secret: &[u8],
        replay: &mut ReplayGuard,
        now_ms: u64,
    ) -> Result<Self, ProtoError> {
        if wire.len() < 4 + 1 + 1 + 2 + 8 + 16 + 2 + 2 + 32 {
            return Err(ProtoError::Truncated);
        }
        if wire[0..4] != MESH_MAGIC {
            return Err(ProtoError::BadMagic);
        }
        let ver = wire[4];
        if ver != MESH_PROTO_VERSION {
            return Err(ProtoError::UnsupportedVersion(ver));
        }
        let msg_type = MsgType::from_u8(wire[5]).ok_or(ProtoError::InvalidMsgType(wire[5]))?;
        let flags = u16::from_be_bytes([wire[6], wire[7]]);
        let encrypted = (flags & FLAG_ENCRYPTED) != 0;
        let timestamp_ms = u64::from_be_bytes([
            wire[8], wire[9], wire[10], wire[11], wire[12], wire[13], wire[14], wire[15],
        ]);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&wire[16..32]);

        let sid_len = u16::from_be_bytes([wire[32], wire[33]]) as usize;
        let header_end = 34 + sid_len;
        if wire.len() < header_end + 2 + 32 {
            return Err(ProtoError::Truncated);
        }
        let sender_id = std::str::from_utf8(&wire[34..header_end])
            .map_err(|_| ProtoError::MalformedPayload)?
            .to_string();
        let payload_len = u16::from_be_bytes([wire[header_end], wire[header_end + 1]]) as usize;
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(ProtoError::PayloadTooLarge);
        }
        let body_start = header_end + 2;
        let body_end = body_start + payload_len;
        if wire.len() != body_end + 32 {
            return Err(ProtoError::Truncated);
        }

        let header = &wire[..header_end];
        let body = &wire[body_start..body_end];
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&wire[body_end..body_end + 32]);

        let payload = if encrypted {
            open_payload(cluster_secret, &nonce, header, body, &tag)
                .ok_or(ProtoError::AuthFailed)?
        } else {
            let expected = hmac_sha256(cluster_secret, &wire[..body_end]);
            if !ct_eq(&expected, &tag) {
                return Err(ProtoError::AuthFailed);
            }
            body.to_vec()
        };

        if !replay.check_and_record(&sender_id, nonce, timestamp_ms, now_ms) {
            return Err(ProtoError::ReplayDetected);
        }

        Ok(Self {
            msg_type,
            encrypted,
            timestamp_ms,
            nonce,
            sender_id,
            payload,
        })
    }
}

/// Encodes a 1-click zero-cloud pairing token (`zwrt2-pair:<cluster_id>:<secret_hex>`).
pub fn encode_pair_token(cluster_id: &str, cluster_secret: &[u8]) -> String {
    format!("zwrt2-pair:{}:{}", cluster_id, bytes_to_hex(cluster_secret))
}

/// Decodes a pairing token back into `(cluster_id, cluster_secret_bytes)`.
pub fn decode_pair_token(token: &str) -> Option<(String, Vec<u8>)> {
    let rest = token.trim().strip_prefix("zwrt2-pair:")?;
    let (cid, hex) = rest.split_once(':')?;
    if cid.is_empty() || cid.len() > 32 {
        return None;
    }
    let key = hex_to_bytes(hex)?;
    if key.len() < 16 {
        return None;
    }
    Some((cid.to_string(), key))
}

// --- Live UDP Discovery & TCP Encrypted Sync Transport ---

pub fn send_udp_heartbeat(
    sock: &UdpSocket,
    dest: SocketAddr,
    cluster_secret: &[u8],
    hb: &HeartbeatPayload,
    now_ms: u64,
) -> Result<usize, ProtoError> {
    let frame = MeshFrame {
        msg_type: MsgType::Heartbeat,
        encrypted: false,
        timestamp_ms: now_ms,
        nonce: generate_nonce(),
        sender_id: hb.node_id.clone(),
        payload: hb.encode(),
    };
    let wire = frame.seal(cluster_secret)?;
    sock.send_to(&wire, dest)
        .map_err(|e| ProtoError::Io(e.to_string()))
}

pub fn recv_udp_heartbeat(
    sock: &UdpSocket,
    cluster_secret: &[u8],
    replay: &mut ReplayGuard,
    now_ms: u64,
) -> Result<(HeartbeatPayload, SocketAddr), ProtoError> {
    let mut buf = [0u8; 4096];
    let (n, src) = sock
        .recv_from(&mut buf)
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    let frame = MeshFrame::open(&buf[..n], cluster_secret, replay, now_ms)?;
    if frame.msg_type != MsgType::Heartbeat {
        return Err(ProtoError::InvalidMsgType(frame.msg_type as u8));
    }
    let hb = HeartbeatPayload::decode(&frame.payload)?;
    Ok((hb, src))
}

fn write_tcp_framed(stream: &mut TcpStream, wire: &[u8]) -> Result<(), ProtoError> {
    let len = wire.len() as u32;
    stream
        .write_all(&len.to_be_bytes())
        .and_then(|_| stream.write_all(wire))
        .and_then(|_| stream.flush())
        .map_err(|e| ProtoError::Io(e.to_string()))
}

fn read_tcp_framed(stream: &mut TcpStream) -> Result<Vec<u8>, ProtoError> {
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_PAYLOAD + 256 {
        return Err(ProtoError::PayloadTooLarge);
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    Ok(buf)
}

/// Master pushes encrypted `MeshConfigBundle` to a Slave over TCP and waits for authenticated ACK.
pub fn push_config_tcp(
    slave_addr: SocketAddr,
    sender_id: &str,
    cluster_secret: &[u8],
    cfg: &MeshConfigBundle,
    replay: &mut ReplayGuard,
    now_ms: u64,
) -> Result<u64, ProtoError> {
    let mut stream = TcpStream::connect_timeout(&slave_addr, Duration::from_secs(3))
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let frame = MeshFrame {
        msg_type: MsgType::ConfigSyncPush,
        encrypted: true,
        timestamp_ms: now_ms,
        nonce: generate_nonce(),
        sender_id: sender_id.to_string(),
        payload: cfg.encode(),
    };
    let wire = frame.seal(cluster_secret)?;
    write_tcp_framed(&mut stream, &wire)?;

    let ack_wire = read_tcp_framed(&mut stream)?;
    let ack = MeshFrame::open(&ack_wire, cluster_secret, replay, now_ms)?;
    if ack.msg_type != MsgType::ConfigSyncAck || ack.payload.len() != 8 {
        return Err(ProtoError::MalformedPayload);
    }
    let mut v = [0u8; 8];
    v.copy_from_slice(&ack.payload);
    Ok(u64::from_be_bytes(v))
}

/// Slave accepts one encrypted TCP config sync connection, verifies HMAC + replay nonce,
/// decrypts `MeshConfigBundle`, and replies with an authenticated `ConfigSyncAck`.
pub fn accept_config_tcp(
    listener: &TcpListener,
    local_node_id: &str,
    cluster_secret: &[u8],
    replay: &mut ReplayGuard,
    now_ms: u64,
) -> Result<(String, MeshConfigBundle), ProtoError> {
    let (mut stream, _) = listener
        .accept()
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let wire = read_tcp_framed(&mut stream)?;
    let frame = MeshFrame::open(&wire, cluster_secret, replay, now_ms)?;
    if frame.msg_type != MsgType::ConfigSyncPush || !frame.encrypted {
        return Err(ProtoError::AuthFailed);
    }
    let bundle = MeshConfigBundle::decode(&frame.payload)?;

    let ack = MeshFrame {
        msg_type: MsgType::ConfigSyncAck,
        encrypted: false,
        timestamp_ms: now_ms,
        nonce: generate_nonce(),
        sender_id: local_node_id.to_string(),
        payload: bundle.config_version.to_be_bytes().to_vec(),
    };
    let ack_wire = ack.seal(cluster_secret)?;
    write_tcp_framed(&mut stream, &ack_wire)?;

    Ok((frame.sender_id, bundle))
}
