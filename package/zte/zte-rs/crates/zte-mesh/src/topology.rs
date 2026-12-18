// SPDX-License-Identifier: GPL-2.0-only
//! Mesh topology tracker, backhaul link-speed detection, and HA Master failover election.

use std::collections::BTreeMap;
use std::fmt;
use zte_sys::sysfs;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeModel {
    G100s17n3,
    G100p17n3,
    F7715tv3,
    G7615,
    Other(String),
}

impl NodeModel {
    pub fn parse(s: &str) -> Self {
        let u = s.trim().to_ascii_uppercase();
        if u.contains("G100S") {
            Self::G100s17n3
        } else if u.contains("G100P") {
            Self::G100p17n3
        } else if u.contains("F7715") {
            Self::F7715tv3
        } else if u.contains("G7615") {
            Self::G7615
        } else {
            Self::Other(s.trim().to_string())
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::G100s17n3 => "G100S-17N3",
            Self::G100p17n3 => "G100P-17N3",
            Self::F7715tv3 => "F7715TV3",
            Self::G7615 => "G7615",
            Self::Other(s) => s.as_str(),
        }
    }

    /// Default HA election priority by hardware tier (Master G100S-17N3 highest).
    pub fn default_ha_priority(&self) -> u16 {
        match self {
            Self::G100s17n3 => 100,
            Self::G100p17n3 => 85,
            Self::F7715tv3 => 75,
            Self::G7615 => 65,
            Self::Other(_) => 50,
        }
    }
}

impl fmt::Display for NodeModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NodeRole {
    Master = 1,
    Slave = 2,
    Candidate = 3,
}

impl NodeRole {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Master,
            3 => Self::Candidate,
            _ => Self::Slave,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Master => "master",
            Self::Slave => "slave",
            Self::Candidate => "candidate",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum BackhaulType {
    WifiBackhaul = 1,
    Ethernet1G = 2,
    Ethernet2G5 = 3,
    FttrOptical = 4,
    Local = 5,
}

impl BackhaulType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::WifiBackhaul,
            2 => Self::Ethernet1G,
            3 => Self::Ethernet2G5,
            4 => Self::FttrOptical,
            _ => Self::Local,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::WifiBackhaul => "wifi",
            Self::Ethernet1G => "eth_1g",
            Self::Ethernet2G5 => "eth_2g5",
            Self::FttrOptical => "fttr_optical",
            Self::Local => "local",
        }
    }

    pub fn default_speed_mbps(self) -> u32 {
        match self {
            Self::FttrOptical => 2500,
            Self::Ethernet2G5 => 2500,
            Self::Ethernet1G => 1000,
            Self::WifiBackhaul => 1200,
            Self::Local => 10000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerStatus {
    Online,
    Degraded,
    Offline,
}

impl PeerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Degraded => "degraded",
            Self::Offline => "offline",
        }
    }
}

/// Per-radio summary reported by local and remote mesh APs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioNode {
    pub ifname: String,
    pub bssid: [u8; 6],
    pub ssid: String,
    pub freq_mhz: u32,
    pub channel: u8,
    pub op_class: u8,
    pub width_mhz: u16,
    pub load_pct: u8,
    pub n_assoc: u16,
    pub max_assoc: u16,
    pub link_usable: bool,
    pub is_mld: bool,
    pub ifindex: i32,
    pub aql_backlog_us: u32,
    pub woe_direct_available: bool,
    pub rrm_neighbor_ready: bool,
}

impl RadioNode {
    pub fn is_5g(&self) -> bool {
        self.freq_mhz >= 4000
    }

    pub fn band_label(&self) -> &'static str {
        if self.freq_mhz >= 5925 {
            "6g"
        } else if self.freq_mhz >= 4900 {
            "5g"
        } else {
            "2g"
        }
    }
}

/// Live client telemetry synced across mesh peers and evaluated by the roaming engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSnapshot {
    pub mac: [u8; 6],
    pub bssid: [u8; 6],
    pub rssi: i16,
    pub mcs_index: u8,
    pub retry_rate_pct: u8,
    pub inactive_ms: u32,
    pub connected_age_ms: u32,
    pub mld_sta: bool,
    pub legacy_authorized: bool,
    pub link_confirmed: bool,
    pub bss_transition: bool,
    pub rrm_caps: u8,
    pub mbo: bool,
    pub woe_direct: bool,
}

/// Peer AP record tracked in the distributed cluster topology.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshPeer {
    pub node_id: String,
    pub hostname: String,
    pub model: NodeModel,
    pub ip_addr: String,
    pub tcp_sync_port: u16,
    pub role: NodeRole,
    pub ha_priority: u16,
    pub election_term: u64,
    pub backhaul_type: BackhaulType,
    pub backhaul_speed_mbps: u32,
    pub config_version: u64,
    pub last_seen_ms: u64,
    pub rtt_ms: u32,
    pub is_local: bool,
    pub radios: Vec<RadioNode>,
    pub clients: Vec<ClientSnapshot>,
}

impl MeshPeer {
    pub fn status(&self, now_ms: u64, degraded_ms: u64, offline_ms: u64) -> PeerStatus {
        if self.is_local {
            return PeerStatus::Online;
        }
        let age = now_ms.saturating_sub(self.last_seen_ms);
        if age >= offline_ms {
            PeerStatus::Offline
        } else if age >= degraded_ms {
            PeerStatus::Degraded
        } else {
            PeerStatus::Online
        }
    }

    /// Deterministic HA score tuple: higher wins election (tie-break by smallest node_id).
    pub fn ha_rank(&self) -> (u16, u8, u32) {
        (
            self.ha_priority,
            self.backhaul_type as u8,
            self.backhaul_speed_mbps,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailoverDecision {
    pub changed: bool,
    pub previous_master: Option<String>,
    pub new_master: String,
    pub new_role: NodeRole,
    pub term: u64,
    pub reason: String,
}

/// Distributed cluster topology + High-Availability Master failover state machine.
#[derive(Clone, Debug)]
pub struct MeshTopology {
    pub local_node_id: String,
    pub election_term: u64,
    pub degraded_timeout_ms: u64,
    pub master_offline_timeout_ms: u64,
    pub peers: BTreeMap<String, MeshPeer>,
    pub current_master_id: Option<String>,
    pub failover_count: u32,
}

impl MeshTopology {
    pub fn new(local_peer: MeshPeer) -> Self {
        let local_id = local_peer.node_id.clone();
        let initial_master = if local_peer.role == NodeRole::Master {
            Some(local_id.clone())
        } else {
            None
        };
        let term = local_peer.election_term.max(1);
        let mut peers = BTreeMap::new();
        peers.insert(local_id.clone(), local_peer);
        Self {
            local_node_id: local_id,
            election_term: term,
            degraded_timeout_ms: 8_000,
            master_offline_timeout_ms: 15_000,
            peers,
            current_master_id: initial_master,
            failover_count: 0,
        }
    }

    pub fn upsert_peer(&mut self, mut peer: MeshPeer) {
        if peer.node_id == self.local_node_id {
            peer.is_local = true;
        }
        if peer.election_term > self.election_term {
            self.election_term = peer.election_term;
        }
        if peer.role == NodeRole::Master && !peer.is_local {
            // Reconcile if remote master has higher term or we are currently Slave.
            let local_role = self.local_role();
            if local_role != NodeRole::Master || peer.election_term > self.election_term {
                self.current_master_id = Some(peer.node_id.clone());
            }
        }
        self.peers.insert(peer.node_id.clone(), peer);
    }

    pub fn local_role(&self) -> NodeRole {
        self.peers
            .get(&self.local_node_id)
            .map(|p| p.role)
            .unwrap_or(NodeRole::Slave)
    }

    pub fn online_peers(&self, now_ms: u64) -> Vec<&MeshPeer> {
        self.peers
            .values()
            .filter(|p| {
                p.status(now_ms, self.degraded_timeout_ms, self.master_offline_timeout_ms)
                    != PeerStatus::Offline
            })
            .collect()
    }

    /// Evaluates cluster heartbeats and executes deterministic HA Master failover if the
    /// active Master is offline or if split-brain masters are detected.
    pub fn evaluate_ha_election(&mut self, now_ms: u64) -> FailoverDecision {
        let prev_master = self.current_master_id.clone();

        // Check if current master is alive
        let active_masters: Vec<String> = self
            .peers
            .values()
            .filter(|p| {
                p.role == NodeRole::Master
                    && p.status(now_ms, self.degraded_timeout_ms, self.master_offline_timeout_ms)
                        != PeerStatus::Offline
            })
            .map(|p| p.node_id.clone())
            .collect();

        if active_masters.len() == 1 {
            let m_id = active_masters[0].clone();
            self.current_master_id = Some(m_id.clone());
            let new_role = self.local_role();
            return FailoverDecision {
                changed: prev_master.as_deref() != Some(m_id.as_str()),
                previous_master: prev_master,
                new_master: m_id,
                new_role,
                term: self.election_term,
                reason: "master_healthy".to_string(),
            };
        }

        // Either 0 alive masters (Master went offline) or >1 alive masters (split-brain):
        // elect the single highest-priority alive node deterministically.
        let mut candidates: Vec<&MeshPeer> = self
            .peers
            .values()
            .filter(|p| {
                p.status(now_ms, self.degraded_timeout_ms, self.master_offline_timeout_ms)
                    != PeerStatus::Offline
            })
            .collect();

        candidates.sort_by(|a, b| {
            b.ha_rank()
                .cmp(&a.ha_rank())
                .then_with(|| a.node_id.cmp(&b.node_id))
        });

        let winner_id = candidates
            .first()
            .map(|p| p.node_id.clone())
            .unwrap_or_else(|| self.local_node_id.clone());

        let reason = if active_masters.is_empty() {
            "master_offline_failover"
        } else {
            "split_brain_reconcile"
        };

        self.election_term = self.election_term.saturating_add(1);
        self.failover_count = self.failover_count.saturating_add(1);
        self.current_master_id = Some(winner_id.clone());

        for peer in self.peers.values_mut() {
            if peer.node_id == winner_id {
                peer.role = NodeRole::Master;
                peer.election_term = self.election_term;
            } else if peer.role == NodeRole::Master || peer.role == NodeRole::Candidate {
                peer.role = NodeRole::Slave;
                peer.election_term = self.election_term;
            }
        }

        let new_role = self.local_role();
        FailoverDecision {
            changed: prev_master.as_deref() != Some(winner_id.as_str()),
            previous_master: prev_master,
            new_master: winner_id,
            new_role,
            term: self.election_term,
            reason: reason.to_string(),
        }
    }

    pub fn total_clients(&self, now_ms: u64) -> usize {
        self.online_peers(now_ms)
            .iter()
            .map(|p| p.clients.len())
            .sum()
    }
}

/// Auto-detects active backhaul link type and speed from Linux `/sys/class/net` (honors `ZTE_SYSROOT`).
pub fn detect_local_backhaul() -> (BackhaulType, u32) {
    // 1. Check FTTR optical downstream/upstream bridge device `fttr0`
    if let Some(oper) = sysfs::read_trimmed("/sys/class/net/fttr0/operstate") {
        if oper == "up" || oper == "unknown" {
            let speed = sysfs::read_u64("/sys/class/net/fttr0/speed")
                .map(|v| v as u32)
                .filter(|&v| v > 0 && v <= 10_000)
                .unwrap_or(2500);
            return (BackhaulType::FttrOptical, speed);
        }
    }

    // 2. Check 2.5G LAN1 / wired Ethernet ports (`lan1`..`lan5`, `eth0`)
    for ifname in ["lan1", "eth1", "lan2", "lan3", "lan4", "lan5", "eth0"] {
        let oper_path = format!("/sys/class/net/{ifname}/operstate");
        if sysfs::read_trimmed(&oper_path).as_deref() == Some("up") {
            let speed_path = format!("/sys/class/net/{ifname}/speed");
            let speed = sysfs::read_u64(&speed_path)
                .map(|v| v as u32)
                .filter(|&v| v > 0 && v <= 10_000)
                .unwrap_or(1000);
            if speed >= 2500 {
                return (BackhaulType::Ethernet2G5, speed);
            }
            return (BackhaulType::Ethernet1G, speed);
        }
    }

    (BackhaulType::WifiBackhaul, 1200)
}

/// Auto-detects local hardware model from `/proc/device-tree/compatible` (honors `ZTE_SYSROOT`).
pub fn detect_local_model() -> NodeModel {
    if let Some(raw) = sysfs::read_text("/proc/device-tree/compatible") {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("g100s-17n3") {
            return NodeModel::G100s17n3;
        }
        if lower.contains("g100p-17n3") {
            return NodeModel::G100p17n3;
        }
        if lower.contains("f7715tv3") {
            return NodeModel::F7715tv3;
        }
        if lower.contains("g7615") {
            return NodeModel::G7615;
        }
    }
    NodeModel::G100s17n3
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}
