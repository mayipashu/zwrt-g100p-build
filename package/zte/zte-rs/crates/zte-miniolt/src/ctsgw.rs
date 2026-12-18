// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust implementation and wire parser of the `libctsgw.so` shim contract
//! (`package/zte/zte-miniolt/src/libctsgw.c`) for ZX279201 companion mini-OLT control plane.
//!
//! Exact event ABI parity:
//! - Event 1 (`oltMacReportGemport2Onu`): `{u32 count, u32 gemports[100], u8 sns[100][8]}`
//! - Event 2 (`ONU_STATE`), 6 (`OMCI_MSG`), 9 (`OMCI_WORKING`), 18 (`OMCI_UPDATE`)
//! - Event 3 (`oltMacGetBasicStatsFromDB`): 12B `{DetectRogueOnu=0, Dnoptenable=1, 0..}`
//! - Event 7 (`getMinioltPonType`): returns `0x30` (ASCII `'0'`, GPON) + publishes `state.json`
//! - Event 8 (`getMinioltRegionCode`): returns `0`

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use zte_pon_core::crypto::bytes_to_hex;

pub const CTSGW_EVENT_GEMPORT_REPORT: i32 = 1;
pub const CTSGW_EVENT_ONU_STATE: i32 = 2;
pub const CTSGW_EVENT_BASIC_STATS: i32 = 3;
pub const CTSGW_EVENT_OMCI_MSG: i32 = 6;
pub const CTSGW_EVENT_GET_PON_TYPE: i32 = 7;
pub const CTSGW_EVENT_GET_REGION_CODE: i32 = 8;
pub const CTSGW_EVENT_OMCI_WORKING: i32 = 9;
pub const CTSGW_EVENT_OMCI_UPDATE: i32 = 18;

pub const MINIOLT_PON_TYPE_GPON: u32 = 0x30; // ASCII '0'
pub const MINIOLT_BASIC_STATS_LEN: usize = 12;
pub const MINIOLT_MAX_GEMS: usize = 100;
pub const MINIOLT_GEM_MIN: u32 = 1;
pub const MINIOLT_GEM_MAX: u32 = 4095;
pub const MINIOLT_SN_OFFSET: usize = 404; // 4 + 100 * 4
pub const MINIOLT_SN_LEN: usize = 8;

/// Single parsed GEM-to-ONU mapping entry from Event 1 (`oltMacReportGemport2Onu`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GemOnuBinding {
    pub gem_port: u16,
    pub sn_bytes: Option<[u8; 8]>,
}

/// Decoded Event 1 (`oltMacReportGemport2Onu`) report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GemportReport {
    pub unique_gems: Vec<u16>,
    pub unique_onu_sns: Vec<[u8; 8]>,
    pub bindings: Vec<GemOnuBinding>,
    pub onu_online: u32,
}

impl GemportReport {
    /// Formats deduplicated active Traffic GEM Port IDs for `/sys/class/net/fttr0/fttr_gem_list`.
    pub fn format_gem_list(&self) -> String {
        let mut s = String::new();
        for (i, g) in self.unique_gems.iter().enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(&g.to_string());
        }
        s.push('\n');
        s
    }

    /// Formats sanitized runtime JSON matching `libctsgw.c` (never leaks raw ONU SNs to disk).
    pub fn format_sanitized_state_json(&self) -> String {
        format!(
            "{{\"active\":true,\"onu_online\":{},\"onu_total\":{},\"gem_count\":{}}}\n",
            self.onu_online,
            self.onu_online,
            self.unique_gems.len()
        )
    }
}

/// Parses raw binary Event 1 payload matching exact bounds & deduplication semantics of `libctsgw.c`.
pub fn parse_gemport_report(input: &[u8]) -> Option<GemportReport> {
    if input.len() < 4 {
        return None;
    }
    let raw_count = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let max_entries = (input.len() - 4) / 4;
    let count = raw_count.min(MINIOLT_MAX_GEMS).min(max_entries);

    let has_sns = count > 0 && input.len() >= MINIOLT_SN_OFFSET + count * MINIOLT_SN_LEN;

    let mut seen_gems = BTreeSet::new();
    let mut unique_gems = Vec::new();
    let mut unique_onu_sns: Vec<[u8; 8]> = Vec::new();
    let mut bindings = Vec::new();

    for i in 0..count {
        let off = 4 + i * 4;
        let gem = u32::from_le_bytes([input[off], input[off + 1], input[off + 2], input[off + 3]]);

        let sn_opt = if has_sns {
            let soff = MINIOLT_SN_OFFSET + i * MINIOLT_SN_LEN;
            let mut sn = [0u8; 8];
            sn.copy_from_slice(&input[soff..soff + 8]);
            if sn.iter().any(|&b| b != 0) {
                if !unique_onu_sns.contains(&sn) {
                    unique_onu_sns.push(sn);
                }
                Some(sn)
            } else {
                None
            }
        } else {
            None
        };

        if (MINIOLT_GEM_MIN..=MINIOLT_GEM_MAX).contains(&gem) {
            let g16 = gem as u16;
            if seen_gems.insert(g16) && unique_gems.len() < MINIOLT_MAX_GEMS {
                unique_gems.push(g16);
            }
            bindings.push(GemOnuBinding {
                gem_port: g16,
                sn_bytes: sn_opt,
            });
        }
    }

    let onu_online = if has_sns {
        if unique_onu_sns.is_empty() {
            unique_gems.len() as u32
        } else {
            unique_onu_sns.len() as u32
        }
    } else {
        unique_gems.len() as u32
    };

    Some(GemportReport {
        unique_gems,
        unique_onu_sns,
        bindings,
        onu_online,
    })
}

/// Formats an 8-byte GPON SN into readable `AAAAHHHHHHHH` (if first 4 bytes are ASCII uppercase)
/// or 16-char uppercase hex.
pub fn format_gpon_sn(sn: &[u8; 8]) -> String {
    if sn[0..4].iter().all(|&b| b.is_ascii_alphanumeric()) {
        let prefix = std::str::from_utf8(&sn[0..4]).unwrap_or("UNKN");
        format!("{prefix}{}", bytes_to_hex(&sn[4..8], true))
    } else {
        bytes_to_hex(sn, true)
    }
}

/// Redacts middle bytes of an ONU SN for privacy-safe external logs/JSON (`ZTEG****5678`).
pub fn redact_gpon_sn(sn_str: &str) -> String {
    if sn_str.len() >= 8 {
        format!("{}****{}", &sn_str[..4], &sn_str[sn_str.len() - 4..])
    } else {
        "****".to_string()
    }
}

/// Pure-Rust dispatcher matching `ctSgwAppPostMsg()` in `libctsgw.c`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtsgwAction {
    PonType(u32),
    RegionCode(u32),
    BasicStats([u8; MINIOLT_BASIC_STATS_LEN]),
    GemReport(GemportReport),
    AckOnly(i32),
}

pub fn handle_ctsgw_event(event: i32, payload: &[u8]) -> CtsgwAction {
    match event {
        CTSGW_EVENT_GET_PON_TYPE => CtsgwAction::PonType(MINIOLT_PON_TYPE_GPON),
        CTSGW_EVENT_GET_REGION_CODE => CtsgwAction::RegionCode(0),
        CTSGW_EVENT_BASIC_STATS => {
            let mut stats = [0u8; MINIOLT_BASIC_STATS_LEN];
            // Byte 0 = DetectRogueOnu (0), Byte 1 = Dnoptenable (1)
            stats[0] = 0;
            stats[1] = 1;
            CtsgwAction::BasicStats(stats)
        }
        CTSGW_EVENT_GEMPORT_REPORT => match parse_gemport_report(payload) {
            Some(rep) => CtsgwAction::GemReport(rep),
            None => CtsgwAction::AckOnly(0),
        },
        CTSGW_EVENT_ONU_STATE
        | CTSGW_EVENT_OMCI_MSG
        | CTSGW_EVENT_OMCI_WORKING
        | CTSGW_EVENT_OMCI_UPDATE => CtsgwAction::AckOnly(0),
        _ => CtsgwAction::AckOnly(0),
    }
}

/// Applies a parsed `GemportReport` to `fttr_gem_list` and atomically writes `state.json`.
pub fn apply_gemport_report(
    report: &GemportReport,
    gem_list_path: &Path,
    state_json_path: &Path,
) -> std::io::Result<()> {
    if let Some(parent) = gem_list_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    fs::write(gem_list_path, report.format_gem_list())?;

    if let Some(parent) = state_json_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = state_json_path.with_extension("json.tmp");
    fs::write(&tmp, report.format_sanitized_state_json())?;
    fs::rename(&tmp, state_json_path)?;
    Ok(())
}
