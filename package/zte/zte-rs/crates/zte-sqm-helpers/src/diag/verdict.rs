// SPDX-License-Identifier: GPL-2.0-only
//! Pure parsers, telemetry structures, and root-cause verdict classifier for `zte-diag`.

use std::collections::HashSet;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProbeResult {
    pub target: Option<String>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    pub ok: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiagClient {
    pub hostname: String,
    pub ip: String,
    pub mac_suffix: String,
    pub band: String, // "2.4g" | "5g" | "mlo"
    pub rssi_dbm: Option<i64>,
    pub tx_mbps: Option<f64>,
    pub rx_mbps: Option<f64>,
    pub pm_rate_per_s: Option<f64>,
    pub hw_offload_pct: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiagWifi {
    pub radio5g_channel: Option<u64>,
    pub radio5g_width_mhz: Option<u64>,
    pub radio5g_busy_pct: Option<f64>,
    pub radio5g_noise_dbm: Option<i64>,
    pub awdl_aligned: bool,
    pub mlo_configured: bool,
    pub mlo_active: bool,
    pub mlo_links: u32,
    pub aql_mode: String,
    pub aql_effective: String,
    pub clients: Vec<DiagClient>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiagPon {
    pub online: Option<bool>,
    pub mode: Option<String>,
    pub state: Option<String>,
    pub rx_dbm: Option<f64>,
    pub tx_dbm: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiagNpuSqm {
    pub sqm_enabled: bool,
    pub sqm_active: bool,
    pub autorate_active: bool,
    pub vip_rules: u32,
    pub vip_mac_mismatch: u32,
    pub vip_hits: u64,
    pub fullcone: Option<u64>,
    pub fullcone_active: Option<bool>,
    pub udp_hw_offload_pct: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiagProbes {
    pub pppoe_gw: ProbeResult,
    pub dns_ali: ProbeResult,
    pub dns_dnspod: ProbeResult,
    pub game_udp: ProbeResult,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagSuggestion {
    pub id: &'static str,
    pub severity: &'static str, // "info" | "warn" | "error"
    pub title_zh: String,
    pub detail_zh: String,
    pub action: &'static str, // "set_aql_auto" | "set_aql_gaming" | "heal_mlo" | "sqm_apply" | "manual"
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerdictKind {
    LocalWifi2g,
    AwdlChannelMismatch,
    EveningCongestion,
    SqmStandby,
    VipMacMismatch,
    IspCrossProvince,
    Optimal,
}

impl VerdictKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalWifi2g => "local_wifi_2g",
            Self::AwdlChannelMismatch => "awdl_channel_mismatch",
            Self::EveningCongestion => "evening_congestion",
            Self::SqmStandby => "sqm_standby",
            Self::VipMacMismatch => "vip_mac_mismatch",
            Self::IspCrossProvince => "isp_cross_province",
            Self::Optimal => "optimal",
        }
    }

    pub fn title_zh(self) -> &'static str {
        match self {
            Self::LocalWifi2g => "终端停留在 2.4 GHz 或 5 GHz 未就绪",
            Self::AwdlChannelMismatch => "5 GHz 信道与苹果 AWDL 冲突导致切频抖动",
            Self::EveningCongestion => "空口繁忙或晚高峰出口拥塞",
            Self::SqmStandby => "智能流控（SQM）未激活",
            Self::VipMacMismatch => "VIP 终端规则未匹配在线设备（可能触发随机 MAC）",
            Self::IspCrossProvince => "运营商跨省/游戏服骨干路由延迟偏高",
            Self::Optimal => "全链路低延迟状态良好",
        }
    }

    pub fn summary_zh(self) -> &'static str {
        match self {
            Self::LocalWifi2g => "检测到主力终端连接在拥挤的 2.4 GHz 频段（或 5 GHz 射频未运行），本地无线是首要延迟瓶颈。",
            Self::AwdlChannelMismatch => "检测到苹果终端在非 149/44 信道出现高频休眠切频（AWDL 抖动），建议 5 GHz 使用信道 149（80 MHz）。",
            Self::EveningCongestion => "本地 5 GHz 空口占用率或国内公网基准延迟偏高，存在晚高峰拥塞风险。",
            Self::SqmStandby => "硬件流控未启用或尚未完成带宽配置，下载/上传突发时易引起排队抖动。",
            Self::VipMacMismatch => "已配置的 VIP 加速规则未命中当前在线设备（常见于苹果私有无线地址轮换），建议改用主机名自动追随。",
            Self::IspCrossProvince => "本地无线、光猫与省内公网均正常，但当前活跃游戏服延迟/丢包偏高，瓶颈位于运营商跨省骨干或游戏节点。",
            Self::Optimal => "本地无线、光猫队列、NPU 硬件卸载与运营商骨干延迟均处于健康区间。",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DiagReport {
    pub ok: bool,
    pub has_result: bool,
    pub elapsed_ms: u64,
    pub timestamp: u64,
    pub verdict: Option<VerdictKind>,
    pub suggestions: Vec<DiagSuggestion>,
    pub wifi: DiagWifi,
    pub pon: DiagPon,
    pub npu_sqm: DiagNpuSqm,
    pub probes: DiagProbes,
}

/// Format a MAC address as redacted privacy-friendly suffix `..:aa:bb`.
pub fn format_mac_suffix(mac: &str) -> String {
    let parts: Vec<&str> = mac.trim().split(':').collect();
    if parts.len() == 6 {
        format!(
            "..:{}:{}",
            parts[4].to_ascii_lowercase(),
            parts[5].to_ascii_lowercase()
        )
    } else {
        "..:??:??".to_string()
    }
}

/// Parse default IPv4 gateway directly from `/proc/net/route` (little-endian hex u32).
pub fn parse_proc_route_gateway(route_text: &str) -> Option<String> {
    for line in route_text.lines().skip(1) {
        let cols: Vec<&str> = line.split_ascii_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let dest = cols[1];
        let gw_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // RTF_UP (0x1), destination == 00000000
        if dest != "00000000" || (flags & 0x1) == 0 {
            continue;
        }
        if let Ok(gw) = u32::from_str_radix(gw_hex, 16) {
            if gw != 0 {
                let b = gw.to_ne_bytes();
                return Some(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]));
            }
        }
    }
    None
}

/// Parse `ip route show default` fallback (handles PPPoE `dev pppoe-wan` peer routes).
pub fn parse_ip_route_default_gw(text: &str) -> Option<String> {
    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        for i in 0..toks.len().saturating_sub(1) {
            if toks[i] == "via" && is_valid_ipv4(toks[i + 1]) {
                return Some(toks[i + 1].to_string());
            }
        }
    }
    None
}

/// Parse PPPoE peer IPv4 from `ip -4 addr show dev pppoe-wan` (`peer A.B.C.D/32`).
pub fn parse_pppoe_peer_addr(text: &str) -> Option<String> {
    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        for i in 0..toks.len().saturating_sub(1) {
            if toks[i] == "peer" {
                let ip = toks[i + 1].split('/').next().unwrap_or("");
                if is_valid_ipv4(ip) {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

pub fn is_valid_ipv4(s: &str) -> bool {
    let mut parts = s.split('.');
    let mut cnt = 0;
    for p in &mut parts {
        if p.is_empty() || p.parse::<u8>().is_err() {
            return false;
        }
        cnt += 1;
    }
    cnt == 4
}

fn is_rfc1918_or_local(ip: &str) -> bool {
    let octs: Vec<u8> = ip.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if octs.len() != 4 {
        return true;
    }
    octs[0] == 10
        || octs[0] == 127
        || (octs[0] == 172 && (16..=31).contains(&octs[1]))
        || (octs[0] == 192 && octs[1] == 168)
        || (octs[0] == 169 && octs[1] == 254)
        || (octs[0] == 100 && (64..=127).contains(&octs[1]))
        || octs[0] >= 224
}

/// Parse `/proc/net/nf_conntrack` to compute:
/// 1. IPv4 UDP `[HW_OFFLOAD]` percentage (`udp_hw_offload_pct`);
/// 2. Top active non-DNS/non-QUIC interactive/game UDP destination IPv4 address.
pub fn parse_conntrack_diag(text: &str, vip_ips: &[String]) -> (Option<f64>, Option<String>) {
    let mut udp_total = 0u64;
    let mut udp_hw = 0u64;
    let mut best_game: Option<(u64, String)> = None;

    for line in text.lines() {
        let mut toks = line.split_ascii_whitespace();
        let Some(l3) = toks.next() else { continue };
        let _l3num = toks.next();
        let Some(proto) = toks.next() else { continue };
        if l3 != "ipv4" || proto != "udp" {
            continue;
        }
        udp_total += 1;
        if line.contains("[HW_OFFLOAD]") {
            udp_hw += 1;
        }
        if line.contains("[UNREPLIED]") {
            continue;
        }

        let mut src: Option<&str> = None;
        let mut dst: Option<&str> = None;
        let mut dport: Option<u16> = None;
        let mut pkts: u64 = 0;
        let mut mark: u32 = 0;

        for tok in toks {
            if src.is_none() {
                if let Some(v) = tok.strip_prefix("src=") {
                    src = Some(v);
                    continue;
                }
            }
            if dst.is_none() {
                if let Some(v) = tok.strip_prefix("dst=") {
                    dst = Some(v);
                    continue;
                }
            }
            if dport.is_none() {
                if let Some(v) = tok.strip_prefix("dport=") {
                    dport = v.parse::<u16>().ok();
                    continue;
                }
            }
            if pkts == 0 {
                if let Some(v) = tok.strip_prefix("packets=") {
                    pkts = v.parse::<u64>().unwrap_or(0);
                    continue;
                }
            }
            if let Some(m) = tok.strip_prefix("mark=") {
                mark = if let Some(hex) = m.strip_prefix("0x").or_else(|| m.strip_prefix("0X")) {
                    u32::from_str_radix(hex, 16).unwrap_or(0)
                } else {
                    m.parse::<u32>().unwrap_or(0)
                };
            }
        }

        let (Some(s_ip), Some(d_ip), Some(dp)) = (src, dst, dport) else {
            continue;
        };
        if matches!(dp, 53 | 67 | 68 | 123 | 137 | 138 | 443 | 1900 | 5353 | 5355) {
            continue;
        }
        if is_rfc1918_or_local(d_ip) {
            continue;
        }
        let is_sqm_interactive = ((mark & 0xFFFF_FFF8) == 0x5351_4D00 && (mark & 0x07) <= 1)
            || ((mark & 0xFFFF_0000) == 0x5351_0000 && (mark & 0x80) != 0 && (mark & 0x07) <= 1);
        let is_vip = vip_ips.iter().any(|v| v == s_ip);
        if is_sqm_interactive || is_vip {
            let score = pkts.saturating_add(if is_vip { 1000 } else { 0 });
            if best_game.as_ref().is_none_or(|(bs, _)| score > *bs) {
                best_game = Some((score, d_ip.to_string()));
            }
        }
    }

    let pct = if udp_total > 0 {
        Some(((udp_hw as f64) * 1000.0 / (udp_total as f64)).round() / 10.0)
    } else {
        None
    };
    (pct, best_game.map(|(_, ip)| ip))
}

/// Parse `iw dev <if> survey dump` to extract channel busy% and noise dBm for the active 5 GHz block.
pub fn parse_iw_survey_5g(text: &str) -> (Option<f64>, Option<i64>) {
    let mut in_5g_in_use = false;
    let mut active_ms: Option<u64> = None;
    let mut busy_ms: Option<u64> = None;
    let mut noise: Option<i64> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("frequency:") {
            let freq = line
                .strip_prefix("frequency:")
                .and_then(|s| s.split_ascii_whitespace().next())
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            in_5g_in_use = freq >= 5000 && line.contains("[in use]");
            if in_5g_in_use {
                active_ms = None;
                busy_ms = None;
                noise = None;
            }
            continue;
        }
        if !in_5g_in_use {
            continue;
        }
        if let Some(rest) = line.strip_prefix("noise:") {
            noise = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<i64>().ok());
        } else if let Some(rest) = line.strip_prefix("channel active time:") {
            active_ms = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("channel busy time:") {
            busy_ms = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        }
    }

    let busy_pct = match (active_ms, busy_ms) {
        (Some(a), Some(b)) if a > 0 => Some(((b as f64) * 1000.0 / (a as f64)).round() / 10.0),
        _ => None,
    };
    (busy_pct, noise)
}

/// Parse `nft list chain inet zte_sqm classify` to sum `SQM_RULE:MAC_VIP_Priority` packet hits.
pub fn parse_nft_vip_hits(text: &str) -> u64 {
    let mut hits = 0u64;
    for line in text.lines() {
        if !line.contains("MAC_VIP_Priority") {
            continue;
        }
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        for i in 0..toks.len().saturating_sub(1) {
            if toks[i] == "packets" {
                hits = hits.saturating_add(toks[i + 1].parse::<u64>().unwrap_or(0));
                break;
            }
        }
    }
    hits
}

/// True if a 5 GHz channel aligns with Apple AWDL native social channels (`149` or `44`).
pub fn is_awdl_aligned_channel(ch: Option<u64>) -> bool {
    matches!(ch, Some(149) | Some(44))
}

fn is_apple_hostname(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h.contains("ipad") || h.contains("iphone") || h.contains("mac") || h.contains("apple")
}

fn is_dual_band_primary_hostname(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    is_apple_hostname(&h)
        || h.contains("xiaomi")
        || h.contains("pixel")
        || h.contains("galaxy")
        || h.contains("huawei")
        || h.contains("oppo")
        || h.contains("vivo")
        || h.contains("oneplus")
        || h.contains("redmi")
        || h.contains("pc")
        || h.contains("laptop")
}

/// Classify the primary root-cause verdict and generate safe, actionable Chinese suggestions.
pub fn classify_verdict(rep: &DiagReport) -> (VerdictKind, Vec<DiagSuggestion>) {
    let mut suggestions: Vec<DiagSuggestion> = Vec::new();
    let mut seen_ids: HashSet<&'static str> = HashSet::new();
    let mut push_sug = |s: DiagSuggestion| {
        if seen_ids.insert(s.id) {
            suggestions.push(s);
        }
    };

    // Detect degraded MLO (links < 2) as a first-class actionable suggestion.
    if rep.wifi.mlo_configured && (!rep.wifi.mlo_active || rep.wifi.mlo_links < 2) {
        push_sug(DiagSuggestion {
            id: "heal_mlo_links",
            severity: "error",
            title_zh: format!("MLO 双链路异常（当前仅 {} 条链路）", rep.wifi.mlo_links),
            detail_zh: "修改信道或热重载可能导致 MLO 退化为单链路，可一键完整重启无线恢复双链路（不会中断 DFS 检测）。".to_string(),
            action: "heal_mlo",
        });
    }

    let has_vip_mismatch = rep.npu_sqm.vip_mac_mismatch > 0;
    if has_vip_mismatch {
        push_sug(DiagSuggestion {
            id: "fix_vip_hostname",
            severity: "warn",
            title_zh: format!("{} 条 VIP 加速规则未匹配在线设备", rep.npu_sqm.vip_mac_mismatch),
            detail_zh: "苹果设备开启「私有无线局域网地址」后会轮换 MAC；请为 VIP 规则填写主机名（如 iPad）启用自动追随。".to_string(),
            action: "manual",
        });
    }

    let has_awdl_thrash = !rep.wifi.awdl_aligned
        && rep.wifi.radio5g_channel.is_some()
        && rep
            .wifi
            .clients
            .iter()
            .any(|c| is_apple_hostname(&c.hostname) && c.pm_rate_per_s.unwrap_or(0.0) >= 1.5);
    if has_awdl_thrash {
        let ch = rep.wifi.radio5g_channel.unwrap_or(0);
        push_sug(DiagSuggestion {
            id: "switch_5g_ch149",
            severity: "warn",
            title_zh: format!("建议将 5 GHz 信道从 {ch} 调整为 149（80 MHz）"),
            detail_zh: "苹果终端（iPad/iPhone/Mac）在非 149/44 信道上会因 AWDL 周期离道触发高频休眠切换；切至 149 可显著降低游戏抖动且免 DFS 等待。".to_string(),
            action: "manual",
        });
    }

    let primary_on_2g = rep.wifi.radio5g_channel.is_none()
        || rep
            .wifi
            .clients
            .iter()
            .any(|c| c.band == "2.4g" && is_dual_band_primary_hostname(&c.hostname));
    if primary_on_2g {
        push_sug(DiagSuggestion {
            id: "move_client_5g",
            severity: "warn",
            title_zh: "主力设备停留在 2.4 GHz 或 5 GHz 射频未运行".to_string(),
            detail_zh: "请确认 5 GHz 射频参数合法（UNII-3 信道 149-165 仅支持 80 MHz），并让手机/平板优先连接 5 GHz 或 MLO。".to_string(),
            action: "manual",
        });
    }

    let sqm_standby = !rep.npu_sqm.sqm_enabled || !rep.npu_sqm.sqm_active;
    if sqm_standby {
        push_sug(DiagSuggestion {
            id: "enable_sqm",
            severity: "warn",
            title_zh: "智能流控（SQM）当前未激活".to_string(),
            detail_zh: "配置上下行签约带宽并应用 SQM，可在满载下载/上传时通过 NPU 硬件队列保护游戏包零排队。".to_string(),
            action: "sqm_apply",
        });
    }

    if rep.wifi.aql_mode == "throughput" {
        push_sug(DiagSuggestion {
            id: "enable_auto_aql",
            severity: "info",
            title_zh: "建议开启自适应低延迟空口（AQL: auto）".to_string(),
            detail_zh: "当前处于纯吞吐模式，改为「自适应」可在平时保持满速、检测到游戏 UDP 流 2 秒内自动收紧空口队列。".to_string(),
            action: "set_aql_auto",
        });
    }

    let gw_clean = rep.probes.pppoe_gw.ok && rep.probes.pppoe_gw.p50_ms.unwrap_or(999.0) < 8.0;
    let dns_p95 = rep
        .probes
        .dns_ali
        .p95_ms
        .into_iter()
        .chain(rep.probes.dns_dnspod.p95_ms)
        .fold(0.0_f64, f64::max);
    let dns_loss = rep
        .probes
        .dns_ali
        .loss_pct
        .into_iter()
        .chain(rep.probes.dns_dnspod.loss_pct)
        .fold(0.0_f64, f64::max);
    let dns_clean = (rep.probes.dns_ali.ok || rep.probes.dns_dnspod.ok) && dns_p95 < 25.0 && dns_loss < 2.0;

    let evening_congestion = rep.wifi.radio5g_busy_pct.unwrap_or(0.0) >= 20.0
        || (gw_clean && (dns_p95 >= 35.0 || dns_loss >= 5.0));
    if evening_congestion {
        push_sug(DiagSuggestion {
            id: "evening_congestion_tip",
            severity: "warn",
            title_zh: "空口占用或晚高峰公网抖动偏高".to_string(),
            detail_zh: "建议保持自适应 AQL 与动态测速（Autorate）开启，并避开邻居密集的 5 GHz 信道。".to_string(),
            action: if rep.wifi.aql_mode != "auto" {
                "set_aql_auto"
            } else {
                "manual"
            },
        });
    }

    let isp_cross_province = gw_clean
        && dns_clean
        && rep.probes.game_udp.ok
        && (rep.probes.game_udp.p50_ms.unwrap_or(0.0) >= 45.0
            || rep.probes.game_udp.loss_pct.unwrap_or(0.0) >= 2.0);
    if isp_cross_province {
        push_sug(DiagSuggestion {
            id: "isp_route_info",
            severity: "info",
            title_zh: "瓶颈位于运营商跨省骨干或游戏服节点".to_string(),
            detail_zh: "本地无线、光猫队列与省内 DNS 均健康，光猫侧已无明显额外延迟，可在游戏内切换同省大区或使用线路加速。".to_string(),
            action: "manual",
        });
    }

    // Priority verdict selection.
    let mlo_degraded = rep.wifi.mlo_configured && (!rep.wifi.mlo_active || rep.wifi.mlo_links < 2);
    let verdict = if has_vip_mismatch {
        VerdictKind::VipMacMismatch
    } else if has_awdl_thrash {
        VerdictKind::AwdlChannelMismatch
    } else if primary_on_2g || mlo_degraded {
        VerdictKind::LocalWifi2g
    } else if sqm_standby {
        VerdictKind::SqmStandby
    } else if evening_congestion {
        VerdictKind::EveningCongestion
    } else if isp_cross_province {
        VerdictKind::IspCrossProvince
    } else {
        VerdictKind::Optimal
    };

    (verdict, suggestions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_classifies_all_seven_scenarios_deterministically() {
        let mut base = DiagReport {
            ok: true,
            has_result: true,
            wifi: DiagWifi {
                radio5g_channel: Some(149),
                radio5g_width_mhz: Some(80),
                radio5g_busy_pct: Some(8.5),
                radio5g_noise_dbm: Some(-92),
                awdl_aligned: true,
                mlo_configured: true,
                mlo_active: true,
                mlo_links: 2,
                aql_mode: "auto".into(),
                aql_effective: "gaming".into(),
                clients: vec![DiagClient {
                    hostname: "iPad".into(),
                    ip: "192.168.1.139".into(),
                    mac_suffix: "..:f6:ae".into(),
                    band: "5g".into(),
                    rssi_dbm: Some(-60),
                    tx_mbps: Some(1200.9),
                    rx_mbps: Some(1200.9),
                    pm_rate_per_s: Some(0.2),
                    hw_offload_pct: Some(99.6),
                }],
            },
            npu_sqm: DiagNpuSqm {
                sqm_enabled: true,
                sqm_active: true,
                autorate_active: true,
                vip_rules: 1,
                vip_mac_mismatch: 0,
                vip_hits: 45,
                fullcone: Some(2),
                fullcone_active: Some(true),
                udp_hw_offload_pct: Some(98.4),
            },
            probes: DiagProbes {
                pppoe_gw: ProbeResult { target: Some("100.64.0.1".into()), p50_ms: Some(1.9), p95_ms: Some(2.3), loss_pct: Some(0.0), ok: true },
                dns_ali: ProbeResult { target: Some("223.5.5.5".into()), p50_ms: Some(5.6), p95_ms: Some(6.1), loss_pct: Some(0.0), ok: true },
                dns_dnspod: ProbeResult { target: Some("119.29.29.29".into()), p50_ms: Some(7.8), p95_ms: Some(8.2), loss_pct: Some(0.0), ok: true },
                game_udp: ProbeResult::default(),
            },
            ..DiagReport::default()
        };

        assert_eq!(classify_verdict(&base).0, VerdictKind::Optimal);

        // 1. ISP cross-province
        let mut r = base.clone();
        r.probes.game_udp = ProbeResult {
            target: Some("101.32.10.20".into()),
            p50_ms: Some(68.0),
            p95_ms: Some(75.0),
            loss_pct: Some(0.0),
            ok: true,
        };
        assert_eq!(classify_verdict(&r).0, VerdictKind::IspCrossProvince);

        // 2. Evening congestion
        let mut r = base.clone();
        r.wifi.radio5g_busy_pct = Some(28.5);
        assert_eq!(classify_verdict(&r).0, VerdictKind::EveningCongestion);

        // 3. SQM standby
        let mut r = base.clone();
        r.npu_sqm.sqm_active = false;
        assert_eq!(classify_verdict(&r).0, VerdictKind::SqmStandby);

        // 4. Local Wi-Fi 2.4G
        let mut r = base.clone();
        r.wifi.clients[0].band = "2.4g".into();
        assert_eq!(classify_verdict(&r).0, VerdictKind::LocalWifi2g);

        // 5. Apple AWDL channel mismatch
        let mut r = base.clone();
        r.wifi.radio5g_channel = Some(36);
        r.wifi.awdl_aligned = false;
        r.wifi.clients[0].pm_rate_per_s = Some(3.2);
        assert_eq!(classify_verdict(&r).0, VerdictKind::AwdlChannelMismatch);

        // 6. VIP MAC mismatch
        base.npu_sqm.vip_mac_mismatch = 1;
        assert_eq!(classify_verdict(&base).0, VerdictKind::VipMacMismatch);
    }

    #[test]
    fn conntrack_survey_route_and_nft_parsers_work() {
        let ct = "\
ipv4 2 udp 17 170 src=192.168.1.139 dst=101.32.10.20 sport=53000 dport=10012 packets=240 bytes=19200 src=101.32.10.20 dst=192.168.1.139 sport=10012 dport=53000 packets=240 bytes=22000 [HW_OFFLOAD] mark=0x535138d9 use=2\n\
ipv4 2 udp 17 170 src=192.168.1.139 dst=223.5.5.5 sport=53001 dport=53 packets=2 bytes=120 src=223.5.5.5 dst=192.168.1.139 sport=53 dport=53001 packets=2 bytes=220 [ASSURED] mark=0 use=2\n";
        let (pct, game) = parse_conntrack_diag(ct, &["192.168.1.139".into()]);
        assert_eq!(pct, Some(50.0));
        assert_eq!(game.as_deref(), Some("101.32.10.20"));

        let survey = "\
Survey data from zte-mld0\n\
\tfrequency:\t\t\t5745 MHz [in use]\n\
\tnoise:\t\t\t\t-92 dBm\n\
\tchannel active time:\t\t1000 ms\n\
\tchannel busy time:\t\t105 ms\n";
        assert_eq!(parse_iw_survey_5g(survey), (Some(10.5), Some(-92)));

        let nft = "ether saddr @zte_mac_vip counter packets 45 bytes 3600 ct mark set 0x535138d9 comment \"SQM_RULE:MAC_VIP_Priority\"\n";
        assert_eq!(parse_nft_vip_hits(nft), 45);
        assert_eq!(format_mac_suffix("AA:BB:CC:DD:F6:AE"), "..:f6:ae");
    }
}
