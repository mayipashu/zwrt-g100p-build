// SPDX-License-Identifier: GPL-2.0-only
//! Quiet Off-Peak (e.g. 04:00) Wi-Fi Channel Congestion Evaluator & Safe Non-Disruptive
//! Channel Switch Recommendation Engine.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiBand {
    Band2g,
    Band5g,
}

impl WifiBand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Band2g => "2.4g",
            Self::Band5g => "5g",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSurvey {
    pub band: WifiBand,
    pub channel: u8,
    pub freq_mhz: u32,
    pub channel_busy_pct: u8,
    pub noise_floor_dbm: i16,
    pub obss_ap_count: u16,
    pub dfs_required: bool,
    pub radar_detected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuietWindowPolicy {
    /// Quiet window start hour (0..23), default 3 (03:00..05:00 centered on 04:00).
    pub start_hour: u8,
    /// Quiet window end hour exclusive (0..23), default 5.
    pub end_hour: u8,
    /// Minimum score improvement required to justify issuing a CSA switch.
    pub min_score_gain: i32,
    /// Minimum busy-% drop required when current channel is not severely congested.
    pub min_busy_reduction_pct: u8,
    /// Maximum active high-throughput / voice clients allowed during non-disruptive switch.
    pub max_active_realtime_clients: u16,
}

impl Default for QuietWindowPolicy {
    fn default() -> Self {
        Self {
            start_hour: 3,
            end_hour: 5,
            min_score_gain: 18,
            min_busy_reduction_pct: 15,
            max_active_realtime_clients: 0,
        }
    }
}

impl QuietWindowPolicy {
    pub fn in_quiet_window(&self, hour_0_23: u8) -> bool {
        let h = hour_0_23 % 24;
        if self.start_hour <= self.end_hour {
            h >= self.start_hour && h < self.end_hour
        } else {
            h >= self.start_hour || h < self.end_hour
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelRecommendation {
    pub band: WifiBand,
    pub current_channel: u8,
    pub recommended_channel: u8,
    pub recommended_width_mhz: u16,
    pub current_score: i32,
    pub recommended_score: i32,
    pub should_switch: bool,
    pub defer_reason: Option<String>,
    pub summary: String,
}

/// Scores a single channel survey sample (higher is cleaner; range roughly -150..100).
pub fn score_channel(s: &ChannelSurvey) -> i32 {
    if s.radar_detected {
        return -1_000;
    }
    let mut score = 100i32;
    // Heavy penalty for channel busy time (0..100% -> 0..-100)
    score -= s.channel_busy_pct as i32;
    // Overlapping BSS co-channel penalty
    score -= (s.obss_ap_count as i32).min(15) * 4;
    // Elevated noise floor penalty (above -90 dBm)
    if s.noise_floor_dbm > -90 {
        score -= ((s.noise_floor_dbm + 90) as i32).min(30) * 2;
    }

    match s.band {
        WifiBand::Band2g => {
            // Strictly prefer non-overlapping channels 1, 6, 11
            if !matches!(s.channel, 1 | 6 | 11) {
                score -= 35;
            }
        }
        WifiBand::Band5g => {
            // Prefer non-DFS channels (36..48, 149..161) to avoid CAC silence and radar drops
            if s.dfs_required {
                score -= 18;
            }
        }
    }
    score
}

/// Evaluates channel surveys and decides whether to perform a quiet non-disruptive channel switch.
pub fn evaluate_channel_plan(
    band: WifiBand,
    current_channel: u8,
    surveys: &[ChannelSurvey],
    policy: &QuietWindowPolicy,
    local_hour: u8,
    active_realtime_clients: u16,
) -> ChannelRecommendation {
    let band_surveys: Vec<&ChannelSurvey> = surveys
        .iter()
        .filter(|s| s.band == band && !s.radar_detected)
        .filter(|s| match band {
            WifiBand::Band2g => matches!(s.channel, 1 | 6 | 11),
            WifiBand::Band5g => matches!(
                s.channel,
                36 | 40 | 44 | 48 | 52 | 56 | 60 | 64 | 100 | 104 | 108 | 112 | 149 | 153 | 157 | 161
            ),
        })
        .collect();

    let cur_sample = surveys
        .iter()
        .find(|s| s.band == band && s.channel == current_channel);
    let current_score = cur_sample.map(score_channel).unwrap_or(0);
    let current_busy = cur_sample.map(|s| s.channel_busy_pct).unwrap_or(0);

    let best = band_surveys
        .iter()
        .map(|s| (*s, score_channel(s)))
        .max_by_key(|&(_, sc)| sc);

    let Some((best_s, best_score)) = best else {
        return ChannelRecommendation {
            band,
            current_channel,
            recommended_channel: current_channel,
            recommended_width_mhz: safe_width_mhz(band, current_busy, false),
            current_score,
            recommended_score: current_score,
            should_switch: false,
            defer_reason: Some("no_valid_survey_candidates".to_string()),
            summary: format!("keep ch {} (no survey candidates)", current_channel),
        };
    };

    let width_mhz = safe_width_mhz(band, best_s.channel_busy_pct, best_s.dfs_required);

    if best_s.channel == current_channel {
        return ChannelRecommendation {
            band,
            current_channel,
            recommended_channel: current_channel,
            recommended_width_mhz: width_mhz,
            current_score,
            recommended_score: best_score,
            should_switch: false,
            defer_reason: Some("already_optimal".to_string()),
            summary: format!(
                "ch {} already optimal (score {}, busy {}%)",
                current_channel, current_score, current_busy
            ),
        };
    }

    let score_gain = best_score - current_score;
    let busy_drop = current_busy.saturating_sub(best_s.channel_busy_pct);

    if score_gain < policy.min_score_gain && busy_drop < policy.min_busy_reduction_pct {
        return ChannelRecommendation {
            band,
            current_channel,
            recommended_channel: current_channel,
            recommended_width_mhz: safe_width_mhz(band, current_busy, false),
            current_score,
            recommended_score: best_score,
            should_switch: false,
            defer_reason: Some("below_hysteresis_margin".to_string()),
            summary: format!(
                "keep ch {} (gain +{} < {}, busy drop {}% < {}%)",
                current_channel,
                score_gain,
                policy.min_score_gain,
                busy_drop,
                policy.min_busy_reduction_pct
            ),
        };
    }

    if !policy.in_quiet_window(local_hour) {
        return ChannelRecommendation {
            band,
            current_channel,
            recommended_channel: best_s.channel,
            recommended_width_mhz: width_mhz,
            current_score,
            recommended_score: best_score,
            should_switch: false,
            defer_reason: Some(format!(
                "outside_quiet_window_hour_{:02}_target_{:02}_{:02}",
                local_hour, policy.start_hour, policy.end_hour
            )),
            summary: format!(
                "deferred ch {} -> {} ({} MHz, score {} -> {}) until {:02}:00 quiet window",
                current_channel,
                best_s.channel,
                width_mhz,
                current_score,
                best_score,
                policy.start_hour
            ),
        };
    }

    if active_realtime_clients > policy.max_active_realtime_clients {
        return ChannelRecommendation {
            band,
            current_channel,
            recommended_channel: best_s.channel,
            recommended_width_mhz: width_mhz,
            current_score,
            recommended_score: best_score,
            should_switch: false,
            defer_reason: Some(format!(
                "active_realtime_clients_{}",
                active_realtime_clients
            )),
            summary: format!(
                "deferred ch {} -> {} ({} active realtime STAs)",
                current_channel, best_s.channel, active_realtime_clients
            ),
        };
    }

    ChannelRecommendation {
        band,
        current_channel,
        recommended_channel: best_s.channel,
        recommended_width_mhz: width_mhz,
        current_score,
        recommended_score: best_score,
        should_switch: true,
        defer_reason: None,
        summary: format!(
            "CSA switch ch {} -> {} ({} MHz, busy {}% -> {}%, score {} -> {})",
            current_channel,
            best_s.channel,
            width_mhz,
            current_busy,
            best_s.channel_busy_pct,
            current_score,
            best_score
        ),
    }
}

/// Safe regulatory & MT7993 width cap: 2.4 GHz strictly <= 40 MHz (20 MHz when congested),
/// 5 GHz up to EHT160 on clean spectrum and 80 MHz when crowded.
pub fn safe_width_mhz(band: WifiBand, busy_pct: u8, dfs: bool) -> u16 {
    match band {
        WifiBand::Band2g => {
            if busy_pct >= 30 {
                20
            } else {
                40
            }
        }
        WifiBand::Band5g => {
            if busy_pct >= 45 || dfs {
                80
            } else {
                160
            }
        }
    }
}
