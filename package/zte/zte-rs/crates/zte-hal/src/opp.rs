// SPDX-License-Identifier: GPL-2.0-only
//! Thermal and CPU OPP safe frequency table for fixed-rail ZX279133 / ZX279132 boards.

use crate::boards::{BoardProfile, SocFamily};

/// Single CPU operating performance point (OPP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuOppPoint {
    pub freq_khz: u32,
    pub freq_mhz: u32,
    pub nominal_uv: u32,
    pub clock_latency_ns: u32,
    pub safe_on_fixed_rail: bool,
    pub blocked_reason: Option<&'static str>,
}

/// Verified ZX279133 OPP table matching `zx279133.dtsi` + G100S/G100P fixed-rail safety limits.
/// 1300 MHz and 1400 MHz are explicitly blocked due to fixed hardware Vcore rail brownout (<3s).
pub static ZX279133_OPP_TABLE: &[CpuOppPoint] = &[
    CpuOppPoint {
        freq_khz: 500_000,
        freq_mhz: 500,
        nominal_uv: 842_000,
        clock_latency_ns: 300_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 688_128,
        freq_mhz: 688,
        nominal_uv: 850_000,
        clock_latency_ns: 300_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 900_000,
        freq_mhz: 900,
        nominal_uv: 858_000,
        clock_latency_ns: 300_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 1_000_000,
        freq_mhz: 1000,
        nominal_uv: 858_000,
        clock_latency_ns: 300_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 1_100_000,
        freq_mhz: 1100,
        nominal_uv: 865_000,
        clock_latency_ns: 310_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 1_200_000,
        freq_mhz: 1200,
        nominal_uv: 873_000,
        clock_latency_ns: 290_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 1_300_000,
        freq_mhz: 1300,
        nominal_uv: 873_000,
        clock_latency_ns: 290_000,
        safe_on_fixed_rail: false,
        blocked_reason: Some("blocked: fixed CPU Vcore rail browns out at 1300 MHz"),
    },
    CpuOppPoint {
        freq_khz: 1_400_000,
        freq_mhz: 1400,
        nominal_uv: 881_000,
        clock_latency_ns: 290_000,
        safe_on_fixed_rail: false,
        blocked_reason: Some("blocked: fixed CPU Vcore rail browns out at 1400 MHz"),
    },
];

/// Verified ZX279132 OPP table (quad Cortex-A53 capped at 1100 MHz).
pub static ZX279132_OPP_TABLE: &[CpuOppPoint] = &[
    CpuOppPoint {
        freq_khz: 500_000,
        freq_mhz: 500,
        nominal_uv: 842_000,
        clock_latency_ns: 300_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 688_128,
        freq_mhz: 688,
        nominal_uv: 850_000,
        clock_latency_ns: 300_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 900_000,
        freq_mhz: 900,
        nominal_uv: 858_000,
        clock_latency_ns: 300_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 1_000_000,
        freq_mhz: 1000,
        nominal_uv: 858_000,
        clock_latency_ns: 300_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 1_100_000,
        freq_mhz: 1100,
        nominal_uv: 865_000,
        clock_latency_ns: 310_000,
        safe_on_fixed_rail: true,
        blocked_reason: None,
    },
    CpuOppPoint {
        freq_khz: 1_200_000,
        freq_mhz: 1200,
        nominal_uv: 873_000,
        clock_latency_ns: 290_000,
        safe_on_fixed_rail: false,
        blocked_reason: Some("blocked: exceeds ZX279132 1100 MHz safe ceiling"),
    },
];

/// Return the full OPP table (safe + blocked entries) for a board's SoC family.
pub const fn opp_table_for_board(board: &BoardProfile) -> &'static [CpuOppPoint] {
    match board.soc {
        SocFamily::Zx279133 => ZX279133_OPP_TABLE,
        SocFamily::Zx279132 => ZX279132_OPP_TABLE,
    }
}

/// Return only the safe operating points permitted on this board.
pub fn safe_opps_for_board(board: &BoardProfile) -> Vec<&'static CpuOppPoint> {
    opp_table_for_board(board)
        .iter()
        .filter(|opp| {
            let rail_ok = !board.thermal_cpu.fixed_vcore_rail || opp.safe_on_fixed_rail;
            rail_ok
                && opp.freq_mhz >= board.thermal_cpu.min_cpu_mhz
                && opp.freq_mhz <= board.thermal_cpu.max_cpu_mhz
                && !board.thermal_cpu.blocked_mhz.contains(&opp.freq_mhz)
        })
        .collect()
}

/// Validate whether a requested CPU frequency (in MHz) is safe on this board.
pub fn validate_cpu_freq_mhz(board: &BoardProfile, mhz: u32) -> Result<&'static CpuOppPoint, String> {
    if board.thermal_cpu.blocked_mhz.contains(&mhz) {
        return Err(format!(
            "CPU frequency {} MHz is explicitly blocked on {} (fixed rail max {} MHz)",
            mhz, board.compatible, board.thermal_cpu.max_cpu_mhz
        ));
    }
    if mhz < board.thermal_cpu.min_cpu_mhz || mhz > board.thermal_cpu.max_cpu_mhz {
        return Err(format!(
            "CPU frequency {} MHz is outside safe range {}..={} MHz on {}",
            mhz, board.thermal_cpu.min_cpu_mhz, board.thermal_cpu.max_cpu_mhz, board.compatible
        ));
    }
    let table = opp_table_for_board(board);
    for opp in table {
        if opp.freq_mhz == mhz {
            if board.thermal_cpu.fixed_vcore_rail && !opp.safe_on_fixed_rail {
                return Err(format!(
                    "CPU frequency {} MHz is unsafe on fixed-rail board {}: {}",
                    mhz,
                    board.compatible,
                    opp.blocked_reason.unwrap_or("blocked OPP")
                ));
            }
            return Ok(opp);
        }
    }
    Err(format!(
        "CPU frequency {} MHz is not a verified OPP step on {} (supported: {})",
        mhz,
        board.compatible,
        safe_opps_for_board(board)
            .iter()
            .map(|o| o.freq_mhz.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// Clamp any requested frequency (in MHz) to the highest safe OPP <= requested (or min safe OPP).
pub fn clamp_safe_cpu_mhz(board: &BoardProfile, requested_mhz: u32) -> u32 {
    let safe = safe_opps_for_board(board);
    if safe.is_empty() {
        return board.thermal_cpu.max_cpu_mhz;
    }
    let mut best = safe[0].freq_mhz;
    for opp in safe {
        if opp.freq_mhz <= requested_mhz {
            best = opp.freq_mhz;
        }
    }
    best
}

/// Thermal state classification against the board's envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThermalStatus {
    Normal,
    Throttle,
    Critical,
}

impl ThermalStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Throttle => "throttle",
            Self::Critical => "critical",
        }
    }
}

/// Classify a measured SoC temperature (in Celsius) against the board envelope.
pub const fn classify_temp_c(board: &BoardProfile, temp_c: u32) -> ThermalStatus {
    if temp_c >= board.thermal_cpu.critical_temp_c {
        ThermalStatus::Critical
    } else if temp_c >= board.thermal_cpu.throttle_temp_c {
        ThermalStatus::Throttle
    } else {
        ThermalStatus::Normal
    }
}
