// SPDX-License-Identifier: GPL-2.0-only
//! Zero-NAND 24h MAC/app ring history (.zbh sparse binary + tmpfs delta base),
//! RTC-less `/var/run/sqm-npu-time-synced` NTP guard, and JSON serialization.

pub mod codec;
pub mod store;

pub use codec::{
    days_in_month, decode_zbh, encode_zbh_v3, epoch_plausible, format_hist_query_json,
    format_ipv4_be, format_mac_colon, format_ymd, hist_build_base_from_live,
    hist_compute_live_delta, hist_merge_app, hist_merge_mac_entry, is_valid_ymd,
    mac_policy_state_str, parse_ymd, prev_ymd, write_history_meta_json, write_mac_apps_cat_json,
    ymd_to_days, zbh_crc32_v2, SqmHistDaySum, SqmHistMac, SqmHistMeta, SqmHistTable, ZbhError,
    HIST_EPOCH_MAX, HIST_EPOCH_MIN, SQM_HIST_MAX_DAYS, SQM_HIST_MAX_MACS,
    SQM_HIST_MIN_DIRTY_BYTES, ZBH_APP_LEN, ZBH_APP_LEN_V3, ZBH_CRC_OFF, ZBH_HDR_LEN,
    ZBH_MAC_FIX_LEN, ZBH_MAGIC, ZBH_MAX_FILE, ZBH_SLOT_LEN, ZBH_VERSION_V1, ZBH_VERSION_V2,
    ZBH_VERSION_V3,
};
pub use store::{
    acquire_hist_lock, clock_synced, clock_synced_with, load_uci_cfg, today_ymd, today_ymd_with,
    ClearRangeResult, HistClock, HistLockGuard, HistStore, SqmHistConfig, SystemHistClock,
    SQM_HIST_BASE_PATH, SQM_HIST_DIR_PATH, SQM_HIST_FLAG_PATH, SQM_HIST_LOCK_PATH,
    SQM_HIST_NTP_MARKER, SQM_UCI_PATH,
};
