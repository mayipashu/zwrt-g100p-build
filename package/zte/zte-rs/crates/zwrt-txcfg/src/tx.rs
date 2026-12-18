// SPDX-License-Identifier: GPL-2.0-only
//! Atomic 60-second `commit confirmed` transactional configuration rollback engine.

use std::fs;
use std::path::{Path, PathBuf};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::realtime_sec;

use crate::diff::diff_configs;
use crate::schema::{write_file_atomic, ZwrtConfig};
use crate::toml::{parse_toml, serialize_toml, TomlTable, TomlValue};
use crate::validate::preflight_check;

pub const DEFAULT_CONFIRM_TIMEOUT_SECS: u64 = 60;
const STATE_FILE_NAME: &str = "tx_state.toml";
const SNAPSHOT_FILE_NAME: &str = "snapshot.toml";
const CANDIDATE_FILE_NAME: &str = "candidate.toml";
const DEFAULT_ACTIVE_NAME: &str = "active.toml";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    Idle,
    Pending,
    Confirmed,
    RolledBack,
    Expired,
}

impl TxStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::RolledBack => "rolled_back",
            Self::Expired => "expired",
        }
    }

    pub fn from_str_name(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "confirmed" => Self::Confirmed,
            "rolled_back" => Self::RolledBack,
            "expired" => Self::Expired,
            _ => Self::Idle,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionState {
    pub tx_id: String,
    pub status: TxStatus,
    pub started_at_sec: u64,
    pub deadline_sec: u64,
    pub timeout_secs: u64,
    pub active_config_path: String,
    pub snapshot_path: String,
    pub candidate_path: String,
    pub diff_count: usize,
    pub message: String,
}

impl Default for TransactionState {
    fn default() -> Self {
        Self {
            tx_id: String::new(),
            status: TxStatus::Idle,
            started_at_sec: 0,
            deadline_sec: 0,
            timeout_secs: 0,
            active_config_path: String::new(),
            snapshot_path: String::new(),
            candidate_path: String::new(),
            diff_count: 0,
            message: "no active transaction".to_string(),
        }
    }
}

impl TransactionState {
    pub fn remaining_secs(&self, now_sec: u64) -> u64 {
        if self.status != TxStatus::Pending {
            return 0;
        }
        self.deadline_sec.saturating_sub(now_sec)
    }

    pub fn to_json(&self, now_sec: u64) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_str("tx_id", &self.tx_id);
        w.kv_str("status", self.status.as_str());
        w.kv_u64("started_at_sec", self.started_at_sec);
        w.kv_u64("deadline_sec", self.deadline_sec);
        w.kv_u64("timeout_secs", self.timeout_secs);
        w.kv_u64("remaining_secs", self.remaining_secs(now_sec));
        w.kv_str("active_config_path", &self.active_config_path);
        w.kv_str("snapshot_path", &self.snapshot_path);
        w.kv_str("candidate_path", &self.candidate_path);
        w.kv_u64("diff_count", self.diff_count as u64);
        w.kv_str("message", &self.message);
        w.end_obj();
        w.into_string()
    }

    fn save(&self, state_dir: &Path) -> Result<(), String> {
        let mut t = TomlTable::new();
        t.insert("tx_id".into(), TomlValue::String(self.tx_id.clone()));
        t.insert(
            "status".into(),
            TomlValue::String(self.status.as_str().to_string()),
        );
        t.insert("started_at_sec".into(), TomlValue::Int(self.started_at_sec as i64));
        t.insert("deadline_sec".into(), TomlValue::Int(self.deadline_sec as i64));
        t.insert("timeout_secs".into(), TomlValue::Int(self.timeout_secs as i64));
        t.insert(
            "active_config_path".into(),
            TomlValue::String(self.active_config_path.clone()),
        );
        t.insert(
            "snapshot_path".into(),
            TomlValue::String(self.snapshot_path.clone()),
        );
        t.insert(
            "candidate_path".into(),
            TomlValue::String(self.candidate_path.clone()),
        );
        t.insert("diff_count".into(), TomlValue::Int(self.diff_count as i64));
        t.insert("message".into(), TomlValue::String(self.message.clone()));

        let mut root = TomlTable::new();
        root.insert("transaction".into(), TomlValue::Table(t));
        write_file_atomic(&state_dir.join(STATE_FILE_NAME), &serialize_toml(&root))
    }

    fn load(state_dir: &Path) -> Result<Self, String> {
        let path = state_dir.join(STATE_FILE_NAME);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read tx state '{}': {e}", path.display()))?;
        let root = parse_toml(&text).map_err(|e| e.to_string())?;
        let Some(t) = root.get("transaction").and_then(|v| v.as_table()) else {
            return Ok(Self::default());
        };
        Ok(Self {
            tx_id: t
                .get("tx_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            status: TxStatus::from_str_name(
                t.get("status").and_then(|v| v.as_str()).unwrap_or("idle"),
            ),
            started_at_sec: t
                .get("started_at_sec")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            deadline_sec: t
                .get("deadline_sec")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            timeout_secs: t
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            active_config_path: t
                .get("active_config_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            snapshot_path: t
                .get("snapshot_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            candidate_path: t
                .get("candidate_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            diff_count: t
                .get("diff_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize,
            message: t
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }
}

/// Query current transaction status inside `state_dir`.
pub fn tx_status(state_dir: &Path) -> Result<TransactionState, String> {
    TransactionState::load(state_dir)
}

/// Start a transactional `commit confirmed` operation inside `state_dir` (active config at `state_dir/active.toml`).
pub fn begin_confirmed(
    state_dir: &Path,
    new_cfg: &ZwrtConfig,
    timeout_secs: u64,
) -> Result<TransactionState, String> {
    let active_path = state_dir.join(DEFAULT_ACTIVE_NAME);
    begin_confirmed_at(
        state_dir,
        &active_path,
        new_cfg,
        timeout_secs,
        realtime_sec(),
    )
}

/// Start a transactional `commit confirmed` targeting an explicit active config path (e.g. `/etc/zwrt/config.toml`).
pub fn begin_confirmed_for_path(
    state_dir: &Path,
    active_config_path: &Path,
    new_cfg: &ZwrtConfig,
    timeout_secs: u64,
) -> Result<TransactionState, String> {
    begin_confirmed_at(
        state_dir,
        active_config_path,
        new_cfg,
        timeout_secs,
        realtime_sec(),
    )
}

/// Deterministic timestamp variant of `begin_confirmed` for exact unit testing.
pub fn begin_confirmed_at(
    state_dir: &Path,
    active_config_path: &Path,
    new_cfg: &ZwrtConfig,
    timeout_secs: u64,
    now_sec: u64,
) -> Result<TransactionState, String> {
    let report = preflight_check(new_cfg);
    if !report.ok {
        return Err(format!(
            "preflight validation rejected candidate config:\n{}",
            report.to_text()
        ));
    }

    fs::create_dir_all(state_dir)
        .map_err(|e| format!("failed to create state dir '{}': {e}", state_dir.display()))?;

    let existing_tx = TransactionState::load(state_dir)?;
    if existing_tx.status == TxStatus::Pending {
        return Err(format!(
            "transaction '{}' is already pending confirmation (confirm or rollback first)",
            existing_tx.tx_id
        ));
    }

    let timeout = timeout_secs.max(1);
    let old_cfg = if active_config_path.exists() {
        ZwrtConfig::load_file(active_config_path)?
    } else {
        ZwrtConfig::default()
    };
    let diff = diff_configs(&old_cfg, new_cfg);

    let snapshot_path = state_dir.join(SNAPSHOT_FILE_NAME);
    let candidate_path = state_dir.join(CANDIDATE_FILE_NAME);

    // 1. Atomic snapshot of previous known-good configuration
    old_cfg.save_atomic(&snapshot_path)?;
    // 2. Atomic archive of candidate configuration
    new_cfg.save_atomic(&candidate_path)?;
    // 3. Atomic commit of candidate into active configuration path
    new_cfg.save_atomic(active_config_path)?;

    let tx_id = format!("tx-{}-{}", now_sec, std::process::id());
    let state = TransactionState {
        tx_id,
        status: TxStatus::Pending,
        started_at_sec: now_sec,
        deadline_sec: now_sec.saturating_add(timeout),
        timeout_secs: timeout,
        active_config_path: active_config_path.to_string_lossy().to_string(),
        snapshot_path: snapshot_path.to_string_lossy().to_string(),
        candidate_path: candidate_path.to_string_lossy().to_string(),
        diff_count: diff.len(),
        message: format!(
            "awaiting confirmation within {timeout}s ({} changes)",
            diff.len()
        ),
    };
    state.save(state_dir)?;
    Ok(state)
}

/// Confirm the currently pending transaction, making the new configuration permanent.
pub fn confirm(state_dir: &Path) -> Result<TransactionState, String> {
    let mut state = TransactionState::load(state_dir)?;
    if state.status != TxStatus::Pending {
        return Err(format!(
            "no pending transaction to confirm (current status: {})",
            state.status.as_str()
        ));
    }
    state.status = TxStatus::Confirmed;
    state.deadline_sec = 0;
    state.message = format!("transaction '{}' confirmed permanently", state.tx_id);
    state.save(state_dir)?;
    Ok(state)
}

/// Roll back the pending transaction immediately, atomically restoring the pre-commit snapshot.
pub fn rollback(state_dir: &Path) -> Result<TransactionState, String> {
    rollback_with_status(state_dir, TxStatus::RolledBack, "manual rollback completed")
}

fn rollback_with_status(
    state_dir: &Path,
    final_status: TxStatus,
    reason: &str,
) -> Result<TransactionState, String> {
    let mut state = TransactionState::load(state_dir)?;
    if state.status != TxStatus::Pending {
        return Err(format!(
            "no pending transaction to roll back (current status: {})",
            state.status.as_str()
        ));
    }
    let snap_path = if state.snapshot_path.is_empty() {
        state_dir.join(SNAPSHOT_FILE_NAME)
    } else {
        PathBuf::from(&state.snapshot_path)
    };
    let active_path = if state.active_config_path.is_empty() {
        state_dir.join(DEFAULT_ACTIVE_NAME)
    } else {
        PathBuf::from(&state.active_config_path)
    };

    let snap_text = fs::read_to_string(&snap_path).map_err(|e| {
        format!(
            "failed to read rollback snapshot '{}': {e}",
            snap_path.display()
        )
    })?;
    // Ensure snapshot parses cleanly before replacing active config
    let _ = ZwrtConfig::from_toml(&snap_text).map_err(|e| e.to_string())?;
    write_file_atomic(&active_path, &snap_text)?;

    state.status = final_status;
    state.deadline_sec = 0;
    state.message = format!("transaction '{}' reverted: {reason}", state.tx_id);
    state.save(state_dir)?;
    Ok(state)
}

/// Check whether a pending transaction has passed its confirmation deadline;
/// if expired, automatically reverts the active config from snapshot and returns `Ok(Some(state))`.
pub fn check_expired(state_dir: &Path) -> Result<Option<TransactionState>, String> {
    check_expired_at(state_dir, realtime_sec())
}

/// Deterministic timestamp variant of `check_expired` for unit tests and daemon watchdogs.
pub fn check_expired_at(
    state_dir: &Path,
    now_sec: u64,
) -> Result<Option<TransactionState>, String> {
    let state = TransactionState::load(state_dir)?;
    if state.status != TxStatus::Pending {
        return Ok(None);
    }
    if now_sec >= state.deadline_sec {
        let reverted = rollback_with_status(
            state_dir,
            TxStatus::Expired,
            "confirmation deadline elapsed (auto-rollback)",
        )?;
        Ok(Some(reverted))
    } else {
        Ok(None)
    }
}
