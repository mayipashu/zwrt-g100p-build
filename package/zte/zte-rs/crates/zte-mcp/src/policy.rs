// SPDX-License-Identifier: GPL-2.0-only
//! MCP Security Policy Engine + Transactional 60s `commit confirmed` Rollback Guard.

use crate::json_parse::{parse_json, JsonValue};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi;
use zte_sys::sysfs;

pub const DEFAULT_TX_TIMEOUT_SECS: u64 = 60;
pub const MIN_TX_TIMEOUT_SECS: u64 = 5;
pub const MAX_TX_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_CONFIG_PATH: &str = "/etc/zwrt/config.toml";
pub const DEFAULT_STATE_DIR: &str = "/run/zwrt/mcp";

static TX_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Constant-time byte slice comparison preventing Bearer token timing side-channels.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for i in 0..max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= ba ^ bb;
    }
    diff == 0
}

#[derive(Clone, Debug)]
pub struct McpSecurityPolicy {
    /// Read-only diagnostic tools enabled by default.
    pub read_enabled: bool,
    /// Write tools DISABLED by default unless `mcp.allow_writes = true` in config.
    pub allow_writes: bool,
    /// Allowed Bearer tokens on LAN / WireGuard HTTP transport.
    pub bearer_tokens: Vec<String>,
    /// Require Bearer token for non-loopback HTTP requests.
    pub require_bearer: bool,
    /// Allow unauthenticated loopback HTTP requests (for local tests / local cockpit).
    pub allow_loopback_noauth: bool,
    /// Automatic rollback timeout for confirmed transactions (default 60s).
    pub tx_timeout_secs: u64,
    /// State directory for persisting pending transaction guard state.
    pub state_dir: PathBuf,
}

impl Default for McpSecurityPolicy {
    fn default() -> Self {
        Self {
            read_enabled: true,
            allow_writes: false,
            bearer_tokens: Vec::new(),
            require_bearer: true,
            allow_loopback_noauth: true,
            tx_timeout_secs: DEFAULT_TX_TIMEOUT_SECS,
            state_dir: sysfs::resolve_path(DEFAULT_STATE_DIR),
        }
    }
}

impl McpSecurityPolicy {
    /// Load `[mcp]` policy from `/etc/zwrt/config.toml` (respecting `ZTE_SYSROOT`).
    pub fn load_from_config(config_path: Option<&Path>) -> Self {
        let mut pol = Self::default();
        let path = match config_path {
            Some(p) => p.to_path_buf(),
            None => sysfs::resolve_path(DEFAULT_CONFIG_PATH),
        };
        if let Ok(text) = fs::read_to_string(&path) {
            pol.apply_toml_text(&text);
        }
        pol
    }

    /// Parse `[mcp]` section from TOML text with zero external crates.
    pub fn apply_toml_text(&mut self, text: &str) {
        let mut in_mcp = false;
        for raw in text.lines() {
            let line = strip_toml_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let section = line[1..line.len() - 1].trim();
                in_mcp = section == "mcp";
                continue;
            }
            if !in_mcp {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "enabled" | "read_enabled" => {
                    if let Some(b) = parse_toml_bool(val) {
                        self.read_enabled = b;
                    }
                }
                "allow_writes" => {
                    if let Some(b) = parse_toml_bool(val) {
                        self.allow_writes = b;
                    }
                }
                "require_bearer" => {
                    if let Some(b) = parse_toml_bool(val) {
                        self.require_bearer = b;
                    }
                }
                "allow_loopback_noauth" => {
                    if let Some(b) = parse_toml_bool(val) {
                        self.allow_loopback_noauth = b;
                    }
                }
                "tx_timeout_secs" | "require_confirm_secs" => {
                    if let Ok(secs) = val.parse::<u64>() {
                        self.tx_timeout_secs =
                            secs.clamp(MIN_TX_TIMEOUT_SECS, MAX_TX_TIMEOUT_SECS);
                    }
                }
                "bearer_token" => {
                    let tok = unquote_toml_str(val);
                    if !tok.is_empty() && !self.bearer_tokens.iter().any(|t| t == &tok) {
                        self.bearer_tokens.push(tok);
                    }
                }
                "bearer_tokens" => {
                    for tok in parse_toml_str_array(val) {
                        if !tok.is_empty() && !self.bearer_tokens.iter().any(|t| t == &tok) {
                            self.bearer_tokens.push(tok);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Authorize an incoming request based on transport context & Bearer token.
    pub fn authorize(&self, auth: &AuthContext<'_>) -> Result<(), String> {
        if auth.is_stdio {
            return Ok(());
        }
        if auth.is_loopback && self.allow_loopback_noauth {
            return Ok(());
        }
        if !self.require_bearer {
            return Ok(());
        }
        if self.bearer_tokens.is_empty() {
            return Err(
                "MCP HTTP Bearer token is not configured in [mcp] config.toml; non-loopback access denied"
                    .to_string(),
            );
        }
        let Some(presented) = auth.bearer_token else {
            return Err("Missing Authorization: Bearer <token> header".to_string());
        };
        let matched = self
            .bearer_tokens
            .iter()
            .any(|expected| ct_eq(expected.as_bytes(), presented.as_bytes()));
        if matched {
            Ok(())
        } else {
            Err("Invalid Bearer token".to_string())
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AuthContext<'a> {
    pub bearer_token: Option<&'a str>,
    pub is_loopback: bool,
    pub is_stdio: bool,
}

impl<'a> AuthContext<'a> {
    pub fn stdio() -> Self {
        Self {
            bearer_token: None,
            is_loopback: true,
            is_stdio: true,
        }
    }

    pub fn http(bearer_token: Option<&'a str>, is_loopback: bool) -> Self {
        Self {
            bearer_token,
            is_loopback,
            is_stdio: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingTransaction {
    pub tx_id: String,
    pub tool_name: String,
    pub summary: String,
    pub created_epoch: u64,
    pub deadline_epoch: u64,
    pub created_mono_ms: u64,
    pub deadline_mono_ms: u64,
    /// Opaque rollback snapshot returned by backend prior to applying mutation.
    pub rollback_snapshot: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiredTxInfo {
    pub tx_id: String,
    pub tool_name: String,
    pub rollback_snapshot: String,
}

/// Thread-safe transactional rollback guard enforcing 60s `commit confirmed`.
pub struct TransactionGuard {
    state_dir: PathBuf,
    inner: Mutex<Option<PendingTransaction>>,
}

impl TransactionGuard {
    pub fn new(state_dir: PathBuf) -> Self {
        let mut initial = None;
        let state_file = state_dir.join("pending-tx.json");
        if let Ok(text) = fs::read_to_string(&state_file) {
            if let Some(tx) = parse_pending_tx(&text) {
                initial = Some(tx);
            }
        }
        Self {
            state_dir,
            inner: Mutex::new(initial),
        }
    }

    pub fn now_mono_ms() -> u64 {
        libc_ffi::monotonic_ms()
    }

    pub fn now_epoch() -> u64 {
        libc_ffi::realtime_sec()
    }

    /// Check whether a pending transaction has passed its deadline; if so, remove
    /// and return it so the caller immediately invokes backend rollback.
    pub fn take_if_expired(&self) -> Option<ExpiredTxInfo> {
        self.take_if_expired_at(Self::now_mono_ms(), Self::now_epoch())
    }

    pub fn take_if_expired_at(&self, now_mono_ms: u64, now_epoch: u64) -> Option<ExpiredTxInfo> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let expired = match guard.as_ref() {
            Some(tx) => {
                (tx.deadline_mono_ms > 0 && now_mono_ms >= tx.deadline_mono_ms)
                    || (tx.deadline_mono_ms == 0 && now_epoch >= tx.deadline_epoch)
            }
            None => false,
        };
        if expired {
            let tx = guard.take()?;
            let _ = fs::remove_file(self.state_dir.join("pending-tx.json"));
            Some(ExpiredTxInfo {
                tx_id: tx.tx_id,
                tool_name: tx.tool_name,
                rollback_snapshot: tx.rollback_snapshot,
            })
        } else {
            None
        }
    }

    pub fn current(&self) -> Option<PendingTransaction> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    }

    /// Arm a new pending transaction. Fails if another unconfirmed transaction is still active.
    pub fn begin(
        &self,
        tool_name: &str,
        summary: &str,
        timeout_secs: u64,
        rollback_snapshot: String,
    ) -> Result<PendingTransaction, String> {
        self.begin_at(
            tool_name,
            summary,
            timeout_secs,
            rollback_snapshot,
            Self::now_mono_ms(),
            Self::now_epoch(),
        )
    }

    pub fn begin_at(
        &self,
        tool_name: &str,
        summary: &str,
        timeout_secs: u64,
        rollback_snapshot: String,
        now_mono_ms: u64,
        now_epoch: u64,
    ) -> Result<PendingTransaction, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.as_ref() {
            return Err(format!(
                "Transaction '{}' ({}) is already pending confirmation; confirm or rollback first",
                existing.tx_id, existing.tool_name
            ));
        }
        let seq = TX_COUNTER.fetch_add(1, Ordering::Relaxed);
        let timeout = timeout_secs.clamp(MIN_TX_TIMEOUT_SECS, MAX_TX_TIMEOUT_SECS);
        let tx = PendingTransaction {
            tx_id: format!("tx-{now_epoch}-{seq}"),
            tool_name: tool_name.to_string(),
            summary: summary.to_string(),
            created_epoch: now_epoch,
            deadline_epoch: now_epoch.saturating_add(timeout),
            created_mono_ms: now_mono_ms,
            deadline_mono_ms: now_mono_ms.saturating_add(timeout.saturating_mul(1000)),
            rollback_snapshot,
        };
        self.persist_tx(&tx);
        *guard = Some(tx.clone());
        Ok(tx)
    }

    /// Confirm an active transaction if it matches `tx_id` and has not expired.
    pub fn confirm(&self, tx_id: &str) -> Result<PendingTransaction, (String, Option<ExpiredTxInfo>)> {
        self.confirm_at(tx_id, Self::now_mono_ms(), Self::now_epoch())
    }

    pub fn confirm_at(
        &self,
        tx_id: &str,
        now_mono_ms: u64,
        now_epoch: u64,
    ) -> Result<PendingTransaction, (String, Option<ExpiredTxInfo>)> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(active) = guard.as_ref() else {
            return Err(("No pending transaction to confirm".to_string(), None));
        };
        let expired = (active.deadline_mono_ms > 0 && now_mono_ms >= active.deadline_mono_ms)
            || (active.deadline_mono_ms == 0 && now_epoch >= active.deadline_epoch);
        if expired {
            let tx = guard.take().unwrap();
            let _ = fs::remove_file(self.state_dir.join("pending-tx.json"));
            return Err((
                format!(
                    "Transaction '{}' expired before confirmation and was rolled back",
                    tx.tx_id
                ),
                Some(ExpiredTxInfo {
                    tx_id: tx.tx_id,
                    tool_name: tx.tool_name,
                    rollback_snapshot: tx.rollback_snapshot,
                }),
            ));
        }
        if active.tx_id != tx_id {
            return Err((
                format!(
                    "Transaction ID mismatch: expected '{}', got '{}'",
                    active.tx_id, tx_id
                ),
                None,
            ));
        }
        let committed = guard.take().unwrap();
        let _ = fs::remove_file(self.state_dir.join("pending-tx.json"));
        Ok(committed)
    }

    /// Roll back the active transaction (if `tx_id` is provided, verifies it matches).
    pub fn rollback(&self, tx_id: Option<&str>) -> Result<PendingTransaction, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(active) = guard.as_ref() else {
            return Err("No pending transaction to roll back".to_string());
        };
        if let Some(id) = tx_id {
            if !id.is_empty() && active.tx_id != id {
                return Err(format!(
                    "Transaction ID mismatch: expected '{}', got '{}'",
                    active.tx_id, id
                ));
            }
        }
        let tx = guard.take().unwrap();
        let _ = fs::remove_file(self.state_dir.join("pending-tx.json"));
        Ok(tx)
    }

    fn persist_tx(&self, tx: &PendingTransaction) {
        if fs::create_dir_all(&self.state_dir).is_err() {
            return;
        }
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("tx_id", &tx.tx_id);
        w.kv_str("tool_name", &tx.tool_name);
        w.kv_str("summary", &tx.summary);
        w.kv_u64("created_epoch", tx.created_epoch);
        w.kv_u64("deadline_epoch", tx.deadline_epoch);
        w.kv_str("rollback_snapshot", &tx.rollback_snapshot);
        w.end_obj();
        let tmp = self.state_dir.join("pending-tx.json.tmp");
        let dst = self.state_dir.join("pending-tx.json");
        if fs::write(&tmp, w.as_str()).is_ok() {
            let _ = fs::rename(&tmp, &dst);
        }
    }
}

fn parse_pending_tx(text: &str) -> Option<PendingTransaction> {
    let val = parse_json(text).ok()?;
    let tx_id = val.get_str("tx_id")?.to_string();
    let tool_name = val.get_str("tool_name")?.to_string();
    let summary = val.get_str("summary").unwrap_or("").to_string();
    let created_epoch = val.get_u64("created_epoch").unwrap_or(0);
    let deadline_epoch = val.get_u64("deadline_epoch").unwrap_or(0);
    let rollback_snapshot = val.get_str("rollback_snapshot").unwrap_or("").to_string();
    Some(PendingTransaction {
        tx_id,
        tool_name,
        summary,
        created_epoch,
        deadline_epoch,
        created_mono_ms: 0,
        deadline_mono_ms: 0,
        rollback_snapshot,
    })
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_dq => escaped = true,
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            '#' if !in_dq && !in_sq => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_toml_bool(val: &str) -> Option<bool> {
    match val.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn unquote_toml_str(val: &str) -> String {
    let t = val.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_toml_str_array(val: &str) -> Vec<String> {
    let t = val.trim();
    let inner = t
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(t);
    inner
        .split(',')
        .map(unquote_toml_str)
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn serialize_tx_status(tx: Option<&PendingTransaction>) -> String {
    let mut w = JsonWriter::with_capacity(192);
    w.begin_obj();
    match tx {
        Some(t) => {
            let now = TransactionGuard::now_epoch();
            let remaining = t.deadline_epoch.saturating_sub(now);
            w.kv_bool("pending", true);
            w.kv_str("tx_id", &t.tx_id);
            w.kv_str("tool_name", &t.tool_name);
            w.kv_str("summary", &t.summary);
            w.kv_u64("deadline_epoch", t.deadline_epoch);
            w.kv_u64("remaining_secs", remaining);
        }
        None => {
            w.kv_bool("pending", false);
            w.kv_null("tx_id");
            w.kv_u64("remaining_secs", 0);
        }
    }
    w.end_obj();
    w.into_string()
}

/// Helper to check whether `JsonValue` is valid JSON object/array when embedding raw strings.
pub fn is_valid_json_text(raw: &str) -> bool {
    matches!(
        parse_json(raw),
        Ok(JsonValue::Object(_)) | Ok(JsonValue::Array(_))
    )
}
