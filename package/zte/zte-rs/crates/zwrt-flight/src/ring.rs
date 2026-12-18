// SPDX-License-Identifier: GPL-2.0-only
//! Strict 256 KiB bounded ring-buffer Hardware Flight Recorder + JSON persistence.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::Path;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

/// Hard maximum memory and serialized snapshot budget: 256 KiB.
pub const MAX_RING_BYTES: usize = 256 * 1024;
pub const DEFAULT_RING_PATH: &str = "/run/zwrt/flight.json";
const MAX_SUMMARY_BYTES: usize = 512;
const MAX_METRIC_VAL_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EventKind {
    PpuTrap,
    ZcamCollision,
    WoeFallback,
    IdmTcpOooSpike,
    OpticalDrift,
    WanFailover,
    MloDisconnect,
    CgroupPressure,
    TxRollback,
    AutoHeal,
}

impl EventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PpuTrap => "PpuTrap",
            Self::ZcamCollision => "ZcamCollision",
            Self::WoeFallback => "WoeFallback",
            Self::IdmTcpOooSpike => "IdmTcpOooSpike",
            Self::OpticalDrift => "OpticalDrift",
            Self::WanFailover => "WanFailover",
            Self::MloDisconnect => "MloDisconnect",
            Self::CgroupPressure => "CgroupPressure",
            Self::TxRollback => "TxRollback",
            Self::AutoHeal => "AutoHeal",
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "PpuTrap" | "ppu_trap" => Some(Self::PpuTrap),
            "ZcamCollision" | "zcam_collision" => Some(Self::ZcamCollision),
            "WoeFallback" | "woe_fallback" => Some(Self::WoeFallback),
            "IdmTcpOooSpike" | "idm_tcp_ooo_spike" => Some(Self::IdmTcpOooSpike),
            "OpticalDrift" | "optical_drift" => Some(Self::OpticalDrift),
            "WanFailover" | "wan_failover" => Some(Self::WanFailover),
            "MloDisconnect" | "mlo_disconnect" => Some(Self::MloDisconnect),
            "CgroupPressure" | "cgroup_pressure" => Some(Self::CgroupPressure),
            "TxRollback" | "tx_rollback" => Some(Self::TxRollback),
            "AutoHeal" | "auto_heal" => Some(Self::AutoHeal),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Critical => "critical",
        }
    }

    pub fn from_str_name(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "critical" | "crit" | "error" => Self::Critical,
            "warn" | "warning" => Self::Warn,
            _ => Self::Info,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlightEvent {
    pub seq: u64,
    pub ts_sec: u64,
    pub uptime_ms: u64,
    pub kind: EventKind,
    pub severity: Severity,
    pub subsystem: String,
    pub summary: String,
    pub metrics: BTreeMap<String, String>,
}

impl FlightEvent {
    pub fn new(
        kind: EventKind,
        severity: Severity,
        subsystem: impl Into<String>,
        summary: impl Into<String>,
        metrics: BTreeMap<String, String>,
    ) -> Self {
        Self {
            seq: 0,
            ts_sec: realtime_sec(),
            uptime_ms: monotonic_ms(),
            kind,
            severity,
            subsystem: subsystem.into(),
            summary: summary.into(),
            metrics,
        }
    }

    /// Exact serialized JSON byte footprint of this event (including trailing comma).
    pub fn serialized_bytes(&self) -> usize {
        let mut w = JsonWriter::with_capacity(256);
        write_event_json(&mut w, self);
        w.as_str().len() + 1
    }

    fn clamp_fields(&mut self) {
        truncate_utf8(&mut self.summary, MAX_SUMMARY_BYTES);
        truncate_utf8(&mut self.subsystem, 64);
        for v in self.metrics.values_mut() {
            truncate_utf8(v, MAX_METRIC_VAL_BYTES);
        }
    }
}

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

/// Bounded FIFO ring buffer strictly capped at `max_bytes` (default 256 KiB).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlightRing {
    max_bytes: usize,
    used_bytes: usize,
    next_seq: u64,
    evicted_count: u64,
    events: VecDeque<FlightEvent>,
}

const JSON_ENVELOPE_OVERHEAD: usize = 256;

impl Default for FlightRing {
    fn default() -> Self {
        Self::new(MAX_RING_BYTES)
    }
}

impl FlightRing {
    pub fn new(max_bytes: usize) -> Self {
        let cap = max_bytes.max(1024);
        Self {
            max_bytes: cap,
            used_bytes: JSON_ENVELOPE_OVERHEAD,
            next_seq: 1,
            evicted_count: 0,
            events: VecDeque::new(),
        }
    }

    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub const fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn events(&self) -> &VecDeque<FlightEvent> {
        &self.events
    }

    pub fn recent(&self, limit: usize) -> Vec<FlightEvent> {
        if limit == 0 || limit >= self.events.len() {
            return self.events.iter().cloned().collect();
        }
        let skip = self.events.len() - limit;
        self.events.iter().skip(skip).cloned().collect()
    }

    pub fn clear(&mut self) {
        self.events.clear();
        self.used_bytes = JSON_ENVELOPE_OVERHEAD;
    }

    /// Push a new event into the ring, evicting oldest entries FIFO so total footprint
    /// strictly stays <= `self.max_bytes`. Returns assigned sequence number.
    pub fn push(&mut self, mut ev: FlightEvent) -> u64 {
        ev.clamp_fields();
        let seq = if ev.seq == 0 {
            let s = self.next_seq;
            self.next_seq += 1;
            s
        } else {
            if ev.seq >= self.next_seq {
                self.next_seq = ev.seq + 1;
            }
            ev.seq
        };
        ev.seq = seq;

        let ev_bytes = ev.serialized_bytes();
        // If even a single event exceeds budget minus envelope, drop metrics to guarantee cap.
        let budget = self.max_bytes.saturating_sub(JSON_ENVELOPE_OVERHEAD);
        let ev_bytes = if ev_bytes > budget {
            ev.metrics.clear();
            truncate_utf8(&mut ev.summary, budget.saturating_sub(160));
            ev.serialized_bytes()
        } else {
            ev_bytes
        };

        while self.used_bytes.saturating_add(ev_bytes) > self.max_bytes {
            if let Some(old) = self.events.pop_front() {
                let old_bytes = old.serialized_bytes();
                self.used_bytes = self
                    .used_bytes
                    .saturating_sub(old_bytes)
                    .max(JSON_ENVELOPE_OVERHEAD);
                self.evicted_count = self.evicted_count.saturating_add(1);
            } else {
                break;
            }
        }

        self.used_bytes = self.used_bytes.saturating_add(ev_bytes);
        self.events.push_back(ev);
        seq
    }

    /// Serialize ring buffer to RFC 8259 JSON (guaranteed <= `max_bytes`).
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(self.used_bytes.min(self.max_bytes));
        w.begin_obj();
        w.kv_u64("schema_version", 1);
        w.kv_u64("max_bytes", self.max_bytes as u64);
        w.kv_u64("used_bytes", self.used_bytes as u64);
        w.kv_u64("event_count", self.events.len() as u64);
        w.kv_u64("evicted_count", self.evicted_count);
        w.kv_u64("next_seq", self.next_seq);
        w.key_arr("events");
        for ev in &self.events {
            write_event_json(&mut w, ev);
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }

    /// Parse a previously persisted `flight.json` ring snapshot.
    pub fn from_json(src: &str) -> Result<Self, String> {
        let val = parse_json(src)?;
        let obj = val
            .as_obj()
            .ok_or_else(|| "flight ring root must be a JSON object".to_string())?;
        let max_bytes = obj
            .get("max_bytes")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(MAX_RING_BYTES);
        let mut ring = Self::new(max_bytes);
        if let Some(evicted) = obj.get("evicted_count").and_then(|v| v.as_u64()) {
            ring.evicted_count = evicted;
        }
        if let Some(nseq) = obj.get("next_seq").and_then(|v| v.as_u64()) {
            ring.next_seq = nseq.max(1);
        }
        if let Some(arr) = obj.get("events").and_then(|v| v.as_arr()) {
            for item in arr {
                if let Some(eo) = item.as_obj() {
                    let Some(kind_s) = eo.get("kind").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let Some(kind) = EventKind::from_str_name(kind_s) else {
                        continue;
                    };
                    let mut metrics = BTreeMap::new();
                    if let Some(mo) = eo.get("metrics").and_then(|v| v.as_obj()) {
                        for (mk, mv) in mo {
                            if let Some(ms) = mv.as_str() {
                                metrics.insert(mk.clone(), ms.to_string());
                            } else if let Some(mi) = mv.as_i64() {
                                metrics.insert(mk.clone(), mi.to_string());
                            }
                        }
                    }
                    let ev = FlightEvent {
                        seq: eo.get("seq").and_then(|v| v.as_u64()).unwrap_or(0),
                        ts_sec: eo.get("ts_sec").and_then(|v| v.as_u64()).unwrap_or(0),
                        uptime_ms: eo.get("uptime_ms").and_then(|v| v.as_u64()).unwrap_or(0),
                        kind,
                        severity: Severity::from_str_name(
                            eo.get("severity").and_then(|v| v.as_str()).unwrap_or("info"),
                        ),
                        subsystem: eo
                            .get("subsystem")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        summary: eo
                            .get("summary")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        metrics,
                    };
                    ring.push(ev);
                }
            }
        }
        Ok(ring)
    }

    pub fn load_or_empty(path: &Path) -> Self {
        if !path.exists() {
            return Self::default();
        }
        fs::read_to_string(path)
            .ok()
            .and_then(|txt| Self::from_json(&txt).ok())
            .unwrap_or_default()
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
            }
        }
        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("flight"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        let payload = self.to_json();
        {
            let mut f = fs::File::create(&tmp_path)
                .map_err(|e| format!("failed to create '{}': {e}", tmp_path.display()))?;
            f.write_all(payload.as_bytes())
                .map_err(|e| format!("failed to write '{}': {e}", tmp_path.display()))?;
            f.sync_all()
                .map_err(|e| format!("failed to fsync '{}': {e}", tmp_path.display()))?;
        }
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "failed to rename '{}' -> '{}': {e}",
                tmp_path.display(),
                path.display()
            )
        })
    }
}

pub fn write_event_json(w: &mut JsonWriter, ev: &FlightEvent) {
    w.begin_obj();
    w.kv_u64("seq", ev.seq);
    w.kv_u64("ts_sec", ev.ts_sec);
    w.kv_u64("uptime_ms", ev.uptime_ms);
    w.kv_str("kind", ev.kind.as_str());
    w.kv_str("severity", ev.severity.as_str());
    w.kv_str("subsystem", &ev.subsystem);
    w.kv_str("summary", &ev.summary);
    w.key_obj("metrics");
    for (k, v) in &ev.metrics {
        w.kv_str(k, v);
    }
    w.end_obj();
    w.end_obj();
}

// --- Zero-dependency minimal RFC 8259 JSON parser (internal helper) ---

#[derive(Clone, Debug)]
pub(crate) enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(f) => Some(*f),
            Self::Int(i) => Some(*i as f64),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(JsonVal::Str),
            Some(b't') => self.expect_kw(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.expect_kw(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.expect_kw(b"null", JsonVal::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_num(),
            Some(c) => Err(format!("unexpected byte '{}' at {}", c as char, self.pos)),
            None => Err("unexpected EOF in JSON".to_string()),
        }
    }

    fn expect_kw(&mut self, kw: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(kw) {
            self.pos += kw.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated JSON escape".to_string());
                }
                match self.bytes[self.pos] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'u' => {
                        if self.pos + 4 >= self.bytes.len() {
                            return Err("truncated \\u escape".to_string());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos + 1..self.pos + 5])
                            .map_err(|_| "non-ASCII \\u escape".to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("bad \\u escape '{hex}'"))?;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                        self.pos += 4;
                    }
                    other => out.push(other as char),
                }
                self.pos += 1;
            } else {
                let ch = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| "invalid UTF-8".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'0'..=b'9' => self.pos += 1,
                b'.' | b'e' | b'E' | b'+' | b'-' => {
                    is_float = true;
                    self.pos += 1;
                }
                _ => break,
            }
        }
        let s = &self.src[start..self.pos];
        if !is_float {
            if let Ok(i) = s.parse::<i64>() {
                return Ok(JsonVal::Int(i));
            }
        }
        s.parse::<f64>()
            .map(JsonVal::Float)
            .map_err(|_| format!("invalid JSON number '{s}'"))
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(JsonVal::Arr(out));
            }
            out.push(self.parse_val()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(out));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(JsonVal::Obj(map));
            }
            let k = self.parse_str()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let v = self.parse_val()?;
            map.insert(k, v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }
}

pub(crate) fn parse_json(src: &str) -> Result<JsonVal, String> {
    let mut p = JsonParser::new(src);
    p.parse_val()
}
