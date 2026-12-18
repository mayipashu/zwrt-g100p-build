// SPDX-License-Identifier: GPL-2.0-only
//! Nanosecond monotonic boot-phase timeline recorder (`/run/zwrt/boot-timing.json`).

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Mutex;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ns;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    Ok,
    Fallback,
    Skipped,
    Failed,
}

impl StepStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Fallback => "fallback",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BootStepTiming {
    pub phase: u8,
    pub name: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub duration_ns: u64,
    pub status: StepStatus,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct PhaseTiming {
    pub phase: u8,
    pub name: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub duration_ns: u64,
}

/// Thread-safe monotonic boot timeline (safe for parallel `.ko` loading in Phase 2).
pub struct BootTimeline {
    boot_origin_ns: u64,
    mode: String,
    overlay_mode: Mutex<String>,
    phases: Mutex<Vec<PhaseTiming>>,
    steps: Mutex<Vec<BootStepTiming>>,
}

impl BootTimeline {
    pub fn new(mode: impl Into<String>) -> Self {
        Self {
            boot_origin_ns: monotonic_ns(),
            mode: mode.into(),
            overlay_mode: Mutex::new("unknown".to_string()),
            phases: Mutex::new(Vec::with_capacity(4)),
            steps: Mutex::new(Vec::with_capacity(32)),
        }
    }

    pub fn set_overlay_mode(&self, mode: impl Into<String>) {
        if let Ok(mut g) = self.overlay_mode.lock() {
            *g = mode.into();
        }
    }

    pub fn overlay_mode(&self) -> String {
        self.overlay_mode
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "unknown".to_string())
    }

    pub fn record_step<F, T>(&self, phase: u8, name: &str, f: F) -> T
    where
        F: FnOnce() -> (StepStatus, String, T),
    {
        let start = monotonic_ns().saturating_sub(self.boot_origin_ns);
        let (status, detail, result) = f();
        let end = monotonic_ns().saturating_sub(self.boot_origin_ns);
        let duration_ns = end.saturating_sub(start);
        if let Ok(mut g) = self.steps.lock() {
            g.push(BootStepTiming {
                phase,
                name: name.to_string(),
                start_ns: start,
                end_ns: end,
                duration_ns,
                status,
                detail,
            });
        }
        result
    }

    pub fn record_phase<F, T>(&self, phase: u8, name: &str, f: F) -> T
    where
        F: FnOnce() -> T,
    {
        let start = monotonic_ns().saturating_sub(self.boot_origin_ns);
        let res = f();
        let end = monotonic_ns().saturating_sub(self.boot_origin_ns);
        let duration_ns = end.saturating_sub(start);
        if let Ok(mut g) = self.phases.lock() {
            g.push(PhaseTiming {
                phase,
                name: name.to_string(),
                start_ns: start,
                end_ns: end,
                duration_ns,
            });
        }
        res
    }

    pub fn steps(&self) -> Vec<BootStepTiming> {
        self.steps.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn phases(&self) -> Vec<PhaseTiming> {
        self.phases.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn total_ns(&self) -> u64 {
        monotonic_ns().saturating_sub(self.boot_origin_ns)
    }

    pub fn to_json(&self) -> String {
        let total_ns = self.total_ns();
        let phases = self.phases();
        let steps = self.steps();
        let overlay_mode = self.overlay_mode();

        let mut jw = JsonWriter::with_capacity(4096);
        jw.begin_obj();
        jw.kv_str("schema", "zwrt-boot-timing/v1");
        jw.kv_str("mode", &self.mode);
        jw.kv_str("overlay_mode", &overlay_mode);
        jw.kv_u64("total_boot_ns", total_ns);
        jw.kv_f64("total_boot_ms", (total_ns as f64) / 1_000_000.0, 3);

        jw.key_arr("phases");
        for p in &phases {
            jw.begin_obj();
            jw.kv_u64("phase", p.phase as u64);
            jw.kv_str("name", &p.name);
            jw.kv_u64("start_ns", p.start_ns);
            jw.kv_u64("end_ns", p.end_ns);
            jw.kv_u64("duration_ns", p.duration_ns);
            jw.kv_f64("duration_ms", (p.duration_ns as f64) / 1_000_000.0, 3);
            jw.end_obj();
        }
        jw.end_arr();

        jw.key_arr("steps");
        for s in &steps {
            jw.begin_obj();
            jw.kv_u64("phase", s.phase as u64);
            jw.kv_str("name", &s.name);
            jw.kv_u64("start_ns", s.start_ns);
            jw.kv_u64("end_ns", s.end_ns);
            jw.kv_u64("duration_ns", s.duration_ns);
            jw.kv_f64("duration_ms", (s.duration_ns as f64) / 1_000_000.0, 3);
            jw.kv_str("status", s.status.as_str());
            jw.kv_str("detail", &s.detail);
            jw.end_obj();
        }
        jw.end_arr();

        jw.end_obj();
        jw.into_string()
    }

    /// Atomically persist `/run/zwrt/boot-timing.json` (write `.tmp` + rename).
    pub fn write_atomic(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let payload = self.to_json();
        fs::write(&tmp, payload)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}
