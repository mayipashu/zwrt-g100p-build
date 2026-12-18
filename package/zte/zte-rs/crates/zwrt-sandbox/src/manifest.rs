// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `manifest.toml` parser, serializer, and hardened app presets
//! for sandboxed apps in `/overlay/zwrt-apps/<name>/manifest.toml`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use crate::cgroup::{format_byte_size, parse_byte_size, parse_cpu_max, AppCgroupLimits};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppPreset {
    Mihomo,
    SingBox,
    AdGuardHome,
    Alist,
    Custom,
}

impl AppPreset {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mihomo" | "clash" => Ok(Self::Mihomo),
            "sing-box" | "singbox" => Ok(Self::SingBox),
            "adguardhome" | "adguard" | "agh" => Ok(Self::AdGuardHome),
            "alist" => Ok(Self::Alist),
            "custom" => Ok(Self::Custom),
            other => Err(format!("unknown app preset: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mihomo => "mihomo",
            Self::SingBox => "sing-box",
            Self::AdGuardHome => "adguardhome",
            Self::Alist => "alist",
            Self::Custom => "custom",
        }
    }

    /// Tailored conservative cgroup v2 budgets for 512 MiB ZTE G100S/G100P routers.
    pub fn default_limits(&self) -> AppCgroupLimits {
        match self {
            Self::Mihomo => AppCgroupLimits {
                memory_high_bytes: 56 * 1024 * 1024,
                memory_max_bytes: 72 * 1024 * 1024,
                cpu_quota_us: 30_000,
                cpu_period_us: 100_000,
                pids_max: 48,
            },
            Self::SingBox => AppCgroupLimits {
                memory_high_bytes: 48 * 1024 * 1024,
                memory_max_bytes: 64 * 1024 * 1024,
                cpu_quota_us: 30_000,
                cpu_period_us: 100_000,
                pids_max: 48,
            },
            Self::AdGuardHome => AppCgroupLimits {
                memory_high_bytes: 40 * 1024 * 1024,
                memory_max_bytes: 56 * 1024 * 1024,
                cpu_quota_us: 20_000,
                cpu_period_us: 100_000,
                pids_max: 32,
            },
            Self::Alist => AppCgroupLimits {
                memory_high_bytes: 48 * 1024 * 1024,
                memory_max_bytes: 64 * 1024 * 1024,
                cpu_quota_us: 25_000,
                cpu_period_us: 100_000,
                pids_max: 48,
            },
            Self::Custom => AppCgroupLimits {
                memory_high_bytes: 32 * 1024 * 1024,
                memory_max_bytes: 48 * 1024 * 1024,
                cpu_quota_us: 20_000,
                cpu_period_us: 100_000,
                pids_max: 32,
            },
        }
    }

    pub fn default_args(&self, app_dir: &Path) -> Vec<String> {
        let cfg = app_dir.join("config").to_string_lossy().into_owned();
        let data = app_dir.join("data").to_string_lossy().into_owned();
        match self {
            Self::Mihomo => vec!["-d".to_string(), cfg],
            Self::SingBox => vec![
                "run".to_string(),
                "-c".to_string(),
                format!("{cfg}/config.json"),
            ],
            Self::AdGuardHome => vec![
                "-c".to_string(),
                format!("{cfg}/AdGuardHome.yaml"),
                "-w".to_string(),
                data,
            ],
            Self::Alist => vec!["server".to_string(), "--data".to_string(), data],
            Self::Custom => Vec::new(),
        }
    }
}

/// Validate strict sandbox app name to block path traversal (`../`) or invalid cgroup names.
pub fn validate_app_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 32 {
        return Err(format!("app name length must be 1..=32: {name:?}"));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(format!(
            "app name must start with lowercase ASCII letter or digit: {name:?}"
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "app name may only contain [a-z0-9_-]: {name:?}"
        ));
    }
    if matches!(name, "system-core" | "apps-optional" | "ksmbd") {
        return Err(format!("reserved sandbox name: {name}"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppManifest {
    pub name: String,
    pub version: String,
    pub preset: AppPreset,
    pub binary: String,
    pub args: Vec<String>,
    pub workdir: String,
    pub enabled: bool,
    pub auto_restart: bool,
    pub limits: AppCgroupLimits,
    pub env: BTreeMap<String, String>,
}

impl AppManifest {
    pub fn to_toml(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("# ZWRT-OS 2.0 Sandboxed App Manifest\n");
        out.push_str(&format!("name = {}\n", toml_quote(&self.name)));
        out.push_str(&format!("version = {}\n", toml_quote(&self.version)));
        out.push_str(&format!("preset = {}\n", toml_quote(self.preset.as_str())));
        out.push_str(&format!("binary = {}\n", toml_quote(&self.binary)));
        out.push_str("args = [");
        for (i, a) in self.args.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&toml_quote(a));
        }
        out.push_str("]\n");
        out.push_str(&format!("workdir = {}\n", toml_quote(&self.workdir)));
        out.push_str(&format!("enabled = {}\n", self.enabled));
        out.push_str(&format!("auto_restart = {}\n", self.auto_restart));

        out.push_str("\n[limits]\n");
        out.push_str(&format!(
            "memory_high = {}\n",
            toml_quote(&format_byte_size(self.limits.memory_high_bytes))
        ));
        out.push_str(&format!(
            "memory_max = {}\n",
            toml_quote(&format_byte_size(self.limits.memory_max_bytes))
        ));
        out.push_str(&format!(
            "cpu_max = {}\n",
            toml_quote(&self.limits.cpu_max_string())
        ));
        out.push_str(&format!("pids_max = {}\n", self.limits.pids_max));

        if !self.env.is_empty() {
            out.push_str("\n[env]\n");
            for (k, v) in &self.env {
                out.push_str(&format!("{k} = {}\n", toml_quote(v)));
            }
        }
        out
    }

    pub fn from_toml(text: &str) -> Result<Self, String> {
        let mut name = String::new();
        let mut version = "1.0.0".to_string();
        let mut preset = AppPreset::Custom;
        let mut binary = String::new();
        let mut args = Vec::new();
        let mut workdir = String::new();
        let mut enabled = true;
        let mut auto_restart = true;
        let mut limits = AppCgroupLimits::default();
        let mut env = BTreeMap::new();

        let mut section = String::new();
        for raw_line in text.lines() {
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_string();
                continue;
            }
            let Some((lhs, rhs)) = line.split_once('=') else {
                return Err(format!("invalid TOML line: {line}"));
            };
            let key = lhs.trim();
            let val = rhs.trim();

            match section.as_str() {
                "" => match key {
                    "name" => name = parse_toml_string(val)?,
                    "version" => version = parse_toml_string(val)?,
                    "preset" => preset = AppPreset::parse(&parse_toml_string(val)?)?,
                    "binary" => binary = parse_toml_string(val)?,
                    "args" => args = parse_toml_string_array(val)?,
                    "workdir" => workdir = parse_toml_string(val)?,
                    "enabled" => enabled = parse_toml_bool(val)?,
                    "auto_restart" => auto_restart = parse_toml_bool(val)?,
                    _ => {}
                },
                "limits" => match key {
                    "memory_high" => {
                        let s = if val.starts_with('"') {
                            parse_toml_string(val)?
                        } else {
                            val.to_string()
                        };
                        limits.memory_high_bytes = parse_byte_size(&s)?;
                    }
                    "memory_max" => {
                        let s = if val.starts_with('"') {
                            parse_toml_string(val)?
                        } else {
                            val.to_string()
                        };
                        limits.memory_max_bytes = parse_byte_size(&s)?;
                    }
                    "cpu_max" => {
                        let s = parse_toml_string(val)?;
                        let (q, p) = parse_cpu_max(&s)?;
                        limits.cpu_quota_us = q;
                        limits.cpu_period_us = p;
                    }
                    "pids_max" => {
                        limits.pids_max = val
                            .parse::<u32>()
                            .map_err(|_| format!("invalid pids_max: {val}"))?;
                    }
                    _ => {}
                },
                "env" => {
                    let v = parse_toml_string(val)?;
                    env.insert(key.to_string(), v);
                }
                _ => {}
            }
        }

        validate_app_name(&name)?;
        if binary.is_empty() {
            return Err("manifest missing required field: binary".to_string());
        }
        Ok(Self {
            name,
            version,
            preset,
            binary,
            args,
            workdir,
            enabled,
            auto_restart,
            limits,
            env,
        })
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("cannot read manifest {}: {e}", path.display()))?;
        Self::from_toml(&text)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, self.to_toml())?;
        fs::rename(&tmp, path)
    }
}

fn toml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escaped = false;
    for (idx, b) in line.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_str => escaped = true,
            b'"' => in_str = !in_str,
            b'#' if !in_str => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_string(val: &str) -> Result<String, String> {
    let s = val.trim();
    if !(s.starts_with('"') && s.ends_with('"') && s.len() >= 2) {
        return Err(format!("expected quoted TOML string, got: {val}"));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => return Err("unterminated escape in TOML string".to_string()),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_toml_bool(val: &str) -> Result<bool, String> {
    match val.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("invalid TOML bool: {other}")),
    }
}

fn parse_toml_string_array(val: &str) -> Result<Vec<String>, String> {
    let s = val.trim();
    if !(s.starts_with('[') && s.ends_with(']')) {
        return Err(format!("expected TOML array, got: {val}"));
    }
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, b) in inner.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_str => escaped = true,
            b'"' => in_str = !in_str,
            b',' if !in_str => {
                let tok = inner[start..idx].trim();
                if !tok.is_empty() {
                    items.push(parse_toml_string(tok)?);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(parse_toml_string(tail)?);
    }
    Ok(items)
}
