// SPDX-License-Identifier: GPL-2.0-only
//! Structured configuration diff engine (human text + RFC 8259 JSON).

use std::collections::BTreeSet;

use zte_sys::json::JsonWriter;

use crate::schema::ZwrtConfig;
use crate::toml::flatten_toml;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffKind {
    Added,
    Removed,
    Changed,
}

impl DiffKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Changed => "changed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffEntry {
    pub path: String,
    pub kind: DiffKind,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigDiff {
    pub entries: Vec<DiffEntry>,
}

impl ConfigDiff {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Render deterministic unified-style human-readable text diff.
    pub fn to_text(&self) -> String {
        if self.entries.is_empty() {
            return "(no configuration changes)\n".to_string();
        }
        let mut out = String::with_capacity(self.entries.len() * 64);
        for e in &self.entries {
            match e.kind {
                DiffKind::Added => {
                    out.push_str(&format!(
                        "+ {} = {}\n",
                        e.path,
                        e.new_value.as_deref().unwrap_or("")
                    ));
                }
                DiffKind::Removed => {
                    out.push_str(&format!(
                        "- {} = {}\n",
                        e.path,
                        e.old_value.as_deref().unwrap_or("")
                    ));
                }
                DiffKind::Changed => {
                    out.push_str(&format!(
                        "~ {}: {} -> {}\n",
                        e.path,
                        e.old_value.as_deref().unwrap_or(""),
                        e.new_value.as_deref().unwrap_or("")
                    ));
                }
            }
        }
        out
    }

    /// Render diff as RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(self.entries.len() * 96 + 64);
        w.begin_obj();
        w.kv_u64("change_count", self.entries.len() as u64);
        w.key_arr("changes");
        for e in &self.entries {
            w.begin_obj();
            w.kv_str("path", &e.path);
            w.kv_str("kind", e.kind.as_str());
            w.kv_opt_str("old", e.old_value.as_deref());
            w.kv_opt_str("new", e.new_value.as_deref());
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}

/// Compute exact key-level diff between two `ZwrtConfig` instances.
pub fn diff_configs(old: &ZwrtConfig, new: &ZwrtConfig) -> ConfigDiff {
    let old_flat = flatten_toml(&old.to_toml_table());
    let new_flat = flatten_toml(&new.to_toml_table());

    let mut all_keys: BTreeSet<&String> = BTreeSet::new();
    for k in old_flat.keys() {
        all_keys.insert(k);
    }
    for k in new_flat.keys() {
        all_keys.insert(k);
    }

    let mut entries = Vec::new();
    for key in all_keys {
        match (old_flat.get(key), new_flat.get(key)) {
            (None, Some(nv)) => entries.push(DiffEntry {
                path: key.clone(),
                kind: DiffKind::Added,
                old_value: None,
                new_value: Some(nv.clone()),
            }),
            (Some(ov), None) => entries.push(DiffEntry {
                path: key.clone(),
                kind: DiffKind::Removed,
                old_value: Some(ov.clone()),
                new_value: None,
            }),
            (Some(ov), Some(nv)) if ov != nv => entries.push(DiffEntry {
                path: key.clone(),
                kind: DiffKind::Changed,
                old_value: Some(ov.clone()),
                new_value: Some(nv.clone()),
            }),
            _ => {}
        }
    }

    ConfigDiff { entries }
}
