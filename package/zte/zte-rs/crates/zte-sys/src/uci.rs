// SPDX-License-Identifier: GPL-2.0-only
//! Fast zero-fork native OpenWrt UCI file parser (/etc/config/<pkg>) + optional CLI write fallback.

use crate::sysfs::resolve_path;
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

#[derive(Clone, Debug, Default)]
pub struct UciSection {
    pub stype: String,
    pub name: Option<String>,
    pub options: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
}

impl UciSection {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(|s| s.as_str())
    }

    pub fn get_list(&self, key: &str) -> &[String] {
        self.lists.get(key).map(|v| v.as_slice()).unwrap_or(&[])
    }
}

#[derive(Clone, Debug, Default)]
pub struct UciPackage {
    pub sections: Vec<UciSection>,
}

impl UciPackage {
    pub fn load(pkg: &str) -> Option<Self> {
        let path = resolve_path(&format!("/etc/config/{pkg}"));
        let text = fs::read_to_string(path).ok()?;
        Some(Self::parse(&text))
    }

    pub fn parse(text: &str) -> Self {
        let mut pkg = Self::default();
        let mut cur: Option<UciSection> = None;

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let tokens = tokenize_uci_line(line);
            if tokens.is_empty() {
                continue;
            }
            match tokens[0].as_str() {
                "config" if tokens.len() >= 2 => {
                    if let Some(sec) = cur.take() {
                        pkg.sections.push(sec);
                    }
                    cur = Some(UciSection {
                        stype: tokens[1].clone(),
                        name: tokens.get(2).cloned(),
                        options: BTreeMap::new(),
                        lists: BTreeMap::new(),
                    });
                }
                "option" if tokens.len() >= 3 => {
                    if let Some(sec) = cur.as_mut() {
                        sec.options.insert(tokens[1].clone(), tokens[2].clone());
                    }
                }
                "list" if tokens.len() >= 3 => {
                    if let Some(sec) = cur.as_mut() {
                        sec.lists
                            .entry(tokens[1].clone())
                            .or_default()
                            .push(tokens[2].clone());
                    }
                }
                _ => {}
            }
        }
        if let Some(sec) = cur.take() {
            pkg.sections.push(sec);
        }
        pkg
    }

    pub fn section_by_name(&self, name: &str) -> Option<&UciSection> {
        self.sections
            .iter()
            .find(|s| s.name.as_deref() == Some(name))
    }

    pub fn sections_by_type<'a>(&'a self, stype: &'a str) -> impl Iterator<Item = &'a UciSection> {
        self.sections.iter().filter(move |s| s.stype == stype)
    }

    pub fn first_by_type(&self, stype: &str) -> Option<&UciSection> {
        self.sections.iter().find(|s| s.stype == stype)
    }

    pub fn get(&self, section_spec: &str, opt: &str) -> Option<&str> {
        if let Some(rest) = section_spec.strip_prefix('@') {
            if let Some((stype, idx_part)) = rest.split_once('[') {
                let idx_str = idx_part.trim_end_matches(']');
                if let Ok(idx) = idx_str.parse::<isize>() {
                    let matching: Vec<&UciSection> =
                        self.sections.iter().filter(|s| s.stype == stype).collect();
                    let pos = if idx < 0 {
                        (matching.len() as isize + idx) as usize
                    } else {
                        idx as usize
                    };
                    return matching.get(pos).and_then(|s| s.get(opt));
                }
            }
        }
        self.section_by_name(section_spec).and_then(|s| s.get(opt))
    }
}

fn tokenize_uci_line(line: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(4);
    let bytes = line.as_bytes();
    let mut i = 0;
    let n = bytes.len();

    while i < n {
        while i < n && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= n || bytes[i] == b'#' {
            break;
        }
        let mut tok = String::new();
        while i < n && bytes[i] != b' ' && bytes[i] != b'\t' && bytes[i] != b'#' {
            let b = bytes[i];
            if b == b'\'' || b == b'"' {
                let quote = b;
                i += 1;
                while i < n && bytes[i] != quote {
                    if quote == b'"' && bytes[i] == b'\\' && i + 1 < n {
                        i += 1;
                    }
                    tok.push(bytes[i] as char);
                    i += 1;
                }
                if i < n && bytes[i] == quote {
                    i += 1;
                }
            } else {
                tok.push(b as char);
                i += 1;
            }
        }
        out.push(tok);
    }
    out
}

/// Fast zero-fork UCI read; honors ZTE_UCI_USE_CLI=1 when running fixture-based uci shim tests.
pub fn uci_get(spec: &str) -> Option<String> {
    if std::env::var_os("ZTE_UCI_USE_CLI").is_some() {
        let out = Command::new("uci").args(["-q", "get", spec]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        return Some(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    let mut parts = spec.splitn(3, '.');
    let pkg = parts.next()?;
    let sec = parts.next()?;
    let opt = parts.next();
    let p = UciPackage::load(pkg)?;
    match opt {
        Some(o) => p.get(sec, o).map(|s| s.to_string()),
        None => {
            if let Some(rest) = sec.strip_prefix('@') {
                if let Some((stype, idx_part)) = rest.split_once('[') {
                    let idx = idx_part.trim_end_matches(']').parse::<usize>().ok()?;
                    return p.sections_by_type(stype).nth(idx).map(|s| s.stype.clone());
                }
            }
            p.section_by_name(sec).map(|s| s.stype.clone())
        }
    }
}

pub fn uci_set(spec: &str) -> bool {
    Command::new("uci")
        .args(["-q", "set", spec])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn uci_delete(spec: &str) -> bool {
    Command::new("uci")
        .args(["-q", "delete", spec])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn uci_commit(pkg: &str) -> bool {
    Command::new("uci")
        .args(["-q", "commit", pkg])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn uci_changes(pkg: &str) -> Option<String> {
    let out = Command::new("uci")
        .args(["-q", "changes", pkg])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}
