// SPDX-License-Identifier: GPL-2.0-only
//! Strict libuci-compatible zero-fork UCI parser, formatter, exporter, and optional CLI wrapper.
//!
//! Preserves exact section & option ordering, handles POSIX single-quote `'\''` concatenation,
//! double-quote escapes, strict syntax validation (`uci -s`), `uci -q -s -X show` formatting,
//! and `uci -N export` serialization byte-for-byte with OpenWrt libuci.

use std::fs;
use std::path::Path;
use zte_sys::uci as sys_uci;

use crate::common::{resolve_path, run_cmd_status_code, run_cmd_stdout, uci_use_cli};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UciValue {
    Option(String),
    List(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UciEntry {
    pub key: String,
    pub value: UciValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UciOrderedSection {
    pub stype: String,
    /// `Some(name)` for named sections, `None` for anonymous sections.
    pub name: Option<String>,
    /// Synthetic anonymous ID (`cfg01xxxx`) matching libuci `-X` semantics.
    pub anon_id: String,
    pub entries: Vec<UciEntry>,
}

impl UciOrderedSection {
    pub fn id(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.anon_id)
    }

    pub fn is_anonymous(&self) -> bool {
        self.name.is_none()
    }

    pub fn get_entry(&self, key: &str) -> Option<&UciValue> {
        self.entries
            .iter()
            .find(|e| e.key == key)
            .map(|e| &e.value)
    }

    /// Return string value matching `uci get`: single option returns its value,
    /// list returns space-joined items (matching `uci -q get` default delimiter `" "`).
    pub fn get_str_joined(&self, key: &str) -> Option<String> {
        match self.get_entry(key)? {
            UciValue::Option(s) => Some(s.clone()),
            UciValue::List(items) => Some(items.join(" ")),
        }
    }

    pub fn get_option(&self, key: &str) -> Option<&str> {
        match self.get_entry(key)? {
            UciValue::Option(s) => Some(s.as_str()),
            UciValue::List(_) => None,
        }
    }

    pub fn option_keys(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.key.as_str())
    }

    pub fn is_enabled(&self) -> bool {
        match self.get_str_joined("disabled").as_deref() {
            None | Some("") | Some("0") | Some("off") | Some("no") | Some("false") => true,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UciDoc {
    pub sections: Vec<UciOrderedSection>,
}

impl UciDoc {
    pub fn load_file(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
        Self::parse_strict(&text)
    }

    /// Strict UCI parser matching OpenWrt `uci -s` syntax rules.
    pub fn parse_strict(text: &str) -> Result<Self, String> {
        let mut doc = UciDoc::default();
        let mut cur: Option<UciOrderedSection> = None;
        let mut sec_ord: usize = 0;

        for (line_no, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim_start_matches([' ', '\t', '\r']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let tokens = tokenize_strict(line)
                .map_err(|e| format!("line {}: {e}", line_no + 1))?;
            if tokens.is_empty() {
                continue;
            }
            match tokens[0].as_str() {
                "package" => {
                    if tokens.len() != 2 {
                        return Err(format!("line {}: invalid package statement", line_no + 1));
                    }
                }
                "config" => {
                    if tokens.len() < 2 || tokens.len() > 3 {
                        return Err(format!("line {}: invalid config statement", line_no + 1));
                    }
                    let stype = &tokens[1];
                    if !is_valid_uci_type(stype) {
                        return Err(format!("line {}: invalid section type", line_no + 1));
                    }
                    let name = if tokens.len() == 3 {
                        let n = &tokens[2];
                        if !is_valid_uci_ident(n) {
                            return Err(format!("line {}: invalid section name", line_no + 1));
                        }
                        Some(n.clone())
                    } else {
                        None
                    };
                    if let Some(sec) = cur.take() {
                        doc.sections.push(sec);
                    }
                    sec_ord += 1;
                    let anon_id = format!("cfg{:02x}{:04x}", sec_ord & 0xff, uci_type_hash(stype));
                    cur = Some(UciOrderedSection {
                        stype: stype.clone(),
                        name,
                        anon_id,
                        entries: Vec::new(),
                    });
                }
                "option" => {
                    if tokens.len() != 3 {
                        return Err(format!("line {}: invalid option statement", line_no + 1));
                    }
                    let sec = cur
                        .as_mut()
                        .ok_or_else(|| format!("line {}: option outside section", line_no + 1))?;
                    let key = &tokens[1];
                    if !is_valid_uci_ident(key) {
                        return Err(format!("line {}: invalid option name", line_no + 1));
                    }
                    let val = tokens[2].clone();
                    if let Some(existing) = sec.entries.iter_mut().find(|e| e.key == *key) {
                        existing.value = UciValue::Option(val);
                    } else {
                        sec.entries.push(UciEntry {
                            key: key.clone(),
                            value: UciValue::Option(val),
                        });
                    }
                }
                "list" => {
                    if tokens.len() != 3 {
                        return Err(format!("line {}: invalid list statement", line_no + 1));
                    }
                    let sec = cur
                        .as_mut()
                        .ok_or_else(|| format!("line {}: list outside section", line_no + 1))?;
                    let key = &tokens[1];
                    if !is_valid_uci_ident(key) {
                        return Err(format!("line {}: invalid list name", line_no + 1));
                    }
                    let val = tokens[2].clone();
                    if let Some(existing) = sec.entries.iter_mut().find(|e| e.key == *key) {
                        match &mut existing.value {
                            UciValue::List(v) => v.push(val),
                            UciValue::Option(_) => {
                                existing.value = UciValue::List(vec![val]);
                            }
                        }
                    } else {
                        sec.entries.push(UciEntry {
                            key: key.clone(),
                            value: UciValue::List(vec![val]),
                        });
                    }
                }
                _ => {
                    return Err(format!("line {}: unexpected keyword '{}'", line_no + 1, tokens[0]));
                }
            }
        }
        if let Some(sec) = cur.take() {
            doc.sections.push(sec);
        }
        Ok(doc)
    }

    pub fn section_by_name(&self, name: &str) -> Option<&UciOrderedSection> {
        self.sections
            .iter()
            .find(|s| s.name.as_deref() == Some(name))
    }

    pub fn section_by_id(&self, id: &str) -> Option<&UciOrderedSection> {
        self.sections.iter().find(|s| s.id() == id)
    }

    pub fn sections_by_type<'a>(&'a self, stype: &'a str) -> impl Iterator<Item = &'a UciOrderedSection> {
        self.sections.iter().filter(move |s| s.stype == stype)
    }

    /// Format a single section identically to `uci -q -s -X show <pkg>.<sec>`.
    pub fn show_section(pkg: &str, sec: &UciOrderedSection) -> String {
        let mut out = String::with_capacity(512);
        let sid = sec.id();
        out.push_str(pkg);
        out.push('.');
        out.push_str(sid);
        out.push('=');
        out.push_str(&sec.stype);
        out.push('\n');
        for entry in &sec.entries {
            out.push_str(pkg);
            out.push('.');
            out.push_str(sid);
            out.push('.');
            out.push_str(&entry.key);
            out.push('=');
            match &entry.value {
                UciValue::Option(v) => {
                    push_uci_quoted(&mut out, v);
                }
                UciValue::List(items) => {
                    for (i, item) in items.iter().enumerate() {
                        if i > 0 {
                            out.push(' ');
                        }
                        push_uci_quoted(&mut out, item);
                    }
                }
            }
            out.push('\n');
        }
        out
    }

    /// Format a single section identically to `uci -N export` (anonymous sections unnamed).
    pub fn export_section(sec: &UciOrderedSection) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("config ");
        out.push_str(&sec.stype);
        if let Some(name) = &sec.name {
            out.push(' ');
            push_uci_quoted(&mut out, name);
        }
        out.push('\n');
        for entry in &sec.entries {
            match &entry.value {
                UciValue::Option(v) => {
                    out.push_str("\toption ");
                    out.push_str(&entry.key);
                    out.push(' ');
                    push_uci_quoted(&mut out, v);
                    out.push('\n');
                }
                UciValue::List(items) => {
                    for item in items {
                        out.push_str("\tlist ");
                        out.push_str(&entry.key);
                        out.push(' ');
                        push_uci_quoted(&mut out, item);
                        out.push('\n');
                    }
                }
            }
        }
        out
    }

    /// Export entire document as clean UCI config text (matching `uci commit` / `uci -N export`).
    pub fn export_all(&self) -> String {
        let mut out = String::with_capacity(1024);
        for (i, sec) in self.sections.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(&Self::export_section(sec));
        }
        out
    }
}

/// Quote a UCI value identically to libuci's `uci_print_value`: wrap in `'...'`, escape `'` as `'\''`.
pub fn uci_quote(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    push_uci_quoted(&mut out, v);
    out
}

pub fn push_uci_quoted(out: &mut String, v: &str) {
    out.push('\'');
    for ch in v.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
}

fn is_valid_uci_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_valid_uci_type(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn uci_type_hash(s: &str) -> u16 {
    let mut h: u32 = 0;
    for b in s.bytes() {
        h = h.wrapping_mul(31).wrapping_add(b as u32);
    }
    (h & 0xffff) as u16
}

/// Strict UCI line tokenizer supporting:
/// - single-quoted literals `'...'`
/// - double-quoted strings with `\"`, `\\`, `\n`, `\r`, `\t`
/// - adjacent quoted/escaped concatenation (e.g., `'Home'\''s "test"'`)
/// - backslash escape outside quotes (e.g., `\'`)
/// - `#` comments outside quotes
/// - strict error on unterminated quotes
fn tokenize_strict(line: &str) -> Result<Vec<String>, &'static str> {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut out = Vec::with_capacity(4);

    while i < n {
        while i < n && matches!(bytes[i], b' ' | b'\t' | b'\r') {
            i += 1;
        }
        if i >= n || bytes[i] == b'#' {
            break;
        }
        let mut tok = Vec::new();
        while i < n && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'#') {
            match bytes[i] {
                b'\'' => {
                    i += 1;
                    let mut closed = false;
                    while i < n {
                        if bytes[i] == b'\'' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        tok.push(bytes[i]);
                        i += 1;
                    }
                    if !closed {
                        return Err("unterminated single quote");
                    }
                }
                b'"' => {
                    i += 1;
                    let mut closed = false;
                    while i < n {
                        if bytes[i] == b'"' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        if bytes[i] == b'\\' && i + 1 < n {
                            i += 1;
                            tok.push(bytes[i]);
                            i += 1;
                        } else {
                            tok.push(bytes[i]);
                            i += 1;
                        }
                    }
                    if !closed {
                        return Err("unterminated double quote");
                    }
                }
                b'\\' => {
                    if i + 1 < n {
                        i += 1;
                        tok.push(bytes[i]);
                        i += 1;
                    } else {
                        return Err("trailing backslash");
                    }
                }
                b => {
                    tok.push(b);
                    i += 1;
                }
            }
        }
        let s = String::from_utf8(tok).map_err(|_| "invalid utf-8 in uci token")?;
        out.push(s);
    }
    Ok(out)
}

/// Fast zero-fork UCI package reader for status polling; honors `ZTE_UCI_USE_CLI=1`.
pub enum UciReadHandle {
    Cli,
    Native(Option<sys_uci::UciPackage>),
}

impl UciReadHandle {
    pub fn open(pkg: &str) -> Self {
        if uci_use_cli() {
            Self::Cli
        } else {
            let path = resolve_path(&format!("/etc/config/{pkg}"));
            let parsed = fs::read_to_string(path).ok().map(|t| sys_uci::UciPackage::parse(&t));
            Self::Native(parsed)
        }
    }

    pub fn has_section(&self, pkg: &str, section_spec: &str) -> bool {
        match self {
            Self::Cli => run_cmd_stdout("uci", &["-q", "get", &format!("{pkg}.{section_spec}")]).is_some(),
            Self::Native(Some(p)) => {
                if let Some(rest) = section_spec.strip_prefix('@') {
                    if let Some((stype, idx_part)) = rest.split_once('[') {
                        if let Ok(idx) = idx_part.trim_end_matches(']').parse::<usize>() {
                            return p.sections_by_type(stype).nth(idx).is_some();
                        }
                    }
                    false
                } else {
                    p.section_by_name(section_spec).is_some()
                }
            }
            Self::Native(None) => false,
        }
    }

    pub fn get(&self, pkg: &str, section_spec: &str, opt: &str) -> Option<String> {
        match self {
            Self::Cli => run_cmd_stdout("uci", &["-q", "get", &format!("{pkg}.{section_spec}.{opt}")])
                .map(|s| s.trim().to_string()),
            Self::Native(Some(p)) => p.get(section_spec, opt).map(|s| s.to_string()),
            Self::Native(None) => None,
        }
    }
}

/// CLI `uci -q changes <pkg>` check used by mutating commands (`set-offload`, `set-fullcone`, `set-cpufreq`).
/// Returns `Ok(())` iff `uci -q changes <pkg>` succeeds AND outputs empty string.
pub fn require_clean_uci_config(pkg: &str) -> Result<(), String> {
    let Some(out) = run_cmd_stdout("uci", &["-q", "changes", pkg]) else {
        return Err(String::new());
    };
    if !out.trim().is_empty() {
        return Err(format!("pending changes in {pkg}"));
    }
    Ok(())
}

pub fn uci_cli_set(spec: &str) -> i32 {
    run_cmd_status_code("uci", &["set", spec])
}

pub fn uci_cli_delete_quiet(spec: &str) -> bool {
    run_cmd_status_code("uci", &["-q", "delete", spec]) == 0
}

pub fn uci_cli_commit(pkg: &str) -> i32 {
    run_cmd_status_code("uci", &["commit", pkg])
}

pub fn uci_cli_get_quiet(spec: &str) -> Option<String> {
    run_cmd_stdout("uci", &["-q", "get", spec]).map(|s| s.trim().to_string())
}
