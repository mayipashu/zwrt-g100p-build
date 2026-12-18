// SPDX-License-Identifier: GPL-2.0-only
//! UTF-8-safe, zero-fork native OpenWrt UCI parser & transactional store,
//! with transparent OpenWrt `uci` CLI integration for live router writes
//! and `ZTE_UCI_USE_CLI` / synthetic host test compatibility.

use crate::sys::SysCtx;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UciSection {
    pub stype: String,
    pub name: Option<String>,
    pub options: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
}

impl UciSection {
    /// Returns option value, or space-joined list items (matching `uci -q get`).
    pub fn get_value(&self, key: &str) -> Option<String> {
        if let Some(v) = self.options.get(key) {
            return Some(v.clone());
        }
        if let Some(items) = self.lists.get(key) {
            if !items.is_empty() {
                return Some(items.join(" "));
            }
        }
        None
    }

    pub fn get_list_or_words(&self, key: &str) -> Vec<String> {
        if let Some(items) = self.lists.get(key) {
            let mut out = Vec::new();
            for item in items {
                for tok in item.split_whitespace() {
                    out.push(tok.to_string());
                }
            }
            return out;
        }
        if let Some(v) = self.options.get(key) {
            return v.split_whitespace().map(|s| s.to_string()).collect();
        }
        Vec::new()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UciPackage {
    pub sections: Vec<UciSection>,
}

impl UciPackage {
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
                    let name = tokens.get(2).filter(|s| !s.is_empty()).cloned();
                    cur = Some(UciSection {
                        stype: tokens[1].clone(),
                        name,
                        options: BTreeMap::new(),
                        lists: BTreeMap::new(),
                    });
                }
                "option" if tokens.len() >= 3 => {
                    if let Some(sec) = cur.as_mut() {
                        sec.lists.remove(&tokens[1]);
                        sec.options.insert(tokens[1].clone(), tokens[2].clone());
                    }
                }
                "list" if tokens.len() >= 3 => {
                    if let Some(sec) = cur.as_mut() {
                        if let Some(prev) = sec.options.remove(&tokens[1]) {
                            sec.lists.entry(tokens[1].clone()).or_default().push(prev);
                        }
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

    pub fn serialize(&self) -> String {
        let mut out = String::new();
        for (idx, sec) in self.sections.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            match sec.name.as_deref() {
                Some(name) if !name.is_empty() => {
                    out.push_str("config ");
                    out.push_str(&sec.stype);
                    out.push(' ');
                    out.push_str(&uci_quote(name));
                    out.push('\n');
                }
                _ => {
                    out.push_str("config ");
                    out.push_str(&sec.stype);
                    out.push('\n');
                }
            }
            for (k, v) in &sec.options {
                out.push_str("\toption ");
                out.push_str(k);
                out.push(' ');
                out.push_str(&uci_quote(v));
                out.push('\n');
            }
            for (k, items) in &sec.lists {
                for item in items {
                    out.push_str("\tlist ");
                    out.push_str(k);
                    out.push(' ');
                    out.push_str(&uci_quote(item));
                    out.push('\n');
                }
            }
        }
        out
    }

    /// Return every section paired with its canonical `uci show` identifier
    /// (named section name, or `@<type>[<idx>]` for anonymous sections).
    pub fn sections_with_ids(&self) -> Vec<(String, &UciSection)> {
        let mut type_counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut out = Vec::with_capacity(self.sections.len());
        for sec in &self.sections {
            let count = type_counts.entry(sec.stype.as_str()).or_insert(0);
            let idx = *count;
            *count += 1;
            let id = match sec.name.as_deref() {
                Some(n) if !n.is_empty() => n.to_string(),
                _ => format!("@{}[{idx}]", sec.stype),
            };
            out.push((id, sec));
        }
        out
    }

    fn resolve_section_index(&self, sec_spec: &str) -> Option<usize> {
        if let Some(rest) = sec_spec.strip_prefix('@') {
            if let Some((stype, idx_part)) = rest.split_once('[') {
                let idx_str = idx_part.trim_end_matches(']');
                let idx = idx_str.parse::<isize>().ok()?;
                let matching: Vec<usize> = self
                    .sections
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.stype == stype)
                    .map(|(i, _)| i)
                    .collect();
                let pos = if idx < 0 {
                    let p = matching.len() as isize + idx;
                    if p < 0 {
                        return None;
                    }
                    p as usize
                } else {
                    idx as usize
                };
                return matching.get(pos).copied();
            }
        }
        self.sections
            .iter()
            .position(|s| s.name.as_deref() == Some(sec_spec))
    }

    pub fn get_section(&self, sec_spec: &str) -> Option<&UciSection> {
        let idx = self.resolve_section_index(sec_spec)?;
        self.sections.get(idx)
    }

    pub fn get_section_type(&self, sec_spec: &str) -> Option<&str> {
        self.get_section(sec_spec).map(|s| s.stype.as_str())
    }

    pub fn get_opt(&self, sec_spec: &str, opt: &str) -> Option<String> {
        self.get_section(sec_spec)?.get_value(opt)
    }

    pub fn set_section_type(&mut self, sec_name: &str, stype: &str) {
        if let Some(idx) = self.resolve_section_index(sec_name) {
            self.sections[idx].stype = stype.to_string();
        } else {
            self.sections.push(UciSection {
                stype: stype.to_string(),
                name: Some(sec_name.to_string()),
                options: BTreeMap::new(),
                lists: BTreeMap::new(),
            });
        }
    }

    pub fn add_anonymous_section(&mut self, stype: &str) -> String {
        let count = self.sections.iter().filter(|s| s.stype == stype).count();
        self.sections.push(UciSection {
            stype: stype.to_string(),
            name: None,
            options: BTreeMap::new(),
            lists: BTreeMap::new(),
        });
        format!("@{stype}[{count}]")
    }

    pub fn set_opt(&mut self, sec_spec: &str, opt: &str, val: &str) -> bool {
        if let Some(idx) = self.resolve_section_index(sec_spec) {
            let sec = &mut self.sections[idx];
            sec.lists.remove(opt);
            sec.options.insert(opt.to_string(), val.to_string());
            true
        } else {
            false
        }
    }

    pub fn add_list(&mut self, sec_spec: &str, opt: &str, val: &str) -> bool {
        if let Some(idx) = self.resolve_section_index(sec_spec) {
            let sec = &mut self.sections[idx];
            if let Some(prev) = sec.options.remove(opt) {
                sec.lists.entry(opt.to_string()).or_default().push(prev);
            }
            sec.lists
                .entry(opt.to_string())
                .or_default()
                .push(val.to_string());
            true
        } else {
            false
        }
    }

    pub fn delete_section(&mut self, sec_spec: &str) -> bool {
        if let Some(idx) = self.resolve_section_index(sec_spec) {
            self.sections.remove(idx);
            true
        } else {
            false
        }
    }

    pub fn delete_opt(&mut self, sec_spec: &str, opt: &str) -> bool {
        if let Some(idx) = self.resolve_section_index(sec_spec) {
            let sec = &mut self.sections[idx];
            let a = sec.options.remove(opt).is_some();
            let b = sec.lists.remove(opt).is_some();
            a || b
        } else {
            false
        }
    }
}

fn uci_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// UTF-8-safe UCI line tokenizer matching OpenWrt libuci shell-style quoting.
pub fn tokenize_uci_line(line: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(4);
    let mut chars = line.chars().peekable();

    while let Some(&c) = chars.peek() {
        if c == ' ' || c == '\t' {
            chars.next();
            continue;
        }
        if c == '#' {
            break;
        }
        let mut tok = String::new();
        while let Some(&ch) = chars.peek() {
            if ch == ' ' || ch == '\t' || ch == '#' {
                break;
            }
            if ch == '\'' || ch == '"' {
                let quote = ch;
                chars.next();
                while let Some(qc) = chars.next() {
                    if qc == quote {
                        break;
                    }
                    if quote == '"' && qc == '\\' {
                        if let Some(esc) = chars.next() {
                            tok.push(esc);
                        }
                    } else {
                        tok.push(qc);
                    }
                }
            } else if ch == '\\' {
                chars.next();
                if let Some(esc) = chars.next() {
                    tok.push(esc);
                }
            } else {
                tok.push(ch);
                chars.next();
            }
        }
        out.push(tok);
    }
    out
}

/// Transactional UCI store:
/// - Zero-fork native file reads/writes under `ZTE_SYSROOT` (or when `uci` CLI is absent).
/// - Zero-fork native reads on OpenWrt routers when `/tmp/.uci/<pkg>` has no uncommitted deltas.
/// - Uses OpenWrt `uci` CLI for live router writes & `ZTE_UCI_USE_CLI` / host PATH fake `uci` tests.
pub struct UciStore<'a> {
    ctx: &'a SysCtx,
    use_cli_writes: bool,
    force_cli_reads: bool,
    tx_active: bool,
    staged: BTreeMap<String, UciPackage>,
}

impl<'a> UciStore<'a> {
    pub fn new(ctx: &'a SysCtx) -> Self {
        let has_etc_config = ctx.is_dir("/etc/config");
        let has_uci_cli = ctx.sysroot.is_none() && SysCtx::command_in_path("uci");
        // Use CLI writes on real OpenWrt (no ZTE_SYSROOT, `uci` in PATH).
        let use_cli_writes = has_uci_cli && (has_etc_config || ctx.uci_use_cli);
        // Force CLI reads if ZTE_UCI_USE_CLI=1, or on non-OpenWrt hosts lacking `/etc/config`
        // that inject a fake `uci` in PATH (e.g. tests/pon/verify.py symmetric_10g test).
        let force_cli_reads = ctx.uci_use_cli || (!has_etc_config && has_uci_cli);
        Self {
            ctx,
            use_cli_writes,
            force_cli_reads,
            tx_active: false,
            staged: BTreeMap::new(),
        }
    }

    pub fn begin_tx(&mut self) {
        self.tx_active = true;
    }

    pub fn end_tx(&mut self) {
        self.tx_active = false;
    }

    pub fn pkg_file_exists(&self, pkg: &str) -> bool {
        self.ctx.is_file(&format!("/etc/config/{pkg}"))
    }

    pub fn ensure_pkg_file(&self, pkg: &str) {
        let p = self.ctx.resolve(&format!("/etc/config/{pkg}"));
        if !p.exists() {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::OpenOptions::new().create(true).append(true).open(&p);
        }
    }

    fn has_live_uci_delta(&self, pkg: &str) -> bool {
        self.ctx.sysroot.is_none() && self.ctx.is_nonempty_file(&format!("/tmp/.uci/{pkg}"))
    }

    fn cli_output(&self, args: &[&str]) -> Option<String> {
        let out = Command::new("uci")
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn cli_status(&self, args: &[&str]) -> bool {
        Command::new("uci")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Load a package's full structured representation (zero-fork when no live delta/CLI override).
    pub fn load_package(&self, pkg: &str) -> UciPackage {
        if let Some(staged) = self.staged.get(pkg) {
            return staged.clone();
        }
        if self.use_cli_writes
            && (self.force_cli_reads || self.tx_active || self.has_live_uci_delta(pkg))
        {
            if let Some(exported) = self.cli_output(&["-q", "export", pkg]) {
                return UciPackage::parse(&exported);
            }
        }
        match self.ctx.read_text(&format!("/etc/config/{pkg}")) {
            Some(text) => UciPackage::parse(&text),
            None => UciPackage::default(),
        }
    }

    fn staged_mut(&mut self, pkg: &str) -> &mut UciPackage {
        if !self.staged.contains_key(pkg) {
            let loaded = self.load_package(pkg);
            self.staged.insert(pkg.to_string(), loaded);
        }
        self.staged.get_mut(pkg).expect("inserted above")
    }

    /// `uci -q get pkg.sec` -> returns section type, or `uci -q get pkg.sec.opt` -> returns value/space-joined list.
    pub fn get(&self, spec: &str) -> Option<String> {
        if self.force_cli_reads && !self.staged.contains_key(spec.split('.').next().unwrap_or("")) {
            let raw = self.cli_output(&["-q", "get", spec])?;
            let trimmed = raw.trim_end_matches(&['\n', '\r'][..]);
            return if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        let mut parts = spec.splitn(3, '.');
        let pkg = parts.next()?;
        let sec = parts.next()?;
        let opt = parts.next();

        if let Some(staged) = self.staged.get(pkg) {
            return match opt {
                Some(o) => staged.get_opt(sec, o),
                None => staged.get_section_type(sec).map(|s| s.to_string()),
            };
        }

        if self.use_cli_writes && (self.tx_active || self.has_live_uci_delta(pkg)) {
            let raw = self.cli_output(&["-q", "get", spec])?;
            let trimmed = raw.trim_end_matches(&['\n', '\r'][..]);
            return if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }

        let loaded = self.load_package(pkg);
        match opt {
            Some(o) => loaded.get_opt(sec, o),
            None => loaded.get_section_type(sec).map(|s| s.to_string()),
        }
    }

    /// `uci set pkg.sec=stype`
    pub fn set_section(&mut self, pkg: &str, sec: &str, stype: &str) -> bool {
        if self.use_cli_writes {
            let arg = format!("{pkg}.{sec}={stype}");
            let ok = self.cli_status(&["-q", "set", &arg]);
            if ok {
                self.staged.remove(pkg);
            }
            return ok;
        }
        self.staged_mut(pkg).set_section_type(sec, stype);
        true
    }

    /// `uci set pkg.sec.opt=val`
    pub fn set_opt(&mut self, pkg: &str, sec: &str, opt: &str, val: &str) -> bool {
        if self.use_cli_writes {
            let arg = format!("{pkg}.{sec}.{opt}={val}");
            let ok = self.cli_status(&["-q", "set", &arg]);
            if ok {
                self.staged.remove(pkg);
            }
            return ok;
        }
        self.staged_mut(pkg).set_opt(sec, opt, val)
    }

    /// `uci add_list pkg.sec.opt=val`
    pub fn add_list(&mut self, pkg: &str, sec: &str, opt: &str, val: &str) -> bool {
        if self.use_cli_writes {
            let arg = format!("{pkg}.{sec}.{opt}={val}");
            let ok = self.cli_status(&["-q", "add_list", &arg]);
            if ok {
                self.staged.remove(pkg);
            }
            return ok;
        }
        self.staged_mut(pkg).add_list(sec, opt, val)
    }

    /// `uci add pkg stype` -> returns section identifier
    pub fn add_section(&mut self, pkg: &str, stype: &str) -> Option<String> {
        if self.use_cli_writes {
            let raw = self.cli_output(&["-q", "add", pkg, stype])?;
            let id = raw.trim().to_string();
            if id.is_empty() {
                return None;
            }
            self.staged.remove(pkg);
            return Some(id);
        }
        Some(self.staged_mut(pkg).add_anonymous_section(stype))
    }

    /// `uci -q delete pkg.sec`
    pub fn delete_section(&mut self, pkg: &str, sec: &str) -> bool {
        if self.use_cli_writes {
            let arg = format!("{pkg}.{sec}");
            let ok = self.cli_status(&["-q", "delete", &arg]);
            self.staged.remove(pkg);
            return ok;
        }
        self.staged_mut(pkg).delete_section(sec)
    }

    /// `uci -q delete pkg.sec.opt`
    pub fn delete_opt(&mut self, pkg: &str, sec: &str, opt: &str) -> bool {
        if self.use_cli_writes {
            let arg = format!("{pkg}.{sec}.{opt}");
            let ok = self.cli_status(&["-q", "delete", &arg]);
            self.staged.remove(pkg);
            return ok;
        }
        self.staged_mut(pkg).delete_opt(sec, opt)
    }

    /// `uci commit pkg`
    pub fn commit(&mut self, pkg: &str) -> bool {
        if self.use_cli_writes {
            let ok = self.cli_status(&["-q", "commit", pkg]);
            self.staged.remove(pkg);
            return ok;
        }
        if let Some(data) = self.staged.remove(pkg) {
            let path = format!("/etc/config/{pkg}");
            let text = data.serialize();
            return self.ctx.atomic_write_text(&path, &text).is_ok();
        }
        true
    }

    /// `uci -q revert network/pon/firewall/zte_iptv`
    pub fn revert_staged(&mut self) {
        if !self.tx_active {
            return;
        }
        if self.use_cli_writes {
            for pkg in ["network", "pon", "firewall", "zte_iptv"] {
                let _ = self.cli_status(&["-q", "revert", pkg]);
            }
        }
        self.staged.clear();
        self.tx_active = false;
    }

    /// Check if `uci` CLI is in PATH on a non-sysroot system (used only for diagnostics/tests).
    #[allow(dead_code)]
    pub fn is_cli_write_mode(&self) -> bool {
        self.use_cli_writes && Path::new("/etc/config").exists()
    }
}

impl Drop for UciStore<'_> {
    fn drop(&mut self) {
        self.revert_staged();
    }
}
