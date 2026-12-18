// SPDX-License-Identifier: GPL-2.0-only
//! UTF-8 safe native OpenWrt UCI parser & `uci -q batch` writer.
//! Preserves exact `zc_uci_*` semantics from `zte_core_common.c` (including
//! multi-byte UTF-8 app names, comment stripping, and ordered option/list iteration).

use std::fs;
use std::path::Path;

use zte_sys::libc_ffi::EIO;

use crate::io_adapter::{CtlIo, EBADMSG};

#[derive(Clone, Debug)]
pub struct UciOpt {
    pub key: String,
    pub val: String,
    pub is_list: bool,
}

#[derive(Clone, Debug)]
pub struct UciSec {
    pub stype: String,
    pub name: String,
    pub opts: Vec<UciOpt>,
}

impl UciSec {
    pub fn get<'a>(&'a self, key: &str, defval: &'a str) -> &'a str {
        for o in &self.opts {
            if o.key == key {
                return &o.val;
            }
        }
        defval
    }

    pub fn get_opt(&self, key: &str) -> Option<&str> {
        for o in &self.opts {
            if o.key == key {
                return Some(&o.val);
            }
        }
        None
    }

    pub fn get_bool(&self, key: &str, defval: bool) -> bool {
        let Some(v) = self.get_opt(key) else {
            return defval;
        };
        if v.is_empty() {
            return defval;
        }
        if v == "1"
            || v.eq_ignore_ascii_case("true")
            || v.eq_ignore_ascii_case("yes")
            || v.eq_ignore_ascii_case("on")
            || v.eq_ignore_ascii_case("enabled")
        {
            return true;
        }
        if v == "0"
            || v.eq_ignore_ascii_case("false")
            || v.eq_ignore_ascii_case("no")
            || v.eq_ignore_ascii_case("off")
            || v.eq_ignore_ascii_case("disabled")
        {
            return false;
        }
        defval
    }

    pub fn get_u32(&self, key: &str, defval: u32) -> u32 {
        let Some(v) = self.get_opt(key) else {
            return defval;
        };
        if v.is_empty() {
            return defval;
        }
        // Match C strtoul base 10 accepting leading whitespace? C checks *end == '\0',
        // only digits (plus possible leading spaces / '+' in strtoul, though UCI values are decimal).
        if let Ok(n) = v.trim_start().parse::<u64>() {
            n as u32
        } else {
            defval
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct UciDoc {
    pub secs: Vec<UciSec>,
}

impl UciDoc {
    pub(crate) fn read_text(path: &Path) -> Result<String, i32> {
        // Invalid UTF-8 has no OS errno. Only a real ENOENT permits disable/fallback.
        fs::read_to_string(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::InvalidData => EBADMSG,
            _ => e.raw_os_error().unwrap_or(EIO),
        })
    }

    pub fn load_path(path: &Path) -> Result<Self, i32> {
        Ok(Self::parse(&Self::read_text(path)?))
    }

    pub fn load(io: &dyn CtlIo, abs_path: &str) -> Result<Self, i32> {
        Self::load_path(&io.resolve_path(abs_path))
    }

    pub fn parse(text: &str) -> Self {
        let mut doc = Self::default();
        for raw_line in text.lines() {
            let mut cursor = raw_line;
            let Some(kw) = uci_next_tok(&mut cursor) else {
                continue;
            };
            if kw == "config" {
                let Some(stype) = uci_next_tok(&mut cursor) else {
                    continue;
                };
                let sname = uci_next_tok(&mut cursor).unwrap_or_default();
                doc.secs.push(UciSec {
                    stype,
                    name: sname,
                    opts: Vec::new(),
                });
            } else if (kw == "option" || kw == "list") && !doc.secs.is_empty() {
                let is_list = kw == "list";
                let Some(okey) = uci_next_tok(&mut cursor) else {
                    continue;
                };
                let oval = uci_next_tok(&mut cursor).unwrap_or_default();
                let cur_sec = doc.secs.last_mut().unwrap();
                if !is_list {
                    if let Some(existing) = cur_sec
                        .opts
                        .iter_mut()
                        .find(|it| !it.is_list && it.key == okey)
                    {
                        existing.val = oval;
                        continue;
                    }
                }
                cur_sec.opts.push(UciOpt {
                    key: okey,
                    val: oval,
                    is_list,
                });
            }
        }
        doc
    }

    pub fn find_named(&self, stype: Option<&str>, name: Option<&str>) -> Option<&UciSec> {
        self.secs.iter().find(|s| {
            if let Some(t) = stype {
                if s.stype != t {
                    return false;
                }
            }
            if let Some(n) = name {
                if s.name != n {
                    return false;
                }
            }
            true
        })
    }
}

/// UTF-8 safe tokenizer matching `uci_next_tok` in `zte_core_common.c`.
fn uci_next_tok(cursor: &mut &str) -> Option<String> {
    let bytes = cursor.as_bytes();
    let mut i = 0usize;
    let n = bytes.len();

    while i < n && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= n || bytes[i] == b'#' {
        *cursor = &cursor[n..];
        return None;
    }

    if bytes[i] == b'\'' || bytes[i] == b'"' {
        let quote = bytes[i];
        i += 1;
        let mut out = Vec::new();
        while i < n && bytes[i] != quote {
            if quote == b'"' && bytes[i] == b'\\' && i + 1 < n {
                i += 1;
            }
            out.push(bytes[i]);
            i += 1;
        }
        if i < n && bytes[i] == quote {
            i += 1;
        }
        *cursor = &cursor[i..];
        return Some(String::from_utf8_lossy(&out).into_owned());
    }

    let start = i;
    while i < n && !bytes[i].is_ascii_whitespace() && bytes[i] != b'#' {
        i += 1;
    }
    let tok = cursor[start..i].to_string();
    *cursor = &cursor[i..];
    Some(tok)
}

/// Execute a batch of `uci` commands via stdin pipe (`uci -q batch`).
pub fn uci_run_batch(io: &dyn CtlIo, cmds: &[String]) -> Result<(), i32> {
    let mut buf = String::with_capacity(256);
    for c in cmds {
        if !c.is_empty() {
            buf.push_str(c);
            buf.push('\n');
        }
    }
    io.exec_pipe_stdin(&["uci", "-q", "batch"], buf.as_bytes())
}
