// SPDX-License-Identifier: GPL-2.0-only
//! Zero-dependency TOML 1.0 subset parser and canonical deterministic serializer.
//! Supports tables `[a.b]`, array-of-tables `[[a.b]]`, inline tables `{ k = v }`,
//! arrays `[...]`, strings (basic escaped & literal), integers, floats, booleans, and comments.

use std::collections::BTreeMap;
use std::fmt;

pub type TomlTable = BTreeMap<String, TomlValue>;

#[derive(Clone, Debug, PartialEq)]
pub enum TomlValue {
    String(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Array(Vec<TomlValue>),
    Table(TomlTable),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TomlError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TOML error at line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for TomlError {}

impl TomlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(v) => Some(*v),
            Self::Int(v) => Some(*v as f64),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[TomlValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_table(&self) -> Option<&TomlTable> {
        match self {
            Self::Table(t) => Some(t),
            _ => None,
        }
    }

    pub fn as_table_mut(&mut self) -> Option<&mut TomlTable> {
        match self {
            Self::Table(t) => Some(t),
            _ => None,
        }
    }
}

/// Strip `#` comment outside single/double-quoted strings.
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &line[..idx];
        }
    }
    line
}

/// Split dotted key path such as `wan."wan0"` or `system.hostname`.
fn parse_key_path(raw: &str, line_no: usize) -> Result<Vec<String>, TomlError> {
    let mut parts = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    let n = bytes.len();

    while i < n {
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let seg = if bytes[i] == b'"' {
            let (s, next) = parse_basic_string(raw, i, line_no)?;
            i = next;
            s
        } else if bytes[i] == b'\'' {
            let (s, next) = parse_literal_string(raw, i, line_no)?;
            i = next;
            s
        } else {
            let start = i;
            while i < n && !bytes[i].is_ascii_whitespace() && bytes[i] != b'.' {
                let c = bytes[i];
                if !(c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
                    return Err(TomlError {
                        line: line_no,
                        message: format!("invalid bare key character '{}'", c as char),
                    });
                }
                i += 1;
            }
            if i == start {
                return Err(TomlError {
                    line: line_no,
                    message: "empty key segment".to_string(),
                });
            }
            raw[start..i].to_string()
        };
        parts.push(seg);
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < n {
            if bytes[i] != b'.' {
                return Err(TomlError {
                    line: line_no,
                    message: format!("expected '.' in key path, found '{}'", bytes[i] as char),
                });
            }
            i += 1;
            if i >= n {
                return Err(TomlError {
                    line: line_no,
                    message: "trailing '.' in key path".to_string(),
                });
            }
        }
    }

    if parts.is_empty() {
        return Err(TomlError {
            line: line_no,
            message: "empty key".to_string(),
        });
    }
    Ok(parts)
}

fn parse_basic_string(src: &str, start: usize, line_no: usize) -> Result<(String, usize), TomlError> {
    let bytes = src.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return Err(TomlError {
            line: line_no,
            message: "expected '\"'".to_string(),
        });
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Ok((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return Err(TomlError {
                    line: line_no,
                    message: "unterminated string escape".to_string(),
                });
            }
            match bytes[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0c'),
                other => {
                    return Err(TomlError {
                        line: line_no,
                        message: format!("unsupported escape '\\{}'", other as char),
                    });
                }
            }
            i += 1;
        } else {
            let ch = src[i..].chars().next().ok_or_else(|| TomlError {
                line: line_no,
                message: "invalid UTF-8 in string".to_string(),
            })?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Err(TomlError {
        line: line_no,
        message: "unterminated double-quoted string".to_string(),
    })
}

fn parse_literal_string(src: &str, start: usize, line_no: usize) -> Result<(String, usize), TomlError> {
    let bytes = src.as_bytes();
    if bytes.get(start) != Some(&b'\'') {
        return Err(TomlError {
            line: line_no,
            message: "expected '\\''".to_string(),
        });
    }
    let rest = &src[start + 1..];
    if let Some(end) = rest.find('\'') {
        Ok((rest[..end].to_string(), start + 1 + end + 1))
    } else {
        Err(TomlError {
            line: line_no,
            message: "unterminated single-quoted string".to_string(),
        })
    }
}

/// Split `key = value` at the first top-level `=` outside quotes.
fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'=' {
            return Some((line[..idx].trim(), line[idx + 1..].trim()));
        }
    }
    None
}

/// Split comma-separated items respecting nested `[...]`, `{...}`, and quotes.
fn split_top_level_commas(src: &str, line_no: usize) -> Result<Vec<String>, TomlError> {
    let mut items = Vec::new();
    let bytes = src.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth_bracket = 0usize;
    let mut depth_brace = 0usize;
    let mut start = 0usize;

    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'[' => depth_bracket += 1,
                b']' => {
                    if depth_bracket == 0 {
                        return Err(TomlError {
                            line: line_no,
                            message: "unmatched ']'".to_string(),
                        });
                    }
                    depth_bracket -= 1;
                }
                b'{' => depth_brace += 1,
                b'}' => {
                    if depth_brace == 0 {
                        return Err(TomlError {
                            line: line_no,
                            message: "unmatched '}'".to_string(),
                        });
                    }
                    depth_brace -= 1;
                }
                b',' if depth_bracket == 0 && depth_brace == 0 => {
                    let seg = src[start..idx].trim();
                    if !seg.is_empty() {
                        items.push(seg.to_string());
                    }
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }

    if in_double || in_single || depth_bracket != 0 || depth_brace != 0 {
        return Err(TomlError {
            line: line_no,
            message: "unterminated string, array, or inline table".to_string(),
        });
    }

    let tail = src[start..].trim();
    if !tail.is_empty() {
        items.push(tail.to_string());
    }
    Ok(items)
}

fn parse_value(raw: &str, line_no: usize) -> Result<TomlValue, TomlError> {
    let v = raw.trim();
    if v.is_empty() {
        return Err(TomlError {
            line: line_no,
            message: "missing value".to_string(),
        });
    }
    if v.starts_with('"') {
        let (s, end) = parse_basic_string(v, 0, line_no)?;
        if !v[end..].trim().is_empty() {
            return Err(TomlError {
                line: line_no,
                message: "unexpected trailing tokens after string".to_string(),
            });
        }
        return Ok(TomlValue::String(s));
    }
    if v.starts_with('\'') {
        let (s, end) = parse_literal_string(v, 0, line_no)?;
        if !v[end..].trim().is_empty() {
            return Err(TomlError {
                line: line_no,
                message: "unexpected trailing tokens after literal string".to_string(),
            });
        }
        return Ok(TomlValue::String(s));
    }
    if v == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if v == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if v.starts_with('[') && v.ends_with(']') {
        let inner = &v[1..v.len() - 1];
        let parts = split_top_level_commas(inner, line_no)?;
        let mut arr = Vec::with_capacity(parts.len());
        for part in parts {
            arr.push(parse_value(&part, line_no)?);
        }
        return Ok(TomlValue::Array(arr));
    }
    if v.starts_with('{') && v.ends_with('}') {
        let inner = &v[1..v.len() - 1];
        let parts = split_top_level_commas(inner, line_no)?;
        let mut tbl = TomlTable::new();
        for part in parts {
            let (k_raw, val_raw) = split_key_value(&part).ok_or_else(|| TomlError {
                line: line_no,
                message: format!("invalid inline table entry '{part}'"),
            })?;
            let path = parse_key_path(k_raw, line_no)?;
            let val = parse_value(val_raw, line_no)?;
            insert_dotted(&mut tbl, &path, val, line_no)?;
        }
        return Ok(TomlValue::Table(tbl));
    }

    let cleaned = v.replace('_', "");
    if let Some(hex) = cleaned.strip_prefix("0x").or_else(|| cleaned.strip_prefix("0X")) {
        if let Ok(n) = i64::from_str_radix(hex, 16) {
            return Ok(TomlValue::Int(n));
        }
    }
    if let Ok(n) = cleaned.parse::<i64>() {
        return Ok(TomlValue::Int(n));
    }
    if (cleaned.contains('.') || cleaned.contains('e') || cleaned.contains('E'))
        && !cleaned.ends_with('.')
    {
        if let Ok(f) = cleaned.parse::<f64>() {
            if f.is_finite() {
                return Ok(TomlValue::Float(f));
            }
        }
    }

    Err(TomlError {
        line: line_no,
        message: format!("cannot parse TOML value '{v}'"),
    })
}

fn ensure_table_path<'a>(
    root: &'a mut TomlTable,
    path: &[String],
    line_no: usize,
) -> Result<&'a mut TomlTable, TomlError> {
    let mut cur = root;
    for seg in path {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| TomlValue::Table(TomlTable::new()));
        match entry {
            TomlValue::Table(t) => cur = t,
            TomlValue::Array(arr) => {
                let last = arr.last_mut().ok_or_else(|| TomlError {
                    line: line_no,
                    message: format!("empty array table '{seg}'"),
                })?;
                cur = last.as_table_mut().ok_or_else(|| TomlError {
                    line: line_no,
                    message: format!("key '{seg}' is not a table"),
                })?;
            }
            _ => {
                return Err(TomlError {
                    line: line_no,
                    message: format!("key '{seg}' collides with non-table value"),
                });
            }
        }
    }
    Ok(cur)
}

fn append_array_table<'a>(
    root: &'a mut TomlTable,
    path: &[String],
    line_no: usize,
) -> Result<&'a mut TomlTable, TomlError> {
    if path.is_empty() {
        return Err(TomlError {
            line: line_no,
            message: "empty array-of-tables header".to_string(),
        });
    }
    let parent = ensure_table_path(root, &path[..path.len() - 1], line_no)?;
    let last_key = &path[path.len() - 1];
    let entry = parent
        .entry(last_key.clone())
        .or_insert_with(|| TomlValue::Array(Vec::new()));
    match entry {
        TomlValue::Array(arr) => {
            arr.push(TomlValue::Table(TomlTable::new()));
            arr.last_mut()
                .and_then(|v| v.as_table_mut())
                .ok_or_else(|| TomlError {
                    line: line_no,
                    message: "internal array-table push error".to_string(),
                })
        }
        _ => Err(TomlError {
            line: line_no,
            message: format!("key '{last_key}' is not an array of tables"),
        }),
    }
}

fn insert_dotted(
    table: &mut TomlTable,
    path: &[String],
    val: TomlValue,
    line_no: usize,
) -> Result<(), TomlError> {
    let target = ensure_table_path(table, &path[..path.len() - 1], line_no)?;
    let leaf = &path[path.len() - 1];
    target.insert(leaf.clone(), val);
    Ok(())
}

/// Count net open brackets/braces outside quotes to support multi-line arrays and inline tables.
fn unclosed_delimiters(s: &str) -> (usize, usize) {
    let bytes = s.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut brackets = 0usize;
    let mut braces = 0usize;
    for &b in bytes {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'[' => brackets += 1,
                b']' => brackets = brackets.saturating_sub(1),
                b'{' => braces += 1,
                b'}' => braces = braces.saturating_sub(1),
                _ => {}
            }
        }
    }
    (brackets, braces)
}

#[derive(Clone, Debug)]
enum ActiveTarget {
    Root,
    Table(Vec<String>),
    ArrayTable(Vec<String>),
}

/// Parse TOML source text into a nested `TomlTable`.
pub fn parse_toml(src: &str) -> Result<TomlTable, TomlError> {
    let mut root = TomlTable::new();
    let mut active = ActiveTarget::Root;
    let lines: Vec<&str> = src.lines().collect();
    let mut idx = 0usize;

    while idx < lines.len() {
        let line_no = idx + 1;
        let trimmed = strip_comment(lines[idx]).trim();
        idx += 1;

        if trimmed.is_empty() {
            continue;
        }

        if trimmed.starts_with("[[") && trimmed.ends_with("]]") {
            let inner = &trimmed[2..trimmed.len() - 2];
            let path = parse_key_path(inner, line_no)?;
            append_array_table(&mut root, &path, line_no)?;
            active = ActiveTarget::ArrayTable(path);
            continue;
        }

        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let inner = &trimmed[1..trimmed.len() - 1];
            let path = parse_key_path(inner, line_no)?;
            ensure_table_path(&mut root, &path, line_no)?;
            active = ActiveTarget::Table(path);
            continue;
        }

        let (k_raw, v_first) = split_key_value(trimmed).ok_or_else(|| TomlError {
            line: line_no,
            message: format!("expected 'key = value', got '{trimmed}'"),
        })?;
        let key_path = parse_key_path(k_raw, line_no)?;

        let mut val_buf = v_first.to_string();
        loop {
            let (br, bc) = unclosed_delimiters(&val_buf);
            if br == 0 && bc == 0 {
                break;
            }
            if idx >= lines.len() {
                return Err(TomlError {
                    line: line_no,
                    message: "unterminated multi-line array or inline table".to_string(),
                });
            }
            let next_part = strip_comment(lines[idx]).trim();
            idx += 1;
            if !next_part.is_empty() {
                val_buf.push(' ');
                val_buf.push_str(next_part);
            }
        }

        let value = parse_value(&val_buf, line_no)?;
        let target_tbl = match &active {
            ActiveTarget::Root => &mut root,
            ActiveTarget::Table(p) | ActiveTarget::ArrayTable(p) => {
                ensure_table_path(&mut root, p, line_no)?
            }
        };
        insert_dotted(target_tbl, &key_path, value, line_no)?;
    }

    Ok(root)
}

fn format_key_segment(seg: &str) -> String {
    if !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        seg.to_string()
    } else {
        format_toml_string(seg)
    }
}

pub fn format_toml_string(s: &str) -> String {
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

fn format_scalar_or_inline(val: &TomlValue) -> String {
    match val {
        TomlValue::String(s) => format_toml_string(s),
        TomlValue::Int(i) => i.to_string(),
        TomlValue::Float(f) => {
            let s = format!("{f}");
            if s.contains('.') { s } else { format!("{s}.0") }
        }
        TomlValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        TomlValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(format_scalar_or_inline).collect();
            format!("[{}]", parts.join(", "))
        }
        TomlValue::Table(tbl) => {
            let parts: Vec<String> = tbl
                .iter()
                .map(|(k, v)| format!("{} = {}", format_key_segment(k), format_scalar_or_inline(v)))
                .collect();
            format!("{{ {} }}", parts.join(", "))
        }
    }
}

fn is_array_of_tables(val: &TomlValue) -> bool {
    match val {
        TomlValue::Array(arr) => !arr.is_empty() && arr.iter().all(|v| matches!(v, TomlValue::Table(_))),
        _ => false,
    }
}

fn serialize_table_recursive(out: &mut String, prefix: &[String], tbl: &TomlTable) {
    let has_scalars = tbl
        .values()
        .any(|v| !matches!(v, TomlValue::Table(_)) && !is_array_of_tables(v));

    if !prefix.is_empty() && (has_scalars || tbl.is_empty()) {
        if !out.is_empty() {
            out.push('\n');
        }
        let header: Vec<String> = prefix.iter().map(|s| format_key_segment(s)).collect();
        out.push('[');
        out.push_str(&header.join("."));
        out.push_str("]\n");
    }

    // Scalars and primitive arrays first
    for (k, v) in tbl {
        if !matches!(v, TomlValue::Table(_)) && !is_array_of_tables(v) {
            out.push_str(&format!(
                "{} = {}\n",
                format_key_segment(k),
                format_scalar_or_inline(v)
            ));
        }
    }

    // Arrays of tables [[a.b]]
    for (k, v) in tbl {
        if let TomlValue::Array(arr) = v {
            if is_array_of_tables(v) {
                let mut child_path = prefix.to_vec();
                child_path.push(k.clone());
                let header: Vec<String> = child_path.iter().map(|s| format_key_segment(s)).collect();
                for item in arr {
                    if let TomlValue::Table(sub) = item {
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str("[[");
                        out.push_str(&header.join("."));
                        out.push_str("]]\n");
                        for (sk, sv) in sub {
                            out.push_str(&format!(
                                "{} = {}\n",
                                format_key_segment(sk),
                                format_scalar_or_inline(sv)
                            ));
                        }
                    }
                }
            }
        }
    }

    // Sub-tables
    for (k, v) in tbl {
        if let TomlValue::Table(sub) = v {
            let mut child_path = prefix.to_vec();
            child_path.push(k.clone());
            serialize_table_recursive(out, &child_path, sub);
        }
    }
}

/// Serialize a `TomlTable` into canonical, human-readable, deterministic TOML text.
pub fn serialize_toml(root: &TomlTable) -> String {
    let mut out = String::with_capacity(2048);
    serialize_table_recursive(&mut out, &[], root);
    out
}

/// Flatten a `TomlTable` into sorted `dotted.path -> canonical value` entries (used by diff engine).
pub fn flatten_toml(root: &TomlTable) -> BTreeMap<String, String> {
    fn walk(prefix: &str, tbl: &TomlTable, out: &mut BTreeMap<String, String>) {
        for (k, v) in tbl {
            let path = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            match v {
                TomlValue::Table(sub) => {
                    if sub.is_empty() {
                        out.insert(path, "{}".to_string());
                    } else {
                        walk(&path, sub, out);
                    }
                }
                TomlValue::Array(arr) if is_array_of_tables(v) => {
                    for (idx, item) in arr.iter().enumerate() {
                        let item_path = format!("{path}[{idx}]");
                        if let TomlValue::Table(sub) = item {
                            walk(&item_path, sub, out);
                        }
                    }
                }
                other => {
                    out.insert(path, format_scalar_or_inline(other));
                }
            }
        }
    }
    let mut flat = BTreeMap::new();
    walk("", root, &mut flat);
    flat
}
