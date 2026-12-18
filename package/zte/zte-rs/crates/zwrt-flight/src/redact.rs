// SPDX-License-Identifier: GPL-2.0-only
//! Anonymized diagnostic bundle exporter redacting SN, LOID, RegID, PSK, passwords,
//! bearer tokens, and public IPv4 addresses while preserving private RFC1918 LAN IPs.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use zte_sys::json::JsonWriter;

use crate::ring::{write_event_json, FlightEvent, FlightRing};
use crate::sampler::TelemetrySample;

/// Redaction counts included in exported diagnostic bundle metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedactionStats {
    pub secrets_redacted: usize,
    pub serials_redacted: usize,
    pub public_ips_redacted: usize,
}

impl RedactionStats {
    pub fn merge(&mut self, other: Self) {
        self.secrets_redacted += other.secrets_redacted;
        self.serials_redacted += other.serials_redacted;
        self.public_ips_redacted += other.public_ips_redacted;
    }
}

const SENSITIVE_KEYS: &[&str] = &[
    "serial_number",
    "sn",
    "pon_sn",
    "loid",
    "loid_password",
    "registration_id",
    "reg_id",
    "regid",
    "psk",
    "wpa_psk",
    "wpa_passphrase",
    "password",
    "passwd",
    "pass",
    "auth_pass",
    "pppoe_pass",
    "key",
    "cluster_key",
    "bearer_token",
    "secret",
    "token",
];

fn is_sensitive_key(k: &str) -> bool {
    let lower = k.trim().to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|&s| lower == s)
}

/// Returns true for IPv4 addresses safe to keep unredacted in anonymized router diagnostics
/// (RFC1918 private LAN, loopback, link-local, unspecified, broadcast, netmasks).
pub fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || a == 255
        || (a == 224 && b == 0)
}

fn is_onu_serial_prefix(prefix: &[u8]) -> bool {
    matches!(
        prefix,
        b"ZTEG" | b"HWTC" | b"FHTT" | b"ALCL" | b"GPON" | b"CMDC"
    )
}

fn is_delim_before_key(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'_')
}

/// Redact ONU serial numbers (`ZTEG1234ABCD`, `HWTC...`, etc.), inline `key=value` secrets,
/// Bearer tokens, and public IPv4 literals in free text.
fn redact_free_tokens(line: &str, stats: &mut RedactionStats) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;

    while i < bytes.len() {
        // 1. Check Bearer token pattern: `Bearer <tok>`
        if bytes[i..].starts_with(b"Bearer ") {
            out.push_str("Bearer <REDACTED>");
            i += "Bearer ".len();
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'"' && bytes[i] != b'\'' {
                i += 1;
            }
            stats.secrets_redacted += 1;
            continue;
        }

        // 2. Check inline `key=value` or `key="value"` for sensitive keys anywhere in free text
        if (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_')
            && (i == 0 || is_delim_before_key(bytes[i - 1]))
        {
            let kstart = i;
            let mut kend = i;
            while kend < bytes.len()
                && (bytes[kend].is_ascii_alphanumeric() || bytes[kend] == b'_')
            {
                kend += 1;
            }
            if kend < bytes.len() && bytes[kend] == b'=' {
                let candidate_key = &line[kstart..kend];
                if is_sensitive_key(candidate_key) {
                    let vstart = kend + 1;
                    if vstart < bytes.len() {
                        let (vend, quoted) = if bytes[vstart] == b'"' || bytes[vstart] == b'\'' {
                            let q = bytes[vstart];
                            let mut p = vstart + 1;
                            while p < bytes.len() && bytes[p] != q {
                                p += 1;
                            }
                            if p < bytes.len() { (p + 1, Some(q as char)) } else { (p, Some(q as char)) }
                        } else {
                            let mut p = vstart;
                            while p < bytes.len()
                                && !bytes[p].is_ascii_whitespace()
                                && !matches!(bytes[p], b',' | b';' | b')' | b']' | b'}')
                            {
                                p += 1;
                            }
                            (p, None)
                        };
                        let raw_val = &line[vstart..vend];
                        let trimmed_val = raw_val.trim_matches('"').trim_matches('\'');
                        if !trimmed_val.is_empty() && trimmed_val != "<REDACTED>" {
                            out.push_str(candidate_key);
                            out.push('=');
                            match quoted {
                                Some(q) => {
                                    out.push(q);
                                    out.push_str("<REDACTED>");
                                    out.push(q);
                                }
                                None => out.push_str("<REDACTED>"),
                            }
                            stats.secrets_redacted += 1;
                            i = vend;
                            continue;
                        }
                    }
                }
            }
        }

        // 3. Check 12-char ONU serial pattern e.g. ZTEG1234ABCD (raw byte slice: UTF-8 safe)
        if i + 12 <= bytes.len()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && is_onu_serial_prefix(&bytes[i..i + 4])
            && bytes[i + 4..i + 12].iter().all(|b| b.is_ascii_hexdigit())
            && (i + 12 == bytes.len() || !bytes[i + 12].is_ascii_alphanumeric())
        {
            out.push_str("<REDACTED_SN>");
            stats.serials_redacted += 1;
            i += 12;
            continue;
        }

        // 4. Check IPv4 literal at token boundary
        if bytes[i].is_ascii_digit() && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'.')) {
            let start = i;
            let mut end = i;
            let mut dots = 0usize;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                if bytes[end] == b'.' {
                    dots += 1;
                }
                end += 1;
            }
            if dots == 3 && (end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'.')) {
                if let Ok(ip) = line[start..end].parse::<Ipv4Addr>() {
                    if !is_non_public_ipv4(ip) {
                        out.push_str("<REDACTED_PUBLIC_IP>");
                        stats.public_ips_redacted += 1;
                        i = end;
                        continue;
                    }
                }
            }
        }

        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Redact sensitive values from a single text line (TOML, UCI, key=val, JSON).
fn redact_line(line: &str, stats: &mut RedactionStats) -> String {
    let trimmed = line.trim_start();
    let indent_len = line.len() - trimmed.len();
    let indent = &line[..indent_len];

    // UCI format: `option <key> '<val>'`
    if let Some(rest) = trimmed.strip_prefix("option ") {
        let mut parts = rest.split_ascii_whitespace();
        if let Some(k) = parts.next() {
            if is_sensitive_key(k) && parts.next().is_some() {
                stats.secrets_redacted += 1;
                return format!("{indent}option {k} '<REDACTED>'");
            }
        }
    }

    // TOML / KV format: `<key> = <val>` or `<key>=<val>`
    if let Some(eq_pos) = trimmed.find('=') {
        let lhs = trimmed[..eq_pos].trim().trim_matches('"').trim_matches('\'');
        if is_sensitive_key(lhs) {
            let rhs = trimmed[eq_pos + 1..].trim();
            if rhs != "\"\"" && rhs != "''" && !rhs.is_empty() {
                stats.secrets_redacted += 1;
                if rhs.starts_with('"') {
                    return format!("{indent}{} = \"<REDACTED>\"", trimmed[..eq_pos].trim());
                } else {
                    return format!("{indent}{}=<REDACTED>", trimmed[..eq_pos].trim());
                }
            }
        }
    }

    // JSON inline `"key":"value"` occurrences on the line
    let mut processed = redact_json_inline_secrets(line, stats);
    processed = redact_free_tokens(&processed, stats);
    processed
}

fn redact_json_inline_secrets(input: &str, stats: &mut RedactionStats) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some(key_end_rel) = input[i + 1..].find('"') {
                let key_end = i + 1 + key_end_rel;
                let key = &input[i + 1..key_end];
                let mut after = key_end + 1;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if after < bytes.len() && bytes[after] == b':' && is_sensitive_key(key) {
                    after += 1;
                    while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                        after += 1;
                    }
                    if after < bytes.len() && bytes[after] == b'"' {
                        let mut val_end = after + 1;
                        let mut esc = false;
                        while val_end < bytes.len() {
                            if esc {
                                esc = false;
                            } else if bytes[val_end] == b'\\' {
                                esc = true;
                            } else if bytes[val_end] == b'"' {
                                break;
                            }
                            val_end += 1;
                        }
                        if val_end < bytes.len() {
                            let val_inner = &input[after + 1..val_end];
                            out.push_str(&input[i..after + 1]);
                            if !val_inner.is_empty() {
                                out.push_str("<REDACTED>");
                                stats.secrets_redacted += 1;
                            }
                            out.push('"');
                            i = val_end + 1;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Redact all sensitive fields, ONU serials, and public IPv4 addresses across multi-line text.
pub fn redact_text(input: &str) -> (String, RedactionStats) {
    let mut stats = RedactionStats::default();
    let mut out = String::with_capacity(input.len());
    for (idx, line) in input.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&redact_line(line, &mut stats));
    }
    if input.ends_with('\n') {
        out.push('\n');
    }
    (out, stats)
}

/// Return an anonymized copy of a `FlightEvent`.
pub fn redact_event(ev: &FlightEvent) -> (FlightEvent, RedactionStats) {
    let mut stats = RedactionStats::default();
    let (summary, s1) = redact_text(&ev.summary);
    stats.merge(s1);

    let mut metrics = BTreeMap::new();
    for (k, v) in &ev.metrics {
        if is_sensitive_key(k) && !v.is_empty() {
            metrics.insert(k.clone(), "<REDACTED>".to_string());
            stats.secrets_redacted += 1;
        } else {
            let (rv, s2) = redact_text(v);
            stats.merge(s2);
            metrics.insert(k.clone(), rv);
        }
    }

    let copy = FlightEvent {
        seq: ev.seq,
        ts_sec: ev.ts_sec,
        uptime_ms: ev.uptime_ms,
        kind: ev.kind,
        severity: ev.severity,
        subsystem: ev.subsystem.clone(),
        summary,
        metrics,
    };
    (copy, stats)
}

/// Export a complete anonymized diagnostic JSON bundle suitable for sharing or bug reports.
pub fn export_diagnostic_bundle(
    ring: &FlightRing,
    sample: Option<&TelemetrySample>,
    raw_config: Option<&str>,
    board_id: Option<&str>,
) -> String {
    let mut total_stats = RedactionStats::default();
    let mut redacted_events = Vec::with_capacity(ring.len());
    for ev in ring.events() {
        let (re, st) = redact_event(ev);
        total_stats.merge(st);
        redacted_events.push(re);
    }

    let redacted_cfg = raw_config.map(|c| {
        let (rc, st) = redact_text(c);
        total_stats.merge(st);
        rc
    });

    let redacted_sample = sample.map(|s| {
        let (rs, st) = redact_text(&s.to_json());
        total_stats.merge(st);
        rs
    });

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    w.kv_str("bundle_format", "zwrt-flight-diag-v1");
    w.kv_bool("anonymized", true);
    w.kv_opt_str("board", board_id);

    w.key_obj("redaction");
    w.kv_u64("secrets_redacted", total_stats.secrets_redacted as u64);
    w.kv_u64("serials_redacted", total_stats.serials_redacted as u64);
    w.kv_u64("public_ips_redacted", total_stats.public_ips_redacted as u64);
    w.end_obj();

    w.key_obj("ring_summary");
    w.kv_u64("max_bytes", ring.max_bytes() as u64);
    w.kv_u64("used_bytes", ring.used_bytes() as u64);
    w.kv_u64("event_count", redacted_events.len() as u64);
    w.kv_u64("evicted_count", ring.evicted_count());
    w.end_obj();

    if let Some(rs) = redacted_sample {
        w.kv_raw("latest_sample", &rs);
    } else {
        w.kv_null("latest_sample");
    }

    w.kv_opt_str("config_toml", redacted_cfg.as_deref());

    w.key_arr("events");
    for ev in &redacted_events {
        write_event_json(&mut w, ev);
    }
    w.end_arr();

    w.end_obj();
    w.into_string()
}
