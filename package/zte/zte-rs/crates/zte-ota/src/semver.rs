// SPDX-License-Identifier: GPL-2.0-only
//! Strict SemVer (`vX.Y.Z[-pre]`) parser/comparator and ZWRT firmware version detector.

use std::cmp::Ordering;
use std::fmt;
use std::fs;
use std::path::Path;

use crate::board::resolve_sysroot;

pub const FALLBACK_FIRMWARE_VERSION: &str = "2.0.0";

/// Strict semantic version `X.Y.Z[-pre]` (optional leading `v` accepted on parse).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    /// Parse a strict `vX.Y.Z[-pre]` or `X.Y.Z[-pre]` version string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty version string".to_string());
        }
        let s = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);

        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => {
                if p.is_empty() {
                    return Err(format!("empty prerelease tag in version '{raw}'"));
                }
                for ident in p.split('.') {
                    if ident.is_empty()
                        || !ident
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        return Err(format!(
                            "invalid prerelease identifier '{ident}' in version '{raw}'"
                        ));
                    }
                    if ident.len() > 1
                        && ident.bytes().all(|b| b.is_ascii_digit())
                        && ident.starts_with('0')
                    {
                        return Err(format!(
                            "leading zero in numeric prerelease identifier '{ident}' in version '{raw}'"
                        ));
                    }
                }
                (c, Some(p.to_string()))
            }
            None => (s, None),
        };

        let mut parts = core.split('.');
        let major_s = parts
            .next()
            .ok_or_else(|| format!("missing major version in '{raw}'"))?;
        let minor_s = parts
            .next()
            .ok_or_else(|| format!("missing minor version in '{raw}'"))?;
        let patch_s = parts
            .next()
            .ok_or_else(|| format!("missing patch version in '{raw}'"))?;
        if parts.next().is_some() {
            return Err(format!("too many numeric components in version '{raw}'"));
        }

        let major = parse_num_component(major_s, raw)?;
        let minor = parse_num_component(minor_s, raw)?;
        let patch = parse_num_component(patch_s, raw)?;

        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

fn parse_num_component(part: &str, full: &str) -> Result<u64, String> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid numeric component '{part}' in version '{full}'"
        ));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(format!(
            "leading zero in numeric component '{part}' in version '{full}'"
        ));
    }
    part.parse::<u64>()
        .map_err(|_| format!("numeric overflow in version '{full}'"))
}

fn compare_pre_ident(a: &str, b: &str) -> Ordering {
    let a_num = a.bytes().all(|c| c.is_ascii_digit());
    let b_num = b.bytes().all(|c| c.is_ascii_digit());
    match (a_num, b_num) {
        (true, true) => {
            let av = a.parse::<u64>().unwrap_or(0);
            let bv = b.parse::<u64>().unwrap_or(0);
            av.cmp(&bv)
        }
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.cmp(b),
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => {
                    let mut ai = a.split('.');
                    let mut bi = b.split('.');
                    loop {
                        match (ai.next(), bi.next()) {
                            (Some(x), Some(y)) => {
                                let ord = compare_pre_ident(x, y);
                                if ord != Ordering::Equal {
                                    return ord;
                                }
                            }
                            (None, None) => return Ordering::Equal,
                            (None, Some(_)) => return Ordering::Less,
                            (Some(_), None) => return Ordering::Greater,
                        }
                    }
                }
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pre {
            Some(pre) => write!(f, "{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

/// Extract a ZWRT version (`ZWRT-X.Y.Z[-pre]` or `vX.Y.Z[-pre]`) from a release description/revision string.
pub fn extract_zwrt_version(text: &str) -> Option<SemVer> {
    let trimmed = text.trim();
    if let Ok(v) = SemVer::parse(trimmed) {
        return Some(v);
    }

    // Scan tokens separated by whitespace or common delimiters.
    for raw_tok in trimmed.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '\'' | '"')
    }) {
        let tok = raw_tok.trim_matches(|c: char| matches!(c, ':' | '/' | '_'));
        if tok.is_empty() {
            continue;
        }
        // Check ZWRT-X.Y.Z (case-insensitive prefix)
        if tok.as_bytes().len() > 5 && tok.as_bytes()[..5].eq_ignore_ascii_case(b"zwrt-") {
            if let Ok(v) = SemVer::parse(&tok[5..]) {
                return Some(v);
            }
        }
        // Check vX.Y.Z / VX.Y.Z
        if (tok.starts_with('v') || tok.starts_with('V'))
            && matches!(tok.as_bytes().get(1), Some(b) if b.is_ascii_digit())
        {
            if let Ok(v) = SemVer::parse(tok) {
                return Some(v);
            }
        }
    }
    None
}

fn parse_release_kv(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim() == key {
            let unquoted = v
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .trim()
                .to_string();
            return Some(unquoted);
        }
    }
    None
}

/// Detect the currently running firmware version:
/// 1. `/etc/zwrt_version`
/// 2. `/etc/openwrt_release` (`ZWRT-X.Y.Z` or `vX.Y.Z` in `DISTRIB_DESCRIPTION` or `DISTRIB_REVISION`)
/// 3. Fallback `"2.0.0"`
pub fn detect_current_version(sysroot: Option<&Path>) -> String {
    let zwrt_ver_path = resolve_sysroot(sysroot, "/etc/zwrt_version");
    if let Ok(content) = fs::read_to_string(&zwrt_ver_path) {
        if let Some(first_line) = content.lines().map(str::trim).find(|l| !l.is_empty()) {
            if let Some(v) = extract_zwrt_version(first_line) {
                return v.to_string();
            }
        }
    }

    let openwrt_rel_path = resolve_sysroot(sysroot, "/etc/openwrt_release");
    if let Ok(content) = fs::read_to_string(&openwrt_rel_path) {
        for key in ["DISTRIB_DESCRIPTION", "DISTRIB_REVISION"] {
            if let Some(val) = parse_release_kv(&content, key) {
                if let Some(v) = extract_zwrt_version(&val) {
                    return v.to_string();
                }
            }
        }
    }

    FALLBACK_FIRMWARE_VERSION.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_temp_sysroot(label: &str) -> std::path::PathBuf {
        let id = SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zte-ota-semver-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).expect("mkdir etc");
        dir
    }

    #[test]
    fn semver_parsing_and_ordering() {
        let v_rc1 = SemVer::parse("v2.0.0-rc1").unwrap();
        let v_rc2 = SemVer::parse("2.0.0-rc2").unwrap();
        let v_beta1 = SemVer::parse("2.0.0-beta.1").unwrap();
        let v_beta10 = SemVer::parse("2.0.0-beta.10").unwrap();
        let v_200 = SemVer::parse("2.0.0").unwrap();
        let v_201 = SemVer::parse("v2.0.1").unwrap();
        let v_210 = SemVer::parse("2.1.0").unwrap();
        let v_300 = SemVer::parse("3.0.0").unwrap();

        assert!(v_beta1 < v_beta10);
        assert!(v_beta10 < v_rc1);
        assert!(v_rc1 < v_rc2);
        assert!(v_rc2 < v_200);
        assert!(v_200 < v_201);
        assert!(v_201 < v_210);
        assert!(v_210 < v_300);
        assert_eq!(v_rc1.to_string(), "2.0.0-rc1");
        assert_eq!(v_201.to_string(), "2.0.1");
    }

    #[test]
    fn semver_rejects_malformed_inputs() {
        for bad in [
            "",
            "2.0",
            "2.0.0.1",
            "02.0.0",
            "2.01.0",
            "2.0.0-",
            "2.0.0-rc..1",
            "2.0.0-rc$1",
            "vv2.0.0",
            "abc",
        ] {
            assert!(SemVer::parse(bad).is_err(), "expected error for '{bad}'");
        }
    }

    #[test]
    fn detects_version_from_etc_files_with_priority_and_fallback() {
        let root = make_temp_sysroot("priority");

        // Fallback when no files exist
        assert_eq!(detect_current_version(Some(&root)), "2.0.0");

        // openwrt_release DISTRIB_REVISION fallback
        fs::write(
            root.join("etc/openwrt_release"),
            "DISTRIB_ID='iStoreOS'\nDISTRIB_RELEASE='24.10.0'\nDISTRIB_REVISION='ZWRT-2.0.3-rc1'\nDISTRIB_DESCRIPTION='iStoreOS 24.10'\n",
        )
        .unwrap();
        assert_eq!(detect_current_version(Some(&root)), "2.0.3-rc1");

        // openwrt_release DISTRIB_DESCRIPTION with vX.Y.Z takes priority over DISTRIB_REVISION
        fs::write(
            root.join("etc/openwrt_release"),
            "DISTRIB_ID='iStoreOS'\nDISTRIB_REVISION='r12345'\nDISTRIB_DESCRIPTION='ZWRT iStoreOS v2.1.4 (G100S)'\n",
        )
        .unwrap();
        assert_eq!(detect_current_version(Some(&root)), "2.1.4");

        // /etc/zwrt_version takes highest priority
        fs::write(root.join("etc/zwrt_version"), "v2.2.0\n").unwrap();
        assert_eq!(detect_current_version(Some(&root)), "2.2.0");

        let _ = fs::remove_dir_all(&root);
    }
}
