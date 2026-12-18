// SPDX-License-Identifier: GPL-2.0-only
//! UCI `/etc/config/zte_ota` configuration management, strict HTTPS URL validation,
//! and China-mirror URL rewriting.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use zte_sys::json::JsonWriter;
use zte_sys::uci::UciPackage;

use crate::board::resolve_sysroot;
use crate::json::JsonValue;
use crate::state::atomic_write;

pub const UCI_CONFIG_PATH: &str = "/etc/config/zte_ota";
pub const DEFAULT_MANIFEST_URL: &str =
    "https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json";
pub const GITHUB_PAGES_ORIGIN_PREFIX: &str = "https://heroicus.github.io/ZWRT-G100S-17N3/";
pub const GITHUB_RAW_PAGES_PREFIX: &str =
    "https://raw.githubusercontent.com/Heroicus/ZWRT-G100S-17N3/gh-pages/";
pub const GITHUB_JSDELIVR_PAGES_PREFIX: &str =
    "https://cdn.jsdelivr.net/gh/Heroicus/ZWRT-G100S-17N3@gh-pages/";
pub const DEFAULT_MIRROR_PREFIX: &str = "https://gh-proxy.com/";
pub const BUILTIN_MIRROR_PREFIXES: &[&str] = &["https://gh-proxy.com/", "https://ghfast.top/"];
pub const DEFAULT_CHECK_INTERVAL_HOURS: u32 = 4;
pub const MIN_CHECK_INTERVAL_HOURS: u32 = 1;
pub const MAX_CHECK_INTERVAL_HOURS: u32 = 168;

/// Resolved candidate download/manifest URL tagged with its source label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateUrl {
    pub source: String,
    pub url: String,
}

impl CandidateUrl {
    pub fn new(source: &str, url: impl Into<String>) -> Self {
        Self {
            source: source.to_string(),
            url: url.into(),
        }
    }
}

/// Persistent OTA configuration stored in `/etc/config/zte_ota` (`config ota 'main'`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtaConfig {
    pub enabled: bool,
    pub channel: String,
    pub manifest_url: String,
    pub mirror_mode: String,
    pub mirror_prefix: String,
    pub custom_manifest_url: String,
    pub check_interval_hours: u32,
}

impl Default for OtaConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            channel: "stable".to_string(),
            manifest_url: DEFAULT_MANIFEST_URL.to_string(),
            mirror_mode: "auto".to_string(),
            mirror_prefix: DEFAULT_MIRROR_PREFIX.to_string(),
            custom_manifest_url: String::new(),
            check_interval_hours: DEFAULT_CHECK_INTERVAL_HOURS,
        }
    }
}

/// Clamp `check_interval_hours` into the safe `[1, 168]` range.
pub fn clamp_check_interval(hours: u32) -> u32 {
    hours.clamp(MIN_CHECK_INTERVAL_HOURS, MAX_CHECK_INTERVAL_HOURS)
}

/// Validate a channel name (`stable` or `beta`).
pub fn validate_channel(channel: &str) -> Result<(), String> {
    match channel {
        "stable" | "beta" => Ok(()),
        _ => Err(format!(
            "invalid update channel '{channel}' (must be 'stable' or 'beta')"
        )),
    }
}

/// Validate a mirror mode (`auto`, `direct`, `proxy`, or `custom`).
pub fn validate_mirror_mode(mode: &str) -> Result<(), String> {
    match mode {
        "auto" | "direct" | "proxy" | "custom" => Ok(()),
        _ => Err(format!(
            "invalid mirror mode '{mode}' (must be 'auto', 'direct', 'proxy', or 'custom')"
        )),
    }
}

/// Strict URL validator:
/// - ONLY `https://` allowed (`http://` allowed ONLY when explicit `allow_http` test flag is true).
/// - Rejects `file://`, `ftp://`, empty host, whitespace, control characters, non-ASCII,
///   and shell metacharacters (`'`, `"`, `` ` ``, `$`, `;`, `|`, `&`, `<`, `>`, `(`, `)`, `{`, `}`, `\`, `*`, `?`, `!`).
pub fn validate_url(url: &str, allow_http: bool) -> Result<(), String> {
    if url.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    if url.len() > 2048 {
        return Err("URL exceeds maximum allowed length".to_string());
    }

    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if allow_http {
        if let Some(r) = url.strip_prefix("http://") {
            r
        } else {
            return Err(format!("URL must start with https:// (got '{url}')"));
        }
    } else {
        return Err("only https:// URLs are permitted".to_string());
    };

    for b in url.bytes() {
        if !b.is_ascii() || b <= 0x20 || b == 0x7f {
            return Err("URL contains whitespace, control, or non-ASCII characters".to_string());
        }
        if matches!(
            b,
            b'\''
                | b'"'
                | b'`'
                | b'$'
                | b';'
                | b'|'
                | b'&'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'\\'
                | b'*'
                | b'?'
                | b'!'
        ) {
            return Err(format!(
                "URL contains disallowed character '{}'",
                b as char
            ));
        }
    }

    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("URL is missing a hostname".to_string());
    }
    if authority.starts_with('-') || authority.starts_with('.') || authority.contains('@') {
        return Err("URL contains an invalid hostname".to_string());
    }
    if !authority
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err("URL hostname contains invalid characters".to_string());
    }

    Ok(())
}

/// Returns true iff the URL points to a GitHub host eligible for mirror prefix rewriting.
pub fn is_proxyable_github_url(url: &str) -> bool {
    url.starts_with("https://github.com/")
        || url.starts_with("https://raw.githubusercontent.com/")
        || url.starts_with(GITHUB_PAGES_ORIGIN_PREFIX)
}

/// Map GitHub Pages URLs onto `raw.githubusercontent.com/.../gh-pages/...` before applying a
/// GitHub mirror prefix: proxies like `ghfast.top` reject `*.github.io` with HTTP 403.
pub fn proxy_target_url(url: &str) -> String {
    if let Some(rel) = url.strip_prefix(GITHUB_PAGES_ORIGIN_PREFIX) {
        format!("{GITHUB_RAW_PAGES_PREFIX}{rel}")
    } else {
        url.to_string()
    }
}

/// Join a mirror prefix and target URL with a single normalized slash.
pub fn join_mirror_prefix(prefix: &str, target_url: &str) -> String {
    let trimmed = prefix.trim().trim_end_matches('/');
    format!("{trimmed}/{target_url}")
}

fn push_unique_candidate(out: &mut Vec<CandidateUrl>, source: &str, url: String) {
    if !out.iter().any(|c| c.url == url) {
        out.push(CandidateUrl::new(source, url));
    }
}

/// Rewrite a single URL into ordered, deduplicated candidate URLs according to
/// `mirror_mode` & `mirror_prefix` (plus built-in multi-mirror failover):
/// - `direct` | `custom`: `[url]`
/// - `proxy`: `[user mirror_prefix, built-in mirrors..., direct fallback]`
/// - `auto`: `[direct, user mirror_prefix, built-in mirrors...]`
pub fn rewrite_urls(url: &str, mirror_mode: &str, mirror_prefix: &str) -> Vec<CandidateUrl> {
    let can_proxy = is_proxyable_github_url(url);
    let target = proxy_target_url(url);
    let mut out = Vec::new();
    let push_proxies = |out: &mut Vec<CandidateUrl>| {
        if !can_proxy {
            return;
        }
        if !mirror_prefix.trim().is_empty() {
            push_unique_candidate(out, "proxy", join_mirror_prefix(mirror_prefix, &target));
        }
        for builtin in BUILTIN_MIRROR_PREFIXES {
            push_unique_candidate(out, "proxy", join_mirror_prefix(builtin, &target));
        }
    };
    match mirror_mode {
        "direct" | "custom" => {
            push_unique_candidate(&mut out, "direct", url.to_string());
        }
        "proxy" => {
            push_proxies(&mut out);
            push_unique_candidate(&mut out, "direct", url.to_string());
        }
        _ => {
            // "auto"
            push_unique_candidate(&mut out, "direct", url.to_string());
            push_proxies(&mut out);
        }
    }
    out
}

/// Single-quote safe UCI option value serializer.
fn escape_uci_single_quoted(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('\'');
    for ch in val.chars() {
        if matches!(ch, '\n' | '\r' | '\0') {
            continue;
        }
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn parse_uci_bool(raw: &str, default_val: bool) -> bool {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default_val,
    }
}

impl OtaConfig {
    /// Load configuration from `<sysroot>/etc/config/zte_ota` using `zte_sys::uci::UciPackage`.
    /// Missing files or individual options gracefully fall back to safe defaults.
    pub fn load(sysroot: Option<&Path>) -> Self {
        let mut cfg = Self::default();
        let path = resolve_sysroot(sysroot, UCI_CONFIG_PATH);
        let Ok(text) = fs::read_to_string(&path) else {
            return cfg;
        };
        let pkg = UciPackage::parse(&text);
        let Some(sec) = pkg
            .section_by_name("main")
            .or_else(|| pkg.first_by_type("ota"))
        else {
            return cfg;
        };

        if let Some(v) = sec.get("enabled") {
            cfg.enabled = parse_uci_bool(v, cfg.enabled);
        }
        if let Some(v) = sec.get("channel") {
            let trimmed = v.trim();
            if validate_channel(trimmed).is_ok() {
                cfg.channel = trimmed.to_string();
            }
        }
        if let Some(v) = sec.get("manifest_url") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                cfg.manifest_url = trimmed.to_string();
            }
        }
        if let Some(v) = sec.get("mirror_mode") {
            let trimmed = v.trim();
            if validate_mirror_mode(trimmed).is_ok() {
                cfg.mirror_mode = trimmed.to_string();
            }
        }
        if let Some(v) = sec.get("mirror_prefix") {
            cfg.mirror_prefix = v.trim().to_string();
        }
        if let Some(v) = sec.get("custom_manifest_url") {
            cfg.custom_manifest_url = v.trim().to_string();
        }
        if let Some(v) = sec.get("check_interval_hours") {
            if let Ok(hours) = v.trim().parse::<u32>() {
                cfg.check_interval_hours = clamp_check_interval(hours);
            }
        }

        cfg
    }

    /// Strictly validate all configuration fields.
    pub fn validate(&self, allow_http: bool) -> Result<(), String> {
        validate_channel(&self.channel)?;
        validate_mirror_mode(&self.mirror_mode)?;
        validate_url(&self.manifest_url, allow_http)
            .map_err(|e| format!("invalid manifest_url: {e}"))?;

        if !self.mirror_prefix.is_empty() {
            validate_url(&self.mirror_prefix, allow_http)
                .map_err(|e| format!("invalid mirror_prefix: {e}"))?;
        } else if self.mirror_mode == "proxy" {
            return Err("mirror_prefix is required when mirror_mode is 'proxy'".to_string());
        }

        if !self.custom_manifest_url.is_empty() {
            validate_url(&self.custom_manifest_url, allow_http)
                .map_err(|e| format!("invalid custom_manifest_url: {e}"))?;
        } else if self.mirror_mode == "custom" {
            return Err(
                "custom_manifest_url is required when mirror_mode is 'custom'".to_string(),
            );
        }

        if !(MIN_CHECK_INTERVAL_HOURS..=MAX_CHECK_INTERVAL_HOURS)
            .contains(&self.check_interval_hours)
        {
            return Err(format!(
                "check_interval_hours must be between {MIN_CHECK_INTERVAL_HOURS} and {MAX_CHECK_INTERVAL_HOURS}"
            ));
        }

        Ok(())
    }

    /// Apply a JSON object patch (from `config_set`), validate atomically, and update `self`.
    pub fn apply_json_patch(
        &mut self,
        obj: &BTreeMap<String, JsonValue>,
        allow_http: bool,
    ) -> Result<(), String> {
        let mut next = self.clone();

        if let Some(v) = obj.get("enabled") {
            next.enabled = v
                .as_bool_lenient()
                .ok_or_else(|| "field 'enabled' must be a boolean".to_string())?;
        }
        if let Some(v) = obj.get("channel") {
            let s = v
                .as_str()
                .ok_or_else(|| "field 'channel' must be a string".to_string())?;
            next.channel = s.trim().to_string();
        }
        if let Some(v) = obj.get("manifest_url") {
            let s = v
                .as_str()
                .ok_or_else(|| "field 'manifest_url' must be a string".to_string())?;
            let trimmed = s.trim();
            next.manifest_url = if trimmed.is_empty() {
                DEFAULT_MANIFEST_URL.to_string()
            } else {
                trimmed.to_string()
            };
        }
        if let Some(v) = obj.get("mirror_mode") {
            let s = v
                .as_str()
                .ok_or_else(|| "field 'mirror_mode' must be a string".to_string())?;
            next.mirror_mode = s.trim().to_string();
        }
        if let Some(v) = obj.get("mirror_prefix") {
            let s = v
                .as_str()
                .ok_or_else(|| "field 'mirror_prefix' must be a string".to_string())?;
            next.mirror_prefix = s.trim().to_string();
        }
        if let Some(v) = obj.get("custom_manifest_url") {
            let s = v
                .as_str()
                .ok_or_else(|| "field 'custom_manifest_url' must be a string".to_string())?;
            next.custom_manifest_url = s.trim().to_string();
        }
        if let Some(v) = obj.get("check_interval_hours") {
            let raw = v
                .as_u64_lenient()
                .ok_or_else(|| "field 'check_interval_hours' must be an integer".to_string())?;
            let clamped = raw.clamp(
                MIN_CHECK_INTERVAL_HOURS as u64,
                MAX_CHECK_INTERVAL_HOURS as u64,
            ) as u32;
            next.check_interval_hours = clamped;
        }

        next.validate(allow_http)?;
        *self = next;
        Ok(())
    }

    /// Serialize to canonical OpenWrt UCI file content.
    pub fn to_uci_string(&self) -> String {
        let mut out = String::with_capacity(384);
        out.push_str("config ota 'main'\n");
        out.push_str(&format!(
            "\toption enabled {}\n",
            escape_uci_single_quoted(if self.enabled { "1" } else { "0" })
        ));
        out.push_str(&format!(
            "\toption channel {}\n",
            escape_uci_single_quoted(&self.channel)
        ));
        out.push_str(&format!(
            "\toption manifest_url {}\n",
            escape_uci_single_quoted(&self.manifest_url)
        ));
        out.push_str(&format!(
            "\toption mirror_mode {}\n",
            escape_uci_single_quoted(&self.mirror_mode)
        ));
        out.push_str(&format!(
            "\toption mirror_prefix {}\n",
            escape_uci_single_quoted(&self.mirror_prefix)
        ));
        out.push_str(&format!(
            "\toption custom_manifest_url {}\n",
            escape_uci_single_quoted(&self.custom_manifest_url)
        ));
        out.push_str(&format!(
            "\toption check_interval_hours {}\n",
            escape_uci_single_quoted(&clamp_check_interval(self.check_interval_hours).to_string())
        ));
        out
    }

    /// Atomically persist UCI configuration to `<sysroot>/etc/config/zte_ota`.
    pub fn save(&self, sysroot: Option<&Path>) -> io::Result<()> {
        let path = resolve_sysroot(sysroot, UCI_CONFIG_PATH);
        let data = self.to_uci_string();
        atomic_write(&path, data.as_bytes())
    }

    /// Resolve ordered candidate URLs for fetching `latest.json` (and `.sig`).
    /// Includes `cdn.jsdelivr.net` and `raw.githubusercontent.com` fallbacks for GitHub Pages
    /// manifests ONLY (never used for `.bin` release artifacts).
    pub fn manifest_candidates(&self, mode_override: Option<&str>) -> Vec<CandidateUrl> {
        let mode = mode_override.unwrap_or(&self.mirror_mode);
        if mode == "custom" && !self.custom_manifest_url.trim().is_empty() {
            return vec![CandidateUrl::new("custom", self.custom_manifest_url.trim())];
        }
        if mode == "direct" || mode == "custom" {
            return vec![CandidateUrl::new("direct", self.manifest_url.clone())];
        }
        let rel = self.manifest_url.strip_prefix(GITHUB_PAGES_ORIGIN_PREFIX);
        let target = proxy_target_url(&self.manifest_url);
        let can_proxy = is_proxyable_github_url(&self.manifest_url);
        let mut out = Vec::new();
        if mode != "proxy" {
            push_unique_candidate(&mut out, "direct", self.manifest_url.clone());
        }
        if can_proxy && !self.mirror_prefix.trim().is_empty() {
            push_unique_candidate(&mut out, "proxy", join_mirror_prefix(&self.mirror_prefix, &target));
        }
        if can_proxy {
            push_unique_candidate(
                &mut out,
                "proxy",
                join_mirror_prefix(DEFAULT_MIRROR_PREFIX, &target),
            );
        }
        if let Some(rel_path) = rel {
            push_unique_candidate(
                &mut out,
                "proxy",
                format!("{GITHUB_JSDELIVR_PAGES_PREFIX}{rel_path}"),
            );
            push_unique_candidate(
                &mut out,
                "direct",
                format!("{GITHUB_RAW_PAGES_PREFIX}{rel_path}"),
            );
        }
        if can_proxy {
            for builtin in BUILTIN_MIRROR_PREFIXES {
                push_unique_candidate(&mut out, "proxy", join_mirror_prefix(builtin, &target));
            }
        }
        if mode == "proxy" {
            push_unique_candidate(&mut out, "direct", self.manifest_url.clone());
        }
        out
    }

    /// Resolve ordered candidate URLs for downloading a board firmware release artifact.
    pub fn artifact_candidates(
        &self,
        release_url: &str,
        mode_override: Option<&str>,
    ) -> Vec<CandidateUrl> {
        let mode = mode_override.unwrap_or(&self.mirror_mode);
        if mode == "custom" {
            return vec![CandidateUrl::new("direct", release_url)];
        }
        rewrite_urls(release_url, mode, &self.mirror_prefix)
    }

    /// Encode configuration fields into an existing `JsonWriter` (as a JSON object).
    pub fn write_json(&self, jw: &mut JsonWriter) {
        jw.begin_obj();
        jw.kv_bool("enabled", self.enabled);
        jw.kv_str("channel", &self.channel);
        jw.kv_str("manifest_url", &self.manifest_url);
        jw.kv_str("mirror_mode", &self.mirror_mode);
        jw.kv_str("mirror_prefix", &self.mirror_prefix);
        jw.kv_str("custom_manifest_url", &self.custom_manifest_url);
        jw.kv_u64("check_interval_hours", self.check_interval_hours as u64);
        jw.end_obj();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn url_validator_rejects_http_file_whitespace_and_shell_metacharacters() {
        assert!(validate_url(DEFAULT_MANIFEST_URL, false).is_ok());
        assert!(validate_url("https://ghfast.top/", false).is_ok());
        assert!(validate_url("https://mirror.example.com:8443/ota/latest.json", false).is_ok());

        // Reject http unless allow_http == true
        assert!(validate_url("http://127.0.0.1:8080/latest.json", false).is_err());
        assert!(validate_url("http://127.0.0.1:8080/latest.json", true).is_ok());

        for bad in [
            "",
            "file:///etc/passwd",
            "ftp://example.com/a.bin",
            "https://",
            "https:///nohost",
            "https://example.com/a b",
            "https://example.com/a\nb",
            "https://example.com/a;id",
            "https://example.com/a|sh",
            "https://example.com/$(id)",
            "https://example.com/`id`",
            "https://example.com/a'b",
            "https://example.com/a\"b",
            "https://example.com/a&b",
            "https://example.com/a>b",
            "https://example.com/a\\b",
            "https://-badhost/a",
        ] {
            assert!(
                validate_url(bad, false).is_err(),
                "expected URL validator to reject '{bad}'"
            );
        }
    }

    #[test]
    fn mirror_rewriter_handles_direct_proxy_auto_and_custom_modes() {
        let gh_manifest = DEFAULT_MANIFEST_URL;
        let gh_release =
            "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/fw.bin";
        let third_party = "https://cdn.example.com/fw.bin";

        // direct
        let d = rewrite_urls(gh_release, "direct", "https://ghfast.top/");
        assert_eq!(d, vec![CandidateUrl::new("direct", gh_release)]);

        // proxy with extra trailing slashes normalized to single slash + builtin mirror failover + direct fallback
        let p = rewrite_urls(gh_release, "proxy", "https://ghfast.top///");
        assert_eq!(
            p,
            vec![
                CandidateUrl::new("proxy", format!("https://ghfast.top/{gh_release}")),
                CandidateUrl::new("proxy", format!("https://gh-proxy.com/{gh_release}")),
                CandidateUrl::new("direct", gh_release),
            ]
        );
        // proxy does NOT rewrite non-GitHub hosts
        let p_other = rewrite_urls(third_party, "proxy", "https://ghfast.top/");
        assert_eq!(p_other, vec![CandidateUrl::new("direct", third_party)]);

        // auto tries direct Pages first, then user mirror_prefix, then builtin mirrors (deduplicated)
        let raw_manifest =
            "https://raw.githubusercontent.com/Heroicus/ZWRT-G100S-17N3/gh-pages/ota/latest.json";
        let a = rewrite_urls(gh_manifest, "auto", "https://ghfast.top");
        assert_eq!(
            a,
            vec![
                CandidateUrl::new("direct", gh_manifest),
                CandidateUrl::new("proxy", format!("https://ghfast.top/{raw_manifest}")),
                CandidateUrl::new("proxy", format!("https://gh-proxy.com/{raw_manifest}")),
            ]
        );
        // proxy mode also translates GitHub Pages to raw.githubusercontent.com with failover
        let p_pages = rewrite_urls(gh_manifest, "proxy", "https://ghfast.top/");
        assert_eq!(
            p_pages,
            vec![
                CandidateUrl::new("proxy", format!("https://ghfast.top/{raw_manifest}")),
                CandidateUrl::new("proxy", format!("https://gh-proxy.com/{raw_manifest}")),
                CandidateUrl::new("direct", gh_manifest),
            ]
        );
        // raw.githubusercontent.com is proxyable directly with builtin failover
        let a_raw = rewrite_urls(raw_manifest, "auto", "https://ghfast.top/");
        assert_eq!(
            a_raw,
            vec![
                CandidateUrl::new("direct", raw_manifest),
                CandidateUrl::new("proxy", format!("https://ghfast.top/{raw_manifest}")),
                CandidateUrl::new("proxy", format!("https://gh-proxy.com/{raw_manifest}")),
            ]
        );
        // Already-prefixed mirror URL is never double-prefixed
        let pre_proxied = format!("https://ghfast.top/{raw_manifest}");
        assert_eq!(
            rewrite_urls(&pre_proxied, "proxy", "https://ghfast.top/"),
            vec![CandidateUrl::new("direct", &pre_proxied)]
        );

        // custom uses custom_manifest_url for manifest and direct for release URLs
        let cfg = OtaConfig {
            mirror_mode: "custom".to_string(),
            custom_manifest_url: "https://ota.lan.example/latest.json".to_string(),
            ..OtaConfig::default()
        };
        assert_eq!(
            cfg.manifest_candidates(None),
            vec![CandidateUrl::new(
                "custom",
                "https://ota.lan.example/latest.json"
            )]
        );
        assert_eq!(
            cfg.artifact_candidates(gh_release, None),
            vec![CandidateUrl::new("direct", gh_release)]
        );
    }

    #[test]
    fn uci_config_atomic_roundtrip_and_interval_clamping() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "zte-ota-cfg-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        // Defaults when file missing
        let def = OtaConfig::load(Some(&root));
        assert_eq!(def, OtaConfig::default());

        let mut cfg = def;
        let patch = crate::json::parse_rpc_input(
            r#"{
              "enabled": false,
              "channel": "beta",
              "mirror_mode": "proxy",
              "mirror_prefix": "https://ghfast.top/",
              "check_interval_hours": 999
            }"#,
        )
        .unwrap();
        cfg.apply_json_patch(&patch, false).unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.channel, "beta");
        assert_eq!(cfg.mirror_mode, "proxy");
        assert_eq!(cfg.check_interval_hours, 168);

        cfg.save(Some(&root)).unwrap();
        let reloaded = OtaConfig::load(Some(&root));
        assert_eq!(reloaded, cfg);

        // Invalid patch leaves cfg untouched
        let bad_patch =
            crate::json::parse_rpc_input(r#"{"mirror_prefix":"http://evil.invalid/"}"#).unwrap();
        assert!(cfg.apply_json_patch(&bad_patch, false).is_err());
        assert_eq!(cfg.mirror_prefix, "https://ghfast.top/");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_mirror_failover_deduplicates_and_isolates_jsdelivr_to_manifests() {
        let raw_manifest =
            "https://raw.githubusercontent.com/Heroicus/ZWRT-G100S-17N3/gh-pages/ota/latest.json";
        let jsdelivr_manifest =
            "https://cdn.jsdelivr.net/gh/Heroicus/ZWRT-G100S-17N3@gh-pages/ota/latest.json";
        let gh_release =
            "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/fw.bin";

        // Default config uses gh-proxy.com and 4h interval; auto mode deduplicates gh-proxy.com
        let def = OtaConfig::default();
        assert_eq!(def.mirror_prefix, "https://gh-proxy.com/");
        assert_eq!(def.check_interval_hours, 4);
        assert_eq!(
            def.manifest_candidates(None),
            vec![
                CandidateUrl::new("direct", DEFAULT_MANIFEST_URL),
                CandidateUrl::new("proxy", format!("https://gh-proxy.com/{raw_manifest}")),
                CandidateUrl::new("proxy", jsdelivr_manifest),
                CandidateUrl::new("direct", raw_manifest),
                CandidateUrl::new("proxy", format!("https://ghfast.top/{raw_manifest}")),
            ]
        );
        // Artifact downloads never use cdn.jsdelivr.net
        let art_auto = def.artifact_candidates(gh_release, None);
        assert_eq!(
            art_auto,
            vec![
                CandidateUrl::new("direct", gh_release),
                CandidateUrl::new("proxy", format!("https://gh-proxy.com/{gh_release}")),
                CandidateUrl::new("proxy", format!("https://ghfast.top/{gh_release}")),
            ]
        );
        assert!(art_auto.iter().all(|c| !c.url.contains("cdn.jsdelivr.net")));

        // Custom user mirror_prefix takes priority before builtin mirrors in both auto and proxy modes
        let custom_cfg = OtaConfig {
            mirror_mode: "proxy".to_string(),
            mirror_prefix: "https://mirror.example.cn/".to_string(),
            ..OtaConfig::default()
        };
        assert_eq!(
            custom_cfg.manifest_candidates(None),
            vec![
                CandidateUrl::new("proxy", format!("https://mirror.example.cn/{raw_manifest}")),
                CandidateUrl::new("proxy", format!("https://gh-proxy.com/{raw_manifest}")),
                CandidateUrl::new("proxy", jsdelivr_manifest),
                CandidateUrl::new("direct", raw_manifest),
                CandidateUrl::new("proxy", format!("https://ghfast.top/{raw_manifest}")),
                CandidateUrl::new("direct", DEFAULT_MANIFEST_URL),
            ]
        );
        let art_proxy = custom_cfg.artifact_candidates(gh_release, None);
        assert_eq!(
            art_proxy,
            vec![
                CandidateUrl::new("proxy", format!("https://mirror.example.cn/{gh_release}")),
                CandidateUrl::new("proxy", format!("https://gh-proxy.com/{gh_release}")),
                CandidateUrl::new("proxy", format!("https://ghfast.top/{gh_release}")),
                CandidateUrl::new("direct", gh_release),
            ]
        );
        assert!(art_proxy.iter().all(|c| !c.url.contains("cdn.jsdelivr.net")));
    }
}
