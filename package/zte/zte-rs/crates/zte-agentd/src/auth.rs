// SPDX-License-Identifier: GPL-2.0-only
//! Authentication layer for `zte-agentd`:
//! - Salted FIPS 180-4 SHA-256 password verification (`$sha256$<salt>$<digest>`)
//! - Stateless HMAC-SHA256 signed session cookies (`zwrt_session=...`) with bounded revocation list
//! - Constant-time Bearer token comparison (`ct_eq`)
//! - Configurable loopback/test bypass option

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use zte_pon_core::crypto::{bytes_to_hex, hmac_sha256, secure_zero, sha256};
use zte_sys::libc_ffi;

pub const SESSION_COOKIE_NAME: &str = "zwrt_session";
pub const DEFAULT_SESSION_TTL_SECS: u64 = 12 * 3600;
const MAX_REVOKED_TOKENS: usize = 64;

/// Constant-time equality comparison preventing timing side-channels on secrets/tokens.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for i in 0..max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= ba ^ bb;
    }
    diff == 0
}

/// Computes salted SHA-256 hash formatted as `$sha256$<salt_hex>$<digest_hex>`.
pub fn hash_password_salted(password: &str, salt_hex: &str) -> String {
    let mut input = Vec::with_capacity(salt_hex.len() + 1 + password.len());
    input.extend_from_slice(salt_hex.as_bytes());
    input.push(b':');
    input.extend_from_slice(password.as_bytes());
    let digest = sha256(&input);
    secure_zero(&mut input);
    format!("$sha256${salt_hex}${}", bytes_to_hex(&digest, false))
}

/// Verifies `password` against a `$sha256$<salt>$<hex>` record in constant time.
pub fn verify_password_salted(password: &str, stored_hash: &str) -> bool {
    let Some(rest) = stored_hash.strip_prefix("$sha256$") else {
        return false;
    };
    let Some((salt, expected_hex)) = rest.split_once('$') else {
        return false;
    };
    if salt.is_empty() || expected_hex.len() != 64 {
        return false;
    }
    let computed = hash_password_salted(password, salt);
    ct_eq(computed.as_bytes(), stored_hash.as_bytes())
}

pub fn random_bytes_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    // Fallback entropy mixed through SHA-256 if /dev/urandom unavailable
    let mut seed = Vec::with_capacity(32);
    seed.extend_from_slice(&libc_ffi::monotonic_ns().to_le_bytes());
    seed.extend_from_slice(&libc_ffi::realtime_sec().to_le_bytes());
    seed.extend_from_slice(&(unsafe { libc_ffi::getpid() } as u64).to_le_bytes());
    seed.extend_from_slice(&(&buf as *const [u8; 32] as usize as u64).to_le_bytes());
    sha256(&seed)
}

#[derive(Clone, Debug)]
pub struct AuthConfig {
    /// When false, API requests are allowed without credentials (e.g. first-boot / test).
    pub require_auth: bool,
    /// Allow `127.0.0.1` loopback requests without auth even when `require_auth` is true.
    pub allow_loopback_bypass: bool,
    /// Admin username (default `"root"`).
    pub username: String,
    /// Salted SHA-256 admin password hash (`$sha256$<salt>$<hex>`).
    pub password_hash: Option<String>,
    /// Allowed Bearer tokens (`Authorization: Bearer <token>`).
    pub bearer_tokens: Vec<String>,
    /// Session cookie lifetime in seconds.
    pub session_ttl_secs: u64,
    /// Server HMAC key for signing session cookies.
    pub session_secret: [u8; 32],
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            require_auth: false,
            allow_loopback_bypass: true,
            username: "root".to_string(),
            password_hash: None,
            bearer_tokens: Vec::new(),
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            session_secret: random_bytes_32(),
        }
    }
}

impl AuthConfig {
    /// Load `[auth]` and `[mcp]` bearer tokens from `/etc/zwrt/config.toml` if present.
    pub fn load_from_toml(path: &Path) -> Self {
        let mut cfg = Self::default();
        let Ok(text) = fs::read_to_string(path) else {
            return cfg;
        };
        let mut section = "";
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = &line[1..line.len() - 1].trim();
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match (section, key) {
                ("auth", "require_auth") => {
                    if let Some(b) = parse_bool(val) {
                        cfg.require_auth = b;
                    }
                }
                ("auth", "allow_loopback_bypass") | ("mcp", "allow_loopback_noauth") => {
                    if let Some(b) = parse_bool(val) {
                        cfg.allow_loopback_bypass = b;
                    }
                }
                ("auth", "username") => {
                    let s = unquote(val);
                    if !s.is_empty() {
                        cfg.username = s;
                    }
                }
                ("auth", "password_hash") => {
                    let s = unquote(val);
                    if s.starts_with("$sha256$") {
                        cfg.password_hash = Some(s);
                        cfg.require_auth = true;
                    }
                }
                ("auth", "session_ttl_secs") => {
                    if let Ok(ttl) = val.parse::<u64>() {
                        cfg.session_ttl_secs = ttl.clamp(60, 7 * 86400);
                    }
                }
                ("auth", "bearer_token") | ("mcp", "bearer_token") => {
                    let tok = unquote(val);
                    if !tok.is_empty() && !cfg.bearer_tokens.iter().any(|t| t == &tok) {
                        cfg.bearer_tokens.push(tok);
                    }
                }
                _ => {}
            }
        }
        cfg
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMethod {
    Open,
    LoopbackBypass,
    SessionCookie,
    BearerToken,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthDecision {
    Allowed(AuthMethod),
    Denied(&'static str),
}

pub struct AuthLayer {
    cfg: AuthConfig,
    revoked: Mutex<VecDeque<[u8; 32]>>,
}

impl AuthLayer {
    pub fn new(cfg: AuthConfig) -> Self {
        Self {
            cfg,
            revoked: Mutex::new(VecDeque::with_capacity(MAX_REVOKED_TOKENS)),
        }
    }

    pub fn config(&self) -> &AuthConfig {
        &self.cfg
    }

    /// Authenticate request using loopback bypass, Bearer token, or signed session cookie.
    pub fn authorize(
        &self,
        is_loopback: bool,
        bearer_token: Option<&str>,
        cookie_header: Option<&str>,
    ) -> AuthDecision {
        if !self.cfg.require_auth {
            return AuthDecision::Allowed(AuthMethod::Open);
        }
        if is_loopback && self.cfg.allow_loopback_bypass {
            return AuthDecision::Allowed(AuthMethod::LoopbackBypass);
        }
        if let Some(tok) = bearer_token {
            if self.verify_bearer(tok) {
                return AuthDecision::Allowed(AuthMethod::BearerToken);
            }
        }
        if let Some(cookies) = cookie_header {
            if let Some(sess) = extract_cookie(cookies, SESSION_COOKIE_NAME) {
                if self.verify_session_token(sess, libc_ffi::realtime_sec()) {
                    return AuthDecision::Allowed(AuthMethod::SessionCookie);
                }
            }
        }
        AuthDecision::Denied("Authentication required (valid session cookie or Bearer token)")
    }

    pub fn verify_bearer(&self, presented: &str) -> bool {
        if presented.is_empty() || self.cfg.bearer_tokens.is_empty() {
            return false;
        }
        let mut matched = false;
        for expected in &self.cfg.bearer_tokens {
            if ct_eq(expected.as_bytes(), presented.as_bytes()) {
                matched = true;
            }
        }
        matched
    }

    /// Authenticate username/password and mint a signed session cookie value.
    pub fn login(&self, username: &str, password: &str) -> Option<(String, u64)> {
        if !ct_eq(username.as_bytes(), self.cfg.username.as_bytes()) {
            return None;
        }
        let stored = self.cfg.password_hash.as_deref()?;
        if !verify_password_salted(password, stored) {
            return None;
        }
        let now = libc_ffi::realtime_sec();
        let token = self.issue_session_token(now);
        Some((token, now.saturating_add(self.cfg.session_ttl_secs)))
    }

    pub fn issue_session_token(&self, issued_epoch: u64) -> String {
        let rand = random_bytes_32();
        let nonce_hex = bytes_to_hex(&rand[..12], false);
        let payload = format!("{issued_epoch}.{nonce_hex}");
        let mac = hmac_sha256(&self.cfg.session_secret, payload.as_bytes());
        format!("{payload}.{}", bytes_to_hex(&mac, false))
    }

    pub fn verify_session_token(&self, token: &str, now_epoch: u64) -> bool {
        let mut parts = token.split('.');
        let (Some(ts_str), Some(nonce), Some(mac_hex), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if nonce.len() != 24 || mac_hex.len() != 64 {
            return false;
        }
        let Ok(issued) = ts_str.parse::<u64>() else {
            return false;
        };
        if now_epoch > issued.saturating_add(self.cfg.session_ttl_secs) {
            return false;
        }
        let payload = format!("{ts_str}.{nonce}");
        let expected_mac = hmac_sha256(&self.cfg.session_secret, payload.as_bytes());
        let expected_hex = bytes_to_hex(&expected_mac, false);
        if !ct_eq(expected_hex.as_bytes(), mac_hex.as_bytes()) {
            return false;
        }
        let tok_hash = sha256(token.as_bytes());
        let guard = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
        !guard.iter().any(|h| ct_eq(h, &tok_hash))
    }

    pub fn revoke_session_token(&self, token: &str) {
        let tok_hash = sha256(token.as_bytes());
        let mut guard = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_REVOKED_TOKENS {
            guard.pop_front();
        }
        guard.push_back(tok_hash);
    }

    pub fn format_set_cookie(&self, token: &str) -> String {
        format!(
            "{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
            SESSION_COOKIE_NAME, token, self.cfg.session_ttl_secs
        )
    }

    pub fn format_clear_cookie() -> String {
        format!(
            "{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
            SESSION_COOKIE_NAME
        )
    }
}

pub fn extract_cookie<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

fn parse_bool(val: &str) -> Option<bool> {
    match val.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn unquote(val: &str) -> String {
    let t = val.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}
