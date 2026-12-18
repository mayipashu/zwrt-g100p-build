// SPDX-License-Identifier: GPL-2.0-only
//! Zero-dependency non-blocking HTTP/1.1 + SSE parser, router, and response encoder.

use crate::auth::{extract_cookie, AuthDecision, AuthLayer, SESSION_COOKIE_NAME};
use crate::telemetry::TelemetrySampler;
use crate::traits::{
    extract_json_string, CockpitAssetProvider, McpHandler, McpHttpRequest, StaticAsset,
    SubsystemHooks,
};
use zte_sys::json::JsonWriter;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_API_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_SYSUPGRADE_BODY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct ParsedRequest {
    pub method: String,
    pub target: String,
    pub path: String,
    pub keep_alive: bool,
    pub content_type: String,
    pub bearer_token: Option<String>,
    pub cookie_header: Option<String>,
    pub if_none_match: Option<String>,
    pub mcp_session_id: Option<String>,
    pub body: Vec<u8>,
    pub consumed_bytes: usize,
}

#[derive(Clone, Debug)]
pub enum ParseResult {
    Incomplete,
    Complete(ParsedRequest),
    Error(u16, &'static str),
}

/// Incrementally parse a complete HTTP/1.1 request from `buf`.
pub fn try_parse_http_request(buf: &[u8]) -> ParseResult {
    let Some(hdr_end) = find_header_end(buf) else {
        if buf.len() > MAX_HEADER_BYTES {
            return ParseResult::Error(431, "Request Header Fields Too Large");
        }
        return ParseResult::Incomplete;
    };
    let head_bytes = &buf[..hdr_end];
    let Ok(head_str) = std::str::from_utf8(head_bytes) else {
        return ParseResult::Error(400, "Invalid UTF-8 in HTTP headers");
    };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return ParseResult::Error(400, "Empty request line");
    };
    let mut parts = req_line.split_ascii_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return ParseResult::Error(400, "Malformed HTTP request line");
    };
    let path = target.split('?').next().unwrap_or(target).to_string();

    let mut content_len: usize = 0;
    let mut content_type = String::new();
    let mut bearer_token = None;
    let mut cookie_header = None;
    let mut if_none_match = None;
    let mut mcp_session_id = None;
    let mut keep_alive = version.eq_ignore_ascii_case("HTTP/1.1");

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return ParseResult::Error(400, "Malformed HTTP header");
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("content-length") {
            let Ok(n) = val.parse::<usize>() else {
                return ParseResult::Error(400, "Invalid Content-Length");
            };
            content_len = n;
        } else if key.eq_ignore_ascii_case("content-type") {
            content_type = val.to_string();
        } else if key.eq_ignore_ascii_case("authorization") {
            if let Some(tok) = val
                .strip_prefix("Bearer ")
                .or_else(|| val.strip_prefix("bearer "))
            {
                bearer_token = Some(tok.trim().to_string());
            }
        } else if key.eq_ignore_ascii_case("cookie") {
            cookie_header = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("if-none-match") {
            if_none_match = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("mcp-session-id") {
            mcp_session_id = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("connection") {
            if val.eq_ignore_ascii_case("close") {
                keep_alive = false;
            } else if val.eq_ignore_ascii_case("keep-alive") {
                keep_alive = true;
            }
        }
    }

    // Support `?token=<bearer>` fallback for browser EventSource (/api/v2/stream)
    if bearer_token.is_none() && path == "/api/v2/stream" {
        if let Some((_, query)) = target.split_once('?') {
            for pair in query.split('&') {
                if let Some(tok) = pair.strip_prefix("token=") {
                    if !tok.is_empty() {
                        bearer_token = Some(tok.to_string());
                        break;
                    }
                }
            }
        }
    }

    let max_body = if path == "/api/v2/sysupgrade/inspect" {
        MAX_SYSUPGRADE_BODY_BYTES
    } else {
        MAX_API_BODY_BYTES
    };
    if content_len > max_body {
        return ParseResult::Error(413, "Payload Too Large");
    }

    let body_start = hdr_end + 4;
    let total_needed = body_start + content_len;
    if buf.len() < total_needed {
        return ParseResult::Incomplete;
    }

    ParseResult::Complete(ParsedRequest {
        method: method.to_string(),
        target: target.to_string(),
        path,
        keep_alive,
        content_type,
        bearer_token,
        cookie_header,
        if_none_match,
        mcp_session_id,
        body: buf[body_start..total_needed].to_vec(),
        consumed_bytes: total_needed,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub enum RouteAction {
    /// Complete HTTP response bytes ready to enqueue into the connection's write buffer.
    Response { bytes: Vec<u8>, close_after: bool },
    /// Upgrade connection to a persistent SSE stream (sends headers + initial X-Ray frame).
    UpgradeSse { initial_bytes: Vec<u8> },
}

pub struct DispatchContext<'a> {
    pub is_loopback: bool,
    pub sse_clients: usize,
    pub sse_timer_armed: bool,
    pub daemon_start_ms: u64,
    pub sampler: &'a mut TelemetrySampler,
    pub auth: &'a AuthLayer,
    pub assets: &'a dyn CockpitAssetProvider,
    pub mcp: &'a dyn McpHandler,
    pub hooks: &'a dyn SubsystemHooks,
}

/// Dispatch an authenticated HTTP/1.1 request across `/api/v2/*` and Cockpit PWA static assets.
pub fn dispatch_http(req: &ParsedRequest, ctx: &mut DispatchContext<'_>) -> RouteAction {
    let close_after = !req.keep_alive;

    // 1. Always-public endpoints: health, auth login/logout/status, and static Cockpit assets
    if req.path == "/api/v2/health" && req.method == "GET" {
        let now_ms = zte_sys::libc_ffi::monotonic_ms();
        let uptime_s = now_ms.saturating_sub(ctx.daemon_start_ms) / 1000;
        let rss_kb = ctx.sampler.current_rss_kb();
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("service", "zte-agentd");
        w.kv_str("version", "2.0.0");
        w.kv_u64("uptime_s", uptime_s);
        w.kv_u64("sse_clients", ctx.sse_clients as u64);
        w.kv_bool("sse_timer_armed", ctx.sse_timer_armed);
        w.kv_bool("idle_mode", ctx.sse_clients == 0);
        w.kv_u64("rss_kb", rss_kb);
        w.kv_u64("sample_seq", ctx.sampler.cached_seq());
        w.end_obj();
        return RouteAction::Response {
            bytes: format_http_response(200, "application/json", w.as_str().as_bytes(), &[], close_after),
            close_after,
        };
    }

    if req.path == "/api/v2/auth/login" && req.method == "POST" {
        let body_str = std::str::from_utf8(&req.body).unwrap_or("");
        let user = extract_json_string(body_str, "username").unwrap_or_else(|| "root".to_string());
        let pass = extract_json_string(body_str, "password").unwrap_or_default();
        return match ctx.auth.login(&user, &pass) {
            Some((token, expires_epoch)) => {
                let set_cookie = ctx.auth.format_set_cookie(&token);
                let payload = format!(
                    r#"{{"ok":true,"authenticated":true,"expires_epoch":{expires_epoch}}}"#
                );
                let extra = [("Set-Cookie", set_cookie.as_str())];
                RouteAction::Response {
                    bytes: format_http_response(200, "application/json", payload.as_bytes(), &extra, close_after),
                    close_after,
                }
            }
            None => RouteAction::Response {
                bytes: format_http_response(
                    401,
                    "application/json",
                    br#"{"ok":false,"error":"Invalid username or password"}"#,
                    &[],
                    close_after,
                ),
                close_after,
            },
        };
    }

    if req.path == "/api/v2/auth/logout" && req.method == "POST" {
        if let Some(cookies) = req.cookie_header.as_deref() {
            if let Some(tok) = extract_cookie(cookies, SESSION_COOKIE_NAME) {
                ctx.auth.revoke_session_token(tok);
            }
        }
        let clear = AuthLayer::format_clear_cookie();
        let extra = [("Set-Cookie", clear.as_str())];
        return RouteAction::Response {
            bytes: format_http_response(
                200,
                "application/json",
                br#"{"ok":true,"authenticated":false}"#,
                &extra,
                close_after,
            ),
            close_after,
        };
    }

    if req.path == "/api/v2/auth/status" && req.method == "GET" {
        let dec = ctx.auth.authorize(
            ctx.is_loopback,
            req.bearer_token.as_deref(),
            req.cookie_header.as_deref(),
        );
        let authed = matches!(dec, AuthDecision::Allowed(_));
        let payload = format!(
            r#"{{"require_auth":{},"authenticated":{},"loopback":{}}}"#,
            ctx.auth.config().require_auth,
            authed,
            ctx.is_loopback
        );
        return RouteAction::Response {
            bytes: format_http_response(200, "application/json", payload.as_bytes(), &[], close_after),
            close_after,
        };
    }

    // 2. Non-API paths serve embedded Cockpit PWA static assets (with gzip + ETag + 304)
    if !req.path.starts_with("/api/") {
        if req.method != "GET" && req.method != "HEAD" {
            return RouteAction::Response {
                bytes: format_http_response(
                    405,
                    "application/json",
                    br#"{"error":"Method Not Allowed"}"#,
                    &[],
                    close_after,
                ),
                close_after,
            };
        }
        return match ctx.assets.get_asset(&req.path) {
            Some(asset) => RouteAction::Response {
                bytes: format_asset_response(
                    asset,
                    req.if_none_match.as_deref(),
                    req.method == "HEAD",
                    close_after,
                ),
                close_after,
            },
            None => RouteAction::Response {
                bytes: format_http_response(
                    404,
                    "application/json",
                    br#"{"error":"Asset Not Found"}"#,
                    &[],
                    close_after,
                ),
                close_after,
            },
        };
    }

    // 3. /api/v2/mcp delegates directly to McpHandler (which has its own Bearer/policy check,
    //    AND respects agentd's auth layer if require_auth is enabled and non-Bearer cookie fails)
    if req.path == "/api/v2/mcp" {
        let body_str = std::str::from_utf8(&req.body).unwrap_or("");
        let mcp_req = McpHttpRequest {
            method: &req.method,
            body: body_str,
            bearer_token: req.bearer_token.as_deref(),
            session_id: req.mcp_session_id.as_deref(),
            is_loopback: ctx.is_loopback,
        };
        let resp = ctx.mcp.handle_mcp(&mcp_req);
        let mut extra: Vec<(&str, &str)> = Vec::new();
        let sid_owned = resp.session_id.clone();
        if let Some(ref sid) = sid_owned {
            extra.push(("Mcp-Session-Id", sid.as_str()));
        }
        return RouteAction::Response {
            bytes: format_http_response(
                resp.status,
                resp.content_type,
                resp.body.as_bytes(),
                &extra,
                close_after,
            ),
            close_after,
        };
    }

    // 4. All other `/api/v2/*` endpoints pass through AuthLayer
    if let AuthDecision::Denied(reason) = ctx.auth.authorize(
        ctx.is_loopback,
        req.bearer_token.as_deref(),
        req.cookie_header.as_deref(),
    ) {
        let body = format!(r#"{{"ok":false,"error":"{reason}"}}"#);
        let extra = [("WWW-Authenticate", r#"Bearer realm="ZWRT-OS 2.0""#)];
        return RouteAction::Response {
            bytes: format_http_response(401, "application/json", body.as_bytes(), &extra, close_after),
            close_after,
        };
    }

    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v2/xray") => {
            let tx_json = ctx.hooks.tx_status_json();
            let (json, _seq) = ctx.sampler.get_or_sample(250, ctx.sse_clients, &tx_json);
            RouteAction::Response {
                bytes: format_http_response(200, "application/json", json.as_bytes(), &[], close_after),
                close_after,
            }
        }
        ("GET", "/api/v2/stream") => {
            let tx_json = ctx.hooks.tx_status_json();
            let seq = ctx.sampler.sample_now(ctx.sse_clients + 1, &tx_json);
            let frame = format_sse_frame("xray", seq, ctx.sampler.cached_xray());
            let mut initial = Vec::with_capacity(256 + frame.len());
            initial.extend_from_slice(
                b"HTTP/1.1 200 OK\r\n\
                  Content-Type: text/event-stream; charset=utf-8\r\n\
                  Cache-Control: no-cache, no-transform\r\n\
                  Connection: keep-alive\r\n\
                  X-Accel-Buffering: no\r\n\r\n",
            );
            initial.extend_from_slice(frame.as_bytes());
            RouteAction::UpgradeSse {
                initial_bytes: initial,
            }
        }
        ("GET", "/api/v2/memory") => {
            let json = ctx.sampler.sample_memory_json();
            RouteAction::Response {
                bytes: format_http_response(200, "application/json", json.as_bytes(), &[], close_after),
                close_after,
            }
        }
        ("GET", "/api/v2/config") => json_result_response(ctx.hooks.get_config(), close_after),
        ("POST", "/api/v2/config/diff") => {
            json_result_response(ctx.hooks.diff_config(body_str), close_after)
        }
        ("POST", "/api/v2/config/commit") => {
            json_result_response(ctx.hooks.commit_config(body_str), close_after)
        }
        ("POST", "/api/v2/config/confirm") => {
            json_result_response(ctx.hooks.confirm_config(body_str), close_after)
        }
        ("POST", "/api/v2/config/rollback") => {
            json_result_response(ctx.hooks.rollback_config(body_str), close_after)
        }
        ("POST", "/api/v2/intent") => {
            json_result_response(ctx.hooks.apply_intent(body_str), close_after)
        }
        ("GET", "/api/v2/flight") => {
            let json = ctx.hooks.get_flight();
            RouteAction::Response {
                bytes: format_http_response(200, "application/json", json.as_bytes(), &[], close_after),
                close_after,
            }
        }
        ("GET", "/api/v2/diag/export") => {
            let json = ctx.hooks.export_diag();
            let extra = [(
                "Content-Disposition",
                "attachment; filename=\"zwrt-diag-redacted.json\"",
            )];
            RouteAction::Response {
                bytes: format_http_response(200, "application/json", json.as_bytes(), &extra, close_after),
                close_after,
            }
        }
        ("GET", "/api/v2/mesh") => {
            let json = ctx.hooks.get_mesh();
            RouteAction::Response {
                bytes: format_http_response(200, "application/json", json.as_bytes(), &[], close_after),
                close_after,
            }
        }
        ("GET", "/api/v2/fttr") => {
            let json = ctx.hooks.get_fttr();
            RouteAction::Response {
                bytes: format_http_response(200, "application/json", json.as_bytes(), &[], close_after),
                close_after,
            }
        }
        ("GET", "/api/v2/sandbox") => {
            let json = ctx.hooks.get_sandbox();
            RouteAction::Response {
                bytes: format_http_response(200, "application/json", json.as_bytes(), &[], close_after),
                close_after,
            }
        }
        ("POST", "/api/v2/sysupgrade/inspect") => json_result_response(
            ctx.hooks.inspect_sysupgrade(&req.body, &req.content_type),
            close_after,
        ),
        _ => RouteAction::Response {
            bytes: format_http_response(
                404,
                "application/json",
                br#"{"ok":false,"error":"Unknown API endpoint"}"#,
                &[],
                close_after,
            ),
            close_after,
        },
    }
}

fn json_result_response(res: Result<String, String>, close_after: bool) -> RouteAction {
    match res {
        Ok(json) => RouteAction::Response {
            bytes: format_http_response(200, "application/json", json.as_bytes(), &[], close_after),
            close_after,
        },
        Err(msg) => {
            let mut w = JsonWriter::with_capacity(msg.len() + 48);
            w.begin_obj();
            w.kv_bool("ok", false);
            w.kv_str("error", &msg);
            w.end_obj();
            RouteAction::Response {
                bytes: format_http_response(
                    400,
                    "application/json",
                    w.as_str().as_bytes(),
                    &[],
                    close_after,
                ),
                close_after,
            }
        }
    }
}

pub fn format_sse_frame(event: &str, seq: u64, json_data: &str) -> String {
    let mut out = String::with_capacity(json_data.len() + 48);
    out.push_str("event: ");
    out.push_str(event);
    out.push('\n');
    out.push_str("id: ");
    out.push_str(&seq.to_string());
    out.push('\n');
    out.push_str("data: ");
    out.push_str(json_data);
    out.push_str("\n\n");
    out
}

pub fn format_asset_response(
    asset: StaticAsset,
    if_none_match: Option<&str>,
    head_only: bool,
    close_after: bool,
) -> Vec<u8> {
    let quoted_etag = format!("\"{}\"", asset.etag);
    if let Some(inm) = if_none_match {
        let stripped = inm.trim().trim_start_matches("W/");
        if stripped == quoted_etag || stripped.trim_matches('"') == asset.etag {
            let extra = [
                ("ETag", quoted_etag.as_str()),
                ("Cache-Control", "public, max-age=300"),
            ];
            return format_http_response(304, asset.mime, b"", &extra, close_after);
        }
    }

    let mut extra: Vec<(&str, &str)> = vec![
        ("ETag", quoted_etag.as_str()),
        ("Cache-Control", "public, max-age=300"),
    ];
    if asset.gzipped {
        extra.push(("Content-Encoding", "gzip"));
        extra.push(("Vary", "Accept-Encoding"));
    }

    if head_only {
        let mut head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\nX-Content-Type-Options: nosniff\r\n",
            asset.mime,
            asset.bytes.len(),
            if close_after { "close" } else { "keep-alive" }
        );
        for (k, v) in extra {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        head.into_bytes()
    } else {
        format_http_response(200, asset.mime, asset.bytes, &extra, close_after)
    }
}

pub fn format_http_response(
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
    close_after: bool,
) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let conn = if close_after { "close" } else { "keep-alive" };
    let mut head = String::with_capacity(256);
    head.push_str(&format!("HTTP/1.1 {status} {reason}\r\n"));
    if status != 204 && status != 304 {
        head.push_str(&format!("Content-Type: {content_type}\r\n"));
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str(&format!("Connection: {conn}\r\n"));
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    head.push_str("X-Frame-Options: SAMEORIGIN\r\n");
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    if status != 204 && status != 304 {
        out.extend_from_slice(body);
    }
    out
}
