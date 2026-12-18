// SPDX-License-Identifier: GPL-2.0-only
//! ZWRT-OS 2.0 Cockpit — Pure-Rust embedded pre-compressed static PWA assets.
//!
//! Zero external crates, zero runtime disk I/O, zero build-time Node/Python
//! dependencies. All assets are pre-compressed into deterministic `assets/*.gz`
//! payloads totaling well under the 150 KiB budget.

mod assets_manifest;
#[cfg(test)]
mod gunzip_test;

use assets_manifest::{ALL_ASSETS, APP_CSS, APP_JS, ICON_SVG, INDEX_HTML, MANIFEST_JSON, SW_JS};

/// Hard ceiling for total embedded gzipped web asset payload (150 KiB).
pub const MAX_GZIP_BUDGET_BYTES: usize = 150 * 1024;

/// A pre-compressed embedded static HTTP asset served by `zte-agentd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticAsset {
    pub mime: &'static str,
    pub bytes: &'static [u8],
    pub gzipped: bool,
    pub etag: &'static str,
}

/// Metadata entry for an embedded Cockpit asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssetEntry {
    pub route: &'static str,
    pub source_file: &'static str,
    pub raw_bytes: usize,
    pub asset: StaticAsset,
}

/// Summary produced by [`verify_embedded_assets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub asset_count: usize,
    pub total_gzip_bytes: usize,
    pub total_raw_bytes: usize,
    pub budget_bytes: usize,
}

/// Returns the complete static manifest of embedded Cockpit assets.
pub fn all_assets() -> &'static [AssetEntry] {
    ALL_ASSETS
}

/// Resolves an HTTP request path to an embedded pre-compressed Cockpit asset.
///
/// Handles exact asset paths (`/`, `/index.html`, `/app.css`, `/app.js`,
/// `/manifest.json`, `/sw.js`, `/icon.svg`), strips query strings / fragments,
/// rejects path traversal and backend API routes (`/api/...`, `/mcp`), and
/// falls back to `index.html` for extensionless SPA routes (e.g. `/xray`,
/// `/net`, `/wifi`, `/pon`, `/sys`).
pub fn get_asset(path: &str) -> Option<StaticAsset> {
    let clean = path
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("");

    if clean.contains("..") || clean.contains('\\') || clean.contains('\0') {
        return None;
    }

    let normalized = if clean.is_empty() {
        "/"
    } else if clean.starts_with('/') {
        clean
    } else {
        return None;
    };

    match normalized {
        "/" | "/index.html" => Some(INDEX_HTML),
        "/app.css" => Some(APP_CSS),
        "/app.js" => Some(APP_JS),
        "/manifest.json" => Some(MANIFEST_JSON),
        "/sw.js" => Some(SW_JS),
        "/icon.svg" => Some(ICON_SVG),
        _ => {
            if is_backend_route(normalized) {
                return None;
            }
            let last_seg = normalized.rsplit('/').next().unwrap_or("");
            if last_seg.contains('.') {
                return None;
            }
            Some(INDEX_HTML)
        }
    }
}

fn is_backend_route(path: &str) -> bool {
    path == "/api"
        || path.starts_with("/api/")
        || path == "/mcp"
        || path.starts_with("/mcp/")
        || path == "/rpc"
        || path.starts_with("/rpc/")
}

/// Returns the total byte length of all unique embedded gzipped web assets.
pub fn total_gzip_bytes() -> usize {
    ALL_ASSETS.iter().map(|entry| entry.asset.bytes.len()).sum()
}

/// Returns the total uncompressed byte length of all embedded Cockpit assets.
pub fn total_raw_bytes() -> usize {
    ALL_ASSETS.iter().map(|entry| entry.raw_bytes).sum()
}

/// Validates embedded asset headers, ISIZE trailers, ETags, routes, and size budget.
pub fn verify_embedded_assets() -> Result<VerifyReport, String> {
    if ALL_ASSETS.is_empty() {
        return Err("no embedded cockpit assets".into());
    }

    for entry in ALL_ASSETS {
        let b = entry.asset.bytes;
        if !entry.asset.gzipped {
            return Err(format!("asset {} is not marked gzipped", entry.route));
        }
        if b.len() < 18 {
            return Err(format!("asset {} too short for valid gzip ({} B)", entry.route, b.len()));
        }
        if b[0] != 0x1f || b[1] != 0x8b || b[2] != 0x08 {
            return Err(format!("asset {} has invalid gzip/deflate header", entry.route));
        }
        let isize_trailer = u32::from_le_bytes([
            b[b.len() - 4],
            b[b.len() - 3],
            b[b.len() - 2],
            b[b.len() - 1],
        ]);
        if isize_trailer != entry.raw_bytes as u32 {
            return Err(format!(
                "asset {} gzip ISIZE {} != recorded raw_bytes {}",
                entry.route, isize_trailer, entry.raw_bytes
            ));
        }
        if entry.asset.mime.is_empty() || !entry.asset.etag.starts_with('"') || !entry.asset.etag.ends_with('"') {
            return Err(format!("asset {} has malformed mime/etag", entry.route));
        }
        let resolved = get_asset(entry.route)
            .ok_or_else(|| format!("route {} failed to resolve", entry.route))?;
        if resolved != entry.asset {
            return Err(format!("route {} resolved to unexpected asset", entry.route));
        }
    }

    // Verify root & SPA fallback resolution plus API isolation
    if get_asset("/") != Some(INDEX_HTML) {
        return Err("root route '/' did not resolve to index.html".into());
    }
    if get_asset("/wifi") != Some(INDEX_HTML) {
        return Err("SPA fallback route '/wifi' did not resolve to index.html".into());
    }
    if get_asset("/api/v2/xray").is_some() {
        return Err("API route '/api/v2/xray' must not resolve to static asset".into());
    }
    if get_asset("/../etc/passwd").is_some() {
        return Err("path traversal must be rejected".into());
    }

    let gz = total_gzip_bytes();
    if gz >= MAX_GZIP_BUDGET_BYTES {
        return Err(format!(
            "total gzip payload {} B exceeds {} B budget",
            gz, MAX_GZIP_BUDGET_BYTES
        ));
    }

    Ok(VerifyReport {
        asset_count: ALL_ASSETS.len(),
        total_gzip_bytes: gz,
        total_raw_bytes: total_raw_bytes(),
        budget_bytes: MAX_GZIP_BUDGET_BYTES,
    })
}

fn format_info_text() -> String {
    let mut out = String::new();
    let gz = total_gzip_bytes();
    let raw = total_raw_bytes();
    out.push_str("ZWRT-OS 2.0 Cockpit Embedded Assets\n");
    out.push_str(&format!(
        "{:<16} {:>9} {:>9} {:>7}  {:<34} {}\n",
        "ROUTE", "GZIP(B)", "RAW(B)", "RATIO", "MIME", "ETAG"
    ));
    for e in ALL_ASSETS {
        let ratio = (e.asset.bytes.len() as f64) * 100.0 / (e.raw_bytes.max(1) as f64);
        out.push_str(&format!(
            "{:<16} {:>9} {:>9} {:>6.1}%  {:<34} {}\n",
            e.route,
            e.asset.bytes.len(),
            e.raw_bytes,
            ratio,
            e.asset.mime,
            e.asset.etag
        ));
    }
    out.push_str(&format!(
        "TOTAL: {} assets, {} B ({:.2} KiB) gzipped / {} B ({:.2} KiB) raw, budget {} KiB\n",
        ALL_ASSETS.len(),
        gz,
        gz as f64 / 1024.0,
        raw,
        raw as f64 / 1024.0,
        MAX_GZIP_BUDGET_BYTES / 1024
    ));
    out
}

fn format_info_json() -> String {
    let mut out = String::new();
    out.push_str("{\"name\":\"ZWRT-OS 2.0 Cockpit\",");
    out.push_str(&format!(
        "\"asset_count\":{},\"total_gzip_bytes\":{},\"total_raw_bytes\":{},\"budget_bytes\":{},\"assets\":[",
        ALL_ASSETS.len(),
        total_gzip_bytes(),
        total_raw_bytes(),
        MAX_GZIP_BUDGET_BYTES
    ));
    for (idx, e) in ALL_ASSETS.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let escaped_etag = e.asset.etag.replace('"', "\\\"");
        out.push_str(&format!(
            "{{\"route\":\"{}\",\"mime\":\"{}\",\"gzip_bytes\":{},\"raw_bytes\":{},\"gzipped\":{},\"etag\":\"{}\"}}",
            e.route,
            e.asset.mime,
            e.asset.bytes.len(),
            e.raw_bytes,
            e.asset.gzipped,
            escaped_etag
        ));
    }
    out.push_str("]}\n");
    out
}

fn format_usage() -> &'static str {
    "Usage: zwrt-cockpit <info|verify> [--json]\n\
     \n\
     Commands:\n\
       info    Display embedded Cockpit PWA asset sizes, MIMEs, and ETags\n\
       verify  Validate gzip headers, ISIZE trailers, routes, and 150 KiB budget\n"
}

/// CLI entrypoint for the `zwrt-cockpit` applet (`info`, `verify`).
pub fn run_cli(args: &[String]) -> i32 {
    let slice = match args.first().map(|s| s.as_str()) {
        Some(first)
            if first == "zwrt-cockpit"
                || first.ends_with("/zwrt-cockpit")
                || first.ends_with("\\zwrt-cockpit") =>
        {
            &args[1..]
        }
        _ => args,
    };

    let mut cmd: Option<&str> = None;
    let mut json = false;

    for arg in slice {
        match arg.as_str() {
            "--json" | "-j" => json = true,
            "-h" | "--help" | "help" => {
                print!("{}", format_usage());
                return 0;
            }
            "info" | "verify" => {
                if cmd.is_some() {
                    eprintln!("zwrt-cockpit: unexpected extra command '{arg}'");
                    return 2;
                }
                cmd = Some(arg.as_str());
            }
            other => {
                eprintln!("zwrt-cockpit: unknown argument '{other}'\n{}", format_usage());
                return 2;
            }
        }
    }

    match cmd.unwrap_or("info") {
        "info" => {
            if json {
                print!("{}", format_info_json());
            } else {
                print!("{}", format_info_text());
            }
            0
        }
        "verify" => match verify_embedded_assets() {
            Ok(report) => {
                if json {
                    println!(
                        "{{\"ok\":true,\"asset_count\":{},\"total_gzip_bytes\":{},\"total_raw_bytes\":{},\"budget_bytes\":{}}}",
                        report.asset_count,
                        report.total_gzip_bytes,
                        report.total_raw_bytes,
                        report.budget_bytes
                    );
                } else {
                    println!(
                        "OK: {} embedded assets verified ({} B / {:.2} KiB gzipped < {} KiB budget)",
                        report.asset_count,
                        report.total_gzip_bytes,
                        report.total_gzip_bytes as f64 / 1024.0,
                        report.budget_bytes / 1024
                    );
                }
                0
            }
            Err(err) => {
                if json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", err.replace('"', "\\\""));
                } else {
                    eprintln!("FAIL: {err}");
                }
                1
            }
        },
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gunzip_test::{gunzip, validate_json};
    use std::path::PathBuf;

    fn web_source_path(filename: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("web")
            .join(filename)
    }

    #[test]
    fn all_primary_routes_and_spa_fallback_resolve() {
        let exact = [
            ("/", "text/html; charset=utf-8"),
            ("/index.html", "text/html; charset=utf-8"),
            ("/app.css", "text/css; charset=utf-8"),
            ("/app.js", "application/javascript; charset=utf-8"),
            ("/manifest.json", "application/manifest+json; charset=utf-8"),
            ("/sw.js", "application/javascript; charset=utf-8"),
            ("/icon.svg", "image/svg+xml"),
        ];
        for (route, expected_mime) in exact {
            let asset = get_asset(route).unwrap_or_else(|| panic!("route {route} returned None"));
            assert_eq!(asset.mime, expected_mime, "mime mismatch on {route}");
            assert!(asset.gzipped, "asset {route} must be gzipped");
            assert!(asset.etag.starts_with('"') && asset.etag.ends_with('"'));
            assert!(asset.bytes.len() >= 18);
        }

        // Query string & fragment stripping
        assert_eq!(get_asset("/app.js?v=2.0.0"), Some(APP_JS));
        assert_eq!(get_asset("/app.css#top"), Some(APP_CSS));

        // SPA fallback routes resolve to index.html
        for spa in ["/xray", "/net", "/wifi", "/pon", "/sys", "/mesh/nodes"] {
            assert_eq!(get_asset(spa), Some(INDEX_HTML), "SPA fallback failed for {spa}");
        }

        // Backend APIs, unknown file extensions, and path traversal return None
        for blocked in [
            "/api",
            "/api/v2/xray",
            "/api/v2/stream",
            "/api/v2/mcp",
            "/mcp",
            "/rpc/call",
            "/nonexistent.png",
            "/favicon.ico",
            "/../etc/passwd",
            "/web/..\\secret",
            "relative/no-leading-slash",
        ] {
            assert_eq!(get_asset(blocked), None, "route {blocked} should return None");
        }
    }

    #[test]
    fn gzip_magic_and_budget_under_150_kib() {
        let total = total_gzip_bytes();
        assert!(total > 0, "total gzip bytes must be > 0");
        assert!(
            total < MAX_GZIP_BUDGET_BYTES,
            "total gzip payload {total} B exceeds 150 KiB ({MAX_GZIP_BUDGET_BYTES} B)"
        );
        for entry in all_assets() {
            assert_eq!(
                &entry.asset.bytes[..2],
                &[0x1f, 0x8b],
                "invalid gzip magic on {}",
                entry.route
            );
            assert_eq!(entry.asset.bytes[2], 0x08, "expected deflate CM on {}", entry.route);
        }
    }

    #[test]
    fn pure_rust_gunzip_matches_source_utf8_and_syntax() {
        for entry in all_assets() {
            let decompressed = gunzip(entry.asset.bytes)
                .unwrap_or_else(|e| panic!("gunzip failed for {}: {e}", entry.route));
            assert_eq!(
                decompressed.len(),
                entry.raw_bytes,
                "decompressed byte length mismatch for {}",
                entry.route
            );

            // Must be valid UTF-8
            let text = std::str::from_utf8(&decompressed)
                .unwrap_or_else(|e| panic!("invalid UTF-8 after gunzip for {}: {e}", entry.route));
            assert!(!text.trim().is_empty(), "empty asset after gunzip: {}", entry.route);

            // Exact byte-for-byte parity with source file in web/
            let src_path = web_source_path(entry.source_file);
            let disk_bytes = std::fs::read(&src_path)
                .unwrap_or_else(|e| panic!("failed reading {}: {e}", src_path.display()));
            assert_eq!(
                decompressed, disk_bytes,
                "embedded {}.gz drifted from web/{}; re-run tools/pack_assets.py",
                entry.source_file, entry.source_file
            );
        }
    }

    #[test]
    fn manifest_json_is_strict_valid_json_with_pwa_fields() {
        let raw = gunzip(MANIFEST_JSON.bytes).expect("gunzip manifest.json");
        let text = std::str::from_utf8(&raw).expect("manifest utf8");
        validate_json(text).expect("manifest.json must be valid RFC 8259 JSON");
        assert!(text.contains("\"name\": \"ZWRT-OS 2.0 Cockpit\""));
        assert!(text.contains("\"display\": \"standalone\""));
        assert!(text.contains("\"/icon.svg\""));
    }

    #[test]
    fn html_css_js_svg_contain_all_cockpit_subsystems() {
        let html_raw = gunzip(INDEX_HTML.bytes).expect("gunzip index.html");
        let html = std::str::from_utf8(&html_raw).expect("html utf8");
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("</html>"));
        for required in [
            "G100S-17N3",
            "G100P-17N3",
            "F7715TV3",
            "hud-boot-ms",
            "tx-banner",
            "确认保留",
            "立即回滚",
            "OLT 光纤",
            "GEM / T-CONT",
            "PPU / ZCAM 硬件表",
            "WOE 无线直发",
            "2.5G SFI 有线",
            "TUN-XDP 零拷贝",
            "CPU 慢路径",
            "TUN-XDP × IPsec / kTLS",
            "合规 ≤40 MHz",
            "zte-mesh",
            "ZX279201 + UX3326S",
            "ZOAF × 8-Queue HQoS × Autorate v2",
            "cgroup v2",
            "Native AI MCP Server",
            "zwrt-sysupgrade",
        ] {
            assert!(html.contains(required), "index.html missing required cockpit element: {required}");
        }

        let js_raw = gunzip(APP_JS.bytes).expect("gunzip app.js");
        let js = std::str::from_utf8(&js_raw).expect("js utf8");
        for endpoint in [
            "/api/v2/xray",
            "/api/v2/stream",
            "/api/v2/config/diff",
            "/api/v2/config/commit",
            "/api/v2/config/confirm",
            "/api/v2/config/rollback",
            "/api/v2/intent",
            "/api/v2/flight",
            "/api/v2/diag/export",
            "/api/v2/mesh",
            "/api/v2/fttr",
            "/api/v2/sandbox",
            "/api/v2/sysupgrade/inspect",
            "/api/v2/mcp",
            "get_pipeline_xray",
            "confirm_transaction",
        ] {
            assert!(js.contains(endpoint), "app.js missing endpoint/tool: {endpoint}");
        }
        // Balanced braces sanity check
        assert_eq!(js.matches('{').count(), js.matches('}').count(), "unbalanced braces in app.js");

        let css_raw = gunzip(APP_CSS.bytes).expect("gunzip app.css");
        let css = std::str::from_utf8(&css_raw).expect("css utf8");
        // Default Bright Luminous Tech Glacier theme + opt-in pearl/mecha/night presets
        assert!(css.contains("#eef4fc"));
        assert!(css.contains("#0c172a"));
        assert!(css.contains("body[data-theme=\"glacier\"]"));
        assert!(css.contains("body[data-theme=\"pearl\"]"));
        assert!(css.contains("body[data-theme=\"mecha\"]"));
        assert!(css.contains("body[data-theme=\"night\"]"));
        assert!(css.contains("#070b14"));
        assert!(css.contains("#0d1424"));
        assert!(css.contains("tabular-nums"));
        assert_eq!(css.matches('{').count(), css.matches('}').count(), "unbalanced braces in app.css");

        let svg_raw = gunzip(ICON_SVG.bytes).expect("gunzip icon.svg");
        let svg = std::str::from_utf8(&svg_raw).expect("svg utf8");
        assert!(svg.trim_start().starts_with("<svg"));
        assert!(svg.trim_end().ends_with("</svg>"));

        let sw_raw = gunzip(SW_JS.bytes).expect("gunzip sw.js");
        let sw = std::str::from_utf8(&sw_raw).expect("sw utf8");
        assert!(sw.contains("self.addEventListener('fetch'"));
        assert!(sw.contains("/api/"));
    }

    #[test]
    fn cli_info_verify_and_json_output() {
        assert!(verify_embedded_assets().is_ok());

        let json_out = format_info_json();
        validate_json(&json_out).expect("CLI info --json must emit strict valid JSON");

        assert_eq!(run_cli(&["zwrt-cockpit".into(), "info".into()]), 0);
        assert_eq!(run_cli(&["info".into(), "--json".into()]), 0);
        assert_eq!(run_cli(&["zwrt-cockpit".into(), "verify".into()]), 0);
        assert_eq!(run_cli(&["verify".into(), "--json".into()]), 0);
        assert_eq!(run_cli(&["--help".into()]), 0);
        assert_eq!(run_cli(&["unknown-cmd".into()]), 2);
    }

    #[test]
    fn etags_are_unique_and_total_gzip_matches_sum() {
        let mut seen = std::collections::HashSet::new();
        let mut sum = 0usize;
        for e in all_assets() {
            assert!(
                seen.insert(e.asset.etag),
                "duplicate ETag detected on {}",
                e.route
            );
            sum += e.asset.bytes.len();
        }
        assert_eq!(sum, total_gzip_bytes());
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn gunzip_rejects_corrupted_crc_and_bad_magic() {
        assert!(gunzip(&[0x00, 0x01, 0x02]).is_err());
        let mut tampered = MANIFEST_JSON.bytes.to_vec();
        let len = tampered.len();
        tampered[len - 6] ^= 0xff; // flip CRC32 byte
        assert!(gunzip(&tampered).is_err());
    }

    #[test]
    fn wifi_24g_bandwidth_guardrail_forbids_80_and_160_mhz() {
        let html_raw = gunzip(INDEX_HTML.bytes).expect("gunzip index.html");
        let html = std::str::from_utf8(&html_raw).expect("html utf8");
        let start = html.find("id=\"w24-bw\"").expect("w24-bw select exists");
        let end = html[start..].find("</select>").expect("w24-bw closes");
        let select_block = &html[start..start + end];
        assert!(select_block.contains("value=\"20\""));
        assert!(select_block.contains("value=\"40\""));
        assert!(!select_block.contains("value=\"80\""));
        assert!(!select_block.contains("value=\"160\""));
    }

    #[test]
    fn backend_rest_sse_mcp_contract_alignment() {
        let js_raw = gunzip(APP_JS.bytes).expect("gunzip app.js");
        let js = std::str::from_utf8(&js_raw).expect("js utf8");
        for required in [
            "normalizeBoard",
            "g100s-17n3",
            "g100p-17n3",
            "f7715tv3",
            "uptime_s",
            "boot_timing.total_boot_ms",
            "softirq_pct",
            "memory.used_kb",
            "memory.total_kb",
            "memory.zram_mem_used_kb",
            "memory.zram_swap_used_kb",
            "npu.offload_rate_pct",
            "npu.hw_flows",
            "npu.zcam_used",
            "npu.zcam_error",
            "npu.tcp_ofo_delta",
            "pon.optical.rx_dbm",
            "pon.optical.tx_dbm",
            "pon.optical.temp_c",
            "pon.optical.bias_ma",
            "pon.optical.vcc_v",
            "ts_sec",
            "e.summary",
            "laser_safety.laser_currently_enabled",
            "{ intent: 'esports' }",
            "dscp: 46",
            "primary_wan: 'wan0'",
            "result.content.0.text",
        ] {
            assert!(
                js.contains(required),
                "app.js missing backend contract token: {required}"
            );
        }
        assert!(
            !js.contains("preset: 'esports_direct'"),
            "stale MCP apply_intent_policy preset arg must not exist"
        );
        assert!(
            !js.contains("dscp: 'EF'"),
            "stale string DSCP arg must not exist"
        );
    }

    #[test]
    fn bright_glacier_default_cmdk_zero_demo_live_and_pppoe_form() {
        let html_raw = gunzip(INDEX_HTML.bytes).expect("gunzip index.html");
        let html = std::str::from_utf8(&html_raw).expect("html utf8");

        // 1. Glacier Bright Luminous Tech default + 4-preset switcher + Cmd+K modal
        assert!(html.contains("<body data-theme=\"glacier\">"));
        for required in [
            "id=\"theme-switcher\"",
            "data-set-theme=\"glacier\"",
            "data-set-theme=\"pearl\"",
            "data-set-theme=\"mecha\"",
            "data-set-theme=\"night\"",
            "冰川蓝",
            "珠光白",
            "机甲紫",
            "暗夜",
            "id=\"btn-cmdk\"",
            "id=\"modal-cmdk\"",
            "id=\"cmdk-input\"",
            "id=\"cmdk-list\"",
        ] {
            assert!(html.contains(required), "index.html missing theme/Cmd+K element: {required}");
        }

        // 2. No hardcoded fake demo numbers baked into static HTML
        for forbidden in ["1.84 Gbps", "-18.4 dBm", "162.4 kpps", "18 Active", "116 / 384M"] {
            assert!(
                !html.contains(forbidden),
                "index.html must not hardcode fake demo value: {forbidden}"
            );
        }

        // 3. Full PPPoE / Multi-WAN form for wan0 & wan1
        for required in [
            "id=\"wan0-device\"",
            "id=\"wan0-proto\"",
            "id=\"wan0-vlan\"",
            "id=\"wan0-user\"",
            "id=\"wan0-pass\"",
            "id=\"wan0-pass-eye\"",
            "id=\"wan0-ip\"",
            "id=\"wan0-mask\"",
            "id=\"wan0-gw\"",
            "id=\"wan1-device\"",
            "id=\"wan1-proto\"",
            "id=\"wan1-vlan\"",
            "id=\"wan1-user\"",
            "id=\"wan1-pass\"",
            "id=\"wan1-pass-eye\"",
            "id=\"wan1-ip\"",
            "id=\"wan1-mask\"",
            "id=\"wan1-gw\"",
            "id=\"btn-wan-dial-save\"",
            "保存并立即拨号",
        ] {
            assert!(html.contains(required), "index.html missing PPPoE/WAN form control: {required}");
        }

        // 4. Zero-demo LIVE mode purge, Cmd+K keyboard nav, theme persistence, and PPPoE TOML commit
        let js_raw = gunzip(APP_JS.bytes).expect("gunzip app.js");
        let js = std::str::from_utf8(&js_raw).expect("js utf8");
        for required in [
            "localStorage.getItem('zwrt_theme')",
            "state.live = true",
            "enterLiveMode()",
            "probe.status === 0",
            "未连接 / -- dBm",
            "PD0 懒池待机 · 已省 5 MiB",
            "bpool_state",
            "ArrowDown",
            "ArrowUp",
            "buildUpdatedConfigToml",
            "/api/v2/config",
            "saveAndDialWan",
        ] {
            assert!(js.contains(required), "app.js missing required live/UI logic: {required}");
        }
    }
}
