// SPDX-License-Identifier: GPL-2.0-only
//! Strict zero-dependency RFC 8259 JSON parser, `zwrt-ota-manifest/v1` schema parser,
//! and RPC stdin JSON helper.

use std::collections::BTreeMap;

use crate::board::normalize_board;
use crate::config::validate_url;
use crate::semver::SemVer;
use crate::sha256::is_valid_sha256_hex;

pub const MANIFEST_SCHEMA_V1: &str = "zwrt-ota-manifest/v1";
const MAX_JSON_DEPTH: usize = 64;

/// Strict RFC 8259 JSON value tree.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Integer(u64),
    Number(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Lenient boolean extractor supporting JSON booleans as well as ubus 0/1 or "true"/"false".
    pub fn as_bool_lenient(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            JsonValue::Integer(0) => Some(false),
            JsonValue::Integer(1) => Some(true),
            JsonValue::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Some(true),
                "0" | "false" | "no" | "off" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Integer(n) => Some(*n as f64),
            JsonValue::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Integer(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_u64_lenient(&self) -> Option<u64> {
        match self {
            JsonValue::Integer(_) => self.as_u64(),
            JsonValue::Str(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }

    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key)?.as_u64()
    }

    pub fn get_obj(&self, key: &str) -> Option<&BTreeMap<String, JsonValue>> {
        self.get(key)?.as_object()
    }
}

/// Parse a strict RFC 8259 JSON document.
pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing content at byte offset {}",
            parser.pos
        ));
    }
    Ok(val)
}

/// Parse optional RPC stdin JSON payload into an object map (empty stdin yields empty map).
pub fn parse_rpc_input(raw: &str) -> Result<BTreeMap<String, JsonValue>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }
    match parse_json(trimmed)? {
        JsonValue::Object(map) => Ok(map),
        JsonValue::Null => Ok(BTreeMap::new()),
        _ => Err("RPC input payload must be a JSON object".to_string()),
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON input".to_string())?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes.len().saturating_sub(self.pos) < lit.len()
            || &self.bytes[self.pos..self.pos + lit.len()] != lit
        {
            return Err(format!("invalid JSON literal at offset {}", self.pos));
        }
        self.pos += lit.len();
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape sequence in JSON string".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate must be followed by \uXXXX low surrogate.
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err("unpaired UTF-16 high surrogate in JSON string".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid UTF-16 low surrogate in JSON string".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unexpected UTF-16 low surrogate in JSON string".to_string());
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(format!(
                            "invalid JSON escape '\\{}' at offset {}",
                            other as char, self.pos
                        ));
                    }
                }
                continue;
            }
            if b < 0x20 {
                return Err(format!(
                    "unescaped control character 0x{b:02x} in JSON string at offset {}",
                    self.pos
                ));
            }
            // Advance one full UTF-8 character safely.
            let rest = std::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|_| format!("invalid UTF-8 in JSON string at offset {}", self.pos))?;
            let ch = rest
                .chars()
                .next()
                .ok_or_else(|| "unterminated JSON string".to_string())?;
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.bytes.len().saturating_sub(self.pos) < 4 {
            return Err("truncated \\uXXXX escape in JSON string".to_string());
        }
        let slice = &self.bytes[self.pos..self.pos + 4];
        let hex = std::str::from_utf8(slice)
            .map_err(|_| "invalid UTF-8 in \\uXXXX escape".to_string())?;
        let val = u16::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex digits '{hex}' in \\uXXXX escape"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!(
                        "leading zero in JSON number at offset {}",
                        start
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at offset {start}")),
        }

        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("missing fractional digits at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("missing exponent digits at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in JSON number".to_string())?;
        if s.bytes().all(|b| b.is_ascii_digit()) {
            return s.parse::<u64>().map(JsonValue::Integer)
                .map_err(|_| "整数超出范围".to_string());
        }
        let n = s
            .parse::<f64>()
            .map_err(|_| format!("failed to parse JSON number '{s}'"))?;
        if !n.is_finite() {
            return Err(format!("non-finite JSON number '{s}'"));
        }
        Ok(JsonValue::Number(n))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // consume '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ']' in JSON array at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // consume '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after key '{key}' at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key, val).is_some() {
                return Err("对象键重复".into());
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or '}}' in JSON object at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

/// Per-board firmware artifact entry inside `ota/latest.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardArtifact {
    pub board: String,
    pub filename: String,
    pub size: u64,
    pub sha256: String,
    pub compat_version: String,
    pub url: String,
}

/// Release channel entry (`stable` or `beta`) inside `ota/latest.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelRelease {
    pub release_sequence: u64,
    pub build_id: String,
    pub expires_at: u64,
    pub version: String,
    pub published_at: String,
    pub notes: String,
    pub min_version: String,
    pub boards: BTreeMap<String, BoardArtifact>,
}

/// Parsed `zwrt-ota-manifest/v1` release manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtaManifest {
    pub schema: String,
    pub generated_at: String,
    pub stable: Option<ChannelRelease>,
    pub beta: Option<ChannelRelease>,
}

impl OtaManifest {
    /// Parse and strictly validate an `ota/latest.json` manifest string.
    pub fn parse(raw: &str, allow_http: bool) -> Result<Self, String> {
        let root = parse_json(raw)?;
        let obj = root
            .as_object()
            .ok_or_else(|| "OTA manifest root must be a JSON object".to_string())?;

        let schema = obj
            .get("schema")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "OTA manifest missing 'schema' string".to_string())?;
        if schema != MANIFEST_SCHEMA_V1 {
            return Err(format!(
                "unsupported OTA manifest schema '{schema}' (expected '{MANIFEST_SCHEMA_V1}')"
            ));
        }

        let generated_at = obj
            .get("generated_at")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();

        let channels = obj
            .get("channels")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| "OTA manifest missing 'channels' object".to_string())?;

        let stable = parse_optional_channel(channels.get("stable"), "stable", allow_http)?;
        let beta = parse_optional_channel(channels.get("beta"), "beta", allow_http)?;

        Ok(Self {
            schema: schema.to_string(),
            generated_at,
            stable,
            beta,
        })
    }

    pub fn channel(&self, name: &str) -> Option<&ChannelRelease> {
        match name {
            "stable" => self.stable.as_ref(),
            "beta" => self.beta.as_ref(),
            _ => None,
        }
    }
}

fn validate_artifact_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty() || filename.len() > 255 {
        return Err("artifact filename is empty or too long".to_string());
    }
    if filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || filename.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!("unsafe artifact filename '{filename}'"));
    }
    Ok(())
}

fn parse_optional_channel(
    val: Option<&JsonValue>,
    ch_name: &str,
    allow_http: bool,
) -> Result<Option<ChannelRelease>, String> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let obj = v
        .as_object()
        .ok_or_else(|| format!("channel '{ch_name}' must be an object or null"))?;

    let positive = |key: &str| obj.get(key).and_then(JsonValue::as_u64)
        .filter(|&v| v > 0 && v <= i64::MAX as u64)
        .ok_or_else(|| format!("缺少或无效的版本字段：{key}"));
    let release_sequence = positive("release_sequence")?;
    let expires_at = positive("expires_at")?;
    let build_id = obj.get("build_id").and_then(JsonValue::as_str)
        .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        .ok_or_else(|| "构建标识无效".to_string())?.to_string();
    let raw_ver = obj
        .get("version")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("channel '{ch_name}' missing 'version'"))?;
    let parsed_ver = SemVer::parse(raw_ver)
        .map_err(|e| format!("channel '{ch_name}' invalid version: {e}"))?;

    let published_at = obj
        .get("published_at")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let notes = obj
        .get("notes")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();

    let raw_min = obj
        .get("min_version")
        .and_then(JsonValue::as_str)
        .unwrap_or("1.0.0");
    let parsed_min = SemVer::parse(raw_min)
        .map_err(|e| format!("channel '{ch_name}' invalid min_version: {e}"))?;

    let boards_obj = obj
        .get("boards")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| format!("channel '{ch_name}' missing 'boards' object"))?;

    let mut boards = BTreeMap::new();
    for (board_key, entry) in boards_obj {
        let bobj = entry
            .as_object()
            .ok_or_else(|| format!("board entry '{board_key}' in '{ch_name}' must be an object"))?;
        let norm_board = normalize_board(board_key);
        let filename = bobj
            .get("filename")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("board '{board_key}' missing 'filename'"))?;
        validate_artifact_filename(filename)?;

        let size = bobj
            .get("size")
            .and_then(JsonValue::as_u64)
            .filter(|&s| s > 0 && s <= crate::transport::MAX_IMAGE_BYTES)
            .ok_or_else(|| format!("board '{board_key}' missing positive integer 'size'"))?;

        let sha256_raw = bobj
            .get("sha256")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("board '{board_key}' missing 'sha256'"))?;
        if !is_valid_sha256_hex(sha256_raw) {
            return Err(format!("board '{board_key}' has invalid sha256 hex digest"));
        }

        let compat_version = bobj
            .get("compat_version")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| format!("board '{board_key}' missing 'compat_version'"))?;

        let url = bobj
            .get("url")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("board '{board_key}' missing 'url'"))?;
        validate_url(url, allow_http)
            .map_err(|e| format!("board '{board_key}' invalid url: {e}"))?;

        if boards.contains_key(&norm_board) {
            return Err("设备型号重复".into());
        }
        boards.insert(
            norm_board.clone(),
            BoardArtifact {
                board: norm_board,
                filename: filename.to_string(),
                size,
                sha256: sha256_raw.to_ascii_lowercase(),
                compat_version: compat_version.trim().to_string(),
                url: url.to_string(),
            },
        );
    }

    Ok(Some(ChannelRelease {
        release_sequence, expires_at, build_id,
        version: parsed_ver.to_string(),
        published_at,
        notes,
        min_version: parsed_min.to_string(),
        boards,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8259_json_parser_handles_escapes_surrogates_numbers_and_rejects_invalid() {
        let src = r#"{
            "str": "hello\n\t\"world\" \u4e2d\u6587 \uD83D\uDE80",
            "int": 34970271,
            "neg": -42.5e1,
            "flag": true,
            "empty": null,
            "arr": [1, false, "ok"]
        }"#;
        let v = parse_json(src).expect("valid json");
        assert_eq!(v.get_str("str"), Some("hello\n\t\"world\" 中文 🚀"));
        assert_eq!(v.get_u64("int"), Some(34_970_271));
        assert_eq!(v.get("neg").and_then(JsonValue::as_f64), Some(-425.0));
        assert_eq!(v.get_bool("flag"), Some(true));
        assert!(v.get("empty").unwrap().is_null());
        assert_eq!(v.get("arr").unwrap().as_array().unwrap().len(), 3);

        // Strict rejections
        for bad in [
            "{\"x\":1,\"x\":2}",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "01",
            "{\"a\": \"bad\nline\"}",
            "true false",
            "{\"a\": \"\\uD800\"}",
        ] {
            assert!(parse_json(bad).is_err(), "expected error for: {bad}");
        }
    }

    #[test]
    fn parses_valid_zwrt_ota_manifest_v1_and_normalizes_board() {
        let manifest_json = r#"{
          "schema": "zwrt-ota-manifest/v1",
          "generated_at": "2026-12-15T12:00:00Z",
          "channels": {
            "stable": {
              "release_sequence": 202, "expires_at": 2000000000,
              "build_id": "123456789abcdef0123456789abcdef012345678",
              "version": "v2.0.1",
              "published_at": "2026-12-15T12:00:00Z",
              "notes": "Stability improvements and wireless performance tuning.",
              "min_version": "1.0.0",
              "boards": {
                "zte,zxen-g100s-17n3": {
                  "filename": "zwrt-g100s-sysupgrade.bin",
                  "size": 34970271,
                  "sha256": "ECD8F092BF374CA957F7582943CE5B4209B8CADED08D08955F2684F21A9106E1",
                  "compat_version": "2.0",
                  "url": "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/zwrt-g100s-sysupgrade.bin"
                }
              }
            },
            "beta": null
          }
        }"#;

        let m = OtaManifest::parse(manifest_json, false).expect("manifest valid");
        assert_eq!(m.schema, MANIFEST_SCHEMA_V1);
        assert!(m.beta.is_none());
        let st = m.channel("stable").expect("stable channel");
        assert_eq!(st.version, "2.0.1");
        let art = st.boards.get("zte,g100s-17n3").expect("normalized board");
        assert_eq!(art.size, 34_970_271);
        assert_eq!(art.compat_version, "2.0");
        assert_eq!(
            art.sha256,
            "ecd8f092bf374ca957f7582943ce5b4209b8caded08d08955f2684f21a9106e1"
        );
    }

    #[test]
    fn manifest_rejects_bad_schema_http_url_and_path_traversal() {
        let bad_schema = r#"{"schema":"wrong/v0","channels":{}}"#;
        assert!(OtaManifest::parse(bad_schema, false).is_err());

        let bad_url = r#"{
          "schema": "zwrt-ota-manifest/v1",
          "channels": {
            "stable": {
              "release_sequence": 202, "expires_at": 2000000000,
              "build_id": "123456789abcdef0123456789abcdef012345678",
              "version": "2.0.1",
              "boards": {
                "zte,g100s-17n3": {
                  "filename": "fw.bin",
                  "size": 1024,
                  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                  "compat_version": "2.0",
                  "url": "http://insecure.example.com/fw.bin"
                }
              }
            }
          }
        }"#;
        assert!(OtaManifest::parse(bad_url, false).is_err());
        assert!(OtaManifest::parse(bad_url, true).is_ok());

        let bad_filename = bad_url
            .replace("http://", "https://")
            .replace("fw.bin", "../etc/passwd");
        assert!(OtaManifest::parse(&bad_filename, false).is_err());

        let missing_seq = bad_url
            .replace("http://", "https://")
            .replace("\"release_sequence\": 202,", "");
        assert!(OtaManifest::parse(&missing_seq, false).is_err());
    }
}
