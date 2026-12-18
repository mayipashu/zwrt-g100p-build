// SPDX-License-Identifier: GPL-2.0-only
//! Fast, zero-dependency, single-buffer RFC 8259 JSON encoder.

use std::fmt::Write;

#[derive(Default)]
pub struct JsonWriter {
    buf: String,
    need_comma: Vec<bool>,
}

impl JsonWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: String::with_capacity(cap),
            need_comma: Vec::with_capacity(16),
        }
    }

    pub fn into_string(self) -> String {
        self.buf
    }

    pub fn as_str(&self) -> &str {
        &self.buf
    }

    fn comma(&mut self) {
        if let Some(last) = self.need_comma.last_mut() {
            if *last {
                self.buf.push(',');
            } else {
                *last = true;
            }
        }
    }

    pub fn begin_obj(&mut self) {
        self.comma();
        self.buf.push('{');
        self.need_comma.push(false);
    }

    pub fn end_obj(&mut self) {
        self.need_comma.pop();
        self.buf.push('}');
    }

    pub fn begin_arr(&mut self) {
        self.comma();
        self.buf.push('[');
        self.need_comma.push(false);
    }

    pub fn end_arr(&mut self) {
        self.need_comma.pop();
        self.buf.push(']');
    }

    pub fn key(&mut self, k: &str) {
        self.comma();
        self.push_escaped(k);
        self.buf.push(':');
        if let Some(last) = self.need_comma.last_mut() {
            *last = false;
        }
    }

    pub fn key_obj(&mut self, k: &str) {
        self.key(k);
        self.buf.push('{');
        if let Some(last) = self.need_comma.last_mut() {
            *last = true;
        }
        self.need_comma.push(false);
    }

    pub fn key_arr(&mut self, k: &str) {
        self.key(k);
        self.buf.push('[');
        if let Some(last) = self.need_comma.last_mut() {
            *last = true;
        }
        self.need_comma.push(false);
    }

    pub fn val_str(&mut self, s: &str) {
        self.comma();
        self.push_escaped(s);
    }

    pub fn val_bool(&mut self, b: bool) {
        self.comma();
        self.buf.push_str(if b { "true" } else { "false" });
    }

    pub fn val_null(&mut self) {
        self.comma();
        self.buf.push_str("null");
    }

    pub fn val_u64(&mut self, v: u64) {
        self.comma();
        let _ = write!(self.buf, "{v}");
    }

    pub fn val_i64(&mut self, v: i64) {
        self.comma();
        let _ = write!(self.buf, "{v}");
    }

    pub fn val_f64(&mut self, v: f64, prec: usize) {
        self.comma();
        if v.is_finite() {
            let _ = write!(self.buf, "{v:.prec$}");
        } else {
            self.buf.push_str("null");
        }
    }

    pub fn val_raw(&mut self, raw: &str) {
        self.comma();
        self.buf.push_str(raw);
    }

    pub fn kv_str(&mut self, k: &str, v: &str) {
        self.key(k);
        self.val_str(v);
    }

    pub fn kv_opt_str(&mut self, k: &str, v: Option<&str>) {
        self.key(k);
        match v {
            Some(s) => self.val_str(s),
            None => self.val_null(),
        }
    }

    pub fn kv_bool(&mut self, k: &str, v: bool) {
        self.key(k);
        self.val_bool(v);
    }

    pub fn kv_u64(&mut self, k: &str, v: u64) {
        self.key(k);
        self.val_u64(v);
    }

    pub fn kv_i64(&mut self, k: &str, v: i64) {
        self.key(k);
        self.val_i64(v);
    }

    pub fn kv_f64(&mut self, k: &str, v: f64, prec: usize) {
        self.key(k);
        self.val_f64(v, prec);
    }

    pub fn kv_null(&mut self, k: &str) {
        self.key(k);
        self.val_null();
    }

    pub fn kv_raw(&mut self, k: &str, raw: &str) {
        self.key(k);
        self.val_raw(raw);
    }

    pub fn push_escaped(&mut self, s: &str) {
        self.buf.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                '\x08' => self.buf.push_str("\\b"),
                '\x0c' => self.buf.push_str("\\f"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }
}

pub fn json_escape(s: &str) -> String {
    let mut w = JsonWriter::with_capacity(s.len() + 8);
    w.push_escaped(s);
    w.into_string()
}
