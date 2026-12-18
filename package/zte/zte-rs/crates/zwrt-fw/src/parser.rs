// SPDX-License-Identifier: GPL-2.0-only
//! Pure zero-I/O parser for live `nft list table inet zwrt` output:
//! extracts flowtable `ft` devices/flags/counters, fullcone NAT activation,
//! active `@quarantine_v4`/`@quarantine_v6` elements, and labeled `zwrt:*` rule counters.

use zte_sys::json::JsonWriter;

/// Live flowtable inspection summary parsed from `nft list table inet <tbl>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowtableStatus {
    pub present: bool,
    pub hw_offload: bool,
    pub devices: Vec<String>,
    pub packets: u64,
    pub bytes: u64,
}

/// Active quarantine entry parsed from live nft set dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveQuarantineItem {
    pub addr: String,
    pub family: &'static str, // "ipv4" | "ipv6"
    pub expires: Option<String>,
}

/// Per-rule packet/byte counter keyed by `comment "zwrt:..."`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleCounter {
    pub chain: String,
    pub label: String,
    pub packets: u64,
    pub bytes: u64,
}

/// Full live status snapshot of `table inet zwrt`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveTableStatus {
    pub table_present: bool,
    pub table_name: String,
    pub flowtable: FlowtableStatus,
    pub fullcone_active: bool,
    pub mss_clamp_active: bool,
    pub anti_spoof_active: bool,
    pub quarantine_v4: Vec<LiveQuarantineItem>,
    pub quarantine_v6: Vec<LiveQuarantineItem>,
    pub rule_counters: Vec<RuleCounter>,
    pub total_quarantine_drops: u64,
    pub total_anti_spoof_drops: u64,
    pub total_offloaded_rule_hits: u64,
}

impl LiveTableStatus {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_bool("table_present", self.table_present);
        w.kv_str("table", &self.table_name);
        w.kv_bool("fullcone_active", self.fullcone_active);
        w.kv_bool("mss_clamp_active", self.mss_clamp_active);
        w.kv_bool("anti_spoof_active", self.anti_spoof_active);

        w.key_obj("flowtable");
        w.kv_bool("present", self.flowtable.present);
        w.kv_bool("hw_offload", self.flowtable.hw_offload);
        w.kv_u64("packets", self.flowtable.packets);
        w.kv_u64("bytes", self.flowtable.bytes);
        w.key_arr("devices");
        for d in &self.flowtable.devices {
            w.val_str(d);
        }
        w.end_arr();
        w.end_obj();

        w.key_obj("totals");
        w.kv_u64("quarantine_drops", self.total_quarantine_drops);
        w.kv_u64("anti_spoof_drops", self.total_anti_spoof_drops);
        w.kv_u64("offload_rule_hits", self.total_offloaded_rule_hits);
        w.end_obj();

        w.key_arr("quarantine_v4");
        for q in &self.quarantine_v4 {
            w.begin_obj();
            w.kv_str("addr", &q.addr);
            w.kv_opt_str("expires", q.expires.as_deref());
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("quarantine_v6");
        for q in &self.quarantine_v6 {
            w.begin_obj();
            w.kv_str("addr", &q.addr);
            w.kv_opt_str("expires", q.expires.as_deref());
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("counters");
        for c in &self.rule_counters {
            w.begin_obj();
            w.kv_str("chain", &c.chain);
            w.kv_str("label", &c.label);
            w.kv_u64("packets", c.packets);
            w.kv_u64("bytes", c.bytes);
            w.end_obj();
        }
        w.end_arr();

        w.end_obj();
    }
}

/// Parse `nft list table inet <table_name>` output into `LiveTableStatus`.
pub fn parse_nft_table_list(table_name: &str, text: &str) -> LiveTableStatus {
    let mut st = LiveTableStatus {
        table_name: table_name.to_string(),
        ..Default::default()
    };

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Block {
        None,
        Flowtable,
        Set(&'static str), // "quarantine_v4" | "quarantine_v6"
        Chain(String),
    }

    let mut block = Block::None;
    let mut in_elements = false;
    let mut elem_buf = String::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("table inet ") && line.contains(table_name) {
            st.table_present = true;
            continue;
        }

        if block == Block::None {
            if line.starts_with("flowtable ft") {
                st.flowtable.present = true;
                block = Block::Flowtable;
                continue;
            }
            if line.starts_with("set quarantine_v4") {
                block = Block::Set("quarantine_v4");
                in_elements = false;
                elem_buf.clear();
                continue;
            }
            if line.starts_with("set quarantine_v6") {
                block = Block::Set("quarantine_v6");
                in_elements = false;
                elem_buf.clear();
                continue;
            }
            if let Some(rest) = line.strip_prefix("chain ") {
                if let Some(cname) = rest.split_ascii_whitespace().next() {
                    block = Block::Chain(cname.to_string());
                    continue;
                }
            }
            continue;
        }

        if line == "}" {
            if let Block::Set(sname) = block {
                if !elem_buf.is_empty() {
                    parse_quarantine_elements(sname, &elem_buf, &mut st);
                    elem_buf.clear();
                }
            }
            block = Block::None;
            in_elements = false;
            continue;
        }

        match &block {
            Block::Flowtable => {
                if line.starts_with("flags ") && line.contains("offload") {
                    st.flowtable.hw_offload = true;
                } else if let Some(rest) = line.strip_prefix("devices =") {
                    st.flowtable.devices = parse_brace_list(rest);
                } else if let Some((pkts, bytes)) = parse_counter_pair(line) {
                    st.flowtable.packets = pkts;
                    st.flowtable.bytes = bytes;
                }
            }
            Block::Set(sname) => {
                if let Some(rest) = line.strip_prefix("elements =") {
                    let trimmed = rest.trim();
                    elem_buf.push_str(trimmed);
                    if trimmed.contains('}') {
                        parse_quarantine_elements(sname, &elem_buf, &mut st);
                        elem_buf.clear();
                        in_elements = false;
                    } else {
                        in_elements = true;
                    }
                } else if in_elements {
                    elem_buf.push(' ');
                    elem_buf.push_str(line);
                    if line.contains('}') {
                        parse_quarantine_elements(sname, &elem_buf, &mut st);
                        elem_buf.clear();
                        in_elements = false;
                    }
                }
            }
            Block::Chain(cname) => {
                if has_ws_pair(line, "masquerade", "fullcone") {
                    st.fullcone_active = true;
                }
                if line.contains("maxseg size set rt mtu") {
                    st.mss_clamp_active = true;
                }
                if line.contains("fib saddr . iif oif missing") {
                    st.anti_spoof_active = true;
                }

                if let (Some((pkts, bytes)), Some(comment)) =
                    (parse_counter_pair(line), parse_comment(line))
                {
                    if comment.starts_with("zwrt:quarantine-") {
                        st.total_quarantine_drops = st.total_quarantine_drops.saturating_add(pkts);
                    } else if comment.starts_with("zwrt:anti-spoof-") {
                        st.total_anti_spoof_drops = st.total_anti_spoof_drops.saturating_add(pkts);
                    } else if comment.starts_with("zwrt:hw-offload-") {
                        st.total_offloaded_rule_hits =
                            st.total_offloaded_rule_hits.saturating_add(pkts);
                    }
                    st.rule_counters.push(RuleCounter {
                        chain: cname.clone(),
                        label: comment,
                        packets: pkts,
                        bytes,
                    });
                }
            }
            Block::None => {}
        }
    }

    st
}

fn parse_brace_list(s: &str) -> Vec<String> {
    let inner = s
        .trim()
        .trim_start_matches('{')
        .trim_end_matches(';')
        .trim()
        .trim_end_matches('}');
    inner
        .split(',')
        .map(|item| item.trim().trim_matches('"').to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

fn parse_quarantine_elements(set_name: &str, raw: &str, st: &mut LiveTableStatus) {
    let inner = raw
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    let family = if set_name == "quarantine_v6" {
        "ipv6"
    } else {
        "ipv4"
    };
    for part in inner.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let mut toks = item.split_ascii_whitespace();
        let Some(addr) = toks.next() else {
            continue;
        };
        let mut expires = None;
        let rest: Vec<&str> = toks.collect();
        for i in 0..rest.len() {
            if rest[i] == "expires" {
                if let Some(val) = rest.get(i + 1) {
                    expires = Some((*val).to_string());
                }
            }
        }
        let entry = LiveQuarantineItem {
            addr: addr.to_string(),
            family,
            expires,
        };
        if family == "ipv6" {
            st.quarantine_v6.push(entry);
        } else {
            st.quarantine_v4.push(entry);
        }
    }
}

/// Extract `counter packets <N> bytes <M>` from any nft rule or flowtable line.
pub fn parse_counter_pair(line: &str) -> Option<(u64, u64)> {
    let toks: Vec<&str> = line.split_ascii_whitespace().collect();
    for i in 0..toks.len() {
        if toks[i] == "packets" && i + 3 < toks.len() && toks[i + 2] == "bytes" {
            let p = toks[i + 1].trim_end_matches(';').parse::<u64>().ok()?;
            let b = toks[i + 3].trim_end_matches(';').parse::<u64>().ok()?;
            return Some((p, b));
        }
    }
    None
}

fn parse_comment(line: &str) -> Option<String> {
    let pos = line.find("comment \"")?;
    let rest = &line[pos + 9..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn has_ws_pair(line: &str, a: &str, b: &str) -> bool {
    let toks: Vec<&str> = line.split_ascii_whitespace().collect();
    toks.windows(2).any(|w| w[0] == a && w[1] == b)
}
