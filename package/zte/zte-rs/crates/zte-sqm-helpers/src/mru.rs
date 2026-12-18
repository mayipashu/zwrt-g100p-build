// SPDX-License-Identifier: GPL-2.0-only
//! MT7993 5 GHz Preamble Puncturing / MRU policy helper (`zte-mru`).
//! Pure policy/config parsers are cleanly decoupled from debugfs/filesystem I/O.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use zte_sys::json::JsonWriter;

use crate::common::{create_temp_file, list_dir_prefixed, resolve_path, set_mode};

const CONF_PATH: &str = "/etc/modules.d/mt7996e";
const LOCK_PATH: &str = "/var/lock/zte-mru.lock";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MruPolicy {
    Off,
    On,
    Default,
    Invalid,
}

impl MruPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            MruPolicy::Off => "0",
            MruPolicy::On => "1",
            MruPolicy::Default => "default",
            MruPolicy::Invalid => "invalid",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MruStatus {
    pub supported: bool,
    pub configured: bool,
    pub active: Option<bool>,
    pub pending: bool,
    pub policy: MruPolicy,
    pub reason: &'static str,
}

/// Pure parser for `/etc/modules.d/mt7996e` `zte_mru` policy.
pub fn parse_mru_policy(conf_text: Option<&str>) -> MruPolicy {
    let Some(text) = conf_text else {
        return MruPolicy::Invalid;
    };
    let mut lines = 0usize;
    let mut options = 0usize;
    let mut val = "";

    for line in text.lines() {
        let mut toks = line.split_ascii_whitespace();
        if toks.next() != Some("mt7996e") {
            continue;
        }
        lines += 1;
        for tok in toks {
            if tok.starts_with('#') {
                break;
            }
            if let Some(v) = tok.strip_prefix("zte_mru=") {
                val = v;
                options += 1;
            }
        }
    }

    if lines != 1 || options > 1 || (options == 1 && val != "0" && val != "1") {
        MruPolicy::Invalid
    } else if options == 1 {
        if val == "1" { MruPolicy::On } else { MruPolicy::Off }
    } else {
        MruPolicy::Default
    }
}

/// Pure state computation from debugfs `running` token (`0|1|2|3|missing`) and parsed `policy`.
pub fn evaluate_mru_status(running: &str, policy: MruPolicy) -> MruStatus {
    let mut supported = true;
    let configured = policy == MruPolicy::On;
    let mut active = None;
    let mut pending = false;

    let mut reason = match running {
        "0" => {
            active = Some(false);
            "固件已确认关闭 5 GHz 自动前导码打孔。"
        }
        "1" => {
            active = Some(true);
            "固件已确认开启 5 GHz 自动前导码打孔。实际资源分配由固件和终端协商。"
        }
        "2" => "尚未取得固件确认，当前可能沿用固件默认策略。",
        "3" => {
            supported = false;
            "请先在 5 GHz 启用 Wi-Fi 7 热点。"
        }
        _ => {
            supported = false;
            "未检测到可用的 MT7993 固件控制接口。"
        }
    };

    match policy {
        MruPolicy::Invalid => {
            supported = false;
            reason = "无线驱动加载配置缺失或存在冲突。";
        }
        MruPolicy::Off | MruPolicy::On => {
            if policy.as_str() != running {
                pending = true;
            }
        }
        MruPolicy::Default => {}
    }

    MruStatus {
        supported,
        configured,
        active,
        pending,
        policy,
        reason,
    }
}

/// Pure config line rewriter preserving all unrelated module options (including WOE) and comments.
pub fn rewrite_mru_config(orig: &str, want: &str) -> Option<String> {
    if want != "0" && want != "1" {
        return None;
    }
    let mut found = false;
    let mut out = String::with_capacity(orig.len() + 16);
    let replacement = format!("zte_mru={want}");

    for line in orig.lines() {
        if line.split_ascii_whitespace().next() == Some("mt7996e") {
            found = true;
            let hash_pos = line.find('#').unwrap_or(line.len());
            if let Some(opt_start) = find_mru_opt_before_comment(line, hash_pos) {
                out.push_str(&line[..opt_start]);
                out.push_str(&replacement);
                out.push_str(&line[opt_start + 9..]);
            } else if let Some(mod_pos) = line.find("mt7996e") {
                out.push_str(&line[..mod_pos]);
                out.push_str("mt7996e ");
                out.push_str(&replacement);
                out.push_str(&line[mod_pos + 7..]);
            } else {
                out.push_str(line);
            }
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }

    if found { Some(out) } else { None }
}

fn find_mru_opt_before_comment(line: &str, hash_pos: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let needle = b"zte_mru=";
    let mut search = 0;
    while search + 9 <= hash_pos {
        let rel = line[search..hash_pos].find("zte_mru=")?;
        let pos = search + rel;
        if pos > 0 && matches!(bytes[pos - 1], b' ' | b'\t') {
            if pos + 9 <= hash_pos
                && matches!(bytes[pos + 8], b'0' | b'1')
                && (pos + 9 == bytes.len() || matches!(bytes[pos + 9], b' ' | b'\t'))
            {
                return Some(pos);
            }
        }
        search = pos + needle.len();
    }
    None
}

pub fn render_mru_status_json(st: &MruStatus) -> String {
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.key_obj("mru");
    w.kv_bool("supported", st.supported);
    w.kv_bool("configured", st.configured);
    match st.active {
        Some(b) => w.kv_bool("active", b),
        None => w.kv_null("active"),
    }
    w.kv_bool("pending", st.pending);
    w.kv_str("policy", st.policy.as_str());
    w.kv_str("reason", st.reason);
    w.end_obj();
    w.end_obj();
    w.into_string()
}

pub fn render_mru_error_json(msg: &str) -> String {
    let mut w = JsonWriter::with_capacity(128);
    w.begin_obj();
    w.kv_bool("ok", false);
    w.kv_str("error", msg);
    w.end_obj();
    w.into_string()
}

fn fail(msg: &str) -> i32 {
    println!("{}", render_mru_error_json(msg));
    1
}

fn find_unique_mru_node() -> Option<PathBuf> {
    let mut found: Option<PathBuf> = None;
    for phy in list_dir_prefixed("/sys/kernel/debug/ieee80211", "phy") {
        let candidate = phy.join("mt76/zte_mru");
        if fs::File::open(&candidate).is_ok() {
            if found.is_some() {
                return None;
            }
            found = Some(candidate);
        }
    }
    found
}

fn read_state(node: Option<&PathBuf>) -> (String, MruPolicy) {
    let running = node
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "missing".to_string());
    let conf_path = resolve_path(CONF_PATH);
    let conf_text = fs::read_to_string(&conf_path).ok();
    let policy = parse_mru_policy(conf_text.as_deref());
    (running, policy)
}

fn print_status(node: Option<&PathBuf>) {
    let (running, policy) = read_state(node);
    let st = evaluate_mru_status(&running, policy);
    println!("{}", render_mru_status_json(&st));
}

struct DirLockGuard {
    lock_dir: PathBuf,
    tmp_file: Option<PathBuf>,
}

impl Drop for DirLockGuard {
    fn drop(&mut self) {
        if let Some(ref tmp) = self.tmp_file {
            let _ = fs::remove_file(tmp);
        }
        let _ = fs::remove_dir(&self.lock_dir);
    }
}

pub fn run(cli_args: &[String]) -> i32 {
    let node = find_unique_mru_node();
    let cmd = cli_args.first().map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "status" => {
            if cli_args.len() != 1 {
                return fail("参数错误。");
            }
            print_status(node.as_ref());
            return 0;
        }
        "set" => {
            if cli_args.len() != 2 {
                return fail("参数错误。");
            }
        }
        _ => return fail("不支持的命令。"),
    }

    let want = cli_args[1].as_str();
    if want != "0" && want != "1" {
        return fail("只允许 0 或 1。");
    }

    let lock_dir = resolve_path(LOCK_PATH);
    if let Some(parent) = lock_dir.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if fs::create_dir(&lock_dir).is_err() {
        return fail("无线策略正在更新，请稍后重试。");
    }
    let mut guard = DirLockGuard {
        lock_dir,
        tmp_file: None,
    };

    let (running, policy) = read_state(node.as_ref());
    if !matches!(running.as_str(), "0" | "1" | "2") {
        return fail("当前没有可控制的 5 GHz Wi-Fi 7 热点。");
    }
    let conf_path = resolve_path(CONF_PATH);
    let is_symlink = fs::symlink_metadata(&conf_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true);
    if policy == MruPolicy::Invalid || is_symlink {
        return fail("无法安全更新驱动加载配置。");
    }

    if running == want && policy.as_str() == want {
        print_status(node.as_ref());
        return 0;
    }

    let Ok(orig_bytes) = fs::read(&conf_path) else {
        return fail("无法备份原配置。");
    };
    let Ok(orig_text) = String::from_utf8(orig_bytes.clone()) else {
        return fail("生成配置失败。");
    };
    let Some(updated) = rewrite_mru_config(&orig_text, want) else {
        return fail("生成配置失败。");
    };

    let tmp_dir = conf_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| resolve_path("/etc"));
    let Ok((tmp_path, mut tmp_f)) = create_temp_file(&tmp_dir, ".zte-mru.", 0o644) else {
        return fail("无法创建临时配置。");
    };
    guard.tmp_file = Some(tmp_path.clone());

    if tmp_f.write_all(updated.as_bytes()).is_err() || tmp_f.flush().is_err() {
        return fail("生成配置失败。");
    }
    drop(tmp_f);
    if set_mode(&tmp_path, 0o644).is_err() {
        return fail("无法设置配置权限。");
    }
    if fs::read(&conf_path).ok().as_deref() != Some(orig_bytes.as_slice()) {
        return fail("加载配置已变化，请刷新后重试。");
    }

    let Some(node_path) = node.as_ref() else {
        return fail("当前没有可控制的 5 GHz Wi-Fi 7 热点。");
    };
    let ack_ok = fs::write(node_path, format!("{want}\n")).is_ok()
        && fs::read_to_string(node_path)
            .ok()
            .map(|s| s.trim() == want)
            .unwrap_or(false);
    if !ack_ok {
        return fail("固件未确认策略，未修改启动配置。");
    }

    let persisted = fs::read(&conf_path).ok().as_deref() == Some(orig_bytes.as_slice())
        && fs::rename(&tmp_path, &conf_path).is_ok();
    if !persisted {
        if running == "0" || running == "1" {
            let _ = fs::write(node_path, format!("{running}\n"));
        }
        return fail("策略已下发但持久化失败，请刷新核对。");
    }

    guard.tmp_file = None;
    print_status(node.as_ref());
    0
}
