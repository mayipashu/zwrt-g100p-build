// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit & integration tests for `zte-sqm-ctl`.

use std::collections::BTreeMap;
use std::fs;
use std::os::raw::{c_ulong, c_void};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use zte_sys::libc_ffi::{copy_str_to_buf, cstr_from_buf, ENOENT, IPPROTO_TCP, IPPROTO_UDP};
use zte_sys::uapi_npu::{
    zte_npu_client_entry, zte_npu_client_req, zte_npu_clients_resp, zte_npu_flow_record,
    zte_npu_flows_req, zte_npu_qos_op_req, zte_npu_qos_sched_entry, zte_npu_qos_shaper_entry,
    zte_npu_qos_status, zte_npu_sqm_app_hit, zte_npu_sqm_audit_rec, zte_npu_sqm_client_entry,
    zte_npu_sqm_cmd_req, zte_npu_sqm_flow_cap_entry, zte_npu_sqm_mac_app, zte_npu_sqm_mac_rec,
    zte_npu_sqm_mac_rule_rec, zte_npu_sqm_mac_snap_req, zte_npu_sqm_port_entry,
    zte_npu_sqm_snap_req, zte_npu_sqm_wl_entry, ZTE_NPU_CTL_IOC_DUMP_FLOWS,
    ZTE_NPU_CTL_IOC_GET_CLIENTS, ZTE_NPU_CTL_IOC_GET_QOS_STATUS, ZTE_NPU_CTL_IOC_QOS_OP,
    ZTE_NPU_CTL_IOC_SET_CLIENT, ZTE_NPU_CTL_IOC_SQM_CMD, ZTE_NPU_CTL_IOC_SQM_MAC_SNAP,
    ZTE_NPU_CTL_IOC_SQM_SNAP, ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS, ZTE_NPU_CTL_VERSION,
    ZTE_NPU_FLOW_F_HAS_STAT, ZTE_NPU_FLOW_F_IN_DDR, ZTE_NPU_FLOW_F_POLICE_SET,
    ZTE_NPU_FLOW_F_STAT_SHARED, ZTE_NPU_QOS_F_POLICE_ENABLED, ZTE_NPU_QOS_F_QUEUE_SPLIT,
    ZTE_NPU_QOS_F_SQM_ENABLED, ZTE_NPU_QOS_OP_SET_FLAGS, ZTE_NPU_QOS_OP_SET_SCHED,
    ZTE_NPU_QOS_OP_SET_SHAPER,
};

use crate::hist::{
    decode_zbh, encode_zbh_v3, format_ymd, hist_compute_live_delta, hist_flush_live, parse_ymd,
    prev_ymd, HistMac, HistTable, ZbhError, SQM_HIST_DIR_PATH, SQM_HIST_FLAG_PATH,
};
use crate::io_adapter::{
    acquire_policy_lock, CtlIo, LinuxCtlIo, LocalTime, E2BIG, EBADMSG, SQM_HIST_NTP_MARKER,
};
use crate::oaf::{
    load_oaf_catalog_tmpfs, normalize_custom_dict, oaf_build_sqm_cmds, oaf_cat_name,
    oaf_error_to_errno, sanitize_app_display_name, OafError, ZoafDb, ZTE_CUSTOM_OAF_DEFAULT_PATH,
    ZTE_OAF_DB_DEFAULT_PATH, ZTE_SQM_APPS_JSON_PATH, ZTE_SQM_APPS_MAP_PATH,
};
use crate::parse::{
    build_npu_tuple_key, crc32_ieee, decode_sqm_ct_mark, format_dscp, format_mac_str,
    format_port_spec, parse_hhmm_minutes, parse_mac_str, parse_weekdays_mask,
    time_window_is_active, valid_nft_addr_expr, ArpEntry, LeaseEntry,
};
use crate::policy::{
    build_mac_guard_sig, build_nft_table, collect_uci_mac_policies, compute_blocked_neigh_sig,
    dedup_effective_mac_policies, emit_kernel_mac_policy_line, rule_target_ctmark,
};
use crate::run_sqm_npu_ctl;
use crate::topology::{
    collect_lan_shaper_ports, collect_wan_phys_ports, is_companion_internal_port,
    sqm_is_direct_eth_port,
};
use crate::uci::UciDoc;

// --- Minimal strict RFC 8259 JSON parser for test schema verification ---

#[derive(Debug, PartialEq)]
enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(BTreeMap<String, JVal>),
}

impl JVal {
    fn as_obj(&self) -> &BTreeMap<String, JVal> {
        match self {
            JVal::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[JVal] {
        match self {
            JVal::Arr(a) => a,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            JVal::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }
    fn as_bool(&self) -> bool {
        match self {
            JVal::Bool(b) => *b,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }
    fn as_f64(&self) -> f64 {
        match self {
            JVal::Num(n) => *n,
            other => panic!("expected JSON number, got {other:?}"),
        }
    }
    fn get(&self, k: &str) -> &JVal {
        self.as_obj()
            .get(k)
            .unwrap_or_else(|| panic!("missing JSON key '{k}' in {:?}", self.as_obj().keys().collect::<Vec<_>>()))
    }
}

struct JParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JParser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn parse(s: &'a str) -> Result<JVal, String> {
        let mut p = Self {
            b: s.as_bytes(),
            i: 0,
        };
        let v = p.val()?;
        p.skip_ws();
        if p.i != p.b.len() {
            return Err(format!("trailing bytes at {}", p.i));
        }
        Ok(v)
    }
    fn val(&mut self) -> Result<JVal, String> {
        self.skip_ws();
        if self.i >= self.b.len() {
            return Err("unexpected EOF".into());
        }
        match self.b[self.i] {
            b'{' => self.obj(),
            b'[' => self.arr(),
            b'"' => self.string().map(JVal::Str),
            b't' => self.lit(b"true", JVal::Bool(true)),
            b'f' => self.lit(b"false", JVal::Bool(false)),
            b'n' => self.lit(b"null", JVal::Null),
            b'-' | b'0'..=b'9' => self.num(),
            c => Err(format!("unexpected byte '{}' at {}", c as char, self.i)),
        }
    }
    fn lit(&mut self, expected: &[u8], out: JVal) -> Result<JVal, String> {
        if self.b[self.i..].starts_with(expected) {
            self.i += expected.len();
            Ok(out)
        } else {
            Err(format!("bad literal at {}", self.i))
        }
    }
    fn num(&mut self) -> Result<JVal, String> {
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        while self.i < self.b.len()
            && matches!(self.b[self.i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
        {
            self.i += 1;
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
        let n = s.parse::<f64>().map_err(|e| format!("bad num '{s}': {e}"))?;
        Ok(JVal::Num(n))
    }
    fn string(&mut self) -> Result<String, String> {
        if self.b[self.i] != b'"' {
            return Err("expected quote".into());
        }
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' {
                return Ok(out);
            }
            if c == b'\\' {
                if self.i >= self.b.len() {
                    return Err("truncated escape".into());
                }
                let esc = self.b[self.i];
                self.i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'u' => {
                        if self.i + 4 > self.b.len() {
                            return Err("truncated \\u".into());
                        }
                        let hx = std::str::from_utf8(&self.b[self.i..self.i + 4]).unwrap();
                        let cp = u32::from_str_radix(hx, 16).map_err(|e| e.to_string())?;
                        self.i += 4;
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                    _ => return Err(format!("bad escape \\{}", esc as char)),
                }
            } else {
                // Handle UTF-8 multibyte cleanly
                self.i -= 1;
                let s = std::str::from_utf8(&self.b[self.i..]).map_err(|e| e.to_string())?;
                let ch = s.chars().next().ok_or("eof")?;
                out.push(ch);
                self.i += ch.len_utf8();
            }
        }
        Err("unterminated string".into())
    }
    fn arr(&mut self) -> Result<JVal, String> {
        self.i += 1;
        let mut out = Vec::new();
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == b']' {
            self.i += 1;
            return Ok(JVal::Arr(out));
        }
        loop {
            out.push(self.val()?);
            self.skip_ws();
            if self.i >= self.b.len() {
                return Err("unterminated array".into());
            }
            match self.b[self.i] {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Ok(JVal::Arr(out));
                }
                c => return Err(format!("unexpected '{}' in array at {}", c as char, self.i)),
            }
        }
    }
    fn obj(&mut self) -> Result<JVal, String> {
        self.i += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == b'}' {
            self.i += 1;
            return Ok(JVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let k = self.string()?;
            self.skip_ws();
            if self.i >= self.b.len() || self.b[self.i] != b':' {
                return Err(format!("expected ':' after key '{k}' at {}", self.i));
            }
            self.i += 1;
            let v = self.val()?;
            map.insert(k, v);
            self.skip_ws();
            if self.i >= self.b.len() {
                return Err("unterminated object".into());
            }
            match self.b[self.i] {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Ok(JVal::Obj(map));
                }
                c => return Err(format!("unexpected '{}' in object at {}", c as char, self.i)),
            }
        }
    }
}

// --- Temp dir fixture + MockCtlIo ---

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempRoot {
    dir: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zte-sqm-ctl-test-{}-{}-{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
    fn write(&self, rel: &str, data: &[u8]) {
        let p = self.dir.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, data).unwrap();
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel.trim_start_matches('/'))
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Default)]
struct MockState {
    qos_status: Option<zte_npu_qos_status>,
    sqm_snap: Option<zte_npu_sqm_snap_req>,
    snap_wls: Vec<zte_npu_sqm_wl_entry>,
    snap_hits: Vec<zte_npu_sqm_app_hit>,
    snap_fcaps: Vec<zte_npu_sqm_flow_cap_entry>,
    snap_clients: Vec<zte_npu_sqm_client_entry>,
    snap_ports: Vec<zte_npu_sqm_port_entry>,
    clients_resp: Option<zte_npu_clients_resp>,
    mac_snap_meta: Option<zte_npu_sqm_mac_snap_req>,
    mac_recs: Vec<zte_npu_sqm_mac_rec>,
    mac_rules: Vec<zte_npu_sqm_mac_rule_rec>,
    mac_audits: Vec<zte_npu_sqm_audit_rec>,
    flows: Vec<zte_npu_flow_record>,
    total_zcam: u32,
    total_ddr: u32,
    sqm_cmds: Vec<String>,
    qos_ops: Vec<zte_npu_qos_op_req>,
    client_ops: Vec<zte_npu_client_req>,
    wan_syncs: usize,
    piped_cmds: Vec<(Vec<String>, String)>,
    stdout: String,
    stderr: String,
    now_epoch: i64,
    local_tm: LocalTime,
    tz_min: i32,
    mono_ns: u64,
    clock_synced: bool,
    fail_sqm_cmd: bool,
    fail_sqm_enable: bool,
    oaf_stage: Option<(u32, u32)>,
    sqm_cmd_chunk_count: usize,
    fail_sqm_cmd_on_chunk: Option<usize>,
    fail_qos_flags: bool,
    fail_qos_flags_nonzero: bool,
    ignore_qos_flags: bool,
    fail_nft_remaining: usize,
    procd_checks: usize,
}

struct MockCtlIo {
    root: String,
    state: Mutex<MockState>,
}

impl MockCtlIo {
    fn new(root: &Path) -> Self {
        let mut st = MockState::default();
        // 2026-06-15 12:00:00 UTC -> local date 2026-06-15 across UTC-12..UTC+11:59
        st.now_epoch = 1_781_524_800;
        st.tz_min = 480;
        st.clock_synced = true;
        st.mono_ns = 10_000_000_000;
        st.local_tm = LocalTime {
            sec: 0,
            min: 30,
            hour: 14,
            mday: 15,
            mon: 5, // June (0-based)
            year: 126, // 2026
            wday: 1, // Mon
            yday: 165,
        };
        Self {
            root: root.to_string_lossy().into_owned(),
            state: Mutex::new(st),
        }
    }

    fn take_stdout(&self) -> String {
        std::mem::take(&mut self.state.lock().unwrap().stdout)
    }

    fn take_stderr(&self) -> String {
        std::mem::take(&mut self.state.lock().unwrap().stderr)
    }
}

impl CtlIo for MockCtlIo {
    fn ctl_call(&self, req: c_ulong, arg: *mut c_void, _writable: bool) -> Result<(), i32> {
        let mut st = self.state.lock().unwrap();
        if req == ZTE_NPU_CTL_IOC_GET_QOS_STATUS {
            if let Some(q) = st.qos_status {
                unsafe { *(arg as *mut zte_npu_qos_status) = q };
                return Ok(());
            }
            return Err(ENOENT);
        }
        if req == ZTE_NPU_CTL_IOC_QOS_OP {
            let op = unsafe { *(arg as *const zte_npu_qos_op_req) };
            if op.op == ZTE_NPU_QOS_OP_SET_FLAGS
                && (st.fail_qos_flags || (st.fail_qos_flags_nonzero && op.flags_val != 0))
            {
                return Err(5);
            }
            if op.op == ZTE_NPU_QOS_OP_SET_FLAGS && !st.ignore_qos_flags {
                if let Some(ref mut qst) = st.qos_status {
                    qst.flags = (qst.flags & !op.flags_mask) | (op.flags_val & op.flags_mask);
                }
            }
            st.qos_ops.push(op);
            return Ok(());
        }
        if req == ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS {
            st.wan_syncs += 1;
            return Ok(());
        }
        if req == ZTE_NPU_CTL_IOC_GET_CLIENTS {
            if let Some(c) = st.clients_resp {
                unsafe { *(arg as *mut zte_npu_clients_resp) = c };
                return Ok(());
            }
            return Err(ENOENT);
        }
        if req == ZTE_NPU_CTL_IOC_SET_CLIENT {
            let c = unsafe { *(arg as *const zte_npu_client_req) };
            st.client_ops.push(c);
            return Ok(());
        }
        if req == ZTE_NPU_CTL_IOC_SQM_CMD {
            if st.fail_sqm_cmd {
                return Err(5);
            }
            st.sqm_cmd_chunk_count += 1;
            if st.fail_sqm_cmd_on_chunk == Some(st.sqm_cmd_chunk_count) {
                return Err(5);
            }
            let creq = unsafe { *(arg as *const zte_npu_sqm_cmd_req) };
            assert_eq!(creq.version, ZTE_NPU_CTL_VERSION);
            let slice =
                unsafe { std::slice::from_raw_parts(creq.buf_ptr as *const u8, creq.len as usize) };
            let cmd_str = String::from_utf8_lossy(slice).into_owned();
            if st.fail_sqm_enable && cmd_str.trim() == "enable 1" {
                return Err(5);
            }
            for raw in cmd_str.split(['\n', ';']) {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if line == "oaf begin" {
                    st.oaf_stage = Some((0, 0));
                } else if line == "oaf abort" {
                    st.oaf_stage = None;
                } else if line == "oaf commit" {
                    let Some((doms, sigs)) = st.oaf_stage.take() else {
                        return Err(22);
                    };
                    if let Some(ref mut snap) = st.sqm_snap {
                        snap.domain_rules = doms;
                        snap.sig_rules = sigs;
                    }
                } else if line == "domain clear" {
                    if let Some(ref mut stage) = st.oaf_stage {
                        stage.0 = 0;
                    } else if let Some(ref mut snap) = st.sqm_snap {
                        snap.domain_rules = 0;
                    }
                } else if line == "sig clear" {
                    if let Some(ref mut stage) = st.oaf_stage {
                        stage.1 = 0;
                    } else if let Some(ref mut snap) = st.sqm_snap {
                        snap.sig_rules = 0;
                    }
                } else if line.starts_with("domain add ") {
                    if let Some(ref mut stage) = st.oaf_stage {
                        stage.0 += 1;
                    } else if let Some(ref mut snap) = st.sqm_snap {
                        snap.domain_rules += 1;
                    }
                } else if line.starts_with("sig add ") {
                    if let Some(ref mut stage) = st.oaf_stage {
                        stage.1 += 1;
                    } else if let Some(ref mut snap) = st.sqm_snap {
                        snap.sig_rules += 1;
                    }
                } else if line == "enable 1" {
                    if let Some(ref mut snap) = st.sqm_snap {
                        snap.enabled = 1;
                    }
                } else if line == "enable 0" {
                    if let Some(ref mut snap) = st.sqm_snap {
                        snap.enabled = 0;
                    }
                } else if let Some(rest) = line.strip_prefix("config ") {
                    for tok in rest.split_ascii_whitespace() {
                        if let Some(v) = tok.strip_prefix("enabled=") {
                            if let Some(ref mut snap) = st.sqm_snap {
                                snap.enabled = if v == "0" { 0 } else { 1 };
                            }
                        }
                    }
                }
            }
            st.sqm_cmds.push(cmd_str);
            return Ok(());
        }
        if req == ZTE_NPU_CTL_IOC_SQM_SNAP {
            let dst = unsafe { &mut *(arg as *mut zte_npu_sqm_snap_req) };
            if let Some(src) = st.sqm_snap {
                let max_wl = dst.max_whitelist as usize;
                let wl_ptr = dst.whitelist_ptr as *mut zte_npu_sqm_wl_entry;
                let max_ah = dst.max_app_hits as usize;
                let ah_ptr = dst.app_hits_ptr as *mut zte_npu_sqm_app_hit;
                let max_fc = dst.max_flow_caps as usize;
                let fc_ptr = dst.flow_caps_ptr as *mut zte_npu_sqm_flow_cap_entry;
                let max_cl = dst.max_clients as usize;
                let cl_ptr = dst.clients_ptr as *mut zte_npu_sqm_client_entry;
                let max_pt = dst.max_ports as usize;
                let pt_ptr = dst.ports_ptr as *mut zte_npu_sqm_port_entry;

                *dst = src;
                dst.max_whitelist = max_wl as u32;
                dst.whitelist_ptr = wl_ptr as u64;
                dst.max_app_hits = max_ah as u32;
                dst.app_hits_ptr = ah_ptr as u64;
                dst.max_flow_caps = max_fc as u32;
                dst.flow_caps_ptr = fc_ptr as u64;
                dst.max_clients = max_cl as u32;
                dst.clients_ptr = cl_ptr as u64;
                dst.max_ports = max_pt as u32;
                dst.ports_ptr = pt_ptr as u64;

                if !wl_ptr.is_null() {
                    let n = st.snap_wls.len().min(max_wl);
                    unsafe { std::ptr::copy_nonoverlapping(st.snap_wls.as_ptr(), wl_ptr, n) };
                    dst.out_whitelist = n as u32;
                }
                if !ah_ptr.is_null() {
                    let n = st.snap_hits.len().min(max_ah);
                    unsafe { std::ptr::copy_nonoverlapping(st.snap_hits.as_ptr(), ah_ptr, n) };
                    dst.out_app_hits = n as u32;
                }
                if !fc_ptr.is_null() {
                    let n = st.snap_fcaps.len().min(max_fc);
                    unsafe { std::ptr::copy_nonoverlapping(st.snap_fcaps.as_ptr(), fc_ptr, n) };
                    dst.out_flow_caps = n as u32;
                }
                if !cl_ptr.is_null() {
                    let n = st.snap_clients.len().min(max_cl);
                    unsafe { std::ptr::copy_nonoverlapping(st.snap_clients.as_ptr(), cl_ptr, n) };
                    dst.out_clients = n as u32;
                }
                if !pt_ptr.is_null() {
                    let n = st.snap_ports.len().min(max_pt);
                    unsafe { std::ptr::copy_nonoverlapping(st.snap_ports.as_ptr(), pt_ptr, n) };
                    dst.out_ports = n as u32;
                }
                return Ok(());
            }
            return Err(ENOENT);
        }
        if req == ZTE_NPU_CTL_IOC_SQM_MAC_SNAP {
            let dst = unsafe { &mut *(arg as *mut zte_npu_sqm_mac_snap_req) };
            if let Some(meta) = st.mac_snap_meta {
                dst.tz_offset_min = meta.tz_offset_min;
                dst.cur_slot = meta.cur_slot;
                dst.cur_wday = meta.cur_wday;
                dst.cur_min_of_day = meta.cur_min_of_day;
                if dst.macs_ptr != 0 {
                    let n = st.mac_recs.len().min(dst.max_macs as usize);
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            st.mac_recs.as_ptr(),
                            dst.macs_ptr as *mut zte_npu_sqm_mac_rec,
                            n,
                        );
                    }
                    dst.out_macs = n as u32;
                }
                if dst.rules_ptr != 0 {
                    let n = st.mac_rules.len().min(dst.max_rules as usize);
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            st.mac_rules.as_ptr(),
                            dst.rules_ptr as *mut zte_npu_sqm_mac_rule_rec,
                            n,
                        );
                    }
                    dst.out_rules = n as u32;
                }
                if dst.audits_ptr != 0 {
                    let n = st.mac_audits.len().min(dst.max_audits as usize);
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            st.mac_audits.as_ptr(),
                            dst.audits_ptr as *mut zte_npu_sqm_audit_rec,
                            n,
                        );
                    }
                    dst.out_audits = n as u32;
                }
                return Ok(());
            }
            return Err(ENOENT);
        }
        if req == ZTE_NPU_CTL_IOC_DUMP_FLOWS {
            let dst = unsafe { &mut *(arg as *mut zte_npu_flows_req) };
            let n = st.flows.len().min(dst.max_records as usize);
            if dst.records_ptr != 0 && n > 0 {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        st.flows.as_ptr(),
                        dst.records_ptr as *mut zte_npu_flow_record,
                        n,
                    );
                }
            }
            dst.count = n as u32;
            dst.total_zcam = st.total_zcam;
            dst.total_ddr = st.total_ddr;
            return Ok(());
        }
        Err(ENOENT)
    }

    fn exec_pipe_stdin(&self, argv: &[&str], input: &[u8]) -> Result<(), i32> {
        let mut st = self.state.lock().unwrap();
        if argv.first() == Some(&"/usr/sbin/nft") && st.fail_nft_remaining > 0 {
            st.fail_nft_remaining -= 1;
            return Err(5);
        }
        st.piped_cmds.push((
            argv.iter().map(|s| s.to_string()).collect(),
            String::from_utf8_lossy(input).into_owned(),
        ));
        Ok(())
    }

    fn exec_capture(&self, _argv: &[&str]) -> Result<String, i32> {
        Ok(String::new())
    }

    fn exec_capture_env(&self, _argv: &[&str], _k: &str, _v: &str) -> Result<String, i32> {
        Ok(String::new())
    }

    fn path_executable(&self, abs_path: &str) -> bool {
        if abs_path == "/etc/init.d/sqm-npu" {
            // The test sysroot suppresses real init execution. At the notification
            // boundary a second writer must already be able to acquire the lock.
            use std::os::unix::io::AsRawFd;
            use zte_sys::libc_ffi::{flock, LOCK_EX, LOCK_NB};

            let lock = fs::File::open(self.resolve_path(crate::io_adapter::SQM_POLICY_LOCK_PATH))
                .expect("policy lock file");
            assert_eq!(unsafe { flock(lock.as_raw_fd(), LOCK_EX | LOCK_NB) }, 0);
            self.state.lock().unwrap().procd_checks += 1;
        }
        true
    }

    fn root_prefix(&self) -> Option<&str> {
        Some(&self.root)
    }

    fn now_epoch(&self) -> i64 {
        self.state.lock().unwrap().now_epoch
    }

    fn local_tm(&self, _epoch: i64) -> Option<LocalTime> {
        Some(self.state.lock().unwrap().local_tm)
    }

    fn tz_offset_minutes(&self) -> (i32, LocalTime) {
        let st = self.state.lock().unwrap();
        (st.tz_min, st.local_tm)
    }

    fn mono_ns(&self) -> u64 {
        self.state.lock().unwrap().mono_ns
    }

    fn clock_synced(&self) -> bool {
        self.state.lock().unwrap().clock_synced
    }

    fn write_stdout(&self, text: &str) {
        self.state.lock().unwrap().stdout.push_str(text);
    }

    fn write_stderr(&self, text: &str) {
        self.state.lock().unwrap().stderr.push_str(text);
    }
}

fn sv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// Build a valid ZOAF v2 binary database in memory for testing.
fn build_zoaf_v2(records: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = Vec::new();
    for r in records {
        payload.extend_from_slice(r);
    }
    let crc = crc32_ieee(&payload);
    let mut out = Vec::with_capacity(28 + payload.len());
    out.extend_from_slice(b"ZOAF");
    out.extend_from_slice(&2u16.to_le_bytes()); // ver 2
    out.extend_from_slice(&0u16.to_le_bytes()); // flags 0
    out.extend_from_slice(&0u64.to_le_bytes()); // reserved/timestamp
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

fn zoaf_v2_cat_rec(cat_id: u8, app_id: u16, label: &str) -> Vec<u8> {
    let b = label.as_bytes();
    let mut r = vec![3u8, cat_id];
    r.extend_from_slice(&app_id.to_le_bytes());
    r.push(b.len() as u8);
    r.extend_from_slice(b);
    r
}

fn zoaf_v2_dom_rec(tid: u8, cat_id: u8, app_id: u16, dom: &str) -> Vec<u8> {
    let b = dom.as_bytes();
    let mut r = vec![1u8, tid, cat_id];
    r.extend_from_slice(&app_id.to_le_bytes());
    r.push(b.len() as u8);
    r.extend_from_slice(b);
    r
}

fn zoaf_v2_sig_rec(
    tid: u8,
    proto: u8,
    cat_id: u8,
    app_id: u16,
    sp: (u16, u16),
    dp: (u16, u16),
    name: &str,
    dict: &str,
    req: &str,
    host: &str,
) -> Vec<u8> {
    let mut r = vec![2u8, tid, proto, cat_id];
    r.extend_from_slice(&app_id.to_le_bytes());
    r.extend_from_slice(&sp.0.to_le_bytes());
    r.extend_from_slice(&sp.1.to_le_bytes());
    r.extend_from_slice(&dp.0.to_le_bytes());
    r.extend_from_slice(&dp.1.to_le_bytes());
    r.push(name.len() as u8);
    r.push(dict.len() as u8);
    r.push(req.len() as u8);
    r.push(host.len() as u8);
    r.extend_from_slice(name.as_bytes());
    r.extend_from_slice(dict.as_bytes());
    r.extend_from_slice(req.as_bytes());
    r.extend_from_slice(host.as_bytes());
    r
}

// =========================================================================
// Unit Tests
// =========================================================================

#[test]
fn test_mac_schedule_dscp_ports_and_ctmark() {
    assert_eq!(parse_mac_str("aa:bb:cc:dd:ee:01"), Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]));
    assert_eq!(parse_mac_str("00:00:00:00:00:00"), None); // all-zero rejected
    assert_eq!(parse_mac_str("01:00:5e:00:00:01"), None); // multicast rejected
    assert_eq!(parse_mac_str("gg:bb:cc:dd:ee:01"), None);
    assert_eq!(format_mac_str(&[0x02, 0xab, 0xcd, 0xef, 0x00, 0x09]), "02:ab:cd:ef:00:09");

    assert_eq!(parse_hhmm_minutes("00:00", 1), Some(0));
    assert_eq!(parse_hhmm_minutes("24:00", 0), Some(1440));
    assert_eq!(parse_hhmm_minutes("23:59", 0), Some(1439));
    assert_eq!(parse_hhmm_minutes("24:01", 0), None);
    assert_eq!(parse_hhmm_minutes("25:00", 0), None);

    assert_eq!(parse_weekdays_mask("all"), 0x7f);
    assert_eq!(parse_weekdays_mask("weekdays"), 0x3e);
    assert_eq!(parse_weekdays_mask("weekend"), 0x41);
    assert_eq!(parse_weekdays_mask("mon,wed,fri"), (1 << 1) | (1 << 3) | (1 << 5));
    assert_eq!(parse_weekdays_mask("7"), 1);

    // Cross-midnight window: Mon..Fri 23:00 -> 07:00
    assert!(time_window_is_active(0x3e, 23 * 60, 7 * 60, 1, 23 * 60 + 30)); // Mon 23:30
    assert!(time_window_is_active(0x3e, 23 * 60, 7 * 60, 6, 6 * 60 + 59));  // Sat 06:59 (prev=Fri)
    assert!(!time_window_is_active(0x3e, 23 * 60, 7 * 60, 6, 23 * 60 + 30)); // Sat 23:30
    assert!(!time_window_is_active(0x3e, 23 * 60, 7 * 60, 0, 6 * 60));       // Sun 06:00 (prev=Sat)

    assert_eq!(format_port_spec("80, 443, 8000-8010"), Some(("80, 443, 8000-8010".into(), false, true)));
    assert_eq!(format_port_spec("!= 53"), Some(("53".into(), true, false)));
    assert_eq!(format_port_spec("8080-8080"), Some(("8080".into(), false, false)));
    assert_eq!(format_port_spec("9000-8000"), None);
    assert_eq!(format_port_spec("0"), None);

    assert_eq!(format_dscp("EF"), Some("ef".into()));
    assert_eq!(format_dscp("!= 0x2e"), Some("!= 0x2e".into()));
    assert_eq!(format_dscp("46"), Some("46".into()));
    assert_eq!(format_dscp("64"), None);

    assert!(valid_nft_addr_expr("192.168.1.0/24", false));
    assert!(!valid_nft_addr_expr("192.168.1.0/24", true));
    assert!(valid_nft_addr_expr("2001:db8::/32", true));
    assert!(valid_nft_addr_expr("::1/::ffff", true));
    assert!(valid_nft_addr_expr("@zte_game4", false));

    assert_eq!(rule_target_ctmark("exempt"), 0x5351_00c8);
    assert_eq!(rule_target_ctmark("game"), 0x5351_28d1);
    assert_eq!(rule_target_ctmark("bt"), 0x5351_38e7);
    assert_eq!(rule_target_ctmark("bulk"), 0x5351_3ce6);
    assert_eq!(rule_target_ctmark("q6"), 0x5351_04d6);
    assert_eq!(rule_target_ctmark("q1"), 0x5351_00d1);

    assert_eq!(decode_sqm_ct_mark(0x5351_4d02), (2, "pinned"));
    assert_eq!(decode_sqm_ct_mark(0x5351_28d1), (1, "pinned"));
    assert_eq!(decode_sqm_ct_mark(0x5351_18c3), (3, "sni"));
    assert_eq!(decode_sqm_ct_mark(0x5351_20c1), (1, "oaf_sig"));
    assert_eq!(decode_sqm_ct_mark(0x5351_0001), (1, "observing"));
    assert_eq!(decode_sqm_ct_mark(0), (4, "default"));
}

#[test]
fn test_sqm_cmd_chunking_48k() {
    let tmp = TempRoot::new("chunk");
    let io = MockCtlIo::new(&tmp.dir);

    // Build a >60 KiB batch of valid newline-terminated commands
    let mut big = String::new();
    for i in 0..2000 {
        big.push_str(&format!("domain add app{i}.example.com q3 @0:6:5001\n"));
    }
    assert!(big.len() > 60_000);
    io.sqm_cmd(&big).unwrap();

    let cmds = io.state.lock().unwrap().sqm_cmds.clone();
    assert!(cmds.len() >= 2, "expected >=2 chunks, got {}", cmds.len());
    for c in &cmds {
        assert!(c.len() <= 49_152);
        assert!(c.ends_with('\n'));
    }
    assert_eq!(cmds.concat(), big);

    // Single unbroken line > 48 KiB must fail with E2BIG
    let huge_line = "a".repeat(50_000);
    assert_eq!(io.sqm_cmd(&huge_line), Err(E2BIG));
}

#[test]
fn test_zoaf_v2_binary_custom_oaf_and_catalog() {
    assert_eq!(sanitize_app_display_name("自定义 · 微信_app1002", 55), "微信");
    assert_eq!(sanitize_app_display_name("自定义-测试应用-app99", 55), "测试应用");
    assert_eq!(sanitize_app_display_name("   ", 55), "网络应用");
    assert_eq!(oaf_cat_name(1), "游戏对战");
    assert_eq!(oaf_cat_name(11), "P2P雷区");

    // Multi-byte hex + mask + negative offset skip
    let (norm, all_neg) = normalize_custom_dict("-4:aa|0x00:1603/ff0f|0x10:ab").unwrap();
    assert!(!all_neg);
    assert_eq!(norm, "00:16|01:03/0f|10:ab");

    // Build ZOAF v2 binary DB
    let db = build_zoaf_v2(&[
        zoaf_v2_cat_rec(5, 5101, "微信"),
        zoaf_v2_cat_rec(4, 5203, "哔哩哔哩"),
        zoaf_v2_dom_rec(2, 5, 5101, "weixin.qq.com"),
        zoaf_v2_dom_rec(4, 4, 5203, "*.bilivideo.com"),
        zoaf_v2_sig_rec(8, 17, 1, 5001, (0, 0), (10000, 10050), "lolm", "00:12", "", ""),
    ]);

    // Valid ZOAF v2 lookup via zte-sqm-engine ZoafDb
    let parsed_db = ZoafDb::from_bytes(&db).unwrap();
    assert_eq!(parsed_db.lookup_app(5101), Some((5, false, "微信")));
    assert_eq!(parsed_db.lookup_domain("sub.weixin.qq.com").unwrap().app_id, 5101);

    // Corrupted CRC must fail with BadCrc -> EBADMSG
    let mut bad_db = db.clone();
    *bad_db.last_mut().unwrap() ^= 0xff;
    let err = ZoafDb::from_bytes(&bad_db).unwrap_err();
    assert!(matches!(err, OafError::BadCrc { .. }));
    assert_eq!(oaf_error_to_errno(err), EBADMSG);

    // Full build via temp sysroot with both oaf.db and custom_oaf.cfg
    let tmp = TempRoot::new("oaf");
    tmp.write(ZTE_OAF_DB_DEFAULT_PATH, &db);
    tmp.write(
        ZTE_CUSTOM_OAF_DEFAULT_PATH,
        concat!(
            "#class 游戏对战 @game\n",
            "5005 自建帕鲁服务器:[udp;;8211;;;] @game\n",
            "#class 影音流媒 @q3\n",
            "家庭NAS影院:[tcp;;8096,8920;emby.lan;;,tcp;;9999;;;ignore=1] @q3\n",
            "domain mycdn.example.net @bulk 高速下载·自建镜像\n",
            "sig mysig tcp 0 443 00:1603 @q2 /api test.example.org #社交通讯·内部IM\n"
        )
        .as_bytes(),
    );

    let io = MockCtlIo::new(&tmp.dir);
    let mut kcmd = String::new();
    let mut dns = String::new();
    let stats = oaf_build_sqm_cmds(&io, None, true, None, true, &mut kcmd, Some(&mut dns)).unwrap();
    assert_eq!(stats.db_domains, 2);
    assert_eq!(stats.db_sigs, 1);
    assert_eq!(stats.custom_domains, 1);
    assert_eq!(stats.custom_sigs, 4); // 1 (8211) + 2 (8096,8920; 9999 ignored!) + 1 (mysig)
    assert!(kcmd.starts_with("oaf begin\n"));
    assert!(kcmd.ends_with("oaf commit\n"));
    assert!(kcmd.contains("domain add weixin.qq.com q2 @0:5:5101\n"));
    assert!(kcmd.contains("sig add c5005_0 udp 0 8211 - game - - @1:1:5005\n"));
    assert!(kcmd.contains("domain add mycdn.example.net bulk @1:9:50001\n"));
    assert!(!kcmd.contains("9999")); // ignore=1 subspec dropped
    assert!(dns.contains("nftset=/weixin.qq.com/4#inet#zte_sqm#zte_q24,6#inet#zte_sqm#zte_q26\n"));
    assert!(dns.contains("nftset=/mycdn.example.net/4#inet#zte_sqm#zte_bulk4,6#inet#zte_sqm#zte_bulk6\n"));
    assert!(!dns.contains("bilivideo.com")); // wildcard skipped for dnsmasq nftset

    // Verify tmpfs catalog files written & parseable JSON
    assert!(tmp.path(ZTE_SQM_APPS_MAP_PATH).exists());
    let apps_json = fs::read_to_string(tmp.path(ZTE_SQM_APPS_JSON_PATH)).unwrap();
    let parsed = JParser::parse(&apps_json).unwrap();
    assert_eq!(parsed.get("categories").get("1").as_str(), "游戏对战");
    assert_eq!(parsed.get("apps").get("5101").get("name").as_str(), "微信");
    assert_eq!(parsed.get("apps").get("5005").get("name").as_str(), "自建帕鲁服务器");

    // Verify OafCatalog::load_tmpfs + resolve_label
    let loaded = load_oaf_catalog_tmpfs(&io);
    let r1 = loaded.resolve_label(5101, 0, None);
    assert_eq!(
        (r1.cat_id, r1.is_custom, r1.app_name.as_str(), r1.full_label.as_str()),
        (5, false, "微信", "社交通讯 · 微信")
    );
    let r2 = loaded.resolve_label(8, 0, None);
    assert_eq!((r2.cat_id, r2.app_name.as_str()), (1, "王者荣耀"));
}

#[test]
fn test_zbh_history_delta_and_rtcless_ntp_guard() {
    assert_eq!(parse_ymd("2026-06-15"), Some(2026_0615));
    assert_eq!(parse_ymd("2024-02-29"), Some(2024_0229));
    assert_eq!(parse_ymd("2025-02-29"), None);
    assert_eq!(prev_ymd(2026_0301), 2026_0228);
    assert_eq!(prev_ymd(2024_0301), 2024_0229);
    assert_eq!(prev_ymd(2026_0101), 2025_1231);
    assert_eq!(format_ymd(2026_0615), "2026-06-15");

    // Encode/decode roundtrip + CRC verification
    let mut m = HistMac::default();
    m.mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    m.ipv4_be = u32::from_ne_bytes([192, 168, 100, 10]);
    m.hostname = "iPad-Pro".to_string();
    m.rx_bytes = 2_000_000;
    m.tx_bytes = 500_000;
    m.rx_pkts = 1500;
    m.tx_pkts = 800;
    m.slot_bytes[28] = 2_500_000;
    m.apps[0] = zte_npu_sqm_mac_app {
        cat_id: 5,
        queue: 2,
        app_id: 5101,
        hits: 42,
        active_sec: 120,
        pad: 0,
        bytes: 1_200_000,
    };
    let tbl = HistTable {
        date_ymd: 2026_0615,
        updated_ts: 1_781_505_000,
        entries: vec![m],
    };
    let raw = encode_zbh_v3(&tbl);
    let dec = decode_zbh(&raw).unwrap();
    assert_eq!(dec.date_ymd, 2026_0615);
    assert_eq!(dec.entries.len(), 1);
    assert_eq!(dec.entries[0].hostname, "iPad-Pro");
    assert_eq!(dec.entries[0].rx_bytes, 2_000_000);
    assert_eq!(dec.entries[0].slot_bytes[28], 2_500_000);
    assert_eq!(dec.entries[0].apps[0].active_sec, 120);

    let mut bad_raw = raw.clone();
    bad_raw[10] ^= 1;
    assert!(matches!(decode_zbh(&bad_raw), Err(ZbhError::BadCrc { .. })));

    // Monotonic delta test
    let mut live = zte_npu_sqm_mac_rec::default();
    live.mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    live.rx_bytes = 2_500_000;
    live.tx_bytes = 600_000;
    live.slot_bytes[28] = 3_100_000;
    live.apps[0] = zte_npu_sqm_mac_app {
        cat_id: 5,
        queue: 2,
        app_id: 5101,
        hits: 50,
        active_sec: 150,
        pad: 0,
        bytes: 1_500_000,
    };
    let (delta, tot) = hist_compute_live_delta(&[live], Some(&dec), 2026_0615, |_| None);
    assert_eq!(tot, 600_000);
    assert_eq!(delta.entries[0].rx_bytes, 500_000);
    assert_eq!(delta.entries[0].tx_bytes, 100_000);
    assert_eq!(delta.entries[0].apps[0].bytes, 300_000);
    assert_eq!(delta.entries[0].apps[0].active_sec, 30);

    // RTC-less NTP guard: unsynced clock must NOT write or prune!
    let tmp = TempRoot::new("hist_ntp");
    let io = MockCtlIo::new(&tmp.dir);
    assert_eq!(SQM_HIST_NTP_MARKER, "/var/run/sqm-npu-time-synced");
    {
        let mut st = io.state.lock().unwrap();
        st.clock_synced = false;
        st.mac_snap_meta = Some(zte_npu_sqm_mac_snap_req::default());
        st.mac_recs.push(live);
    }
    let wrote = hist_flush_live(&io, &[live], None, None, true).unwrap();
    assert!(!wrote, "unsynced clock must never flush .zbh");
    assert!(!tmp.path(&format!("{SQM_HIST_DIR_PATH}/2026-06-15.zbh")).exists());

    // Now sync clock + test `--if-active` flag gate!
    io.state.lock().unwrap().clock_synced = true;
    let rc_skip = run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "hist-flush", "--force", "--if-active"]));
    assert_eq!(rc_skip, 0);
    let out_skip = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(out_skip.get("ok").as_bool(), true);
    assert_eq!(out_skip.get("flushed").as_bool(), false);

    // Create flag file -> now `--if-active` flushes!
    tmp.write(SQM_HIST_FLAG_PATH, b"360 30\n");
    let rc_ok = run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "hist-flush", "--force", "--if-active"]));
    assert_eq!(rc_ok, 0);
    let out_ok = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(out_ok.get("ok").as_bool(), true);
    assert_eq!(out_ok.get("flushed").as_bool(), true);
    assert!(tmp.path(&format!("{SQM_HIST_DIR_PATH}/2026-06-15.zbh")).exists());

    // hist-clear all deletes file and sends kernel mac-stats clear all
    let rc_clr = run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "hist-clear", "all"]));
    assert_eq!(rc_clr, 0);
    let out_clr = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(out_clr.get("deleted_files").as_f64() as u32, 1);
    assert_eq!(out_clr.get("cleared_live").as_bool(), true);
    assert!(io
        .state
        .lock()
        .unwrap()
        .sqm_cmds
        .iter()
        .any(|c| c == "mac-stats clear all\n"));
}

#[test]
fn test_companion_port_and_topology_discovery() {
    let tmp = TempRoot::new("topo");
    for dev in ["eth0", "lan1", "pon"] {
        let drv_dir = tmp.path(&format!("/sys/class/net/{dev}/device"));
        fs::create_dir_all(&drv_dir).unwrap();
        let drv_name = if dev == "pon" {
            "../../../zx279133-pon"
        } else {
            "../../../zx279133-eth"
        };
        symlink(drv_name, drv_dir.join("driver")).unwrap();
    }
    fs::create_dir_all(tmp.path("/sys/class/net/lan1/brport")).unwrap();
    tmp.write("/proc/device-tree/soc/ethernet@19000000/zte,companion-lan", b"\x00\x00\x00\x12");
    tmp.write("/proc/device-tree/soc/ethernet@19000000/label", b"eth0\0");
    tmp.write(
        "/etc/config/firewall",
        b"config zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    );
    tmp.write(
        "/etc/config/network",
        b"config interface 'wan'\n\toption device 'pon'\n\toption proto 'pppoe'\n",
    );

    let io = MockCtlIo::new(&tmp.dir);
    assert!(is_companion_internal_port(&io, "eth0"));
    assert!(is_companion_internal_port(&io, "eth0.2"));
    assert!(is_companion_internal_port(&io, "mini-olt"));
    assert!(is_companion_internal_port(&io, "fttr0"));
    assert!(!is_companion_internal_port(&io, "lan1"));
    assert!(!sqm_is_direct_eth_port(&io, "eth0"));
    assert!(sqm_is_direct_eth_port(&io, "lan1"));

    let wreq = collect_wan_phys_ports(&io);
    assert_eq!(wreq.count, 1);
    assert_eq!(cstr_from_buf(&wreq.ifnames[0]), "pon");

    let lan_ports = collect_lan_shaper_ports(&io, "pon", &wreq);
    assert_eq!(lan_ports, vec!["lan1".to_string()]);
}

#[test]
fn test_mac_policy_collection_nft_table_and_signature() {
    let uci_text = r#"
config wan 'wan'
	option enabled '1'
	option profile 'smart'
	option preset_wifi_calling '1'
	option preset_cloud_gaming '1'
	option enable_dns_sets '1'

config mac_policy 'kid_block'
	option enabled '1'
	option name '儿童平板'
	option mac 'aa:bb:cc:dd:ee:01'
	option mode 'block'
	option weekdays 'all'
	option start_time '00:00'
	option end_time '24:00'

config mac_policy 'vip_pc'
	option enabled '1'
	option name '游戏PC'
	option mac 'aa:bb:cc:dd:ee:02'
	option mode 'vip'
	option target_queue '1'
	option weekdays 'all'
	option start_time '00:00'
	option end_time '24:00'

config mac_policy 'l7_quota'
	option enabled '1'
	option name '视频限额'
	option mac 'aa:bb:cc:dd:ee:03'
	option mode 'block'
	option cats '4'
	option apps '5203'
	option quota_min '60'
	option block_doh '1'

config rule 'r_custom'
	option enabled '1'
	option name 'MyGame'
	option family 'ipv4'
	option proto 'udp'
	option dst_port '7000-7010'
	option target 'game'
"#;
    let doc = UciDoc::parse(uci_text);
    let pols = collect_uci_mac_policies(&doc, 1, 14 * 60);
    assert_eq!(pols.len(), 3);
    assert!(pols[2].has_l7_or_quota);
    assert_eq!(pols[2].flags, 0x18); // quic_fallback default true (cat/app set) | block_doh

    let mut kline = String::new();
    emit_kernel_mac_policy_line(&mut kline, &pols[2]);
    assert_eq!(
        kline,
        "mac-policy add aa:bb:cc:dd:ee:03 block 0x7f 0 1440 0 0 0x10 5203 60 0 0x18\n"
    );

    let (eff, has_block) = dedup_effective_mac_policies(&pols);
    assert!(has_block);
    let arps = vec![ArpEntry {
        ip: "192.168.100.10".into(),
        mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
    }];
    let leases = vec![LeaseEntry {
        expiry: 1765890000,
        mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
        ip: "192.168.100.10".into(),
        hostname: "iPad".into(),
    }];
    let (nh_sum, nh_xor) = compute_blocked_neigh_sig(&eff, &arps, &leases, &[]);
    assert_ne!(nh_sum, 0);
    let sig = build_mac_guard_sig(480, nh_sum, nh_xor, &eff, &pols);
    assert!(sig.starts_with("tz=480;nh="));

    let mut errs = String::new();
    let wan = doc.find_named(Some("wan"), Some("wan"));
    let nft = build_nft_table(Some(&doc), wan, true, &eff, &arps, &leases, &[], &mut |m| {
        errs.push_str(m)
    });
    assert!(errs.is_empty());
    assert!(nft.contains("table inet zte_sqm"));
    assert!(nft.contains("chain mac_guard"));
    assert!(nft.contains("chain classify"));
    assert!(nft.contains("comment \"SQM_RULE:WiFi_Calling\""));
    assert!(nft.contains("comment \"SQM_RULE:MyGame\""));
    assert!(nft.contains("add element inet zte_sqm zte_mac_block { aa:bb:cc:dd:ee:01 }"));
    assert!(nft.contains("add element inet zte_sqm zte_block_ip4 { 192.168.100.10 }"));
    assert!(nft.contains("add element inet zte_sqm zte_mac_vip { aa:bb:cc:dd:ee:02 }"));
    assert!(nft.contains("add element inet zte_sqm zte_mac_noquic { aa:bb:cc:dd:ee:03 }"));
    assert!(nft.contains("add element inet zte_sqm zte_mac_nodoh { aa:bb:cc:dd:ee:03 }"));
}

#[test]
fn test_end_to_end_status_and_mac_snap_json_schemas() {
    let tmp = TempRoot::new("json_views");
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\toption wan_weights '245760 65536 65536 16384 16384 16384 4096 1536'\n\nconfig app_limit 'al_all_a5101'\n\toption enabled '1'\n\toption app_id '5101'\n\toption cat_id '5'\n\toption up_kbps '1000'\n\toption down_kbps '2000'\n",
    );
    tmp.write(
        "/var/run/sqm-npu-autorate.state",
        b"running=1 state=cruise load_pct=42 ul_load_pct=30 dl_load_pct=42 ach_kbps=850000 ul_kbps=45000 dl_kbps=850000 rtt_ms=12.3 base_ms=10.1 delta_ms=2.2 ul_qlen=1 dl_qlen=2 seddr=1\n",
    );
    tmp.write(ZTE_SQM_APPS_MAP_PATH, b"5101\t5\t0\t\xe5\xbe\xae\xe4\xbf\xa1\n");
    tmp.write("/tmp/dhcp.leases", b"1790000000 aa:bb:cc:dd:ee:01 192.168.100.10 iPhone-16 *\n");
    tmp.write("/proc/net/arp", b"IP address HW type Flags HW address Mask Device\n192.168.100.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n");

    let io = MockCtlIo::new(&tmp.dir);
    {
        let mut st = io.state.lock().unwrap();
        let mut qst = zte_npu_qos_status::default();
        qst.version = ZTE_NPU_CTL_VERSION;
        qst.flags = ZTE_NPU_QOS_F_SQM_ENABLED
            | ZTE_NPU_QOS_F_POLICE_ENABLED
            | ZTE_NPU_QOS_F_QUEUE_SPLIT;
        qst.seddr_mb = 32;
        qst.plcr_buckets = 2028;
        qst.shaper_count = 1;
        let mut sh = zte_npu_qos_shaper_entry::default();
        copy_str_to_buf(&mut sh.ifname, "pon");
        sh.queue = 8;
        sh.applied = 1;
        sh.rate_kbps = 50000;
        sh.cap_raw = 50000;
        qst.shapers[0] = sh;
        qst.sched_count = 1;
        let mut sc = zte_npu_qos_sched_entry::default();
        copy_str_to_buf(&mut sc.ifname, "pon");
        sc.strict_queue = 0;
        sc.weights = [245760, 65536, 65536, 16384, 16384, 16384, 4096, 1536];
        qst.scheds[0] = sc;
        st.qos_status = Some(qst);

        let mut snap = zte_npu_sqm_snap_req::default();
        snap.enabled = 1;
        snap.policy_gen = 7;
        copy_str_to_buf(&mut snap.wan_dev, "pon");
        snap.queues[1].flows = 5;
        snap.queues[1].pkts = 1234;
        snap.queues[1].bytes = 987654;
        st.sqm_snap = Some(snap);

        let mut ah = zte_npu_sqm_app_hit::default();
        ah.kind = 0;
        ah.queue = 2;
        ah.app_id = 5101;
        ah.hits = 19;
        st.snap_hits.push(ah);

        let mut fc = zte_npu_sqm_flow_cap_entry::default();
        fc.id = 3;
        fc.scope = 1;
        fc.has_peer = 2; // any_lan
        fc.app_id = 5101;
        fc.cat_id = 5;
        fc.up_kbps = 1000;
        fc.down_kbps = 2000;
        fc.flows = 4;
        st.snap_fcaps.push(fc);

        let mut cl = zte_npu_clients_resp::default();
        cl.count = 1;
        cl.entries[0] = zte_npu_client_entry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            slot: 0,
            programmed: 1,
            error: 0,
            burst_bytes: 65536,
            upload_bps: 125_000,   // 1000 kbps
            download_bps: 250_000, // 2000 kbps
        };
        st.clients_resp = Some(cl);

        // MAC snap data
        st.mac_snap_meta = Some(zte_npu_sqm_mac_snap_req {
            version: ZTE_NPU_CTL_VERSION,
            tz_offset_min: 480,
            cur_slot: 29,
            cur_wday: 1,
            cur_min_of_day: 870,
            ..Default::default()
        });
        let mut mr = zte_npu_sqm_mac_rec::default();
        mr.mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        mr.policy_state = 3; // vip
        mr.ipv4_be = u32::from_ne_bytes([192, 168, 100, 10]);
        mr.rx_bytes = 500_000;
        mr.tx_bytes = 100_000;
        mr.slot_bytes[29] = 600_000;
        mr.apps[0] = zte_npu_sqm_mac_app {
            cat_id: 5,
            queue: 2,
            app_id: 5101,
            hits: 15,
            active_sec: 45,
            pad: 0,
            bytes: 400_000,
        };
        st.mac_recs.push(mr);

        let mut audit = zte_npu_sqm_audit_rec::default();
        audit.age_sec = 5;
        audit.mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        audit.event = 2; // app_limit
        audit.cat_id = 5;
        audit.app_id = 5101;
        audit.bytes_or_lim = 2000;
        st.mac_audits.push(audit);
    }

    // 1. status JSON (also check default subcommand when only argv[0] provided)
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl"])), 0);
    let status_j = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(status_j.get("available").as_bool(), true);
    assert_eq!(status_j.get("experimental_sqm").as_str(), "Y");
    assert_eq!(status_j.get("queue_split").as_bool(), true);
    assert_eq!(status_j.get("config").get("policy_gen").as_f64() as u32, 7);
    assert_eq!(status_j.get("config").get("strict_q0").as_bool(), true);
    assert_eq!(status_j.get("autorate").get("running").as_bool(), true);
    assert_eq!(status_j.get("autorate").get("state").as_str(), "cruise");
    assert_eq!(status_j.get("queues").as_arr().len(), 8);
    assert_eq!(status_j.get("shapers").as_arr()[0].get("queue").as_str(), "port");
    assert!(status_j.get("shapers").as_arr()[0].get("applied").as_bool());
    assert!(!status_j.get("shapers").as_arr()[0].get("uncertain").as_bool());
    assert!(!status_j.get("config").as_obj().contains_key("effective_upload"));
    assert_eq!(status_j.get("host_limits").as_arr()[0].get("up_kbps").as_f64() as u64, 1000);
    assert_eq!(status_j.get("app_limits").as_arr()[0].get("flows").as_f64() as u32, 4);
    assert_eq!(status_j.get("app_hits").as_arr()[0].get("name").as_str(), "社交通讯 · 微信");

    // 2. mac-snap JSON (consumed by status/apps.js & zte_apps_card.lua)
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "mac-snap"])), 0);
    let mac_j = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(mac_j.get("available").as_bool(), true);
    assert_eq!(mac_j.get("categories").as_arr().len(), 13);
    let c0 = &mac_j.get("clients").as_arr()[0];
    assert_eq!(c0.get("mac").as_str(), "aa:bb:cc:dd:ee:01");
    assert_eq!(c0.get("hostname").as_str(), "iPhone-16");
    assert_eq!(c0.get("policy").as_str(), "vip");
    assert_eq!(c0.get("slots").as_arr().len(), 48);
    // 400KB微信 + 200KB synthetic uncategorized remainder = 2 apps
    let apps = c0.get("apps").as_arr();
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0].get("app_name").as_str(), "微信");
    assert_eq!(apps[1].get("app_id").as_f64() as u32, 0);
    assert_eq!(apps[1].get("bytes").as_f64() as u64, 200_000);
    assert_eq!(mac_j.get("audit").as_arr()[0].get("event").as_str(), "app_limit");
    assert_eq!(mac_j.get("history").get("today").as_str(), "2026-06-15");
}

#[test]
fn test_end_to_end_connections_join_and_deltas() {
    let tmp = TempRoot::new("conns");
    tmp.write(
        "/proc/net/nf_conntrack",
        b"ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.100.10 dst=1.2.3.4 sport=54321 dport=443 packets=100 bytes=50000 src=1.2.3.4 dst=192.168.100.10 sport=443 dport=54321 packets=200 bytes=250000 [HW_OFFLOAD] mark=1397823681 use=2\n",
    );
    let io = MockCtlIo::new(&tmp.dir);
    {
        let mut st = io.state.lock().unwrap();
        let src = [192, 168, 100, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let dst = [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let key = build_npu_tuple_key(false, IPPROTO_TCP as u8, &src, &dst, 54321, 443);
        st.flows.push(zte_npu_flow_record {
            key,
            flags: ZTE_NPU_FLOW_F_IN_DDR
                | ZTE_NPU_FLOW_F_HAS_STAT
                | ZTE_NPU_FLOW_F_POLICE_SET
                | ZTE_NPU_FLOW_F_STAT_SHARED,
            queue: 2,
            meter_bucket: 7,
            packets: 999,
            bytes: 999999,
        });
        st.total_ddr = 1;
        st.sqm_snap = Some(zte_npu_sqm_snap_req::default());
        st.clients_resp = Some(zte_npu_clients_resp::default());
    }

    // First poll saves baseline in /tmp/sqm-npu-conn.prev
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "connections"])), 0);
    let c1 = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(c1.get("total").as_f64() as u32, 1);
    assert_eq!(c1.get("hw_ddr").as_f64() as u32, 1);
    let item1 = &c1.get("connections").as_arr()[0];
    assert_eq!(item1.get("hw").as_str(), "ddr");
    assert_eq!(item1.get("meter").as_f64() as i32, 7);
    assert_eq!(item1.get("stat_scope").as_str(), "group");

    // Advance clock 1 second and increase conntrack bytes by +125000 B (= 1000 kbps) down
    io.state.lock().unwrap().mono_ns += 1_000_000_000;
    tmp.write(
        "/proc/net/nf_conntrack",
        b"ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.100.10 dst=1.2.3.4 sport=54321 dport=443 packets=110 bytes=62500 src=1.2.3.4 dst=192.168.100.10 sport=443 dport=54321 packets=300 bytes=375000 [HW_OFFLOAD] mark=1397823681 use=2\n",
    );
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "connections"])), 0);
    let c2 = JParser::parse(&io.take_stdout()).unwrap();
    let item2 = &c2.get("connections").as_arr()[0];
    assert_eq!(item2.get("up_kbps").as_f64() as u64, 100);
    assert_eq!(item2.get("down_kbps").as_f64() as u64, 1000);
    assert_eq!(item2.get("kbps").as_f64() as u64, 1100);
    assert_eq!(item2.get("pps").as_f64() as u64, 110);
}

#[test]
fn test_end_to_end_apply_sync_stop_and_cli_commands() {
    let tmp = TempRoot::new("apply");
    let pon_drv = tmp.path("/sys/class/net/pon/device");
    fs::create_dir_all(&pon_drv).unwrap();
    symlink("../../../zx279133-pon", pon_drv.join("driver")).unwrap();
    let lan_drv = tmp.path("/sys/class/net/lan1/device");
    fs::create_dir_all(&lan_drv).unwrap();
    symlink("../../../zx279133-eth", lan_drv.join("driver")).unwrap();
    fs::create_dir_all(tmp.path("/sys/class/net/lan1/brport")).unwrap();

    tmp.write(
        "/etc/config/firewall",
        b"config zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    );
    tmp.write(
        "/etc/config/network",
        b"config interface 'wan'\n\toption device 'pon'\n\toption proto 'dhcp'\n",
    );
    tmp.write(
        "/etc/config/sqm-npu",
        concat!(
            "config wan 'wan'\n",
            "\toption enabled '1'\n",
            "\toption profile 'smart'\n",
            "\toption upload '50000'\n",
            "\toption download '500000'\n",
            "\toption autorate '1'\n",
            "\tlist whitelist_ip '192.168.100.5/32'\n",
            "\nconfig mac_policy 'p1'\n",
            "\toption enabled '1'\n",
            "\toption mac 'aa:bb:cc:dd:ee:01'\n",
            "\toption mode 'low'\n",
            "\toption up_kbps '500'\n",
            "\toption down_kbps '1000'\n",
        )
        .as_bytes(),
    );

    let io = MockCtlIo::new(&tmp.dir);
    io.state.lock().unwrap().qos_status = Some(zte_npu_qos_status::default());
    io.state.lock().unwrap().sqm_snap = Some(zte_npu_sqm_snap_req::default());
    io.state.lock().unwrap().clients_resp = Some(zte_npu_clients_resp::default());

    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);

    {
        let st = io.state.lock().unwrap();
        assert_eq!(st.wan_syncs, 1);
        // Verify shaper + sched + flags applied
        assert!(st.qos_ops.iter().any(|o| o.op == ZTE_NPU_QOS_OP_SET_SHAPER && o.rate_kbps == 50000));
        assert!(st.qos_ops.iter().any(|o| o.op == ZTE_NPU_QOS_OP_SET_SHAPER && o.rate_kbps == 500000));
        assert!(st.qos_ops.iter().any(|o| o.op == ZTE_NPU_QOS_OP_SET_SCHED));
        assert!(st.qos_ops.iter().any(|o| {
            o.op == ZTE_NPU_QOS_OP_SET_FLAGS
                && (o.flags_val & (ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED))
                    == (ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED)
        }));
        // Verify SQM_CMD batch contains config + whitelist + mac-policy + enable 1
        let all_cmds = st.sqm_cmds.concat();
        assert!(all_cmds.contains("config wan_dev=pon enabled=0"));
        assert!(all_cmds.contains("whitelist add 192.168.100.5/32\n"));
        assert!(all_cmds.contains("mac-policy add aa:bb:cc:dd:ee:01 low"));
        assert!(all_cmds.contains("enable 1\n"));
        // Verify atomic nft apply
        assert!(st
            .piped_cmds
            .iter()
            .any(|(av, body)| av[0] == "/usr/sbin/nft" && body.contains("table inet zte_sqm")));
        // Verify low-mode MAC policer set in bytes/sec (500*125, 1000*125)
        assert!(st
            .client_ops
            .iter()
            .any(|c| c.mac == [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]
                && c.upload_bps == 62_500
                && c.download_bps == 125_000));
    }

    // Verify autorate args (13 lines) & runtime flags written
    let ar_args = fs::read_to_string(tmp.path("/var/run/sqm-npu-autorate.args")).unwrap();
    let ar_lines: Vec<&str> = ar_args.lines().collect();
    assert_eq!(ar_lines.len(), 13);
    assert_eq!(ar_lines[0], "pon");
    assert_eq!(ar_lines[1], "lan1");
    assert_eq!(ar_lines[2], "50000");
    assert_eq!(ar_lines[3], "500000");
    assert_eq!(ar_lines[4], "223.5.5.5 119.29.29.29 114.114.114.114");
    assert!(tmp.path("/var/run/sqm-npu-mac-guard.enable").exists());
    assert!(tmp.path(SQM_HIST_FLAG_PATH).exists());

    // sync-mac-policy without --force should be a zero-op (state sig cached!)
    let prev_nft_cnt = io.state.lock().unwrap().piped_cmds.len();
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "sync-mac-policy"])), 0);
    assert_eq!(io.state.lock().unwrap().piped_cmds.len(), prev_nft_cnt);

    // sync-mac-policy --force reapplies nft sets
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "sync-mac-policy", "--force"])),
        0
    );
    assert_eq!(io.state.lock().unwrap().piped_cmds.len(), prev_nft_cnt + 1);

    // CLI control subcommands & validation checks
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "unknown-cmd"])), 2);
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "set-weights", "1", "2", "3"])),
        2
    );
    assert_eq!(
        run_sqm_npu_ctl(
            &io,
            &sv(&[
                "sqm-npu-ctl", "set-weights", "245760", "65536", "65536", "16384", "16384",
                "16384", "4096", "1536", "1"
            ])
        ),
        0
    );
    assert_eq!(
        run_sqm_npu_ctl(
            &io,
            &sv(&[
                "sqm-npu-ctl", "flow-limit", "set", "flow", "tcp", "192.168.100.10", "any",
                "any", "443", "500", "2000", "600"
            ])
        ),
        0
    );
    assert_eq!(
        run_sqm_npu_ctl(
            &io,
            &sv(&["sqm-npu-ctl", "flow-limit", "set", "badscope", "tcp", "192.168.1.1", "any", "any", "any", "100", "100"])
        ),
        1
    );
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "app-limit", "set", "app:5101", "any", "500", "1000"])),
        0
    );
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "app-limit", "del", "cat:4", "any"])),
        0
    );
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "host-limit", "set", "aa:bb:cc:dd:ee:09", "1000", "5000"])),
        0
    );
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "whitelist-add", "10.0.0.0/8"])),
        0
    );
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "whitelist-add", "not-an-ip"])),
        1
    );
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "unlearn", "192.168.100.10"])),
        0
    );
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "reset-stats"])),
        0
    );
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "mac-clear", "aa:bb:cc:dd:ee:01"])),
        0
    );
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "mac-clear", "bad-mac"])),
        1
    );

    // Stop tears down flags & autorate args
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "stop"])), 0);
    assert!(!tmp.path("/var/run/sqm-npu-autorate.args").exists());
    assert!(!tmp.path(SQM_HIST_FLAG_PATH).exists());
    assert!(io
        .state
        .lock()
        .unwrap()
        .sqm_cmds
        .iter()
        .any(|c| c.contains("enable 0\n")));
    let _ = io.take_stderr();
    let _ = IPPROTO_UDP;
}

#[test]
fn test_oaf_v1_reload_and_balanced_mode() {
    // ZOAF v1 binary payload (kind 1 domain + kind 2 sig)
    let mut payload = Vec::new();
    // kind 1: tid=8 (game), dom="epicgames.com"
    let dom = b"epicgames.com";
    payload.push(1);
    payload.push(8);
    payload.push(dom.len() as u8);
    payload.extend_from_slice(dom);
    // kind 2: tid=10 (bt), proto=17 (udp), sp=0..0, dp=6881..6889, name="bt_udp"
    let nm = b"bt_udp";
    payload.push(2);
    payload.push(10);
    payload.push(17);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&6881u16.to_le_bytes());
    payload.extend_from_slice(&6889u16.to_le_bytes());
    payload.push(nm.len() as u8);
    payload.push(0);
    payload.push(0);
    payload.push(0);
    payload.extend_from_slice(nm);

    let crc = crc32_ieee(&payload);
    let mut v1_db = Vec::new();
    v1_db.extend_from_slice(b"ZOAF");
    v1_db.extend_from_slice(&1u16.to_le_bytes());
    v1_db.extend_from_slice(&0u16.to_le_bytes());
    v1_db.extend_from_slice(&0u64.to_le_bytes());
    v1_db.extend_from_slice(&2u32.to_le_bytes());
    v1_db.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    v1_db.extend_from_slice(&crc.to_le_bytes());
    v1_db.extend_from_slice(&payload);

    let tmp = TempRoot::new("oaf_reload");
    tmp.write(ZTE_OAF_DB_DEFAULT_PATH, &v1_db);
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\toption enable_oaf_sigs '1'\n\toption enable_dns_sets '1'\n",
    );

    let io = MockCtlIo::new(&tmp.dir);
    io.state.lock().unwrap().qos_status = Some(zte_npu_qos_status::default());
    io.state.lock().unwrap().sqm_snap = Some(zte_npu_sqm_snap_req::default());
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "oaf-reload"])), 0);
    let all_cmds = io.state.lock().unwrap().sqm_cmds.concat();
    assert!(all_cmds.starts_with("oaf begin\n"));
    assert!(all_cmds.ends_with("oaf commit\n"));
    assert!(all_cmds.contains("domain add epicgames.com game @0:1:0\n"));
    assert!(all_cmds.contains("sig add bt_udp udp 0 6881-6889 - bt - - @0:11:0\n"));
    let dns_conf = fs::read_to_string(tmp.path("/tmp/dnsmasq.d/sqm-npu-sets.conf")).unwrap();
    assert!(dns_conf.contains("nftset=/epicgames.com/4#inet#zte_sqm#zte_game4,6#inet#zte_sqm#zte_game6"));

    // Switch to balanced mode -> oaf-reload clears kernel rules atomically & removes dnsmasq sets
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\toption enabled '1'\n\toption profile 'balanced'\n",
    );
    io.state.lock().unwrap().sqm_cmds.clear();
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "oaf-reload"])), 0);
    assert_eq!(io.state.lock().unwrap().sqm_cmds.concat(), "oaf begin\noaf commit\n");
    assert!(!tmp.path("/tmp/dnsmasq.d/sqm-npu-sets.conf").exists());
}

#[test]
fn test_zbh_cross_midnight_rollover_range_and_selective_clear() {
    let tmp = TempRoot::new("midnight");
    let io = MockCtlIo::new(&tmp.dir);

    // Day 1: 2026-06-14 23:59:30 -> flush initial 100 KB
    let mut rec_a = zte_npu_sqm_mac_rec::default();
    rec_a.mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11];
    rec_a.rx_bytes = 100_000;
    rec_a.tx_bytes = 20_000;
    let mut rec_b = zte_npu_sqm_mac_rec::default();
    rec_b.mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x22];
    rec_b.rx_bytes = 80_000;
    rec_b.tx_bytes = 10_000;

    // Compute exact host-local epoch for 2026-06-14 23:59:30 regardless of test runner TZ
    // (2026-06-14 23:59:30 UTC == 1_781_481_570).
    let utc_235930 = 1_781_481_570i64;
    let lt_probe = LinuxCtlIo::new().local_tm(utc_235930).unwrap();
    let day_diff = (lt_probe.mday - 14) as i64;
    let tz_sec = day_diff * 86_400
        + (lt_probe.hour as i64 - 23) * 3_600
        + (lt_probe.min as i64 - 59) * 60
        + (lt_probe.sec as i64 - 30);
    let local_235930 = utc_235930 - tz_sec;

    {
        let mut st = io.state.lock().unwrap();
        st.now_epoch = local_235930;
        st.local_tm = LocalTime {
            sec: 30,
            min: 59,
            hour: 23,
            mday: 14,
            mon: 5,
            year: 126,
            wday: 0,
            yday: 164,
        };
        st.mac_snap_meta = Some(zte_npu_sqm_mac_snap_req::default());
        st.mac_recs = vec![rec_a, rec_b];
    }
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "hist-flush", "--force"])), 0);
    let _ = io.take_stdout();
    assert!(tmp.path(&format!("{SQM_HIST_DIR_PATH}/2026-06-14.zbh")).exists());

    // 60 seconds later -> 2026-06-15 00:00:30: small tail (+10 KB) attributes to 2026-06-14!
    rec_a.rx_bytes += 10_000;
    {
        let mut st = io.state.lock().unwrap();
        st.now_epoch += 60;
        st.local_tm = LocalTime {
            sec: 30,
            min: 0,
            hour: 0,
            mday: 15,
            mon: 5,
            year: 126,
            wday: 1,
            yday: 165,
        };
        st.mac_recs = vec![rec_a, rec_b];
    }
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "hist-flush", "--quiet"])), 0);
    assert!(io.take_stdout().is_empty()); // --quiet suppresses JSON
    let yday_tbl = decode_zbh(&fs::read(tmp.path(&format!("{SQM_HIST_DIR_PATH}/2026-06-14.zbh"))).unwrap()).unwrap();
    let ma = yday_tbl.entries.iter().find(|e| e.mac == rec_a.mac).unwrap();
    assert_eq!(ma.rx_bytes, 110_000);
    assert!(!tmp.path(&format!("{SQM_HIST_DIR_PATH}/2026-06-15.zbh")).exists());

    // Later on 2026-06-15 10:00:30 -> new +200 KB traffic writes 2026-06-15.zbh
    rec_a.rx_bytes += 200_000;
    rec_b.rx_bytes += 150_000;
    {
        let mut st = io.state.lock().unwrap();
        st.now_epoch += 36_000;
        st.local_tm.hour = 10;
        st.mac_recs = vec![rec_a, rec_b];
    }
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "hist-flush", "--force"])), 0);
    let _ = io.take_stdout();
    assert!(tmp.path(&format!("{SQM_HIST_DIR_PATH}/2026-06-15.zbh")).exists());

    // Multi-day mac-snap query aggregates both days
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "mac-snap", "2026-06-14", "2026-06-15"])),
        0
    );
    let snap_j = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(snap_j.get("history").get("range_start").as_str(), "2026-06-14");
    assert_eq!(snap_j.get("history").get("range_end").as_str(), "2026-06-15");
    assert_eq!(snap_j.get("history").get("daily").as_arr().len(), 2);

    // mac-clear on rec_a removes only rec_a from 2026-06-15.zbh, keeping rec_b intact
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "mac-clear", "aa:bb:cc:dd:ee:11"])),
        0
    );
    let today_tbl = decode_zbh(&fs::read(tmp.path(&format!("{SQM_HIST_DIR_PATH}/2026-06-15.zbh"))).unwrap()).unwrap();
    assert_eq!(today_tbl.entries.len(), 1);
    assert_eq!(today_tbl.entries[0].mac, rec_b.mac);

    // hist-clear before 2026-06-15 deletes only 2026-06-14.zbh, keeping 2026-06-15.zbh
    assert_eq!(
        run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "hist-clear", "before", "2026-06-15"])),
        0
    );
    let clr_j = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(clr_j.get("deleted_files").as_f64() as u32, 1);
    assert_eq!(clr_j.get("cleared_live").as_bool(), false);
    assert!(!tmp.path(&format!("{SQM_HIST_DIR_PATH}/2026-06-14.zbh")).exists());
    assert!(tmp.path(&format!("{SQM_HIST_DIR_PATH}/2026-06-15.zbh")).exists());
}

#[test]
fn test_ipv6_connections_and_remaining_cli_subcommands() {
    let tmp = TempRoot::new("ipv6_cli");
    tmp.write(
        "/proc/net/arp",
        b"IP address HW type Flags HW address Mask Device\n192.168.100.20 0x1 0x2 aa:bb:cc:dd:ee:20 * br-lan\n",
    );
    tmp.write(
        "/proc/net/nf_conntrack",
        b"ipv6     10 udp     17 179 src=fd00:0000:0000:0000:0000:0000:0000:0010 dst=2001:4860:4860:0000:0000:0000:0000:8888 sport=50000 dport=443 packets=10 bytes=4000 src=2001:4860:4860:0000:0000:0000:0000:8888 dst=fd00:0000:0000:0000:0000:0000:0000:0010 sport=443 dport=50000 packets=20 bytes=12000 [OFFLOAD] mark=0 use=2\n",
    );
    tmp.write(
        "/etc/config/sqm-npu",
        b"config app_limit 'al_all_c4'\n\toption enabled '1'\n\toption app_id '0'\n\toption cat_id '4'\n\toption up_kbps '0'\n\toption down_kbps '8000'\n",
    );

    let io = MockCtlIo::new(&tmp.dir);
    {
        let mut st = io.state.lock().unwrap();
        let src6 = std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10).octets();
        let dst6 = std::net::Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).octets();
        let key = build_npu_tuple_key(true, IPPROTO_UDP as u8, &src6, &dst6, 50000, 443);
        st.flows.push(zte_npu_flow_record {
            key,
            flags: ZTE_NPU_FLOW_F_HAS_STAT,
            queue: 3,
            meter_bucket: 0,
            packets: 25,
            bytes: 16000,
        });
        st.total_zcam = 1;
        st.sqm_snap = Some(zte_npu_sqm_snap_req::default());
        let mut cl = zte_npu_clients_resp::default();
        cl.count = 1;
        cl.entries[0].mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x20];
        st.clients_resp = Some(cl);
    }

    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "connections"])), 0);
    let cj = JParser::parse(&io.take_stdout()).unwrap();
    let item = &cj.get("connections").as_arr()[0];
    assert_eq!(item.get("family").as_str(), "ipv6");
    assert_eq!(item.get("hw").as_str(), "zcam");
    assert_eq!(item.get("queue").as_f64() as u8, 3);
    assert_eq!(item.get("bytes").as_f64() as u64, 28_000); // max(4000,16000) + 12000

    // app-limit list + clear
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "app-limit", "list"])), 0);
    let al = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(al.as_arr().len(), 1);
    assert_eq!(al.as_arr()[0].get("cat_name").as_str(), "影音流媒");
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "app-limit", "clear"])), 0);

    // host-limit del by IP resolved via ARP + clear
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "host-limit", "del", "192.168.100.20"])), 0);
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "host-limit", "clear"])), 0);

    // whitelist-del + flow-limit del + flow-limit clear
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "whitelist-del", "10.0.0.0/8"])), 0);
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "flow-limit", "del", "3"])), 0);
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "flow-limit", "clear"])), 0);

    let all_cmds = io.state.lock().unwrap().sqm_cmds.concat();
    assert!(all_cmds.contains("flow-cap clear-l7\n"));
    assert!(all_cmds.contains("whitelist del 10.0.0.0/8\n"));
    assert!(all_cmds.contains("flow-cap del 3\n"));
    assert!(all_cmds.contains("flow-cap clear\n"));
}

#[test]
fn test_apply_step3_failure_rolls_back_wan_and_lan_qos_and_parses_shipped_custom_oaf() {
    let tmp = TempRoot::new("sqm_step3_rollback");
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\
          \toption enabled '1'\n\
          \toption wan_ifname 'pon'\n\
          \toption upload '46080'\n\
          \toption download '500000'\n\
          \toption profile 'smart'\n\
          \toption wan_weights '245760 65536 65536 16384 16384 16384 4096 1536'\n\
          \toption enable_custom_oaf '1'\n",
    );

    // Copy real shipped custom_oaf.cfg (with Chinese '# 扩展' comment) into sysroot.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let shipped_cfg = manifest_dir.join("../../../sqm-npu-policy/files/custom_oaf.cfg");
    let raw_cfg = fs::read(&shipped_cfg).expect("read shipped custom_oaf.cfg");
    tmp.write(ZTE_CUSTOM_OAF_DEFAULT_PATH, &raw_cfg);

    let io = MockCtlIo::new(&tmp.dir);
    // Simulate Step 3 kernel sqm_cmd failing while SQM was previously disabled (and GET_QOS_STATUS returns ENOENT).
    io.state.lock().unwrap().fail_sqm_cmd = true;

    let rc = run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "reload"]));
    assert_ne!(rc, 0, "Step 3 failure must return non-zero");

    let ops = io.state.lock().unwrap().qos_ops.clone();
    let has_clear_port_shaper = ops.iter().any(|op| {
        op.op == zte_sys::uapi_npu::ZTE_NPU_QOS_OP_CLEAR_SHAPER
            && op.queue == 8
            && cstr_from_buf(&op.ifname) == "pon"
    });
    let has_clear_q0_shaper = ops.iter().any(|op| {
        op.op == zte_sys::uapi_npu::ZTE_NPU_QOS_OP_CLEAR_SHAPER
            && op.queue == 0
            && cstr_from_buf(&op.ifname) == "pon"
    });
    let has_clear_sched = ops.iter().any(|op| {
        op.op == zte_sys::uapi_npu::ZTE_NPU_QOS_OP_CLEAR_SCHED && cstr_from_buf(&op.ifname) == "pon"
    });
    let has_disable_flags = ops.iter().any(|op| {
        op.op == ZTE_NPU_QOS_OP_SET_FLAGS
            && (op.flags_mask & (ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT))
                == (ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT)
            && (op.flags_val & (ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT)) == 0
    });
    assert!(has_clear_port_shaper, "must roll back WAN port shaper");
    assert!(has_clear_q0_shaper, "must roll back WAN Q0 cap");
    assert!(has_clear_sched, "must roll back WAN scheduler weights");
    assert!(has_disable_flags, "must ensure SQM and QUEUE_SPLIT hardware flags stay disabled");
}

#[test]
fn test_queue_split_flag_lifecycle_smart_balanced_failure_and_stop() {
    let tmp = TempRoot::new("queue_split");
    let pon_drv = tmp.path("/sys/class/net/pon/device");
    fs::create_dir_all(&pon_drv).unwrap();
    symlink("../../../zx279133-pon", pon_drv.join("driver")).unwrap();
    tmp.write(
        "/etc/config/firewall",
        b"config zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    );
    tmp.write(
        "/etc/config/network",
        b"config interface 'wan'\n\toption device 'pon'\n\toption proto 'dhcp'\n",
    );

    let valid_db = build_zoaf_v2(&[
        zoaf_v2_cat_rec(5, 5101, "微信"),
        zoaf_v2_dom_rec(2, 5, 5101, "weixin.qq.com"),
    ]);
    tmp.write(ZTE_OAF_DB_DEFAULT_PATH, &valid_db);
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\
          \toption enabled '1'\n\
          \toption profile 'smart'\n\
          \toption enable_oaf_sigs '1'\n\
          \toption enable_custom_oaf '0'\n",
    );

    let io = MockCtlIo::new(&tmp.dir);
    io.state.lock().unwrap().qos_status = Some(zte_npu_qos_status::default());
    io.state.lock().unwrap().sqm_snap = Some(zte_npu_sqm_snap_req::default());
    io.state.lock().unwrap().clients_resp = Some(zte_npu_clients_resp::default());

    // 1. Smart mode with loaded OAF classifier -> QUEUE_SPLIT must be masked and set
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    {
        let st = io.state.lock().unwrap();
        let last_fl = st
            .qos_ops
            .iter()
            .rev()
            .find(|o| o.op == ZTE_NPU_QOS_OP_SET_FLAGS)
            .expect("expected SET_FLAGS ioctl in smart mode");
        assert_eq!(
            last_fl.flags_mask
                & (ZTE_NPU_QOS_F_SQM_ENABLED
                    | ZTE_NPU_QOS_F_POLICE_ENABLED
                    | ZTE_NPU_QOS_F_QUEUE_SPLIT),
            ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT
        );
        assert_eq!(
            last_fl.flags_val
                & (ZTE_NPU_QOS_F_SQM_ENABLED
                    | ZTE_NPU_QOS_F_POLICE_ENABLED
                    | ZTE_NPU_QOS_F_QUEUE_SPLIT),
            ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT
        );
    }

    // 2. Smart mode with 0 OAF rules loaded (both OAF sources disabled) -> QUEUE_SPLIT cleared
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\
          \toption enabled '1'\n\
          \toption profile 'smart'\n\
          \toption enable_oaf_sigs '0'\n\
          \toption enable_custom_oaf '0'\n",
    );
    io.state.lock().unwrap().qos_ops.clear();
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    {
        let st = io.state.lock().unwrap();
        let last_fl = st
            .qos_ops
            .iter()
            .rev()
            .find(|o| o.op == ZTE_NPU_QOS_OP_SET_FLAGS)
            .expect("expected SET_FLAGS ioctl when no OAF rules loaded");
        assert_ne!(last_fl.flags_mask & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
        assert_eq!(last_fl.flags_val & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
        assert_eq!(
            last_fl.flags_val & (ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED),
            ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED
        );
    }

    // 3. Balanced mode -> QUEUE_SPLIT explicitly included in flags_mask and cleared to 0
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\
          \toption enabled '1'\n\
          \toption profile 'balanced'\n",
    );
    io.state.lock().unwrap().qos_ops.clear();
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    {
        let st = io.state.lock().unwrap();
        let last_fl = st
            .qos_ops
            .iter()
            .rev()
            .find(|o| o.op == ZTE_NPU_QOS_OP_SET_FLAGS)
            .expect("expected SET_FLAGS ioctl in balanced mode");
        assert_ne!(last_fl.flags_mask & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
        assert_eq!(last_fl.flags_val & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
        assert_eq!(
            last_fl.flags_val & (ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED),
            ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED
        );
    }

    // 4. Smart mode when `enable 1` fails (cold start) -> QUEUE_SPLIT never set and rolled back to 0
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\
          \toption enabled '1'\n\
          \toption profile 'smart'\n\
          \toption enable_oaf_sigs '1'\n\
          \toption enable_custom_oaf '0'\n",
    );
    {
        let mut st = io.state.lock().unwrap();
        st.qos_ops.clear();
        st.fail_sqm_enable = true;
        st.qos_status = Some(zte_npu_qos_status::default()); // was_sqm_enabled = false
    }
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    {
        let st = io.state.lock().unwrap();
        assert!(
            !st.qos_ops.iter().any(|o| {
                o.op == ZTE_NPU_QOS_OP_SET_FLAGS && (o.flags_val & ZTE_NPU_QOS_F_QUEUE_SPLIT) != 0
            }),
            "QUEUE_SPLIT must never be set when nf_sqm enable fails"
        );
        let last_fl = st
            .qos_ops
            .iter()
            .rev()
            .find(|o| o.op == ZTE_NPU_QOS_OP_SET_FLAGS)
            .expect("rollback must issue SET_FLAGS");
        assert_ne!(last_fl.flags_mask & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
        assert_eq!(last_fl.flags_val, 0);
    }

    // 5. Smart mode when `enable 1` fails while SQM was previously enabled -> enters safe disabled state clearing QUEUE_SPLIT
    {
        let mut st = io.state.lock().unwrap();
        st.qos_ops.clear();
        let mut qst = zte_npu_qos_status::default();
        qst.flags = ZTE_NPU_QOS_F_SQM_ENABLED
            | ZTE_NPU_QOS_F_POLICE_ENABLED
            | ZTE_NPU_QOS_F_QUEUE_SPLIT;
        st.qos_status = Some(qst);
        let mut snap = zte_npu_sqm_snap_req::default();
        snap.enabled = 1;
        snap.domain_rules = 1;
        st.sqm_snap = Some(snap);
    }
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    {
        let st = io.state.lock().unwrap();
        let last_fl = st
            .qos_ops
            .iter()
            .rev()
            .find(|o| o.op == ZTE_NPU_QOS_OP_SET_FLAGS)
            .expect("must clear stale QUEUE_SPLIT on reload enable failure");
        assert_ne!(last_fl.flags_mask & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
        assert_eq!(last_fl.flags_val & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
    }

    // 6. Smart mode with corrupted OAF DB (classifier build fails at Step 0) -> rollback clears QUEUE_SPLIT
    let mut corrupt_db = valid_db.clone();
    *corrupt_db.last_mut().unwrap() ^= 0xff;
    tmp.write(ZTE_OAF_DB_DEFAULT_PATH, &corrupt_db);
    {
        let mut st = io.state.lock().unwrap();
        st.qos_ops.clear();
        st.fail_sqm_enable = false;
        st.qos_status = Some(zte_npu_qos_status::default()); // cold start -> rollback
        st.sqm_snap = Some(zte_npu_sqm_snap_req::default());
    }
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    {
        let st = io.state.lock().unwrap();
        let last_fl = st
            .qos_ops
            .iter()
            .rev()
            .find(|o| o.op == ZTE_NPU_QOS_OP_SET_FLAGS)
            .expect("Step 0 OAF failure rollback must clear flags");
        assert_ne!(last_fl.flags_mask & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
        assert_eq!(last_fl.flags_val & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
    }

    // 7. Stop command explicitly includes QUEUE_SPLIT in flags_mask and clears it to 0
    io.state.lock().unwrap().qos_ops.clear();
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "stop"])), 0);
    {
        let st = io.state.lock().unwrap();
        let last_fl = st
            .qos_ops
            .iter()
            .rev()
            .find(|o| o.op == ZTE_NPU_QOS_OP_SET_FLAGS)
            .expect("stop must issue SET_FLAGS");
        assert_eq!(
            last_fl.flags_mask
                & (ZTE_NPU_QOS_F_SQM_ENABLED
                    | ZTE_NPU_QOS_F_POLICE_ENABLED
                    | ZTE_NPU_QOS_F_QUEUE_SPLIT),
            ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT
        );
        assert_eq!(last_fl.flags_val, 0);
    }

    // 8. oaf-reload syncs QUEUE_SPLIT on smart vs balanced, and status JSON reflects queue_split=false
    tmp.write(ZTE_OAF_DB_DEFAULT_PATH, &valid_db);
    io.state.lock().unwrap().qos_ops.clear();
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "oaf-reload"])), 0);
    {
        let st = io.state.lock().unwrap();
        let last_fl = st
            .qos_ops
            .iter()
            .rev()
            .find(|o| o.op == ZTE_NPU_QOS_OP_SET_FLAGS)
            .expect("oaf-reload smart must sync QUEUE_SPLIT");
        assert_eq!(last_fl.flags_mask, ZTE_NPU_QOS_F_QUEUE_SPLIT);
        assert_eq!(last_fl.flags_val, ZTE_NPU_QOS_F_QUEUE_SPLIT);
    }
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\toption enabled '1'\n\toption profile 'balanced'\n",
    );
    io.state.lock().unwrap().qos_ops.clear();
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "oaf-reload"])), 0);
    {
        let st = io.state.lock().unwrap();
        let last_fl = st
            .qos_ops
            .iter()
            .rev()
            .find(|o| o.op == ZTE_NPU_QOS_OP_SET_FLAGS)
            .expect("oaf-reload balanced must clear QUEUE_SPLIT");
        assert_eq!(last_fl.flags_mask, ZTE_NPU_QOS_F_QUEUE_SPLIT);
        assert_eq!(last_fl.flags_val, 0);
    }
    {
        let mut st = io.state.lock().unwrap();
        let mut qst = zte_npu_qos_status::default();
        qst.flags = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED;
        st.qos_status = Some(qst);
        st.sqm_snap = Some(zte_npu_sqm_snap_req::default());
    }
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "status"])), 0);
    let status_j = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(status_j.get("experimental_sqm").as_str(), "Y");
    assert_eq!(status_j.get("queue_split").as_bool(), false);
    let _ = io.take_stderr();
}

#[test]
fn test_standalone_host_limit_survives_scheduled_and_forced_sync() {
    use crate::actions::{sync_mac_policy_runtime, EFFECTIVE_POLICY_PATH};
    use crate::policy::find_static_host_limit;

    let tmp = TempRoot::new("host_limit_sync");
    let io = MockCtlIo::new(&tmp.dir);
    let verified = "config wan 'wan'\n\toption enabled '1'\n\toption upload '50000'\n";
    tmp.write(EFFECTIVE_POLICY_PATH, verified.as_bytes());
    // An unrelated, previously rejected change must not leak into the snapshot.
    tmp.write("/etc/config/sqm-npu", b"config wan 'wan'\n\toption upload '80000'\n");
    let target = "aa:bb:cc:dd:ee:09";
    let mac = parse_mac_str(target).unwrap();
    let set = sv(&["sqm-npu-ctl", "host-limit", "set", target, "1000", "5000"]);
    assert_eq!(run_sqm_npu_ctl(&io, &set), 0);
    {
        let mut st = io.state.lock().unwrap();
        let applied = st.client_ops.pop().unwrap();
        let mut clients = zte_npu_clients_resp::default();
        clients.count = 1;
        clients.entries[0].mac = applied.mac;
        clients.entries[0].upload_bps = applied.upload_bps;
        clients.entries[0].download_bps = applied.download_bps;
        st.clients_resp = Some(clients);
    }
    let snapshot = || UciDoc::load(&io, EFFECTIVE_POLICY_PATH).unwrap();
    assert_eq!(find_static_host_limit(&snapshot(), &mac), (1000, 5000));
    for force in [false, true] {
        io.state.lock().unwrap().sqm_cmds.clear();
        assert_eq!(sync_mac_policy_runtime(&io, None, force), 0);
        let st = io.state.lock().unwrap();
        assert!(!st.sqm_cmds.is_empty());
        assert!(st.client_ops.is_empty(), "sync rewrote an active host limit");
    }

    let del = sv(&["sqm-npu-ctl", "host-limit", "del", target]);
    let clear = sv(&["sqm-npu-ctl", "host-limit", "clear"]);
    for args in [del, clear] {
        assert_eq!(run_sqm_npu_ctl(&io, &set), 0);
        assert_eq!(snapshot().secs.len(), 2);
        assert_eq!(run_sqm_npu_ctl(&io, &args), 0);
        assert_eq!(fs::read_to_string(tmp.path(EFFECTIVE_POLICY_PATH)).unwrap(), verified);
    }
}

#[test]
fn test_apply_releases_policy_lock_before_procd_even_when_disabling() {
    let tmp = TempRoot::new("apply_notify");
    let io = MockCtlIo::new(&tmp.dir);
    io.state.lock().unwrap().qos_status = Some(zte_npu_qos_status::default());
    io.state.lock().unwrap().sqm_snap = Some(zte_npu_sqm_snap_req::default());
    for config in [
        "config wan 'wan'\noption enabled '1'\n",
        "config wan 'wan'\noption enabled '0'\n",
        "config host_limit 'one'\n",
    ] {
        tmp.write("/etc/config/sqm-npu", config.as_bytes());
        assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    }
    fs::remove_file(tmp.path("/etc/config/sqm-npu")).unwrap();
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "reload"])), 0);
    assert_eq!(io.state.lock().unwrap().procd_checks, 4);
}

#[test]
fn test_failed_fallback_does_not_claim_disabled() {
    for fail_flags in [true, false] {
        let tmp = TempRoot::new("fallback_failed");
        tmp.write("/etc/config/sqm-npu", b"config wan 'wan'\noption enabled '1'\n");
        let io = MockCtlIo::new(&tmp.dir);
        let mut qst = zte_npu_qos_status::default();
        qst.flags = ZTE_NPU_QOS_F_SQM_ENABLED;
        if !fail_flags {
            // The mock acknowledges CLEAR_SHAPER without clearing the readback.
            qst.shaper_count = 1;
            copy_str_to_buf(&mut qst.shapers[0].ifname, "pon");
        }
        {
            let mut st = io.state.lock().unwrap();
            st.qos_status = Some(qst);
            st.sqm_snap = Some(zte_npu_sqm_snap_req::default());
            st.fail_nft_remaining = 1;
            st.fail_qos_flags = fail_flags;
        }
        assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
        let errors = io.take_stderr();
        assert!(errors.contains("fallback shutdown failed"));
        assert!(!errors.contains("placed in disabled state"));
        assert_eq!(io.state.lock().unwrap().procd_checks, 0);
    }
}

#[test]
fn test_warm_reapply_failure_restores_previous_policy_and_skips_supervisor_refresh() {
    let tmp = TempRoot::new("warm_rollback");
    let pon_drv = tmp.path("/sys/class/net/pon/device");
    fs::create_dir_all(&pon_drv).unwrap();
    symlink("../../../zx279133-pon", pon_drv.join("driver")).unwrap();
    let lan_drv = tmp.path("/sys/class/net/lan1/device");
    fs::create_dir_all(&lan_drv).unwrap();
    symlink("../../../zx279133-eth", lan_drv.join("driver")).unwrap();
    fs::create_dir_all(tmp.path("/sys/class/net/lan1/brport")).unwrap();
    tmp.write(
        "/etc/config/firewall",
        b"config zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    );
    tmp.write(
        "/etc/config/network",
        b"config interface 'wan'\n\toption device 'pon'\n\toption proto 'dhcp'\n",
    );
    let valid_db = build_zoaf_v2(&[
        zoaf_v2_cat_rec(5, 5101, "微信"),
        zoaf_v2_dom_rec(2, 5, 5101, "weixin.qq.com"),
    ]);
    tmp.write(ZTE_OAF_DB_DEFAULT_PATH, &valid_db);
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\
          \toption enabled '1'\n\
          \toption profile 'smart'\n\
          \toption upload '50000'\n\
          \toption download '500000'\n\
          \toption autorate '1'\n\
          \toption enable_oaf_sigs '1'\n\
          \toption enable_custom_oaf '0'\n\
          config mac_policy 'blocked'\n\
          \toption mode 'block'\n\
          \toption mac 'aa:bb:cc:dd:ee:01'\n",
    );

    let io = MockCtlIo::new(&tmp.dir);
    io.state.lock().unwrap().qos_status = Some(zte_npu_qos_status::default());
    io.state.lock().unwrap().sqm_snap = Some(zte_npu_sqm_snap_req::default());
    io.state.lock().unwrap().clients_resp = Some(zte_npu_clients_resp::default());

    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    let ar_before = fs::read_to_string(tmp.path("/var/run/sqm-npu-autorate.args")).unwrap();
    assert!(ar_before.contains("50000\n500000\n"));

    // Warm reapply with new config (80000/800000, autorate=0), fail nft on first attempt only
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\
          \toption enabled '1'\n\
          \toption profile 'smart'\n\
          \toption upload '80000'\n\
          \toption download '800000'\n\
          \toption autorate '0'\n\
          \toption enable_oaf_sigs '1'\n\
          \toption enable_custom_oaf '0'\n\
          config mac_policy 'blocked'\n\
          \toption mode 'block'\n\
          \toption mac 'aa:bb:cc:dd:ee:02'\n",
    );
    {
        let mut st = io.state.lock().unwrap();
        st.qos_ops.clear();
        st.sqm_cmds.clear();
        st.fail_nft_remaining = 1;
    }
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    {
        let st = io.state.lock().unwrap();
        let qst = st.qos_status.unwrap();
        let snap = st.sqm_snap.unwrap();
        assert_ne!(qst.flags & ZTE_NPU_QOS_F_SQM_ENABLED, 0);
        assert_ne!(qst.flags & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
        assert_eq!(snap.enabled, 1);
        assert_eq!(snap.domain_rules, 1);
        // Last WAN shaper programmed must be restored 50000 kbps (not failed 80000)
        let last_wan_shaper = st
            .qos_ops
            .iter()
            .rev()
            .find(|o| o.op == ZTE_NPU_QOS_OP_SET_SHAPER && o.queue == 8 && cstr_from_buf(&o.ifname) == "pon")
            .expect("restored WAN shaper");
        assert_eq!(last_wan_shaper.rate_kbps, 50000);
    }
    // Supervisor autorate args must NOT have been removed/overwritten by failed reapply
    let ar_after = fs::read_to_string(tmp.path("/var/run/sqm-npu-autorate.args")).unwrap();
    assert_eq!(ar_after, ar_before);
    assert_eq!(io.state.lock().unwrap().procd_checks, 1);

    // Neither a timer tick nor an explicit resync may install rejected MAC B.
    fs::remove_file(tmp.path("/var/run/sqm-npu-mac-pol.state")).unwrap();
    for args in [
        sv(&["sqm-npu-ctl", "sync-mac-policy"]),
        sv(&["sqm-npu-ctl", "sync-mac-policy", "--force"]),
    ] {
        io.state.lock().unwrap().sqm_cmds.clear();
        io.state.lock().unwrap().piped_cmds.clear();
        assert_eq!(run_sqm_npu_ctl(&io, &args), 0);
        let st = io.state.lock().unwrap();
        assert!(st.sqm_cmds.concat().contains("mac-policy add aa:bb:cc:dd:ee:01 block"));
        let nft = &st.piped_cmds.last().unwrap().1;
        assert!(nft.contains("zte_mac_block { aa:bb:cc:dd:ee:01 }"));
        assert!(!nft.contains("aa:bb:cc:dd:ee:02"));
    }

    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "status"])), 0);
    let status = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(status.get("config").get("effective_upload").as_f64(), 50000.0);
    assert_eq!(status.get("config").get("effective_download").as_f64(), 500000.0);

    // An unreadable snapshot is not a missing one; only ENOENT allows UCI fallback.
    let sync = sv(&["sqm-npu-ctl", "sync-mac-policy", "--force"]);
    tmp.write("/var/run/sqm-npu-effective.uci", b"\xff");
    io.state.lock().unwrap().sqm_cmds.clear();
    assert_ne!(run_sqm_npu_ctl(&io, &sync), 0);
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    assert!(io.state.lock().unwrap().sqm_cmds.is_empty());
    fs::remove_file(tmp.path("/var/run/sqm-npu-effective.uci")).unwrap();
    assert_eq!(run_sqm_npu_ctl(&io, &sync), 0);
    assert!(io.state.lock().unwrap().sqm_cmds.concat().contains("aa:bb:cc:dd:ee:02"));
    let _ = io.take_stderr();
}

#[test]
fn test_warm_reapply_reverse_inconsistency_flags_failure_enters_disabled_state() {
    let tmp = TempRoot::new("warm_flags_fail");
    let pon_drv = tmp.path("/sys/class/net/pon/device");
    fs::create_dir_all(&pon_drv).unwrap();
    symlink("../../../zx279133-pon", pon_drv.join("driver")).unwrap();
    tmp.write(
        "/etc/config/firewall",
        b"config zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    );
    tmp.write(
        "/etc/config/network",
        b"config interface 'wan'\n\toption device 'pon'\n\toption proto 'dhcp'\n",
    );
    let valid_db = build_zoaf_v2(&[
        zoaf_v2_cat_rec(5, 5101, "微信"),
        zoaf_v2_dom_rec(2, 5, 5101, "weixin.qq.com"),
    ]);
    tmp.write(ZTE_OAF_DB_DEFAULT_PATH, &valid_db);
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\
          \toption enabled '1'\n\
          \toption profile 'smart'\n\
          \toption upload '50000'\n\
          \toption autorate '1'\n\
          \toption enable_oaf_sigs '1'\n\
          \toption enable_custom_oaf '0'\n",
    );

    let io = MockCtlIo::new(&tmp.dir);
    io.state.lock().unwrap().qos_status = Some(zte_npu_qos_status::default());
    io.state.lock().unwrap().sqm_snap = Some(zte_npu_sqm_snap_req::default());
    io.state.lock().unwrap().clients_resp = Some(zte_npu_clients_resp::default());
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);

    // Warm reapply where classifier `enable 1` succeeds but hardware SET_FLAGS fails (for both new & restore)
    {
        let mut st = io.state.lock().unwrap();
        st.fail_qos_flags_nonzero = true;
    }
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    {
        let st = io.state.lock().unwrap();
        let qst = st.qos_status.unwrap();
        let snap = st.sqm_snap.unwrap();
        // Both classifier and hardware flags must agree on clean disabled state
        assert_eq!(snap.enabled, 0);
        assert_eq!(
            qst.flags & (ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT),
            0
        );
    }
    assert!(!tmp.path("/var/run/sqm-npu-autorate.args").exists());
    let _ = io.take_stderr();
}

#[test]
fn test_oaf_staged_multichunk_failure_aborts_and_preserves_active_rules() {
    let tmp = TempRoot::new("oaf_multichunk");
    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\
          \toption enabled '1'\n\
          \toption profile 'smart'\n\
          \toption enable_oaf_sigs '0'\n\
          \toption enable_custom_oaf '1'\n",
    );

    // Build > 48 KiB of custom OAF domain rules so sqm_cmd must split into >= 2 chunks
    let mut big_cfg = String::from("#class 游戏对战 @game\n");
    for i in 0..1400u32 {
        big_cfg.push_str(&format!(
            "domain game-node-{i:04}.very-long-multichunk-test-domain.example.net @game 游戏对战·节点{i}\n"
        ));
    }
    tmp.write(ZTE_CUSTOM_OAF_DEFAULT_PATH, big_cfg.as_bytes());

    let io = MockCtlIo::new(&tmp.dir);
    io.state.lock().unwrap().qos_status = Some(zte_npu_qos_status::default());
    io.state.lock().unwrap().sqm_snap = Some(zte_npu_sqm_snap_req::default());

    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "oaf-reload"])), 0);
    {
        let st = io.state.lock().unwrap();
        assert!(st.sqm_cmds.len() >= 2, "must span multiple 48KiB chunks, got {}", st.sqm_cmds.len());
        assert_eq!(st.sqm_snap.unwrap().domain_rules, 1400);
        assert_eq!(st.oaf_stage, None);
    }

    // Fail chunk #2 on reload -> sqm_cmd must issue `oaf abort\n` and leave all 1400 active rules intact
    {
        let mut st = io.state.lock().unwrap();
        st.sqm_cmds.clear();
        st.sqm_cmd_chunk_count = 0;
        st.fail_sqm_cmd_on_chunk = Some(2);
    }
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "oaf-reload"])), 0);
    {
        let st = io.state.lock().unwrap();
        assert_eq!(st.sqm_snap.unwrap().domain_rules, 1400, "active rules must remain intact after chunk-2 abort");
        assert_eq!(st.oaf_stage, None, "kernel oaf_stage must be aborted");
        assert!(
            st.sqm_cmds.iter().any(|c| c.trim() == "oaf abort"),
            "must emit oaf abort after mid-transaction chunk failure"
        );
    }
    let _ = io.take_stderr();
}

#[test]
fn test_oaf_reload_aborts_on_flag_error_and_rolls_back_split_on_commit_error() {
    let tmp = TempRoot::new("oaf_commit");
    tmp.write("/etc/config/sqm-npu", b"config wan 'wan'\noption enabled '1'\n");
    tmp.write(ZTE_OAF_DB_DEFAULT_PATH, &build_zoaf_v2(&[
        zoaf_v2_cat_rec(5, 5101, "微信"),
        zoaf_v2_dom_rec(2, 5, 5101, "weixin.qq.com"),
    ]));
    let dns = "/tmp/dnsmasq.d/sqm-npu-sets.conf";
    tmp.write(dns, b"previous DNS rules\n");
    tmp.write(ZTE_SQM_APPS_MAP_PATH, b"previous catalog\n");
    for failure in ["set", "readback", "commit"] {
        let io = MockCtlIo::new(&tmp.dir);
        {
            let mut st = io.state.lock().unwrap();
            st.qos_status = Some(zte_npu_qos_status::default());
            st.sqm_snap = Some(zte_npu_sqm_snap_req::default());
            st.fail_qos_flags = failure == "set";
            st.ignore_qos_flags = failure == "readback";
            if failure == "commit" {
                st.fail_sqm_cmd_on_chunk = Some(2); // stage succeeds, commit fails
            }
        }
        assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "oaf-reload"])), 0);
        let st = io.state.lock().unwrap();
        assert!(st.sqm_cmds.concat().ends_with("oaf abort\n"));
        assert_eq!(st.oaf_stage, None);
        assert_eq!(st.sqm_snap.unwrap().domain_rules, 0);
        assert_eq!(st.qos_status.unwrap().flags & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);
        if failure == "commit" {
            assert_eq!(st.qos_ops.len(), 2);
            assert_eq!(st.qos_ops[0].flags_val, ZTE_NPU_QOS_F_QUEUE_SPLIT);
            assert_eq!(st.qos_ops[1].flags_val, 0);
        }
        assert_eq!(fs::read_to_string(tmp.path(dns)).unwrap(), "previous DNS rules\n");
        assert_eq!(
            fs::read_to_string(tmp.path(ZTE_SQM_APPS_MAP_PATH)).unwrap(),
            "previous catalog\n"
        );
    }
}

#[test]
fn test_oaf_reload_and_stop_propagate_errors_and_reject_unreadable_uci() {
    let tmp = TempRoot::new("oaf_stop_errors");
    let valid_db = build_zoaf_v2(&[
        zoaf_v2_cat_rec(5, 5101, "微信"),
        zoaf_v2_dom_rec(2, 5, 5101, "weixin.qq.com"),
    ]);
    tmp.write(ZTE_OAF_DB_DEFAULT_PATH, &valid_db);
    // Create a directory at /etc/config/sqm-npu so fs::read_to_string fails with EISDIR (!= ENOENT)
    fs::create_dir_all(tmp.path("/etc/config/sqm-npu")).unwrap();

    let io = MockCtlIo::new(&tmp.dir);
    let mut qst = zte_npu_qos_status::default();
    qst.flags = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT;
    let mut snap = zte_npu_sqm_snap_req::default();
    snap.enabled = 1;
    snap.domain_rules = 3;
    io.state.lock().unwrap().qos_status = Some(qst);
    io.state.lock().unwrap().sqm_snap = Some(snap);

    // 1. Unreadable UCI must NOT be treated as disabled by oaf-reload or apply
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "oaf-reload"])), 0);
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "apply"])), 0);
    assert_eq!(io.state.lock().unwrap().sqm_snap.unwrap().domain_rules, 3);
    assert_ne!(io.state.lock().unwrap().qos_status.unwrap().flags & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);

    // InvalidData has no raw OS errno. It must not take the ENOENT disable path.
    fs::remove_dir(tmp.path("/etc/config/sqm-npu")).unwrap();
    tmp.write("/etc/config/sqm-npu", b"config wan 'wan'\n\xff");
    assert_eq!(UciDoc::load(&io, "/etc/config/sqm-npu").unwrap_err(), EBADMSG);
    for action in ["apply", "reload", "oaf-reload", "sync-mac-policy"] {
        assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", action])), 0);
    }
    assert!(io.state.lock().unwrap().sqm_cmds.is_empty());
    assert!(io.state.lock().unwrap().qos_ops.is_empty());
    assert!(io.state.lock().unwrap().piped_cmds.is_empty());

    tmp.write(
        "/etc/config/sqm-npu",
        b"config wan 'wan'\n\toption enabled '1'\n\toption profile 'balanced'\n",
    );

    // 2. oaf-reload in balanced mode must fail if rule clearing or QUEUE_SPLIT flag update fails
    io.state.lock().unwrap().fail_sqm_cmd = true;
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "oaf-reload"])), 0);
    io.state.lock().unwrap().fail_sqm_cmd = false;

    io.state.lock().unwrap().fail_qos_flags = true;
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "oaf-reload"])), 0);
    io.state.lock().unwrap().fail_qos_flags = false;
    assert_eq!(io.state.lock().unwrap().sqm_snap.unwrap().domain_rules, 3);
    assert_eq!(io.state.lock().unwrap().oaf_stage, None);
    assert_ne!(io.state.lock().unwrap().qos_status.unwrap().flags & ZTE_NPU_QOS_F_QUEUE_SPLIT, 0);

    // 3. stop must propagate sqm_cmd and SET_FLAGS failures
    io.state.lock().unwrap().fail_sqm_cmd = true;
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "stop"])), 0);
    io.state.lock().unwrap().fail_sqm_cmd = false;

    io.state.lock().unwrap().fail_qos_flags = true;
    assert_ne!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "stop"])), 0);
    io.state.lock().unwrap().fail_qos_flags = false;

    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "stop"])), 0);
    let _ = io.take_stderr();
}

#[test]
fn test_status_json_requires_both_hardware_and_classifier_snapshots_and_writer_lock() {
    let tmp = TempRoot::new("status_snap_lock");
    let io = MockCtlIo::new(&tmp.dir);

    // Hardware OK, classifier snapshot fails -> available MUST be false
    let mut qst = zte_npu_qos_status::default();
    qst.flags = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT;
    io.state.lock().unwrap().qos_status = Some(qst);
    io.state.lock().unwrap().sqm_snap = None;
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "status"])), 0);
    let j1 = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(j1.get("available").as_bool(), false);
    assert_eq!(j1.get("qos_available").as_bool(), true);
    assert_eq!(j1.get("classifier_available").as_bool(), false);

    // Hardware fails, classifier snapshot OK -> available MUST be false
    io.state.lock().unwrap().qos_status = None;
    io.state.lock().unwrap().sqm_snap = Some(zte_npu_sqm_snap_req::default());
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "status"])), 0);
    let j2 = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(j2.get("available").as_bool(), false);
    assert_eq!(j2.get("qos_available").as_bool(), false);
    assert_eq!(j2.get("classifier_available").as_bool(), true);

    // Both OK -> available MUST be true
    io.state.lock().unwrap().qos_status = Some(qst);
    assert_eq!(run_sqm_npu_ctl(&io, &sv(&["sqm-npu-ctl", "status"])), 0);
    let j3 = JParser::parse(&io.take_stdout()).unwrap();
    assert_eq!(j3.get("available").as_bool(), true);
    assert_eq!(j3.get("qos_available").as_bool(), true);
    assert_eq!(j3.get("classifier_available").as_bool(), true);

    // Writer lock serializes two concurrent holders on the same sysroot
    let root_path = tmp.dir.clone();
    let guard = acquire_policy_lock(&io).expect("first lock");
    let order = std::sync::Arc::new(Mutex::new(Vec::<u8>::new()));
    let order2 = std::sync::Arc::clone(&order);
    let handle = std::thread::spawn(move || {
        let io2 = MockCtlIo::new(&root_path);
        let _g2 = acquire_policy_lock(&io2).expect("second lock");
        order2.lock().unwrap().push(2);
    });
    std::thread::sleep(std::time::Duration::from_millis(40));
    order.lock().unwrap().push(1);
    drop(guard);
    handle.join().unwrap();
    assert_eq!(*order.lock().unwrap(), vec![1, 2]);
}

#[test]
fn test_hostname_auto_vip_mac_rotation() {
    use crate::policy::{
        collect_uci_mac_policies_all_with_leases, collect_uci_mac_policies_with_leases,
        doc_has_hostname_mac_policy,
    };

    let cfg = "\
config wan 'wan'
\toption enabled '1'
\toption profile 'smart'
config mac_policy 'ipad_vip'
\toption enabled '1'
\toption name '游戏iPad'
\toption mode 'vip'
\toption hostname 'iPad'
\toption mac 'aa:bb:cc:dd:7d:d9'
config mac_policy 'switch_vip'
\toption enabled '1'
\toption name 'Switch'
\toption mode 'vip'
\toption hostname 'Nintendo-Switch'
";
    let doc = UciDoc::parse(cfg);
    assert!(doc_has_hostname_mac_policy(&doc));

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(2_000_000_000);
    // When Apple Private MAC rotates from ..:7d:d9 to ..:f6:ae, freshest active lease wins
    // and expired leases are ignored.
    let leases = vec![
        LeaseEntry {
            expiry: now.saturating_sub(60),
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0x99, 0x99],
            ip: "192.168.1.142".into(),
            hostname: "iPad".into(),
        },
        LeaseEntry {
            expiry: now + 3600,
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0x7d, 0xd9],
            ip: "192.168.1.141".into(),
            hostname: "iPad".into(),
        },
        LeaseEntry {
            expiry: now + 7200,
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xf6, 0xae],
            ip: "192.168.1.139".into(),
            hostname: "iPad".into(),
        },
    ];

    let active = collect_uci_mac_policies_with_leases(&doc, &leases, 2, 1200);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].sec_id, "ipad_vip");
    assert_eq!(active[0].mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xf6, 0xae]);
    assert_eq!(active[0].mac_source, "hostname");
    assert_eq!(active[0].hostname, "iPad");

    // Status view includes unmatched hostname-only policy clearly marked as `unmatched`.
    let all = collect_uci_mac_policies_all_with_leases(&doc, &leases, 2, 1200);
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].sec_id, "switch_vip");
    assert!(!all[1].resolved);
    assert_eq!(all[1].mac_source, "unmatched");

    // When no lease matches iPad, falls back cleanly to static MAC.
    let fallback = collect_uci_mac_policies_with_leases(&doc, &[], 2, 1200);
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0].mac, [0xaa, 0xbb, 0xcc, 0xdd, 0x7d, 0xd9]);
    assert_eq!(fallback[0].mac_source, "static");
}
