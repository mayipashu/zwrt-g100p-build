// SPDX-License-Identifier: GPL-2.0-only
//! Read-only subset of mac-snap: one device ioctl and today's app history.
//! This lives in the existing SQM applet, not in the PON library dependency tree.
use crate::hist::{hist_today_ymd, HistStore, SQM_HIST_LOCK_PATH, SQM_HIST_MAX_MACS};
use std::os::fd::AsRawFd;
use zte_sys::libc_ffi::{flock, LOCK_NB, LOCK_SH};
use crate::io_adapter::{vec_zeroed, CtlIo, LinuxCtlIo};
use crate::json_views::load_dhcp_leases;
use crate::oaf::load_oaf_catalog_tmpfs;
use crate::parse::{format_ipv4_be, format_mac_str};
use std::collections::{BTreeMap, BTreeSet};
use std::os::raw::c_void;
use zte_sys::json::JsonWriter;
use zte_sys::uapi_npu::{zte_npu_sqm_mac_rec, zte_npu_sqm_mac_snap_req,
    ZTE_NPU_CTL_IOC_SQM_MAC_SNAP, ZTE_NPU_CTL_VERSION};

fn canonical(label: &str) -> Option<&str> {
    let name = label.split_once('·').map_or(label, |(_, v)| v).trim();
    Some(match name {
        "" | "网络游戏加速" | "互动直播流" | "在线影音流媒" | "即时社交通讯"
        | "远程办公协作" | "云盘数据同步" | "CDN高速下载" | "加密代理隧道"
        | "P2P与共享流量" | "基础网络控制" | "加密网页与资讯" => return None,
        "在线高清视频" => "YouTube",
        "影视流媒体" => "Netflix",
        "游戏直播流" => "Twitch直播",
        "微信生态服务" => "微信",
        "抖音视频" => "抖音",
        "快手视频" => "快手",
        "爱奇艺视频" => "爱奇艺",
        "美团生活" => "美团",
        "知乎社区" => "知乎",
        "京东商城" => "京东",
        "百度搜索" => "百度",
        "代码研发协作" => "GitHub",
        "Steam联机对战" => "Steam游戏",
        "Steam游戏下载" => "Steam游戏",
        "Apple应用商店" => "App Store下载",
        "Apple系统更新" => "App Store下载",
        "Windows系统更新" => "Windows更新",
        "NAS私有云同步" => "群晖NAS",
        "OneDrive同步" => "OneDrive",
        "迅雷P2P加速" => "迅雷下载",
        "飞书协作" => "飞书",
        "社交通讯服务" => return None,
        "手游竞技对战" => return None,
        "端游射击联机" => return None,
        "腾讯竞技对战" => return None,
        "国际竞技联机" => return None,
        "云游戏串流" => return None,
        "主机联机服务" => return None,
        "即时音视频通话" => return None,
        "语音开黑通话" => return None,
        "实时音视频通话" => return None,
        "推拉流直播" => return None,
        "加密组网互联" => return None,
        "异地组网互联" => return None,
        "BT种子追踪" => return None,
        "PCDN边缘缓存" => return None,
        "BT下载传输" => return None,
        "电驴P2P传输" => return None,
        "电驴P2P节点" => return None,
        "NTP时间同步" => return None,
        "阿里加密DNS" => return None,
        "腾讯加密DNS" => return None,
        "常规未归类流量" => return None,
        "未归类流量" => return None,
        "其他流量" => return None,
        "影音流媒" => return None,
        "游戏对战" => return None,
        "社交通讯" => return None,
        "直播互动" => return None,
        "网页资讯" => return None,
        "办公协作" => return None,
        "云盘同步" => return None,
        "高速下载" => return None,
        "代理隧道" => return None,
        "P2P雷区" => return None,
        "系统控制" => return None,
        "未知应用" => return None,
        other => other,
    })
}

#[derive(Default)]
struct App {
    id: u16,
    cat: u8,
    bytes: u64,
    hits: u64,
    seconds: u64,
    devices: BTreeSet<[u8; 6]>,
    labels: Vec<String>,
}

const EMPTY: &str = r#"{"available":false,"total_apps":0,"clients":0,"apps":[]}"#;

pub fn collect(active: &dyn Fn() -> bool) -> String {
    let io = LinuxCtlIo::new();
    // Do not create a lock or a history directory on the monitoring path.
    // Before the very first flush only the live table exists.
    let guard = match std::fs::File::open(SQM_HIST_LOCK_PATH) {
        Ok(f) => {
            if unsafe { flock(f.as_raw_fd(), LOCK_SH | LOCK_NB) } != 0 { return EMPTY.into(); }
            Some(f)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return EMPTY.into(),
    };
    let mut macs = vec_zeroed::<zte_npu_sqm_mac_rec>(SQM_HIST_MAX_MACS);
    let mut req = zte_npu_sqm_mac_snap_req {
        version: ZTE_NPU_CTL_VERSION,
        max_macs: SQM_HIST_MAX_MACS as u32,
        macs_ptr: macs.as_mut_ptr() as u64,
        ..Default::default()
    };
    if !active() || io.ctl_call(ZTE_NPU_CTL_IOC_SQM_MAC_SNAP,
        &mut req as *mut _ as *mut c_void, false).is_err() || !active()
    {
        return EMPTY.into();
    }
    let n = (req.out_macs as usize).min(macs.len());
    let (today, _) = hist_today_ymd(&io);
    let table = if guard.is_some() {
        let Ok(rows) = HistStore::system().query_today(&macs[..n], today) else {
            return EMPTY.into();
        };
        rows
    } else {
        crate::hist::hist_compute_live_delta(&macs[..n], None, today, |_| None).0
    };
    drop(guard);
    let catalog = load_oaf_catalog_tmpfs(&io);
    let leases = load_dhcp_leases(&io, 128);
    let mut apps = BTreeMap::<String, App>::new();
    for client in table.entries.iter().take(SQM_HIST_MAX_MACS) {
        let host = leases.iter().find(|l| l.mac == client.mac && !l.hostname.is_empty())
            .map(|l| l.hostname.as_str()).unwrap_or(&client.hostname);
        let mut device = host.trim().to_owned();
        if device.is_empty() { device = format_ipv4_be(client.ipv4_be); }
        if device.is_empty() { device = format_mac_str(&client.mac); }
        for a in &client.apps {
            if a.app_id == 0 || (a.hits == 0 && a.bytes == 0) { continue; }
            let label = catalog.resolve_label(a.app_id, a.cat_id, None);
            let Some(name) = canonical(&label.app_name) else { continue; };
            let item = apps.entry(name.to_owned()).or_default();
            if item.id == 0 || a.app_id >= 5000 {
                item.id = a.app_id;
                item.cat = label.cat_id;
            }
            item.bytes = item.bytes.saturating_add(a.bytes);
            item.hits += u64::from(a.hits);
            item.seconds += u64::from(a.active_sec);
            if item.devices.insert(client.mac) && item.labels.len() < 3 {
                item.labels.push(device.chars().take(40).collect());
            }
        }
    }
    encode(apps, table.entries.len())
}

fn encode(apps: BTreeMap<String, App>, clients: usize) -> String {
    let mut rows: Vec<_> = apps.into_iter().collect();
    rows.sort_by(|(na, a), (nb, b)| b.bytes.cmp(&a.bytes)
        .then(b.hits.cmp(&a.hits)).then(na.cmp(nb)));
    for take in (0..=rows.len().min(14)).rev() {
        let mut w = JsonWriter::with_capacity(4096);
        w.begin_obj();
        w.kv_bool("available", true);
        w.kv_u64("total_apps", rows.len() as u64);
        w.kv_u64("clients", clients as u64);
        w.key_arr("apps");
        for (name, a) in rows.iter().take(take) {
            w.begin_obj();
            w.kv_u64("id", a.id.into());
            w.kv_u64("cat_id", a.cat.into());
            w.kv_str("name", &name.chars().take(64).collect::<String>());
            w.kv_u64("bytes", a.bytes);
            w.kv_u64("hits", a.hits);
            w.kv_u64("active_sec", a.seconds);
            w.kv_u64("dev_count", a.devices.len() as u64);
            w.key_arr("devs");
            for label in &a.labels { w.val_str(label); }
            w.end_arr();
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        let body = w.into_string();
        if body.len() <= 15360 { return body; }
    }
    EMPTY.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aliases_generic_filter_and_top14() {
        assert_eq!(canonical("视频 · 抖音视频"), Some("抖音"));
        assert_eq!(canonical("社交通讯"), None);
        let rows = (1..=20).map(|n| (format!("app{n}"), App { bytes:n, ..App::default() })).collect();
        let out = encode(rows, 4);
        assert_eq!(out.matches("\"name\":").count(), 14);
        assert!(out.contains("\"total_apps\":20"));
        assert!(out.find("\"app20\"").unwrap() < out.find("\"app7\"").unwrap());
    }
}
