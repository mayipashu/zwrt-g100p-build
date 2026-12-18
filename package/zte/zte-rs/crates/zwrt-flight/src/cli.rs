// SPDX-License-Identifier: GPL-2.0-only
//! CLI entrypoint (`zwrt-flight`): `status`, `events`, `sample`, `export-diag`, `heal-check`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use zte_sys::json::JsonWriter;

use crate::heal::{evaluate_heal, recommendations_to_json, recommendations_to_text};
use crate::redact::export_diagnostic_bundle;
use crate::ring::{EventKind, FlightEvent, FlightRing, Severity, DEFAULT_RING_PATH};
use crate::sampler::{
    detect_anomalies, sample_counters, FlightThresholds, SamplerPaths, TelemetrySample,
    DEFAULT_BASELINE_PATH,
};

fn print_usage() {
    println!(
        "Usage: zwrt-flight <subcommand> [options]\n\
         Subcommands:\n\
         \x20 status      [--ring <path>] [--json]\n\
         \x20 events      [--ring <path>] [--limit <n>] [--json]\n\
         \x20 sample      [--ring <path>] [--baseline <path>] [--debugfs <dir>] [--netstat <path>] [--json]\n\
         \x20 export-diag [--ring <path>] [--config <path>] [--board <id>] [--out <path>]\n\
         \x20 heal-check  [--ring <path>] [--baseline <path>] [--json]\n\
         \x20 record      <kind> <severity> <subsystem> <summary> [--ring <path>]"
    );
}

/// CLI entrypoint for `zwrt-flight`.
pub fn run_cli(args: &[String]) -> i32 {
    let slice = match args.first().map(|s| s.as_str()) {
        Some(first) if first.ends_with("zwrt-flight") => &args[1..],
        _ => args,
    };

    if slice.is_empty() {
        print_usage();
        return 0;
    }

    let sub = slice[0].as_str();
    if matches!(sub, "-h" | "--help" | "help") {
        print_usage();
        return 0;
    }

    let mut ring_path = PathBuf::from(DEFAULT_RING_PATH);
    let mut baseline_path = PathBuf::from(DEFAULT_BASELINE_PATH);
    let mut debugfs_root = PathBuf::from("/sys/kernel/debug");
    let mut netstat_path = PathBuf::from("/proc/net/netstat");
    let mut cgroup_root = PathBuf::from("/sys/fs/cgroup");
    let mut run_root = PathBuf::from("/run/zwrt");
    let mut config_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut board_id: Option<String> = None;
    let mut limit: usize = 50;
    let mut json = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 1usize;
    while i < slice.len() {
        match slice[i].as_str() {
            "--json" => json = true,
            "--ring" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-flight: --ring requires a path");
                    return 2;
                }
                ring_path = PathBuf::from(&slice[i]);
            }
            "--baseline" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-flight: --baseline requires a path");
                    return 2;
                }
                baseline_path = PathBuf::from(&slice[i]);
            }
            "--debugfs" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-flight: --debugfs requires a dir");
                    return 2;
                }
                debugfs_root = PathBuf::from(&slice[i]);
            }
            "--netstat" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-flight: --netstat requires a path");
                    return 2;
                }
                netstat_path = PathBuf::from(&slice[i]);
            }
            "--cgroup" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-flight: --cgroup requires a dir");
                    return 2;
                }
                cgroup_root = PathBuf::from(&slice[i]);
            }
            "--run-dir" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-flight: --run-dir requires a dir");
                    return 2;
                }
                run_root = PathBuf::from(&slice[i]);
            }
            "--config" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-flight: --config requires a path");
                    return 2;
                }
                config_path = Some(PathBuf::from(&slice[i]));
            }
            "--out" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-flight: --out requires a path");
                    return 2;
                }
                out_path = Some(PathBuf::from(&slice[i]));
            }
            "--board" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-flight: --board requires an id");
                    return 2;
                }
                board_id = Some(slice[i].clone());
            }
            "--limit" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-flight: --limit requires a number");
                    return 2;
                }
                match slice[i].parse::<usize>() {
                    Ok(n) => limit = n,
                    Err(_) => {
                        eprintln!("zwrt-flight: invalid --limit '{}'", slice[i]);
                        return 2;
                    }
                }
            }
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            other if other.starts_with('-') => {
                eprintln!("zwrt-flight: unknown flag '{other}'");
                return 2;
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    match sub {
        "status" => {
            let ring = FlightRing::load_or_empty(&ring_path);
            if json {
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_str("ring_path", &ring_path.to_string_lossy());
                w.kv_u64("max_bytes", ring.max_bytes() as u64);
                w.kv_u64("used_bytes", ring.used_bytes() as u64);
                w.kv_u64("event_count", ring.len() as u64);
                w.kv_u64("evicted_count", ring.evicted_count());
                w.kv_u64("next_seq", ring.next_seq());
                w.end_obj();
                println!("{}", w.into_string());
            } else {
                println!(
                    "Flight Ring: {} events, {} / {} bytes ({} evicted) [{}]",
                    ring.len(),
                    ring.used_bytes(),
                    ring.max_bytes(),
                    ring.evicted_count(),
                    ring_path.display()
                );
            }
            0
        }
        "events" => {
            let ring = FlightRing::load_or_empty(&ring_path);
            let recent = ring.recent(limit);
            if json {
                let mut sub_ring = FlightRing::new(ring.max_bytes());
                for ev in recent {
                    sub_ring.push(ev);
                }
                println!("{}", sub_ring.to_json());
            } else if recent.is_empty() {
                println!("(no flight events recorded)");
            } else {
                for ev in recent {
                    println!(
                        "#{} [{}] {:<15} ({}) {}",
                        ev.seq,
                        ev.severity.as_str().to_ascii_uppercase(),
                        ev.kind.as_str(),
                        ev.subsystem,
                        ev.summary
                    );
                }
            }
            0
        }
        "sample" => {
            let paths =
                SamplerPaths::from_roots(&debugfs_root, &netstat_path, &cgroup_root, &run_root);
            let prev = TelemetrySample::load_baseline(&baseline_path);
            let curr = sample_counters(&paths);
            let new_events = detect_anomalies(prev.as_ref(), &curr, &FlightThresholds::default());

            let mut ring = FlightRing::load_or_empty(&ring_path);
            for ev in &new_events {
                ring.push(ev.clone());
            }
            if let Err(e) = ring.save_atomic(&ring_path) {
                eprintln!("zwrt-flight: {e}");
                return 1;
            }
            if let Err(e) = curr.save_baseline(&baseline_path) {
                eprintln!("zwrt-flight: {e}");
                return 1;
            }

            if json {
                let mut w = JsonWriter::with_capacity(512);
                w.begin_obj();
                w.kv_u64("new_events", new_events.len() as u64);
                w.kv_u64("ring_events", ring.len() as u64);
                w.kv_raw("sample", &curr.to_json());
                w.end_obj();
                println!("{}", w.into_string());
            } else {
                println!(
                    "Sampled counters (TCPOFOQueue={}, zcam_used={}, flow_err={}): +{} new event(s)",
                    curr.tcp_ofo_queue,
                    curr.zcam_used,
                    curr.flow_errors,
                    new_events.len()
                );
            }
            0
        }
        "export-diag" => {
            let ring = FlightRing::load_or_empty(&ring_path);
            let sample = TelemetrySample::load_baseline(&baseline_path);
            let cfg_text = config_path
                .as_ref()
                .and_then(|p| fs::read_to_string(p).ok());
            let bundle = export_diagnostic_bundle(
                &ring,
                sample.as_ref(),
                cfg_text.as_deref(),
                board_id.as_deref(),
            );
            if let Some(out) = out_path {
                if let Err(e) = fs::write(&out, &bundle) {
                    eprintln!("zwrt-flight: failed to write '{}': {e}", out.display());
                    return 1;
                }
            } else {
                println!("{bundle}");
            }
            0
        }
        "heal-check" => {
            let ring = FlightRing::load_or_empty(&ring_path);
            let sample = TelemetrySample::load_baseline(&baseline_path);
            let recent = ring.recent(limit);
            let recs = evaluate_heal(&recent, sample.as_ref());
            if json {
                println!("{}", recommendations_to_json(&recs));
            } else {
                print!("{}", recommendations_to_text(&recs));
            }
            0
        }
        "record" => {
            if positional.len() < 4 {
                eprintln!("zwrt-flight: record requires <kind> <severity> <subsystem> <summary>");
                return 2;
            }
            let Some(kind) = EventKind::from_str_name(&positional[0]) else {
                eprintln!("zwrt-flight: unknown event kind '{}'", positional[0]);
                return 2;
            };
            let sev = Severity::from_str_name(&positional[1]);
            let ev = FlightEvent::new(kind, sev, &positional[2], &positional[3], BTreeMap::new());
            let mut ring = FlightRing::load_or_empty(&ring_path);
            let seq = ring.push(ev);
            if let Err(e) = ring.save_atomic(&ring_path) {
                eprintln!("zwrt-flight: {e}");
                return 1;
            }
            println!("recorded event #{seq}");
            0
        }
        unknown => {
            eprintln!("zwrt-flight: unknown subcommand '{unknown}'");
            print_usage();
            2
        }
    }
}
