// SPDX-License-Identifier: GPL-2.0-only
//! Complete catalog and dispatcher for all 16 ZWRT-OS 2.0 MCP tools
//! (9 read-only diagnostic tools + 7 opt-in transactional write tools).

use crate::backend::{
    IntentParams, McpBackend, PinGamingParams, QuarantineParams, SwitchWanParams,
    WifiChannelOptParams, WriteApplyResult,
};
use crate::json_parse::JsonValue;
use crate::policy::{McpSecurityPolicy, TransactionGuard};
use zte_sys::json::JsonWriter;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolKind {
    Read,
    WriteMutating,
    WriteConfirm,
    WriteRollback,
}

#[derive(Clone, Copy, Debug)]
pub struct ToolSpec {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub kind: ToolKind,
    pub input_schema_json: &'static str,
}

pub const ALL_TOOLS: &[ToolSpec] = &[
    // --- 9 Read Tools ---
    ToolSpec {
        name: "get_pipeline_xray",
        title: "Pipeline X-Ray Snapshot",
        description: "Return full ZX279133 packet pipeline X-Ray snapshot (PON, PPU/ZCAM, WOE, L2BR, conntrack offload %, TCPOFOQueue, thermals, memory).",
        kind: ToolKind::Read,
        input_schema_json: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "get_npu_zcam_stats",
        title: "NPU ZCAM & Flow Offload Stats",
        description: "Read ZX279133 NPU ZCAM utilization, pending/error counters, hardware flow count, L2BR PPU status, conntrack HW offload ratio, and TCP congestion control.",
        kind: ToolKind::Read,
        input_schema_json: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "get_wifi_woe_clients",
        title: "Wi-Fi 7 MLO & MT7993 WOE Clients",
        description: "Inspect MT7993 WOE hardware direct-path status, AQL threshold, radio temperatures, and live MLO/STA client metrics.",
        kind: ToolKind::Read,
        input_schema_json: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "get_optical_health",
        title: "PON Optical DDM Health",
        description: "Read PON SeqLock v4 SHM optical DDM telemetry (Rx/Tx dBm, temperature, Vcc, bias current, RX LOS, PLL/CDR sync, ONU state, sparkline history).",
        kind: ToolKind::Read,
        input_schema_json: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "get_fttr_topology",
        title: "FTTR Mini-OLT Topology",
        description: "Inspect ZX279201 FTTR Mini-OLT status, UX3326S laser safety interlock state, and downstream slave ONU optical power table.",
        kind: ToolKind::Read,
        input_schema_json: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "get_flight_recorder_events",
        title: "Hardware Flight Recorder Events",
        description: "Fetch bounded ring-buffer anomalies (PPU trap, ZCAM collision, WOE fallback, TCPOFOQueue spike, optical drift, WAN failover) with optional kind filter.",
        kind: ToolKind::Read,
        input_schema_json: r#"{"type":"object","properties":{"limit":{"type":"integer","minimum":1,"maximum":256,"default":50},"kind":{"type":"string","description":"Optional event kind filter"}},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "get_sqm_bufferbloat",
        title: "SQM & Bufferbloat Telemetry",
        description: "Read ZOAF/HQoS/Autorate v2 bufferbloat metrics, NPU QoS status, TCP congestion control, and TCPOFOQueue/retransmit counters.",
        kind: ToolKind::Read,
        input_schema_json: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "get_memory_budget",
        title: "Memory & cgroup v2 Budget",
        description: "Inspect MemTotal/Used/Avail, ZRAM mm_stat compression ratio, process RSS, and cgroup v2 system-core vs apps-optional usage.",
        kind: ToolKind::Read,
        input_schema_json: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "get_mesh_nodes",
        title: "Wi-Fi 7 Mesh Node Topology",
        description: "Inspect zte-mesh Master/Slave nodes, backhaul link speed/type, heartbeats, and 802.11k/v/r steering statistics.",
        kind: ToolKind::Read,
        input_schema_json: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    },
    // --- 7 Write Tools (opt-in via mcp.allow_writes = true + 60s commit confirmed) ---
    ToolSpec {
        name: "apply_intent_policy",
        title: "Apply High-Level Intent Policy",
        description: "Stage a high-level intent preset (esports, wfh, cinema, eco, nas_turbo, balanced). Requires mcp.allow_writes=true and confirm_transaction within 60s.",
        kind: ToolKind::WriteMutating,
        input_schema_json: r#"{"type":"object","required":["intent"],"properties":{"intent":{"type":"string","enum":["esports","wfh","cinema","eco","nas_turbo","balanced"]},"notes":{"type":"string"}},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "pin_gaming_client",
        title: "Pin Gaming Client to NPU HQoS",
        description: "Pin a LAN client (by MAC or IPv4) to NPU 8-queue HQoS priority + DSCP EF mark. Requires mcp.allow_writes=true and confirm_transaction within 60s.",
        kind: ToolKind::WriteMutating,
        input_schema_json: r#"{"type":"object","properties":{"mac":{"type":"string"},"ip":{"type":"string"},"dscp":{"type":"integer","minimum":0,"maximum":63,"default":46},"queue":{"type":"integer","minimum":0,"maximum":7,"default":7},"label":{"type":"string"}},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "switch_wan_policy",
        title: "Switch Multi-WAN Policy",
        description: "Change Multi-WAN routing policy (failover, balanced, policy) with optional primary WAN and ZCAM per-WANID flush. Requires mcp.allow_writes=true and confirm_transaction within 60s.",
        kind: ToolKind::WriteMutating,
        input_schema_json: r#"{"type":"object","required":["mode"],"properties":{"mode":{"type":"string","enum":["failover","balanced","policy"]},"primary_wan":{"type":"string"},"flush_zcam":{"type":"boolean","default":true}},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "trigger_wifi_channel_opt",
        title: "Trigger Wi-Fi Channel Optimization",
        description: "Schedule safe Wi-Fi channel/bandwidth optimization (strictly enforces <=40 MHz on 2.4 GHz). Requires mcp.allow_writes=true and confirm_transaction within 60s.",
        kind: ToolKind::WriteMutating,
        input_schema_json: r#"{"type":"object","required":["band"],"properties":{"band":{"type":"string","enum":["2g","5g","all"]},"channel":{"type":"integer","minimum":1,"maximum":177},"width_mhz":{"type":"integer","enum":[20,40,80,160]}},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "quarantine_client",
        title: "Quarantine LAN Client",
        description: "Add a misbehaving or flooding client (MAC or IPv4) to the firewall quarantine set. Requires mcp.allow_writes=true and confirm_transaction within 60s.",
        kind: ToolKind::WriteMutating,
        input_schema_json: r#"{"type":"object","required":["reason"],"properties":{"mac":{"type":"string"},"ip":{"type":"string"},"reason":{"type":"string"},"duration_secs":{"type":"integer","minimum":30,"maximum":86400,"default":600}},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "confirm_transaction",
        title: "Confirm Pending Write Transaction",
        description: "Confirm an active transactional write (`tx_id`) within the 60s window to prevent automatic rollback.",
        kind: ToolKind::WriteConfirm,
        input_schema_json: r#"{"type":"object","required":["tx_id"],"properties":{"tx_id":{"type":"string"}},"additionalProperties":false}"#,
    },
    ToolSpec {
        name: "rollback_transaction",
        title: "Rollback Pending Write Transaction",
        description: "Immediately roll back an active pending write transaction and restore the pre-change snapshot.",
        kind: ToolKind::WriteRollback,
        input_schema_json: r#"{"type":"object","properties":{"tx_id":{"type":"string"}},"additionalProperties":false}"#,
    },
];

pub fn find_tool(name: &str) -> Option<&'static ToolSpec> {
    ALL_TOOLS.iter().find(|t| t.name == name)
}

pub fn write_tools_list_json(w: &mut JsonWriter, policy: &McpSecurityPolicy) {
    w.begin_obj();
    w.key_arr("tools");
    for spec in ALL_TOOLS {
        w.begin_obj();
        w.kv_str("name", spec.name);
        w.kv_str("title", spec.title);
        w.kv_str("description", spec.description);
        w.kv_raw("inputSchema", spec.input_schema_json);
        w.key_obj("annotations");
        let is_read = spec.kind == ToolKind::Read;
        w.kv_bool("readOnlyHint", is_read);
        w.kv_bool("destructiveHint", spec.kind == ToolKind::WriteMutating);
        w.kv_bool(
            "idempotentHint",
            matches!(spec.kind, ToolKind::Read | ToolKind::WriteRollback),
        );
        w.kv_bool("openWorldHint", false);
        w.kv_bool(
            "writeEnabled",
            is_read || policy.allow_writes || spec.kind == ToolKind::WriteRollback,
        );
        w.end_obj();
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
}

#[derive(Clone, Debug)]
pub enum ToolCallOutcome {
    /// Successful tool invocation returning structured JSON text.
    Success(String),
    /// Tool execution or policy error surfaced as MCP `CallToolResult { isError: true }`.
    ToolError { code: i32, message: String },
    /// JSON-RPC level error (unknown tool or invalid params).
    RpcError { code: i32, message: String },
}

/// Execute any of the 16 tools with strict policy gating, input validation,
/// and 60s `commit confirmed` rollback guard.
pub fn dispatch_tool(
    tool_name: &str,
    args: &JsonValue,
    policy: &McpSecurityPolicy,
    tx_guard: &TransactionGuard,
    backend: &dyn McpBackend,
) -> ToolCallOutcome {
    // Always flush any expired pending transaction before executing a new call.
    if let Some(expired) = tx_guard.take_if_expired() {
        let _ = backend.rollback_tx(
            &expired.tx_id,
            &expired.tool_name,
            &expired.rollback_snapshot,
        );
    }

    let Some(spec) = find_tool(tool_name) else {
        return ToolCallOutcome::RpcError {
            code: -32601,
            message: format!("Unknown MCP tool '{tool_name}'"),
        };
    };

    if !policy.read_enabled && spec.kind == ToolKind::Read {
        return ToolCallOutcome::ToolError {
            code: -32002,
            message: "MCP read tools are disabled by policy".to_string(),
        };
    }

    match spec.kind {
        ToolKind::Read => dispatch_read_tool(tool_name, args, backend),
        ToolKind::WriteMutating => {
            if !policy.allow_writes {
                return ToolCallOutcome::ToolError {
                    code: -32002,
                    message: format!(
                        "Write tool '{tool_name}' is DISABLED by security policy. Set `allow_writes = true` under `[mcp]` in /etc/zwrt/config.toml to opt in."
                    ),
                };
            }
            dispatch_write_mutator(tool_name, args, policy, tx_guard, backend)
        }
        ToolKind::WriteConfirm => {
            if !policy.allow_writes {
                return ToolCallOutcome::ToolError {
                    code: -32002,
                    message: "confirm_transaction is disabled while mcp.allow_writes = false"
                        .to_string(),
                };
            }
            let Some(tx_id) = args.get_str("tx_id").filter(|s| !s.trim().is_empty()) else {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: "Missing required string parameter 'tx_id'".to_string(),
                };
            };
            match tx_guard.confirm(tx_id) {
                Ok(tx) => match backend.confirm_tx(&tx.tx_id, &tx.tool_name) {
                    Ok(json) => ToolCallOutcome::Success(json),
                    Err(e) => ToolCallOutcome::ToolError {
                        code: -32003,
                        message: e,
                    },
                },
                Err((msg, expired)) => {
                    if let Some(exp) = expired {
                        let _ = backend.rollback_tx(
                            &exp.tx_id,
                            &exp.tool_name,
                            &exp.rollback_snapshot,
                        );
                    }
                    ToolCallOutcome::ToolError {
                        code: -32003,
                        message: msg,
                    }
                }
            }
        }
        ToolKind::WriteRollback => {
            let tx_id = args.get_str("tx_id");
            match tx_guard.rollback(tx_id) {
                Ok(tx) => match backend.rollback_tx(&tx.tx_id, &tx.tool_name, &tx.rollback_snapshot) {
                    Ok(json) => ToolCallOutcome::Success(json),
                    Err(e) => ToolCallOutcome::ToolError {
                        code: -32003,
                        message: e,
                    },
                },
                Err(msg) => ToolCallOutcome::ToolError {
                    code: -32003,
                    message: msg,
                },
            }
        }
    }
}

fn dispatch_read_tool(
    tool_name: &str,
    args: &JsonValue,
    backend: &dyn McpBackend,
) -> ToolCallOutcome {
    let res = match tool_name {
        "get_pipeline_xray" => backend.get_pipeline_xray(),
        "get_npu_zcam_stats" => backend.get_npu_zcam_stats(),
        "get_wifi_woe_clients" => backend.get_wifi_woe_clients(),
        "get_optical_health" => backend.get_optical_health(),
        "get_fttr_topology" => backend.get_fttr_topology(),
        "get_flight_recorder_events" => {
            let limit = args.get_u64("limit").unwrap_or(50) as usize;
            let kind = args.get_str("kind");
            backend.get_flight_recorder_events(limit, kind)
        }
        "get_sqm_bufferbloat" => backend.get_sqm_bufferbloat(),
        "get_memory_budget" => backend.get_memory_budget(),
        "get_mesh_nodes" => backend.get_mesh_nodes(),
        _ => Err(format!("Unhandled read tool '{tool_name}'")),
    };
    match res {
        Ok(json) => ToolCallOutcome::Success(json),
        Err(msg) => ToolCallOutcome::ToolError {
            code: -32603,
            message: msg,
        },
    }
}

fn dispatch_write_mutator(
    tool_name: &str,
    args: &JsonValue,
    policy: &McpSecurityPolicy,
    tx_guard: &TransactionGuard,
    backend: &dyn McpBackend,
) -> ToolCallOutcome {
    // Reject immediately if another unconfirmed transaction is still pending.
    if let Some(active) = tx_guard.current() {
        return ToolCallOutcome::ToolError {
            code: -32003,
            message: format!(
                "Transaction '{}' ({}) is already pending confirmation; call confirm_transaction or rollback_transaction first",
                active.tx_id, active.tool_name
            ),
        };
    }

    let apply_res: Result<WriteApplyResult, ToolCallOutcome> = match tool_name {
        "apply_intent_policy" => {
            let Some(intent) = args.get_str("intent") else {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: "Missing required parameter 'intent'".to_string(),
                };
            };
            if !matches!(
                intent,
                "esports" | "wfh" | "cinema" | "eco" | "nas_turbo" | "balanced"
            ) {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: format!(
                        "Invalid intent '{intent}'; expected one of esports, wfh, cinema, eco, nas_turbo, balanced"
                    ),
                };
            }
            let notes = args.get_str("notes").unwrap_or("").to_string();
            backend
                .apply_intent_policy(&IntentParams {
                    intent: intent.to_string(),
                    notes,
                })
                .map_err(|m| ToolCallOutcome::ToolError {
                    code: -32003,
                    message: m,
                })
        }
        "pin_gaming_client" => {
            let mac = args.get_str("mac").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let ip = args.get_str("ip").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if mac.is_none() && ip.is_none() {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: "Must specify at least one of 'mac' or 'ip'".to_string(),
                };
            }
            if let Some(m) = &mac {
                if !is_valid_mac(m) {
                    return ToolCallOutcome::RpcError {
                        code: -32602,
                        message: format!("Invalid MAC address '{m}'"),
                    };
                }
            }
            if let Some(addr) = &ip {
                if !is_valid_ipv4(addr) {
                    return ToolCallOutcome::RpcError {
                        code: -32602,
                        message: format!("Invalid IPv4 address '{addr}'"),
                    };
                }
            }
            let dscp = args.get_u64("dscp").unwrap_or(46);
            if dscp > 63 {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: "Parameter 'dscp' must be in 0..=63".to_string(),
                };
            }
            let queue = args.get_u64("queue").unwrap_or(7);
            if queue > 7 {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: "Parameter 'queue' must be in 0..=7".to_string(),
                };
            }
            let label = args.get_str("label").unwrap_or("gaming").to_string();
            backend
                .pin_gaming_client(&PinGamingParams {
                    mac,
                    ip,
                    dscp: dscp as u8,
                    queue: queue as u8,
                    label,
                })
                .map_err(|m| ToolCallOutcome::ToolError {
                    code: -32003,
                    message: m,
                })
        }
        "switch_wan_policy" => {
            let Some(mode) = args.get_str("mode") else {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: "Missing required parameter 'mode'".to_string(),
                };
            };
            if !matches!(mode, "failover" | "balanced" | "policy") {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: format!("Invalid WAN mode '{mode}'; expected failover, balanced, or policy"),
                };
            }
            let primary_wan = args
                .get_str("primary_wan")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let flush_zcam = args.get_bool("flush_zcam").unwrap_or(true);
            backend
                .switch_wan_policy(&SwitchWanParams {
                    mode: mode.to_string(),
                    primary_wan,
                    flush_zcam,
                })
                .map_err(|m| ToolCallOutcome::ToolError {
                    code: -32003,
                    message: m,
                })
        }
        "trigger_wifi_channel_opt" => {
            let Some(band) = args.get_str("band") else {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: "Missing required parameter 'band' ('2g', '5g', or 'all')".to_string(),
                };
            };
            if !matches!(band, "2g" | "5g" | "all") {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: format!("Invalid band '{band}'; expected 2g, 5g, or all"),
                };
            }
            let channel = match args.get("channel") {
                Some(v) if !v.is_null() => {
                    let Some(c) = v.as_u64() else {
                        return ToolCallOutcome::RpcError {
                            code: -32602,
                            message: "Parameter 'channel' must be an integer".to_string(),
                        };
                    };
                    if !(1..=177).contains(&c) {
                        return ToolCallOutcome::RpcError {
                            code: -32602,
                            message: "Parameter 'channel' must be in 1..=177".to_string(),
                        };
                    }
                    Some(c as u16)
                }
                _ => None,
            };
            let width_mhz = match args.get("width_mhz") {
                Some(v) if !v.is_null() => {
                    let Some(bw) = v.as_u64() else {
                        return ToolCallOutcome::RpcError {
                            code: -32602,
                            message: "Parameter 'width_mhz' must be an integer".to_string(),
                        };
                    };
                    if !matches!(bw, 20 | 40 | 80 | 160) {
                        return ToolCallOutcome::RpcError {
                            code: -32602,
                            message: "Parameter 'width_mhz' must be 20, 40, 80, or 160".to_string(),
                        };
                    }
                    if band == "2g" && bw > 40 {
                        return ToolCallOutcome::RpcError {
                            code: -32602,
                            message: "Illegal 2.4 GHz channel width > 40 MHz rejected by safety guard"
                                .to_string(),
                        };
                    }
                    Some(bw as u16)
                }
                _ => None,
            };
            backend
                .trigger_wifi_channel_opt(&WifiChannelOptParams {
                    band: band.to_string(),
                    channel,
                    width_mhz,
                })
                .map_err(|m| ToolCallOutcome::ToolError {
                    code: -32003,
                    message: m,
                })
        }
        "quarantine_client" => {
            let mac = args.get_str("mac").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let ip = args.get_str("ip").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if mac.is_none() && ip.is_none() {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: "Must specify at least one of 'mac' or 'ip'".to_string(),
                };
            }
            if let Some(m) = &mac {
                if !is_valid_mac(m) {
                    return ToolCallOutcome::RpcError {
                        code: -32602,
                        message: format!("Invalid MAC address '{m}'"),
                    };
                }
            }
            if let Some(addr) = &ip {
                if !is_valid_ipv4(addr) {
                    return ToolCallOutcome::RpcError {
                        code: -32602,
                        message: format!("Invalid IPv4 address '{addr}'"),
                    };
                }
            }
            let Some(reason) = args.get_str("reason").filter(|s| !s.trim().is_empty()) else {
                return ToolCallOutcome::RpcError {
                    code: -32602,
                    message: "Missing required non-empty parameter 'reason'".to_string(),
                };
            };
            let duration_secs = args.get_u64("duration_secs").unwrap_or(600).clamp(30, 86_400);
            backend
                .quarantine_client(&QuarantineParams {
                    mac,
                    ip,
                    reason: reason.to_string(),
                    duration_secs,
                })
                .map_err(|m| ToolCallOutcome::ToolError {
                    code: -32003,
                    message: m,
                })
        }
        _ => {
            return ToolCallOutcome::RpcError {
                code: -32601,
                message: format!("Unhandled write tool '{tool_name}'"),
            };
        }
    };

    let applied = match apply_res {
        Ok(a) => a,
        Err(outcome) => return outcome,
    };

    let tx = match tx_guard.begin(
        tool_name,
        &applied.summary,
        policy.tx_timeout_secs,
        applied.rollback_snapshot.clone(),
    ) {
        Ok(t) => t,
        Err(msg) => {
            // Roll back immediately if arming the guard failed
            let _ = backend.rollback_tx("tx-aborted", tool_name, &applied.rollback_snapshot);
            return ToolCallOutcome::ToolError {
                code: -32003,
                message: msg,
            };
        }
    };

    let mut w = JsonWriter::with_capacity(applied.details_json.len() + 256);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("status", "pending_confirm");
    w.kv_str("tx_id", &tx.tx_id);
    w.kv_str("tool_name", &tx.tool_name);
    w.kv_str("summary", &tx.summary);
    w.kv_u64("confirm_within_secs", policy.tx_timeout_secs);
    w.kv_u64("deadline_epoch", tx.deadline_epoch);
    w.kv_bool("requires_confirm", true);
    w.kv_str(
        "next_action",
        "Call confirm_transaction with this tx_id within 60s or changes will automatically roll back.",
    );
    w.kv_raw("details", &applied.details_json);
    w.end_obj();
    ToolCallOutcome::Success(w.into_string())
}

pub fn is_valid_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return false;
    }
    parts
        .iter()
        .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn is_valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| !p.is_empty() && p.parse::<u8>().is_ok())
}
