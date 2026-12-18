// SPDX-License-Identifier: GPL-2.0-only
//! JSON-RPC 2.0 and MCP (`2025-03-26` / `2024-11-05`) message dispatcher.

use crate::backend::McpBackend;
use crate::json_parse::{parse_json, JsonValue};
use crate::policy::{McpSecurityPolicy, TransactionGuard};
use crate::tools::{dispatch_tool, write_tools_list_json, ToolCallOutcome};
use zte_sys::json::JsonWriter;

pub const MCP_PROTOCOL_LATEST: &str = "2025-03-26";
pub const MCP_PROTOCOL_COMPAT: &str = "2024-11-05";
pub const MCP_SERVER_NAME: &str = "zwrt-mcp";
pub const MCP_SERVER_VERSION: &str = "2.0.0";

pub const JSONRPC_PARSE_ERROR: i32 = -32700;
pub const JSONRPC_INVALID_REQUEST: i32 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
pub const JSONRPC_INVALID_PARAMS: i32 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i32 = -32603;
pub const JSONRPC_UNAUTHORIZED: i32 = -32001;

#[derive(Clone, Copy, Debug)]
pub struct ResourceSpec {
    pub uri: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub mime_type: &'static str,
}

pub const ALL_RESOURCES: &[ResourceSpec] = &[
    ResourceSpec {
        uri: "zwrt://xray/pipeline",
        name: "Pipeline X-Ray Telemetry",
        description: "Live ZX279133 packet pipeline X-Ray JSON snapshot",
        mime_type: "application/json",
    },
    ResourceSpec {
        uri: "zwrt://npu/zcam",
        name: "NPU ZCAM & Offload Counters",
        description: "Hardware ZCAM, L2BR PPU, and conntrack offload telemetry",
        mime_type: "application/json",
    },
    ResourceSpec {
        uri: "zwrt://wifi/woe",
        name: "Wi-Fi 7 MLO & WOE Status",
        description: "MT7993 WOE direct-path stats and STA/MLO client snapshot",
        mime_type: "application/json",
    },
    ResourceSpec {
        uri: "zwrt://optical/ddm",
        name: "PON Optical DDM",
        description: "PON SeqLock v4 SHM optical transceiver health and history",
        mime_type: "application/json",
    },
    ResourceSpec {
        uri: "zwrt://fttr/topology",
        name: "FTTR Mini-OLT Topology",
        description: "ZX279201 Mini-OLT laser safety and slave ONU topology",
        mime_type: "application/json",
    },
    ResourceSpec {
        uri: "zwrt://flight/events",
        name: "Flight Recorder Events",
        description: "Bounded ring-buffer hardware anomaly events",
        mime_type: "application/json",
    },
    ResourceSpec {
        uri: "zwrt://memory/budget",
        name: "Memory & cgroup v2 Budget",
        description: "System RAM, ZRAM compression, and cgroup v2 slice usage",
        mime_type: "application/json",
    },
    ResourceSpec {
        uri: "zwrt://mesh/topology",
        name: "Wi-Fi 7 Mesh Topology",
        description: "zte-mesh cluster nodes, backhaul, and steering metrics",
        mime_type: "application/json",
    },
    ResourceSpec {
        uri: "zwrt://config/current",
        name: "Current ZWRT-OS Configuration",
        description: "Declarative /etc/zwrt/config.toml document",
        mime_type: "application/toml",
    },
];

#[derive(Clone, Debug)]
pub struct DispatchOutput {
    /// `None` for pure notifications (JSON-RPC 2.0 requires no response body; HTTP 202).
    pub response_json: Option<String>,
    /// True if this payload included an `initialize` request (signals HTTP layer to assign session id).
    pub initialized: bool,
}

pub fn handle_raw_jsonrpc(
    raw: &str,
    policy: &McpSecurityPolicy,
    tx_guard: &TransactionGuard,
    backend: &dyn McpBackend,
) -> DispatchOutput {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DispatchOutput {
            response_json: Some(make_error_json(
                &JsonValue::Null,
                JSONRPC_PARSE_ERROR,
                "Empty JSON-RPC payload",
            )),
            initialized: false,
        };
    }

    let val = match parse_json(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return DispatchOutput {
                response_json: Some(make_error_json(
                    &JsonValue::Null,
                    JSONRPC_PARSE_ERROR,
                    &e.to_string(),
                )),
                initialized: false,
            };
        }
    };

    match val {
        JsonValue::Object(_) => {
            let (resp, initialized) = dispatch_single(&val, policy, tx_guard, backend);
            DispatchOutput {
                response_json: resp,
                initialized,
            }
        }
        JsonValue::Array(items) => {
            if items.is_empty() {
                return DispatchOutput {
                    response_json: Some(make_error_json(
                        &JsonValue::Null,
                        JSONRPC_INVALID_REQUEST,
                        "Empty JSON-RPC batch array",
                    )),
                    initialized: false,
                };
            }
            let mut responses = Vec::new();
            let mut any_init = false;
            for item in &items {
                let (resp, init) = dispatch_single(item, policy, tx_guard, backend);
                any_init |= init;
                if let Some(r) = resp {
                    responses.push(r);
                }
            }
            if responses.is_empty() {
                DispatchOutput {
                    response_json: None,
                    initialized: any_init,
                }
            } else {
                let mut joined = String::with_capacity(responses.len() * 128);
                joined.push('[');
                for (i, r) in responses.iter().enumerate() {
                    if i > 0 {
                        joined.push(',');
                    }
                    joined.push_str(r);
                }
                joined.push(']');
                DispatchOutput {
                    response_json: Some(joined),
                    initialized: any_init,
                }
            }
        }
        _ => DispatchOutput {
            response_json: Some(make_error_json(
                &JsonValue::Null,
                JSONRPC_INVALID_REQUEST,
                "JSON-RPC request must be an object or non-empty array",
            )),
            initialized: false,
        },
    }
}

fn dispatch_single(
    req: &JsonValue,
    policy: &McpSecurityPolicy,
    tx_guard: &TransactionGuard,
    backend: &dyn McpBackend,
) -> (Option<String>, bool) {
    if req.as_object().is_none() {
        return (
            Some(make_error_json(
                &JsonValue::Null,
                JSONRPC_INVALID_REQUEST,
                "JSON-RPC message must be a JSON object",
            )),
            false,
        );
    }

    let id = req.get("id");
    let is_notification = id.is_none();

    if req.get_str("jsonrpc") != Some("2.0") {
        if is_notification {
            return (None, false);
        }
        return (
            Some(make_error_json(
                id.unwrap_or(&JsonValue::Null),
                JSONRPC_INVALID_REQUEST,
                "Field 'jsonrpc' must equal \"2.0\"",
            )),
            false,
        );
    }

    let Some(method) = req.get_str("method") else {
        if is_notification {
            return (None, false);
        }
        return (
            Some(make_error_json(
                id.unwrap_or(&JsonValue::Null),
                JSONRPC_INVALID_REQUEST,
                "Missing string field 'method'",
            )),
            false,
        );
    };

    let empty_obj = JsonValue::Object(Vec::new());
    let params = req.get("params").unwrap_or(&empty_obj);

    match method {
        "initialize" => {
            let client_ver = params
                .get_str("protocolVersion")
                .unwrap_or(MCP_PROTOCOL_LATEST);
            let negotiated = if client_ver == MCP_PROTOCOL_COMPAT {
                MCP_PROTOCOL_COMPAT
            } else {
                MCP_PROTOCOL_LATEST
            };
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_str("protocolVersion", negotiated);
            w.key_obj("capabilities");
            w.key_obj("tools");
            w.kv_bool("listChanged", false);
            w.end_obj();
            w.key_obj("resources");
            w.kv_bool("subscribe", false);
            w.kv_bool("listChanged", false);
            w.end_obj();
            w.end_obj();
            w.key_obj("serverInfo");
            w.kv_str("name", MCP_SERVER_NAME);
            w.kv_str("version", MCP_SERVER_VERSION);
            w.end_obj();
            w.kv_str(
                "instructions",
                if policy.allow_writes {
                    "ZWRT-OS 2.0 native MCP server (read+write enabled). All mutating write tools require confirm_transaction(tx_id) within 60 seconds or automatically roll back."
                } else {
                    "ZWRT-OS 2.0 native MCP server (read-only mode). Diagnostic tools and resources are active; write tools require mcp.allow_writes = true in /etc/zwrt/config.toml."
                },
            );
            w.end_obj();
            let resp = id.map(|req_id| make_result_json(req_id, w.as_str()));
            (resp, true)
        }
        "notifications/initialized" | "notifications/cancelled" => (None, false),
        "ping" => {
            let resp = id.map(|req_id| make_result_json(req_id, "{}"));
            (resp, false)
        }
        "tools/list" => {
            let mut w = JsonWriter::with_capacity(4096);
            write_tools_list_json(&mut w, policy);
            let resp = id.map(|req_id| make_result_json(req_id, w.as_str()));
            (resp, false)
        }
        "tools/call" => {
            if is_notification {
                return (None, false);
            }
            let req_id = id.unwrap();
            let Some(name) = params.get_str("name") else {
                return (
                    Some(make_error_json(
                        req_id,
                        JSONRPC_INVALID_PARAMS,
                        "tools/call requires params.name string",
                    )),
                    false,
                );
            };
            let tool_args = params.get("arguments").unwrap_or(&empty_obj);
            if tool_args.as_object().is_none() && !tool_args.is_null() {
                return (
                    Some(make_error_json(
                        req_id,
                        JSONRPC_INVALID_PARAMS,
                        "tools/call params.arguments must be a JSON object",
                    )),
                    false,
                );
            }
            let outcome = dispatch_tool(name, tool_args, policy, tx_guard, backend);
            let resp = match outcome {
                ToolCallOutcome::Success(json_text) => {
                    let mut w = JsonWriter::with_capacity(json_text.len() + 96);
                    w.begin_obj();
                    w.key_arr("content");
                    w.begin_obj();
                    w.kv_str("type", "text");
                    w.kv_str("text", &json_text);
                    w.end_obj();
                    w.end_arr();
                    w.kv_bool("isError", false);
                    w.end_obj();
                    make_result_json(req_id, w.as_str())
                }
                ToolCallOutcome::ToolError { code, message } => {
                    let mut err_payload = JsonWriter::with_capacity(message.len() + 64);
                    err_payload.begin_obj();
                    err_payload.kv_bool("ok", false);
                    err_payload.kv_i64("code", code as i64);
                    err_payload.kv_str("error", &message);
                    err_payload.end_obj();

                    let mut w = JsonWriter::with_capacity(err_payload.as_str().len() + 96);
                    w.begin_obj();
                    w.key_arr("content");
                    w.begin_obj();
                    w.kv_str("type", "text");
                    w.kv_str("text", err_payload.as_str());
                    w.end_obj();
                    w.end_arr();
                    w.kv_bool("isError", true);
                    w.end_obj();
                    make_result_json(req_id, w.as_str())
                }
                ToolCallOutcome::RpcError { code, message } => {
                    make_error_json(req_id, code, &message)
                }
            };
            (Some(resp), false)
        }
        "resources/list" => {
            let mut w = JsonWriter::with_capacity(1536);
            w.begin_obj();
            w.key_arr("resources");
            for r in ALL_RESOURCES {
                w.begin_obj();
                w.kv_str("uri", r.uri);
                w.kv_str("name", r.name);
                w.kv_str("description", r.description);
                w.kv_str("mimeType", r.mime_type);
                w.end_obj();
            }
            w.end_arr();
            w.end_obj();
            let resp = id.map(|req_id| make_result_json(req_id, w.as_str()));
            (resp, false)
        }
        "resources/read" => {
            if is_notification {
                return (None, false);
            }
            let req_id = id.unwrap();
            let Some(uri) = params.get_str("uri") else {
                return (
                    Some(make_error_json(
                        req_id,
                        JSONRPC_INVALID_PARAMS,
                        "resources/read requires params.uri string",
                    )),
                    false,
                );
            };
            let Some(spec) = ALL_RESOURCES.iter().find(|r| r.uri == uri) else {
                return (
                    Some(make_error_json(
                        req_id,
                        JSONRPC_INVALID_PARAMS,
                        &format!("Unknown resource URI '{uri}'"),
                    )),
                    false,
                );
            };
            let content_res = match uri {
                "zwrt://xray/pipeline" => backend.get_pipeline_xray(),
                "zwrt://npu/zcam" => backend.get_npu_zcam_stats(),
                "zwrt://wifi/woe" => backend.get_wifi_woe_clients(),
                "zwrt://optical/ddm" => backend.get_optical_health(),
                "zwrt://fttr/topology" => backend.get_fttr_topology(),
                "zwrt://flight/events" => backend.get_flight_recorder_events(50, None),
                "zwrt://memory/budget" => backend.get_memory_budget(),
                "zwrt://mesh/topology" => backend.get_mesh_nodes(),
                "zwrt://config/current" => backend.read_config_toml(),
                _ => Err(format!("Unsupported resource URI '{uri}'")),
            };
            match content_res {
                Ok(text) => {
                    let mut w = JsonWriter::with_capacity(text.len() + 128);
                    w.begin_obj();
                    w.key_arr("contents");
                    w.begin_obj();
                    w.kv_str("uri", spec.uri);
                    w.kv_str("mimeType", spec.mime_type);
                    w.kv_str("text", &text);
                    w.end_obj();
                    w.end_arr();
                    w.end_obj();
                    (Some(make_result_json(req_id, w.as_str())), false)
                }
                Err(msg) => (
                    Some(make_error_json(req_id, JSONRPC_INTERNAL_ERROR, &msg)),
                    false,
                ),
            }
        }
        other => {
            if is_notification {
                return (None, false);
            }
            (
                Some(make_error_json(
                    id.unwrap(),
                    JSONRPC_METHOD_NOT_FOUND,
                    &format!("Method '{other}' not found"),
                )),
                false,
            )
        }
    }
}

pub fn make_result_json(id: &JsonValue, result_raw: &str) -> String {
    let mut w = JsonWriter::with_capacity(result_raw.len() + 64);
    w.begin_obj();
    w.kv_str("jsonrpc", "2.0");
    w.key("id");
    id.write_to(&mut w);
    w.kv_raw("result", result_raw);
    w.end_obj();
    w.into_string()
}

pub fn make_error_json(id: &JsonValue, code: i32, message: &str) -> String {
    let mut w = JsonWriter::with_capacity(message.len() + 96);
    w.begin_obj();
    w.kv_str("jsonrpc", "2.0");
    w.key("id");
    id.write_to(&mut w);
    w.key_obj("error");
    w.kv_i64("code", code as i64);
    w.kv_str("message", message);
    w.end_obj();
    w.end_obj();
    w.into_string()
}
