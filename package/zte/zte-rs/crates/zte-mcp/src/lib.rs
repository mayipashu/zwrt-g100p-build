// SPDX-License-Identifier: GPL-2.0-only
//! Native Embedded JSON-RPC 2.0 / Streamable HTTP MCP Server for ZWRT-OS 2.0.
//!
//! Zero external crates (`std` + `zte-sys` only). Implements MCP `2025-03-26` & `2024-11-05`
//! with a strict Security Policy Engine (read-only by default, opt-in writes gated by 60s
//! `commit confirmed` rollback guard) and all 16 live router diagnostic & operational tools.

pub mod backend;
pub mod cli;
pub mod json_parse;
pub mod policy;
pub mod protocol;
pub mod server;
pub mod tools;

pub use backend::{
    IntentParams, LiveSystemBackend, McpBackend, PinGamingParams, QuarantineParams,
    SwitchWanParams, WifiChannelOptParams, WriteApplyResult,
};
pub use cli::run_cli;
pub use json_parse::{parse_json, JsonParseError, JsonValue};
pub use policy::{
    ct_eq, AuthContext, ExpiredTxInfo, McpSecurityPolicy, PendingTransaction, TransactionGuard,
    DEFAULT_TX_TIMEOUT_SECS,
};
pub use protocol::{
    ALL_RESOURCES, MCP_PROTOCOL_COMPAT, MCP_PROTOCOL_LATEST, MCP_SERVER_NAME, MCP_SERVER_VERSION,
};
pub use server::{EmbeddedHttpMcpServer, McpHttpResponse, McpServer};
pub use tools::{find_tool, ToolKind, ToolSpec, ALL_TOOLS};
