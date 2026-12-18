// SPDX-License-Identifier: GPL-2.0-only
//! Single-process unified `epoll` + `timerfd` + `signalfd` control plane daemon,
//! embedded HTTP/1.1 + SSE server, and sub-0.3ms Unix Domain Socket IPC server
//! for ZWRT-OS 2.0 (`zte-agentd`, target RSS <= 3.5 MiB, 0% idle CPU).

pub mod auth;
#[cfg(target_os = "linux")]
pub mod cli;
#[cfg(target_os = "linux")]
pub mod epoll_sys;
pub mod http;
pub mod ipc;
#[cfg(target_os = "linux")]
pub mod server;
pub mod telemetry;
pub mod traits;

pub use auth::{
    ct_eq, extract_cookie, hash_password_salted, verify_password_salted, AuthConfig, AuthDecision,
    AuthLayer, AuthMethod, SESSION_COOKIE_NAME,
};
#[cfg(target_os = "linux")]
pub use cli::{run_cli, run_with_all_providers, run_with_providers};
pub use ipc::{query_unix_socket, DEFAULT_UNIX_SOCK_PATH};
#[cfg(target_os = "linux")]
pub use server::{AgentConfig, AgentHandle, AgentServer};
pub use telemetry::{MemorySnapshot, TelemetrySampler};
pub use traits::{
    compute_toml_diff_json, inspect_sysupgrade_tar, preflight_validate_toml, redact_sensitive_text,
    CockpitAssetProvider, DefaultCockpitAssets, DefaultSubsystemHooks, McpHandler, McpHttpRequest,
    McpHttpResponse, StandaloneMcpHandler, StaticAsset, SubsystemHooks,
};
