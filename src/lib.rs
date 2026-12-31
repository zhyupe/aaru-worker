//! Shared protocol and session adapters. Only a trusted host may supply a
//! turn-bound channel. Adapters cannot select a transport on failure.
pub mod bindings;
pub mod duplex;
pub mod tool_channel;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod unix_process;
#[cfg(windows)]
pub mod windows_process;

mod cli;
mod input;
mod mcp;
pub mod recovery;
pub mod skills;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{future::Future, io};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Mcp,
    Cli,
}

#[derive(Debug)]
pub enum Request {
    List,
    Call {
        name: String,
        arguments: Map<String, Value>,
    },
}

/// Implemented by the owner of an authenticated private channel. `call_id` is
/// a client correlation ID, not an RPC ID, transport ID or operation ID. The
/// owner enforces binding lifetime, full wire-frame limits and write ordering.
pub trait PrivateChannel {
    fn request(&self, call_id: Uuid, request: Request) -> impl Future<Output = ToolResult> + Send;

    /// Signal cancellation without waiting for a request slot or assuming that
    /// a registered operation has been undone.
    fn cancel(&self, call_id: Uuid);
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolError {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

/// The channel returns the server's validated result, including a receipt on
/// ambiguous writes. The adapters never infer an operation state from IO.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ToolError>,
}

impl ToolResult {
    fn failure(code: &str, message: &str) -> Self {
        Self {
            ok: false,
            operation_id: None,
            state: None,
            data: None,
            error: Some(ToolError {
                code: code.into(),
                message: message.into(),
                retryable: code == "BUSY",
                next_action: None,
                field: None,
            }),
        }
    }

    fn too_large(operation_id: Option<String>) -> Self {
        let mut result = Self::failure("TOO_LARGE", "Byte limit exceeded");
        if operation_id.is_some() {
            result.error.as_mut().unwrap().next_action = Some("operation_status".into());
            result.operation_id = operation_id;
        }
        result
    }
}

pub struct Client<C> {
    channel: C,
    mode: Mode,
    limit: usize,
}

impl<C: PrivateChannel> Client<C> {
    /// Both parameters come from the trusted binding, never from agent input.
    pub fn new(channel: C, mode: Mode, max_bytes: usize) -> Self {
        Self {
            channel,
            mode,
            limit: max_bytes.min(1024 * 1024),
        }
    }
}

impl Request {
    // These fields identify the target of a business action, not the caller.
    // They stay inside arguments. Session identity comes from the bound channel,
    // and only the server validates tool payloads and authorizes their targets.
    fn reserved(name: &str, key: &str) -> bool {
        match key {
            "url" => !matches!(name, "request_repository" | "link_document"),
            "taskId" => name != "route_to_task",
            "sessionId" | "nodeId" | "turnId" => name != "execution_read",
            "operationId" => !matches!(name, "operation_status" | "execution_read"),
            "user" | "role" | "permissions" | "binding" | "token" | "secret" | "callbackUrl"
            | "_meta" => true,
            _ => false,
        }
    }

    fn call(name: String, arguments: Map<String, Value>) -> Option<Self> {
        // Only a tool name and data cross this boundary. In particular there
        // are no flags, transport options, caller context or write IDs. The
        // server validates the complete tool-specific schema and permissions.
        if !(1..=128).contains(&name.len())
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || arguments.keys().any(|key| Self::reserved(&name, key))
        {
            return None;
        }
        Some(Self::Call { name, arguments })
    }
}

// Cap serialization itself, including JSON escaping and the MCP text copy.
// A failed encoding must not leak even a prefix of a frame to stdout.
struct Frame {
    bytes: Vec<u8>,
    limit: usize,
}

fn oversized() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "session tool frame too large")
}

impl io::Write for Frame {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.limit - self.bytes.len() {
            return Err(oversized());
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode(value: &impl Serialize, limit: usize) -> io::Result<Vec<u8>> {
    let mut frame = Frame {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut frame, value)?;
    Ok(frame.bytes)
}

async fn emit(out: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> io::Result<()> {
    out.write_all(frame).await?;
    out.write_all(b"\n").await?;
    out.flush().await
}

pub fn strip_management_env(cmd: &mut std::process::Command) {
    for (k, _) in std::env::vars_os() {
        if managed(&k) {
            cmd.env_remove(k);
        }
    }
}
fn managed(k: &std::ffi::OsStr) -> bool {
    k.to_string_lossy()
        .to_ascii_uppercase()
        .starts_with("AARU_")
}
fn agent_env(
    runtime: &std::path::Path,
    args: &[String],
) -> std::io::Result<Vec<(std::ffi::OsString, std::ffi::OsString)>> {
    let mut vars: Vec<_> = std::env::vars_os().filter(|(k, _)| !managed(k)).collect();
    let overlay = runtime.join("omp.yml");
    if overlay.is_file() {
        let key = "PI_CONFIG_FILES";
        let mut paths: Vec<_> = std::env::var_os(key)
            .map(|v| std::env::split_paths(&v).collect())
            .unwrap_or_default();
        paths.push(overlay);
        vars.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
        vars.push((
            key.into(),
            std::env::join_paths(paths).map_err(std::io::Error::other)?,
        ));
    }
    if args == ["--sdk"] {
        vars.retain(|(k, _)| !k.eq_ignore_ascii_case("QODER_AGENT_SDK_DAEMON"));
        vars.push(("QODER_AGENT_SDK_DAEMON".into(), "1".into()));
    }
    for (k, v) in &mut vars {
        if k.eq_ignore_ascii_case("PATH") && runtime.join("aaru-session.binding").is_file() {
            *v = std::env::join_paths(
                std::iter::once(runtime.to_owned()).chain(std::env::split_paths(v)),
            )
            .map_err(std::io::Error::other)?;
        }
    }
    vars.sort_by_key(|(k, _)| k.to_string_lossy().to_ascii_uppercase());
    Ok(vars)
}
