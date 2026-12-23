//! Application protocol shared by WebSocket and private stdio. This worker has
//! no executor: validation distinguishes a bad template from a denied request.
mod json;
mod negotiation;
mod repository;
mod requests;

#[cfg(test)]
mod tests;

use json::{Json, loose, request, text, unique};
pub(crate) use negotiation::Negotiation;
use requests::Refusal;
use serde::Serialize;
use std::env::consts::{ARCH, OS};
use std::time::Instant;

const MIB: usize = 1024 * 1024;
const MAX_ENCODED_FILE: usize = (10 * MIB).div_ceil(3) * 4;
pub const MAX_FRAME: usize = MAX_ENCODED_FILE + 2 * MIB;
pub const MAX_CONTROL: usize = MIB + 8 * 1024;

const INVALID_MESSAGE: u16 = 4008;
const PARSE_ERROR: u16 = 4011;

#[derive(Serialize)]
struct Capabilities {}

#[derive(Serialize)]
struct Inventory {
    os: &'static str,
    arch: &'static str,
    capabilities: Capabilities,
}

fn inventory() -> Inventory {
    Inventory {
        os: match OS {
            "windows" => "win32",
            "macos" => "darwin",
            "solaris" | "illumos" => "sunos",
            other => other,
        },
        arch: match ARCH {
            "x86_64" => "x64",
            "x86" => "ia32",
            "aarch64" => "arm64",
            "powerpc" => "ppc",
            "powerpc64" => "ppc64",
            "mips" if cfg!(target_endian = "little") => "mipsel",
            "loongarch64" => "loong64",
            other => other,
        },
        capabilities: Capabilities {},
    }
}

#[derive(Serialize)]
#[serde(tag = "type")]
enum Reply<'a> {
    #[serde(rename = "pong")]
    Pong {
        #[serde(skip_serializing_if = "Option::is_none")]
        negotiation: Option<negotiation::Pong<'a>>,
    },
    #[serde(rename = "probe.result")]
    Probe { inventory: Inventory },
    #[serde(rename = "task.stat.result")]
    Stat { id: &'a str, status: &'static str },
    #[serde(rename = "probe.adapter.result")]
    Adapter {
        id: &'a str,
        available: bool,
        detail: &'static str,
    },
    #[serde(rename = "task.error")]
    TaskError {
        id: &'a str,
        status: u16,
        code: &'static str,
        message: &'static str,
    },
}

fn encode(reply: Reply<'_>) -> Result<Option<Vec<u8>>, u16> {
    let bytes = serde_json::to_vec(&reply).map_err(|_| PARSE_ERROR)?;
    if bytes.len() > MAX_CONTROL {
        return Err(INVALID_MESSAGE);
    }
    Ok(Some(bytes))
}

/// A successful cancellation has no reply. Errors are application close codes;
/// the stdio transport invalidates the pipe rather than serializing them.
pub fn respond(
    raw: &[u8],
    negotiation: &mut Negotiation,
    now: Instant,
) -> Result<Option<Vec<u8>>, u16> {
    negotiation.check(now)?;
    if raw.len() > MAX_FRAME {
        return Err(INVALID_MESSAGE);
    }
    let value: &Json = serde_json::from_slice(raw).map_err(|_| PARSE_ERROR)?;
    let [kind, id, data] = loose(value, ["type", "id", "negotiation"]).ok_or(INVALID_MESSAGE)?;
    let kind = kind.and_then(text).ok_or(INVALID_MESSAGE)?;
    match kind.as_ref() {
        "ping" => {
            if data.is_some()
                && (raw.len() > MAX_CONTROL || unique(value, ["type", "negotiation"]).is_none())
            {
                return Err(INVALID_MESSAGE);
            }
            return encode(negotiation.ping(data, now).ok_or(INVALID_MESSAGE)?);
        }
        // A task's extra fields belong to its strict template, after ID validation.
        "probe" | "probe.adapter" | "task.stat" | "session.cancel" if data.is_some() => {
            return Err(INVALID_MESSAGE);
        }
        "probe" => {
            return encode(Reply::Probe {
                inventory: inventory(),
            });
        }
        _ => {}
    }
    let id = id
        .and_then(text)
        .filter(|s| requests::uuid(s))
        .ok_or(INVALID_MESSAGE)?;
    let id = id.as_ref();
    let reply = match kind.as_ref() {
        "session.cancel" => return request(value, []).map(|_| None).ok_or(PARSE_ERROR),
        "task.stat" => {
            if !requests::stat(value) {
                return Err(PARSE_ERROR);
            }
            Reply::Stat {
                id,
                status: "denied",
            }
        }
        "probe.adapter" => {
            if !requests::adapter_probe(value) {
                return Err(PARSE_ERROR);
            }
            Reply::Adapter {
                id,
                available: false,
                detail: "Worker 所有者尚未启用执行",
            }
        }
        kind => match requests::task(kind, value).ok_or(INVALID_MESSAGE)? {
            Refusal::Retired => Reply::TaskError {
                id,
                status: 410,
                code: "MANAGED_GIT_RETIRED",
                message: "受管 Git 写入已停用，请先核实已有结果，不要重试",
            },
            Refusal::Forbidden => Reply::TaskError {
                id,
                status: 403,
                code: "WORKER_SCOPE_FORBIDDEN",
                message: "Worker 所有者未授权此任务",
            },
            Refusal::Invalid => Reply::TaskError {
                id,
                status: 400,
                code: "INVALID_WORKER_TASK",
                message: "Worker 任务请求不符合固定模板",
            },
        },
    };
    encode(reply)
}
