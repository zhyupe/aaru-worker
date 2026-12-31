//! Application protocol shared by WebSocket and private stdio. Validate the complete
//! legacy template before passing any work to the local executor.
mod json;
mod negotiation;
pub(crate) mod repository;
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

type Capabilities = std::collections::BTreeMap<String, String>;

#[derive(Serialize)]
struct Inventory {
    os: &'static str,
    arch: &'static str,
    capabilities: Capabilities,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery: Option<serde_json::Value>,
    #[serde(
        rename = "managementTurnProtocol",
        skip_serializing_if = "Option::is_none"
    )]
    management: Option<u8>,
    #[serde(rename = "ompCapacityVersion", skip_serializing_if = "Option::is_none")]
    omp_capacity: Option<u8>,
}

// A resolved path is not evidence that the runner speaks the required protocol.
fn discovery(paths: &Capabilities) -> serde_json::Value {
    let mut entries = serde_json::json!({});
    for adapter in ["codex", "claude", "omp", "antigravity"] {
        let (status, reason) = if paths.contains_key(adapter) {
            ("failed", "protocol_unverified")
        } else {
            ("unauthorized", "runner_not_authorized")
        };
        entries[adapter] = serde_json::json!({
            "status": status, "reason":reason,
            "features":{"models":"unknown","modes":"unknown","resume":"unknown",
                "toolApproval":"unknown","readonlyTriage":"unknown","quota":"unknown"},
            "detailsSupported":false,
            "sessionTools":{"managedMcpStdio":"unknown","scopedCli":"unknown"}
        });
    }
    entries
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
        capabilities: Capabilities::new(),
        discovery: None,
        management: None,
        omp_capacity: None,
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
    Probe {
        #[serde(rename = "turnEvidence", skip_serializing_if = "Option::is_none")]
        evidence: Option<serde_json::Value>,
        #[serde(rename = "repositoryRecovery", skip_serializing_if = "Option::is_none")]
        repository: Option<serde_json::Value>,
        inventory: Inventory,
        #[serde(rename = "ompQuota", skip_serializing_if = "Option::is_none")]
        quota: Option<bool>,
        #[serde(rename = "workspaceResources", skip_serializing_if = "Option::is_none")]
        workspace: Option<bool>,
        #[serde(rename = "readRefresh", skip_serializing_if = "Option::is_none")]
        read_refresh: Option<bool>,
        #[serde(rename = "taskHead", skip_serializing_if = "Option::is_none")]
        task_head: Option<bool>,
        #[serde(rename = "endpointInspection", skip_serializing_if = "Option::is_none")]
        endpoint: Option<bool>,
        #[serde(rename = "gitAdvertisement", skip_serializing_if = "Option::is_none")]
        advertisement: Option<bool>,
        #[serde(rename = "baseSets", skip_serializing_if = "Option::is_none")]
        base_sets: Option<bool>,
        #[serde(rename = "ownerPolicy", skip_serializing_if = "Option::is_none")]
        owner: Option<&'a crate::identity::Policy>,
    },
    #[serde(rename = "task.stat.result")]
    Stat { id: &'a str, status: &'static str },
    #[serde(rename = "probe.adapter.result")]
    Adapter {
        id: &'a str,
        available: bool,
        #[serde(rename = "resolvedPath", skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<&'static str>,
    },
    #[serde(rename = "task.error")]
    TaskError {
        id: &'a str,
        status: u16,
        code: &'static str,
        message: &'static str,
    },
}

fn encode(reply: impl serde::Serialize) -> Result<Option<Vec<u8>>, u16> {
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
    executor: &mut crate::execution::Executor,
) -> Result<Option<Vec<u8>>, u16> {
    negotiation.check(now)?;
    if raw.len() > MAX_FRAME {
        return Err(INVALID_MESSAGE);
    }
    let value: &Json = serde_json::from_slice(raw).map_err(|_| PARSE_ERROR)?;
    let [kind, id, data] = loose(value, ["type", "id", "negotiation"]).ok_or(INVALID_MESSAGE)?;
    let kind = kind.and_then(text).ok_or(INVALID_MESSAGE)?;
    let current = executor.config.clone();
    let config = current
        .as_deref()
        .filter(|cfg| matches!(kind.as_ref(), "ping" | "session.cancel") || cfg.current());
    let parse = || serde_json::from_slice::<serde_json::Value>(raw).map_err(|_| PARSE_ERROR);
    match kind.as_ref() {
        "ping" => {
            if data.is_some()
                && (raw.len() > MAX_CONTROL || unique(value, ["type", "negotiation"]).is_none())
            {
                return Err(INVALID_MESSAGE);
            }
            negotiation.tool_proof = executor.tools_current();
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            if data.is_some() {
                executor.withdraw_tools();
            }
            return encode(
                negotiation
                    .ping(
                        data,
                        now,
                        executor.execution_v2
                            && executor.read_pipes
                            && current.as_deref().is_some_and(|cfg| cfg.current()),
                    )
                    .ok_or(INVALID_MESSAGE)?,
            );
        }
        // A task's extra fields belong to its strict template, after ID validation.
        "probe" | "probe.runner" | "probe.adapter" | "task.stat" | "session.cancel"
            if data.is_some() =>
        {
            return Err(INVALID_MESSAGE);
        }
        "probe" | "probe.runner" => {
            // Legacy inventory replies are unnumbered. A scoped request
            // can instead fail independently if an earlier check is pending.
            if executor.probing() && kind == "probe" {
                return Err(INVALID_MESSAGE);
            }
            let probe = parse()?;
            let local = if let Some(ctx) = probe.get("remoteToolContext") {
                if !executor.discovery_offered
                    || probe["discoveryProtocol"] != 1
                    || raw.len() > MAX_CONTROL
                    || !requests::remote_context(value)
                    || config.is_none_or(|cfg| {
                        cfg.node_id == "stdio"
                            || (kind == "probe" && cfg.authorize_scope(ctx).is_none())
                    })
                {
                    return Err(INVALID_MESSAGE);
                }
                Some(ctx.clone())
            } else if let Some(context) = probe
                .get("localDiscovery")
                .or_else(|| probe.get("localToolContext"))
            {
                if executor.discovery_offered
                    || config.is_none_or(|cfg| cfg.node_id != "stdio")
                    || probe["discoveryProtocol"] != 1
                    || probe["executionVersions"] != serde_json::json!([2])
                    || raw.len() > MAX_CONTROL
                    || !requests::local_discovery(value)
                {
                    return Err(INVALID_MESSAGE);
                }
                Some(context.clone())
            } else {
                None
            };
            if kind == "probe.runner" {
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                {
                    let ctx = local.ok_or(INVALID_MESSAGE)?;
                    let id = id
                        .and_then(text)
                        .filter(|v| requests::uuid(v))
                        .ok_or(INVALID_MESSAGE)?;
                    if !executor.execution_v2 || !executor.runner_probe {
                        return Err(INVALID_MESSAGE);
                    }
                    if executor.probing()
                        || config.is_none_or(|cfg| {
                            cfg.node_id != "stdio" && cfg.authorize_scope(&ctx).is_none()
                        })
                        || (ctx["adapterKind"] == "antigravity" && !executor.acp_pipe)
                        || (ctx["adapterKind"] == "qoder" && !executor.qoder_pipe)
                    {
                        return encode(
                            serde_json::json!({"type":"probe.runner.result", "id":id, "mode":null}),
                        );
                    }
                    executor.probe_runner(id.as_ref(), ctx)?;
                    return Ok(None);
                }
                #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
                return Err(INVALID_MESSAGE);
            }
            let mut inventory = inventory();
            negotiation.invalidate();
            executor.tool_proofs.clear();
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            executor.withdraw_tools();
            let selected =
                (executor.discovery_offered || local.is_some()) && probe["discoveryProtocol"] == 1;
            executor.managed = config.is_some() && probe["managementTurnProtocol"] == 1;
            inventory.management = executor.managed.then_some(1);
            if let Some(cfg) = config {
                for kind in ["codex", "claude", "omp", "antigravity"] {
                    if kind == "antigravity" && !selected {
                        continue;
                    }
                    if let Some(context) = &local {
                        if context["adapterKind"] == kind
                            && cfg.runner(context, &context["runnerExclusions"]).is_some()
                        {
                            inventory
                                .capabilities
                                .insert(kind.into(), "discovered".into());
                        }
                        continue;
                    }
                    if cfg
                        .runner(
                            &serde_json::json!({"adapterKind":kind}),
                            &serde_json::Value::Null,
                        )
                        .is_some()
                    {
                        inventory
                            .capabilities
                            .insert(kind.into(), "discovered".into());
                    }
                }
            }
            let quota = (inventory.capabilities.contains_key("omp") && probe["ompQuota"] == true)
                .then_some(true);
            inventory.omp_capacity = quota.map(|_| 1);
            let workspace =
                (config.is_some() && probe["workspaceResources"] == true).then_some(true);
            if selected {
                let paths = inventory.capabilities.clone();
                // Detection of agy must not add a legacy execution capability.
                inventory.capabilities.remove("antigravity");
                inventory.discovery = Some(discovery(&paths));
            }
            executor.task_head = workspace == Some(true)
                && probe["taskHead"] == true
                && config.is_some_and(|cfg| cfg.node_id != "stdio");
            executor.endpoint_inspection = workspace == Some(true)
                && probe["endpointInspection"] == 1
                && config.is_some_and(|cfg| cfg.history.is_some());
            executor.git_advertisement = workspace == Some(true)
                && probe["gitAdvertisement"] == true
                && config.is_some_and(|cfg| cfg.node_id != "stdio");
            executor.base_sets = executor.git_advertisement && probe["baseSets"] == true;
            let mut reply = Reply::Probe {
                read_refresh: workspace.filter(|_| probe["readRefresh"] == true),
                base_sets: executor.base_sets.then_some(true),
                advertisement: executor.git_advertisement.then_some(true),
                task_head: executor.task_head.then_some(true),
                endpoint: executor.endpoint_inspection.then_some(true),
                evidence: executor.reports.negotiate(config, &probe)?,
                repository: executor.repositories.negotiate(config, &probe),
                workspace,
                quota,
                inventory,
                owner: config.map(|c| &c.policy),
            };
            executor.execution_v2 = false;
            executor.workspace_usage = false;
            executor.conditional_cleanup = false;
            executor.workspace_cleanup_v2 = false;
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            if config.is_some_and(|cfg| !cfg!(target_os = "macos") || cfg.local_worktrees)
                && probe["executionVersions"] == serde_json::json!([2])
            {
                executor.negotiate_execution(
                    serde_json::to_value(&reply).map_err(|_| PARSE_ERROR)?,
                    probe["terminalVersions"] == serde_json::json!([1]),
                    (
                        probe["acpPipeVersions"] == serde_json::json!([1]),
                        probe["turnRecoveryVersions"] == serde_json::json!([1]),
                        probe["localQoderVersions"] == serde_json::json!([1]),
                        probe["localProbeVersions"] == serde_json::json!([1]),
                        probe["localPtyVersions"] == serde_json::json!([1]),
                        probe["nativeHistoryVersions"] == serde_json::json!([1]),
                        probe["modelProbeVersions"] == serde_json::json!([1]),
                        probe["runnerProbeVersions"] == serde_json::json!([1]),
                        probe["historyResetVersions"] == serde_json::json!([1]),
                        probe["pipeCapacityVersions"] == serde_json::json!([1]),
                        probe["prelaunchCancelVersions"] == serde_json::json!([1]),
                    ),
                    (
                        probe["workspaceUsageV1"] == true,
                        probe["conditionalCleanupV1"] == true,
                        probe["workspaceCleanupV2"] == true,
                    ),
                    probe["toolAdapterVersions"] == serde_json::json!([1]),
                    local,
                )?;
                return Ok(None);
            }
            let bytes = serde_json::to_vec(&reply).map_err(|_| PARSE_ERROR)?;
            #[cfg(any(windows, target_os = "linux"))]
            if probe == serde_json::json!({"type":"probe"})
                && config.is_some_and(|cfg| cfg.node_id != "stdio")
                && bytes.len() + 4096 <= MAX_CONTROL
            {
                executor.legacy_versions(serde_json::to_value(&reply).map_err(|_| PARSE_ERROR)?)?;
                return Ok(None);
            }
            if bytes.len() <= MAX_CONTROL {
                return Ok(Some(bytes));
            }
            if let Reply::Probe { inventory, .. } = &mut reply {
                inventory.discovery = None;
            }
            return encode(reply);
        }
        _ => {}
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    if kind.starts_with("session.tools.") {
        let limit = negotiation.tool_limit().ok_or(INVALID_MESSAGE)?;
        if config.is_none() || raw.len() > limit.min(MAX_CONTROL) {
            return Err(INVALID_MESSAGE);
        }
        executor.tool_frame(kind.as_ref(), raw, now, limit, negotiation.namespaces())?;
        return Ok(None);
    }
    let id = id
        .and_then(text)
        .filter(|s| requests::uuid(s))
        .ok_or(INVALID_MESSAGE)?;
    let id = id.as_ref();
    if matches!(
        kind.as_ref(),
        "pipe.reserve" | "pipe.inspect" | "pipe.release"
    ) {
        if raw.len() > 1024 || request(value, ["sessionId", "turnId"]).is_none() {
            return Err(INVALID_MESSAGE);
        }
        return encode(executor.reservation(&parse()?).ok_or(INVALID_MESSAGE)?);
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    if kind == "turn.recover" {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query {
            r#type: String,
            id: String,
            lookup: crate::identity::Recovery,
        }
        if !executor.execution_v2 || !executor.turn_recovery || raw.len() > 4096 {
            return Err(INVALID_MESSAGE);
        }
        let q: Query = serde_json::from_slice(raw).map_err(|_| INVALID_MESSAGE)?;
        let lookup = &q.lookup;
        if q.r#type != kind
            || q.id != id
            || !requests::uuid(&lookup.session_id)
            || !requests::uuid(&lookup.turn_id)
            || (lookup.ack.is_some() && lookup.after.is_some())
            || lookup.cancel_unstarted.as_ref().is_some_and(|cancel| {
                !executor.prelaunch_cancel
                    || lookup.after != Some(0)
                    || !requests::uuid(&cancel.request_id)
                    || !requests::uuid(&cancel.instance)
                    || cancel.generation == 0
            })
        {
            return Err(INVALID_MESSAGE);
        }
        config.ok_or(INVALID_MESSAGE)?;
        let reply = serde_json::json!({"type":"turn.recovered","id":id,"turnId":lookup.turn_id,"sessionId":lookup.session_id,"status":null});
        if lookup
            .cancel_unstarted
            .as_ref()
            .is_some_and(|cancel| executor.active(&cancel.request_id))
        {
            return encode(reply);
        }
        return match executor.request_recovery(reply, q.lookup) {
            Ok(()) => Ok(None),
            // No evidence is available if the bounded reader cannot accept this lookup.
            Err(empty) => encode(empty),
        };
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    if (executor.execution_v2 || executor.has_pipe(id))
        && matches!(
            kind.as_ref(),
            "exec.input" | "exec.end" | "exec.ack" | "exec.resize" | "exec.cancel"
        )
    {
        let req = parse()?;
        if !["sessionId", "turnId"]
            .iter()
            .all(|k| req[*k].as_str().is_some_and(requests::uuid))
        {
            return Err(INVALID_MESSAGE);
        }
        if kind == "exec.cancel"
            && req.as_object().is_some_and(|m| m.len() == 4)
            && let Some(bindings) = &mut executor.tools
            && let Ok(key) = uuid::Uuid::try_parse(id)
        {
            bindings.cancel_pending(key);
        }
        return match executor.input(req) {
            Some(reply) => encode(reply),
            None => Ok(None),
        };
    }
    if kind == "task.repository_checked" {
        if unique(value, ["type", "id", "nonce", "approved"]).is_none() {
            return Err(INVALID_MESSAGE);
        }
        executor.repositories.checked(id, &parse()?);
        return Ok(None);
    }
    if kind != "session.cancel" && executor.active(id) {
        return Err(PARSE_ERROR);
    }
    let reply = match kind.as_ref() {
        "exec.start" if executor.execution_v2 => {
            let mut request = parse()?;
            let original = request.clone();
            let session = original["sessionId"]
                .as_str()
                .filter(|x| requests::uuid(x))
                .ok_or(INVALID_MESSAGE)?;
            let turn = original["turnId"]
                .as_str()
                .filter(|x| requests::uuid(x))
                .ok_or(INVALID_MESSAGE)?;
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            let grant = executor.capacity.claim(&mut request);
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            let has_proof = request["mode"] == "pipe" && executor.tool_proof(&request).is_some();
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            let edit_tools = (if request.get("edit").is_some() {
                negotiation.edit_tools()
            } else {
                negotiation.business()
            }) && request["mode"] == "pipe"
                && request["turn"]["writeMode"] == "write"
                && has_proof;
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            let tool = {
                // The workspace mode governs filesystem access. Server tools use
                // their own journal, including on coordination and triage turns.
                let coordination = (negotiation.edit_tools() || negotiation.business())
                    && request["mode"] == "pipe"
                    && request["turn"]["writeMode"] == "readonly";
                executor.claim_pipe_tools(
                    id,
                    now,
                    original.get("toolBindings"),
                    !edit_tools && !coordination,
                )
            };
            let (status, code) = if !requests::exec_start(value) {
                (400, "INVALID_WORKER_TASK")
            } else if config.is_none_or(|cfg| cfg.directory(&request["plan"]).is_none()) {
                (403, "WORKER_SCOPE_FORBIDDEN")
            } else if request["turn"].get("localCommand").is_some()
                && (!executor.local_pty || !config.is_some_and(|c| c.node_id == "stdio"))
            {
                (403, "RUNNER_NOT_AUTHORIZED")
            } else if config.is_none_or(|cfg| !cfg.authorize_start(&mut request)) {
                (
                    403,
                    if request["mode"] == "pty" {
                        "RUNNER_NOT_AUTHORIZED"
                    } else {
                        "WORKER_SCOPE_FORBIDDEN"
                    },
                )
            } else {
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                if executor.read_pipes
                    && (request.get("history").is_none()
                        || (executor.native_history
                            && (request["history"].get("previous").is_none()
                                || request["history"].get("vendor").is_some()
                                || executor.history_reset)
                            && request["mode"] == "pipe"
                            && (request["plan"]["kind"] != "triage"
                                || request["turn"]["writeMode"] == "readonly")))
                    && (request["turn"]["adapterKind"] != "qoder"
                        || (executor.qoder_pipe
                            && config.is_some_and(|c| c.node_id == "stdio")
                            && request["plan"]["kind"] != "triage"))
                    && (request["turn"]["adapterKind"] != "antigravity"
                        || (executor.acp_pipe && request["plan"]["kind"] != "triage"))
                    && (request["mode"] != "pty" || executor.pty)
                    && match request["turn"]["writeMode"].as_str() {
                        Some("readonly") => request.get("edit").is_none(),
                        Some("write") if request.get("edit").is_none() => {
                            edit_tools && request["plan"]["kind"] != "triage"
                        }
                        Some("write") => {
                            executor.read_pipes
                                && (request["edit"].is_object()
                                    || (executor.turn_recovery
                                        && (request["mode"] == "pipe"
                                            || (executor.local_pty
                                                && request["turn"]["localCommand"].is_string()))
                                        && request["edit"].is_array()))
                                && request["inputs"].is_array()
                                && request["plan"]["kind"] != "triage"
                                && (edit_tools || tool.as_ref().is_ok_and(Option::is_none))
                        }
                        _ => false,
                    }
                    && request["plan"]["repos"].as_array().is_some_and(|repos| {
                        repos.is_empty()
                            || (executor.read_pipes
                                && request["inputs"].is_array()
                                && request["plan"]["kind"] != "triage")
                    })
                {
                    let Ok(tool) = tool.and_then(|t| {
                        if (t.is_none() && request["mode"] == "pty")
                            || (t
                                .as_ref()
                                .is_some_and(|bindings| bindings.contains_key("aaru"))
                                && has_proof
                                && negotiation.tool_limit().is_some())
                        {
                            Ok(t)
                        } else {
                            Err(())
                        }
                    }) else {
                        return encode(
                            serde_json::json!({"type":"exec.error","id":id,"sessionId":session,"turnId":turn,"status":403,"code":"WORKER_SCOPE_FORBIDDEN","message":"Session tools unavailable"}),
                        );
                    };
                    let result = grant.and_then(|permit| executor.open_pipe(request, tool, permit));
                    if result.is_ok() {
                        return Ok(None);
                    }
                    let (status, code) = match result {
                        Err(429) => (429, "WORKER_BUSY"),
                        Err(403) => (403, "WORKER_SCOPE_FORBIDDEN"),
                        _ => (409, "WORKER_CAPABILITY_UNAVAILABLE"),
                    };
                    return encode(
                        serde_json::json!({"type":"exec.error","id":id,"sessionId":session,"turnId":turn,"status":status,"code":code,"message":"Pipe unavailable"}),
                    );
                }
                (409, "WORKER_CAPABILITY_UNAVAILABLE")
            };
            return encode(
                serde_json::json!({"type":"exec.error","id":id,"sessionId":session,"turnId":turn,
                "status":status,"code":code,"message":"Execution unavailable for this binding"}),
            );
        }
        "session.cancel" => {
            request(value, []).ok_or(PARSE_ERROR)?;
            executor.cancel(id);
            return Ok(None);
        }
        "task.stat" => {
            if !requests::stat(value) {
                return Err(PARSE_ERROR);
            }
            Reply::Stat {
                id,
                status: match config {
                    Some(c) => c.status(&parse()?),
                    None => "denied",
                },
            }
        }
        "probe.adapter" => {
            if !requests::adapter_probe(value) {
                return Err(PARSE_ERROR);
            }
            let req = parse()?;
            if req["adapterKind"] == "pty" {
                let path = config
                    .filter(|c| executor.local_pty && c.node_id == "stdio")
                    .and_then(|cfg| cfg.local_terminal(&req, req["command"].as_str()?));
                return encode(Reply::Adapter {
                    id,
                    available: path.is_some(),
                    path,
                    detail: None,
                });
            }
            if req.get("models").is_some()
                && (!executor.model_probe || !config.is_some_and(|c| c.node_id == "stdio"))
            {
                return encode(Reply::Adapter {
                    id,
                    available: false,
                    path: None,
                    detail: None,
                });
            }
            let qoder = req["adapterKind"] == "qoder";
            let path = config
                .filter(|c| !qoder || (executor.qoder_pipe && c.node_id == "stdio"))
                .and_then(|c| c.runner(&req, &req["runnerExclusions"]));
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            let local_version = executor.local_probe
                && config.is_some_and(|c| c.node_id == "stdio")
                && req["ompQuota"] != true;
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            if (qoder || local_version)
                && let Some(binary) = path.clone()
            {
                executor.local_version(id, req, binary)?;
                return Ok(None);
            }
            if req["ompQuota"] == true
                && let Some(binary) = path.clone()
                && executor.quota(id, binary)
            {
                return Ok(None);
            }
            Reply::Adapter {
                id,
                available: path.is_some(),
                detail: path.is_none().then_some("Worker 所有者尚未启用执行"),
                path,
            }
        }
        kind => match requests::task(kind, value).ok_or(INVALID_MESSAGE)? {
            Refusal::Storage if raw.len() > MAX_CONTROL => return Err(INVALID_MESSAGE),
            #[cfg(any(windows, target_os = "linux"))]
            Refusal::Storage if config.is_some() => {
                let Err((status, code)) = executor.storage(id, parse()?) else {
                    return Ok(None);
                };
                Reply::TaskError {
                    id,
                    status,
                    code,
                    message: "Worker storage admission failed",
                }
            }
            Refusal::Forbidden if kind == "task.repository" && config.is_some() => {
                let Err((status, code)) = executor.repository(id, parse()?, raw) else {
                    return Ok(None);
                };
                Reply::TaskError {
                    id,
                    status,
                    code,
                    message: "Repository request refused",
                }
            }
            Refusal::Retired => Reply::TaskError {
                id,
                status: 410,
                code: "MANAGED_GIT_RETIRED",
                message: "受管 Git 写入已停用，请先核实已有结果，不要重试",
            },
            Refusal::Forbidden
                if config.is_some()
                    && (kind == "task.prepare"
                        || (kind == "task.git"
                            && executor.git_advertisement
                            && (executor.base_sets || parse()?["command"]["joint"] != true)
                            && matches!(
                                parse()?["command"]["op"].as_str(),
                                Some("advertisement" | "candidate")
                            ))
                        || (kind == "task.git"
                            && executor.task_head
                            && parse()?["command"]["op"] == "head")
                        || (kind == "task.git"
                            && executor.endpoint_inspection
                            && parse()?["command"]["op"] == "endpoint")
                        || (kind == "task.git"
                            && matches!(
                                parse()?["command"]["op"].as_str(),
                                Some("verify" | "review" | "read" | "prepare" | "check")
                            ))) =>
            {
                let Err(status) = executor.resource(id, parse()?) else {
                    return Ok(None);
                };
                Reply::TaskError {
                    id,
                    status,
                    code: if status == 429 {
                        "WORKER_BUSY"
                    } else {
                        "WORKER_SCOPE_FORBIDDEN"
                    },
                    message: "Worker resource admission failed",
                }
            }
            Refusal::Forbidden
                if kind == "task.git"
                    && executor.git_advertisement
                    && !executor.base_sets
                    && parse()?["command"]["joint"] == true =>
            {
                Reply::TaskError {
                    id,
                    status: 400,
                    code: "INVALID_WORKER_TASK",
                    message: "Joint candidate inspection not negotiated",
                }
            }
            Refusal::Forbidden if kind == "task.cleanup" && config.is_some() => {
                let Err((status, code)) = executor.cleanup(id, parse()?) else {
                    return Ok(None);
                };
                Reply::TaskError {
                    id,
                    status,
                    code,
                    message: "Worker cleanup admission failed",
                }
            }
            Refusal::Forbidden if kind == "session.run.v1" && executor.managed => {
                let req = parse()?;
                let binding = req["executionBinding"].clone();
                let Err(status) = executor.admit(id, req)? else {
                    return Ok(None);
                };
                let code = match status {
                    crate::execution::RESUME_DENIED => "WORKER_RESUME_DENIED",
                    crate::execution::RUNNER_DENIED => "RUNNER_NOT_AUTHORIZED",
                    409 => "WORKER_TURN_ALREADY_RESERVED",
                    429 => "WORKER_ADMISSION_BUSY",
                    403 => "WORKER_SCOPE_FORBIDDEN",
                    _ => "WORKER_START_FAILED",
                };
                let status = if matches!(
                    status,
                    crate::execution::RESUME_DENIED | crate::execution::RUNNER_DENIED
                ) {
                    403
                } else {
                    status
                };
                return encode(
                    serde_json::json!({"type":"session.error.v1","id":id,"status":status,"code":code,"message":"Worker admission failed","notDispatched":status!=409,"executionBinding":binding}),
                );
            }
            Refusal::Forbidden if kind == "session.run" && config.is_some() => {
                match executor.admit(id, parse()?)? {
                    Ok(()) => return Ok(None),
                    Err(429) => Reply::TaskError {
                        id,
                        status: 429,
                        code: "WORKER_ADMISSION_BUSY",
                        message: "Worker busy",
                    },
                    Err(crate::execution::RUNNER_DENIED) => Reply::TaskError {
                        id,
                        status: 403,
                        code: "RUNNER_NOT_AUTHORIZED",
                        message: "Worker runner denied",
                    },
                    Err(crate::execution::RESUME_DENIED) => Reply::TaskError {
                        id,
                        status: 403,
                        code: "WORKER_RESUME_DENIED",
                        message: "Unknown triage history",
                    },
                    Err(403) => Reply::TaskError {
                        id,
                        status: 403,
                        code: "WORKER_SCOPE_FORBIDDEN",
                        message: "Worker scope denied",
                    },
                    Err(_) => Reply::TaskError {
                        id,
                        status: 500,
                        code: "WORKER_START_FAILED",
                        message: "Worker start failed",
                    },
                }
            }
            Refusal::Forbidden
                if matches!(kind, "task.upload" | "handoff.read" | "handoff.write")
                    && config.is_some() =>
            {
                let input = parse()?;
                if executor.transfer(id, input) {
                    return Ok(None);
                }
                Reply::TaskError {
                    id,
                    status: 429,
                    code: "WORKER_BUSY",
                    message: "Worker file queue is busy",
                }
            }
            Refusal::Forbidden | Refusal::Storage => Reply::TaskError {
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
