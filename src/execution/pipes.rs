//! Runtime for a single native execution. I/O never runs on the control thread.
mod history;
use super::*;
use aaru_worker::duplex::{Event as PipeEvent, Fault, MAX_FRAMES, Stream};
use aaru_worker::{
    bindings::{Bindings, Endpoints},
    tool_channel::Channel,
};
use std::{
    sync::mpsc::{Receiver, SyncSender, sync_channel},
    time::Instant,
};
use uuid::Uuid;

struct Bound {
    proof: RunnerProof,
    endpoints: Endpoints,
    channels: Vec<Channel>,
    outbound: ReceiverBytes,
}
type ReceiverBytes = tokio::sync::mpsc::Receiver<Vec<u8>>;
struct Link(Uuid, Channel, bool);
impl Drop for Link {
    fn drop(&mut self) {
        self.1.close();
    }
}

// The first lookup opens and checks the on-disk ledger. Keep that work off
// the socket thread. A single reader preserves query/ack order on this peer.
pub(super) type RecoveryQueue = (SyncSender<(Value, identity::Recovery)>, JoinHandle<()>);

impl Executor {
    pub(crate) fn request_recovery(
        &mut self,
        reply: Value,
        lookup: identity::Recovery,
    ) -> Result<(), Value> {
        let sender = match &self.recovery {
            Some((sender, _)) => sender,
            None => {
                let Some(cfg) = self.config.clone() else {
                    return Err(reply);
                };
                let tx = self.tx.clone();
                let (sender, requests) =
                    sync_channel::<(Value, identity::Recovery)>(2 * MAX_JOBS_PER_POOL);
                let worker = thread::Builder::new().spawn(move || {
                    for (mut response, lookup) in requests {
                        if tx.is_closed() {
                            break;
                        }
                        if cfg.current()
                            && let Ok(Some(status)) = cfg
                                .coordinator()
                                .and_then(|c| c.recover(&cfg.records, &cfg.node_id, &lookup))
                            && cfg.current()
                        {
                            if let Some(slots) = cfg.coordinator().ok().and_then(|c| c.slots.get())
                                && status["reaped"].is_string()
                                && let Some(generation) = status["generation"].as_u64()
                                && let (Ok(session), Ok(turn)) = (
                                    Uuid::try_parse(&lookup.session_id),
                                    Uuid::try_parse(&lookup.turn_id),
                                )
                            {
                                slots.reconcile(session, turn, generation);
                            }
                            response["status"] = status;
                        }
                        let mut data = response.to_string().into_bytes();
                        if data.len() > crate::protocol::MAX_CONTROL {
                            response["status"] = Value::Null;
                            data = response.to_string().into_bytes();
                        }
                        if tx.blocking_send(Event(data, None)).is_err() {
                            break;
                        }
                    }
                });
                let Ok(worker) = worker else {
                    return Err(reply);
                };
                &self.recovery.insert((sender, worker)).0
            }
        };
        use std::sync::mpsc::TrySendError::{Disconnected, Full};
        sender.try_send((reply, lookup)).map_err(|err| match err {
            Full((reply, _)) | Disconnected((reply, _)) => reply,
        })
    }

    pub(crate) fn withdraw_tools(&mut self) {
        if let Some(bindings) = &mut self.tools {
            bindings.withdraw();
        }
        for pipe in self.pipes.values() {
            for link in &pipe.links {
                link.1.close();
                pipe.cancel.store(true, Ordering::Release);
            }
        }
    }
    #[cfg(test)]
    pub(crate) fn claim_tools(
        &mut self,
        id: &str,
        now: Instant,
        manifest: Option<&Value>,
    ) -> Result<Option<Endpoints>, ()> {
        self.claim_pipe_tools(id, now, manifest, true)
    }
    pub(crate) fn claim_pipe_tools(
        &mut self,
        id: &str,
        now: Instant,
        manifest: Option<&Value>,
        readonly: bool,
    ) -> Result<Option<Endpoints>, ()> {
        let Some(bindings) = &mut self.tools else {
            return if manifest.is_none() {
                Ok(None)
            } else {
                Err(())
            };
        };
        let id = Uuid::try_parse(id).map_err(|_| ())?;
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Entry {
            namespace: String,
            binding: String,
        }
        let list = match manifest {
            Some(v) => match serde_json::from_value::<Vec<Entry>>(v.clone()) {
                Ok(entries) if (1..=16).contains(&entries.len()) => Some(
                    entries
                        .into_iter()
                        .map(|e| Uuid::try_parse(&e.binding).map(|handle| (e.namespace, handle)))
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|_| bindings.cancel_pending(id))?,
                ),
                _ => {
                    bindings.cancel_pending(id);
                    return Err(());
                }
            },
            None => None,
        };
        bindings
            .claim_pipe(id, list.as_deref(), readonly, now)
            .map_err(|_| ())
    }
    pub(crate) fn tool_frame(
        &mut self,
        kind: &str,
        raw: &[u8],
        now: Instant,
        limit: usize,
        namespaces: bool,
    ) -> Result<(), u16> {
        const INVALID: u16 = 4008;
        let bindings = match &mut self.tools {
            Some(previous) => previous,
            None => self.tools.insert(
                Bindings::negotiated(
                    2,
                    &[
                        "process.duplex.v1",
                        "workspace.native.v1",
                        "session.tools.v1",
                        "session.tools.manifest.v1",
                        "session.tools.namespaces.v1",
                    ],
                    limit,
                )
                .map_err(|_| INVALID)?,
            ),
        };
        bindings.set_limit(limit);
        if kind == "session.tools.bind" {
            if !namespaces
                && serde_json::from_slice::<Value>(raw)
                    .map_err(|_| INVALID)?
                    .get("namespace")
                    .is_some()
            {
                return Err(INVALID);
            }
            return bindings.bind(raw, now, |_| None).map_err(|_| INVALID);
        }
        let value: Value = serde_json::from_slice(raw).map_err(|_| INVALID)?;
        let id = Uuid::try_parse(value["binding"].as_str().ok_or(INVALID)?).map_err(|_| INVALID)?;
        let route = self
            .pipes
            .values()
            .find(|p| p.links.iter().any(|link| link.0 == id));
        match kind {
            "session.tools.revoke" => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields, rename_all = "camelCase")]
                struct Revoke {
                    r#type: String,
                    version: u8,
                    binding: String,
                    request_id: String,
                }
                let revoke: Revoke = serde_json::from_slice(raw).map_err(|_| INVALID)?;
                if revoke.r#type != kind
                    || revoke.version != 1
                    || revoke.binding != id.to_string()
                    || Uuid::try_parse(&revoke.request_id).is_err()
                {
                    return Err(INVALID);
                }
                bindings.revoke(id).map_err(|_| INVALID)?;
                if let Some(pipe) = route {
                    // A plugin account can be withdrawn independently of the
                    // session. Only core revocation terminates the entire pipe.
                    if let Some(plugin) = pipe.links.iter().find(|link| link.0 == id && !link.2) {
                        plugin.1.close();
                    } else {
                        for link in &pipe.links {
                            link.1.close();
                        }
                        pipe.cancel.store(true, Ordering::Release);
                    }
                }
            }
            "session.tools.result" => {
                if let Some(link) = route.and_then(|p| p.links.iter().find(|link| link.0 == id)) {
                    link.1.receive(raw);
                }
            }
            _ => return Err(INVALID),
        }
        Ok(())
    }
}

pub(super) struct Route {
    pty: bool,
    acp: bool,
    links: Vec<Link>,
    session: String,
    turn: String,
    // Monotonic. Once started, the channel itself tracks whether stdin closed.
    started: Arc<AtomicBool>,
    input: SyncSender<Value>,
    cancel: Arc<AtomicBool>,
}

fn input_queue() -> (SyncSender<Value>, Receiver<Value>) {
    // The peer can acknowledge a full output window while one serialized
    // stdin, EOF or resize operation is still waiting for this route.
    sync_channel(MAX_FRAMES + 1)
}

fn frame(req: &Value, kind: &str, mut data: Value) -> Value {
    for field in ["id", "sessionId", "turnId"] {
        data[field] = req[field].clone();
    }
    data["type"] = json!(format!("exec.{kind}"));
    data
}
fn reject(req: &Value, status: u16, code: &str) -> Value {
    let mut data =
        json!({"rejectedType":req["type"],"status":status,"code":code,"message":"Frame rejected"});
    if req["seq"].is_u64() {
        data["seq"] = req["seq"].clone()
    }
    if matches!(req["direction"].as_str(), Some("input" | "output")) {
        data["direction"] = req["direction"].clone()
    }
    frame(req, "reject", data)
}
fn error(req: &Value, status: u16, code: &str) -> Value {
    frame(
        req,
        "error",
        json!({"status":status,"code":code,"message":"Worker execution failed"}),
    )
}

fn disk_full(req: &Value) -> Value {
    error(req, 507, "WORKER_DISK_FULL")
}

fn no_space(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

impl Executor {
    pub(crate) fn input(&self, req: Value) -> Option<Value> {
        let key = req["id"].as_str()?;
        let cancel = req["type"] == "exec.cancel";
        let Some(route) = self
            .pipes
            .get(key)
            .filter(|r| r.session == req["sessionId"] && r.turn == req["turnId"])
        else {
            if cancel {
                return None;
            }
            return Some(reject(&req, 403, "RUNNER_INPUT_DENIED"));
        };
        if cancel {
            if req.as_object()?.len() != 4 {
                return Some(reject(&req, 400, "INVALID_WORKER_TASK"));
            }
            route.cancel.store(true, Ordering::Release);
            return None;
        }
        if !route.started.load(Ordering::Acquire) {
            return Some(reject(&req, 409, "WORKER_INPUT_STATE"));
        }
        let len = req.as_object()?.len();
        let valid = match req["type"].as_str()? {
            "exec.input" => len == 6 && req["data"].is_string(),
            "exec.end" => len == 5,
            "exec.ack" => len == 6 && req["direction"] == "output",
            "exec.resize" if route.pty => {
                len == 7
                    && ["cols", "rows"]
                        .iter()
                        .all(|k| req[*k].as_u64().is_some_and(|n| (1..=500).contains(&n)))
            }
            "exec.resize" => return Some(reject(&req, 409, "WORKER_INPUT_STATE")),
            _ => false,
        };
        if !valid || !req["seq"].is_u64() {
            return Some(reject(&req, 400, "INVALID_WORKER_TASK"));
        }
        if req["data"]
            .as_str()
            .is_some_and(|s| s.len() > 65536usize.div_ceil(3) * 4)
        {
            return Some(reject(&req, 413, "WORKER_INPUT_LIMIT"));
        }
        if let Err(e) = route.input.try_send(req) {
            use std::sync::mpsc::TrySendError::*;
            // ACP can exit with its last reply before the peer closes stdin.
            // Only the terminal receipt may settle this EOF. Never ACK it here.
            return match e {
                Disconnected(req) if route.acp && req["type"] == "exec.end" => None,
                Full(req) | Disconnected(req) => Some(reject(&req, 409, "WORKER_INPUT_STATE")),
            };
        }
        None
    }
    pub(crate) fn open_pipe(
        &mut self,
        req: Value,
        endpoint: Option<Endpoints>,
        permit: Option<identity::Permit>,
    ) -> Result<(), u16> {
        if self.pipes.len() >= MAX_JOBS_PER_POOL {
            return Err(429);
        }
        let cfg = self.config.clone().ok_or(403u16)?;
        let key = req["id"].as_str().unwrap().to_owned();
        let cancel = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicBool::new(false));
        let (input, rx) = input_queue();
        let bound = if let Some(endpoints) = endpoint {
            let (out, outbound) = tokio::sync::mpsc::channel(8);
            let channels = endpoints
                .values()
                .map(|e| {
                    if req["turn"]["writeMode"] == "write"
                        || e.tools()
                            .any(|(_, access)| access == aaru_worker::bindings::Access::Write)
                    {
                        Channel::for_edit(e, out.clone())
                    } else {
                        Channel::new(e, true, None, out.clone())
                    }
                })
                .collect();
            let proof = self.tool_proof(&req).cloned().ok_or(403u16)?;
            if (proof.cli && req["turn"]["writeMode"] != "write")
                || endpoints
                    .values()
                    .any(|e| (e.mode == aaru_worker::bindings::Mode::Cli) != proof.cli)
            {
                return Err(403);
            }
            Some(Bound {
                proof,
                endpoints,
                channels,
                outbound,
            })
        } else {
            None
        };
        let route = Route {
            pty: req["mode"] == "pty",
            acp: req["turn"]["adapterKind"] == "antigravity",
            links: bound
                .iter()
                .flat_map(|b| {
                    b.endpoints
                        .iter()
                        .zip(&b.channels)
                        .map(|((name, e), c)| Link(e.handle, c.clone(), name == "aaru"))
                })
                .collect(),
            session: req["sessionId"].as_str().unwrap().to_string(),
            turn: req["turnId"].as_str().unwrap().to_string(),
            started: started.clone(),
            input,
            cancel: cancel.clone(),
        };
        let launch = Launch {
            permit,
            phases: self.capacity.enabled,
            received: Instant::now(),
            bound,
        };
        let stop = cancel.clone();
        let tx = self.tx.clone();
        let id = key.clone();
        let thread = thread::Builder::new()
            .spawn(move || {
                let result = execute(&cfg, &req, &stop, &started, &tx, rx, launch);
                started.store(false, Ordering::Release);
                let reply = result
                    .or_else(|e| reject_preflight(&cfg, &req, &stop, e))
                    .unwrap_or_else(|_| error(&req, 409, "WORKER_RESULT_UNKNOWN"));
                let _ = tx.blocking_send(Event(reply.to_string().into_bytes(), Some(id)));
            })
            .map_err(|_| 503u16)?;
        self.pipes.insert(key.clone(), route);
        self.jobs.insert(key, Job { cancel, thread });
        Ok(())
    }
}

fn reject_preflight(
    cfg: &Config,
    req: &Value,
    stop: &AtomicBool,
    failure: io::Error,
) -> io::Result<Value> {
    let (status, code) = match failure.kind() {
        io::ErrorKind::PermissionDenied => (403, "WORKER_SCOPE_FORBIDDEN"),
        io::ErrorKind::InvalidInput => (400, "INVALID_WORKER_TASK"),
        // A conflict before admission has no receipt. If this request ever
        // held a workspace, the distinct denial scope below cannot replace it.
        io::ErrorKind::WouldBlock => (502, "WORKER_PREPARATION_FAILED"),
        _ => return Err(failure),
    };
    let id = Uuid::try_parse(req["id"].as_str().ok_or(io::ErrorKind::InvalidInput)?)
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    // Reserve even a refusal before invocation. A separate scope prevents a
    // changed policy from disclosing or superseding an earlier execution.
    cfg.coordinator()?.workspace(
        id,
        format!("denied:{}", cfg.operation_scope(req)?),
        stop,
        || Ok(vec![cfg.records.join("executions").join(id.to_string())]),
        || Ok(error(req, status, code)),
    )
}

// Only private preparation can prove non-execution. Once checkout mutation
// or ledger admission begins even PermissionDenied may follow side effects.
fn pipe_outcome(
    req: &Value,
    run: impl FnOnce(&mut bool) -> io::Result<Value>,
) -> impl FnOnce() -> io::Result<Value> {
    move || {
        let mut effects_possible = false;
        match run(&mut effects_possible) {
            Err(e) if !effects_possible && no_space(&e) => Ok(disk_full(req)),
            Err(_) if !effects_possible => Ok(error(req, 502, "WORKER_PREPARATION_FAILED")),
            Err(_) => Err(io::ErrorKind::WouldBlock.into()),
            result => result,
        }
    }
}

#[test]
fn disk_pressure_is_distinct_from_an_uncertain_launch() {
    let req = json!({"id":"request","sessionId":"session","turnId":"turn"});
    for kind in [io::ErrorKind::StorageFull, io::ErrorKind::QuotaExceeded] {
        let reply = pipe_outcome(&req, |_| Err(kind.into()))().unwrap();
        assert_eq!(reply["type"], "exec.error");
        assert_eq!(reply["status"], 507);
        assert_eq!(reply["code"], "WORKER_DISK_FULL");
        assert_eq!(reply["turnId"], "turn");
        assert_eq!(
            pipe_outcome(&req, |effects| {
                *effects = true;
                Err(kind.into())
            })()
            .unwrap_err()
            .kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn preparation_is_replayable_but_late_errors_stay_unknown() {
    for kind in [
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::InvalidInput,
        io::ErrorKind::WouldBlock,
    ] {
        let req = json!({"id":"request"});
        let reply = pipe_outcome(&req, |_| Err(kind.into()))().unwrap();
        assert_eq!(reply["code"], "WORKER_PREPARATION_FAILED");
        assert_eq!(reply["id"], "request");
        assert_eq!(
            pipe_outcome(&req, |effects| {
                *effects = true;
                Err(kind.into())
            })()
            .unwrap_err()
            .kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn output_credits_and_one_inflight_input_share_the_route_without_rejection() {
    for input_first in [true, false] {
        let mut executor = Executor::new(None);
        let (input, rx) = input_queue();
        executor.pipes.insert(
            "id".to_owned(),
            Route {
                pty: false,
                acp: false,
                links: vec![],
                session: "s".into(),
                turn: "t".into(),
                started: Arc::new(AtomicBool::new(true)),
                input,
                cancel: Arc::new(AtomicBool::new(false)),
            },
        );
        let prompt = json!({"type":"exec.input","id":"id","turnId":"t","sessionId":"s","data":"YQ==","seq":0});
        if input_first {
            assert!(executor.input(prompt.clone()).is_none());
        }
        for seq in 0..MAX_FRAMES {
            let ack = json!({"type":"exec.ack","id":"id","turnId":"t","sessionId":"s","direction":"output","seq":seq});
            assert!(executor.input(ack).is_none());
        }
        if !input_first {
            assert!(executor.input(prompt.clone()).is_none());
        }
        assert_eq!(
            executor.input(prompt).unwrap()["code"],
            "WORKER_INPUT_STATE"
        );
        assert_eq!(rx.try_iter().count(), MAX_FRAMES + 1);
    }
}

#[test]
fn only_closed_acp_stdin_absorbs_an_empty_end_after_start() {
    let mut executor = Executor::new(None);
    let (input, rx) = sync_channel(1);
    let started = Arc::new(AtomicBool::new(false));
    executor.pipes.insert(
        "id".to_owned(),
        Route {
            pty: false,
            acp: true,
            links: vec![],
            session: "s".into(),
            turn: "t".into(),
            started: started.clone(),
            input,
            cancel: Arc::new(AtomicBool::new(false)),
        },
    );
    let end = json!({"type":"exec.end","id":"id","turnId":"t","sessionId":"s","seq":2});
    let rejected = |req| executor.input(req).unwrap()["code"].clone();
    assert_eq!(rejected(end.clone()), "WORKER_INPUT_STATE");
    started.store(true, Ordering::Release);
    assert!(executor.input(end.clone()).is_none());
    assert_eq!(rejected(end.clone()), "WORKER_INPUT_STATE"); // full, still connected
    assert_eq!(rx.recv().unwrap(), end);
    drop(rx);
    assert!(executor.input(end.clone()).is_none());
    let mut prompt = end.clone();
    prompt["data"] = json!("YQ==");
    assert_eq!(rejected(prompt.clone()), "INVALID_WORKER_TASK");
    prompt["type"] = json!("exec.input");
    assert_eq!(rejected(prompt), "WORKER_INPUT_STATE");
    let mut foreign = end.clone();
    foreign["sessionId"] = json!("other");
    assert_eq!(rejected(foreign), "RUNNER_INPUT_DENIED");
    executor.pipes.get_mut("id").unwrap().acp = false;
    assert_eq!(executor.input(end).unwrap()["code"], "WORKER_INPUT_STATE");
}

#[test]
fn coordinator_replays_only_the_preparation_failure() {
    let dir = tempfile::tempdir().unwrap();
    let root = crate::identity::canonical(dir.path()).unwrap();
    let owner = crate::identity::Coordinator::open(root.join("owner")).unwrap();
    let stop = AtomicBool::new(false);
    for late in [false, true] {
        let id = Uuid::new_v4();
        let req = json!({"id":id.to_string()});
        let resolve = || Ok(vec![root.join("executions").join(id.to_string())]);
        let first = owner.workspace(
            id,
            "scope".into(),
            &stop,
            resolve,
            pipe_outcome(&req, |effects| {
                *effects = late;
                Err(io::ErrorKind::PermissionDenied.into())
            }),
        );
        let replay = owner.workspace(id, "scope".into(), &stop, resolve, || {
            panic!("duplicate launch")
        });
        assert!(
            owner
                .workspace(id, "denied:scope".into(), &stop, resolve, || panic!(
                    "overwrite original receipt"
                ))
                .is_err()
        );
        if late {
            assert_eq!(first.unwrap_err().kind(), io::ErrorKind::WouldBlock);
            assert_eq!(replay.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        } else {
            assert_eq!(first.unwrap(), replay.unwrap());
        }
    }
}

#[test]
fn only_a_pre_admission_conflict_can_be_proven_as_preparation_failure() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir(&work).unwrap();
    let cfg = crate::identity::execution_in(None, Some(&work), "stdio", &dir.path().join("state"))
        .unwrap();
    let stop = AtomicBool::new(false);
    let owner = cfg.coordinator().unwrap();
    let target = work.join("repo");
    for reserved in [true, false] {
        let id = Uuid::new_v4();
        let req = json!({"id":id.to_string(),"sessionId":Uuid::new_v4().to_string(),"turnId":Uuid::new_v4().to_string()});
        let result = owner.workspace_with_kind(
            "workspace-write",
            id,
            cfg.operation_scope(&req).unwrap(),
            &stop,
            || {
                Ok(vec![
                    cfg.records.join("executions").join(id.to_string()),
                    target.clone(),
                ])
            },
            || {
                assert!(reserved);
                Err(io::ErrorKind::WouldBlock.into())
            },
        );
        let refused = reject_preflight(&cfg, &req, &stop, result.unwrap_err());
        if reserved {
            assert!(refused.is_err());
        } else {
            assert_eq!(refused.unwrap()["code"], "WORKER_PREPARATION_FAILED");
        }
    }
}

#[test]
fn preflight_denial_fences_later_launch_and_replays_only_for_same_request() {
    let dir = tempfile::tempdir().unwrap();
    let root = crate::identity::canonical(dir.path()).unwrap();
    let owner = crate::identity::Coordinator::open(root.join("owner")).unwrap();
    let stop = AtomicBool::new(false);
    let id = Uuid::new_v4();
    let resolve = || Ok(vec![root.join("executions").join(id.to_string())]);
    let denied = error(&json!({"id":id.to_string()}), 403, "WORKER_SCOPE_FORBIDDEN");
    owner
        .workspace(id, "denied:scope".into(), &stop, resolve, || {
            Ok(denied.clone())
        })
        .unwrap();
    let retry = |scope: &str| {
        owner.workspace(id, scope.into(), &stop, resolve, || {
            panic!("duplicate launch")
        })
    };
    assert_eq!(retry("denied:scope").unwrap(), denied);
    assert!(retry("scope").is_err());
    assert!(retry("denied:other").is_err());
}

struct Launch {
    permit: Option<identity::Permit>,
    phases: bool,
    received: Instant,
    bound: Option<Bound>,
}

fn execute(
    cfg: &Config,
    req: &Value,
    stop: &AtomicBool,
    started: &AtomicBool,
    tx: &Sender<Event>,
    rx: Receiver<Value>,
    mut launch: Launch,
) -> io::Result<Value> {
    let phase = |step: &str| -> io::Result<()> {
        if !launch.phases {
            return Ok(());
        }
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let event = json!({"type":"pipe.phase","id":req["id"],"sessionId":req["sessionId"],"turnId":req["turnId"],
            "step":step, "at":at.as_millis() as u64,"elapsedMs":launch.received.elapsed().as_millis() as u64});
        tx.blocking_send(Event(event.to_string().into_bytes(), None))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    };
    phase("received")?;
    let id =
        Uuid::try_parse(req["id"].as_str().unwrap()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let scope = cfg.operation_scope(req)?;
    let mut request = req.clone();
    request["prompt"] = json!("");
    let template = (req["mode"] == "pty")
        .then(|| cfg.template(req).ok_or(io::ErrorKind::PermissionDenied))
        .transpose()?;
    let (binary, mut args, work) = if let Some(t) = &template {
        (
            t.binary.clone(),
            t.args.clone(),
            cfg.directory(&req["plan"])
                .ok_or(io::ErrorKind::PermissionDenied)?,
        )
    } else {
        let (cmd, _, work) = cfg
            .invocation(&request)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let binary = PathBuf::from(cmd.get_program());
        let mut args = cmd
            .get_args()
            .map(|s| {
                s.to_str()
                    .map(ToOwned::to_owned)
                    .ok_or(io::ErrorKind::InvalidInput)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if req["turn"]["adapterKind"] == "omp" {
            let sid = req["sessionId"]
                .as_str()
                .ok_or(io::ErrorKind::InvalidInput)?;
            Uuid::parse_str(sid).map_err(|_| io::ErrorKind::InvalidInput)?;
            args.extend([
                "--session-dir".into(),
                work.join("logs")
                    .join(format!("{sid}.omp-session"))
                    .to_string_lossy()
                    .into_owned(),
            ]);
        }
        (binary, args, work)
    };
    // The first write may need a checkout. Reserve its Git metadata and the
    // new worktree under this same operation before any filesystem mutation.
    let mut initialize = false;
    if req.get("edit").is_some() {
        let targets = super::workspace::FileEdit::targets(req, &work)?;
        for repo in req["plan"]["repos"]
            .as_array()
            .ok_or(io::ErrorKind::InvalidInput)?
        {
            if repo["read"] == true {
                continue;
            }
            let root = work.join("repos").join(
                repo["repoSlug"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidInput)?,
            );
            if !root.try_exists()? {
                if !targets.iter().any(|p| p.starts_with(&root)) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                initialize = true;
            }
        }
    }
    // Write turns without a repository edit can still change scratch files.
    // They cannot be retired as interrupted readers after a restart.
    let kind = if req["turn"]["writeMode"] == "write" {
        "workspace-write"
    } else {
        "workspace"
    };
    let coordinator = cfg.coordinator()?;
    // Load prior terminal receipts before checking for overlapping paths.
    let reserve = match coordinator.prepare_turns(&cfg.records, &cfg.node_id) {
        Ok(file) => file,
        Err(e) if no_space(&e) => return Ok(disk_full(req)),
        Err(e) => return Err(e),
    };
    coordinator.workspace_with_kind(
        kind,
        id,
        scope,
        stop,
        || {
            if !cfg.live(req)
                || cfg.directory(&req["plan"]) != Some(work.clone())
                || cfg.execution_runner(req) != Some(binary.clone())
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let mut targets = vec![cfg.records.join("executions").join(id.to_string())];
            if req.get("edit").is_some() {
                targets.extend(super::workspace::FileEdit::targets(req, &work)?);
                if initialize {
                    targets.extend(cfg.targets(&work, req)?);
                    targets.push(work.clone());
                }
            }
            Ok(targets)
        },
        pipe_outcome(req, |effects| {
            phase("preparing")?;
            let mut stage = crate::native::Stage::new(&cfg.records, &binary)?;
            if stop.load(Ordering::Acquire) || !cfg.live(req) {
                return Ok(error(req, 403, "WORKER_SCOPE_FORBIDDEN"));
            }
            let _pins = cfg.pin_turn(&work, req)?;
            let _root = identity::session_directory(&work)?;
            if initialize {
                *effects = true;

                super::workspace::prepare(&req["plan"], &work, true)
                    .map_err(|_| io::ErrorKind::WouldBlock)?;
            } else {
                super::workspace::prepare(&req["plan"], &work, false)?;
            }
            stage.launch.cwd = work.clone();
            let mut acp_servers = Vec::new();
            let mut _project = None;
            let service = if let Some(bound) = launch.bound {
                if bound.proof.binary != binary
                    || bound.proof.when.elapsed() >= TOOL_PROOF_TTL
                    || stage.runner_digest()? != bound.proof.digest
                {
                    return Ok(error(req, 409, "WORKER_CAPABILITY_UNAVAILABLE"));
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let kind = req["turn"]["adapterKind"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidInput)?;
                let injected = inject_tools(&stage, &rt, &bound, kind, id, &mut args)?;
                acp_servers = injected.acp;
                _project = injected.project;

                let relays = injected.relays;
                Some((rt, relays, bound))
            } else {
                None
            };
            let acp_cwd = if req["turn"]["adapterKind"] == "antigravity" {
                Some(work.clone())
            } else {
                None
            };
            if let Some(t) = &template
                && (stage
                    .runner_digest()?
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
                    != t.sha256
                    || !cfg.live(req))
            {
                return Ok(error(req, 403, "WORKER_SCOPE_FORBIDDEN"));
            }
            let history = match history::History::open(cfg, req, &stage, &mut args) {
                Ok(state) => state,
                Err(e) if no_space(&e) => return Ok(disk_full(req)),
                Err(_) => return Ok(error(req, 409, "WORKER_HISTORY_MISMATCH")),
            };
            *effects = true;
            let ledger = match cfg
                .coordinator()?
                .begin_turn(&cfg.records, &cfg.node_id, req)
            {
                Ok(turn) => turn,
                Err(e) if no_space(&e) => return Ok(disk_full(req)),
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                    return Ok(error(req, 409, "TARGET_CHANGED"));
                }
                Err(_) => return Ok(error(req, 409, "WORKER_RESULT_UNKNOWN")),
            };
            if stop.load(Ordering::Acquire) || !cfg.live(req) {
                let reply = error(req, 409, "WORKER_TURN_CANCELLED");
                ledger.finish(&reply, true)?;
                return Ok(reply);
            }
            if let Some((_, _, bound)) = &service {
                for ((namespace, endpoint), channel) in bound.endpoints.iter().zip(&bound.channels)
                {
                    if endpoint
                        .tools()
                        .any(|(_, a)| a == aaru_worker::bindings::Access::Write)
                    {
                        let ready = ledger
                            .tool_journal(&cfg.node_id, req, namespace)
                            .and_then(|journal| channel.attach(journal));
                        if let Err(e) = ready {
                            drop(reserve);
                            let reply = if no_space(&e) {
                                disk_full(req)
                            } else {
                                error(req, 409, "WORKER_RESULT_UNKNOWN")
                            };
                            ledger.finish(&reply, true)?;
                            return Ok(reply);
                        }
                    }
                }
            }
            if phase("spawning").is_err() || stop.load(Ordering::Acquire) || !cfg.live(req) {
                let reply = error(req, 409, "WORKER_TURN_CANCELLED");
                ledger.finish(&reply, true)?;
                return Ok(reply);
            }
            // The execution thread owns the slot even if the route disappears.
            // Quarantine on unwind or unverified termination, never on socket loss alone.
            let mut untracked = false;
            let live = launch
                .permit
                .as_mut()
                .map_or(&mut untracked, |permit| &mut permit.live);
            *live = true;
            let child = if template.is_some() {
                stage.launch_pty(
                    &args,
                    req["turn"]["cols"].as_u64().unwrap() as u16,
                    req["turn"]["rows"].as_u64().unwrap() as u16,
                    live,
                )
            } else {
                stage.launch_pipe(&args, req["turn"]["adapterKind"] == "omp", live)
            };
            let mut running = match child {
                Err(e) if !*live && no_space(&e) => {
                    drop(reserve);
                    let reply = disk_full(req);
                    ledger.finish(&reply, true)?;
                    return Ok(reply);
                }
                other => other?,
            };
            // A closed event channel must not skip process cleanup.
            let _ = phase("spawned");
            let result = pump(
                cfg,
                &mut running,
                req,
                stop,
                started,
                tx,
                Inputs {
                    ledger: &ledger,
                    rx,
                    service,
                    acp_servers,
                    acp_cwd,
                    fresh: history.as_ref().is_some_and(|h| h.fresh),
                },
            );
            running.close()?;
            *live = false;
            // The child tree can no longer consume the emergency blocks.
            // Release them before SQLite creates its rollback journal.
            drop(reserve);
            let _ = phase("reaped");
            // Reaping and business outcome are independent facts. A transport
            // or journal I/O error must not imply a retryable startup failure.
            let reply = result.unwrap_or_else(|e| {
                if no_space(&e) {
                    disk_full(req)
                } else {
                    error(req, 409, "WORKER_RESULT_UNKNOWN")
                }
            });
            // Once reaped, publish the exact failure to the workspace as
            // well. An unknown business result does not keep a writer alive.
            let cancelled = stop.load(Ordering::Acquire);
            let saved = ledger.finish_native(
                &reply,
                cancelled,
                history
                    .as_ref()
                    .filter(|_| {
                        reply["type"] == "exec.done"
                            && reply["result"]["exitCode"] == 0
                            && reply["result"]["signal"].is_null()
                    })
                    .map(|state| {
                        (
                            state.scope.as_str(),
                            state.task.as_str(),
                            b"native-v1".as_slice(),
                        )
                    }),
            );
            if let Err(e) = saved {
                if !no_space(&e) {
                    return Err(e);
                }
                // Never repeat a command or claim the missing native result.
                // Publish only the failure after the child tree was drained.
                let failure = disk_full(req);
                if let Err(e) = ledger.finish(&failure, cancelled)
                    && !no_space(&e)
                {
                    return Err(e);
                }
                return Ok(failure);
            }
            Ok(reply)
        }),
    )
}

mod omp;
use omp::ProjectConfig;
struct ToolLaunch {
    project: Option<ProjectConfig>,
    relays: Vec<crate::native::tool::Endpoint>,
    acp: Vec<Value>,
}
fn inject_tools(
    stage: &crate::native::Stage,
    rt: &tokio::runtime::Runtime,
    bound: &Bound,
    kind: &str,
    request_id: Uuid,
    args: &mut Vec<String>,
) -> io::Result<ToolLaunch> {
    let mut relays = Vec::new();
    let mut acp_servers = Vec::new();

    let mut servers = json!({});
    let mut allowed = Vec::new();
    for (namespace, e) in &bound.endpoints {
        let names = e.tools().map(|(name, _)| name).collect::<Vec<_>>();
        let _guard = rt.enter();
        if kind == "codex" {
            let (endpoint, config) = stage.codex_relay(namespace, &names)?;
            let index = args.len() - 3;
            args.splice(index..index, ["-c".into(), config]);
            relays.push(endpoint);
            continue;
        }
        let (endpoint, command) = stage.runner_relay(namespace, bound.proof.cli)?;
        if !bound.proof.cli {
            if kind == "antigravity" {
                // Scope the core ACP server name to this execution. An ambient MCP
                // server named "aaru" must not inherit automatic read permissions.
                let name = if namespace == "aaru" {
                    format!("aaru_{}", request_id.simple())
                } else {
                    namespace.clone()
                };
                acp_servers
                    .push(json!({"name":name,"command":command,"args":endpoint.args(),"env":[]}));
            } else {
                let key = if kind == "omp" {
                    format!("{namespace}__{}", Uuid::new_v4().simple())
                } else {
                    namespace.clone()
                };
                servers[key] = json!({"command":command,"args":endpoint.args()});
                allowed.extend(names.iter().map(|n| format!("mcp__{namespace}__{n}")));
            }
        }
        relays.push(endpoint);
    }
    let config = json!({"mcpServers":servers});
    let mut project = None;
    match kind {
        "claude" | "qoder" => {
            let option = if kind == "claude" {
                "--allowedTools"
            } else {
                "--allowed-tools"
            };
            match args.iter().position(|a| a == option) {
                Some(index) => args[index + 1].push_str(&format!(",{}", allowed.join(","))),
                // Writable Qoder leaves built-ins to auto; preapprove only bound MCP tools.
                None if kind == "qoder" => args.extend([option.into(), allowed.join(",")]),
                None => return Err(io::ErrorKind::InvalidInput.into()),
            }
            if kind == "claude" {
                let i = args
                    .iter()
                    .position(|a| a == "--mcp-config")
                    .ok_or(io::ErrorKind::InvalidInput)?;
                args[i + 1] = config.to_string();
            } else {
                // Text mode samples stdin during startup. A managed prompt arrives
                // only after the MCP catalog, so Qoder must wait for a user frame.
                args.extend([
                    "--input-format".into(),
                    "stream-json".into(),
                    "--mcp-config".into(),
                    config.to_string(),
                ]);
            }
        }
        "omp" if bound.proof.cli => args.push("--no-mcp".into()),
        "omp" => {
            args.extend([
                "--only-mcp".into(),
                config["mcpServers"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(","),
            ]);
            // Keep the host in this OMP process. The shared daemon would
            // spawn relays outside this turn's process tree and cache the catalog.
            // Native tool calls preserve JSON strings. OMP's bash commands
            // interpret leading @mentions and @- as paths before reaching MCP.
            std::fs::write(
                stage.launch.runtime.join("omp.yml"),
                "mcp:\n  shared: false\ntools:\n  commands: false\n",
            )?;
            project = Some(ProjectConfig::install(&stage.launch.cwd, &config)?);
        }
        "codex" | "antigravity" => {}
        _ => return Err(io::ErrorKind::Unsupported.into()),
    }
    Ok(ToolLaunch {
        project,
        relays,
        acp: acp_servers,
    })
}

struct Inputs<'a> {
    ledger: &'a identity::Turn<'a>,
    acp_servers: Vec<Value>,
    acp_cwd: Option<PathBuf>,
    fresh: bool,
    rx: Receiver<Value>,
    service: Option<(
        tokio::runtime::Runtime,
        Vec<crate::native::tool::Endpoint>,
        Bound,
    )>,
}
fn pump(
    cfg: &Config,
    run: &mut crate::native::Running,
    req: &Value,
    stop: &AtomicBool,
    started: &AtomicBool,
    tx: &Sender<Event>,
    Inputs {
        ledger,
        rx,
        service,
        acp_servers,
        acp_cwd,
        fresh,
    }: Inputs<'_>,
) -> io::Result<Value> {
    let send = |value: Value| -> io::Result<()> {
        ledger.event(&value)?;
        tx.blocking_send(Event(value.to_string().into_bytes(), None))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    };
    if !cfg.live(req) {
        // The process already exists. A pre-start 403 would imply it never ran.
        return Err(io::ErrorKind::WouldBlock.into());
    }
    let mut checked = Instant::now();
    let mut used = service.as_ref().is_none_or(|(_, _, b)| b.proof.cli);
    let pty = req["mode"] == "pty";
    let mut exited = None;
    let (mut terminal, owner) = if pty {
        (Some(&mut run.child), None)
    } else {
        (None, Some(&run.child))
    };
    let mut dispatch = service.map(|(runtime, endpoint, bound)| {
        let process = owner.expect("pipe-only relay");
        let cli = bound.proof.cli;
        let task = futures_util::future::try_join_all(
            endpoint
                .into_iter()
                .zip(bound.channels)
                .zip(bound.endpoints.into_values())
                .map(move |((relay, channel), e)| {
                    relay.dispatch(
                        process,
                        channel,
                        e.max_bytes,
                        cli,
                        req["turn"]["adapterKind"] == "omp",
                    )
                }),
        );
        (runtime, Box::pin(task), bound.outbound)
    });
    started.store(true, Ordering::Release);
    let mut start = acp_cwd.map_or_else(|| json!({}), |cwd| json!({"acpCwd":cwd}));
    if fresh {
        start["historyUnavailable"] = json!(true);
    }
    send(frame(req, "started", start))?;
    loop {
        if stop.load(Ordering::Acquire) {
            ledger.cancel()?;
            return Ok(error(req, 409, "WORKER_TURN_CANCELLED"));
        }
        let now = Instant::now();
        let next = rx.try_recv();
        if checked.elapsed() >= Duration::from_millis(500)
            || next.as_ref().is_ok_and(|frame| frame["type"] != "exec.ack")
        {
            if !cfg.live(req) {
                return Ok(error(req, 403, "WORKER_SCOPE_FORBIDDEN"));
            }
            checked = now;
        }
        if let Some((runtime, task, outbound)) = &mut dispatch {
            let finished = runtime.block_on(async {
                tokio::select! {
                    result=task.as_mut()=>Some(result),
                    _=tokio::time::sleep(Duration::from_millis(1))=>None
                }
            });
            while let Ok(raw) = outbound.try_recv() {
                used = true;
                if stop.load(Ordering::Acquire) || !cfg.live(req) {
                    return Ok(error(req, 403, "WORKER_SCOPE_FORBIDDEN"));
                }
                tx.blocking_send(Event(raw, None))
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            if let Some(status) = finished {
                if status.is_err() {
                    // Return a terminal frame through the normal close/finish path.
                    // A missing reap or failed ledger commit still stays unknown.
                    return Ok(if used {
                        // The upstream may already have accepted a tool write.
                        error(req, 409, "WORKER_RESULT_UNKNOWN")
                    } else {
                        error(req, 409, "WORKER_CAPABILITY_UNAVAILABLE")
                    });
                }
                dispatch = None;
            }
        }
        if let Ok(input) = next {
            let seq = input["seq"].as_u64().unwrap();
            if input["type"] != "exec.ack" {
                ledger.input(&input)?;
            }
            let result = if input["type"] == "exec.ack" {
                run.channel.acknowledge(seq, now).map(|_| ())
            } else if input["type"] == "exec.resize" {
                let change = terminal
                    .as_ref()
                    .ok_or(io::ErrorKind::InvalidInput)?
                    .resize(
                        input["cols"].as_u64().unwrap() as u16,
                        input["rows"].as_u64().unwrap() as u16,
                    )?;
                run.channel.resize(seq, change, now)
            } else {
                let data = input["data"].as_str();
                let injected = if !acp_servers.is_empty()
                    && let Some(raw) = data
                {
                    use base64::{Engine, engine::general_purpose::STANDARD};
                    let bytes = STANDARD
                        .decode(raw)
                        .map_err(|_| io::ErrorKind::InvalidData)?;
                    if let Ok(mut frame) = serde_json::from_slice::<Value>(&bytes)
                        && matches!(
                            frame["method"].as_str(),
                            Some("session/new" | "session/load" | "session/resume")
                        )
                    {
                        if frame["params"]["mcpServers"] != json!([]) {
                            return Err(io::ErrorKind::PermissionDenied.into());
                        }
                        frame["params"]["mcpServers"] = json!(acp_servers);
                        Some(STANDARD.encode(format!("{frame}\n")))
                    } else {
                        None
                    }
                } else {
                    None
                };
                run.channel.push(seq, injected.as_deref().or(data), now)
            };
            match result {
                Ok(()) => (),
                Err(Fault::Invalid) => send(reject(&input, 400, "INVALID_WORKER_TASK"))?,
                Err(Fault::State) => send(reject(&input, 409, "WORKER_INPUT_STATE"))?,
                Err(Fault::TooLarge) => send(reject(&input, 413, "WORKER_INPUT_LIMIT"))?,
                Err(Fault::InputLimit) => return Ok(error(req, 413, "WORKER_INPUT_LIMIT")),
                Err(_) => return Ok(error(req, 502, "WORKER_TASK_FAILED")),
            }
        }
        if let Some(child) = terminal.as_mut()
            && exited.is_none()
        {
            exited = child.poll()?;
        }
        match run.channel.next_event(now) {
            Ok(Some(PipeEvent::Ack(seq))) => {
                send(frame(req, "ack", json!({"seq":seq,"direction":"input"})))?
            }
            Ok(Some(PipeEvent::Output { seq, stream, data })) => send(frame(
                req,
                "output",
                json!({"seq":seq,"stream":if pty{"pty"}else if stream==Stream::Stdout{"stdout"}else{"stderr"},"data":data}),
            ))?,
            Ok(Some(PipeEvent::Drained)) => {
                drop(dispatch);
                if !used {
                    return Ok(error(req, 409, "WORKER_CAPABILITY_UNAVAILABLE"));
                }
                let mut last_check = Instant::now();
                loop {
                    if stop.load(Ordering::Acquire) {
                        return Ok(error(req, 409, "WORKER_TURN_CANCELLED"));
                    }
                    if last_check.elapsed() >= Duration::from_millis(500) {
                        if !cfg.live(req) {
                            return Ok(error(req, 403, "WORKER_SCOPE_FORBIDDEN"));
                        }
                        last_check = Instant::now();
                    }
                    if let Some(status) = match exited.take() {
                        Some(status) => Some(status),
                        None => run.child.poll()?,
                    } {
                        #[cfg(windows)]
                        let result = json!({"exitCode":status,"signal":null,"stderr":""});
                        #[cfg(unix)]
                        let result = exit_result(status, String::new());
                        return Ok(frame(req, "done", json!({"result":result})));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
            Ok(None) => thread::sleep(Duration::from_millis(5)),
            Err(Fault::Timeout) => return Ok(error(req, 504, "WORKER_TIMEOUT")),
            Err(fault @ (Fault::LineLimit | Fault::OutputLimit(_))) => {
                let message = match fault {
                    Fault::OutputLimit(Stream::Stdout) => "Worker stdout exceeds 16 MiB",
                    Fault::OutputLimit(Stream::Stderr) => "Worker stderr exceeds 16 MiB",
                    _ => "Worker output line exceeds 512 KiB",
                };
                let mut reply = error(req, 413, "WORKER_OUTPUT_LIMIT");
                reply["message"] = json!(message);
                return Ok(reply);
            }
            Err(_) => return Ok(error(req, 502, "WORKER_TASK_FAILED")),
        }
    }
}
#[test]
fn pipe_and_task_capacity_are_independent_and_bounded() {
    let mut executor = Executor::new(Some(Arc::new(Config {
        policy: serde_json::from_value(
            json!({"projectIds":[],"taskIds":[],"profileIds":[],"allowedRoots":[]}),
        )
        .unwrap(),
        records: PathBuf::new(),
        node_id: "test".into(),
        local_worktrees: false,
        history: None,
        coordinator: Default::default(),
        file: None,
        home: None,
    })));
    // Invalid requests finish without vendor processes or file access. Their slots
    // stay occupied until the control loop consumes the terminal events.
    let pipe = |id: &str| json!({"id":id, "sessionId":id, "turnId":id});
    for i in 0..8 {
        executor
            .open_pipe(pipe(&format!("pipe-{i}")), None, None)
            .unwrap();
    }
    assert_eq!(executor.open_pipe(pipe("overflow"), None, None), Err(429));
    assert!(!executor.transfer("pipe-0", Value::Null));
    for i in 0..8 {
        assert!(executor.transfer(&format!("read-{i}"), Value::Null));
    }
    assert!(!executor.transfer("overflow", Value::Null));
    executor.output(Event(vec![], Some("pipe-0".into())));
    assert!(!executor.transfer("overflow", Value::Null));
    executor.open_pipe(pipe("replacement"), None, None).unwrap();
    executor.output(Event(vec![], Some("read-0".into())));
    assert!(executor.transfer("new-read", Value::Null));
}

#[test]
fn bound_start_is_single_use_and_never_falls_back_to_a_plain_launch() {
    for scenario in [
        "start",
        "revoked",
        "withdrawn",
        "cancelled",
        "expired",
        "write",
        "edit",
        "cli",
    ] {
        let mut executor = Executor::new(None);
        let now = Instant::now();
        let handle = Uuid::new_v4().to_string();
        let id = Uuid::new_v4().to_string();
        let bind = json!({"type":"session.tools.bind","binding":handle,"executionRequestId":id,"requestId":Uuid::new_v4().to_string(),"version":1,"mode":if scenario=="cli"{"cli"}else{"mcp"},"maxBytes":4096,"tools":[{"name":"task_read","access":if matches!(scenario,"write"|"edit"){"write"}else{"read"}}]});
        executor
            .tool_frame(
                "session.tools.bind",
                bind.to_string().as_bytes(),
                now,
                4096,
                false,
            )
            .unwrap();
        let mut when = now;
        match scenario {
            "revoked" => {
                let revoke = json!({"type":"session.tools.revoke","requestId":Uuid::new_v4().to_string(),"binding":handle,"version":1});
                executor
                    .tool_frame(
                        "session.tools.revoke",
                        revoke.to_string().as_bytes(),
                        now,
                        4096,
                        false,
                    )
                    .unwrap();
            }
            "withdrawn" => executor.withdraw_tools(),
            "cancelled" => executor
                .tools
                .as_mut()
                .unwrap()
                .cancel_pending(Uuid::try_parse(&id).unwrap()),
            "expired" => when += Duration::from_secs(10),
            _ => {}
        }
        let result = executor.claim_pipe_tools(&id, when, None, scenario != "edit");
        if matches!(scenario, "start" | "edit") {
            assert_eq!(result.unwrap().unwrap()["aaru"].handle.to_string(), handle);
        } else {
            assert!(result.is_err());
        }
        assert!(executor.claim_tools(&id, when, None).is_err());
        assert!(
            executor
                .claim_tools(&Uuid::new_v4().to_string(), when, None)
                .unwrap()
                .is_none()
        );
    }
}
