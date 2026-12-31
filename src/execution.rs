mod capacity;
mod discovery;
mod files;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod pipes;
mod quota;
mod reports;
mod runner;
mod terminal;
#[cfg(unix)]
mod unix;
mod workspace;
#[cfg(unix)]
use unix::Tree;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::Tree;

use crate::identity::{self, Lease, Policy};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::{self, BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use tokio::sync::mpsc::{self, Receiver, Sender};

pub(crate) const RESUME_DENIED: u16 = 1001;
pub(crate) const RUNNER_DENIED: u16 = 1002;

pub struct Config {
    pub policy: Policy,
    pub records: PathBuf,
    pub(crate) node_id: String,
    // Set at bootstrap, never inferred from a paired node's server-assigned ID.
    pub(crate) local_worktrees: bool,
    pub(crate) history: Option<PathBuf>,
    pub(crate) coordinator: std::sync::OnceLock<io::Result<identity::Coordinator>>,
    pub(crate) file: Option<PathBuf>,
    pub(crate) home: Option<PathBuf>,
}

impl Config {
    pub(crate) fn coordinator(&self) -> io::Result<&identity::Coordinator> {
        let root = self
            .records
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?
            .join("node-coordinator");
        self.coordinator
            .get_or_init(|| identity::Coordinator::open(root))
            .as_ref()
            .map_err(|_| io::ErrorKind::WouldBlock.into())
    }
    fn pin_turn(&self, work: &std::path::Path, req: &Value) -> io::Result<Vec<identity::FileLock>> {
        let mut pins = self.pin_work(work, &req["plan"])?;
        // A pipe turn may select existing additional checkouts alongside
        // project worktrees. Pin the actual directories for the entire turn.
        for input in req["inputs"].as_array().into_iter().flatten() {
            if let Some(extra) = input.get("additional") {
                let slug = input["repoSlug"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidData)?;
                let dir = work.join("additional").join(slug);
                pins.push(self.coordinator()?.pin(&dir, false)?);
                workspace::repository::verify_input(&dir, &req["plan"], extra)?;
            }
        }
        for extra in req["additional"].as_array().into_iter().flatten() {
            let slug = extra["repo"].as_str().ok_or(io::ErrorKind::InvalidData)?;
            if !slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || slug.is_empty()
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let dir = work.join("additional").join(slug);
            pins.push(self.coordinator()?.pin(&dir, false)?);
            let _dir = identity::workspace(&dir.join(".git"), &mut Command::new(""))?;
        }
        Ok(pins)
    }
    fn pin_work(
        &self,
        work: &std::path::Path,
        plan: &Value,
    ) -> io::Result<Vec<identity::FileLock>> {
        let owner = self.coordinator()?;
        let mut pins = vec![owner.pin(work, false)?];
        for repo in plan["repos"].as_array().into_iter().flatten() {
            let slug = repo["repoSlug"]
                .as_str()
                .ok_or(io::ErrorKind::InvalidInput)?;
            pins.push(owner.pin(&work.join("repos").join(slug), false)?);
        }
        Ok(pins)
    }
    fn operation_scope(&self, request: &Value) -> io::Result<String> {
        use sha2::{Digest, Sha256};
        Ok(format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&(
                &self.node_id,
                &self.records,
                request
            ))?)
        ))
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct Record {
    pub key: String,
    pub nonce: String,
    pub pid: u32,
}

// WorkerControl admits long-lived pipes separately from WorkerChannel tasks.
// A full set of turns still needs capacity to read files and prepare repositories.
const MAX_JOBS_PER_POOL: usize = 8;

struct Job {
    cancel: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

pub struct Event(Vec<u8>, Option<String>);

#[derive(Clone)]
struct Wire {
    history: Option<identity::TriageHistory>,
    id: String,
    binding: Option<Value>,
    spawned: bool,
    evidence: Option<Value>,
    stopped: Option<Value>,
}
impl Wire {
    fn terminal(&self, outcome: io::Result<Value>) -> Event {
        let error = match outcome {
            Ok(result) => return self.event("done", json!({"result":result}), true),
            Err(error) => error,
        };
        let mut failure = if error.kind() == io::ErrorKind::FileTooLarge {
            json!({"status":413,"code":"WORKER_OUTPUT_LIMIT","message":"Worker output exceeded its limit"})
        } else {
            json!({"status":502,"code":"WORKER_TASK_FAILED","message":"Worker execution failed"})
        };
        if self.binding.is_some() {
            failure["notDispatched"] = json!(!self.spawned);
            self.event("error", failure, true)
        } else {
            failure["type"] = json!("task.error");
            failure["id"] = json!(self.id);
            Event(failure.to_string().into_bytes(), Some(self.id.clone()))
        }
    }

    fn event(&self, kind: &str, mut frame: Value, done: bool) -> Event {
        frame["id"] = json!(self.id);
        frame["type"] = json!(format!(
            "session.{kind}{}",
            if self.binding.is_some() { ".v1" } else { "" }
        ));
        if let Some(b) = &self.binding {
            frame["executionBinding"] = b.clone();
        }
        Event(
            frame.to_string().into_bytes(),
            done.then(|| self.id.clone()),
        )
    }
}

const TOOL_PROOF_TTL: Duration = Duration::from_secs(300);
#[derive(Clone)]
pub(crate) struct RunnerProof {
    cli: bool,
    binary: PathBuf,
    digest: [u8; 32],
    when: std::time::Instant,
}

// Scoped checks coexist with each other. The unqualified adapter keys are
// reserved for the legacy full catalog, which is replaced as a unit.
fn runner_key(turn: &Value, exclusions: &Value) -> String {
    use sha2::{Digest, Sha256};
    let mut roots: Vec<_> = exclusions
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    roots.sort_unstable();
    roots.dedup();
    let scope = (&turn["adapterKind"], &turn["command"], roots);
    format!("{:x}", Sha256::digest(serde_json::to_vec(&scope).unwrap()))
}

#[test]
fn concurrent_runner_proofs_are_bound_to_command_and_exclusions() {
    let mut executor = Executor::new(None);
    let request = |cmd: &str, roots: &[&str]| json!({"turn":{"adapterKind":"omp","command":cmd},"runnerExclusions":roots});
    for (command, root) in [("/one", "/a"), ("/two", "/b"), ("/one", "/c")] {
        let req = request(command, &[root, "/common"]);
        executor.tool_proofs.insert(
            runner_key(&req["turn"], &req["runnerExclusions"]),
            RunnerProof {
                binary: command.into(),
                digest: [0; 32],
                when: std::time::Instant::now(),
                cli: root == "/c",
            },
        );
    }
    let get = |cmd, root| executor.tool_proof(&request(cmd, &["/common", root]));
    assert!(!get("/one", "/a").unwrap().cli);
    assert!(get("/one", "/c").unwrap().cli);
    assert!(get("/one", "/b").is_none());
    assert!(get("/two", "/a").is_none());
}

pub struct Executor {
    pub reports: reports::Reports,
    pub(crate) repositories: workspace::repository::Recovery,
    pub discovery_offered: bool,
    pub git_advertisement: bool,
    pub base_sets: bool,
    pub endpoint_inspection: bool,
    pub task_head: bool,
    pub execution_v2: bool,
    pub workspace_usage: bool,
    pub conditional_cleanup: bool,
    pub workspace_cleanup_v2: bool,
    #[cfg(any(windows, target_os = "linux"))]
    storage_scans: Arc<std::sync::Mutex<workspace::storage::Scans>>,
    pub read_pipes: bool,
    pub runner_probe: bool,
    pub(crate) capacity: capacity::Capacity,
    pub acp_pipe: bool,
    pub qoder_pipe: bool,
    pub local_probe: bool,
    pub turn_recovery: bool,
    pub prelaunch_cancel: bool,
    pub pty: bool,
    pub model_probe: bool,
    pub local_pty: bool,
    pub native_history: bool,
    pub history_reset: bool,
    pub tool_proofs: HashMap<String, RunnerProof>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub tools: Option<aaru_worker::bindings::Bindings>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pipes: HashMap<String, pipes::Route>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    recovery: Option<pipes::RecoveryQueue>,
    pending_check: Option<JoinHandle<HashMap<String, RunnerProof>>>,
    pub managed: bool,
    pub config: Option<Arc<Config>>,
    jobs: HashMap<String, Job>,
    tx: Sender<Event>,
    pub rx: Receiver<Event>,
}

impl Executor {
    pub fn new(config: Option<Arc<Config>>) -> Self {
        let (tx, rx) = mpsc::channel(16);
        Self {
            config,
            reports: Default::default(),
            repositories: Default::default(),
            managed: false,
            discovery_offered: false,
            git_advertisement: false,
            base_sets: false,
            endpoint_inspection: false,
            task_head: false,
            execution_v2: false,
            workspace_usage: false,
            conditional_cleanup: false,
            workspace_cleanup_v2: false,
            #[cfg(any(windows, target_os = "linux"))]
            storage_scans: Default::default(),
            read_pipes: false,
            runner_probe: false,
            capacity: Default::default(),
            acp_pipe: false,
            qoder_pipe: false,
            local_probe: false,
            turn_recovery: false,
            prelaunch_cancel: false,
            pty: false,
            model_probe: false,
            local_pty: false,
            native_history: false,
            history_reset: false,
            tool_proofs: HashMap::new(),
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            tools: None,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            pipes: HashMap::new(),
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            recovery: None,
            pending_check: None,
            jobs: HashMap::new(),
            tx,
            rx,
        }
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub fn negotiate_execution(
        &mut self,
        mut response: Value,
        pty: bool,
        extensions: (
            bool,
            bool,
            bool,
            bool,
            bool,
            bool,
            bool,
            bool,
            bool,
            bool,
            bool,
        ),
        storage: (bool, bool, bool),
        adapters: bool,
        local: Option<Value>,
    ) -> Result<(), u16> {
        self.execution_v2 = false;
        let config = self.config.clone().ok_or(4008u16)?;
        let tx = self.tx.clone();
        self.pending_check=Some(thread::Builder::new().spawn(move||{
            let (acp,recovery,qoder,probe,local_pty,history,models,runner_probe,history_reset,capacity,prelaunch_cancel)=extensions;

let mut proof=json!({"pipe":config.current(),"pty":pty,"processTree":if cfg!(windows){"windows-job"}else{"process-group"},"resourceCoordinator":"none"});
            let mut tools=HashMap::new();
            if proof["pipe"]==true&&let Ok(coordinator)=config.coordinator(){
                if local_pty && proof["pty"]==true && recovery && config.node_id=="stdio" {proof["localPtyVersion"]=json!(1);}
                if recovery {proof["turnRecoveryVersion"]=json!(1);}
                if recovery && prelaunch_cancel {proof["prelaunchCancelVersion"]=json!(1);}
                if recovery && history {
                    proof["nativeHistoryVersion"]=json!(1);
                    if history_reset {proof["historyResetVersion"]=json!(1);}
                }

                if probe && config.node_id=="stdio" {proof["localProbeVersion"]=json!(1);if models {proof["modelProbeVersion"]=json!(1);}}
                if recovery && qoder && config.node_id=="stdio" {proof["localQoderVersion"]=json!(1);}
                if acp {proof["acpPipeVersion"]=json!(1);}
                if runner_probe && adapters {proof["runnerProbeVersion"]=json!(1);}
                if capacity && recovery {
                    if let Ok(slots) = coordinator.pipe_slots(&config.records, &config.node_id, MAX_JOBS_PER_POOL) {
                        proof["pipeCapacity"] = slots.snapshot(None).unwrap();
                    } else {
                        proof["pipe"] = json!(false);
                    }
                }

                proof["resourceCoordinator"]=json!("node-v1");
                proof["coordinationDomain"]=json!(coordinator.domain());
                if config.node_id != "stdio" && storage.2 {proof["workspaceCleanupV2"]=json!(true);}
                if config.node_id != "stdio" && storage.0 {
                    proof["workspaceUsageV1"]=json!(true);
                    if storage.1 {proof["conditionalCleanupV1"]=json!(true);}
                }
                if local.as_ref().is_none_or(|t|t["adapterKind"]=="codex") && let Some(p)=config.check_codex_tools(&mut response["inventory"],local.clone()){tools.insert("codex".into(),p);}
                if adapters && response["inventory"]["discovery"].is_object(){
                    let deadline=std::time::Instant::now()+Duration::from_secs(8);
                    for kind in ["claude","omp","antigravity","qoder"] {
                        if local.as_ref().is_some_and(|t|t["adapterKind"]!=kind) || (local.is_none() && kind=="qoder") || (kind=="antigravity" && !acp) || (kind=="qoder" && !qoder) {continue;}
                        if let Some(p)=config.adapter_tools(kind,local.as_ref(),deadline){
                            proof["toolModes"][kind]=json!(if p.cli{"cli"}else{"mcp"});
                            if kind!="qoder"{
                                let row=&mut response["inventory"]["discovery"][kind]["sessionTools"];
                                row["managedMcpStdio"]=json!(if p.cli{"unsupported"}else{"supported"});
                                if p.cli {row["scopedCli"]=json!("supported");}
                            }
                            tools.insert(kind.into(),p);
                        }
                    }
                }
            }
            response["executionVersion"]=json!(2);
            response["executionCapabilities"]=proof;
            if response.to_string().len()>crate::protocol::MAX_CONTROL{
                response["inventory"].as_object_mut().unwrap().remove("discovery");
                response["executionCapabilities"].as_object_mut().unwrap().remove("toolModes");
            }
            if response.to_string().len()>crate::protocol::MAX_CONTROL{
                let map=response.as_object_mut().unwrap();
                map.remove("executionVersion");
                map.remove("executionCapabilities");
            }
            let _=tx.blocking_send(Event(response.to_string().into_bytes(),Some("probe.result".into())));
            tools
        }).map_err(|_|4011u16)?);
        Ok(())
    }

    pub(crate) fn tool_proof(&self, req: &Value) -> Option<&RunnerProof> {
        let turn = &req["turn"];
        let kind = turn["adapterKind"].as_str()?;
        self.tool_proofs
            .get(kind)
            .or_else(|| {
                self.tool_proofs
                    .get(&runner_key(turn, &req["runnerExclusions"]))
            })
            .filter(|proof| proof.when.elapsed() < TOOL_PROOF_TTL)
    }

    pub fn tools_current(&self) -> bool {
        self.tool_proofs
            .values()
            .any(|p| p.when.elapsed() < TOOL_PROOF_TTL)
    }
    pub fn probing(&self) -> bool {
        self.pending_check.is_some()
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub fn has_pipe(&self, id: &str) -> bool {
        self.pipes.contains_key(id)
    }
    fn task_slots_full(&self) -> bool {
        let tasks = self.jobs.len();
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        let tasks = tasks - self.pipes.len();
        tasks >= MAX_JOBS_PER_POOL
    }
    pub fn active(&self, id: &str) -> bool {
        self.jobs.contains_key(id)
    }
    pub fn cancel(&self, id: &str) {
        if let Some(job) = self.jobs.get(id) {
            job.cancel.store(true, Ordering::Release);
        }
    }

    pub fn output(&mut self, Event(data, done): Event) -> Vec<u8> {
        if let Some(id) = done {
            if id == "probe.runner.result" {
                if let Some(check) = self.pending_check.take()
                    && let Ok(proofs) = check.join()
                {
                    self.tool_proofs
                        .retain(|_, p| p.when.elapsed() < TOOL_PROOF_TTL);
                    if !proofs.is_empty() && self.tool_proofs.len() >= 32 {
                        let oldest = self.tool_proofs.iter().min_by_key(|(_, p)| p.when).unwrap();
                        let key = oldest.0.clone();
                        self.tool_proofs.remove(&key);
                    }
                    self.tool_proofs.extend(proofs);
                }
            } else if id == "probe.result" {
                let result = serde_json::from_slice::<Value>(&data).unwrap_or_default();
                let proof = &result["executionCapabilities"];
                self.execution_v2 = result["executionVersion"] == 2;
                self.read_pipes = self.execution_v2
                    && proof["pipe"] == true
                    && proof["resourceCoordinator"] == "node-v1";
                self.workspace_cleanup_v2 = self.read_pipes && proof["workspaceCleanupV2"] == true;
                self.workspace_usage = self.read_pipes && proof["workspaceUsageV1"] == true;
                self.conditional_cleanup =
                    self.workspace_usage && proof["conditionalCleanupV1"] == true;
                self.runner_probe = self.read_pipes && proof["runnerProbeVersion"] == 1;
                self.capacity
                    .configure(self.config.as_deref(), &proof["pipeCapacity"]);
                self.turn_recovery = self.read_pipes && proof["turnRecoveryVersion"] == 1;
                self.prelaunch_cancel = self.turn_recovery && proof["prelaunchCancelVersion"] == 1;
                self.local_probe = self.read_pipes && proof["localProbeVersion"] == 1;
                self.qoder_pipe = self.turn_recovery && proof["localQoderVersion"] == 1;
                self.acp_pipe = proof["acpPipeVersion"] == 1;
                let tools = self
                    .pending_check
                    .take()
                    .and_then(|check| check.join().ok())
                    .unwrap_or_default();
                let discovery = &result["inventory"]["discovery"]["codex"]["sessionTools"];
                self.pty = self.read_pipes && proof["pty"] == true;
                self.native_history = self.turn_recovery && proof["nativeHistoryVersion"] == 1;
                self.history_reset = self.native_history && proof["historyResetVersion"] == 1;
                self.model_probe = self.local_probe && proof["modelProbeVersion"] == 1;
                self.local_pty = self.pty && self.turn_recovery && proof["localPtyVersion"] == 1;
                self.tool_proofs = tools
                    .into_iter()
                    .filter(|(k, p)| {
                        self.read_pipes
                            && if k == "codex" {
                                discovery["managedMcpStdio"] == "supported"
                            } else {
                                proof["toolModes"][k] == if p.cli { "cli" } else { "mcp" }
                            }
                    })
                    .collect();
            } else {
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                self.pipes.remove(&id);
                self.repositories.finish(&id);
                self.jobs.remove(&id);
            }
        }
        data
    }

    pub fn start(&mut self, id: &str, request: Value) -> Result<(), u16> {
        let config = self.config.clone().ok_or(403u16)?;
        if self.task_slots_full() || self.jobs.contains_key(id) {
            return Err(429);
        }
        if !config.current() {
            return Err(403);
        }
        let (mut cmd, input, dir) = config.invocation(&request).ok_or_else(|| {
            if config.directory(&request["plan"]).is_some()
                && config
                    .runner(&request["turn"], &request["runnerExclusions"])
                    .is_none()
            {
                RUNNER_DENIED
            } else {
                403
            }
        })?;
        let triage = request["plan"]["kind"] == "triage" && config.history.is_some();
        let history = if triage {
            let root = config.history.as_ref().ok_or(RESUME_DENIED)?;
            let binding =
                identity::TriageHistory::bind(root, &request).map_err(|_| RESUME_DENIED)?;
            if let Some(vendor) = request["turn"]["vendorSessionId"].as_str() {
                match request["turn"]["adapterKind"].as_str() {
                    Some("omp") => cmd.args(["--session", vendor]),
                    Some("claude") => cmd.args(["--resume", vendor]),
                    Some("codex") => &mut cmd,
                    _ => return Err(RESUME_DENIED),
                };
                None
            } else {
                Some(binding)
            }
        } else {
            None
        };
        let pins = config.pin_turn(&dir, &request).map_err(|_| 429u16)?;
        let root = identity::session_directory(&dir).map_err(|_| 403u16)?;
        let workspace = identity::workspace(&dir, &mut cmd).map_err(|_| 403u16)?;
        drop(root);
        let scope = &request["plan"]["scope"];
        let task = format!(
            "{}/{}",
            scope["projectId"].as_str().unwrap(),
            scope["taskId"].as_str().unwrap()
        );
        let session = request["sessionId"].as_str().unwrap();
        let lease =
            Lease::acquire(&config.records, &task, session).map_err(|e| match e.kind() {
                io::ErrorKind::WouldBlock => 429u16,
                _ => 500,
            })?;
        if let Some(binding) = request
            .get("executionBinding")
            .or_else(|| request.get("evidence"))
        {
            config.reserve_turn(binding).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    409u16
                } else {
                    503u16
                }
            })?;
        }
        let omp = request["turn"]["adapterKind"] == "omp";
        let session_dir = if omp {
            let base = dir.join("logs").join("omp-sessions");
            let path = if triage {
                base
            } else {
                base.join(session).join(uuid::Uuid::new_v4().to_string())
            };
            let guard = identity::session_directory(&path).map_err(|_| 403u16)?;
            cmd.arg("--session-dir")
                .arg(&path)
                .env("PI_CODING_AGENT_SESSION_DIR", &path);
            Some(guard)
        } else {
            None
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let tx = self.tx.clone();
        let mut wire = Wire {
            history,
            id: id.to_owned(),
            binding: request.get("executionBinding").cloned(),
            spawned: false,
            evidence: request.get("evidence").cloned(),
            stopped: None,
        };
        let handle = thread::Builder::new()
            .spawn(move || {
                let result = (|| {
                    if !config.current() || stop.load(Ordering::Acquire) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    config.prepare_turn(&dir, &request, &stop)?;
                    if stop.load(Ordering::Acquire) || !config.current() {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    run(&mut wire, &tx, &stop, lease, cmd, input, omp)
                })();
                drop(session_dir);
                drop(workspace);
                drop(pins);
                wire.finish_report(&config, &tx, &result, stop.load(Ordering::Acquire));
                let _ = tx.blocking_send(wire.terminal(result));
            })
            .map_err(|_| 500u16)?;
        self.jobs.insert(
            id.to_owned(),
            Job {
                cancel,
                thread: handle,
            },
        );
        Ok(())
    }
}

impl Drop for Executor {
    fn drop(&mut self) {
        self.rx.close();
        for job in self.jobs.values() {
            job.cancel.store(true, Ordering::Release);
        }
        if let Some(check) = self.pending_check.take() {
            let _ = check.join();
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        if let Some((sender, worker)) = self.recovery.take() {
            drop(sender);
            let _ = worker.join();
        }
        for (_, job) in self.jobs.drain() {
            let _ = job.thread.join();
        }
    }
}

// End the RPC input stream after this prompt. Do not gate the next turn
// on vendor history or poll for a settled state.
fn close_input(line: &str, v2: &mut bool) -> bool {
    let Ok(event) = serde_json::from_str::<Value>(line) else {
        return false;
    };
    match event["type"].as_str() {
        Some("ready") => {
            let version = event
                .get("protocolVersion")
                .unwrap_or(&event["protocol_version"]);
            *v2 = version
                .as_u64()
                .or_else(|| version.as_str()?.parse().ok())
                .unwrap_or(1)
                >= 2;
            false
        }
        Some("session_settled" | "prompt_result") => true,
        Some("response") => {
            event["command"] == "prompt"
                && (event["success"] == false || event["data"]["agentInvoked"] == false)
        }
        Some("agent_end") => {
            !*v2 && event["yielded"] != false
                && event["isTerminal"] != false
                && event["awaitingAsyncWork"] != true
        }
        _ => false,
    }
}

const LINE_BYTES: usize = 512 * 1024;
const OUTPUT_BYTES: usize = 16 * 1024 * 1024;

fn diagnostic(mut reader: impl Read, omp: bool) -> io::Result<String> {
    use std::sync::LazyLock;
    static SENSITIVE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
        r"(?i)aaru_m1_|bearer\s|gh[pousr]_|github_pat_|sk-|AIza|\d{7,12}:|api[_-]?key|secret|token|password|\\|@"
    ).unwrap()
    });
    static WEB_URL: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?i)\b(?:https?|wss?)://[^\s/"'<>]+(?:/[^\s"'<>]*)?"#).unwrap()
    });
    let mut data = Vec::new();
    reader
        .by_ref()
        .take(OUTPUT_BYTES as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > OUTPUT_BYTES {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let text = String::from_utf8_lossy(&data);
    let last = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    if last.is_empty() {
        return Ok(String::new());
    }
    if omp
        || text.contains("PRIVATE KEY-----")
        || SENSITIVE.is_match(last)
        || WEB_URL.replace_all(last, "").contains('/')
        || last.chars().any(char::is_control)
    {
        return Ok("UNKNOWN".to_owned());
    }
    Ok(last
        .chars()
        .scan(0, |n, c| {
            *n += c.len_utf16();
            (*n <= 4000).then_some(c)
        })
        .collect())
}

// A managed CLI may print its greeting before consuming stdin. Drain both
// pipes concurrently, but publish no lines until the entire input is written.
#[derive(Clone)]
struct Submission {
    tx: Sender<Event>,
    early: Option<Arc<std::sync::Mutex<Option<Vec<Event>>>>>,
}
impl Submission {
    fn new(tx: Sender<Event>, managed: bool) -> Self {
        Self {
            tx,
            early: managed.then(|| Arc::new(std::sync::Mutex::new(Some(Vec::new())))),
        }
    }
    fn send(&self, event: Event) -> io::Result<()> {
        self.tx
            .blocking_send(event)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
    fn output(&self, event: Event) -> io::Result<()> {
        if let Some(queue) = &self.early
            && let Some(frames) = queue.lock().map_err(|_| io::ErrorKind::Other)?.as_mut()
        {
            if frames.len() >= 16_384 {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            frames.push(event);
            return Ok(());
        }
        self.send(event)
    }
    fn submit(&self, stdin: &mut impl Write, input: &[u8], wire: &Wire) -> io::Result<()> {
        stdin.write_all(input)?;
        stdin.flush()?;
        if let Some(queue) = &self.early {
            let mut guard = queue.lock().map_err(|_| io::ErrorKind::Other)?;
            let frames = guard.take().ok_or(io::ErrorKind::InvalidInput)?;
            self.send(wire.event("dispatched", json!({}), false))?;
            for frame in frames {
                self.send(frame)?;
            }
        }
        Ok(())
    }
}
fn legacy_fragment_end(line: &str) -> usize {
    const UNITS: usize = 128 * 1024;
    if line.len() <= UNITS {
        return line.len();
    }
    let mut used = 0;
    for (offset, ch) in line.char_indices() {
        used += ch.len_utf16();
        if used > UNITS {
            return offset;
        }
    }
    line.len()
}

fn lines(
    wire: &Wire,
    tx: Submission,
    stdout: impl Read,
    mut rpc: Option<std::sync::mpsc::Sender<()>>,
) -> io::Result<()> {
    let mut v2 = false;
    let mut reader = BufReader::new(stdout);
    let mut history = wire.history.as_ref();
    let mut total = 0usize;
    loop {
        let mut data = Vec::new();
        if reader
            .by_ref()
            .take(LINE_BYTES as u64 + 2)
            .read_until(b'\n', &mut data)?
            == 0
        {
            return Ok(());
        }
        if data.last() == Some(&b'\n') {
            data.pop();
        }
        if data.last() == Some(&b'\r') {
            data.pop();
        }
        total += data.len() + 1;
        if data.len() > LINE_BYTES || total > OUTPUT_BYTES {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let line = String::from_utf8(data).map_err(|_| io::ErrorKind::InvalidData)?;
        if let Some(record) = history
            && record.observe(&line, v2)?
        {
            history = None;
        }
        if rpc.is_some() && close_input(&line, &mut v2) {
            drop(rpc.take());
        }
        let mut rest = line.as_str();
        loop {
            // Legacy session.line uses JavaScript UTF-16 code units. Keep
            // scalar values whole; the output budget above remains byte-based.
            let end = legacy_fragment_end(rest);
            let mut frame = json!({"line":&rest[..end]});
            rest = &rest[end..];
            if !rest.is_empty() {
                frame["more"] = json!(true);
            }
            tx.output(wire.event("line", frame, false))?;
            if rest.is_empty() {
                break;
            }
        }
    }
}

fn run(
    wire: &mut Wire,
    tx: &Sender<Event>,
    cancel: &AtomicBool,
    mut lease: Lease,
    mut cmd: Command,
    input: String,
    omp: bool,
) -> io::Result<Value> {
    let mut record = lease.record();
    let tree = Tree::prepare(&mut cmd, &record)?;
    let mut child = cmd.spawn()?;
    wire.spawned = true;
    record.pid = child.id();
    let mut output = None;
    let mut errors = None;
    let mut writer = None;
    let monitor = (|| -> io::Result<()> {
        tree.start(&child, &mut lease, &record)?;
        wire.started(tx)?;
        if cancel.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let key = wire.clone();
        let receipt = wire.clone();
        let submission = Submission::new(tx.clone(), wire.binding.is_some());
        let sender = submission.clone();
        let failed = Arc::new(AtomicBool::new(false));
        let flag = failed.clone();
        let (close, wait) = std::sync::mpsc::channel();
        let rpc = omp.then_some(close);
        output = Some(thread::Builder::new().spawn(move || {
            let result = lines(&key, sender, stdout, rpc);
            if result.is_err() {
                flag.store(true, Ordering::Release);
            }
            result
        })?);
        let flag = failed.clone();
        errors = Some(thread::Builder::new().spawn(move || {
            let result = diagnostic(stderr, omp);
            if result.is_err() {
                flag.store(true, Ordering::Release);
            }
            result
        })?);
        let flag = failed.clone();
        writer = Some(thread::Builder::new().spawn(move || {
            if let Err(e) = submission.submit(&mut stdin, input.as_bytes(), &receipt) {
                flag.store(true, Ordering::Release);
                return Err(e);
            }
            if omp {
                let _ = wait.recv();
            }
            Ok(())
        })?);
        while !cancel.load(Ordering::Acquire)
            && !failed.load(Ordering::Acquire)
            && !tree.finished(&mut child)?
        {
            thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    })();
    let stopped = tree.stop(&child);
    if stopped.is_err() || monitor.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    stopped?;
    lease.clear()?;
    if wire.evidence.is_some() {
        wire.stopped = Some(exit_result(status, String::new()));
    }
    monitor?;
    let drained = output.unwrap().join();
    let diagnostic = errors.unwrap().join();
    let written = writer.unwrap().join().is_ok_and(|r| r.is_ok());
    drained.map_err(|_| io::ErrorKind::Other)??;
    let stderr = diagnostic.map_err(|_| io::ErrorKind::Other)??;
    if !written && (wire.binding.is_some() || status.success()) {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    if wire.binding.is_none() && cancel.load(Ordering::Acquire) {
        // A legacy cancellation has no dedicated receipt. Report it only
        // after reaping the process tree and joining both output readers.
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(exit_result(status, stderr))
}

fn exit_result(status: std::process::ExitStatus, stderr: String) -> Value {
    #[cfg(unix)]
    let signal = {
        use std::os::unix::process::ExitStatusExt;
        match status.signal() {
            Some(1) => Some("SIGHUP"),
            Some(2) => Some("SIGINT"),
            Some(3) => Some("SIGQUIT"),
            Some(4) => Some("SIGILL"),
            Some(6) => Some("SIGABRT"),
            Some(9) => Some("SIGKILL"),
            Some(11) => Some("SIGSEGV"),
            Some(13) => Some("SIGPIPE"),
            Some(15) => Some("SIGTERM"),
            _ => None,
        }
    };
    #[cfg(windows)]
    let signal: Option<&str> = None;
    let code = if signal.is_some() {
        None
    } else {
        Some(status.code().unwrap_or(1))
    };
    json!({"exitCode":code,"signal":signal,"stderr":stderr})
}

#[cfg(test)]
mod output_tests {
    use super::*;
    #[test]
    fn a_finished_probe_remains_pending_until_its_reply_is_consumed() {
        let mut executor = Executor::new(None);
        executor.pending_check = Some(thread::spawn(HashMap::new));
        while !executor.pending_check.as_ref().unwrap().is_finished() {
            thread::yield_now();
        }
        let mut negotiation = crate::protocol::Negotiation::default();
        let result = crate::protocol::respond(
            br#"{"type":"probe"}"#,
            &mut negotiation,
            std::time::Instant::now(),
            &mut executor,
        );
        assert_eq!(result, Err(4008));
        executor.output(Event(br#"{"executionVersion":2,"executionCapabilities":{"pipe":true,"resourceCoordinator":"none"}}"#.to_vec(),Some("probe.result".into())));
        assert!(!executor.probing() && !executor.read_pipes);
    }
    #[test]
    fn diagnostics_keep_hosts_and_guard_paths_and_credentials() {
        for line in [
            "connect 127.0.0.1:8080 localhost ::1 [::1]:1234 192.168.224.21",
            "failed https://10.1.2.3:443/api/health ws://[::1]:9000/ http://localhost:3000",
            "https://git.example.org/team/app 203.0.113.42",
        ] {
            assert_eq!(diagnostic(line.as_bytes(), false).unwrap(), line);
        }
        for line in [
            "https://name:pass@localhost/api",
            "https://localhost/?token=example",
            "https://localhost/api /home/test/private",
            r"localhost C:\Users\test",
        ] {
            assert_eq!(diagnostic(line.as_bytes(), false).unwrap(), "UNKNOWN");
        }
    }

    #[test]
    fn bounded_redacted_last_line() {
        assert_eq!(
            diagnostic(&b"first\r\nlast\r\n"[..], false).unwrap(),
            "last"
        );
        assert_eq!(
            diagnostic(&b"first\nBearer sample"[..], false).unwrap(),
            "UNKNOWN"
        );
        assert_eq!(
            diagnostic(&b"-----BEGIN PRIVATE KEY-----\nopaque"[..], false).unwrap(),
            "UNKNOWN"
        );
        assert_eq!(
            diagnostic(io::repeat(b'x').take(OUTPUT_BYTES as u64 + 1), false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::FileTooLarge
        );
    }
    #[test]
    fn managed_output_follows_complete_input_and_never_acknowledges_a_short_write() {
        let wire = Wire {
            history: None,
            id: "request".into(),
            binding: Some(json!({})),
            spawned: true,
            evidence: None,
            stopped: None,
        };
        let (tx, mut rx) = mpsc::channel(8);
        let failed = Submission::new(tx.clone(), true);
        lines(&wire, failed.clone(), &b"not delivered\n"[..], None).unwrap();
        assert!(failed.submit(&mut &mut [0u8; 1][..], b"ab", &wire).is_err());
        assert!(rx.try_recv().is_err());
        let active = Submission::new(tx, true);
        lines(&wire, active.clone(), &b"hello\n"[..], None).unwrap();
        assert!(rx.try_recv().is_err());
        active.submit(&mut Vec::new(), b"ab", &wire).unwrap();
        lines(&wire, active, &b"after\n"[..], None).unwrap();
        let mut next = || serde_json::from_slice::<Value>(&rx.try_recv().unwrap().0).unwrap();
        assert_eq!(next()["type"], "session.dispatched.v1");
        assert_eq!(next()["line"], "hello");
        assert_eq!(next()["line"], "after");
    }
    #[test]
    fn counts_utf8_bytes_and_crlf() {
        let (tx, mut rx) = mpsc::channel(16);
        let wire = Wire {
            history: None,
            id: "id".into(),
            binding: None,
            spawned: true,
            evidence: None,
            stopped: None,
        };
        let exact = "é".repeat(LINE_BYTES / 2);
        lines(
            &wire,
            Submission::new(tx.clone(), false),
            format!("{exact}\r\n\nlast").as_bytes(),
            None,
        )
        .unwrap();
        let mut count = 0;
        while rx.try_recv().is_ok() {
            count += 1;
        }
        assert_eq!(count, 4);
        let prefix = "x".repeat(128 * 1024 - 1);
        assert_eq!(legacy_fragment_end(&format!("{prefix}😀a")), prefix.len());
        assert_eq!(
            legacy_fragment_end(&format!("{prefix}界a")),
            prefix.len() + 3
        );
        assert_eq!(
            lines(
                &wire,
                Submission::new(tx, false),
                format!("{exact}x").as_bytes(),
                None
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::FileTooLarge
        );
    }
}
