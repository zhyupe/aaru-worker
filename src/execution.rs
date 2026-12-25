mod discovery;
mod files;
mod quota;
mod runner;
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

pub struct Config {
    pub policy: Policy,
    pub records: PathBuf,
    pub(crate) node_id: String,
    pub(crate) coordinator: std::sync::OnceLock<io::Result<identity::Coordinator>>,
    pub(crate) file: Option<PathBuf>,
    pub(crate) home: Option<PathBuf>,
}

impl Config {
    fn coordinator(&self) -> io::Result<&identity::Coordinator> {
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

struct Job {
    cancel: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

pub struct Event(Vec<u8>, Option<String>);

#[derive(Clone)]
struct Wire {
    id: String,
    binding: Option<Value>,
    spawned: bool,
}
impl Wire {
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

pub struct Executor {
    pub discovery_offered: bool,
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
            managed: false,
            discovery_offered: false,
            jobs: HashMap::new(),
            tx,
            rx,
        }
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
            self.jobs.remove(&id);
        }
        data
    }

    pub fn start(&mut self, id: &str, request: Value) -> Result<(), u16> {
        let config = self.config.clone().ok_or(403u16)?;
        if self.jobs.len() >= 8 || self.jobs.contains_key(id) {
            return Err(429);
        }
        if !config.current() {
            return Err(403);
        }
        let (mut cmd, input, dir) = config.invocation(&request).ok_or(403u16)?;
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
        if let Some(binding) = request.get("executionBinding") {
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
            let path = dir
                .join("logs")
                .join("omp-sessions")
                .join(session)
                .join(uuid::Uuid::new_v4().to_string());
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
            id: id.to_owned(),
            binding: request.get("executionBinding").cloned(),
            spawned: false,
        };
        let handle =
            thread::Builder::new()
                .spawn(move || {
                    let result = (|| {
                        if !config.current() || stop.load(Ordering::Acquire) {
                            return Err(io::ErrorKind::Interrupted.into());
                        }
                        {
                            config.prepare_turn(&dir, &request, &stop)?;
                        }
                        if stop.load(Ordering::Acquire) || !config.current() {
                            return Err(io::ErrorKind::Interrupted.into());
                        }
                        run(&mut wire, &tx, &stop, lease, cmd, input, omp)
                    })();
                    drop(session_dir);
                    drop(workspace);
                    let done = match result {
                    Ok(result) => wire.event("done", json!({"result":result}), true),
                    Err(_) if wire.binding.is_some() => wire.event("error", json!({
                        "status":500, "code":"WORKER_EXECUTION_FAILED",
                        "message":"Worker execution failed", "notDispatched":!wire.spawned
                    }), true),
                    Err(_) => wire.event("done", json!({
                        "result":{"exitCode":1,"signal":null,"stderr":"Worker execution failed"}
                    }), true)
                };
                    let _ = tx.blocking_send(done);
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

fn lines(
    wire: &Wire,
    tx: Sender<Event>,
    stdout: impl Read,
    mut rpc: Option<std::sync::mpsc::Sender<()>>,
) -> io::Result<()> {
    let mut v2 = false;
    let mut reader = BufReader::new(stdout);
    const LIMIT: u64 = 16 * 1024 * 1024;
    loop {
        let mut data = Vec::new();
        if reader
            .by_ref()
            .take(LIMIT + 2)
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
        if data.len() > LIMIT as usize {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let line = String::from_utf8(data).map_err(|_| io::ErrorKind::InvalidData)?;
        if rpc.is_some() && close_input(&line, &mut v2) {
            drop(rpc.take());
        }
        let mut rest = line.as_str();
        loop {
            // At most 6 JSON bytes per input byte, even for control characters.
            let end = rest.floor_char_boundary(rest.len().min(128 * 1024));
            let mut frame = json!({"line":&rest[..end]});
            rest = &rest[end..];
            if !rest.is_empty() {
                frame["more"] = json!(true);
            }
            tx.blocking_send(wire.event("line", frame, false))
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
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
        if wire.binding.is_some() {
            tx.blocking_send(wire.event("dispatched", json!({}), false))
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        if cancel.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let key = wire.clone();
        let sender = tx.clone();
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
        errors = Some(thread::Builder::new().spawn(move || {
            let mut data = Vec::new();
            let _ = stderr.by_ref().take(4000).read_to_end(&mut data);
            let _ = io::copy(&mut stderr, &mut io::sink());
            String::from_utf8_lossy(&data)
                .chars()
                .scan(0, |n, c| {
                    *n += c.len_utf16();
                    (*n <= 4000).then_some(c)
                })
                .collect::<String>()
        })?);
        let flag = failed.clone();
        writer = Some(thread::Builder::new().spawn(move || {
            if let Err(e) = stdin.write_all(input.as_bytes()) {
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
    tree.stop(&child);
    if monitor.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    lease.clear()?;
    monitor?;
    output.unwrap().join().map_err(|_| io::ErrorKind::Other)??;
    let stderr = errors.unwrap().join().unwrap_or_default();
    let stderr = if omp && !stderr.is_empty() {
        "UNKNOWN".to_owned()
    } else {
        stderr
    };
    let written = writer.unwrap().join().is_ok_and(|r| r.is_ok());
    if !written && status.success() {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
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
    Ok(json!({"exitCode":code,"signal":signal,"stderr":stderr}))
}
