//! Runtime for a single read-only, isolated execution. I/O never runs on the control thread.
use super::*;
use aaru_worker::duplex::{Event as PipeEvent, Fault, Stream};
use std::{
    sync::mpsc::{Receiver, SyncSender, sync_channel},
    time::Instant,
};
use uuid::Uuid;

pub(super) struct Route {
    session: String,
    turn: String,
    started: Arc<AtomicBool>,
    input: SyncSender<Value>,
    cancel: Arc<AtomicBool>,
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
            let (Full(req) | Disconnected(req)) = e;
            return Some(reject(&req, 409, "WORKER_INPUT_STATE"));
        }
        None
    }
    pub(crate) fn open_pipe(&mut self, req: Value) -> Result<(), u16> {
        if self.jobs.len() >= 8 {
            return Err(429);
        }
        let cfg = self.config.clone().ok_or(403u16)?;
        let key = req["id"].as_str().unwrap().to_owned();
        let cancel = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicBool::new(false));
        let (input, rx) = sync_channel(16);
        let route = Route {
            session: req["sessionId"].as_str().unwrap().to_string(),
            turn: req["turnId"].as_str().unwrap().to_string(),
            started: started.clone(),
            input,
            cancel: cancel.clone(),
        };
        let stop = cancel.clone();
        let tx = self.tx.clone();
        let id = key.clone();
        let thread = thread::Builder::new()
            .spawn(move || {
                let result = execute(&cfg, &req, &stop, &started, &tx, rx);
                started.store(false, Ordering::Release);
                let reply = result.unwrap_or_else(|_| error(&req, 502, "WORKER_TASK_FAILED"));
                let _ = tx.blocking_send(Event(reply.to_string().into_bytes(), Some(id)));
            })
            .map_err(|_| 503u16)?;
        self.pipes.insert(key.clone(), route);
        self.jobs.insert(key, Job { cancel, thread });
        Ok(())
    }
}

fn execute(
    cfg: &Config,
    req: &Value,
    stop: &AtomicBool,
    started: &AtomicBool,
    tx: &Sender<Event>,
    rx: Receiver<Value>,
) -> io::Result<Value> {
    let id =
        Uuid::try_parse(req["id"].as_str().unwrap()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let scope = cfg.operation_scope(req)?;
    let mut request = req.clone();
    request["prompt"] = json!("");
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
    // Never pass a host workspace name to the private process.
    if req["turn"]["adapterKind"] == "codex" {
        let index = args.len() - 2;
        args[index] = ".".into();
    } else if req["turn"]["adapterKind"] == "omp" {
        // No host session path crosses into a private view.
        let logs = if cfg!(windows) {
            "../temp/logs/omp-sessions"
        } else {
            "/tmp/logs/omp-sessions"
        };
        args.extend(["--session-dir".to_owned(), logs.to_owned()]);
    }
    cfg.coordinator()?.workspace(
        id,
        scope,
        stop,
        || {
            if !cfg.current()
                || cfg.directory(&req["plan"]) != Some(work.clone())
                || cfg
                    .runner(&req["turn"], &req["runnerExclusions"])
                    .map(PathBuf::from)
                    != Some(binary.clone())
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(vec![cfg.records.join("executions").join(id.to_string())])
        },
        || {
            let stage = crate::isolation::Stage::new(&cfg.records, &binary, false)?;
            if stop.load(Ordering::Acquire) || !cfg.current() {
                return Ok(error(req, 403, "WORKER_SCOPE_FORBIDDEN"));
            }
            let _pins = cfg.pin_work(&work, &req["plan"])?;
            super::workspace::copy_inputs(
                &req["plan"],
                &req["inputs"],
                &work,
                &stage.input(),
                stop,
            )?;
            if stop.load(Ordering::Acquire) || !cfg.current() {
                return Ok(error(req, 403, "WORKER_SCOPE_FORBIDDEN"));
            }
            let mut running = stage.launch(&args)?;
            let result = pump(cfg, &mut running, req, stop, started, tx, rx);
            started.store(false, Ordering::Release);
            running.close()?;
            result
        },
    )
}

fn pump(
    cfg: &Config,
    run: &mut crate::isolation::Running,
    req: &Value,
    stop: &AtomicBool,
    started: &AtomicBool,
    tx: &Sender<Event>,
    rx: Receiver<Value>,
) -> io::Result<Value> {
    let send = |value: Value| -> io::Result<()> {
        tx.blocking_send(Event(value.to_string().into_bytes(), None))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    };
    if !cfg.current() {
        return Ok(error(req, 403, "WORKER_SCOPE_FORBIDDEN"));
    }
    let mut checked = Instant::now();
    started.store(true, Ordering::Release);
    send(frame(req, "started", json!({})))?;
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(error(req, 409, "WORKER_TURN_CANCELLED"));
        }
        let now = Instant::now();
        let next = rx.try_recv();
        if checked.elapsed() >= Duration::from_millis(500)
            || next.as_ref().is_ok_and(|frame| frame["type"] != "exec.ack")
        {
            if !cfg.current() {
                return Ok(error(req, 403, "WORKER_SCOPE_FORBIDDEN"));
            }
            checked = now;
        }
        if let Ok(input) = next {
            let seq = input["seq"].as_u64().unwrap();
            let result = if input["type"] == "exec.ack" {
                run.channel.acknowledge(seq, now).map(|_| ())
            } else {
                run.channel.push(seq, input["data"].as_str(), now)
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
        match run.channel.next_event(now) {
            Ok(Some(PipeEvent::Ack(seq))) => {
                send(frame(req, "ack", json!({"seq":seq,"direction":"input"})))?
            }
            Ok(Some(PipeEvent::Output { seq, stream, data })) => send(frame(
                req,
                "output",
                json!({"seq":seq,"stream":if stream==Stream::Stdout{"stdout"}else{"stderr"},"data":data}),
            ))?,
            Ok(Some(PipeEvent::Drained)) => {
                if let Some(status) = run.child.poll()? {
                    #[cfg(windows)]
                    let result = json!({"exitCode":status,"signal":null,"stderr":""});
                    #[cfg(target_os = "linux")]
                    let result = exit_result(status, String::new());
                    return Ok(frame(req, "done", json!({"result":result})));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Ok(None) => thread::sleep(Duration::from_millis(5)),
            Err(Fault::Timeout) => return Ok(error(req, 504, "WORKER_TIMEOUT")),
            Err(Fault::OutputLimit) => return Ok(error(req, 413, "WORKER_OUTPUT_LIMIT")),
            Err(_) => return Ok(error(req, 502, "WORKER_TASK_FAILED")),
        }
    }
}
