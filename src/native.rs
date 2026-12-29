mod omp_output;
pub mod terminal;
pub mod tool;
use aaru_worker::duplex::{Duplex, Event, Stream};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use aaru_worker::linux_process::{Launch, Process};
#[cfg(windows)]
use aaru_worker::windows_process::{Launch, Process};

pub struct Stage {
    pub(crate) launch: Launch,
    program: PathBuf,
    root: PathBuf,
    private: tempfile::TempDir,
}

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

impl Stage {
    pub fn new(parent: &Path, executable: &Path) -> io::Result<Self> {
        let private = tempfile::Builder::new()
            .prefix("aaru-relay-")
            .tempdir_in(parent)?;
        let root = private.path().canonicalize()?;
        let runtime = root.join("runtime");
        fs::create_dir(&runtime)?;
        let program = executable.to_owned();
        Ok(Self {
            launch: Launch {
                program: program.clone(),
                cwd: root.clone(),
                runtime,
            },
            program,
            root,
            private,
        })
    }
    pub fn launch(self, args: &[String]) -> io::Result<Running> {
        self.launch_pipe(args, false, &mut false)
    }

    pub(crate) fn launch_pipe(
        self,
        args: &[String],
        omp_rpc: bool,
        live: &mut bool,
    ) -> io::Result<Running> {
        let child = self.launch.launch(args);
        Self::attach(self.private, child, live, |child| {
            let (input, output, err) = child.pipes()?;
            if omp_rpc {
                Duplex::connect(input, omp_output::compact(output), err)
            } else {
                Duplex::connect(input, output, err)
            }
        })
    }

    fn attach(
        private: tempfile::TempDir,
        child: io::Result<Process>,
        live: &mut bool,
        connect: impl FnOnce(&mut Process) -> io::Result<Duplex>,
    ) -> io::Result<Running> {
        let mut child = child.inspect_err(|_| *live = false)?;
        // Pipe extraction and relay setup can fail *after* spawn.
        let channel = connect(&mut child).inspect_err(|_| {
            *live = child.terminate().is_err();
        })?;
        Ok(Running {
            child,
            channel,
            private,
        })
    }
}
pub struct Running {
    pub child: Process,
    pub channel: Duplex,
    private: tempfile::TempDir,
}
impl Running {
    pub fn close(self) -> io::Result<()> {
        self.finish(|| Ok(()))
    }
    pub fn finish<T>(mut self, inspect: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        self.child.terminate()?;
        drop(self.child);
        drop(self.channel);
        let result = inspect();
        #[cfg(windows)]
        {
            // Windows can hold a mapped image briefly after job drain. Only retry
            // removal of our relay directory, never replay the completed operation.
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut delay = Duration::from_millis(10);
            loop {
                match fs::remove_dir_all(self.private.path()) {
                    Ok(()) => break,
                    Err(e)
                        if matches!(e.raw_os_error(), Some(5 | 32 | 145))
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(delay);
                        delay = (delay * 2).min(Duration::from_millis(200));
                    }
                    Err(e) => return Err(e),
                }
            }
            let _ = self.private.keep();
        }
        #[cfg(not(windows))]
        self.private.close()?;
        result
    }
}

pub(crate) fn version(parent: &Path, binary: &Path, deadline: Instant) -> io::Result<String> {
    query(
        parent,
        binary,
        deadline,
        None,
        &std::sync::atomic::AtomicBool::new(false),
    )
}

pub(crate) fn query(
    parent: &Path,
    binary: &Path,
    deadline: Instant,
    models: Option<&str>,
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<String> {
    let stage = Stage::new(parent, binary)?;
    query_stage(stage, parent, binary, deadline, models, stop)
}

pub(crate) fn query_stage(
    stage: Stage,
    parent: &Path,
    binary: &Path,
    deadline: Instant,
    models: Option<&str>,
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<String> {
    let (args, frames) = match models {
        None => (vec!["--version".to_owned()], vec![]),
        Some("omp-usage") => (
            vec![
                "usage".into(),
                "--json".into(),
                "--redact".into(),
                "--no-extensions".into(),
            ],
            vec![],
        ),
        Some("acp-init") => (
            vec![
                "acp".into(),
                "--disable-telemetry".into(),
                "--include-default-customizations=false".into(),
            ],
            vec![
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{}}}),
            ],
        ),
        Some("antigravity-help" | "runner-help") => (vec!["--help".into()], vec![]),
        Some("antigravity-usage") => {
            let help = query(parent, binary, deadline, Some("antigravity-help"), stop)?;
            require(help.lines().any(|s| {
                s.starts_with(char::is_whitespace) && s.split_whitespace().next() == Some("usage")
            }))?;
            (vec!["usage".into(), "--json".into()], vec![])
        }
        Some("omp") => (
            vec!["--mode".into(), "rpc".into(), "--no-session".into()],
            vec![json!({"id":"get_available_models","type":"get_available_models"})],
        ),
        Some("qoder" | "qoder-usage") => (
            vec!["--sdk".into()],
            vec![
                json!({"type":"control_request","request_id":"initialize:1","request":{"type":"daemon.initialize","daemon_protocol_version":2,"sdk_version":"1.0.62","capabilities":["multi_session_v2"],"auth":{"type":"qodercli"}}}),
                json!({"type":"control_request","request_id":"get_models:2","request":{"type":"daemon.get_models","fetchStrategy":"live"}}),
                json!({"type":"control_request","request_id":"shutdown:3","request":{"type":"daemon.shutdown"}}),
            ],
        ),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut run = stage.launch(&args)?;
    let result = (|| {
        if models.is_some() {
            let mut frames = frames;
            if models == Some("qoder-usage") {
                frames.insert(2,json!({"type":"control_request","request_id":"get_usage_info:3","request":{"type":"daemon.get_usage_info"}}));
                frames[3]["request_id"] = json!("shutdown:4");
            }
            let payload = frames
                .into_iter()
                .map(|f| format!("{f}\n"))
                .collect::<String>();
            if !payload.is_empty() {
                run.channel
                    .push(0, Some(&STANDARD.encode(payload)), Instant::now())
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            run.channel
                .push(
                    if matches!(models, Some("qoder" | "qoder-usage" | "omp" | "acp-init")) {
                        1
                    } else {
                        0
                    },
                    None,
                    Instant::now(),
                )
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        let mut output = Vec::new();
        let mut total = 0;
        loop {
            let now = Instant::now();
            if now >= deadline || stop.load(std::sync::atomic::Ordering::Acquire) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match run
                .channel
                .next_event(now)
                .map_err(|_| io::ErrorKind::BrokenPipe)?
            {
                Some(Event::Output { stream, seq, data }) => {
                    let bytes = STANDARD
                        .decode(data)
                        .map_err(|_| io::ErrorKind::InvalidData)?;
                    total += bytes.len();
                    require(
                        total
                            <= if models.is_some() {
                                512 * 1024
                            } else {
                                16 * 1024
                            },
                    )?;
                    if stream == Stream::Stdout {
                        output.extend(bytes);
                    }
                    run.channel
                        .acknowledge(seq, now)
                        .map_err(|_| io::ErrorKind::InvalidData)?;
                }
                Some(Event::Drained) => {
                    if let Some(code) = run.child.poll()? {
                        #[cfg(windows)]
                        require(code == 0)?;
                        #[cfg(target_os = "linux")]
                        require(code.success())?;
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                None => thread::sleep(Duration::from_millis(5)),
                Some(Event::Ack(_)) if models.is_some() => {}
                Some(Event::Ack(_)) => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        let text = std::str::from_utf8(&output).map_err(|_| io::ErrorKind::InvalidData)?;
        if models.is_some() {
            return Ok(text.to_owned());
        }
        let line = text
            .lines()
            .map(str::trim)
            .find(|s| !s.is_empty())
            .ok_or(io::ErrorKind::InvalidData)?;
        require(
            line.len() <= 200
                && line
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b" ._+-()".contains(&c))
                && line.contains(|c: char| c.is_ascii_digit()),
        )?;
        Ok(line.to_owned())
    })();
    run.close()?;
    result
}

#[test]
fn failed_launch_releases_the_stage_for_both_transports() -> io::Result<()> {
    let parent = tempfile::tempdir()?;
    for pty in [false, true] {
        let stage = Stage::new(parent.path(), &parent.path().join("missing-executable"))?;
        let root = stage.root.clone();
        let mut live = true;
        let result = if pty {
            stage.launch_pty(&[], 0, 24, &mut live)
        } else {
            stage.launch_pipe(&[], false, &mut live)
        };
        assert!(result.is_err());
        assert!(!live);
        assert!(!root.try_exists()?);
    }
    Ok(())
}
