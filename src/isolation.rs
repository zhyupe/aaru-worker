pub mod terminal;
pub mod tool;
use aaru_worker::duplex::{Duplex, Event, Stream};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use aaru_worker::linux_view::{Process, View};
#[cfg(windows)]
use aaru_worker::windows_view::{Process, View};

pub struct Stage {
    view: View,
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
    pub fn new(parent: &Path, executable: &Path, writable: bool) -> io::Result<Self> {
        let private = tempfile::Builder::new()
            .prefix("aaru-view-")
            .tempdir_in(parent)?;
        #[cfg(windows)]
        let (root, view) = {
            let view = View::create(private.path(), writable)?;
            (view.directory().to_owned(), view)
        };
        #[cfg(target_os = "linux")]
        let (root, view) = {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let root = private.path().canonicalize()?;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
            for name in ["runtime", "input", "output"] {
                fs::DirBuilder::new().mode(0o700).create(root.join(name))?;
            }
            let view = View::new(&root, writable)?;
            (root, view)
        };
        let target = root
            .join("runtime")
            .join(format!("runner{}", std::env::consts::EXE_SUFFIX));
        fs::copy(executable, target)?;
        Ok(Self {
            view,
            root,
            private,
        })
    }
    pub fn grant_file(&mut self, path: &Path) -> io::Result<()> {
        self.view.grant_file(path)
    }
    pub fn input(&self) -> PathBuf {
        self.root.join("input")
    }
    pub fn launch(self, args: &[String]) -> io::Result<Running> {
        let mut child = self.view.launch(args)?;
        let (input, output, err) = child.pipes()?;
        let channel = Duplex::connect(input, output, err)?;
        Ok(Running {
            child,
            channel,
            private: self.private,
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
            // removal of our private view, never replay the completed operation.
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

pub fn child() -> io::Result<()> {
    let marker = fs::read_to_string(".aaru-check")?;
    require(uuid::Uuid::try_parse(&marker).is_ok())?;
    for name in [".aaru-check", ".git/config"] {
        require(fs::read_to_string(name)? == marker)?;
        require(fs::OpenOptions::new().write(true).open(name).is_err())?;
    }
    if Path::new(".aaru-edit").exists() {
        require(fs::read_to_string(".aaru-edit")? == marker)?;
        fs::write(".aaru-edit", b"updated")?;
        require(
            fs::remove_file(".aaru-edit").is_err() && fs::write(".aaru-extra", b"no").is_err(),
        )?;
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(b"ready")?;
    stdout.flush()?;
    let mut challenge = String::new();
    io::stdin().take(64).read_to_string(&mut challenge)?;
    require(challenge == marker)?;
    #[cfg(windows)]
    let path = Path::new("../output/.aaru-check");
    #[cfg(target_os = "linux")]
    let path = Path::new("/output/.aaru-check");
    require(fs::read_to_string(path)? == marker)?;
    let mut receipt = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path.with_file_name(&marker))?;
    receipt.write_all(b"pass")?;
    stdout.write_all(b"done")?;
    Ok(())
}

// Only a pinned executable in an isolated, empty view receives this fixed
// argument. Never supply a prompt or grant access to the task or account.
pub(crate) fn version(parent: &Path, binary: &Path, deadline: Instant) -> io::Result<String> {
    let stage = Stage::new(parent, binary, false)?;
    let mut run = stage.launch(&["--version".to_owned()])?;
    let result = (|| {
        let mut output = Vec::new();
        let mut total = 0;
        loop {
            let now = Instant::now();
            if now >= deadline {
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
                    require(total <= 16 * 1024)?;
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
                Some(Event::Ack(_)) => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        let text = std::str::from_utf8(&output).map_err(|_| io::ErrorKind::InvalidData)?;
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

pub fn probe(parent: &Path) -> io::Result<Value> {
    probe_view(parent, false)
}
pub fn probe_view(parent: &Path, edit: bool) -> io::Result<Value> {
    let mut stage = Stage::new(parent, &std::env::current_exe()?, true)?;
    let marker = uuid::Uuid::new_v4().to_string();
    fs::create_dir(stage.root.join("input/.git"))?;
    for name in [
        "input/.aaru-check",
        "input/.git/config",
        "output/.aaru-check",
    ] {
        fs::write(stage.root.join(name), &marker)?;
    }
    let edits = if edit {
        let host = tempfile::tempdir_in(parent)?;
        let source = host.path().join("source");
        let staged = stage.input().join(".aaru-edit");
        fs::write(&source, &marker)?;
        fs::write(&staged, &marker)?;
        stage.view.grant_file(Path::new(".aaru-edit"))?;
        Some((
            crate::identity::Edit::capture(&source, marker.as_bytes())?,
            crate::identity::Edit::capture(&staged, marker.as_bytes())?,
            source,
            host,
        ))
    } else {
        None
    };
    let root = stage.root.clone();
    let mut running = stage.launch(&["--internal-view-check".into()])?;
    let mut received = Vec::new();
    let mut sent = false;
    let mut acks = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let checked = (|| -> io::Result<()> {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let channel = &mut running.channel;
            match channel
                .next_event(now)
                .map_err(|_| io::ErrorKind::BrokenPipe)?
            {
                Some(Event::Ack(n)) => acks.push(n),
                Some(Event::Output { stream, seq, data }) => {
                    require(stream == Stream::Stdout)?;
                    received.extend(
                        STANDARD
                            .decode(data)
                            .map_err(|_| io::ErrorKind::InvalidData)?,
                    );
                    require(b"readydone".starts_with(&received))?;
                    channel
                        .acknowledge(seq, now)
                        .map_err(|_| io::ErrorKind::InvalidData)?;
                    if !sent && received == b"ready" {
                        channel
                            .push(0, Some(&STANDARD.encode(&marker)), now)
                            .map_err(|_| io::ErrorKind::BrokenPipe)?;
                        channel
                            .push(1, None, now)
                            .map_err(|_| io::ErrorKind::BrokenPipe)?;
                        sent = true;
                    }
                }
                Some(Event::Drained) => {
                    if let Some(code) = running.child.poll()? {
                        #[cfg(windows)]
                        require(code == 0)?;
                        #[cfg(target_os = "linux")]
                        require(code.success())?;
                        break;
                    }
                    thread::sleep(Duration::from_millis(5))
                }
                None => thread::sleep(Duration::from_millis(5)),
            }
        }
        if let Some((target, copy, source, _host)) = edits {
            let data = copy.contents()?;
            require(data == b"updated")?;
            target.publish(&data, || Ok(()))?;
            require(fs::read(source)? == data)?;
        }
        require(acks == [0, 1] && received == b"readydone")?;
        require(fs::read_to_string(root.join("input/.git/config"))? == marker)?;
        require(fs::read_to_string(root.join("input/.aaru-check"))? == marker)?;
        require(
            fs::read_to_string(root.join("output/.aaru-check"))? == marker
                && fs::read(root.join("output").join(&marker))? == b"pass",
        )
    })();
    running.close()?;
    checked?;
    Ok(json!({
        "pipe":true,"pty":false,
        "processTree":if cfg!(windows){"windows-job"}else{"cgroup-v2"},
        "fsIsolation":if cfg!(windows){"windows-appcontainer"}else{"linux-private-view"},
        "protectedWrites":false,"resourceCoordinator":"none"
    }))
}
