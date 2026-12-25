//! Linux runner for a Worker-owned staging area. Host workspace paths never come
//! from the agent. Staging must have been populated under a private 0700 root.
use std::fs;
use std::io::{self, Read};
use std::os::unix::{fs::MetadataExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
use uuid::Uuid;

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn trusted(path: &str) -> io::Result<()> {
    for item in Path::new(path).ancestors() {
        let m = fs::symlink_metadata(item)?;
        require(m.uid() == 0 && m.mode() & 0o022 == 0 && !m.is_symlink())?;
    }
    Ok(())
}

fn private(path: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    require(
        m.is_dir()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0
            && path.canonicalize()? == path,
    )
}

fn system(binary: &str) -> Command {
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("PATH", "/usr/bin")
        .env(
            "XDG_RUNTIME_DIR",
            format!("/run/user/{}", rustix::process::geteuid().as_raw()),
        )
        .current_dir("/")
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

pub struct View {
    root: PathBuf,
    writable: bool,
    edits: Vec<(PathBuf, bool)>,
}

pub struct Process {
    child: Child,
    unit: String,
    finished: bool,
    terminal: Option<fs::File>,
}

impl View {
    /// All staging subdirectories are created by the Worker and unique per execution.
    pub fn new(root: &Path, writable: bool) -> io::Result<Self> {
        require(Path::new("/sys/fs/cgroup/cgroup.controllers").is_file())?;
        for item in [
            "/usr/bin/bwrap",
            "/usr/bin/systemd-run",
            "/usr/bin/systemctl",
            "/usr/lib",
            "/usr/lib64",
        ] {
            trusted(item)?
        }
        private(root)?;
        for part in ["input", "output", "runtime"] {
            private(&root.join(part))?;
        }
        Ok(Self {
            root: root.to_owned(),
            writable,
            edits: Vec::new(),
        })
    }

    pub fn grant_tree(&mut self, relative: &Path) -> io::Result<()> {
        let path = self.root.join("input").join(relative);
        let meta = fs::symlink_metadata(&path)?;
        require(
            path.canonicalize()? == path
                && meta.is_dir()
                && meta.uid() == rustix::process::geteuid().as_raw(),
        )?;
        self.edits.push((relative.to_owned(), true));
        Ok(())
    }
    pub fn grant_file(&mut self, relative: &Path) -> io::Result<()> {
        require(relative.components().all(|c| {
            matches!(c, std::path::Component::Normal(_))
                && !c.as_os_str().eq_ignore_ascii_case(".git")
        }))?;
        let path = self.root.join("input").join(relative);
        let metadata = fs::symlink_metadata(&path)?;
        require(
            path.canonicalize()? == path
                && metadata.is_file()
                && metadata.nlink() == 1
                && metadata.uid() == rustix::process::geteuid().as_raw(),
        )?;
        self.edits.push((relative.to_path_buf(), false));
        Ok(())
    }

    /// The caller supplies a pinned binary staged as runtime/runner and its fixed template.
    /// Never pass the path to the actual checkout as the writable mount.
    pub fn launch(&self, args: &[String]) -> io::Result<Process> {
        self.start(args, None)
    }
    pub fn launch_pty(&self, args: &[String], cols: u16, rows: u16) -> io::Result<Process> {
        self.start(args, Some((cols, rows)))
    }
    fn start(&self, args: &[String], dimensions: Option<(u16, u16)>) -> io::Result<Process> {
        let unit = format!("aaru-run-{}.scope", Uuid::new_v4());
        let program = self.root.join("runtime/runner");
        let m = fs::symlink_metadata(&program)?;
        require(
            m.is_file()
                && m.nlink() == 1
                && m.mode() & 0o6022 == 0
                && m.uid() == rustix::process::geteuid().as_raw(),
        )?;
        for part in ["input", "output", "runtime"] {
            private(&self.root.join(part))?;
        }
        let mut cmd = system("/usr/bin/systemd-run");
        cmd.args([
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            "--property=RuntimeMaxSec=3600",
            "--property=TimeoutStopSec=3s",
        ])
        .arg(format!("--unit={unit}"))
        .args([
            "/usr/bin/bwrap",
            "--unshare-user",
            "--unshare-all",
            "--disable-userns",
        ]);
        if dimensions.is_none() {
            cmd.arg("--new-session");
        }
        cmd.args([
            "--die-with-parent",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/usr/bin",
            "/usr/bin",
            "--ro-bind",
            "/usr/lib",
            "/usr/lib",
            "--ro-bind",
            "/usr/lib64",
            "/usr/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/tmp/home",
            "--ro-bind",
        ])
        .arg(self.root.join("runtime"))
        .arg("/runtime")
        .arg("--ro-bind")
        .arg(self.root.join("input"))
        .arg("/workspace");
        let home = self.root.join("temp");
        if home.try_exists()? {
            private(&home)?;
            cmd.arg("--bind").arg(home).arg("/tmp/home");
        }
        for (relative, tree) in &self.edits {
            let file = self.root.join("input").join(relative);
            let meta = fs::symlink_metadata(&file)?;
            require(
                file.canonicalize()? == file
                    && if *tree {
                        meta.is_dir()
                    } else {
                        meta.is_file() && meta.nlink() == 1
                    },
            )?;
            cmd.arg("--bind")
                .arg(file)
                .arg(Path::new("/workspace").join(relative));
        }
        cmd.arg(if self.writable { "--bind" } else { "--ro-bind" })
            .arg(self.root.join("output"))
            .arg("/output")
            .args([
                "--remount-ro",
                "/",
                "--clearenv",
                "--setenv",
                "PATH",
                "/usr/bin",
                "--setenv",
                "HOME",
                "/tmp/home",
                "--setenv",
                "TMPDIR",
                "/tmp",
            ]);
        if dimensions.is_none() && args == ["--sdk"] {
            cmd.args(["--setenv", "QODER_AGENT_SDK_DAEMON", "1"]);
        }
        cmd.args(["--chdir", "/workspace", "--", "/runtime/runner"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let terminal = if let Some((cols, rows)) = dimensions {
            let (master, slave) = open_terminal(cols, rows)?;
            cmd.stdin(slave.try_clone()?)
                .stdout(slave.try_clone()?)
                .stderr(slave);
            Some(master)
        } else {
            None
        };
        let parent = rustix::process::getpid();
        // SAFETY: this code uses only async-signal-safe kernel calls after fork.
        unsafe {
            cmd.pre_exec(move || {
                use rustix::process::*;
                if dimensions.is_some()
                    && (libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0)
                {
                    return Err(io::Error::last_os_error());
                }
                set_parent_process_death_signal(Some(Signal::KILL))?;
                if getppid() != Some(parent) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            });
        }
        Ok(Process {
            unit,
            child: cmd.spawn()?,
            finished: false,
            terminal,
        })
    }
}

impl Process {
    pub fn pipes(
        &mut self,
    ) -> io::Result<(
        std::process::ChildStdin,
        std::process::ChildStdout,
        std::process::ChildStderr,
    )> {
        Ok((
            self.child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?,
            self.child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?,
            self.child.stderr.take().ok_or(io::ErrorKind::BrokenPipe)?,
        ))
    }

    fn control(&self, args: &[&str]) -> io::Result<(ExitStatus, String)> {
        let mut command = system("/usr/bin/systemctl");
        let mut helper = command
            .arg("--user")
            .args(args)
            .arg(&self.unit)
            .stdout(Stdio::piped())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            if let Some(status) = helper.try_wait()? {
                let mut text = String::new();
                helper
                    .stdout
                    .take()
                    .unwrap()
                    .take(1024)
                    .read_to_string(&mut text)?;
                return Ok((status, text));
            }
            if Instant::now() >= deadline {
                let _ = helper.kill();
                let _ = helper.wait();
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }
    /// SO_PEERCRED gives the connecting process in the Worker's PID namespace.
    pub fn check_tool_client(&self, pid: i32) -> io::Result<()> {
        require(pid > 0 && !self.finished)?;
        let groups = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
        let group = groups
            .lines()
            .find_map(|s| s.strip_prefix("0::"))
            .ok_or(io::ErrorKind::InvalidData)?;
        require(Path::new(group).file_name() == Some(self.unit.as_ref()))
    }
    fn drained(&self) -> io::Result<bool> {
        let (_, text) = self.control(&["show", "--property=LoadState,ActiveState,ControlGroup"])?;
        let gone = text.lines().any(|line| line == "LoadState=not-found");
        let inactive = text
            .lines()
            .any(|line| matches!(line, "ActiveState=inactive" | "ActiveState=failed"));
        let Some(group) = text
            .lines()
            .find_map(|line| line.strip_prefix("ControlGroup="))
        else {
            return Ok(gone && inactive);
        };
        if group.is_empty() {
            return Ok(inactive);
        }
        require(
            group.starts_with('/')
                && !group.contains("..")
                && Path::new(group).file_name() == Some(self.unit.as_ref()),
        )?;
        let path = Path::new("/sys/fs/cgroup")
            .join(&group[1..])
            .join("cgroup.events");
        match fs::read_to_string(path) {
            Ok(events) => Ok(events.lines().any(|line| line == "populated 0")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(inactive),
            Err(e) => Err(e),
        }
    }
    pub fn terminate(&mut self) -> io::Result<ExitStatus> {
        if !self.finished {
            if self.child.try_wait()?.is_none() {
                let _ = self.child.kill();
            }
            let status = self.child.wait()?;
            if !self.drained()? {
                self.control(&["stop"])?;
                require(self.drained()?)?;
            }
            self.finished = true;
            return Ok(status);
        }
        self.child.wait()
    }
    pub fn poll(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.child.try_wait()?.is_none() {
            return Ok(None);
        }
        self.terminate().map(Some)
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.terminate();
        }
    }
}
fn size(cols: u16, rows: u16) -> io::Result<libc::winsize> {
    require((1..=500).contains(&cols) && (1..=500).contains(&rows))?;
    Ok(libc::winsize {
        ws_col: cols,
        ws_row: rows,
        ws_xpixel: 0,
        ws_ypixel: 0,
    })
}

fn open_terminal(cols: u16, rows: u16) -> io::Result<(fs::File, fs::File)> {
    use std::os::fd::FromRawFd;
    let size = size(cols, rows)?;
    let flags = libc::O_CLOEXEC | libc::O_RDWR | libc::O_NOCTTY;
    // SAFETY: each successful call transfers one new fd, opened close-on-exec.
    // TIOCGPTPEER obtains the paired slave directly, without reopening a name.
    unsafe {
        let fd = libc::posix_openpt(flags);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = fs::File::from_raw_fd(fd);
        if libc::grantpt(fd) < 0
            || libc::unlockpt(fd) < 0
            || libc::ioctl(fd, libc::TIOCSWINSZ, &size) < 0
        {
            return Err(io::Error::last_os_error());
        }
        let slave = libc::ioctl(fd, libc::TIOCGPTPEER, flags);
        if slave < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((master, fs::File::from_raw_fd(slave)))
    }
}
pub struct Output(fs::File);
impl Read for Output {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf) {
            Err(e) if e.raw_os_error() == Some(libc::EIO) => Ok(0),
            result => result,
        }
    }
}
impl Process {
    pub fn terminal(&self) -> io::Result<(fs::File, Output, io::Empty)> {
        let master = self.terminal.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        Ok((
            master.try_clone()?,
            Output(master.try_clone()?),
            io::empty(),
        ))
    }
    pub fn resize(
        &self,
        cols: u16,
        rows: u16,
    ) -> io::Result<impl FnOnce() -> io::Result<()> + Send + use<>> {
        use std::os::fd::AsRawFd;
        let master = self
            .terminal
            .as_ref()
            .ok_or(io::ErrorKind::InvalidInput)?
            .try_clone()?;
        let size = size(cols, rows)?;
        Ok(move || {
            // SAFETY: the owned master stays open until this operation finishes.
            if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
    }
}
