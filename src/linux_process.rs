use std::fs;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

pub struct Launch {
    pub program: PathBuf,
    pub cwd: PathBuf,
    pub runtime: PathBuf,
}
pub struct Process {
    child: Child,
    relay: PathBuf,

    finished: bool,
    terminal: Option<fs::File>,
}

impl Launch {
    pub fn launch(&self, args: &[String]) -> io::Result<Process> {
        self.start(args, None)
    }
    pub fn launch_pty(&self, args: &[String], cols: u16, rows: u16) -> io::Result<Process> {
        self.start(args, Some((cols, rows)))
    }
    fn start(&self, args: &[String], dimensions: Option<(u16, u16)>) -> io::Result<Process> {
        let mut cmd = Command::new(&self.program);
        cmd.current_dir(&self.cwd);
        crate::strip_management_env(&mut cmd);
        cmd.envs(crate::agent_env(&self.runtime, args)?);
        if dimensions.is_none() {
            cmd.process_group(0);
        }
        cmd.args(args)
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
            child: cmd.spawn()?,
            relay: self.runtime.join("aaru-session"),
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

    pub fn check_tool_client(&self, pid: i32) -> io::Result<()> {
        require(
            pid > 0 && !self.finished && unsafe { libc::getpgid(pid) } == self.child.id() as i32,
        )
    }
    // OMP creates a new process group even for its in-process MCP host.
    // Accept that exception only for this turn's relay, descended from
    // the still-unreaped runner. Never accept a shared daemon or sibling.
    pub fn check_omp_client(&self, pid: i32) -> io::Result<()> {
        require(pid > 0 && !self.finished)?;
        let proc = PathBuf::from(format!("/proc/{pid}"));
        require(fs::read_link(proc.join("exe"))? == self.relay)?;
        let mut current = pid as u32;
        for _ in 0..32 {
            let stat = fs::read_to_string(format!("/proc/{current}/stat"))?;
            let parent = stat
                .rsplit_once(')')
                .and_then(|(_, s)| s.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(io::ErrorKind::InvalidData)?;
            if parent == self.child.id() {
                return Ok(());
            }
            if parent <= 1 {
                break;
            }
            current = parent;
        }
        Err(io::ErrorKind::PermissionDenied.into())
    }
    pub fn terminate(&mut self) -> io::Result<ExitStatus> {
        if !self.finished {
            let rc = unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
            if rc < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
                return Err(io::Error::last_os_error());
            }
            self.finished = true;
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

#[test]
fn omp_rejects_a_sibling_even_with_the_expected_image() {
    let runner = Command::new("/bin/sleep")
        .arg("15")
        .process_group(0)
        .spawn()
        .unwrap();
    let sibling = std::process::id();
    let process = Process {
        child: runner,
        relay: std::env::current_exe().unwrap(),
        finished: false,
        terminal: None,
    };
    assert!(process.check_omp_client(sibling as i32).is_err());
}
