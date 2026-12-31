use super::*;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use rustix::process::kill_process_group;
#[cfg(not(target_os = "macos"))]
use rustix::process::{Pid, Signal};
use std::os::unix::process::CommandExt;
pub(super) struct Tree;

impl Tree {
    pub fn prepare(command: &mut Command, record: &Record) -> io::Result<Self> {
        command
            .process_group(0)
            .env("AARU_SESSION_OWNER", record.marker());
        #[cfg(target_os = "linux")]
        {
            use rustix::process::{getpid, getppid, set_parent_process_death_signal};
            let owner = getpid();
            // SAFETY: only direct syscalls before exec. Check again after
            // prctl to cover parent death between fork and installation.
            unsafe {
                command.pre_exec(move || {
                    set_parent_process_death_signal(Some(Signal::KILL))?;
                    if getppid() != Some(owner) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    Ok(())
                });
            }
        }
        Ok(Self)
    }
    pub fn start(&self, _: &Child, lease: &mut Lease, record: &Record) -> io::Result<()> {
        lease.publish(record)
    }

    pub fn finished(&self, child: &mut Child) -> io::Result<bool> {
        use rustix::process::{Pid, WaitId, WaitIdOptions as W, waitid};
        let pid = Pid::from_raw(child.id() as i32).ok_or(io::ErrorKind::InvalidInput)?;
        Ok(waitid(WaitId::Pid(pid), W::EXITED | W::NOHANG | W::NOWAIT)?.is_some())
    }

    pub fn stop(&self, child: &Child) -> io::Result<()> {
        // WNOWAIT leaves our leader unreaped and its PGID reserved.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        aaru_worker::unix_process::stop_group(child.id())?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        if let Some(pid) = Pid::from_raw(child.id() as i32) {
            match kill_process_group(pid, Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

impl Record {
    fn marker(&self) -> String {
        format!("{}-{}", self.key, self.nonce)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn reap(&self) -> io::Result<()> {
        use rustix::io::Errno;
        use rustix::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
        use std::fs;
        let tag = format!("AARU_SESSION_OWNER={}", self.marker());
        // The leader might already be gone. Require both the original group
        // and the per-launch environment token for each remaining member.
        for entry in fs::read_dir("/proc")?.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<i32>().ok())
                .filter(|n| *n > 1)
                .and_then(Pid::from_raw)
            else {
                continue;
            };
            let path = entry.path();
            let Ok(stat) = fs::read_to_string(path.join("stat")) else {
                continue;
            };
            let group = stat
                .rsplit_once(')')
                .and_then(|(_, s)| s.split_whitespace().nth(2)?.parse::<u32>().ok());
            if group != Some(self.pid) {
                continue;
            }
            let fd = match pidfd_open(pid, PidfdFlags::empty()) {
                Ok(fd) => fd,
                Err(Errno::SRCH) => continue,
                Err(e) => return Err(e.into()),
            };
            let Ok(env) = fs::read(path.join("environ")) else {
                continue;
            };
            if env.split(|b| *b == 0).any(|v| v == tag.as_bytes()) {
                match pidfd_send_signal(&fd, Signal::KILL) {
                    Ok(()) => {
                        use rustix::event::{PollFd, PollFlags, Timespec, poll};
                        let mut wait = [PollFd::new(&fd, PollFlags::IN)];
                        if poll(
                            &mut wait,
                            Some(&Timespec {
                                tv_sec: 1,
                                tv_nsec: 0,
                            }),
                        )? == 0
                        {
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                    }
                    Err(Errno::SRCH) => (),
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn reap(&self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn recover_only_matching_group_and_nonce() {
    let mut record = Record {
        key: "test".into(),
        nonce: uuid::Uuid::new_v4().to_string(),
        pid: 0,
    };
    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .process_group(0)
        .env("AARU_SESSION_OWNER", record.marker())
        .spawn()
        .unwrap();
    record.pid = child.id();
    let nonce = std::mem::replace(&mut record.nonce, uuid::Uuid::new_v4().to_string());
    record.reap().unwrap();
    assert!(child.try_wait().unwrap().is_none());
    record.nonce = nonce;
    record.reap().unwrap();
    assert!(!child.wait().unwrap().success());
}
