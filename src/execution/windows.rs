use super::*;
use std::os::windows::{
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::CommandExt,
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    System::{Diagnostics::ToolHelp::*, JobObjects::*, Threading::*},
};

pub(super) struct Tree(OwnedHandle);

impl Tree {
    pub fn prepare(command: &mut Command, _: &Record) -> io::Result<Self> {
        Self::suspended(command)
    }

    pub(super) fn suspended(command: &mut Command) -> io::Result<Self> {
        command.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
        // SAFETY: unnamed non-inheritable job, owned until the last child exits.
        unsafe {
            let raw = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = OwnedHandle::from_raw_handle(raw);
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                size_of_val(&info) as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(job))
        }
    }

    pub fn start(&self, child: &Child, lease: &mut Lease, record: &Record) -> io::Result<()> {
        self.start_with(child, || lease.publish(record))
    }

    pub(super) fn start_with(
        &self,
        child: &Child,
        before_resume: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        // SAFETY: the process is still suspended. Check the opened thread's
        // owner before resuming it, even if the snapshot has become stale.
        unsafe {
            if AssignProcessToJobObject(self.0.as_raw_handle(), child.as_raw_handle()) == 0 {
                return Err(io::Error::last_os_error());
            }
            before_resume()?;
            let raw = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if raw == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let snapshot = OwnedHandle::from_raw_handle(raw);
            let mut entry = THREADENTRY32 {
                dwSize: size_of::<THREADENTRY32>() as u32,
                ..Default::default()
            };
            let mut ok = Thread32First(snapshot.as_raw_handle(), &mut entry);
            while ok != 0 {
                if entry.th32OwnerProcessID == child.id() {
                    let thread = OpenThread(
                        THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                        0,
                        entry.th32ThreadID,
                    );
                    if thread.is_null() {
                        return Err(io::Error::last_os_error());
                    }
                    let handle = OwnedHandle::from_raw_handle(thread);
                    if GetProcessIdOfThread(handle.as_raw_handle()) == child.id()
                        && ResumeThread(handle.as_raw_handle()) == 1
                    {
                        return Ok(());
                    }
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                ok = Thread32Next(snapshot.as_raw_handle(), &mut entry);
            }
            Err(io::ErrorKind::NotFound.into())
        }
    }

    pub fn finished(&self, child: &mut Child) -> io::Result<bool> {
        Ok(child.try_wait()?.is_some())
    }

    pub fn stop(&self, _: &Child) -> io::Result<()> {
        // Job termination is asynchronous. Keep the handle alive until the kernel
        // confirms that all children (including descendants holding pipes) exited.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        // SAFETY: query only our non-inherited job with its exact accounting layout.
        unsafe {
            let handle = self.0.as_raw_handle();
            if TerminateJobObject(handle, 1) == 0 {
                return Err(io::Error::last_os_error());
            }
            loop {
                let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
                if QueryInformationJobObject(
                    handle,
                    JobObjectBasicAccountingInformation,
                    std::ptr::from_mut(&mut info).cast(),
                    size_of_val(&info) as u32,
                    std::ptr::null_mut(),
                ) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                if info.ActiveProcesses == 0 {
                    return Ok(());
                }
                if std::time::Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

impl Record {
    pub(crate) fn reap(&self) -> io::Result<()> {
        // Last handle close already killed the job, including on Worker crash.
        Ok(())
    }
}
