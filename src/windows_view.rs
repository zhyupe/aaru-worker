//! Per-turn AppContainer without additional capabilities. The only writable objects are fresh private
//! output, temporary directories and individually selected staged files. Never apply these descriptors to a checkout.
use std::{
    ffi::{OsStr, OsString},
    fs, io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use uuid::Uuid;
use windows_sys::Win32::{
    Foundation::{
        HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{Authorization::*, Isolation::*, *},
    System::{Console::*, JobObjects::*, Threading::*},
};

fn check(value: i32) -> io::Result<()> {
    if value == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn wide(text: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut chars: Vec<_> = text.as_ref().encode_wide().collect();
    if chars.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    chars.push(0);
    Ok(chars)
}

struct Sid(PSID, Vec<u16>);
impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: this random profile is owned by this view alone.
        unsafe {
            FreeSid(self.0);
            DeleteAppContainerProfile(self.1.as_ptr());
        }
    }
}

unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut buf = null_mut();
    // SAFETY: callers hold a valid SID. The returned SID string is NUL terminated.
    unsafe {
        check(ConvertSidToStringSidW(sid, &mut buf))?;
        let mut n = 0;
        while *buf.add(n) != 0 {
            n += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(buf, n));
        LocalFree(buf.cast());
        Ok(text)
    }
}

fn user() -> io::Result<String> {
    // SAFETY: query only the current process. Storage is pointer-aligned.
    unsafe {
        let mut raw = null_mut();
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw))?;
        let token = OwnedHandle::from_raw_handle(raw);
        let mut data = [0usize; 128];
        let mut len = 0;
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            data.as_mut_ptr().cast(),
            size_of_val(&data) as u32,
            &mut len,
        ))?;
        sid_text((*data.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

/// Restrict a newly created Worker state directory before writing any records.
pub fn protect_state_directory(path: &Path) -> io::Result<()> {
    let owner = user()?;
    let sddl = wide(format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{owner})"))?;
    set_security(path, &sddl, false)
}

fn protect(path: &Path, owner: &str, container: &str, write: bool) -> io::Result<()> {
    protect_entry(path, owner, container, write, false)
}
fn protect_entry(
    path: &Path,
    owner: &str,
    container: &str,
    write: bool,
    tree: bool,
) -> io::Result<()> {
    let file = path.is_file() && !tree;
    let access = if write && file {
        "FRFW"
    } else if write {
        "0x1301bf"
    } else {
        "FRFX"
    };
    let label = if write { "S:(ML;OICI;NW;;;LW)" } else { "" };
    let sddl = wide(format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{owner})(A;OICI;{access};;;{container}){label}"
    ))?;
    set_security(path, &sddl, write)
}

fn set_security(path: &Path, sddl: &[u16], write: bool) -> io::Result<()> {
    let path = wide(path)?;
    // SAFETY: caller owns the newly created directory and no child exists yet.
    unsafe {
        let mut sd = null_mut();
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ))?;
        let flags = DACL_SECURITY_INFORMATION
            | PROTECTED_DACL_SECURITY_INFORMATION
            | if write { LABEL_SECURITY_INFORMATION } else { 0 };
        let result = check(SetFileSecurityW(path.as_ptr(), flags, sd));
        LocalFree(sd);
        result
    }
}

pub struct View {
    root: PathBuf,
    sid: Sid,
}
impl View {
    /// parent must be a private Worker staging directory outside all task roots.
    pub fn create(parent: &Path, writable: bool) -> io::Result<Self> {
        let key = Uuid::new_v4().simple().to_string();
        let profile = format!("Aaru.Worker.{key}");
        let name = wide(&profile)?;
        let mut raw = null_mut();
        // SAFETY: unique temporary profile with no capabilities.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                null(),
                0,
                &mut raw,
            )
        };
        if hr < 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
        let sid = Sid(raw, name);
        // SAFETY: held by the Sid owner until process creation.
        let identity = unsafe { sid_text(sid.0) }?;
        let owner = user()?;
        let root = parent.canonicalize()?.join(key);
        fs::create_dir(&root)?;
        protect(&root, &owner, &identity, false)?;
        for dir in ["runtime", "input", "output", "temp"] {
            let path = root.join(dir);
            fs::create_dir(&path)?;
            protect(
                &path,
                &owner,
                &identity,
                dir == "temp" || dir == "output" && writable,
            )?;
        }
        // AppContainer redirects GetTempPath into the per-package tree under
        // LOCALAPPDATA. Provision it inside this turn's scratch area only.
        fs::create_dir_all(root.join("temp/Packages").join(profile).join("AC/Temp"))?;
        Ok(Self { root, sid })
    }
    /// Called only before launch on a file copied to the private input tree.
    pub fn grant_tree(&mut self, relative: &Path) -> io::Result<()> {
        let root = self.root.join("input").join(relative);
        let owner = user()?;
        // SAFETY: the view owns the SID until it is dropped.
        let container = unsafe { sid_text(self.sid.0)? };
        let mut dirs = vec![root];
        while let Some(dir) = dirs.pop() {
            if dir.canonicalize()? != dir || !dir.symlink_metadata()?.is_dir() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            protect(&dir, &owner, &container, true)?;
            for item in fs::read_dir(&dir)? {
                let entry = item?;
                if entry.file_type()?.is_dir() {
                    dirs.push(entry.path());
                } else {
                    self.grant_entry(
                        entry
                            .path()
                            .strip_prefix(self.root.join("input"))
                            .map_err(|_| io::ErrorKind::PermissionDenied)?,
                        true,
                    )?;
                }
            }
        }
        Ok(())
    }
    pub fn grant_file(&mut self, relative: &Path) -> io::Result<()> {
        self.grant_entry(relative, false)
    }
    fn grant_entry(&self, relative: &Path, tree: bool) -> io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        if relative.components().any(|c| {
            !matches!(c, std::path::Component::Normal(_))
                || c.as_os_str().eq_ignore_ascii_case(".git")
        }) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let path = self.root.join("input").join(relative);
        if path.canonicalize()? != path || !path.symlink_metadata()?.is_file() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let file = fs::File::open(&path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: an open file handle and the container SID remain live throughout.
        let container = unsafe {
            check(GetFileInformationByHandle(file.as_raw_handle(), &mut info))?;
            sid_text(self.sid.0)?
        };
        if info.nNumberOfLinks != 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        protect_entry(&path, &user()?, &container, true, tree)
    }
    pub fn tool_listener(
        &self,
        id: Uuid,
    ) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        use tokio::net::windows::named_pipe::ServerOptions;
        // Only the fresh AppContainer and its owner can open this local pipe.
        // The connected process is separately checked against the owning job.
        let owner = user()?;
        // SAFETY: this profile's SID lives at least as long as the view.
        let container = unsafe { sid_text(self.sid.0) }?;
        let sddl = wide(format!(
            "D:P(A;;GA;;;{owner})(A;;GRGW;;;{container})S:(ML;;NW;;;LW)"
        ))?;
        // SAFETY: the descriptor is retained for CreateNamedPipeW and freed once.
        unsafe {
            let mut desc = null_mut();
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut desc,
                null_mut(),
            ))?;
            let mut attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: desc,
                bInheritHandle: 0,
            };
            let pipe = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .max_instances(1)
                .create_with_security_attributes_raw(tool_name(id), (&raw mut attrs).cast());
            LocalFree(desc);
            pipe
        }
    }
    pub fn directory(&self) -> &Path {
        &self.root
    }
}

struct Attributes(Vec<usize>);
impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: storage was initialized by InitializeProcThreadAttributeList.
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) }
    }
}
fn attributes(count: u32) -> io::Result<Attributes> {
    // SAFETY: use the exact byte count returned by the sizing call and pointer alignment.
    unsafe {
        let mut bytes = 0;
        InitializeProcThreadAttributeList(null_mut(), count, 0, &mut bytes);
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        check(InitializeProcThreadAttributeList(
            storage.as_mut_ptr().cast(),
            count,
            0,
            &mut bytes,
        ))?;
        Ok(Attributes(storage))
    }
}
fn quote(arg: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in arg.chars() {
        if c == '\\' {
            slashes += 1;
            continue;
        }
        out.extend(std::iter::repeat_n(
            '\\',
            if c == '"' { 2 * slashes + 1 } else { slashes },
        ));
        out.push(c);
        slashes = 0;
    }
    out.extend(std::iter::repeat_n('\\', 2 * slashes));
    out.push('"');
    out
}

struct Console(HPCON);
fn size(cols: u16, rows: u16) -> io::Result<COORD> {
    if !(1..=500).contains(&cols) || !(1..=500).contains(&rows) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(COORD {
        X: cols as i16,
        Y: rows as i16,
    })
}
fn succeeded(hr: i32) -> io::Result<()> {
    if hr < 0 {
        Err(io::Error::from_raw_os_error(hr & 65535))
    } else {
        Ok(())
    }
}
impl Drop for Console {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreatePseudoConsole and has one owner.
        unsafe { ClosePseudoConsole(self.0) }
    }
}
pub struct Process {
    job: OwnedHandle,
    console: Option<std::sync::Arc<Console>>,
    _profile: Sid,
    process: OwnedHandle,
    pipes: Option<(io::PipeWriter, io::PipeReader, io::PipeReader)>,
}
impl View {
    pub fn launch(self, args: &[String]) -> io::Result<Process> {
        self.start(args, None)
    }
    pub fn launch_pty(self, args: &[String], cols: u16, rows: u16) -> io::Result<Process> {
        self.start(args, Some(size(cols, rows)?))
    }
    fn start(self, args: &[String], dimensions: Option<COORD>) -> io::Result<Process> {
        let program = if dimensions.is_some() {
            let helper = self.root.join("runtime/terminal-host.exe");
            fs::copy(std::env::current_exe()?, &helper)?;
            helper
        } else {
            self.root.join("runtime/runner.exe")
        };
        if program.canonicalize()? != program {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let native = |path: &Path| -> io::Result<Vec<u16>> {
            let text = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
            wide(text.strip_prefix(r"\\?\").unwrap_or(text))
        };
        let binary = native(&program)?;
        let cwd = native(&self.root.join("input"))?;
        let mut line = wide(
            std::iter::once("runner.exe".to_owned())
                .chain(dimensions.map(|_| "--internal-pty-host".to_owned()))
                .chain(args.iter().map(|a| quote(a)))
                .collect::<Vec<_>>()
                .join(" "),
        )?;
        let temp = self.root.join("temp");
        let mut environment = Vec::new();
        for var in [
            "APPDATA",
            "CODEX_HOME",
            "HOME",
            "LOCALAPPDATA",
            "SystemRoot",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "windir",
        ] {
            if var == "SystemRoot" && dimensions.is_none() && args == ["--sdk"] {
                environment.extend(wide("QODER_AGENT_SDK_DAEMON=1")?);
            }
            let mut pair = OsString::from(var);
            pair.push("=");
            if matches!(var, "SystemRoot" | "windir") {
                pair.push(std::env::var_os(var).ok_or(io::ErrorKind::NotFound)?)
            } else {
                pair.push(&temp)
            }
            environment.extend(wide(pair)?);
        }
        environment.push(0);
        let (stdin, input) = io::pipe()?;
        let (output, stdout) = io::pipe()?;
        let (errors, stderr) = io::pipe()?;
        let streams = [
            stdin.as_raw_handle(),
            stdout.as_raw_handle(),
            stderr.as_raw_handle(),
        ];
        // SAFETY: all attributes and the three pipe handles live through CreateProcessW.
        // The process is put in the non-breakaway job atomically before any user code.
        unsafe {
            let handle = CreateJobObjectW(null(), null());
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = OwnedHandle::from_raw_handle(handle);
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            check(SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                size_of_val(&info) as u32,
            ))?;
            let capabilities = SECURITY_CAPABILITIES {
                AppContainerSid: self.sid.0,
                ..Default::default()
            };
            let mut attrs = attributes(3)?;
            let list = attrs.0.as_mut_ptr().cast();
            let console = if let Some(dimensions) = dimensions {
                let mut h = 0;
                succeeded(CreatePseudoConsole(
                    dimensions, streams[0], streams[1], 0, &mut h,
                ))?;
                Some(std::sync::Arc::new(Console(h)))
            } else {
                None
            };
            let io_attr = if let Some(c) = &console {
                (
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                    c.0 as *const std::ffi::c_void,
                    size_of::<HPCON>(),
                )
            } else {
                for h in streams {
                    check(SetHandleInformation(
                        h,
                        HANDLE_FLAG_INHERIT,
                        HANDLE_FLAG_INHERIT,
                    ))?;
                }
                (
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    streams.as_ptr().cast(),
                    size_of_val(&streams),
                )
            };
            for (attr, ptr, size) in [
                (
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    std::ptr::from_ref(&capabilities).cast(),
                    size_of_val(&capabilities),
                ),
                io_attr,
                (
                    PROC_THREAD_ATTRIBUTE_JOB_LIST,
                    std::ptr::from_ref(&handle).cast(),
                    size_of::<HANDLE>(),
                ),
            ] {
                check(UpdateProcThreadAttribute(
                    list,
                    0,
                    attr as usize,
                    ptr,
                    size,
                    null_mut(),
                    null(),
                ))?;
            }
            let mut startup = STARTUPINFOEXW::default();
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            if console.is_none() {
                startup.StartupInfo.hStdInput = streams[0];
                startup.StartupInfo.hStdOutput = streams[1];
                startup.StartupInfo.hStdError = streams[2];
            }
            startup.lpAttributeList = list;
            let mut pi = PROCESS_INFORMATION::default();
            check(CreateProcessW(
                binary.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                i32::from(console.is_none()),
                EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT
                    | if console.is_some() {
                        0
                    } else {
                        CREATE_NO_WINDOW
                    },
                environment.as_ptr().cast(),
                cwd.as_ptr(),
                &startup.StartupInfo,
                &mut pi,
            ))
            .map_err(|e| io::Error::new(e.kind(), format!("container launch: {e}")))?;
            drop(OwnedHandle::from_raw_handle(pi.hThread));
            Ok(Process {
                console,
                job,
                _profile: self.sid,
                process: OwnedHandle::from_raw_handle(pi.hProcess),
                pipes: Some((input, output, errors)),
            })
        }
    }
}
pub fn tool_name(id: Uuid) -> String {
    format!(r"\\.\pipe\aaru-{}", id.simple())
}
impl Process {
    pub fn check_tool_client(
        &self,
        pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
    ) -> io::Result<()> {
        // SAFETY: pipe and job stay alive throughout. OpenProcess returns an
        // owned handle on success, even if the client exits during the check.
        unsafe {
            let mut pid = 0;
            check(
                windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId(
                    pipe.as_raw_handle(),
                    &mut pid,
                ),
            )?;
            let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let client = OwnedHandle::from_raw_handle(raw);
            let mut member = 0;
            check(IsProcessInJob(
                client.as_raw_handle(),
                self.job.as_raw_handle(),
                &mut member,
            ))?;
            if member == 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        Ok(())
    }
    pub fn resize(
        &self,
        cols: u16,
        rows: u16,
    ) -> io::Result<impl FnOnce() -> io::Result<()> + Send + use<>> {
        let console =
            std::sync::Arc::downgrade(self.console.as_ref().ok_or(io::ErrorKind::InvalidInput)?);
        let target = size(cols, rows)?;
        Ok(move || {
            let console = console.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
            // SAFETY: this reference prevents close during the synchronous resize.
            succeeded(unsafe { ResizePseudoConsole(console.0, target) })
        })
    }
    pub fn pipes(&mut self) -> io::Result<(io::PipeWriter, io::PipeReader, io::PipeReader)> {
        self.pipes.take().ok_or(io::ErrorKind::BrokenPipe.into())
    }
    pub fn poll(&mut self) -> io::Result<Option<u32>> {
        // SAFETY: owned process handle remains valid during the wait.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => self.terminate().map(Some),
            _ => Err(io::Error::last_os_error()),
        }
    }
    pub fn terminate(&mut self) -> io::Result<u32> {
        let deadline = Instant::now() + Duration::from_secs(5);
        // SAFETY: the owned kernel job is unique to this view and not inherited.
        unsafe {
            let job = self.job.as_raw_handle();
            check(TerminateJobObject(job, 1))?;
            loop {
                let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
                check(QueryInformationJobObject(
                    job,
                    JobObjectBasicAccountingInformation,
                    std::ptr::from_mut(&mut info).cast(),
                    size_of_val(&info) as u32,
                    null_mut(),
                ))?;
                if info.ActiveProcesses == 0 {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            // Job accounting can reach zero before the process object is signalled.
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u32;
            match WaitForSingleObject(self.process.as_raw_handle(), remaining) {
                WAIT_OBJECT_0 => (),
                WAIT_TIMEOUT => return Err(io::ErrorKind::TimedOut.into()),
                _ => return Err(io::Error::last_os_error()),
            }
            let mut code = 0;
            check(GetExitCodeProcess(self.process.as_raw_handle(), &mut code))?;
            drop(self.console.take());
            Ok(code)
        }
    }
}
