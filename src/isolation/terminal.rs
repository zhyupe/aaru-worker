use super::*;
use std::io::IsTerminal;

impl Stage {
    pub fn launch_pty(self, args: &[String], cols: u16, rows: u16) -> io::Result<Running> {
        let child = self.view.launch_pty(args, cols, rows)?;
        #[cfg(windows)]
        let mut child = child;
        #[cfg(windows)]
        let (input, output, err) = child.pipes()?;
        #[cfg(target_os = "linux")]
        let (input, output, err) = child.terminal()?;
        let channel = Duplex::connect(input, output, err)?;
        Ok(Running {
            child,
            channel,
            private: self.private,
        })
    }
}

#[cfg(windows)]
fn dimensions() -> io::Result<(u16, u16)> {
    use windows_sys::Win32::System::Console::*;
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: this is the attached child console and the buffer remains live.
    require(
        unsafe { GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) } != 0,
    )?;
    Ok((info.dwSize.X as u16, info.dwSize.Y as u16))
}
#[cfg(target_os = "linux")]
fn dimensions() -> io::Result<(u16, u16)> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: the kernel fills a live winsize for the child's stdout.
    require(unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut size) } == 0)?;
    Ok((size.ws_col, size.ws_row))
}
pub fn child() -> io::Result<()> {
    require(io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal())?;
    for (size, prompt, reply) in [((81, 24), "一", "one"), ((97, 32), "二", "two")] {
        require(dimensions()? == size)?;
        print!("\x1b[32m{prompt}>\x1b[0m");
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        require(line.trim() == reply)?;
    }
    require(fs::write(".git", "no").is_err())?;
    fs::write("editable", "ok")
}

pub fn probe(parent: &Path) -> io::Result<()> {
    let mut stage = Stage::new(parent, &std::env::current_exe()?, false)?;
    let file = stage.input().join("editable");
    fs::write(&file, "test")?;
    stage.grant_file(Path::new("editable"))?;
    let mut run = stage.launch_pty(&["--internal-pty-check".into()], 81, 24)?;
    require(run.child.resize(0, 1).is_err() && run.child.resize(1, 501).is_err())?;
    let mut output = Vec::new();
    let mut step = 0;
    let mut next_ack = 0;
    let mut drained = false;
    let mut exited = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !exited || !drained {
        let now = Instant::now();
        require(now < deadline)?;
        if !exited && let Some(status) = run.child.poll()? {
            #[cfg(windows)]
            require(status == 17)?;
            #[cfg(target_os = "linux")]
            require(status.code() == Some(17))?;
            exited = true;
        }
        let channel = &mut run.channel;
        let fault = |_| io::Error::from(io::ErrorKind::BrokenPipe);
        match channel.next_event(now).map_err(fault)? {
            Some(Event::Output { seq, data, .. }) => {
                output.extend(
                    STANDARD
                        .decode(data)
                        .map_err(|_| io::ErrorKind::InvalidData)?,
                );
                require(output.len() < 65536)?;
                channel.acknowledge(seq, now).map_err(fault)?;
                let text = String::from_utf8_lossy(&output);
                if step == 0 && text.contains("一>") {
                    channel
                        .resize(0, run.child.resize(97, 32)?, now)
                        .map_err(fault)?;
                    channel
                        .push(1, Some(&STANDARD.encode(b"one\r")), now)
                        .map_err(fault)?;
                    step = 1;
                } else if step == 1 && text.contains("二>") {
                    channel
                        .push(2, Some(&STANDARD.encode(b"two\r")), now)
                        .map_err(fault)?;
                    step = 2;
                }
            }
            Some(Event::Ack(seq)) => {
                require(seq == next_ack)?;
                next_ack += 1;
            }
            Some(Event::Drained) => drained = true,
            _ => thread::sleep(Duration::from_millis(5)),
        }
    }
    run.finish(|| {
        require(next_ack == 3 && step == 2 && output.contains(&27) && fs::read(file)? == b"ok")
    })
}
#[cfg(windows)]
pub fn host(args: &[std::ffi::OsString]) -> io::Result<()> {
    // A redirected service parent can give the first console process invalid
    // standard handles. Reopen only this attached console inside the same job.
    let exe = std::env::current_exe()?.canonicalize()?;
    require(exe.file_name().is_some_and(|n| n == "terminal-host.exe"))?;
    let runner = exe.with_file_name("runner.exe");
    require(runner.canonicalize()? == runner && runner.is_file())?;
    let console = |name: &str| fs::OpenOptions::new().read(true).write(true).open(name);
    let status = std::process::Command::new(runner)
        .args(args)
        .stdin(console("CONIN$")?)
        .stdout(console("CONOUT$")?)
        .stderr(console("CONOUT$")?)
        .status()?;
    std::process::exit(status.code().ok_or(io::ErrorKind::BrokenPipe)?)
}
