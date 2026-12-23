use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    net::TcpListener,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};
use tokio_tungstenite::tungstenite::{Message, accept};

const LIMIT: Duration = Duration::from_secs(5);

struct Worker(Child);
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(windows)]
fn isolate(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::{
        Console::{AllocConsole, GetConsoleCP},
        Threading::CREATE_NEW_PROCESS_GROUP,
    };
    // The test runner can be launched without a console. Only signal the new
    // worker's group; never broadcast an interrupt to the test runner's group.
    unsafe {
        if GetConsoleCP() == 0 {
            assert_ne!(AllocConsole(), 0);
        }
    }
    command.creation_flags(CREATE_NEW_PROCESS_GROUP);
}

#[cfg(windows)]
fn interrupt(pid: u32, _: bool) {
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent};
    assert_ne!(pid, 0);
    unsafe {
        assert_ne!(GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid), 0);
    }
}

#[cfg(unix)]
fn interrupt(pid: u32, terminate: bool) {
    use rustix::process::{Pid, Signal, kill_process};
    kill_process(
        Pid::from_raw(pid as i32).unwrap(),
        if terminate { Signal::TERM } else { Signal::INT },
    )
    .unwrap();
}

#[test]
fn shutdown_during_pair_upgrade_online_and_backoff() {
    for stage in ["pair", "upgrade", "online", "backoff"] {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().canonicalize().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let directory = state.join("workers");
        fs::create_dir(&directory).unwrap();
        let path = directory.join(format!("{:x}.json", Sha256::digest(origin.as_bytes())));
        let original = format!(r#"{{"nodeId":"test","credential":"{}"}}"#, "a".repeat(43));
        fs::write(&path, &original).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_aaru-worker"));
        command
            .args(["--server", &origin])
            .env("AARU_HOME", &state)
            .stderr(Stdio::piped());
        if stage == "pair" {
            command.arg("--token").arg("b".repeat(43));
        }
        #[cfg(windows)]
        isolate(&mut command);
        let mut worker = Worker(command.spawn().unwrap());
        let (log_tx, log_rx) = mpsc::channel();
        let stderr = worker.0.stderr.take().unwrap();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                if log_tx.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || tx.send(listener.accept().unwrap().0));
        let mut socket = rx.recv_timeout(LIMIT).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        if stage == "online" {
            let mut ws = accept(socket).unwrap();
            ws.send(Message::Text(r#"{"type":"ping"}"#.into())).unwrap();
            assert_eq!(ws.read().unwrap().to_text().unwrap(), r#"{"type":"pong"}"#);
            interrupt(worker.0.id(), true);
            assert!(
                matches!(ws.read().unwrap(), Message::Close(Some(f)) if u16::from(f.code) == 1000)
            );
            // The server completes the close handshake by flushing its reply.
            assert!(matches!(
                ws.flush(),
                Err(tokio_tungstenite::tungstenite::Error::ConnectionClosed)
            ));
        } else {
            let mut first = [0; 1];
            socket.read_exact(&mut first).unwrap();
            if stage == "backoff" {
                drop(socket);
                assert_eq!(
                    log_rx.recv_timeout(LIMIT).unwrap(),
                    "worker temporarily offline"
                );
                assert_eq!(log_rx.recv_timeout(LIMIT).unwrap(), "retry in 1s");
            }
            interrupt(worker.0.id(), stage == "pair");
        }
        let deadline = std::time::Instant::now() + LIMIT;
        let status = loop {
            if let Some(status) = worker.0.try_wait().unwrap() {
                break status;
            }
            assert!(std::time::Instant::now() < deadline, "{stage}");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "{stage}");
        assert_eq!(fs::read_dir(directory).unwrap().count(), 1);
        assert!(fs::read_to_string(path).unwrap() == original);
    }
}
