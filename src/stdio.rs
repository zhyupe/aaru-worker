use crate::{IO_LIMIT, Session, TICK, protocol::MAX_FRAME};
use std::{
    fs::File,
    io::{self, Read, Write},
    sync::mpsc::{self, SyncSender},
    thread,
    time::Instant,
};

const INVALID: &str = "invalid local frame";
const CLOSED: &str = "local pipe closed";
const TIMEOUT: &str = "local pipe timeout";

// The bootstrap is specific to the private pipe. It cannot be sent through WebSocket.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    #[serde(rename = "type")]
    kind: String,
    root: std::path::PathBuf,
    state: std::path::PathBuf,
}

fn configure(session: &mut Session, bytes: &[u8]) -> Result<bool, &'static str> {
    if session.executor.config.is_some() || bytes.len() > 32768 {
        return Ok(false);
    }
    let Ok(input) = serde_json::from_slice::<Bootstrap>(bytes) else {
        return Ok(false);
    };
    if input.kind != "stdio.configure" || !input.root.is_absolute() || !input.state.is_absolute() {
        return Err(INVALID);
    }
    let cfg = crate::identity::execution_in(None, Some(&input.root), "stdio", &input.state)?;
    session.executor.config = Some(std::sync::Arc::new(cfg));
    Ok(true)
}

enum Input {
    Start(Instant),
    Frame(Vec<u8>),
    Eof,
}

fn read_frames(tx: SyncSender<Input>) -> Result<(), &'static str> {
    let mut reader = io::stdin().lock();
    loop {
        let mut header = [0; 4];
        if reader.read(&mut header[..1]).map_err(|_| CLOSED)? == 0 {
            return tx.send(Input::Eof).map_err(|_| CLOSED);
        }
        tx.send(Input::Start(Instant::now())).map_err(|_| CLOSED)?;
        reader.read_exact(&mut header[1..]).map_err(|_| INVALID)?;
        let len = u32::from_be_bytes(header) as usize;
        if !(1..=MAX_FRAME).contains(&len) {
            return Err(INVALID);
        }
        let mut frame = vec![0; len];
        reader.read_exact(&mut frame).map_err(|_| INVALID)?;
        tx.send(Input::Frame(frame)).map_err(|_| CLOSED)?;
    }
}

// A pipe read/write can block indefinitely even after a Tokio task is cancelled.
// Use dedicated threads, a rendezvous per frame and an unbuffered stdout handle
// so a stuck pipe cannot hold runtime shutdown or Rust's global stdout lock.
fn writer() -> Result<impl Fn(Vec<u8>, Instant) -> Result<(), &'static str>, &'static str> {
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(&io::stdout()).try_clone_to_owned();
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(&io::stdout()).try_clone_to_owned();
    let mut file = File::from(handle.map_err(|_| CLOSED)?);
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(1);
    let (done, ack) = mpsc::sync_channel(1);
    thread::spawn(move || {
        for bytes in rx {
            let header = (bytes.len() as u32).to_be_bytes();
            if file
                .write_all(&header)
                .and_then(|_| file.write_all(&bytes))
                .is_err()
                || done.send(()).is_err()
            {
                break;
            }
        }
    });
    Ok(move |bytes: Vec<u8>, deadline: Instant| {
        if bytes.len() > MAX_FRAME {
            return Err(INVALID);
        }
        tx.try_send(bytes).map_err(|_| CLOSED)?;
        ack.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| TIMEOUT)
    })
}

#[cfg(windows)]
fn pipe(stream: impl std::os::windows::io::AsRawHandle) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
    // SAFETY: the stream owns the standard handle for the duration of the call.
    unsafe { GetFileType(stream.as_raw_handle()) == FILE_TYPE_PIPE }
}

#[cfg(unix)]
fn pipe(stream: impl std::os::fd::AsFd) -> bool {
    use rustix::fs::{FileType, fstat};
    fstat(stream).is_ok_and(|stat| {
        let kind = FileType::from_raw_mode(stat.st_mode);
        kind.is_fifo() || kind.is_socket()
    })
}

pub fn run() -> Result<(), &'static str> {
    if !pipe(io::stdin()) || !pipe(io::stdout()) {
        return Err("private pipes required");
    }
    let policy = std::env::var_os("AARU_WORKER_POLICY").map(std::path::PathBuf::from);
    let config = policy
        .as_deref()
        .map(|path| crate::identity::execution(Some(path), None, "stdio"))
        .transpose()?;
    let send = writer()?;
    send(
        serde_json::to_vec(&serde_json::json!({
            "type": "stdio.hello", "protocol": 1, "version": env!("CARGO_PKG_VERSION")
        }))
        .map_err(|_| INVALID)?,
        Instant::now() + IO_LIMIT,
    )?;
    let (tx, rx) = mpsc::sync_channel(0);
    thread::spawn(move || read_frames(tx));
    let mut session = Session::new();
    session.executor.config = config.map(std::sync::Arc::new);
    let mut next_tick = Instant::now() + TICK;
    loop {
        let now = Instant::now();
        session.negotiation.check(now).map_err(|_| INVALID)?;
        if now >= next_tick {
            if session.expired(now) {
                return Err("local heartbeat timeout");
            }
            next_tick += TICK;
        }
        let mut deadline = session.negotiation.limit(next_tick);
        if session.executor.config.is_some() {
            if let Some(update) = session.executor.capacity_update() {
                send(update, session.negotiation.limit(now + IO_LIMIT))?;
                deadline = now;
            } else if let Ok(event) = session.executor.rx.try_recv() {
                send(
                    session.executor.output(event),
                    session.negotiation.limit(now + IO_LIMIT),
                )?;
                deadline = now;
            } else {
                deadline = deadline.min(now + std::time::Duration::from_millis(10));
            }
        }
        let start = match rx.recv_timeout(deadline.saturating_duration_since(now)) {
            Ok(Input::Start(start)) => start,
            Ok(Input::Eof) => return Ok(()),
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            _ => return Err(INVALID),
        };
        let wait = session
            .negotiation
            .limit(start + IO_LIMIT)
            .checked_duration_since(Instant::now())
            .ok_or(TIMEOUT)?;
        let Ok(Input::Frame(bytes)) = rx.recv_timeout(wait) else {
            return Err(INVALID);
        };
        if configure(&mut session, &bytes)? {
            continue;
        }
        if let Some(reply) = session.receive(&bytes).map_err(|_| INVALID)? {
            session
                .negotiation
                .check(Instant::now())
                .map_err(|_| INVALID)?;
            send(reply, session.negotiation.limit(Instant::now() + IO_LIMIT))?;
            session
                .negotiation
                .sent(Instant::now())
                .map_err(|_| INVALID)?;
        }
    }
}
