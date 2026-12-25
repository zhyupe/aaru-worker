mod execution;
mod identity;
#[cfg(any(windows, target_os = "linux"))]
mod isolation;
mod protocol;
mod remote;
mod stdio;

use std::process::ExitCode;
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_secs(15);
const IO_LIMIT: Duration = Duration::from_secs(5);

// A new socket or private pipe must never inherit a round or its replay cache.
struct Session {
    executor: execution::Executor,
    last_seen: Instant,
    negotiation: protocol::Negotiation,
}

impl Session {
    fn new() -> Self {
        Self {
            executor: execution::Executor::new(None),
            last_seen: Instant::now(),
            negotiation: protocol::Negotiation::default(),
        }
    }

    fn receive(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, u16> {
        let now = Instant::now();
        let reply = protocol::respond(bytes, &mut self.negotiation, now, &mut self.executor)?;
        self.last_seen = now;
        Ok(reply)
    }

    fn expired(&self, now: Instant) -> bool {
        now.duration_since(self.last_seen) > 3 * TICK
    }
}

fn run() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(target_os = "linux")]
    if let Ok(exe) = std::env::current_exe()
        && exe
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "aaru-session" || n.starts_with("aaru-session-"))
        && exe.with_extension("binding").is_file()
    {
        let ok = isolation::tool::cli(&exe, &args).map_err(|_| "Session channel unavailable")?;
        if !ok {
            std::process::exit(1)
        }
        return Ok(());
    }
    #[cfg(windows)]
    if args.first().is_some_and(|x| x == "--internal-pty-host") {
        return isolation::terminal::host(&args[1..]).map_err(|_| "Terminal host failed");
    }
    #[cfg(any(windows, target_os = "linux"))]
    if args.len() == 1 && args[0] == "--self-test-pty" {
        return isolation::terminal::probe(&std::env::temp_dir())
            .map_err(|_| "Worker PTY unavailable");
    }
    #[cfg(any(windows, target_os = "linux"))]
    if args.len() == 1 && args[0] == "--internal-pty-check" {
        isolation::terminal::child().map_err(|_| "Invalid terminal")?;
        std::process::exit(17)
    }
    #[cfg(any(windows, target_os = "linux"))]
    if args.len() == 1 && args[0] == "--self-test-file-view" {
        return isolation::probe_view(&std::env::temp_dir(), true)
            .map(|_| ())
            .map_err(|_| "Worker file isolation unavailable");
    }
    #[cfg(any(windows, target_os = "linux"))]
    if args.len() == 1 && args[0] == "--self-test-isolation" {
        let proof =
            isolation::probe(&std::env::temp_dir()).map_err(|_| "Worker isolation unavailable")?;
        println!("{proof}");
        return Ok(());
    }
    #[cfg(any(windows, target_os = "linux"))]
    if args.len() == 1 && args[0] == "--internal-view-check" {
        return isolation::child().map_err(|_| "Worker view check failed");
    }
    #[cfg(any(windows, target_os = "linux"))]
    if args.first().is_some_and(|s| {
        s == "--internal-mcp-relay" || s == "--self-test-tool-pipe" || s == "--self-test-codex-mcp"
    }) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "runtime unavailable")?;
        let result = if args.len() == 1 && args[0] == "--self-test-tool-pipe" {
            runtime.block_on(isolation::tool::probe())
        } else if args.len() == 2 && args[0] == "--self-test-codex-mcp" {
            return runtime
                .block_on(isolation::tool::codex_catalog(std::path::Path::new(
                    &args[1],
                )))
                .map(|_| ())
                .map_err(|_| "Codex managed MCP unavailable");
        } else if args.len() == 2 && args[0] == "--internal-mcp-relay" {
            let id = args[1]
                .to_str()
                .and_then(|s| uuid::Uuid::try_parse(s).ok())
                .ok_or("invalid binding")?;
            runtime.block_on(isolation::tool::relay(id))
        } else {
            return Err("invalid endpoint");
        };
        runtime.shutdown_background();
        return result.map_err(|_| "Worker tool pipe unavailable");
    }
    if args.len() == 1 && args[0] == "--stdio" {
        return stdio::run();
    }
    if args.iter().any(|arg| arg == "--stdio") {
        return Err("usage: aaru-worker --stdio");
    }
    let options = remote::Options::parse(args)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "runtime unavailable")?
        .block_on(remote::run(options))
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("worker internal error")));
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(event) => {
            eprintln!("{event}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_uses_strict_application_message_deadline() {
        let mut session = Session::new();
        session.last_seen -= 4 * TICK;
        assert!(session.expired(Instant::now()));
        assert!(session.receive(b"invalid").is_err());
        assert!(session.expired(Instant::now()));
        session.receive(br#"{"type":"ping"}"#).unwrap();
        let deadline = session.last_seen + 3 * TICK;
        assert!(!session.expired(deadline));
        assert!(session.expired(deadline + Duration::from_nanos(1)));
    }
}
