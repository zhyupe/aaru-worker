use crate::{
    IO_LIMIT, Session, TICK,
    identity::{self, Credentials, Prepared},
    protocol::{MAX_CONTROL, MAX_FRAME},
};
use futures_util::{SinkExt, StreamExt};
use std::{
    ffi::OsString,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    task::spawn_blocking,
    time::{self, timeout},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{
        Error, Message,
        client::IntoClientRequest,
        http::header::AUTHORIZATION,
        protocol::{CloseFrame, WebSocketConfig, frame::coding::CloseCode},
    },
};
use url::Url;

const USAGE: &str =
    "usage: aaru-worker --server <origin> [--token <secret>] [--home <dir>] [--policy <file>]";
const CONFIG: &str = "invalid local configuration";
const PAIR_FAILED: &str = "pairing failed; verify the original node before requesting a new token";
const SAVE_FAILED: &str =
    "credential save failed after pairing; verify the original node and rotate its token";
const TLS_FAILED: &str = "TLS verification or handshake failed";
const AUTH_FAILED: &str = "worker authentication or access denied";
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub struct Options {
    origin: String,
    token: Option<String>,
    home: Option<PathBuf>,
    policy: Option<PathBuf>,
}

fn origin(s: &str) -> Result<String, &'static str> {
    let url = Url::parse(s).map_err(|_| CONFIG)?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if !(url.scheme() == "https" || local && url.scheme() == "http")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || !url.query().unwrap_or_default().is_empty()
        || !url.fragment().unwrap_or_default().is_empty()
    {
        return Err(CONFIG);
    }
    Ok(url.origin().ascii_serialization())
}

impl Options {
    pub fn parse(args: Vec<OsString>) -> Result<Self, &'static str> {
        let (mut server, mut token, mut home, mut policy) = (None, None, None, None);
        let mut args = args.into_iter();
        while let Some(key) = args.next() {
            let value = args.next().filter(|s| !s.is_empty()).ok_or(USAGE)?;
            match key.to_str() {
                Some("--server") if server.is_none() => {
                    server = Some(origin(value.to_str().ok_or(CONFIG)?)?)
                }
                Some("--home") if home.is_none() => home = Some(PathBuf::from(value)),
                Some("--policy") if policy.is_none() => policy = Some(PathBuf::from(value)),
                Some("--token") if token.is_none() => {
                    let value = value.into_string().map_err(|_| CONFIG)?;
                    if !identity::secret(&value) {
                        return Err(CONFIG);
                    }
                    token = Some(value);
                }
                _ => return Err(USAGE),
            }
        }
        Ok(Self {
            origin: server.ok_or(USAGE)?,
            token,
            home,
            policy,
        })
    }
}

async fn pair(origin: &str, token: String) -> Result<Credentials, &'static str> {
    let client = spawn_blocking(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .timeout(TICK)
            .build()
    })
    .await
    .map_err(|_| CONFIG)?
    .map_err(|_| CONFIG)?;
    let mut response = client
        .post(format!("{origin}/api/workers/pair"))
        .json(&serde_json::json!({"token":token}))
        .send()
        .await
        .map_err(|error| {
            if error.is_connect() && origin.starts_with("https:") {
                "TLS or connection failed during pairing"
            } else {
                PAIR_FAILED
            }
        })?;
    if !response.status().is_success() {
        eprintln!("pairing refused: HTTP {}", response.status().as_u16());
        return Err(PAIR_FAILED);
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| PAIR_FAILED)? {
        if chunk.len() > MAX_CONTROL - data.len() {
            return Err(PAIR_FAILED);
        }
        data.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&data).map_err(|_| PAIR_FAILED)
}

async fn handshake(url: &str, credential: &str) -> Result<Socket, Error> {
    let mut request = url.into_client_request()?;
    // Credential syntax was checked before starting the connection loop.
    let mut header = format!("Bearer {credential}")
        .parse::<tokio_tungstenite::tungstenite::http::HeaderValue>()
        .expect("validated credential");
    header.set_sensitive(true);
    request.headers_mut().insert(AUTHORIZATION, header);
    request
        .headers_mut()
        .insert("aaru-management-turn-protocol", "1".parse().unwrap());
    request
        .headers_mut()
        .insert("aaru-turn-evidence-protocol", "2".parse().unwrap());
    request
        .headers_mut()
        .insert("aaru-discovery-protocol", "1".parse().unwrap());
    let config = WebSocketConfig::default()
        .max_frame_size(Some(MAX_FRAME))
        .max_message_size(Some(MAX_FRAME))
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_FRAME);
    // tokio-tungstenite's async client makes one upgrade request and returns non-101 responses.
    connect_async_with_config(request, Some(config), true)
        .await
        .map(|(ws, _)| ws)
}

async fn close(socket: &mut Socket, code: u16) {
    let _ = timeout(Duration::from_secs(1), async {
        let frame = CloseFrame {
            code: CloseCode::from(code),
            reason: "".into(),
        };
        if socket.close(Some(frame)).await.is_ok() {
            while let Some(Ok(msg)) = socket.next().await {
                if msg.is_close() {
                    break;
                }
            }
        }
    })
    .await;
}

async fn online(
    socket: &mut Socket,
    config: Option<std::sync::Arc<crate::execution::Config>>,
) -> u16 {
    let mut session = Session::new();
    session.executor.config = config;
    session.executor.discovery_offered = true;
    let mut next_tick = Instant::now() + TICK;
    let code = loop {
        let now = Instant::now();
        if let Err(code) = session.negotiation.check(now) {
            break code;
        }
        if now >= next_tick {
            if session.expired(now) {
                break 1001;
            }
            next_tick += TICK;
        }
        let deadline = session.negotiation.limit(next_tick);
        let result = if let Some(update) = session.executor.capacity_update() {
            Ok(Some(update))
        } else if let Some(report) = session.executor.reports.pop() {
            Ok(Some(report))
        } else {
            tokio::select! {
                _ = time::sleep_until(deadline.into()) => continue,
                Some(event) = session.executor.rx.recv() => Ok(Some(session.executor.output(event))),
                message = socket.next() => match message {
                    Some(Ok(Message::Text(text))) => session.receive(text.as_bytes()),
                    Some(Ok(Message::Close(frame))) => {
                        let _ = timeout(IO_LIMIT, socket.flush()).await;
                        return frame.map_or(1005, |f| u16::from(f.code));
                    }
                    // Tungstenite queues the control pong; it is not an application heartbeat.
                    Some(Ok(Message::Ping(_))) => {
                        let deadline = session.negotiation.limit(Instant::now() + IO_LIMIT);
                        let result = time::timeout_at(deadline.into(), socket.flush()).await;
                        if let Err(code) = session.negotiation.check(Instant::now()) {
                            break code;
                        }
                        if !matches!(result, Ok(Ok(()))) {
                            return 1006;
                        }
                        continue;
                    }
                    Some(Ok(Message::Pong(_))) => continue,
                    Some(Err(Error::Capacity(_))) => {
                        // The frame header alone can exceed the limit. Dropping TCP with
                        // its payload unread resets the stream before the peer sees 4008.
                        // Stop decoding, send the close and drain with constant memory.
                        let _ = timeout(IO_LIMIT, async {
                            let frame = CloseFrame {
                                code: CloseCode::from(4008),
                                reason: "".into(),
                            };
                            if socket.close(Some(frame)).await.is_ok() {
                                let _ = tokio::io::copy(socket.get_mut(), &mut tokio::io::sink()).await;
                            }
                        })
                        .await;
                        return 4008;
                    }
                    Some(Ok(_)) => Err(4008),
                    Some(Err(Error::Utf8(_))) => Err(4011),
                    _ => return 1006,
                }
            }
        };
        let bytes = match result {
            Ok(None) => continue,
            Ok(Some(bytes)) => bytes,
            Err(code) => break code,
        };
        let bytes = session.executor.reports.ordered(bytes);
        session.executor.reports.sent(&bytes);
        let Ok(text) = String::from_utf8(bytes) else {
            break 4011;
        };
        let now = Instant::now();
        if let Err(code) = session.negotiation.check(now) {
            break code;
        }
        let deadline = session.negotiation.limit(now + IO_LIMIT);
        let write =
            time::timeout_at(deadline.into(), socket.send(Message::Text(text.into()))).await;
        if !matches!(write, Ok(Ok(()))) {
            if let Err(code) = session.negotiation.check(Instant::now()) {
                break code;
            }
            return 1006;
        }
        if let Err(code) = session.negotiation.sent(Instant::now()) {
            break code;
        }
    };
    close(socket, code).await;
    code
}

fn next_delay(delay: Duration) -> Duration {
    (delay * 2).min(Duration::from_secs(30))
}

#[cfg(unix)]
async fn stop() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
}

#[cfg(windows)]
async fn stop() {
    use tokio::signal::windows::{ctrl_break, ctrl_close};
    let mut interrupt = ctrl_break().expect("break handler");
    let mut close = ctrl_close().expect("close handler");
    tokio::select! { _ = interrupt.recv() => {}, _ = close.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
}

pub async fn run(options: Options) -> Result<(), &'static str> {
    let Options {
        origin,
        token,
        policy,
        home,
    } = options;
    let stop = stop();
    tokio::pin!(stop);
    let pairing = token.is_some();
    let prepare = spawn_blocking(move || {
        let prepared = identity::prepare(&origin, policy.as_deref(), home.as_deref(), pairing)?;
        let config = (policy.is_some() || home.is_some())
            .then(|| identity::execution(policy.as_deref(), home.as_deref(), &origin))
            .transpose()?;
        Ok::<_, &'static str>((origin, prepared, config))
    });
    let (origin, prepared, config) = tokio::select! {
        biased;
        _ = &mut stop => return Ok(()),
        result = prepare => result.map_err(|_| CONFIG)??,
    };
    let credentials = match prepared {
        Prepared::Saved(saved) => saved,
        Prepared::Pair(transaction) => {
            let saved = tokio::select! {
                _ = &mut stop => {
                    eprintln!("pairing interrupted; verify the original node before retrying");
                    return Ok(());
                }
                result = pair(&origin, token.ok_or(CONFIG)?) => result?,
            };
            // Once the server has rotated the key, finish the atomic commit even on shutdown.
            spawn_blocking(move || transaction.commit(&saved).map(|_| saved))
                .await
                .map_err(|_| SAVE_FAILED)?
                .map_err(|_| SAVE_FAILED)?
        }
    };
    let config = config.map(|mut cfg| {
        cfg.node_id = credentials.node_id.clone();
        // Match the v1 history layout using only the current pairing. Never
        // search sibling pairings or log their directory identifiers.
        use sha2::{Digest, Sha256};
        let pair = Sha256::new()
            .chain_update(origin.replacen("http", "ws", 1).as_bytes())
            .chain_update(credentials.credential.as_bytes())
            .finalize();
        cfg.history = cfg
            .records
            .parent()
            .map(|root| root.join("history").join(format!("{pair:x}")));
        std::sync::Arc::new(cfg)
    });
    let url = format!("{}/api/workers/ws", origin.replacen("http", "ws", 1));
    let initial = Duration::from_secs(1);
    let mut delay = initial;
    loop {
        let attempt = tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            result = timeout(TICK, handshake(&url, &credentials.credential)) => result,
        };
        match attempt {
            Ok(Ok(mut socket)) => {
                delay = initial;
                eprintln!("worker online");
                let code = tokio::select! {
                    biased;
                    _ = &mut stop => { close(&mut socket, 1000).await; return Ok(()); }
                    code = online(&mut socket,config.clone()) => code,
                };
                eprintln!("worker offline: {code}");
                if matches!(code, 1008 | 4008) {
                    return Err("worker connection invalidated");
                }
            }
            Ok(Err(Error::Http(response))) => {
                let code = response.status().as_u16();
                eprintln!("upgrade refused: HTTP {code}");
                if matches!(code, 401 | 403) {
                    return Err(AUTH_FAILED);
                }
            }
            Ok(Err(Error::Tls(_))) => eprintln!("{TLS_FAILED}"),
            Ok(Err(Error::Io(error)))
                if error.kind() == std::io::ErrorKind::InvalidData && url.starts_with("wss:") =>
            {
                eprintln!("{TLS_FAILED}")
            }
            _ => eprintln!("worker temporarily offline"),
        }
        eprintln!("retry in {}s", delay.as_secs());
        tokio::select! { _ = &mut stop => return Ok(()), _ = time::sleep(delay) => {} }
        delay = next_delay(delay);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_matches_whatwg() {
        for (url, expected) in [
            ("HTTPS://EXAMPLE.com:443/", "https://example.com"),
            ("http://LOCALHOST:80/", "http://localhost"),
            ("http://[0:0:0:0:0:0:0:1]:892/", "http://[::1]:892"),
            ("http://127.1:81/", "http://127.0.0.1:81"),
            ("https://example.com:444/?#", "https://example.com:444"),
        ] {
            assert_eq!(origin(url), Ok(expected.to_owned()));
        }
        for url in [
            "wss://localhost",
            "http://127.0.0.2",
            "http://example.org",
            "https://user@example.org",
            "https://x:y@example.org",
            "https://localhost/x",
            "https://localhost?x",
            "https://localhost#x",
        ] {
            assert!(origin(url).is_err());
        }
    }

    #[test]
    fn strict_cli() {
        for input in [
            "",
            "--token x",
            "--server",
            "--server http://localhost --server http://localhost",
            "--server http://localhost --home ",
            "--server http://localhost --stdio a",
            "--server http://localhost --token bad",
            "--server http://localhost --extra x",
        ] {
            assert!(Options::parse(input.split(' ').map(Into::into).collect()).is_err());
        }
    }

    #[test]
    fn bounded_backoff() {
        let delays: Vec<_> =
            std::iter::successors(Some(Duration::from_secs(1)), |d| Some(next_delay(*d)))
                .take(8)
                .map(|d| d.as_secs())
                .collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 30, 30, 30]);
    }
}
