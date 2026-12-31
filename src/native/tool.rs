//! Turn-bound MCP and scoped CLI relays.
use super::*;
use aaru_worker::duplex::Stream as StreamKind;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

#[cfg(windows)]
type Listener = tokio::net::windows::named_pipe::NamedPipeServer;
#[cfg(windows)]
type Stream = Listener;
#[cfg(unix)]
type Listener = tokio::net::UnixListener;
#[cfg(unix)]
type Stream = tokio::net::UnixStream;

pub struct Endpoint {
    id: Uuid,
    listener: Listener,
    #[cfg(target_os = "macos")]
    _socket_dir: tempfile::TempDir,
}
impl Stage {
    pub fn endpoint(&self) -> io::Result<Endpoint> {
        let id = Uuid::new_v4();
        #[cfg(windows)]
        let listener = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .create(aaru_worker::windows_process::tool_name(id))?;
        #[cfg(target_os = "linux")]
        let listener = bind_private(&self.root.join("runtime"), id)?;
        // Darwin has no /proc/self/fd and sockaddr_un cannot hold a long state path.
        // Reserve a short, private directory for this endpoint, not a shared socket.
        #[cfg(target_os = "macos")]
        let socket_dir = {
            use std::os::unix::fs::PermissionsExt;
            tempfile::Builder::new()
                .prefix(&format!("aaru-{}", id.simple()))
                .rand_bytes(0)
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in("/private/tmp")?
        };
        #[cfg(target_os = "macos")]
        let listener = Listener::bind(socket_dir.path().join("mcp"))?;
        Ok(Endpoint {
            id,
            listener,
            #[cfg(target_os = "macos")]
            _socket_dir: socket_dir,
        })
    }
}
#[cfg(target_os = "linux")]
fn bind_private(runtime: &Path, id: Uuid) -> io::Result<Listener> {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, path) = pinned_socket(runtime, id)?;
    let listener = Listener::bind(&path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn long_session_supports_distinct_private_relays() {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("a".repeat(120)).join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let mut listeners = vec![];
    for _ in 0..2 {
        let id = Uuid::new_v4();
        listeners.push(bind_private(&runtime, id).unwrap());
        let (_dir, path) = pinned_socket(&runtime, id).unwrap();
        let _client = Stream::connect(&path).await.unwrap();
        listeners.last().unwrap().accept().await.unwrap();
        let _sync = std::os::unix::net::UnixStream::connect(path).unwrap();
        let meta = fs::symlink_metadata(runtime.join(id.simple().to_string())).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.mode() & 0o777, 0o600);
    }
}

impl Endpoint {
    pub(crate) async fn dispatch(
        self,
        process: &Process,
        channel: Channel,
        limit: usize,
        cli: bool,
        omp: bool,
    ) -> io::Result<()> {
        if cli {
            #[cfg(not(target_os = "linux"))]
            return Err(io::ErrorKind::Unsupported.into());
            #[cfg(target_os = "linux")]
            loop {
                let socket = self.accept(process).await?;
                // A malformed client cannot change the binding or trigger a replay.
                let _ = serve_cli(socket, channel.clone(), limit).await;
            }
        }
        if omp {
            return self.omp(process, channel, limit).await;
        }
        let stream = self.accept(process).await?;
        serve(stream, channel, limit).await
    }
    // OMP probes initialize + server/discover, may probe discover on a
    // fresh connection, then starts its real MCP client. Reauthorize every
    // connection. Never reconnect after a list or call entered the binding.
    async fn omp(self, process: &Process, channel: Channel, limit: usize) -> io::Result<()> {
        #[cfg(windows)]
        let mut listener = self.listener;
        for _ in 0..3 {
            #[cfg(windows)]
            let stream = {
                listener.connect().await?;
                process.check_tool_client(&listener)?;
                let next = tokio::net::windows::named_pipe::ServerOptions::new()
                    .create(aaru_worker::windows_process::tool_name(self.id))?;
                std::mem::replace(&mut listener, next)
            };
            #[cfg(unix)]
            let stream = {
                let (socket, _) = self.listener.accept().await?;
                let peer = socket.peer_cred()?;
                require(peer.uid() == rustix::process::geteuid().as_raw())?;
                process.check_omp_client(peer.pid().ok_or(io::ErrorKind::PermissionDenied)?)?;
                socket
            };
            let (read, write) = tokio::io::split(stream);
            let result = Client::new(channel.clone(), Mode::Mcp, limit)
                .mcp(tokio::io::BufReader::new(read), write)
                .await;
            if channel.requested() {
                channel.close();
                return result;
            }
            if let Err(e) = result
                && !matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::UnexpectedEof
                )
            {
                return Err(e);
            }
        }
        Err(io::ErrorKind::InvalidData.into())
    }
    pub fn args(&self) -> [String; 2] {
        ["--internal-mcp-relay".into(), self.id.to_string()]
    }
    #[cfg(windows)]
    async fn accept(self, process: &Process) -> io::Result<Stream> {
        self.listener.connect().await?;
        process.check_tool_client(&self.listener)?;
        Ok(self.listener)
    }
    #[cfg(unix)]
    async fn accept(&self, process: &Process) -> io::Result<Stream> {
        let (socket, _) = self.listener.accept().await?;
        let peer = socket.peer_cred()?;
        require(peer.uid() == rustix::process::geteuid().as_raw())?;
        process.check_tool_client(peer.pid().ok_or(io::ErrorKind::PermissionDenied)?)?;
        Ok(socket)
    }
}
pub async fn relay(id: Uuid) -> io::Result<()> {
    #[cfg(windows)]
    let stream = tokio::net::windows::named_pipe::ClientOptions::new()
        .open(aaru_worker::windows_process::tool_name(id))?;
    #[cfg(target_os = "linux")]
    let (_dir, path) = socket_path(id)?;
    #[cfg(target_os = "linux")]
    let stream = Stream::connect(path).await?;
    #[cfg(target_os = "macos")]
    let stream = {
        let path = format!("/private/tmp/aaru-{}/mcp", id.simple());
        let socket = Stream::connect(path).await?;
        require(socket.peer_cred()?.uid() == rustix::process::geteuid().as_raw())?;
        socket
    };
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    tokio::select! {
        result=tokio::io::copy(&mut stdin,&mut writer)=>{result?;writer.shutdown().await},
        result=tokio::io::copy(&mut reader,&mut stdout)=>{result?;stdout.flush().await}
    }
}

use aaru_worker::{Client, Mode, bindings::Bindings, tool_channel::Channel};

async fn serve(stream: Stream, channel: Channel, limit: usize) -> io::Result<()> {
    let (read, write) = tokio::io::split(stream);
    let client = Client::new(channel.clone(), Mode::Mcp, limit);
    let result = client.mcp(tokio::io::BufReader::new(read), write).await;
    channel.close();
    result
}

pub async fn probe() -> io::Result<()> {
    let mut stage = Stage::new(&std::env::temp_dir(), &std::env::current_exe()?)?;
    let (endpoint, command) = stage.runner_relay("aaru", false)?;
    stage.launch.program = command.into();
    let mut running = stage.launch(&endpoint.args())?;
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let stream=endpoint.accept(&running.child).await?;
        let binding=Uuid::new_v4().to_string();
        let id=Uuid::new_v4();
        let now=Instant::now();
        const LIMIT:usize=4096;
        let mut bindings=Bindings::negotiated(2,&["process.duplex.v1","workspace.native.v1","session.tools.v1","session.tools.manifest.v1"],LIMIT).map_err(|_|io::ErrorKind::InvalidData)?;
        let bind=json!({"type":"session.tools.bind","version":1,"binding":binding,"requestId":Uuid::new_v4().to_string(),"executionRequestId":id.to_string(),"maxBytes":LIMIT,"mode":"mcp","tools":[{"name":"task_read","access":"read"}]});
        bindings.bind(bind.to_string().as_bytes(),now,|_|None).map_err(|_|io::ErrorKind::InvalidData)?;
        bindings.start(id,None,true,now).map_err(|_|io::ErrorKind::InvalidData)?;
        let (tx,mut rx)=tokio::sync::mpsc::channel(4);
        let channel=Channel::new(bindings.endpoint(id,"aaru").ok_or(io::ErrorKind::InvalidData)?,true,None,tx);
        let init=json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"probe","version":"1"},"capabilities":{}}});
        let ready=json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        let call=json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"task_read","arguments":{}}});
        let payload=format!("{init}\n{ready}\n{call}\n");
        running.channel.push(0,Some(&STANDARD.encode(payload)),Instant::now()).map_err(|_|io::ErrorKind::BrokenPipe)?;
        let marker=Uuid::new_v4().to_string();
        let serve=serve(stream,channel.clone(),LIMIT);
        tokio::pin!(serve);
        let mut seen=Vec::new();
        let mut answered=false;
        while seen.iter().filter(|b|**b==b'\n').count()<2 {
            tokio::select!{
                _=&mut serve=>return Err(io::ErrorKind::BrokenPipe.into()),
                value=rx.recv()=>{
                    let raw=value.ok_or(io::ErrorKind::BrokenPipe)?;
                    let request:Value=serde_json::from_slice(&raw)?;
                    require(!answered && request["type"]=="session.tools.call" && request["name"]=="task_read" && request["binding"]==binding && request.get("operationId").is_none())?;
                    answered=true;
                    let result=json!({"type":"session.tools.result","version":1,"binding":binding,"requestId":request["requestId"],"result":{"ok":true,"data":{"challenge":marker}}});
                    require(channel.receive(result.to_string().as_bytes()))?;
                }
                _=tokio::time::sleep(Duration::from_millis(5))=>{}
            }
            match running
                .channel
                .next_event(Instant::now())
                .map_err(|_| io::ErrorKind::BrokenPipe)?
            {
                Some(Event::Output {
                    stream: StreamKind::Stdout,
                    data,
                    seq,
                }) => {
                    seen.extend(
                        STANDARD
                            .decode(data)
                            .map_err(|_| io::ErrorKind::InvalidData)?,
                    );
                    running
                        .channel
                        .acknowledge(seq, Instant::now())
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                }
                Some(Event::Ack(_)) => {}
                None => tokio::time::sleep(Duration::from_millis(5)).await,
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        let text=std::str::from_utf8(&seen).map_err(|_|io::ErrorKind::InvalidData)?;
        let replies=text.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>,_>>()?;
        require(answered && !text.contains(&binding) && replies.len()==2 && replies[0]["id"]==1 && replies[0]["result"]["serverInfo"]["name"]=="aaru" && replies[1]["id"]==2 && replies[1]["result"]["structuredContent"]["data"]["challenge"]==marker)
    })
    .await;
    running.close()?;
    result.map_err(|_| io::ErrorKind::TimedOut)?
}

// Offline adapter check. An native CLI must fetch the unpredictable catalogue
// and return a private challenge in an ephemeral thread. Never submit a turn.
struct Catalog {
    name: String,
    challenge: String,
}
impl aaru_worker::PrivateChannel for Catalog {
    async fn request(&self, _: Uuid, request: aaru_worker::Request) -> aaru_worker::ToolResult {
        let mut tools = vec![];
        if matches!(request, aaru_worker::Request::List) {
            for name in [self.name.as_str(), "unlisted"] {
                tools.push(json!({"name":name,"description":"Read fixture","inputSchema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true}}));
            }
        }
        let data = match request {
            aaru_worker::Request::List => ("tools", Value::Array(tools)),
            aaru_worker::Request::Call { name, arguments }
                if name == self.name && arguments.is_empty() =>
            {
                ("challenge", json!(self.challenge))
            }
            _ => ("invalid", Value::Null),
        };
        aaru_worker::ToolResult {
            ok: data.0 != "invalid",
            operation_id: None,
            state: None,
            error: None,
            data: Some(serde_json::Map::from_iter([(data.0.into(), data.1)])),
        }
    }
    fn cancel(&self, _: Uuid) {}
}

impl Stage {
    pub(crate) fn runner_digest(&self) -> io::Result<[u8; 32]> {
        use sha2::Digest;
        let mut digest = sha2::Sha256::new();
        let mut file = fs::File::open(&self.program)?;
        io::copy(&mut file, &mut digest)?;
        Ok(digest.finalize().into())
    }
    pub(crate) fn codex_relay(
        &self,
        namespace: &str,
        tools: &[&str],
    ) -> io::Result<(Endpoint, String)> {
        let (endpoint, command) = self.runner_relay(namespace, false)?;
        let config = format!(
            "mcp_servers.{namespace}={{ command = {}, args = {}, enabled_tools = {} }}",
            json!(command),
            json!(endpoint.args()),
            json!(tools)
        );
        Ok((endpoint, config))
    }
    pub(crate) fn runner_relay(
        &self,
        namespace: &str,
        cli: bool,
    ) -> io::Result<(Endpoint, String)> {
        let endpoint = self.endpoint()?;
        let suffix = if cli && namespace != "aaru" {
            format!("-{namespace}")
        } else {
            String::new()
        };
        let filename = format!("aaru-session{suffix}{}", std::env::consts::EXE_SUFFIX);
        let target = self.root.join("runtime").join(&filename);
        require(
            !namespace.is_empty()
                && namespace
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c)),
        )?;
        // On macOS a freshly copied image can spend longer in cold launch
        // than the client's entire MCP discovery deadline. The private socket
        // is keyed by endpoint ID, not the executable's parent directory.
        #[cfg(target_os = "macos")]
        if !cli {
            let command = std::env::current_exe()?
                .into_os_string()
                .into_string()
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            return Ok((endpoint, command));
        }
        if !target.try_exists()? {
            fs::copy(std::env::current_exe()?, &target)?;
        }
        #[cfg(windows)]
        let command = target
            .to_str()
            .ok_or(io::ErrorKind::InvalidInput)?
            .trim_start_matches(r"\\?\")
            .to_owned();
        #[cfg(unix)]
        let command = target.to_string_lossy().into_owned();
        if cli {
            fs::write(
                target.with_extension("binding"),
                endpoint.id.simple().to_string(),
            )?;
        }
        Ok((endpoint, command))
    }
}
pub async fn codex_catalog(binary: &Path) -> io::Result<[u8; 32]> {
    require(binary.is_absolute())?;
    let stage = Stage::new(&std::env::temp_dir(), binary)?;
    let digest = stage.runner_digest()?;
    let name = format!("probe_{}", Uuid::new_v4().simple());
    let (endpoint, config) = stage.codex_relay("aaru", &[&name])?;
    let args = [
        "app-server",
        "-c",
        "mcp_servers={}",
        "-c",
        &config,
        "-c",
        "features.apps=false",
        "-c",
        "features.plugins=false",
        "-c",
        "features.hooks=false",
        "-c",
        r#"sandbox_mode="read-only""#,
        "-c",
        r#"approval_policy="never""#,
    ]
    .map(str::to_owned);
    let mut running = stage.launch(&args)?;
    let result =
        tokio::time::timeout(Duration::from_secs(12), list(&mut running, endpoint, &name)).await;
    running.close()?;
    result.map_err(|_| io::ErrorKind::TimedOut)??;
    Ok(digest)
}

async fn list(running: &mut Running, endpoint: Endpoint, name: &str) -> io::Result<()> {
    let init = json!({"id":1,"method":"initialize","params":{"clientInfo":{"name":"worker_probe","version":"1.0.0"}}});
    let ready = json!({"method":"initialized"});
    let list = json!({"id":2,"method":"thread/start","params":{"ephemeral":true,"approvalPolicy":"never","sandbox":"read-only"}});
    let payload = format!("{init}\n{ready}\n{list}\n");
    running
        .channel
        .push(0, Some(&STANDARD.encode(payload)), Instant::now())
        .map_err(|_| io::ErrorKind::BrokenPipe)?;
    let challenge = Uuid::new_v4().to_string();
    let client = Client::new(
        Catalog {
            name: name.to_owned(),
            challenge: challenge.clone(),
        },
        Mode::Mcp,
        65536,
    );
    let mut expected = 2;
    let mut thread = String::new();
    // Drain adapter output concurrently, including startup failures before connect.
    let session = async {
        let stream = endpoint.accept(&running.child).await?;
        let (read, write) = tokio::io::split(stream);
        client.mcp(tokio::io::BufReader::new(read), write).await
    };
    tokio::pin!(session);
    let mut seen = vec![];
    loop {
        tokio::select! {
            _=&mut session=>return Err(io::ErrorKind::BrokenPipe.into()),
            _=tokio::time::sleep(Duration::from_millis(5))=>{}
        }
        match running
            .channel
            .next_event(Instant::now())
            .map_err(|_| io::ErrorKind::BrokenPipe)?
        {
            Some(Event::Output { stream, data, seq }) => {
                running
                    .channel
                    .acknowledge(seq, Instant::now())
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                if !matches!(stream, StreamKind::Stdout) {
                    continue;
                }
                seen.extend(
                    STANDARD
                        .decode(data)
                        .map_err(|_| io::ErrorKind::InvalidData)?,
                );
                require(seen.len() <= 262144)?;
                while let Some(end) = seen.iter().position(|b| *b == b'\n') {
                    let line = seen.drain(..=end).collect::<Vec<_>>();
                    let value: Value = serde_json::from_slice(&line)?;
                    if value["id"] != expected {
                        continue;
                    }
                    if !value["error"].is_null() {
                        return Err(io::ErrorKind::Unsupported.into());
                    }
                    let next = match expected {
                        2 => {
                            thread = value["result"]["thread"]["id"]
                                .as_str()
                                .filter(|v| !v.is_empty() && v.len() <= 128)
                                .ok_or(io::ErrorKind::InvalidData)?
                                .to_owned();
                            json!({"id":3,"method":"mcpServerStatus/list","params":{"threadId":thread}})
                        }
                        3 => {
                            if !matches_catalog(&value, name) {
                                return Err(io::ErrorKind::Unsupported.into());
                            }
                            json!({"id":4,"method":"mcpServer/tool/call","params":{"threadId":thread,"server":"aaru","tool":name,"arguments":{}}})
                        }
                        _ => {
                            let result = &value["result"];
                            return require(
                                result["isError"] != true
                                    && result["structuredContent"]["ok"] == true
                                    && result["structuredContent"]["data"]["challenge"]
                                        == challenge,
                            );
                        }
                    };
                    running
                        .channel
                        .push(
                            expected - 1,
                            Some(&STANDARD.encode(format!("{next}\n"))),
                            Instant::now(),
                        )
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    expected += 1;
                }
            }
            Some(Event::Drained) => return Err(io::ErrorKind::BrokenPipe.into()),
            _ => {}
        }
    }
}
fn matches_catalog(value: &Value, name: &str) -> bool {
    let result = &value["result"];
    let server = &result["data"][0];
    value["error"].is_null()
        && result["nextCursor"].is_null()
        && result["data"].as_array().is_some_and(|d| d.len() == 1)
        && server["name"] == "aaru"
        && server["toolsError"].is_null()
        && server["tools"]
            .as_object()
            .is_some_and(|t| t.len() == 1 && t.get(name).is_some_and(|tool| tool["name"] == name))
}
#[test]
fn catalog_rejects_unfiltered_foreign_or_incomplete_results() {
    let v = json!({"result":{"data":[{"name":"aaru","tools":{"abc":{"name":"abc"}}}]}});
    assert!(matches_catalog(&v, "abc"));
    assert!(!matches_catalog(&v, "xyz"));
    for (ptr, field) in [
        ("/result/data/0/name", json!("other")),
        ("/result/data/0/toolsError", json!("failure")),
        (
            "/result/data/0/tools",
            json!({"abc":{"name":"abc"},"unlisted":{}}),
        ),
        ("/result/nextCursor", json!("more")),
    ] {
        let mut invalid = v.clone();
        let (parent, key) = ptr.rsplit_once('/').unwrap();
        invalid.pointer_mut(parent).unwrap()[key] = field;
        assert!(!matches_catalog(&invalid, "abc"));
    }
}

#[cfg(target_os = "linux")]
async fn read_cli_frame(socket: &mut Stream, limit: usize) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let n = socket.read_u32().await? as usize;
    require(n <= limit)?;
    let mut bytes = vec![0; n];
    socket.read_exact(&mut bytes).await?;
    Ok(bytes)
}
#[cfg(target_os = "linux")]
async fn serve_cli(mut socket: Stream, channel: Channel, limit: usize) -> io::Result<()> {
    let (args, input) = tokio::time::timeout(Duration::from_secs(5), async {
        let args: Vec<String> = serde_json::from_slice(&read_cli_frame(&mut socket, 1024).await?)?;
        let input = read_cli_frame(&mut socket, limit.min(1 << 20)).await?;
        Ok::<_, io::Error>((
            args.into_iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>(),
            input,
        ))
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)??;
    let mut response = Vec::new();
    let _ = Client::new(channel, Mode::Cli, limit)
        .cli(&args, &input[..], &mut response)
        .await?;
    tokio::time::timeout(Duration::from_secs(5), async {
        socket.write_u32(response.len() as u32).await?;
        socket.write_all(&response).await
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

#[cfg(target_os = "linux")]
pub fn cli(exe: &Path, args: &[std::ffi::OsString]) -> io::Result<bool> {
    use std::io::{Read, Write};
    let id = Uuid::try_parse(&fs::read_to_string(exe.with_extension("binding"))?)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    let argv = serde_json::to_vec(
        &args
            .iter()
            .map(|a| a.to_str().ok_or(io::ErrorKind::InvalidInput))
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    require(argv.len() <= 1024)?;
    let mut input = Vec::new();
    std::io::stdin()
        .take((1 << 20) + 1)
        .read_to_end(&mut input)?;
    require(input.len() <= 1 << 20)?;
    let (_dir, path) = socket_path(id)?;
    let mut stream = std::os::unix::net::UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    for part in [argv, input] {
        stream.write_all(&(part.len() as u32).to_be_bytes())?;
        stream.write_all(&part)?;
    }
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    require(size <= (1 << 20) + 1)?;
    let mut output = vec![0; size];
    stream.read_exact(&mut output)?;
    let result: Value = serde_json::from_slice(&output)?;
    std::io::stdout().write_all(&output)?;
    Ok(result["ok"] == true)
}

#[cfg(target_os = "linux")]
fn socket_path(id: Uuid) -> io::Result<(fs::File, PathBuf)> {
    pinned_socket(
        std::env::current_exe()?
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?,
        id,
    )
}
#[cfg(target_os = "linux")]
fn pinned_socket(runtime: &Path, id: Uuid) -> io::Result<(fs::File, PathBuf)> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let dir = fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(runtime)?;
    let path = format!("/proc/self/fd/{}/{}", dir.as_raw_fd(), id.simple());
    Ok((dir, path.into()))
}
