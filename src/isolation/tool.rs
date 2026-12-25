//! A private MCP relay with a single connection per endpoint and per view.
use super::*;
use aaru_worker::duplex::Stream as StreamKind;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

#[cfg(windows)]
type Listener = tokio::net::windows::named_pipe::NamedPipeServer;
#[cfg(windows)]
type Stream = Listener;
#[cfg(target_os = "linux")]
type Listener = tokio::net::UnixListener;
#[cfg(target_os = "linux")]
type Stream = tokio::net::UnixStream;

pub struct Endpoint {
    id: Uuid,
    listener: Listener,
}
impl Stage {
    pub fn endpoint(&self) -> io::Result<Endpoint> {
        let id = Uuid::new_v4();
        #[cfg(windows)]
        let listener = self.view.tool_listener(id)?;
        #[cfg(target_os = "linux")]
        let listener = {
            use std::os::unix::fs::PermissionsExt;
            let path = self.root.join("runtime").join(id.simple().to_string());
            let listener = Listener::bind(&path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            listener
        };
        Ok(Endpoint { id, listener })
    }
}
impl Endpoint {
    pub fn args(&self) -> [String; 2] {
        ["--internal-mcp-relay".into(), self.id.to_string()]
    }
    #[cfg(windows)]
    async fn accept(self, process: &Process) -> io::Result<Stream> {
        self.listener.connect().await?;
        process.check_tool_client(&self.listener)?;
        Ok(self.listener)
    }
    #[cfg(target_os = "linux")]
    async fn accept(self, process: &Process) -> io::Result<Stream> {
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
        .open(aaru_worker::windows_view::tool_name(id))?;
    #[cfg(target_os = "linux")]
    let stream = Stream::connect(Path::new("/runtime").join(id.simple().to_string())).await?;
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
    let stage = Stage::new(&std::env::temp_dir(), &std::env::current_exe()?, false)?;
    let endpoint = stage.endpoint()?;
    let mut running = stage.launch(&endpoint.args())?;
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let stream=endpoint.accept(&running.child).await?;
        let binding=Uuid::new_v4().to_string();
        let id=Uuid::new_v4();
        let now=Instant::now();
        const LIMIT:usize=4096;
        let mut bindings=Bindings::negotiated(2,&["process.duplex.v1","workspace.isolation.v1","session.tools.v1","session.tools.manifest.v1"],LIMIT).map_err(|_|io::ErrorKind::InvalidData)?;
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
