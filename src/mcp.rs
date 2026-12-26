use crate::{Client, Mode, PrivateChannel, Request, ToolResult, emit, encode, input};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::{collections::VecDeque, future::poll_fn, io, pin::Pin, task::Poll, time::Duration};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite};
use uuid::Uuid;

const LATEST: &str = "2025-11-25";
const MAX_PENDING: usize = 4;
pub(crate) const MAX_QUEUED: usize = 8;

struct Queued {
    id: Value,
    request: Request,
    deadline: tokio::time::Instant,
}

#[derive(Default)]
struct Protocol {
    version: Option<&'static str>,
    ready: bool,
}

enum Action {
    Ignore,
    Reply(Vec<u8>),
    Cancel(Value),
    Submit(Value, Request),
}

fn valid_id(value: &Value) -> bool {
    value.is_string() || value.is_i64() || value.is_u64()
}

fn rpc_error(id: &Value, code: i32, message: &str, limit: usize) -> io::Result<Action> {
    encode(
        &json!({"jsonrpc":"2.0", "id":id, "error":{"code":code, "message":message}}),
        limit,
    )
    .map(Action::Reply)
}

impl Protocol {
    fn dispatch(&mut self, line: &[u8], limit: usize) -> io::Result<Action> {
        let invalid = || rpc_error(&Value::Null, -32600, "Invalid Request", limit);
        if line.len() > limit {
            return rpc_error(&Value::Null, -32000, "TOO_LARGE", limit);
        }
        let mut envelope = match input::decode(line) {
            Ok(Value::Object(object)) => object,
            Ok(_) => return invalid(),
            Err(_) => return rpc_error(&Value::Null, -32700, "Parse error", limit),
        };
        let Some(Value::String(method)) = envelope.remove("method") else {
            return invalid();
        };
        let id = envelope.remove("id");
        let params = envelope.remove("params");
        if envelope.remove("jsonrpc").as_ref().and_then(Value::as_str) != Some("2.0")
            || !envelope.is_empty()
            || id.as_ref().is_some_and(|value| !valid_id(value))
        {
            return invalid();
        }
        let bad_params = || match &id {
            None => Ok(Action::Ignore),
            Some(id) => rpc_error(id, -32602, "Invalid params", limit),
        };
        let mut params = match params {
            Some(Value::Object(params)) => params,
            None => Map::new(),
            _ => return bad_params(),
        };
        // Protocol metadata (including progress tokens) never reaches a tool.
        if params.remove("_meta").is_some_and(|meta| !meta.is_object()) {
            return bad_params();
        }
        let Some(id) = &id else {
            match method.as_str() {
                "notifications/initialized" if self.version.is_some() && params.is_empty() => {
                    self.ready = true;
                }
                "notifications/cancelled" if self.ready => {
                    if let Some(target) = params.remove("requestId").filter(valid_id)
                        && params.remove("reason").is_none_or(|v| v.is_string())
                        && params.is_empty()
                    {
                        return Ok(Action::Cancel(target));
                    }
                }
                _ => {}
            }
            return Ok(Action::Ignore);
        };
        let response = |result: Value| {
            encode(&json!({"jsonrpc":"2.0","id":id,"result":result}), limit).map(Action::Reply)
        };
        match method.as_str() {
            "initialize" if self.version.is_none() => {
                let Some(Value::String(requested)) = params.remove("protocolVersion") else {
                    return bad_params();
                };
                let Some(Value::Object(info)) = params.remove("clientInfo") else {
                    return bad_params();
                };
                if !info.get("name").is_some_and(Value::is_string)
                    || !info.get("version").is_some_and(Value::is_string)
                    || !params.remove("capabilities").is_some_and(|v| v.is_object())
                    || !params.is_empty()
                {
                    return bad_params();
                }
                let version = match requested.as_str() {
                    "2024-11-05" => "2024-11-05",
                    "2025-03-26" => "2025-03-26",
                    "2025-06-18" => "2025-06-18",
                    _ => LATEST,
                };
                let reply = response(json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name":"aaru", "version": env!("CARGO_PKG_VERSION")}
                }))?;
                self.version = Some(version);
                Ok(reply)
            }
            "initialize" => rpc_error(id, -32600, "Already initialized", limit),
            "ping" if params.is_empty() => response(json!({})),
            "ping" => bad_params(),
            "tools/list" | "tools/call" if !self.ready => {
                rpc_error(id, -32002, "Not initialized", limit)
            }
            "tools/list" if params.is_empty() => Ok(Action::Submit(id.clone(), Request::List)),
            "tools/list" => bad_params(),
            "tools/call" => {
                let Some(Value::String(name)) = params.remove("name") else {
                    return bad_params();
                };
                let arguments = match params.remove("arguments") {
                    None => Map::new(),
                    Some(Value::Object(arguments)) => arguments,
                    _ => return bad_params(),
                };
                if !params.is_empty() {
                    return bad_params();
                }
                match Request::call(name, arguments) {
                    Some(call) => Ok(Action::Submit(id.clone(), call)),
                    None => bad_params(),
                }
            }
            _ => rpc_error(id, -32601, "Method not found", limit),
        }
    }

    fn reply(
        &self,
        id: &Value,
        list: bool,
        mut result: ToolResult,
        limit: usize,
    ) -> io::Result<Vec<u8>> {
        let encoded = if list {
            self.catalog(id, &mut result, limit)
        } else {
            self.call(id, &result, limit)
        };
        if encoded.is_ok() {
            return encoded;
        }
        let mut failure = ToolResult::too_large(result.operation_id);
        if list {
            self.catalog(id, &mut failure, limit)
        } else {
            self.call(id, &failure, limit)
        }
    }

    fn structured(&self) -> bool {
        matches!(self.version, Some("2025-06-18" | LATEST))
    }

    fn catalog(&self, id: &Value, result: &mut ToolResult, limit: usize) -> io::Result<Vec<u8>> {
        if !result.ok {
            return encode(
                &json!({"jsonrpc":"2.0", "id":id, "error":{
                    "code":-32000, "message":"Cannot list session tools", "data":result
                }}),
                limit,
            );
        }
        let Some(Value::Array(mut tools)) = result.data.take().and_then(|mut d| d.remove("tools"))
        else {
            return encode(
                &json!({"jsonrpc":"2.0", "id":id, "error":{
                    "code":-32603, "message":"Invalid tool catalog"
                }}),
                limit,
            );
        };
        if !self.structured() {
            for tool in tools.iter_mut().filter_map(Value::as_object_mut) {
                tool.remove("outputSchema");
                if self.version == Some("2024-11-05") {
                    tool.remove("annotations");
                }
            }
        }
        let mut reply = json!({"jsonrpc":"2.0", "id":id, "result":{}});
        reply["result"]["tools"] = Value::Array(tools);
        encode(&reply, limit)
    }

    fn call(&self, id: &Value, result: &ToolResult, limit: usize) -> io::Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Reply<'a> {
            jsonrpc: &'static str,
            id: &'a Value,
            result: CallResult<'a>,
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct CallResult<'a> {
            is_error: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            structured_content: Option<&'a ToolResult>,
            content: [Text; 1],
        }
        #[derive(Serialize)]
        struct Text {
            r#type: &'static str,
            text: String,
        }
        let text = String::from_utf8(encode(result, limit)?).expect("JSON is UTF-8");
        encode(
            &Reply {
                jsonrpc: "2.0",
                id,
                result: CallResult {
                    is_error: !result.ok,
                    structured_content: self.structured().then_some(result),
                    content: [Text {
                        r#type: "text",
                        text,
                    }],
                },
            },
            limit,
        )
    }
}

// Keep at most a CR and an over-limit byte. The buffer survives an interrupted
// read when a channel response wins select!, even in the middle of a line.
async fn read_line(
    input: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
    limit: usize,
) -> io::Result<bool> {
    loop {
        let chunk = input.fill_buf().await?;
        if chunk.is_empty() {
            return if line.is_empty() {
                Ok(false)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        let newline = chunk.iter().position(|&b| b == b'\n');
        let len = newline.unwrap_or(chunk.len());
        // Allow a CRLF terminator as well as LF; neither counts as payload.
        line.extend_from_slice(&chunk[..len.min(limit + 2 - line.len())]);
        input.consume(len + usize::from(newline.is_some()));
        if newline.is_some() {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(true);
        }
    }
}

struct Pending<'a, C: PrivateChannel, F> {
    id: Value,
    list: bool,
    cancel: Option<(&'a C, Uuid)>,
    response: Pin<Box<F>>,
}

impl<C: PrivateChannel, F> Pending<'_, C, F> {
    fn cancel(&mut self) {
        if let Some((channel, id)) = self.cancel.take() {
            channel.cancel(id);
        }
    }
}

impl<C: PrivateChannel, F> Drop for Pending<'_, C, F> {
    fn drop(&mut self) {
        self.cancel();
    }
}

async fn completed<C: PrivateChannel, F: Future<Output = ToolResult>>(
    pending: &mut [Pending<'_, C, F>],
) -> (usize, ToolResult) {
    poll_fn(|cx| {
        for (index, item) in pending.iter_mut().enumerate() {
            if let Poll::Ready(result) = item.response.as_mut().poll(cx) {
                return Poll::Ready((index, result));
            }
        }
        Poll::Pending
    })
    .await
}

impl<C: PrivateChannel> Client<C> {
    /// Serve newline-delimited MCP over the supplied stdio streams. Dropping
    /// the bridge (including EOF) signals all outstanding client calls.
    pub async fn mcp(
        &self,
        mut input: impl AsyncBufRead + Unpin,
        mut output: impl AsyncWrite + Unpin,
    ) -> io::Result<()> {
        if self.mode != Mode::Mcp {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut protocol = Protocol::default();
        let mut pending = Vec::new();
        let mut queue = VecDeque::<Queued>::new();
        let mut line = Vec::new();
        loop {
            // Queue raw requests only. Authorization, write locking and operation
            // registration still happen exclusively in the private channel.
            let deadline = queue.front().map(|q| q.deadline);
            if let Some(at) = deadline {
                if at <= tokio::time::Instant::now() {
                    let q = queue.pop_front().unwrap();
                    let busy = ToolResult::failure("BUSY", "Session tool queue timed out");
                    let bytes = protocol.reply(
                        &q.id,
                        matches!(q.request, Request::List),
                        busy,
                        self.limit,
                    )?;
                    emit(&mut output, &bytes).await?;
                    continue;
                }
                if pending.len() < MAX_PENDING {
                    let Queued { id, request, .. } = queue.pop_front().unwrap();
                    let call_id = Uuid::new_v4();
                    pending.push(Pending {
                        id,
                        list: matches!(request, Request::List),
                        cancel: Some((&self.channel, call_id)),
                        response: Box::pin(self.channel.request(call_id, request)),
                    });
                }
            }
            let action = tokio::select! {
                biased;
                (index, result) = completed(&mut pending), if !pending.is_empty() => {
                    let mut call = pending.swap_remove(index);
                    call.cancel = None;
                    Action::Reply(protocol.reply(&call.id, call.list, result, self.limit)?)
                }
                _ = async { tokio::time::sleep_until(deadline.unwrap()).await }, if !queue.is_empty() => continue,
                read = read_line(&mut input, &mut line, self.limit) => {
                    if !read? { return Ok(()); }
                    let action = protocol.dispatch(&line, self.limit)?;
                    line.clear();
                    action
                }
            };
            match action {
                Action::Ignore => {}
                Action::Reply(bytes) => emit(&mut output, &bytes).await?,
                Action::Cancel(id) => {
                    if let Some(call) = pending.iter_mut().find(|call| call.id == id) {
                        call.cancel();
                    } else if let Some(index) = queue.iter().position(|q| q.id == id) {
                        let q = queue.remove(index).unwrap();
                        let result = ToolResult::failure("CANCELLED", "Cancelled");
                        let bytes = protocol.reply(
                            &id,
                            matches!(q.request, Request::List),
                            result,
                            self.limit,
                        )?;
                        emit(&mut output, &bytes).await?;
                    }
                }
                Action::Submit(id, request) => {
                    let list = matches!(request, Request::List);
                    if pending.iter().any(|call| call.id == id) || queue.iter().any(|q| q.id == id)
                    {
                        let error = encode(
                            &json!({"jsonrpc":"2.0","id":null,"error":{
                                "code":-32600,"message":"Duplicate request ID"
                            }}),
                            self.limit,
                        )?;
                        emit(&mut output, &error).await?;
                    } else if queue.len() >= MAX_QUEUED {
                        let busy = ToolResult::failure("BUSY", "Too many session tool requests");
                        let bytes = protocol.reply(&id, list, busy, self.limit)?;
                        emit(&mut output, &bytes).await?;
                    } else {
                        queue.push_back(Queued {
                            id,
                            request,
                            deadline: tokio::time::Instant::now() + Duration::from_secs(30),
                        });
                    }
                }
            }
        }
    }
}
