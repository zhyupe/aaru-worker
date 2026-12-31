//! Dedicated session-tool traffic. A channel belongs to exactly one authenticated
//! binding. The host supplies a fresh bounded queue per connection generation.
use crate::{
    PrivateChannel, Request, ToolResult,
    bindings::{Access, Endpoint},
    encode, input,
    recovery::{Journal, Registration},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Reply {
    #[serde(rename = "type")]
    kind: String,
    version: u8,
    binding: String,
    request_id: String,
    result: ToolResult,
}
struct Pending {
    wire: Uuid,
    operation: Option<Uuid>,
    response: oneshot::Sender<ToolResult>,
}
#[derive(Default)]
struct State {
    closed: bool,
    requested: bool,
    calls: HashMap<Uuid, Pending>,
}
#[derive(Clone)]
pub struct Channel(Arc<Inner>);
struct Inner {
    handle: Uuid,
    limit: usize,
    tools: HashMap<String, Access>,
    state: Mutex<State>,
    journal: std::sync::OnceLock<Arc<Mutex<Journal>>>,
    write: tokio::sync::Mutex<()>,
    outbound: mpsc::Sender<Vec<u8>>,
}

fn failure(code: &str) -> ToolResult {
    ToolResult::failure(code, "Session tool unavailable")
}
fn unknown(operation: Option<Uuid>) -> ToolResult {
    let mut result = failure(if operation.is_some() {
        "RESULT_UNKNOWN"
    } else {
        "SESSION_ENDED"
    });
    if let Some(id) = operation {
        result.operation_id = Some(id.to_string());
        result.state = Some("unknown".into());
        result.error.as_mut().unwrap().next_action = Some("operation_status".into());
    }
    result
}
impl Channel {
    pub fn new(
        endpoint: &Endpoint,
        readonly: bool,
        journal: Option<Journal>,
        outbound: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        Self::prepare(endpoint, readonly || journal.is_none(), journal, outbound)
    }
    // A deferred journal cannot send a write until the supervisor has durably
    // admitted this turn and attached its namespace-specific registration file.
    pub fn for_edit(endpoint: &Endpoint, outbound: mpsc::Sender<Vec<u8>>) -> Self {
        Self::prepare(endpoint, false, None, outbound)
    }
    pub fn attach(&self, journal: Journal) -> std::io::Result<()> {
        self.0
            .journal
            .set(Arc::new(Mutex::new(journal)))
            .map_err(|_| std::io::ErrorKind::AlreadyExists.into())
    }
    fn prepare(
        endpoint: &Endpoint,
        readonly: bool,
        journal: Option<Journal>,
        outbound: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        let slot = std::sync::OnceLock::new();
        if let Some(journal) = journal {
            let _ = slot.set(Arc::new(Mutex::new(journal)));
        }
        let tools = endpoint
            .tools()
            .filter(|(_, access)| *access == Access::Read || !readonly)
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        Self(Arc::new(Inner {
            handle: endpoint.handle,
            limit: endpoint.max_bytes,
            tools,
            state: Mutex::default(),
            journal: slot,
            write: tokio::sync::Mutex::new(()),
            outbound,
        }))
    }
    pub fn requested(&self) -> bool {
        self.0.state.lock().unwrap().requested
    }
    pub fn close(&self) {
        let mut state = self.0.state.lock().unwrap();
        state.closed = true;
        state.calls.clear();
    }
    pub fn receive(&self, raw: &[u8]) -> bool {
        if raw.len() > self.0.limit {
            return false;
        }
        let Ok(value) = input::decode(raw) else {
            return false;
        };
        let Ok(reply) = serde_json::from_value::<Reply>(value) else {
            return false;
        };
        if reply.kind != "session.tools.result"
            || reply.version != 1
            || reply.binding != self.0.handle.to_string()
        {
            return false;
        }
        let mut result = reply.result;
        if result.ok == result.error.is_some()
            || (!result.ok && result.data.is_some())
            || result
                .error
                .as_ref()
                .is_some_and(|e| e.code.is_empty() || e.message.is_empty())
            || result.state.as_deref().is_some_and(|s| {
                !matches!(
                    s,
                    "registered"
                        | "queued"
                        | "running"
                        | "succeeded"
                        | "waiting_approval"
                        | "failed"
                        | "cancelled"
                        | "unknown"
                )
            })
        {
            return false;
        }
        let mut state = self.0.state.lock().unwrap();
        let Some((&key, pending)) = state
            .calls
            .iter()
            .find(|(_, p)| p.wire.to_string() == reply.request_id)
        else {
            return false;
        };
        if let Some(id) = pending.operation {
            if result.operation_id.as_deref() != Some(id.to_string().as_str()) {
                return false;
            }
            // The wire ID correlates the reply. No receipt exists for an explicit
            // pre-registration rejection, so the next call needs corrected input.
            if result.state.is_none()
                && result.error.as_ref().is_some_and(|error| {
                    error.retryable && error.next_action.as_deref() == Some("correct_arguments")
                })
            {
                result.operation_id = None;
            }
        } else if result.operation_id.is_some() {
            return false;
        }
        state
            .calls
            .remove(&key)
            .unwrap()
            .response
            .send(result)
            .is_ok()
    }
    fn envelope(&self, id: Uuid, kind: &str) -> Value {
        json!({"type":format!("session.tools.{kind}"),"binding":self.0.handle.to_string(),"requestId":id.to_string(),"version":1})
    }
}

struct Guard(Channel, Uuid);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.cancel(self.1);
    }
}
impl PrivateChannel for Channel {
    fn cancel(&self, call: Uuid) {
        let mut state = self.0.state.lock().unwrap();
        if let Some(p) = state.calls.remove(&call) {
            let mut msg = self.envelope(Uuid::new_v4(), "cancel");
            msg["targetRequestId"] = json!(p.wire.to_string());
            if let Ok(bytes) = encode(&msg, self.0.limit) {
                let _ = self.0.outbound.try_send(bytes);
            }
        }
    }
    async fn request(&self, call: Uuid, request: Request) -> ToolResult {
        {
            let mut state = self.0.state.lock().unwrap();
            state.requested = true;
            if state.closed {
                return failure("SESSION_ENDED");
            }
            if state.calls.len() >= 8 || state.calls.contains_key(&call) {
                return failure("BUSY");
            }
        }
        if call.is_nil() {
            return failure("INVALID_ARGUMENT");
        }
        let wire = Uuid::new_v4();
        let mut operation = None;
        let mut write_guard = None;
        let list = matches!(request, Request::List);
        let mut msg = self.envelope(wire, if list { "list" } else { "call" });
        if let Request::Call { name, arguments } = &request {
            let Some(access) = self.0.tools.get(name) else {
                return failure("FORBIDDEN");
            };
            if name == "operation_status" && *access == Access::Read {
                let Some(id) = arguments
                    .get("operationId")
                    .and_then(Value::as_str)
                    .and_then(|s| Uuid::try_parse(s).ok())
                else {
                    return failure("INVALID_ARGUMENT");
                };
                if arguments.len() != 1 || id.is_nil() {
                    return failure("INVALID_ARGUMENT");
                }
                operation = Some(id);
                msg = self.envelope(wire, "status");
                msg["operationId"] = json!(id.to_string());
            } else {
                // A read filter is never an envelope write ID.
                if arguments.contains_key("operationId")
                    && !(name == "execution_read" && *access == Access::Read)
                {
                    return failure("INVALID_ARGUMENT");
                }
                msg["name"] = json!(name);
                msg["arguments"] = json!(arguments);
                if *access == Access::Write {
                    let Ok(guard) = self.0.write.try_lock() else {
                        return failure("BUSY");
                    };
                    write_guard = Some(guard);
                    msg["operationId"] = json!(Uuid::nil().to_string());
                    if encode(&msg, self.0.limit).is_err() {
                        return ToolResult::too_large(None);
                    }
                    let Some(journal) = self.0.journal.get().cloned() else {
                        return failure("FORBIDDEN");
                    };
                    if self.0.state.lock().unwrap().closed {
                        return failure("SESSION_ENDED");
                    }
                    let registered = tokio::task::spawn_blocking(move || {
                        journal.lock().unwrap().register(call, &request)
                    })
                    .await;
                    let id = match registered {
                        Ok(Ok(Registration::New(id))) => id,
                        Ok(Ok(Registration::Existing(id))) => {
                            msg = self.envelope(wire, "status");
                            id
                        }
                        Ok(Ok(Registration::Conflict)) => return failure("CONFLICT"),
                        _ => return failure("RESULT_UNKNOWN"),
                    };
                    operation = Some(id);
                    msg["operationId"] = json!(id.to_string());
                }
            }
        }
        let Ok(bytes) = encode(&msg, self.0.limit) else {
            return ToolResult::too_large(None);
        };
        let (response, rx) = oneshot::channel();
        {
            let mut state = self.0.state.lock().unwrap();
            if state.closed {
                return unknown(operation);
            }
            if state.calls.len() >= 8 || state.calls.contains_key(&call) {
                return if operation.is_some() {
                    unknown(operation)
                } else {
                    failure("BUSY")
                };
            }
            if self.0.outbound.try_send(bytes).is_err() {
                return unknown(operation);
            }
            state.calls.insert(
                call,
                Pending {
                    wire,
                    operation,
                    response,
                },
            );
        }
        let _guard = Guard(self.clone(), call);
        let mut result = match tokio::time::timeout(Duration::from_secs(30), rx).await {
            Ok(Ok(value)) => value,
            _ => unknown(operation),
        };
        drop(write_guard);
        if list && result.ok {
            let Some(items) = result
                .data
                .as_mut()
                .and_then(|d| d.get_mut("tools"))
                .and_then(Value::as_array_mut)
            else {
                return failure("INVALID_RESULT");
            };
            items.retain(|t| {
                t["name"]
                    .as_str()
                    .is_some_and(|name| self.0.tools.contains_key(name))
            });
        }
        result
    }
}
