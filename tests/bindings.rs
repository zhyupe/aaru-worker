use aaru_worker::bindings::{Access, Bindings, Error};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use uuid::Uuid;
const CAPS: &[&str] = &[
    "process.duplex.v1",
    "workspace.native.v1",
    "session.tools.v1",
    "session.tools.manifest.v1",
    "session.tools.namespaces.v1",
];
fn frame(id: Uuid, handle: Uuid) -> Value {
    json!({"type":"session.tools.bind","version":1,"requestId":Uuid::new_v4().to_string(),"binding":handle.to_string(),"executionRequestId":id.to_string(),"maxBytes":4096,"mode":"mcp","tools":[{"name":"lookup","access":"read"}]})
}
#[test]
fn instances_with_the_same_tool_are_independent() {
    let now = Instant::now();
    let mut b = Bindings::negotiated(2, CAPS, 4096).unwrap();
    let id = Uuid::new_v4();
    let mut list = Vec::new();
    for ns in ["aaru", "notes-1", "notes-2"] {
        let handle = Uuid::new_v4();
        let mut msg = frame(id, handle);
        msg["namespace"] = json!(ns);
        if ns == "notes-2" {
            msg["tools"][0]["access"] = json!("write")
        }
        b.bind(msg.to_string().as_bytes(), now, |_| panic!())
            .unwrap();
        list.push((ns.to_owned(), handle));
    }
    b.start(id, Some(&list), false, now).unwrap();
    assert_eq!(b.start(id, Some(&list), false, now), Err(Error::Expired));
    b.revoke(list[1].1).unwrap();
    assert!(b.endpoint(id, "notes-1").is_none());
    assert_eq!(
        b.endpoint(id, "aaru").unwrap().authorize("lookup", true),
        Ok(Access::Read)
    );
    let plugin = b.endpoint(id, "notes-2").unwrap();
    assert_eq!(plugin.authorize("lookup", false), Ok(Access::Write));
    assert_eq!(plugin.authorize("lookup", true), Err(Error::Forbidden));
    assert_eq!(plugin.authorize("unknown", false), Err(Error::Forbidden));
    b.close(id);
    assert!(b.endpoint(id, "aaru").is_none());
}
#[test]
fn reconciliation_never_becomes_execution() {
    let mut b = Bindings::negotiated(2, CAPS, 4096).unwrap();
    let now = Instant::now();
    let operation = Uuid::new_v4();
    for known in [true, false] {
        let id = Uuid::new_v4();
        let handle = Uuid::new_v4();
        let mut msg = frame(id, handle);
        msg["mode"] = json!("reconcile");
        msg.as_object_mut().unwrap().remove("tools");
        let result = b.bind(msg.to_string().as_bytes(), now, |key| {
            assert_eq!(key, id);
            known.then(|| [operation].into())
        });
        assert_eq!(result.is_ok(), known);
        assert_eq!(b.permitted_status(handle, operation), known);
        assert!(!b.permitted_status(handle, Uuid::new_v4()));
        assert_eq!(b.start(id, None, false, now), Err(Error::Expired));
        b.revoke(handle).unwrap();
        assert!(!b.permitted_status(handle, operation));
    }
}
#[test]
fn extension_gates_and_expiry() {
    let now = Instant::now();
    for n in 0..4 {
        assert!(Bindings::negotiated(2, &CAPS[..n], 4096).is_err());
    }
    assert!(Bindings::negotiated(1, CAPS, 4096).is_err());
    for mode in ["cli", "mcp", "reconcile"] {
        let id = Uuid::new_v4();
        let mut b = Bindings::negotiated(2, &CAPS[..4], 4096).unwrap();
        let mut request = frame(id, Uuid::new_v4());
        request["mode"] = json!(mode);
        request["namespace"] = json!("plugin");
        assert!(
            b.bind(request.to_string().as_bytes(), now, |_| panic!())
                .is_err()
        );
        assert_eq!(b.start(id, None, false, now), Err(Error::Expired));
    }
    let mut b = Bindings::negotiated(2, CAPS, 4096).unwrap();
    let id = Uuid::new_v4();
    b.bind(
        frame(id, Uuid::new_v4()).to_string().as_bytes(),
        now,
        |_| panic!(),
    )
    .unwrap();
    assert_eq!(
        b.start(id, None, false, now + Duration::from_secs(10)),
        Err(Error::Expired)
    );
}
use aaru_worker::{PrivateChannel, Request, recovery::Journal, tool_channel::Channel};
use tokio::sync::mpsc;

fn journal_scope(turn: Uuid) -> aaru_worker::recovery::Scope<'static> {
    aaru_worker::recovery::Scope {
        node: "local",
        project: "project",
        task: "task",
        session: Uuid::from_u128(3),
        generation: 2,
        turn,
        execution: Uuid::from_u128(4),
        namespace: "aaru",
    }
}
fn channel(writes: bool) -> (Channel, mpsc::Receiver<Vec<u8>>) {
    let now = Instant::now();
    let mut b = Bindings::negotiated(2, CAPS, 4096).unwrap();
    let id = Uuid::new_v4();
    let mut f = frame(id, Uuid::new_v4());
    f["tools"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"execution_read","access":"read"}));
    if writes {
        f["tools"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"apply","access":"write"}));
    }
    b.bind(f.to_string().as_bytes(), now, |_| None).unwrap();
    b.start(id, None, !writes, now).unwrap();
    let (tx, rx) = mpsc::channel(16);
    let journal = writes.then(|| {
        let file = tempfile::NamedTempFile::new().unwrap();
        Journal::open(file.reopen().unwrap(), journal_scope(id)).unwrap()
    });
    (
        Channel::new(b.endpoint(id, "aaru").unwrap(), !writes, journal, tx),
        rx,
    )
}
async fn next(rx: &mut mpsc::Receiver<Vec<u8>>) -> Value {
    let bytes = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
fn write() -> Request {
    Request::Call {
        name: "apply".into(),
        arguments: serde_json::Map::new(),
    }
}
fn response(req: &Value, result: Value) -> Value {
    json!({"version":1,"type":"session.tools.result","requestId":req["requestId"],"binding":req["binding"],"result":result})
}

#[tokio::test]
async fn pre_registration_rejections_do_not_advertise_a_receipt() {
    let (ch, mut rx) = channel(true);
    let send = |ch: Channel| tokio::spawn(async move { ch.request(Uuid::new_v4(), write()).await });
    let attempt = send(ch.clone());
    let frame = next(&mut rx).await;
    let error = json!({"code":"HANDOFF_REF_MISMATCH","message":"Use a full SHA","retryable":true,
        "field":"resources[0].ref","nextAction":"correct_arguments"});
    let mut reply = response(&frame, json!({"ok":false,"error":error}));
    assert!(!ch.receive(reply.to_string().as_bytes()));
    reply["result"]["operationId"] = frame["operationId"].clone();
    assert!(ch.receive(reply.to_string().as_bytes()));
    let result = attempt.await.unwrap();
    assert!(result.operation_id.is_none());
    assert_eq!(serde_json::to_value(result.error).unwrap(), error);
    let retry = send(ch.clone());
    let next_call = next(&mut rx).await;
    assert_eq!(next_call["type"], "session.tools.call");
    assert_ne!(next_call["operationId"], frame["operationId"]);
    let receipt = response(
        &next_call,
        json!({"ok":true,"operationId":next_call["operationId"],"state":"registered"}),
    );
    assert!(ch.receive(receipt.to_string().as_bytes()));
    assert_eq!(
        retry.await.unwrap().operation_id.as_deref(),
        next_call["operationId"].as_str()
    );
}

#[tokio::test]
async fn lost_write_response_allows_only_the_original_status_query() {
    let (ch, mut rx) = channel(true);
    let call = Uuid::new_v4();
    let send = |ch: Channel| tokio::spawn(async move { ch.request(call, write()).await });
    let first = send(ch.clone());
    let frame = next(&mut rx).await;
    assert_eq!(frame["type"], "session.tools.call");
    assert_ne!(frame["operationId"], frame["requestId"]);
    let wrong = response(
        &frame,
        json!({"ok":true,"operationId":Uuid::new_v4().to_string()}),
    );
    assert!(!ch.receive(wrong.to_string().as_bytes()));
    ch.cancel(call);
    let cancel = next(&mut rx).await;
    assert_eq!(cancel["targetRequestId"], frame["requestId"]);
    let result = first.await.unwrap();
    assert_eq!(result.state.as_deref(), Some("unknown"));
    assert_eq!(
        result.operation_id.as_deref(),
        frame["operationId"].as_str()
    );
    let retry = send(ch.clone());
    let status = next(&mut rx).await;
    assert_eq!(status["type"], "session.tools.status");
    assert_eq!(status["operationId"], frame["operationId"]);
    assert_ne!(status["requestId"], frame["requestId"]);
    let reply = response(
        &status,
        json!({"ok":true,"operationId":frame["operationId"],"state":"registered"}),
    )
    .to_string();
    assert!(ch.receive(reply.as_bytes()));
    assert!(!ch.receive(reply.as_bytes()));
    assert!(retry.await.unwrap().ok);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn cross_binding_replies_and_unlisted_tools_are_rejected() {
    let (ch, mut rx) = channel(false);
    assert!(!ch.request(Uuid::new_v4(), write()).await.ok);
    assert!(rx.try_recv().is_err());
    let task = tokio::spawn({
        let ch = ch.clone();
        async move { ch.request(Uuid::new_v4(), Request::List).await }
    });
    let list = next(&mut rx).await;
    let result = response(
        &list,
        json!({"ok":true,"data":{"tools":[{"name":"apply"},{"name":"lookup"}]}}),
    );
    let mut wrong = result.clone();
    wrong["binding"] = json!(Uuid::new_v4().to_string());
    assert!(!ch.receive(wrong.to_string().as_bytes()));
    assert!(ch.receive(result.to_string().as_bytes()));
    assert_eq!(
        task.await.unwrap().data.unwrap()["tools"],
        json!([{"name":"lookup"}])
    );
    ch.close();
    assert!(!ch.request(Uuid::new_v4(), Request::List).await.ok);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn execution_filter_does_not_become_a_write_or_status_request() {
    let (ch, mut rx) = channel(false);
    let id = Uuid::new_v4().to_string();
    let args = json!({"operationId":id,"sessionId":Uuid::new_v4().to_string()});
    let req = Request::Call {
        name: "execution_read".into(),
        arguments: args.as_object().unwrap().clone(),
    };
    let sender = ch.clone();
    let work = tokio::spawn(async move { sender.request(Uuid::new_v4(), req).await });
    let msg = next(&mut rx).await;
    assert_eq!(msg["type"], "session.tools.call");
    assert_eq!(msg["arguments"], args);
    assert!(msg.get("operationId").is_none());
    assert!(
        ch.receive(
            response(&msg, json!({"ok":true,"data":{}}))
                .to_string()
                .as_bytes()
        )
    );
    assert!(work.await.unwrap().ok);
}
