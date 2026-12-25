use aaru_worker::bindings::{Access, Bindings, Error};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use uuid::Uuid;
const CAPS: &[&str] = &[
    "process.duplex.v1",
    "workspace.isolation.v1",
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
