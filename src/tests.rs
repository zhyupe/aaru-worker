use super::*;
use recovery::{Journal, Registration};
use serde_json::json;
use skills::{MAX_SKILL_BYTES, SkillError, SkillReader};
use std::{
    collections::VecDeque,
    ffi::OsString,
    fs::{self, File},
    path::Path,
    process::ExitCode,
    sync::Mutex,
};

// Exercise the byte adapters without inventing a session runner. No call is
// answered unless the test supplies a specific server response.
#[derive(Default)]
struct Channel {
    replies: Mutex<VecDeque<Value>>,
    requests: Mutex<Vec<(Uuid, Request)>>,
    cancellations: Mutex<Vec<Uuid>>,
}

impl PrivateChannel for Channel {
    async fn request(&self, id: Uuid, request: Request) -> ToolResult {
        self.requests.lock().unwrap().push((id, request));
        let reply = self.replies.lock().unwrap().pop_front();
        match reply {
            Some(reply) => serde_json::from_value(reply).unwrap(),
            None => {
                std::future::poll_fn(|_| {
                    if self.cancellations.lock().unwrap().contains(&id) {
                        std::task::Poll::Ready(ToolResult::failure("CANCELLED", "Cancelled"))
                    } else {
                        std::task::Poll::Pending
                    }
                })
                .await
            }
        }
    }

    fn cancel(&self, id: Uuid) {
        self.cancellations.lock().unwrap().push(id);
    }
}

fn client(mode: Mode, limit: usize, replies: impl IntoIterator<Item = Value>) -> Client<Channel> {
    let channel = Channel::default();
    channel.replies.lock().unwrap().extend(replies);
    Client::new(channel, mode, limit)
}

fn initialize(version: &str) -> String {
    let init = json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{
        "protocolVersion":version, "clientInfo":{"name":"test","version":"1"}, "capabilities":{}
    }});
    format!("{init}\n{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}\n")
}

async fn mcp(client: &Client<Channel>, input: &[u8]) -> Vec<Value> {
    let mut output = Vec::new();
    client.mcp(input, &mut output).await.unwrap();
    std::str::from_utf8(&output)
        .unwrap()
        .lines()
        .map(|line| {
            assert!(line.len() <= client.limit);
            serde_json::from_str(line).unwrap()
        })
        .collect()
}

async fn cli(client: &Client<Channel>, args: &[&str], input: &[u8]) -> (ExitCode, Value) {
    let mut output = Vec::new();
    let args: Vec<_> = args.iter().copied().map(OsString::from).collect();
    let code = client.cli(&args, input, &mut output).await.unwrap();
    assert!(output.len() <= client.limit + 1);
    (code, serde_json::from_slice(&output).unwrap())
}

#[tokio::test]
async fn cli_and_mcp_preserve_the_same_receipt_and_failure() {
    let catalog = json!({"ok":true,"data":{"tools":[{
        "name":"task_read", "inputSchema":{"type":"object"}, "outputSchema":{"type":"object"},
        "annotations":{"readOnlyHint":true}
    }]}});
    let receipt = json!({"ok":true,"operationId":Uuid::new_v4().to_string(),
        "state":"waiting_approval","data":{"endTurn":true}});
    let unknown = json!({"ok":false,"operationId":Uuid::new_v4().to_string(),"state":"unknown",
        "error":{"code":"RESULT_UNKNOWN","message":"未确认\ncheck receipt", "retryable":false,
            "nextAction":"operation_status"}});
    let results = [catalog.clone(), receipt.clone(), unknown.clone()];
    let bridge = client(Mode::Mcp, 4096, results.clone());
    let input = initialize("2025-06-18")
        + r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":"register","method":"tools/call","params":{"name":"request_approval","arguments":{"summary":"x","scope":"other","operations":["review"]}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"return_to_sender","arguments":{"goal":"result"}}}
"#;
    let replies = mcp(&bridge, input.as_bytes()).await;
    assert_eq!(replies.len(), 4);
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "aaru");
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(replies[1]["result"], catalog["data"]);
    assert_eq!(replies[2]["id"], "register");
    for (reply, expected) in replies[2..].iter().zip([&receipt, &unknown]) {
        let result = &reply["result"];
        assert_eq!(&result["structuredContent"], expected);
        assert_eq!(result["isError"], expected["ok"] == false);
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(&serde_json::from_str::<Value>(text).unwrap(), expected);
    }
    let terminal = client(Mode::Cli, 4096, results);
    assert_eq!(
        cli(&terminal, &["list"], b"{}").await,
        (ExitCode::SUCCESS, catalog)
    );
    let approval = br#"{"summary":"x","scope":"other","operations":["review"]}"#;
    assert_eq!(
        cli(&terminal, &["call", "request_approval"], approval).await,
        (ExitCode::SUCCESS, receipt)
    );
    assert_eq!(
        cli(
            &terminal,
            &["call", "return_to_sender"],
            br#"{"goal":"result"}"#
        )
        .await,
        (ExitCode::FAILURE, unknown)
    );
}

#[tokio::test]
async fn legacy_clients_receive_only_the_fields_for_their_protocol() {
    let catalog = json!({"ok":true,"data":{"tools":[{"name":"task_read",
        "annotations":{"readOnlyHint":true},"inputSchema":{},"outputSchema":{}}]}});
    let result =
        json!({"ok":false,"error":{"code":"FORBIDDEN","message":"Denied","retryable":false}});
    let bridge = client(Mode::Mcp, 1024, [catalog, result.clone()]);
    let input = initialize("2024-11-05")
        + r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"task_read"}}
"#;
    let replies = mcp(&bridge, input.as_bytes()).await;
    let tool = &replies[1]["result"]["tools"][0];
    assert_eq!(tool, &json!({"name":"task_read","inputSchema":{}}));
    let reply = &replies[2]["result"];
    assert!(reply.get("structuredContent").is_none());
    let text = reply["content"][0]["text"].as_str().unwrap();
    assert_eq!(serde_json::from_str::<Value>(text).unwrap(), result);
}

#[tokio::test]
async fn mcp_rejects_invalid_envelopes_and_negotiates_without_forwarding() {
    let bridge = client(Mode::Mcp, 512, []);
    let mut input = b"{\xff}\n[]\n".to_vec();
    input.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}
{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":3,"method":"rpc/execute"}
"#,
    );
    input.extend_from_slice(initialize("unsupported").as_bytes());
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"task_read","arguments":[]}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"task_read","sessionId":"spoof"}}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"task_read"}}
"#);
    input.extend_from_slice("界".repeat(171).as_bytes());
    input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
    let replies = mcp(&bridge, &input).await;
    let codes: Vec<_> = replies
        .iter()
        .filter_map(|r| r["error"]["code"].as_i64())
        .collect();
    assert_eq!(
        codes,
        [
            -32700, -32600, -32002, -32602, -32601, -32602, -32602, -32000
        ]
    );
    assert_eq!(replies[5]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(replies.last().unwrap()["result"], json!({}));
    assert!(bridge.channel.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cancellation_targets_only_the_inflight_client_call_even_at_capacity() {
    let bridge = client(Mode::Mcp, 1024, []);
    let mut input = initialize("2025-11-25");
    let overflow = 6 + mcp::MAX_QUEUED;
    for id in 2..=overflow {
        input += &format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"task_read\"}}}}\n"
        );
    }
    input += r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"3"}}
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}
"#;
    let replies = mcp(&bridge, input.as_bytes()).await;
    assert_eq!(replies.len(), 5);
    assert_eq!(replies[1]["id"], overflow);
    let busy = &replies[1]["result"]["structuredContent"]["error"];
    assert_eq!(busy["code"], "BUSY");
    assert_eq!(busy["retryable"], true);
    assert_eq!(replies[2]["error"]["code"], -32600);
    for (reply, id) in replies[3..].iter().zip([7, 3]) {
        assert_eq!(reply["id"], id);
        assert_eq!(
            reply["result"]["structuredContent"]["error"]["code"],
            "CANCELLED"
        );
    }
    let requests = bridge.channel.requests.lock().unwrap();
    let cancelled = bridge.channel.cancellations.lock().unwrap();
    assert_eq!(cancelled[0], requests[1].0);
    assert_eq!(cancelled.len(), 5); // The fifth request took the freed slot before EOF.
    assert_eq!(requests.len(), 5);
    assert!(requests.iter().all(|(id, _)| cancelled.contains(id)));
}

#[tokio::test]
async fn result_expansion_never_truncates_or_loses_a_receipt() {
    let id = Uuid::new_v4().to_string();
    let large = json!({"ok":true,"operationId":id,"data":{"body":"界".repeat(100)}});
    let bridge = client(Mode::Mcp, 512, [large]);
    let input = initialize("2025-11-25")
        + r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"task_read"}}
"#;
    let replies = mcp(&bridge, input.as_bytes()).await;
    let result = &replies[1]["result"]["structuredContent"];
    assert_eq!(result["operationId"], id);
    assert_eq!(result["error"]["code"], "TOO_LARGE");
    assert_eq!(result["error"]["nextAction"], "operation_status");
    assert_eq!(result["error"]["retryable"], false);
}

#[tokio::test]
async fn cli_requires_one_bounded_object_and_cannot_change_channels() {
    let terminal = client(Mode::Cli, 256, [json!({"ok":true})]);
    let args = &["call", "return_to_sender"];
    for data in [
        b"".as_slice(),
        b"[]",
        b"{}{}",
        b"{\"goal\":\"\xff\"}",
        br#"{"goal":"a","go\u0061l":"b"}"#,
        br#"{"sessionId":"spoof"}"#,
        br#"{"operationId":"override"}"#,
        br#"{"url":"local"}"#,
    ] {
        let (status, result) = cli(&terminal, args, data).await;
        assert_eq!(status, ExitCode::FAILURE);
        assert_eq!(result["error"]["code"], "INVALID_ARGUMENT");
    }
    for args in [
        &["call", "--url"][..],
        &["list", "--token", "secret"],
        &["call", "../tool"],
        &["call", "task_read", "--sessionId"],
        &["rpc"],
    ] {
        let (status, result) = cli(&terminal, args, b"{}").await;
        assert_eq!(status, ExitCode::FAILURE);
        assert!(!result.to_string().contains("secret"));
    }
    let exact = format!("{{\"goal\":\"{}xx\"}}", "界".repeat(81));
    assert_eq!(exact.len(), 256);
    let (_, large) = cli(&terminal, args, format!("{exact} ").as_bytes()).await;
    assert_eq!(large["error"]["code"], "TOO_LARGE");
    assert!(terminal.channel.requests.lock().unwrap().is_empty());
    assert_eq!(
        cli(&terminal, args, exact.as_bytes()).await.0,
        ExitCode::SUCCESS
    );
    let error = terminal.mcp(&b""[..], &mut Vec::new()).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    let bridge = client(Mode::Mcp, 512, []);
    assert_eq!(
        cli(&bridge, &["list"], b"{}").await.1["error"]["code"],
        "FORBIDDEN"
    );
    assert!(bridge.channel.requests.lock().unwrap().is_empty());
}

fn journal_scope(turn: Uuid) -> crate::recovery::Scope<'static> {
    crate::recovery::Scope {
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
#[test]
fn recovery_survives_reopen_but_rejects_foreign_torn_or_conflicting_records() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let turn = Uuid::new_v4();
    let call = Uuid::new_v4();
    let request = |goal: &str| Request::Call {
        name: "return_to_sender".into(),
        arguments: Map::from_iter([("goal".into(), Value::from(goal))]),
    };
    let write = request("private goal content");
    let mut journal = Journal::open(file.reopen().unwrap(), journal_scope(turn)).unwrap();
    let Registration::New(id) = journal.register(call, &write).unwrap() else {
        panic!()
    };
    assert_ne!(id, call);
    drop(journal);
    let scope = journal_scope(turn);
    for changed in [
        crate::recovery::Scope {
            generation: 3,
            ..scope
        },
        crate::recovery::Scope {
            namespace: "plugin",
            ..scope
        },
        crate::recovery::Scope {
            task: "other",
            ..scope
        },
    ] {
        assert!(Journal::open(file.reopen().unwrap(), changed).is_err());
    }
    let bytes = fs::read(file.path()).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("private goal content"));
    assert!(Journal::open(file.reopen().unwrap(), journal_scope(Uuid::new_v4())).is_err());
    let mut journal = Journal::open(file.reopen().unwrap(), journal_scope(turn)).unwrap();
    assert_eq!(journal.operation_ids().collect::<Vec<_>>(), [id]);
    assert_eq!(
        journal.register(call, &write).unwrap(),
        Registration::Existing(id)
    );
    assert_eq!(
        journal.register(call, &request("different")).unwrap(),
        Registration::Conflict
    );
    drop(journal);
    file.as_file().set_len(bytes.len() as u64 - 1).unwrap();
    assert!(Journal::open(file.reopen().unwrap(), journal_scope(turn)).is_err());
}

#[cfg(unix)]
#[test]
fn failed_persistence_cannot_issue_an_operation_id() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let read_only = File::open(file.path()).unwrap();
    let mut journal = Journal::open(read_only, journal_scope(Uuid::new_v4())).unwrap();
    let write = Request::Call {
        name: "request_approval".into(),
        arguments: Map::from_iter([("summary".into(), json!("request"))]),
    };
    assert!(journal.register(Uuid::new_v4(), &write).is_err());
    assert!(journal.register(Uuid::new_v4(), &write).is_err());
    assert_eq!(journal.operation_ids().next(), None);
}

fn root(path: &Path) -> File {
    let mut options = fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    }
    options.read(true).open(path).unwrap()
}

#[test]
fn skills_pin_the_approved_root_entry_content_and_utf8_byte_limit() {
    let dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let path = dir.path().join("SKILL.md");
    let content = "é".repeat(MAX_SKILL_BYTES / 2);
    fs::write(&path, &content).unwrap();
    let mut skills = SkillReader::default();
    let authorize = |skills: &mut SkillReader, id, base: &Path| {
        skills.authorize(id, root(base), "SKILL.md", File::open(&path).unwrap())
    };
    assert_eq!(
        authorize(&mut skills, "../a", dir.path()),
        Err(SkillError::Unavailable)
    );
    assert_eq!(
        authorize(&mut skills, "a", other.path()),
        Err(SkillError::Unavailable)
    );
    authorize(&mut skills, "a", dir.path()).unwrap();
    assert_eq!(skills.read("a").unwrap(), content);
    assert_eq!(skills.read("SKILL.md"), Err(SkillError::Unavailable));
    fs::write(&path, b"changed").unwrap();
    assert_eq!(skills.read("a"), Err(SkillError::Unavailable));
    fs::write(&path, [0xff]).unwrap();
    assert_eq!(
        authorize(&mut skills, "b", dir.path()),
        Err(SkillError::InvalidUtf8)
    );
    fs::write(&path, format!("{content}x")).unwrap();
    assert_eq!(
        authorize(&mut skills, "c", dir.path()),
        Err(SkillError::TooLarge)
    );
    fs::write(&path, &content).unwrap();
    fs::rename(&path, dir.path().join("old.md")).unwrap();
    fs::write(&path, &content).unwrap();
    assert_eq!(skills.read("a"), Err(SkillError::Unavailable));
}

#[cfg(unix)]
#[test]
fn skill_handles_do_not_authorize_symlinks_or_devices() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("real.md"), b"data").unwrap();
    let link = dir.path().join("SKILL.md");
    std::os::unix::fs::symlink("real.md", &link).unwrap();
    let mut skills = SkillReader::default();
    let result = skills.authorize("a", root(dir.path()), "SKILL.md", File::open(link).unwrap());
    assert_eq!(result, Err(SkillError::Unavailable));
    let result = skills.authorize(
        "b",
        root(Path::new("/dev")),
        "null",
        File::open("/dev/null").unwrap(),
    );
    assert_eq!(result, Err(SkillError::Unavailable));
}

#[tokio::test]
async fn business_targets_survive_both_transports_without_changing_caller_identity() {
    let id = Uuid::new_v4().to_string();
    for (name, args) in [
        (
            "request_repository",
            json!({"repo":"matcha-overlay","url":"https://github.com/thewakingsands/matcha-overlay.git","operation":{"kind":"clone","baseBranch":"master"}}),
        ),
        (
            "link_document",
            json!({"url":"https://example.org/document"}),
        ),
        (
            "execution_read",
            json!({"sessionId":id,"nodeId":id,"turnId":id,"operationId":id}),
        ),
        ("route_to_task", json!({"taskId":id})),
        ("operation_status", json!({"operationId":id})),
    ] {
        let success = json!({"ok":true,"data":{}});
        let bridge = client(Mode::Mcp, 4096, [success.clone()]);
        let terminal = client(Mode::Cli, 4096, [success]);
        let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}});
        let input = format!("{}{call}\n", initialize("2025-06-18"));
        let replies = mcp(&bridge, input.as_bytes()).await;
        assert_eq!(replies[1]["result"]["structuredContent"]["ok"], true);
        assert_eq!(
            cli(&terminal, &["call", name], args.to_string().as_bytes())
                .await
                .0,
            ExitCode::SUCCESS
        );
        for c in [bridge, terminal] {
            let requests = c.channel.requests.lock().unwrap();
            assert!(
                matches!(&requests[0].1,Request::Call{name:n,arguments:a} if n==name && args.as_object()==Some(a))
            );
        }
    }
    for name in [
        "request_repository",
        "link_document",
        "execution_read",
        "route_to_task",
        "task_read",
    ] {
        for key in [
            "token",
            "sessionId",
            "role",
            "binding",
            "operationId",
            "nodeId",
            "taskId",
            "secret",
            "callbackUrl",
            "_meta",
        ] {
            if name == "execution_read" && matches!(key, "sessionId" | "operationId" | "nodeId")
                || name == "route_to_task" && key == "taskId"
            {
                continue;
            }
            assert!(
                Request::call(name.into(), Map::from_iter([(key.into(), json!(id))])).is_none()
            );
        }
    }
}
