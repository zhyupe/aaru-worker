mod negotiation;

use super::{MAX_CONTROL, MAX_FRAME};
use crate::Session;
use serde_json::{Value, json, to_vec};

const ID: &str = "ABCD1234-1234-4ABC-ACDE-ABCD12345678";
const SESSION: &str = "12345678-1234-7123-8123-123456789012";

fn scope() -> Value {
    json!({"projectId":"p", "taskId":"task-1", "profileId":"profile_2"})
}

fn repo() -> Value {
    json!({"repoSlug":"repo-1", "sourceDir":"C:\\repos\\one", "baseBranch":"main", "read":true})
}

fn plan() -> Value {
    json!({"scope":scope(), "workspaceDir":"/work", "repos":[repo()], "branch":"feature/one"})
}

fn run() -> Value {
    json!({
        "type":"session.run", "id":ID, "sessionId":SESSION, "plan":plan(), "prompt":"private",
        "turn":{"adapterKind":"claude", "writeMode":"readonly"}
    })
}

fn reply(input: &Value) -> Value {
    let output = Session::new()
        .receive(&to_vec(input).unwrap())
        .unwrap()
        .unwrap();
    serde_json::from_slice(&output).unwrap()
}

fn task_error(input: &Value, status: u16) {
    let (code, message) = match status {
        400 => ("INVALID_WORKER_TASK", "Worker 任务请求不符合固定模板"),
        403 => ("WORKER_SCOPE_FORBIDDEN", "Worker 所有者未授权此任务"),
        410 => (
            "MANAGED_GIT_RETIRED",
            "受管 Git 写入已停用，请先核实已有结果，不要重试",
        ),
        _ => panic!("unexpected task status"),
    };
    assert_eq!(
        reply(input),
        json!({
            "type":"task.error", "id":input["id"], "status":status, "code":code, "message":message
        })
    );
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn recovery_never_holds_the_control_thread_behind_a_busy_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir(&work).unwrap();
    let state = dir.path().join("state");
    let cfg = crate::identity::execution_in(None, Some(&work), "stdio", &state).unwrap();
    let lookup = json!({"turnId":ID,"sessionId":SESSION,"after":0});
    let query = to_vec(&json!({"type":"turn.recover","id":ID,"lookup":lookup})).unwrap();
    let initial = serde_json::from_value(lookup).unwrap();
    cfg.coordinator()
        .unwrap()
        .recover(&cfg.records, &cfg.node_id, &initial)
        .unwrap();
    let path = std::fs::read_dir(state.join("workers/ledger"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let db = rusqlite::Connection::open(path.join("turns.sqlite")).unwrap();
    let mut s = Session::new();
    s.executor.config = Some(std::sync::Arc::new(cfg));
    s.executor.execution_v2 = true;
    s.executor.turn_recovery = true;
    db.execute_batch("BEGIN EXCLUSIVE").unwrap();
    assert!(s.receive(&query).unwrap().is_none());
    let ping = s.receive(br#"{"type":"ping"}"#).unwrap().unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&ping).unwrap(),
        json!({"type":"pong"})
    );
    db.execute_batch("ROLLBACK").unwrap();
    let result = s.executor.rx.blocking_recv().unwrap();
    let reply: Value = serde_json::from_slice(&s.executor.output(result)).unwrap();
    assert_eq!(
        reply,
        json!({"type":"turn.recovered","id":ID,"turnId":ID,"sessionId":SESSION,"status":null})
    );
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn reservations_are_bound_single_use_and_released_on_disconnect() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir(&work).unwrap();
    let cfg = std::sync::Arc::new(
        crate::identity::execution_in(None, Some(&work), "stdio", &dir.path().join("state"))
            .unwrap(),
    );
    let connect = || {
        let mut s = Session::new();
        s.executor.config = Some(cfg.clone());
        let probe = json!({"type":"probe","executionVersions":[2],"turnRecoveryVersions":[1],"pipeCapacityVersions":[1]});
        s.receive(&to_vec(&probe).unwrap()).unwrap();
        let event = s.executor.rx.blocking_recv().unwrap();
        let result: Value = serde_json::from_slice(&s.executor.output(event)).unwrap();
        assert_eq!(result["executionCapabilities"]["pipeCapacity"]["used"], 0);
        s
    };
    let mut s = connect();
    let query = |s: &mut Session, kind: &str| -> Value {
        let frame = json!({"type":kind,"id":ID,"sessionId":SESSION,"turnId":ID});
        serde_json::from_slice(&s.receive(&to_vec(&frame).unwrap()).unwrap().unwrap()).unwrap()
    };
    let grant = query(&mut s, "pipe.reserve");
    assert_eq!(grant["capacity"]["used"], 1);
    assert_eq!(query(&mut s, "pipe.inspect"), grant);
    assert_eq!(query(&mut s, "pipe.reserve"), grant);
    let mut start = json!({"mode":"pipe","id":ID,"sessionId":ID,"turnId":ID,"reservation":grant["reservation"]});
    assert_eq!(s.executor.capacity.claim(&mut start).err(), Some(409));
    start["sessionId"] = json!(SESSION);
    start["reservation"] = grant["reservation"].clone();
    let permit = s.executor.capacity.claim(&mut start).unwrap().unwrap();
    assert!(start.get("reservation").is_none());
    start["reservation"] = grant["reservation"].clone();
    assert_eq!(s.executor.capacity.claim(&mut start).err(), Some(409));
    assert_eq!(query(&mut s, "pipe.release")["capacity"]["used"], 1);
    drop(permit);
    let update: Value = serde_json::from_slice(&s.executor.capacity_update().unwrap()).unwrap();
    assert_eq!(update["capacity"]["used"], 0);
    assert!(s.executor.capacity_update().is_none());
    assert_eq!(query(&mut s, "pipe.reserve")["capacity"]["used"], 1);
    drop(s);
    let mut next = connect();
    assert_eq!(query(&mut next, "pipe.inspect")["status"], "absent");
    let grant = query(&mut next, "pipe.reserve");
    start["reservation"] = grant["reservation"].clone();
    let permit = next.executor.capacity.claim(&mut start).unwrap();
    // No workspace plan: preparation fails before any process is created.
    // Keep the route around without consuming the terminal event.
    next.executor.open_pipe(start, None, permit).unwrap();
    let phase = next.executor.rx.blocking_recv().unwrap();
    let phase: Value = serde_json::from_slice(&next.executor.output(phase)).unwrap();
    assert_eq!(phase["step"], "received");
    let terminal = next.executor.rx.blocking_recv().unwrap();
    assert_eq!(query(&mut next, "pipe.inspect")["capacity"]["used"], 0);
    let other = json!({"type":"pipe.reserve","id":ID,"sessionId":SESSION,"turnId":SESSION});
    assert_eq!(
        next.executor.reservation(&other).unwrap()["status"],
        "conflict"
    );
    let result: Value = serde_json::from_slice(&next.executor.output(terminal)).unwrap();
    assert_eq!(result["type"], "exec.error");
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn scoped_runner_probe_preserves_existing_tool_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir(&work).unwrap();
    let cfg = crate::identity::execution_in(None, Some(&work), "stdio", &dir.path().join("state"))
        .unwrap();
    let mut session = Session::new();
    session.executor.config = Some(std::sync::Arc::new(cfg));
    let probe = json!({"type":"probe","executionVersions":[2],"toolAdapterVersions":[1],"runnerProbeVersions":[1]});
    assert!(session.receive(&to_vec(&probe).unwrap()).unwrap().is_none());
    let event = session.executor.rx.blocking_recv().unwrap();
    let response: Value = serde_json::from_slice(&session.executor.output(event)).unwrap();
    assert_eq!(response["executionCapabilities"]["runnerProbeVersion"], 1);
    let handle = uuid::Uuid::new_v4().to_string();
    let bind = json!({"type":"session.tools.bind","binding":handle,"executionRequestId":ID,"requestId":SESSION,"version":1,"mode":"mcp","maxBytes":4096,"tools":[{"name":"task_read","access":"read"}]});
    let now = std::time::Instant::now();
    session
        .executor
        .tool_frame(
            "session.tools.bind",
            &to_vec(&bind).unwrap(),
            now,
            4096,
            false,
        )
        .unwrap();
    let next = json!({"type":"probe.runner","id":SESSION,"discoveryProtocol":1,"executionVersions":[2],
        "localToolContext":{"adapterKind":"omp","command":"missing","runnerExclusions":[work]}});
    assert!(session.receive(&to_vec(&next).unwrap()).unwrap().is_none());
    let mut another = next.clone();
    another["id"] = json!(ID);
    let busy = session
        .receive(&to_vec(&another).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&busy).unwrap(),
        json!({"type":"probe.runner.result","id":ID,"mode":null})
    );
    let event = session.executor.rx.blocking_recv().unwrap();
    let result: Value = serde_json::from_slice(&session.executor.output(event)).unwrap();
    assert_eq!(
        result,
        json!({"type":"probe.runner.result","id":SESSION,"mode":null})
    );
    assert!(
        session
            .executor
            .claim_tools(ID, now, None)
            .unwrap()
            .is_some()
    );
    assert!(session.executor.read_pipes);
}

#[test]
fn probes_and_heartbeats_never_advertise_permissions_or_echo_input() {
    let probe = json!({
        "type":"probe", "id":ID, "ompQuota":true, "workspaceResources":true,
        "gitAdvertisement":true, "taskHead":true,
        "nativeGit":{"nodeId":"node", "connectionId":SESSION,
            "capabilities":["gitHooks.v1", "gitPolicy.v1", "gitAudit.v1"]}
    });
    let result = reply(&probe);
    let os = match std::env::consts::OS {
        "windows" => "win32",
        "macos" => "darwin",
        "solaris" | "illumos" => "sunos",
        os => os,
    };
    assert_eq!(result["inventory"]["os"], os);
    let arch = result["inventory"]["arch"].as_str().unwrap();
    #[cfg(target_arch = "x86_64")]
    assert_eq!(arch, "x64");
    #[cfg(target_arch = "aarch64")]
    assert_eq!(arch, "arm64");
    assert_eq!(
        result,
        json!({"type":"probe.result", "inventory":{"os":os, "arch":arch, "capabilities":{}}})
    );
    assert_eq!(
        reply(&json!({"type":"ping", "id":ID, "extra":null})),
        json!({"type":"pong"})
    );
}

#[test]
fn utf8_frame_limit_is_not_the_control_response_limit() {
    let mut raw = to_vec(&json!({"type":"ping", "ignored":"测试"})).unwrap();
    raw.resize(16_078_168, b' ');
    assert_eq!(MAX_FRAME, raw.len());
    assert_eq!(MAX_CONTROL, 1_056_768);
    assert_eq!(
        Session::new().receive(&raw).unwrap().unwrap(),
        br#"{"type":"pong"}"#
    );
    raw.push(b' ');
    assert_eq!(Session::new().receive(&raw), Err(4008));
}

#[test]
fn malformed_json_is_not_an_unrecognized_message() {
    for raw in [
        b"{".as_slice(),
        b"",
        b"{}[]",
        b"{\"type\":\"ping\",\"x\":\"\xff\"}",
    ] {
        assert_eq!(Session::new().receive(raw), Err(4011));
    }
    for input in [
        json!([]),
        json!(null),
        json!({}),
        json!({"type":"stdio.hello"}),
        json!({"type":"unknown", "id":ID}),
        json!({"type":"session.run"}),
    ] {
        assert_eq!(Session::new().receive(&to_vec(&input).unwrap()), Err(4008));
    }
    for id in [
        "not-a-uuid",
        "12345678123441238123123456789012",
        "12345678-1234-9123-8123-123456789012",
        "12345678-1234-4123-C123-123456789012",
    ] {
        assert_eq!(
            Session::new().receive(&to_vec(&json!({"type":"session.run", "id":id})).unwrap()),
            Err(4008)
        );
    }
    for id in [
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
    ] {
        task_error(&json!({"type":"session.run", "id":id}), 400);
    }
}

#[test]
fn control_requests_are_strict_and_cancel_does_not_claim_a_turn() {
    let mut stat = json!({"type":"task.stat", "id":ID, "scope":scope(), "workspaceDir":"relative", "kind":"triage"});
    assert_eq!(
        reply(&stat),
        json!({"type":"task.stat.result", "id":ID, "status":"denied"})
    );
    stat["scope"]["extra"] = json!(true);
    assert_eq!(Session::new().receive(&to_vec(&stat).unwrap()), Err(4011));
    let mut probe = json!({"type":"probe.adapter", "id":ID, "adapterKind":"omp", "command":"secret", "ompQuota":true});
    assert_eq!(
        reply(&probe),
        json!({"type":"probe.adapter.result", "id":ID, "available":false, "detail":"Worker 所有者尚未启用执行"})
    );
    probe["adapterKind"] = json!("codex");
    assert_eq!(Session::new().receive(&to_vec(&probe).unwrap()), Err(4011));
    let mut cancel = json!({"type":"session.cancel", "id":ID});
    assert_eq!(Session::new().receive(&to_vec(&cancel).unwrap()), Ok(None));
    task_error(&run(), 403);
    assert_eq!(Session::new().receive(&to_vec(&cancel).unwrap()), Ok(None));
    cancel["extra"] = Value::Null;
    assert_eq!(Session::new().receive(&to_vec(&cancel).unwrap()), Err(4011));
}

#[test]
fn history_can_keep_a_receipt_without_reusing_the_vendor() {
    let mut req = json!({
        "type":"exec.start", "mode":"pipe", "id":ID, "sessionId":SESSION, "plan":plan(),
        "turnId":SESSION, "turn":{"adapterKind":"claude", "writeMode":"readonly"},
        "history":{"profile":"a".repeat(64),"previous":ID}
    });
    let valid =
        |v: &Value| super::requests::exec_start(&serde_json::value::to_raw_value(v).unwrap());
    assert!(valid(&req));
    req["history"]["vendor"] = json!(SESSION);
    assert!(valid(&req));
    req["history"].as_object_mut().unwrap().remove("previous");
    assert!(!valid(&req));
    req["history"]["previous"] = json!("invalid");
    assert!(!valid(&req));
}

#[test]
fn a_task_cannot_negotiate_or_bypass_id_validation() {
    let mut task = run();
    for extra in [json!({"phase":"offer"}), Value::Null] {
        task["negotiation"] = extra;
        task_error(&task, 400);
    }
    task["id"] = json!("invalid");
    assert_eq!(Session::new().receive(&to_vec(&task).unwrap()), Err(4008));
    task["id"] = json!(ID);
    task["type"] = json!("unknown");
    assert_eq!(Session::new().receive(&to_vec(&task).unwrap()), Err(4008));
}

#[test]
fn run_preserves_optional_fields_and_imported_refinements() {
    let mut input = run();
    task_error(&input, 403);
    for (pointer, value) in [
        ("/plan/branch", json!("invalid.lock/sub")),
        ("/plan/workspaceDir", json!("/unsafe/../dir")),
        ("/plan/repos/0/read", json!(false)),
        ("/plan/scope/profileId", json!("bad id")),
        ("/turn/writeMode", json!("read")),
        ("/sessionId", Value::Null),
    ] {
        let mut bad = input.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        task_error(&bad, 400);
    }
    for (key, value) in [
        ("speed", json!("ultrafast")),
        ("command", Value::Null),
        ("model", json!("provider/../one")),
        ("args", json!([])),
        ("adapterKind", json!("pty")),
    ] {
        let mut bad = input.clone();
        bad["turn"][key] = value;
        task_error(&bad, 400);
    }
    input["turn"] = json!({
        "adapterKind":"omp", "writeMode":"write", "speed":"ultrafast", "model":"vendor/model.1",
        "vendorSessionId":"01234567-1234-0000-0000-012345678901"
    });
    input["plan"]["kind"] = json!("work");
    input["runnerExclusions"] = json!(vec!["/root"; 129]);
    task_error(&input, 403);
    input["runnerExclusions"]
        .as_array_mut()
        .unwrap()
        .push(json!("/root"));
    task_error(&input, 400);
    input["runnerExclusions"] = Value::Null;
    task_error(&input, 400);
    input.as_object_mut().unwrap().remove("runnerExclusions");
    input["plan"]["kind"] = Value::Null;
    task_error(&input, 400);
    input["plan"]["kind"] = json!("triage");
    task_error(&input, 400);
    input["plan"].as_object_mut().unwrap().remove("branch");
    task_error(&input, 403);
}

#[test]
fn fixed_turns_are_denied_and_cannot_carry_git_capabilities() {
    for mode in ["readonly", "write"] {
        let mut input = run();
        input["turn"]["writeMode"] = json!(mode);
        input["plan"]["repos"][0]
            .as_object_mut()
            .unwrap()
            .remove("read");
        task_error(&input, 403);
        input["turn"]["nativeGit"] = json!("gitHooks.v1");
        task_error(&input, 400);
        input["turn"].as_object_mut().unwrap().remove("nativeGit");
        input["plan"]["repos"] = json!([]);
        task_error(&input, 403);
    }
}

#[test]
fn additional_binding_is_not_permission_to_dispatch() {
    let mut input = run();
    input["turn"]["writeMode"] = json!("write");
    input["plan"]["repos"] = json!([]);
    input["additional"] = json!([{"repo":"agent", "bindingId":SESSION}]);
    task_error(&input, 403);
    input["additional"][0]["path"] = json!("/extra");
    task_error(&input, 400);
    input["additional"] = json!([]);
    task_error(&input, 400);
}

#[test]
fn task_head_accepts_only_the_bound_repository_and_task_branch() {
    let req = json!({"type":"task.git","id":ID,"plan":plan(),"command":{
        "op":"head", "repo":"one", "branch":"task"
    }});
    task_error(&req, 403);
    for field in ["head", "ref", "path", "remote"] {
        let mut invalid = req.clone();
        invalid["command"][field] = json!("main");
        task_error(&invalid, 400);
    }
}

#[test]
fn advertisement_only_accepts_distinct_full_refs_and_digests() {
    let mut req = json!({"type":"task.git","id":ID,"plan":plan(),"command":{
        "op":"advertisement","repo":"one","branch":"task","scopeDigest":"a".repeat(64),"endpointId":"b".repeat(64),
        "selection":{"width":40,"refs":["refs/heads/main","refs/tags/tag-1"]}
    }});
    task_error(&req, 403);
    for invalid in [
        "refs/heads/main",
        "HEAD",
        "refs/heads/.hidden",
        "refs/tags/x.lock",
        "refs/tags/..",
        "refs/heads/*",
        "refs/tags/x\\y",
    ] {
        req["command"]["selection"]["refs"][1] = json!(invalid);
        task_error(&req, 400);
    }
    req["command"].as_object_mut().unwrap().remove("selection");
    task_error(&req, 403);
    req["command"]["url"] = json!("https://example.invalid/repo.git");
    task_error(&req, 400);
}

#[test]
fn discovery_requires_offer_and_selection_and_confers_no_grant() {
    let mut session = Session::new();
    for (advertised, version, expected) in [
        (false, 1, false),
        (true, 2, false),
        (true, 1, true),
        (true, 0, false),
    ] {
        session.executor.discovery_offered = advertised;
        let request = json!({"type":"probe","discoveryProtocol":version});
        let raw = session
            .receive(&to_vec(&request).unwrap())
            .unwrap()
            .unwrap();
        let frame: Value = serde_json::from_slice(&raw).unwrap();
        let inventory = &frame["inventory"];
        assert_eq!(inventory["capabilities"], json!({}));
        assert_eq!(inventory.get("discovery").is_some(), expected);
        if expected {
            let rows = inventory["discovery"].as_object().unwrap();
            assert_eq!(rows.len(), 4);
            for row in rows.values() {
                assert_eq!(row["status"], "unauthorized");
                assert_eq!(row["detailsSupported"], false);
                assert_eq!(row["sessionTools"]["managedMcpStdio"], "unknown");
                assert_eq!(row["sessionTools"]["scopedCli"], "unknown");
            }
        }
    }
}

#[test]
fn prompt_limits_apply_after_json_unescaping_to_characters_and_bytes() {
    let mut input = run();
    for prefix in ["", "界"] {
        let mut prompt = prefix.to_owned();
        prompt.push_str(&"\n".repeat(1_048_576 - prefix.len()));
        input["prompt"] = Value::String(prompt);
        task_error(&input, 403);
        if let Value::String(s) = &mut input["prompt"] {
            s.push('x');
        }
        task_error(&input, 400);
    }
}

#[test]
fn handoff_and_upload_check_templates_not_file_contents_or_paths() {
    let mut input = json!({
        "type":"handoff.read", "id":ID, "plan":plan(), "handoffId":SESSION, "file":"private", "files":["f"]
    });
    task_error(&input, 403);
    input["data"] = json!("AQ==");
    task_error(&input, 400);
    input["type"] = json!("handoff.write");
    task_error(&input, 400);
    input["adapterKind"] = json!("antigravity");
    task_error(&input, 403);
    input["adapterKind"] = json!("codex");
    task_error(&input, 403);
    input["files"] = json!(vec!["f"; 32]);
    task_error(&input, 403);
    input["files"] = json!(vec!["f"; 33]);
    task_error(&input, 400);
    input["files"] = json!([]);
    task_error(&input, 400);
    let mut upload = json!({"type":"task.upload", "id":ID, "plan":plan(), "file":"f", "data":""});
    task_error(&upload, 403);
    for data in ["AQ", "AA =", "A===", "AB_C", "A=B="] {
        upload["data"] = json!(data);
        task_error(&upload, 400);
    }
    upload["data"] = json!("+/==");
    upload["file"] = json!("𐀀".repeat(2048));
    task_error(&upload, 403);
    upload["file"] = json!("𐀀".repeat(2048) + "x");
    task_error(&upload, 400);
}

#[test]
fn the_encoded_file_limit_precedes_authorization_not_a_decoded_size_check() {
    // The final quartet may encode up to two bytes beyond 10 MiB. Checking the
    // decoded size is an execution step, not part of the incoming template.
    let mut request = json!({"type":"task.upload", "id":ID, "plan":plan(), "file":"f"});
    request["data"] = Value::String("A".repeat(13_981_016));
    task_error(&request, 403);
    if let Value::String(data) = &mut request["data"] {
        data.push_str("AAAA");
    }
    task_error(&request, 400);
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn cache_cleanup_is_negotiated_and_never_discards_session_files() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("work");
    let work = root.join("tasks/task-1");
    std::fs::create_dir_all(work.join("node_modules")).unwrap();
    std::fs::write(work.join("node_modules/.modules.yaml"), "installed").unwrap();
    std::fs::write(work.join("notes"), "keep").unwrap();
    let cfg =
        crate::identity::execution_in(None, Some(&root), ID, &temp.path().join("state")).unwrap();
    let mut s = Session::new();
    s.executor.config = Some(std::sync::Arc::new(cfg));
    let mut req = json!({"type":"task.cleanup","id":ID,"scope":scope(),"history":[],
        "plan":{"kind":"cache","taskId":"task-1","workspaceDir":work,"logicalBranch":"task/t","repos":[]}});
    let wire = to_vec(&req).unwrap();
    for offered in [false, true] {
        let probe = json!({"type":"probe","executionVersions":[2],"workspaceCleanupV2":offered});
        assert!(s.receive(&to_vec(&probe).unwrap()).unwrap().is_none());
        let event = s.executor.rx.blocking_recv().unwrap();
        let response: Value = serde_json::from_slice(&s.executor.output(event)).unwrap();
        assert_eq!(
            response["executionCapabilities"]["workspaceCleanupV2"] == true,
            offered
        );
        let reply = s.receive(&wire).unwrap();
        if !offered {
            let error: Value = serde_json::from_slice(&reply.unwrap()).unwrap();
            assert_eq!(error["status"], 403);
            assert!(work.join("node_modules").exists());
        } else {
            assert!(reply.is_none());
            let event = s.executor.rx.blocking_recv().unwrap();
            let result: Value = serde_json::from_slice(&s.executor.output(event)).unwrap();
            assert_eq!(result, json!({"type":"task.cleaned","id":ID}));
            assert!(!work.join("node_modules").exists());
            assert_eq!(std::fs::read(work.join("notes")).unwrap(), b"keep");
        }
    }
    req["plan"]["additional"] = json!([{"repoSlug":"extra","cloneIdentity":"invalid"}]);
    task_error(&req, 400);
    req["plan"]["additional"][0]["cloneIdentity"] = json!("0".repeat(64));
    task_error(&req, 403);
    req["plan"]["sessionIds"] = json!([SESSION]);
    task_error(&req, 400);
}

#[test]
fn cleanup_uses_its_own_discriminated_plan_and_history() {
    let mut input = json!({
        "type":"task.cleanup", "id":ID, "scope":scope(), "history":[{"sessionId":SESSION,"profileId":"p"}],
        "plan":{"kind":"workspace", "taskId":"task-1", "workspaceDir":"/work", "logicalBranch":"task", "sessionIds":[SESSION]}
    });
    task_error(&input, 403);
    input["plan"]["deliveredHead"] = json!("a".repeat(40));
    task_error(&input, 400);
    input["plan"]
        .as_object_mut()
        .unwrap()
        .remove("deliveredHead");
    input["plan"]["repo"] = repo();
    task_error(&input, 400);
    input["plan"].as_object_mut().unwrap().remove("sessionIds");
    input["plan"]["kind"] = json!("repo");
    input["plan"]["alternatives"] = json!([]);
    input["history"] = json!([]);
    task_error(&input, 403);
    for size in [40, 48, 64] {
        input["plan"]["deliveredHead"] = json!("a".repeat(size));
        task_error(&input, 403);
    }
    for head in [Value::Null, json!("A".repeat(40)), json!("b".repeat(65))] {
        input["plan"]["deliveredHead"] = head;
        task_error(&input, 400);
    }
    input["plan"]
        .as_object_mut()
        .unwrap()
        .remove("deliveredHead");
    input["history"] = json!([{"sessionId":SESSION, "profileId":"profile", "extra":true}]);
    task_error(&input, 400);
}

#[test]
fn repository_and_preparation_validate_their_distinct_url_and_path_templates() {
    let mut input = json!({
        "type":"task.repository", "id":ID, "plan":plan(),
        "command":{"action":{"type":"request_repository", "repo":"new-repo", "url":"git@example.org:123/repo.git",
            "operation":{"kind":"clone", "baseBranch":"main"}}}
    });
    task_error(&input, 403);
    input["command"]["expectedRemoteSha"] = Value::Null;
    task_error(&input, 400);
    input["command"]
        .as_object_mut()
        .unwrap()
        .remove("expectedRemoteSha");
    input["command"]["action"]["url"] = json!("https://example.org/a/../b");
    task_error(&input, 400);
    let mut prepare = json!({
        "type":"task.prepare", "id":ID, "plan":plan(),
        "options":{"remotes":[{"name":"origin", "url":"ssh://git@example.org:2222/path"}],
            "paths":["src/code"], "idle":false, "bound":true}
    });
    task_error(&prepare, 403);
    prepare["options"]["paths"] = json!(["a/.Git/config"]);
    task_error(&prepare, 400);
}

#[test]
fn retired_writes_are_not_templates_or_replayable_requests() {
    let commit = json!({"type":"git_commit", "repo":"one", "head":"a".repeat(40),
        "message":"private", "files":vec!["path"; 326]});
    for (kind, command) in [
        ("task.git", json!({"op":"commit", "action":commit})),
        ("task.repository", json!({"action":commit})),
        (
            "task.repository",
            json!({"action":{"type":"publish_repository"}}),
        ),
        ("task.repository", json!({"clone":{"op":"candidate"}})),
        ("task.repository", json!({"clone":{"op":"initialize"}})),
        ("task.merge", json!({"op":"prepare"})),
        ("task.merge", json!({"op":"advance_base"})),
        ("task.merge", json!({"op":"merge"})),
        ("task.merge", json!({"op":"push_base"})),
        ("task.merge", json!({"op":"push"})),
    ] {
        let mut input = json!({"type":kind, "id":ID, "plan":plan(), "command":command});
        task_error(&input, 410);
        input["id"] = json!("invalid");
        assert_eq!(Session::new().receive(&to_vec(&input).unwrap()), Err(4008));
    }
}

#[test]
fn candidate_inspection_requires_bound_endpoints_and_rejects_write_options() {
    let mut input = json!({
        "type":"task.git", "id":ID, "plan":plan(),
        "command":{"op":"candidate", "repo":"one", "branch":"task", "head":"a".repeat(40),
            "targetBranch":"main", "endpointIds":["b".repeat(64)]}
    });
    task_error(&input, 403);
    input["command"]["standalone"] = json!({
        "bindingId":SESSION, "checkoutIdentity":"c".repeat(64), "url":"git@example.org:one.git"
    });
    task_error(&input, 403);
    input["command"]["endpointIds"] = json!([]);
    task_error(&input, 400);
    input["command"]["endpointIds"] = json!(["b".repeat(64)]);
    input["command"]["approval"] = json!({
        "base":"c".repeat(40), "endpointId":"b".repeat(64),
        "scopeDigest":"d".repeat(64), "mergeResult":true
    });
    task_error(&input, 403);
    input["command"]["approval"]["mergeResult"] = json!("true");
    task_error(&input, 400);
    input["command"].as_object_mut().unwrap().remove("approval");
    input["command"]["forcePush"] = json!(true);
    task_error(&input, 400);
}

#[test]
fn read_only_review_rejects_extra_candidate_fields() {
    let mut input = json!({
        "type":"task.git", "id":ID, "plan":plan(),
        "command":{"op":"review", "repo":"one", "branch":"task", "capture":false,
            "items":[{"repo":"one", "candidateSha":"a".repeat(40), "remote":"origin",
                "dependsOnRepos":[], "remotes":[]}]}
    });
    task_error(&input, 403);
    input["command"]["items"][0]["additional"] = json!({
        "bindingId": ID, "url": "https://example.invalid/a.git",
        "baseBranch":"main", "cloneIdentity":"a".repeat(64)
    });
    task_error(&input, 403);
    input["command"]["items"][0]["forcePush"] = json!(true);
    task_error(&input, 400);
}

#[test]
fn git_allows_extra_delivery_item_fields_but_not_extra_command_or_origin_fields() {
    let mut input = json!({
        "type":"task.git", "id":ID, "plan":plan(),
        "command":{"op":"push", "repo":"one", "branch":"main", "forcePush":false, "requireNonDefault":true,
            "candidates":[["one", "a".repeat(40)]],
            "item":{"seq":0, "repoSlug":"one", "branch":"main", "remoteName":"origin", "targetRef":"main",
                "remoteUrlDigest":"b".repeat(64), "candidateSha":"a".repeat(40), "expectedRemoteSha":null,
                "dependsOnRepos":[], "submoduleLinks":[], "origin":null, "extra":true}}
    });
    task_error(&input, 410);
    input["command"]["op"] = json!("check");
    task_error(&input, 400);
    input["command"]
        .as_object_mut()
        .unwrap()
        .remove("requireNonDefault");
    task_error(&input, 403);
    input["command"]
        .as_object_mut()
        .unwrap()
        .remove("forcePush");
    task_error(&input, 403);
    input["command"]["item"]["origin"] =
        json!({"protocol":"https", "hostname":"example.org", "port":"", "path":"repo", "extra":1});
    task_error(&input, 400);
    input["command"]["item"]
        .as_object_mut()
        .unwrap()
        .remove("origin");
    task_error(&input, 403);
    input["command"]["extra"] = json!(true);
    task_error(&input, 400);
}
