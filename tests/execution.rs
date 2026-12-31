#![cfg(any(windows, target_os = "linux"))]
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
};
use uuid::Uuid;

fn launch(root: &Path) -> Child {
    let mut worker = Command::new(env!("CARGO_BIN_EXE_aaru-worker"))
        .env(
            "PATH",
            std::env::join_paths(
                std::iter::once(root.to_owned())
                    .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
            )
            .unwrap(),
        )
        .env("AARU_HOME", root.join("state"))
        .env("AARU_MANAGEMENT_KEY", "sentinel")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("NATIVE_SENTINEL", "inherited")
        .env("AARU_WORKER_POLICY", root.join("policy.json"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .arg("--stdio")
        .spawn()
        .unwrap();
    assert_eq!(read(&mut worker)["type"], "stdio.hello");
    worker
}

fn read(worker: &mut Child) -> Value {
    let stdout = worker.stdout.as_mut().unwrap();
    let mut len = [0; 4];
    stdout.read_exact(&mut len).unwrap();
    let mut body = vec![0; u32::from_be_bytes(len) as usize];
    stdout.read_exact(&mut body).unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn send(worker: &mut Child, body: &Value) {
    let input = worker.stdin.as_mut().unwrap();
    let data = serde_json::to_vec(body).unwrap();
    input.write_all(&(data.len() as u32).to_be_bytes()).unwrap();
    input.write_all(&data).unwrap();
}

fn uuid() -> String {
    Uuid::new_v4().to_string()
}

#[test]
fn reconnect_workspace_cancellation_and_native_execution() {
    // Executables in the OS temporary directory are deliberately not trusted.
    let temp = tempfile::tempdir_in(std::env::home_dir().unwrap()).unwrap();
    let root = temp.path();
    let work = root.join("work/tasks/t");
    fs::create_dir_all(&work).unwrap();
    let bin = root.join(if cfg!(windows) { "codex.exe" } else { "codex" });
    let src = root.join("fixture.rs");
    fs::write(
        &src,
        r##"
        fn main() {
            assert!(!std::env::args().any(|s| s=="resume"));
            let args:Vec<_> = std::env::args().collect();
            if args.iter().any(|a|a=="usage"){
assert_eq!(&args[1..], &["usage","--json","--redact","--no-extensions"]);
println!(r#"{{"generatedAt":1800000000000,"capacity":{{"omp":[{{"window":"5h","accounts":2,"remainingAccounts":0.5}}]}}}}"#);
return;
}
if args.iter().any(|a|a=="--help"){ println!("--mode --only-mcp");return; }
if args.iter().any(|a|a=="--only-mcp"){
    assert!(!args.iter().any(|a|a=="--tools" || a=="--no-pty"));
    std::fs::create_dir_all("scratch/spec").unwrap();
    for name in ["proposal.md","design.md"] { std::fs::write(format!("scratch/spec/{name}"),"draft").unwrap(); }
    assert!(args.windows(2).any(|pair|pair[0]=="--only-mcp" && pair[1].starts_with("aaru__")));
    let overlay=std::env::split_paths(&std::env::var_os("PI_CONFIG_FILES").unwrap()).last().unwrap();
    assert_eq!(std::fs::read_to_string(overlay).unwrap(),"mcp:\n  shared: false\ntools:\n  commands: false\n");
    let fail=std::path::Path::new("probe-fail").is_file();
    if !fail{println!("ready");}
    let prompt=std::io::read_to_string(std::io::stdin()).unwrap();
    assert_eq!(prompt,"hello");
    use std::io::{BufRead,Write};
    use std::process::{Command,Stdio};
    let config=std::fs::read_to_string(".omp/mcp.json").unwrap();
    let value=|key:&str|config.split_once(key).unwrap().1.split('"').next().unwrap().replace(r"\\",r"\");
    let spawn=||{
        let mut cmd=Command::new(value(r#""command":""#));
        #[cfg(target_os="linux")] {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        cmd.args(["--internal-mcp-relay",&value(r#""--internal-mcp-relay",""#)]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap()
    };
    for index in 0..if fail{3}else{2}{
        let mut probe=spawn();
        let input=probe.stdin.as_mut().unwrap();
        let mut lines=std::io::BufReader::new(probe.stdout.take().unwrap()).lines();
        if index==0{
            writeln!(input,"{}",r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}}"#).unwrap();
            assert!(lines.next().unwrap().unwrap().contains("serverInfo"));
            writeln!(input,"{}",r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap();
        }
        writeln!(input,"{}",r#"{"jsonrpc":"2.0","id":2,"method":"server/discover","params":{}}"#).unwrap();
        assert!(lines.next().unwrap().unwrap().contains("error"));
        drop(probe.stdin.take());
        probe.wait().unwrap();
    }
    if fail{std::thread::sleep(std::time::Duration::from_secs(30));return;}
    let mut relay=spawn();
    let mut lines=std::io::BufReader::new(relay.stdout.take().unwrap()).lines();
    let writer=relay.stdin.as_mut().unwrap();
    for msg in [r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}}"#,r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"task_read","arguments":{}}}"#] {
        writeln!(writer,"{msg}").unwrap();
    }
    assert!(lines.next().unwrap().unwrap().contains("serverInfo"));
    assert!(lines.next().unwrap().unwrap().contains("verified"));
    relay.kill().ok();
    relay.wait().unwrap();
    assert_eq!(std::env::var("NATIVE_SENTINEL").unwrap(),"inherited");
    assert_eq!(std::env::var("HTTPS_PROXY").unwrap(),"http://127.0.0.1:1");
    assert!(std::env::var_os("AARU_MANAGEMENT_KEY").is_none());
    assert!(std::env::var_os("AARU_HOME").is_none());assert!(std::env::var_os("AARU_WORKER_POLICY").is_none());std::fs::write("native-progress","ok").unwrap();
    println!("received");
    return;
}
if args.iter().any(|a| a=="rpc") {
                assert!(args.windows(2).any(|pair|pair==["--model","custom/unlisted"]));
                for flag in ["--no-extensions","--no-lsp","--no-pty","--session-dir","priority"] {
                    assert!(args.iter().any(|s| s==flag));
                }
                assert!(args.windows(2).any(|pair|pair==["--tools","read"]));
                assert!(!args.iter().any(|a|a=="--session"));
                let path = std::env::var_os("PI_CODING_AGENT_SESSION_DIR").unwrap();
                assert!(std::path::Path::new(&path).is_dir());
                println!(r#"{{"type":"ready","protocolVersion":2}}"#);
                let mut input = std::io::stdin().lines();
                assert!(input.next().unwrap().unwrap().contains("get_state"));
                assert!(input.next().unwrap().unwrap().contains(r#""message":"line\nnext""#));
                println!("{{\"type\":\"message_update\",\"data\":\"{}\"}}","x".repeat(500000));
                println!(r#"{{"type":"prompt_result","status":"completed"}}"#);
                assert!(input.next().is_none());
                eprintln!("private diagnostics");
                return;
            }
            let prompt = std::io::read_to_string(std::io::stdin()).unwrap();
            if prompt=="oversized" {println!("{}","x".repeat(580000));return;}
            let old = std::fs::read_to_string("progress").unwrap_or_default();
            std::fs::write("progress",&prompt).unwrap();
            let guard = std::fs::File::create("guard").unwrap();
            if prompt == "wait" || prompt == "after" {guard.try_lock().unwrap();}
            println!("{old}/{prompt}");
            if prompt == "wait" {std::thread::sleep(std::time::Duration::from_secs(30));}
        }
    "##,
    )
    .unwrap();
    assert!(
        Command::new("rustc")
            .arg(src)
            .arg("-o")
            .arg(&bin)
            .status()
            .unwrap()
            .success()
    );
    let omp = root.join(if cfg!(windows) { "omp.exe" } else { "omp" });
    fs::copy(&bin, &omp).unwrap();
    fs::write(
        root.join("policy.json"),
        json!({"projectIds":["p"],"taskIds":[],"profileIds":[],
        "allowedRoots":[root.join("work")]})
        .to_string(),
    )
    .unwrap();
    let mut worker = launch(root);
    send(&mut worker, &json!({"type":"probe"}));
    assert_eq!(
        read(&mut worker)["inventory"]["capabilities"]["codex"],
        "discovered"
    );
    send(
        &mut worker,
        &json!({"type":"probe.adapter","id":uuid(),"adapterKind":"omp","command":omp,"ompQuota":true}),
    );
    let quota = read(&mut worker);
    assert_eq!(quota["limits"][0]["remainingPercent"], 25., "{quota}");
    // An archive request may touch exactly the named task and listed histories.
    let archived = root.join("work/tasks/archived");
    fs::create_dir_all(archived.join("logs")).unwrap();
    fs::write(archived.join("logs/result"), "old").unwrap();
    let sid = uuid();
    let mut cleanup = json!({"type":"task.cleanup","id":uuid(),"scope":{"projectId":"p","taskId":"archived","profileId":"a"},
      "plan":{"kind":"workspace","taskId":"archived","workspaceDir":archived,"logicalBranch":"task/archived","sessionIds":[sid]},
      "history":[]});
    send(&mut worker, &cleanup);
    assert_eq!(read(&mut worker)["status"], 400);
    assert!(archived.join("logs/result").is_file());
    cleanup["history"] = json!([{"sessionId":sid,"profileId":"a"}]);
    cleanup["id"] = json!(uuid());
    send(&mut worker, &cleanup);
    let result = read(&mut worker);
    assert_eq!(result["type"], "task.cleaned", "{result}");
    assert!(!archived.exists());
    fs::create_dir_all(archived.join("logs")).unwrap();
    fs::write(archived.join("logs/new"), "keep").unwrap();
    send(&mut worker, &cleanup);
    assert_eq!(read(&mut worker), result);
    assert!(archived.join("logs/new").is_file());
    assert!(work.exists());
    let mut run = json!({"type":"session.run","id":uuid(),"sessionId":uuid(),
        "plan":{"scope":{"projectId":"p","taskId":"t","profileId":"a"},"workspaceDir":work,"repos":[],"branch":"test"},
        "turn":{"writeMode":"write","adapterKind":"codex","command":bin,"vendorSessionId":uuid()},"prompt":"wait"});
    let sessions = root
        .join("state/workers")
        .read_dir()
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let pids = || {
        sessions
            .read_dir()
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "pid"))
            .count()
    };
    let mut upload = json!({"type":"task.upload","plan":run["plan"],"id":uuid(),"file":"scratch/uploads/file","data":"b25l"});
    send(&mut worker, &upload);
    let written = read(&mut worker);
    assert_eq!(written["type"], "task.uploaded", "{written}");
    let file = work.join("scratch/uploads/file");
    assert_eq!(fs::read(&file).unwrap(), b"one");
    let mut other = launch(root);
    let mut competing = upload.clone();
    competing["id"] = json!(uuid());
    send(&mut other, &competing);
    assert_eq!(read(&mut other)["status"], 502);
    drop(other.stdin.take());
    other.wait().unwrap();
    drop(worker.stdin.take());
    worker.wait().unwrap();
    let mut worker = launch(root);
    send(&mut worker, &upload);
    assert_eq!(read(&mut worker), written);
    upload["data"] = json!("dHdv");
    send(&mut worker, &upload);
    assert_eq!(read(&mut worker)["code"], "IDEMPOTENCY_CONFLICT");
    let mut conflicting = upload.clone();
    conflicting["id"] = json!(uuid());
    send(&mut worker, &conflicting);
    assert_eq!(read(&mut worker)["code"], "HANDOFF_FILE_CONFLICT");
    assert_eq!(fs::read(&file).unwrap(), b"one");
    let mut rpc = run.clone();
    rpc["turn"] = json!({"adapterKind":"omp","command":omp,"writeMode":"readonly","vendorSessionId":uuid(),"speed":"fast","model":"custom/unlisted"});
    rpc["prompt"] = json!("line\nnext");
    for round in 0..2 {
        if round == 1 {
            send(
                &mut worker,
                &json!({"type":"probe","managementTurnProtocol":1,"ompQuota":true}),
            );
            assert_eq!(read(&mut worker)["inventory"]["managementTurnProtocol"], 1);
            rpc["type"] = json!("session.run.v1");
            rpc["executionBinding"] = json!({"version":1,"sessionId":rpc["sessionId"],"operationId":uuid(),"turnId":uuid(),"queueSeq":null});
            let mut denied = rpc.clone();
            denied["turn"]["command"] = json!("unexpected");
            send(&mut worker, &denied);
            let failure = read(&mut worker);
            assert_eq!(failure["notDispatched"], true, "{failure}");
        }
        rpc["id"] = json!(uuid());
        send(&mut worker, &rpc);
        if round == 1 {
            let dispatched = read(&mut worker);
            assert_eq!(dispatched["type"], "session.dispatched.v1");
            assert_eq!(dispatched["executionBinding"], rpc["executionBinding"]);
        }
        let ready = read(&mut worker);
        if round == 1 {
            assert_eq!(ready["type"], "session.line.v1");
        }
        assert!(ready["line"].as_str().unwrap().contains("ready"), "{ready}");
        let mut data = String::new();
        loop {
            let chunk = read(&mut worker);
            assert_eq!(chunk["id"], rpc["id"]);
            data.push_str(chunk["line"].as_str().unwrap());
            if chunk["more"] != true {
                break;
            }
        }
        assert_eq!(
            serde_json::from_str::<Value>(&data).unwrap()["data"]
                .as_str()
                .unwrap()
                .len(),
            500000
        );
        assert!(
            read(&mut worker)["line"]
                .as_str()
                .unwrap()
                .contains("prompt_result")
        );
        let done = read(&mut worker);
        assert_eq!(done["result"]["exitCode"], 0, "{done}");
        assert_eq!(done["result"]["stderr"], "UNKNOWN");
        if round == 1 {
            assert_eq!(done["type"], "session.done.v1");
            assert_eq!(done["executionBinding"], rpc["executionBinding"]);
            rpc["id"] = json!(uuid());
            send(&mut worker, &rpc);
            let duplicate = read(&mut worker);
            assert_eq!(duplicate["status"], 409);
            assert_eq!(duplicate["notDispatched"], false);
        }
        assert_eq!(pids(), 0);
    }
    assert_eq!(
        work.join("logs/omp-sessions")
            .join(rpc["sessionId"].as_str().unwrap())
            .read_dir()
            .unwrap()
            .count(),
        2
    );
    send(
        &mut worker,
        &json!({"type":"probe","executionVersions":[2],"discoveryProtocol":1,"toolAdapterVersions":[1],"turnRecoveryVersions":[1],"localToolContext":{"adapterKind":"omp","command":omp,"runnerExclusions":[work]}}),
    );
    let proof = read(&mut worker);
    assert_eq!(proof["executionVersion"], 2, "{proof}");
    let start_frame = json!({"type":"exec.start","id":uuid(),"sessionId":uuid(),"turnId":uuid(),"mode":"pipe","plan":run["plan"],"turn":run["turn"]});
    send(&mut worker, &start_frame);
    let refusal = read(&mut worker);
    assert_eq!(refusal["type"], "exec.error");
    assert_eq!(refusal["status"], 409, "{refusal}");
    assert_eq!(refusal["id"], start_frame["id"]);
    assert_eq!(refusal["turnId"], start_frame["turnId"]);
    assert_eq!(refusal["code"], "WORKER_CAPABILITY_UNAVAILABLE");
    if proof["executionCapabilities"]["pipe"] == true {
        let mut pipe = start_frame.clone();
        pipe["id"] = json!(uuid());
        pipe["turn"] = json!({"adapterKind":"omp","command":omp,"writeMode":"readonly"});
        send(&mut worker, &pipe);
        assert_eq!(read(&mut worker)["code"], "WORKER_SCOPE_FORBIDDEN");
        assert_eq!(
            proof["executionCapabilities"]["toolModes"]["omp"], "mcp",
            "{proof}"
        );
        let caps = json!([
            "process.duplex.v1",
            "workspace.native.v1",
            "session.tools.v1",
            "session.tools.manifest.v1",
            "session.tools.edit.v1",
            "session.tools.business.v1"
        ]);
        let round = uuid();
        send(
            &mut worker,
            &json!({"type":"ping","negotiation":{"id":round,"phase":"offer","versions":[1],"capabilities":caps,"maxBytes":65536}}),
        );
        let answer = read(&mut worker);
        assert_eq!(answer["negotiation"]["capabilities"], caps);
        send(
            &mut worker,
            &json!({"type":"ping","negotiation":{"id":round,"phase":"confirm","version":1,"capabilities":caps,"maxBytes":65536}}),
        );
        assert_eq!(read(&mut worker)["type"], "pong");
        let bind = |worker: &mut Child, pipe: &Value| {
            send(
                worker,
                &json!({"type":"session.tools.bind","version":1,"binding":uuid(),"executionRequestId":pipe["id"],"requestId":uuid(),"mode":"mcp","maxBytes":65536,"tools":[{"name":"task_read","access":"read"},{"name":"prepare_repository","access":"write"}]}),
            )
        };
        pipe["id"] = json!(uuid());
        pipe["turn"]["writeMode"] = json!("write");
        bind(&mut worker, &pipe);
        let key = json!({"id":pipe["id"],"sessionId":pipe["sessionId"],"turnId":pipe["turnId"]});
        let control = |fields: Value| {
            let mut frame = key.clone();
            frame
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            frame
        };
        send(&mut worker, &pipe);
        let start = read(&mut worker);
        assert_eq!(start["type"], "exec.started", "{start}");
        let mut output = Vec::new();
        let mut acks = Vec::new();
        let mut sent = false;
        loop {
            use base64::{Engine, engine::general_purpose::STANDARD};
            let frame = read(&mut worker);
            if frame["type"] != "session.tools.call" {
                assert_eq!(frame["turnId"], pipe["turnId"]);
            }
            match frame["type"].as_str().unwrap() {
                "exec.output" => {
                    output.extend(STANDARD.decode(frame["data"].as_str().unwrap()).unwrap());
                    send(
                        &mut worker,
                        &control(
                            json!({"type":"exec.ack","direction":"output","seq":frame["seq"]}),
                        ),
                    );
                    if !sent && output.ends_with(b"\n") {
                        send(
                            &mut worker,
                            &control(json!({"type":"exec.input","seq":0,"data":"aGVsbG8="})),
                        );
                        send(&mut worker, &control(json!({"type":"exec.end","seq":1})));
                        sent = true
                    }
                }
                "session.tools.call" => {
                    assert_eq!(frame["name"], "task_read");
                    send(
                        &mut worker,
                        &json!({"type":"session.tools.result","version":1,"binding":frame["binding"],"requestId":frame["requestId"],"result":{"ok":true,"data":{"challenge":"verified"}}}),
                    );
                }
                "exec.ack" => acks.push(frame["seq"].as_u64().unwrap()),
                "exec.done" => {
                    assert_eq!(frame["result"]["exitCode"], 0, "{frame}");
                    break;
                }
                _ => panic!("{frame}"),
            }
        }
        assert_eq!(acks, [0, 1]);
        assert_eq!(fs::read(work.join("native-progress")).unwrap(), b"ok");
        assert!(!work.join(".omp/mcp.json").exists());
        assert_eq!(
            String::from_utf8(output).unwrap().replace('\r', ""),
            "ready\nreceived\n"
        );
        send(&mut worker, &pipe);
        let replay = read(&mut worker);
        assert_eq!(replay["code"], "WORKER_SCOPE_FORBIDDEN");
        // No output, two acknowledged inputs, then MCP startup failure.
        // Only a verified reap may settle the failure and unblock this session.
        fs::write(work.join("probe-fail"), "").unwrap();
        let mut broken = pipe.clone();
        broken["id"] = json!(uuid());
        broken["turnId"] = json!(uuid());
        bind(&mut worker, &broken);
        send(&mut worker, &broken);
        assert_eq!(read(&mut worker)["type"], "exec.started");
        for seq in 0..2 {
            let mut frame = json!({"type":"exec.end","seq":seq,"id":broken["id"],"sessionId":broken["sessionId"],"turnId":broken["turnId"]});
            if seq == 0 {
                frame["type"] = json!("exec.input");
                frame["data"] = json!("aGVsbG8=");
            }
            send(&mut worker, &frame);
            let ack = read(&mut worker);
            assert_eq!(ack["type"], "exec.ack", "{ack}");
        }
        let failed = read(&mut worker);
        assert_eq!(failed["code"], "WORKER_CAPABILITY_UNAVAILABLE", "{failed}");
        send(
            &mut worker,
            &json!({"type":"turn.recover","id":uuid(),"lookup":{"sessionId":broken["sessionId"],"turnId":broken["turnId"],"after":0}}),
        );
        let evidence = read(&mut worker);
        assert_eq!(evidence["status"]["lastSeq"], 3, "{evidence}");
        assert_eq!(evidence["status"]["result"], failed);
        assert!(evidence["status"]["reaped"].is_string());
        assert!(evidence["status"]["resultDigest"].is_string());
        fs::remove_file(work.join("probe-fail")).unwrap();
        // The extra is already checked out, while the project needs its first
        // linked worktree. The extra intentionally precedes the project input.
        let extra = work.join("additional/tools");
        let source = root.join("work/project");
        let git = |dir: &Path, args: &[&str]| {
            assert!(
                Command::new("git")
                    .current_dir(dir)
                    .args(args)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        };
        for repo in [&extra, &source] {
            fs::create_dir_all(repo).unwrap();
            git(repo, &["init", "--template=", "-b", "main"]);
        }
        let url = "https://example.invalid/tools.git";
        git(&extra, &["remote", "add", "origin", url]);
        git(&extra, &["symbolic-ref", "HEAD", "refs/heads/test"]);
        fs::write(extra.join("draft"), "keep").unwrap();
        git(
            &source,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--allow-empty",
                "-m",
                "baseline",
            ],
        );
        pipe["inputs"] = json!([{"repoSlug":"tools","additional":{"bindingId":uuid(),"baseBranch":"main","url":url}}]);
        pipe["edit"] = json!([{"repoSlug":"tools","tree":true}]);
        for mixed in [false, true] {
            if mixed {
                pipe["plan"]["repos"] =
                    json!([{"repoSlug":"app","sourceDir":source,"baseBranch":"main"}]);
                pipe["inputs"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"repoSlug":"app"}));
                pipe["edit"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"repoSlug":"app","tree":true}));
            }
            pipe["id"] = json!(uuid());
            pipe["turnId"] = json!(uuid());
            bind(&mut worker, &pipe);
            send(&mut worker, &pipe);
            let start = read(&mut worker);
            assert_eq!(start["type"], "exec.started", "{start}");
            assert_eq!(fs::read(extra.join("draft")).unwrap(), b"keep");
            assert!(!work.join("repos/tools").exists());
            assert_eq!(work.join("repos/app/.git").is_file(), mixed);
            assert_eq!(read(&mut worker)["type"], "exec.output");
            // Cancellation must preempt output credit and the stalled child stdin.
            send(
                &mut worker,
                &json!({"type":"exec.cancel","id":pipe["id"],"sessionId":pipe["sessionId"],"turnId":pipe["turnId"]}),
            );
            let stopped = read(&mut worker);
            assert_eq!(stopped["type"], "exec.error", "{stopped}");
            assert_eq!(stopped["code"], "WORKER_TURN_CANCELLED");
            send(&mut worker, &pipe);
            assert_eq!(read(&mut worker)["code"], "WORKER_SCOPE_FORBIDDEN");
        }
    }
    let mut oversized = run.clone();
    oversized["id"] = json!(uuid());
    oversized["prompt"] = json!("oversized");
    send(&mut worker, &oversized);
    let rejected = read(&mut worker);
    assert_eq!(rejected["status"], 413, "{rejected}");
    assert_eq!(rejected["code"], "WORKER_OUTPUT_LIMIT");
    for (field, value) in [
        ("/turn/command", json!("cmd")),
        ("/plan/scope/projectId", json!("another")),
        ("/plan/workspaceDir", json!(root.join("tasks/t"))),
    ] {
        let mut denied = run.clone();
        *denied.pointer_mut(field).unwrap() = value;
        send(&mut worker, &denied);
        assert_eq!(read(&mut worker)["status"], 403);
    }
    send(&mut worker, &run);
    let line = read(&mut worker);
    assert_eq!(line["line"], "/wait", "{line}");
    assert_eq!(pids(), 1);
    send(&mut worker, &json!({"type":"ping"}));
    assert_eq!(read(&mut worker)["type"], "pong");
    let first = run["id"].clone();
    run["id"] = json!(uuid());
    send(&mut worker, &run);
    let busy = read(&mut worker);
    assert_eq!(busy["status"], 429, "{busy}");
    run["sessionId"] = json!(uuid());
    run["prompt"] = json!("next");
    send(&mut worker, &run);
    assert_eq!(read(&mut worker)["line"], "wait/next");
    assert_eq!(read(&mut worker)["result"]["exitCode"], 0);
    assert_eq!(pids(), 1);
    send(&mut worker, &json!({"type":"session.cancel","id":first}));
    let done = read(&mut worker);
    assert_eq!(done["id"], first);
    assert_ne!(done["result"]["exitCode"], 0);
    assert_eq!(pids(), 0);
    run["id"] = json!(uuid());
    run["prompt"] = json!("wait");
    send(&mut worker, &run);
    assert_eq!(read(&mut worker)["line"], "next/wait");
    worker.kill().unwrap();
    worker.wait().unwrap();
    assert_eq!(pids(), 1);
    let mut worker = launch(root);
    run["id"] = json!(uuid());
    run["sessionId"] = json!(uuid());
    run["prompt"] = json!("after");
    send(&mut worker, &run);
    assert_eq!(read(&mut worker)["line"], "wait/after");
    assert_eq!(read(&mut worker)["result"]["exitCode"], 0);
    assert_eq!(pids(), 0);
    run["id"] = json!(uuid());
    run["prompt"] = json!("wait");
    send(&mut worker, &run);
    assert_eq!(read(&mut worker)["line"], "after/wait");
    fs::write(root.join("policy.json"), b"{}").unwrap();
    let mut revoked = run.clone();
    revoked["id"] = json!(uuid());
    send(&mut worker, &revoked);
    assert_eq!(read(&mut worker)["status"], 403);
    drop(worker.stdin.take());
    assert!(worker.wait().unwrap().success());
    assert_eq!(pids(), 0);
    fs::File::open(work.join("guard"))
        .unwrap()
        .try_lock()
        .unwrap();
}
