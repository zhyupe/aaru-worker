use serde_json::{Value, json};
use std::io::{Read, Write};
use std::process::{Command, Stdio};

const BINARY: &str = env!("CARGO_BIN_EXE_aaru-worker");

fn frame(body: &[u8]) -> Vec<u8> {
    let mut result = (body.len() as u32).to_be_bytes().to_vec();
    result.extend_from_slice(body);
    result
}

fn read(stream: &mut impl Read) -> Value {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).unwrap();
    let len = u32::from_be_bytes(prefix) as usize;
    assert!((1..=1_056_768).contains(&len));
    let mut data = vec![0; len];
    stream.read_exact(&mut data).unwrap();
    serde_json::from_slice(&data).unwrap()
}

#[test]
fn private_channel_is_big_endian_connect_only() {
    let root = tempfile::tempdir().unwrap();
    let mut child = Command::new(BINARY)
        .current_dir(root.path())
        .env("AARU_HOME", root.path())
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut input = child.stdin.take().unwrap();
    assert_eq!(
        read(&mut output),
        json!({"type":"stdio.hello", "protocol":1, "version":env!("CARGO_PKG_VERSION")})
    );
    for byte in frame(br#"{"type":"probe"}"#) {
        input.write_all(&[byte]).unwrap();
    }
    let inventory = read(&mut output);
    assert_eq!(inventory["type"], "probe.result");
    assert_eq!(inventory["inventory"]["capabilities"], json!({}));
    assert!(inventory.get("ownerPolicy").is_none());
    let id = "22222222-2222-4222-8222-222222222222";
    let mut frames = vec![];
    for msg in [
        json!({"type":"session.cancel","id":id}),
        json!({"type":"task.upload","id":id}),
        json!({"type":"task.git","id":id,"command":{"op":"push"}}),
        json!({"type":"task.stat","id":id,"workspaceDir":"work","kind":"work",
            "scope":{"projectId":"p","taskId":"t","profileId":"profile"}}),
        json!({"type":"ping"}),
    ] {
        frames.extend(frame(&serde_json::to_vec(&msg).unwrap()));
    }
    input.write_all(&frames).unwrap();
    let error = read(&mut output);
    assert_eq!(error["id"], id);
    assert_eq!(error["code"], "INVALID_WORKER_TASK");
    let retired = read(&mut output);
    assert_eq!(retired["id"], id);
    assert_eq!(retired["code"], "MANAGED_GIT_RETIRED");
    assert_eq!(
        read(&mut output),
        json!({"type":"task.stat.result","id":id,"status":"denied"})
    );
    assert_eq!(read(&mut output), json!({"type":"pong"}));
    drop(input);
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    assert_eq!(root.path().read_dir().unwrap().count(), 0);
}

#[test]
fn regular_files_are_not_a_private_pipe() {
    let input = tempfile::tempfile().unwrap();
    let result = Command::new(BINARY)
        .arg("--stdio")
        .stdin(input)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
}
#[test]
fn stdio_cannot_be_mixed_with_remote_options() {
    let result = Command::new(BINARY)
        .args(["--stdio", "--server", "https://sentinel.invalid"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(
        !String::from_utf8(result.stderr)
            .unwrap()
            .contains("sentinel")
    );
}
