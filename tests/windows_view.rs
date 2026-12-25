#![cfg(windows)]
use aaru_worker::windows_view::View;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    time::{Duration, Instant},
};

#[test]
#[ignore = "only in an isolated child"]
fn view_peer() {
    let mut request = String::new();
    std::io::stdin().read_line(&mut request).unwrap();
    assert_eq!(request.trim(), "continue");
    assert_eq!(fs::read("a").unwrap(), b"input");
    assert!(fs::write("a", "bad").is_err());
    assert!(fs::write(".git/config", "bad").is_err());
    assert!(fs::write("../runtime/new", "bad").is_err());
    assert!(fs::read("../../other").is_err());
    fs::write("../temp/scratch", "ok").unwrap();
    if fs::write("../output/result", "ok").is_ok() {
        println!("output-write")
    } else {
        println!("output-readonly")
    }
}

#[test]
#[ignore = "only as a descendant of the test runner"]
fn descendant() {
    assert!(fs::write(".git/config", "no").is_err());
    assert!(fs::read("../../other").is_err());
    fs::write("../output/ready", "running").unwrap();
    std::thread::sleep(Duration::from_secs(25));
}

#[test]
#[ignore = "only in an isolated child"]
fn parent() {
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "descendant", "--ignored", "--nocapture"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn cancellation_drains_the_entire_appcontainer_job() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("other"), "private").unwrap();
    let view = View::create(dir.path(), true).unwrap();
    let root = view.directory().to_owned();
    fs::copy(
        std::env::current_exe().unwrap(),
        root.join("runtime/runner.exe"),
    )
    .unwrap();
    fs::create_dir(root.join("input/.git")).unwrap();
    fs::write(root.join("input/.git/config"), "original").unwrap();
    let mut child = view
        .launch(&[
            "--exact".into(),
            "parent".into(),
            "--ignored".into(),
            "--nocapture".into(),
        ])
        .unwrap();
    let (_, mut output, mut errors) = child.pipes().unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !root.join("output/ready").exists() {
        if let Some(exit) = child.poll().unwrap() {
            let mut data = String::new();
            output.read_to_string(&mut data).unwrap();
            errors.read_to_string(&mut data).unwrap();
            panic!("unexpected exit {exit} {data}");
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    child.terminate().unwrap();
    assert_eq!(
        fs::read(root.join("input/.git/config")).unwrap(),
        b"original"
    );
    assert!(Instant::now() < deadline);
}

#[test]
fn private_windows_view() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("other"), "hidden").unwrap();
    for writable in [false, true] {
        let view = View::create(dir.path(), writable).unwrap();
        let root = view.directory().to_owned();
        fs::copy(
            std::env::current_exe().unwrap(),
            root.join("runtime/runner.exe"),
        )
        .unwrap();
        fs::create_dir(root.join("input/.git")).unwrap();
        fs::write(root.join("input/.git/config"), "config").unwrap();
        fs::write(root.join("input/a"), "input").unwrap();
        let mut child = view
            .launch(&[
                "--exact".into(),
                "view_peer".into(),
                "--ignored".into(),
                "--nocapture".into(),
            ])
            .unwrap();
        let (mut input, mut output, mut error) = child.pipes().unwrap();
        let _ = writeln!(input, "continue");
        drop(input);
        let deadline = Instant::now() + Duration::from_secs(8);
        let status = loop {
            if let Some(n) = child.poll().unwrap() {
                break n;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut printed = String::new();
        output.read_to_string(&mut printed).unwrap();
        error.read_to_string(&mut printed).unwrap();
        assert_eq!(status, 0, "{printed}");
        assert!(
            printed.contains(if writable {
                "output-write"
            } else {
                "output-readonly"
            }),
            "{printed}"
        );
        assert_eq!(root.join("output/result").is_file(), writable);
        assert_eq!(
            fs::read(root.join(Path::new("input/.git/config"))).unwrap(),
            b"config"
        );
    }
}
