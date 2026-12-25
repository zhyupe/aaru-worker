#![cfg(target_os = "linux")]
use aaru_worker::linux_view::View;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::PermissionsExt,
    time::{Duration, Instant},
};

#[test]
#[ignore = "needs a Linux user service manager, bubblewrap and cgroup v2"]
fn private_view_with_real_descendants() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    for path in ["", "input", "input/.git", "runtime", "output", "other"] {
        let item = root.join(path);
        fs::create_dir_all(&item).unwrap();
        fs::set_permissions(item, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(root.join("input/a"), "input").unwrap();
    fs::write(root.join("input/.git/config"), "git").unwrap();
    fs::write(root.join("other/secret"), "other").unwrap();
    // Only this test uses the shell as a stand-in for a runner.
    fs::copy("/usr/bin/dash", root.join("runtime/runner")).unwrap();
    for writable in [false, true] {
        let view = View::new(&root, writable).unwrap();
        let script = r#"
            test "$(cat /workspace/a)" = input || exit 21
            test ! -e "$1/other/secret" || exit 22
            test ! -e "$1/input/a" || exit 23
            test ! -e /run/user || exit 24
            if touch /workspace/new 2>/dev/null; then exit 25; fi
            if touch /workspace/.git/config 2>/dev/null; then exit 26; fi
            if touch /runtime/bad 2>/dev/null; then exit 27; fi
            if unshare -Ur true 2>/dev/null; then exit 28; fi
            if touch /output/ok 2>/dev/null; then test "$2" = yes || exit 29; else test "$2" = no || exit 30; fi
            printf ready
            read line
            echo "$line"
            setsid /bin/sh -c 'test ! -e "$1/other/secret" || exit 31
                if touch /workspace/.git/config 2>/dev/null; then exit 32; fi
                echo descendant-ready
                exec sleep 30' test "$1" &
            wait
        "#;
        let mut child = view
            .launch(&[
                "-c".into(),
                script.into(),
                "test".into(),
                root.to_str().unwrap().to_string(),
                if writable { "yes" } else { "no" }.into(),
            ])
            .unwrap();
        let (mut input, output, mut errors) = child.pipes().unwrap();
        let mut output = BufReader::new(output);
        let mut ready = [0; 5];
        if output.read_exact(&mut ready).is_err() {
            let mut why = String::new();
            errors.read_to_string(&mut why).unwrap();
            panic!("runner failed: {:?} {}", child.poll(), why);
        }
        assert_eq!(&ready, b"ready");
        writeln!(input, "continued").unwrap();
        let mut response = String::new();
        output.read_line(&mut response).unwrap();
        assert_eq!(response, "continued\n");
        assert_eq!(root.join("output/ok").exists(), writable);
        response.clear();
        output.read_line(&mut response).unwrap();
        assert_eq!(response, "descendant-ready\n");
        let start = Instant::now();
        child.terminate().unwrap();
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(output.read(&mut ready).unwrap(), 0);
        assert_eq!(fs::read(root.join("input/.git/config")).unwrap(), b"git");
    }
}
