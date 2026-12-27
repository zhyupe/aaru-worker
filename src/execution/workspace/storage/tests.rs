use super::*;
use crate::Session;
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

struct Fixture {
    temp: tempfile::TempDir,
    root: PathBuf,
    work: PathBuf,
    request: Value,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = canonical(temp.path()).unwrap().join("work");
        let work = root.join("tasks/t");
        fs::create_dir_all(&work).unwrap();
        let request = json!({"type":"task.usage","kind":"work","id":uuid(),"scanId":uuid(),
            "scope":{"taskId":"t","projectId":"p","profileId":"a"},"workspaceDir":work,
            "preflight":{"logicalBranch":"task/t","repos":[],"copies":{"snapshots":[],"additional":[]}}});
        Self {
            temp,
            root,
            work,
            request,
        }
    }
    fn cfg(&self, node: &str) -> Config {
        identity::execution_in(
            None,
            Some(&self.root),
            node,
            &self.temp.path().join("state"),
        )
        .unwrap()
    }
    fn add(&mut self, slug: &str) -> PathBuf {
        let source = self.root.join(slug);
        fs::create_dir(&source).unwrap();
        git(&source, &["init", "-b", "main"]).unwrap();
        fs::write(source.join("tracked"), "clean").unwrap();
        git(&source, &["add", "tracked"]).unwrap();
        git(
            &source,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-m",
                "base",
            ],
        )
        .unwrap();
        let repo = json!({"repoSlug":slug,"sourceDir":source,"baseBranch":"main"});
        prepare(&json!({"branch":"task/t","repos":[repo]}), &self.work, true).unwrap();
        self.request["preflight"]["repos"]
            .as_array_mut()
            .unwrap()
            .push(repo);
        source
    }
    fn cleanup(&self, usage: &Value) -> Value {
        let plan = &self.request["preflight"];
        json!({"type":"task.cleanup","id":uuid(),"scope":self.request["scope"],"history":[],"plan":{
            "kind":"conditional","nodeId":"node","taskId":"t","workspaceDir":self.work,
            "stepId":uuid(),"batchId":uuid(),"planDigest":"d".repeat(64),"authorization":"a".repeat(64),
            "logicalBranch":plan["logicalBranch"],"repos":plan["repos"],"copies":plan["copies"],
            "snapshot":usage["snapshot"],"heads":usage["heads"],"cutoffMs":now()}})
    }
}
fn uuid() -> String {
    Uuid::new_v4().to_string()
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
fn status(input: &Value) -> Value {
    let p = &input["plan"];
    json!({"type":"task.cleanup.status","id":uuid(),"scope":input["scope"],"taskId":"t","nodeId":"node",
        "workspaceDir":p["workspaceDir"],"stepId":p["stepId"],"planDigest":p["planDigest"]})
}
fn call(cfg: &Config, req: &Value) -> Value {
    Request::new(cfg, req, &AtomicBool::new(false))
        .unwrap()
        .run(&Mutex::default())
        .unwrap()
}
fn exchange(session: &mut Session, request: &Value) -> Value {
    let data = session
        .receive(&serde_json::to_vec(request).unwrap())
        .unwrap()
        .unwrap_or_else(|| {
            let event = session.executor.rx.blocking_recv().unwrap();
            session.executor.output(event)
        });
    serde_json::from_slice(&data).unwrap()
}

#[test]
fn negotiated_only_on_paired_connections_and_safely_replayed_after_restart() {
    let f = Fixture::new();
    let mut session = Session::new();
    let probe = json!({"type":"probe","executionVersions":[2],"workspaceUsageV1":true,"conditionalCleanupV1":true});
    session.executor.config = Some(Arc::new(f.cfg("stdio")));
    let local = exchange(&mut session, &probe);
    assert!(
        local["executionCapabilities"]
            .get("workspaceUsageV1")
            .is_none()
    );
    session.executor.config = Some(Arc::new(f.cfg("node")));
    assert_eq!(exchange(&mut session, &f.request)["status"], 403);
    let result = exchange(&mut session, &probe);
    assert_eq!(
        result["executionCapabilities"]["conditionalCleanupV1"],
        true
    );
    let usage = exchange(&mut session, &f.request);
    assert_eq!(usage["taskId"], "t");
    assert_eq!(usage["usage"]["complete"], true);
    assert_eq!(usage["usage"]["bytes"], "0");
    assert_eq!(usage["usage"]["missing"], false);
    assert!(usage["usage"].get("reason").is_none());
    thread::sleep(Duration::from_millis(2));
    let mut command = f.cleanup(&usage["usage"]);
    let mut bad = command.clone();
    bad["plan"]["force"] = json!(true);
    assert_eq!(exchange(&mut session, &bad)["status"], 400);
    let result = exchange(&mut session, &command);
    assert_eq!(result["type"], "task.cleaned");
    assert_eq!(result["nodeId"], "node");
    assert_eq!(result["receipt"]["workspace"], "done");
    assert!(!f.work.exists());
    drop(session);
    fs::create_dir_all(&f.work).unwrap();
    fs::write(f.work.join("replacement"), "protected").unwrap();
    let mut session = Session::new();
    session.executor.config = Some(Arc::new(f.cfg("node")));
    exchange(&mut session, &probe);
    assert_eq!(
        exchange(&mut session, &status(&command))["receipt"],
        result["receipt"]
    );
    command["id"] = json!(uuid());
    assert_eq!(
        exchange(&mut session, &command)["receipt"],
        result["receipt"]
    );
    command["history"] = json!([{"sessionId":uuid(),"profileId":"a"}]);
    assert_eq!(exchange(&mut session, &command)["status"], 409);
    command["plan"]["planDigest"] = json!("b".repeat(64));
    assert_eq!(exchange(&mut session, &status(&command))["status"], 409);
    assert_eq!(fs::read(f.work.join("replacement")).unwrap(), b"protected");
}

#[test]
fn metadata_counts_large_files_hardlinks_and_missing_without_creating_directories() {
    let f = Fixture::new();
    let cfg = f.cfg("node");
    let scans = Mutex::default();
    let run = |request: &Value| {
        Request::new(&cfg, request, &AtomicBool::new(false))
            .unwrap()
            .run(&scans)
            .unwrap()["usage"]
            .clone()
    };
    let logs = f.work.join("logs");
    fs::create_dir(&logs).unwrap();
    let file = logs.join("a");
    fs::File::create(&file)
        .unwrap()
        .set_len(1_234_567_890)
        .unwrap();
    fs::hard_link(&file, logs.join("b")).unwrap();
    let first = run(&f.request);
    assert_eq!(first["files"], 1);
    assert_eq!(first["parts"]["logs"], "1234567890");
    assert!(first.get("reason").is_none());
    let mut other = f.request.clone();
    let work = f.root.join("tasks/other");
    other["workspaceDir"] = json!(work);
    other["scope"]["taskId"] = json!("other");
    assert_eq!(run(&other)["missing"], true);
    assert!(!work.exists());
    fs::create_dir_all(work.join("scratch")).unwrap();
    fs::hard_link(&file, work.join("scratch/c")).unwrap();
    assert_eq!(run(&other)["bytes"], "0");
    assert!(run(&other)["reason"].is_string());
    assert!(run(&f.request)["reason"].is_string());
    other["scanId"] = json!(uuid());
    assert_eq!(run(&other)["parts"]["scratch"], "1234567890");
    let mut triage = f.request.clone();
    triage.as_object_mut().unwrap().remove("preflight");
    triage["kind"] = json!("triage");
    assert!(Request::new(&cfg, &triage, &AtomicBool::new(false)).is_err());
    triage["workspaceDir"] = json!(f.root.join(".aaru/triage/p"));
    assert_eq!(run(&triage)["missing"], true);
}

#[cfg(unix)]
#[test]
fn links_replacements_and_busy_workspaces_are_protected() {
    let f = Fixture::new();
    let cfg = f.cfg("node");
    let outside = f.root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("keep"), "data").unwrap();
    let usage = call(&cfg, &f.request);
    let command = f.cleanup(&usage["usage"]);
    let pin = cfg.coordinator().unwrap().pin(&f.work, false).unwrap();
    assert_eq!(call(&cfg, &f.request)["usage"]["reason"], "workspace_busy");
    drop(pin);
    std::os::unix::fs::symlink(&outside, f.work.join("logs")).unwrap();
    let unsafe_usage = call(&cfg, &f.request);
    assert_eq!(unsafe_usage["usage"]["complete"], false);
    assert_eq!(unsafe_usage["usage"]["bytes"], "0");
    assert_eq!(call(&cfg, &command)["receipt"]["state"], "failed");
    assert_eq!(fs::read(outside.join("keep")).unwrap(), b"data");
    assert!(f.work.join("logs").is_symlink());
}

#[cfg(unix)]
#[test]
fn strict_cutoff_includes_empty_directories_and_exact_nanoseconds() {
    let f = Fixture::new();
    let cfg = f.cfg("node");
    let child = f.work.join("logs");
    fs::create_dir(&child).unwrap();
    let cutoff = 1_700_000_000_000i64;
    let base = UNIX_EPOCH + Duration::from_millis(cutoff as u64);
    fs::File::open(&f.work)
        .unwrap()
        .set_modified(base - Duration::from_secs(2))
        .unwrap();
    for delta in [500_000i64, 0, -500_000] {
        fs::File::open(&child)
            .unwrap()
            .set_modified(
                base - Duration::from_secs(1)
                    + Duration::from_nanos((1_000_000_000 + delta) as u64),
            )
            .unwrap();
        let usage = call(&cfg, &f.request);
        assert_eq!(
            usage["usage"]["latestNs"],
            (cutoff * 1_000_000 + delta).to_string()
        );
        let mut command = f.cleanup(&usage["usage"]);
        command["plan"]["cutoffMs"] = json!(cutoff);
        let result = call(&cfg, &command);
        assert_eq!(
            result["receipt"]["state"],
            if delta < 0 { "done" } else { "failed" }
        );
        assert_eq!(result["receipt"]["workspace"], result["receipt"]["state"]);
        assert_eq!(f.work.exists(), delta >= 0);
    }
}

#[test]
fn released_checkout_requires_publication_and_removes_only_the_expected_branch() {
    let mut f = Fixture::new();
    let source = f.add("a");
    let cfg = f.cfg("node");
    let checkout = f.work.join("repos/a");
    git(
        &checkout,
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--allow-empty",
            "-m",
            "delivered",
        ],
    )
    .unwrap();
    let head = commit(&checkout, "HEAD").unwrap();
    git(
        &source,
        &["worktree", "remove", "--", checkout.to_str().unwrap()],
    )
    .unwrap();
    assert_eq!(
        call(&cfg, &f.request)["usage"]["reason"],
        "workspace_unverified"
    );
    let remote = "refs/remotes/origin/published";
    git(&source, &["update-ref", remote, &head]).unwrap();
    let usage = call(&cfg, &f.request);
    assert_eq!(usage["usage"]["heads"], json!([head]));
    git(&source, &["update-ref", "-d", remote]).unwrap();
    assert_eq!(
        call(&cfg, &f.cleanup(&usage["usage"]))["receipt"]["state"],
        "failed"
    );
    assert_eq!(commit(&source, "refs/heads/task/t").unwrap(), head);
    git(&source, &["update-ref", remote, &head]).unwrap();
    let fresh = call(&cfg, &f.request);
    let result = call(&cfg, &f.cleanup(&fresh["usage"]));
    assert_eq!(result["receipt"]["state"], "done", "{result}");
    assert!(!f.work.exists());
    assert_eq!(git(&source, &["branch", "--list", "task/t"]).unwrap(), "");
    assert_eq!(commit(&source, remote).unwrap(), head);
}

#[test]
fn interrupted_ref_transaction_remains_unknown_and_never_replays() {
    let mut f = Fixture::new();
    let source = f.add("a");
    let cfg = f.cfg("node");
    let checkout = f.work.join("repos/a");
    git(
        &source,
        &["worktree", "remove", "--", checkout.to_str().unwrap()],
    )
    .unwrap();
    git(&source, &["pack-refs", "--all"]).unwrap();
    let refs = source.join(".git/packed-refs");
    let original = fs::read(&refs).unwrap();
    git(&source, &["config", "core.packedRefsTimeout", "10000"]).unwrap();
    let usage = call(&cfg, &f.request);
    let input = f.cleanup(&usage["usage"]);
    // Hold the second lock so cancellation happens inside update-ref, not
    // during preflight. The loose ref lock proves Git began the transaction.
    let packed = source.join(".git/packed-refs.lock");
    let loose = source.join(".git/refs/heads/task/t.lock");
    fs::write(&packed, "").unwrap();
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let job = scope.spawn(|| {
            Request::new(&cfg, &input, &stop)
                .unwrap()
                .run(&Mutex::default())
        });
        let deadline = Instant::now() + Duration::from_secs(8);
        while !loose.exists() && !job.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        stop.store(true, Ordering::Release);
        assert!(job.join().unwrap().is_err());
        assert!(loose.exists());
    });
    fs::remove_file(packed).unwrap();
    fs::remove_file(loose).unwrap();
    // Check before any status/replay RPC: a surviving Windows Git writer
    // can acquire the released lock and delete the packed branch late.
    #[cfg(windows)]
    thread::sleep(Duration::from_millis(1200));
    assert_eq!(fs::read(&refs).unwrap(), original);
    assert_eq!(
        commit(&source, "refs/heads/task/t").unwrap(),
        usage["usage"]["heads"][0]
    );
    let receipt = call(&cfg, &status(&input))["receipt"].clone();
    assert_eq!(receipt["state"], "unknown");
    assert_eq!(receipt["repos"], json!(["unknown"]));
    assert_eq!(call(&cfg, &input)["receipt"], receipt);

    let owner = cfg.coordinator().unwrap();
    let cancel = AtomicBool::new(false);
    let targets = || Ok(vec![f.work.clone(), source.clone()]);
    thread::scope(|scope| {
        // Bound the regression: a still-Started receipt would otherwise leave
        // both the writer and the inspection waiting indefinitely.
        let (done, until) = std::sync::mpsc::channel::<()>();
        let stop = &cancel;
        scope.spawn(move || {
            if until.recv_timeout(Duration::from_secs(3)).is_err() {
                stop.store(true, Ordering::Release);
            }
        });
        let conflict = owner.workspace(Uuid::new_v4(), "retry".into(), &cancel, targets, || {
            panic!("quarantined workspace was writable")
        });
        assert_eq!(conflict.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(
            owner
                .inspect(&cancel, targets, || commit(&source, "refs/heads/task/t"))
                .unwrap(),
            usage["usage"]["heads"][0]
        );
        let sibling = owner.workspace(
            Uuid::new_v4(),
            "sibling".into(),
            &cancel,
            || Ok(vec![f.root.join("tasks/other"), source.clone()]),
            || Ok(json!("published")),
        );
        assert_eq!(sibling.unwrap(), "published");
        done.send(()).unwrap();
    });
    drop(cfg);
    let cfg = f.cfg("node");
    assert_eq!(call(&cfg, &status(&input))["receipt"], receipt);
    assert_eq!(call(&cfg, &input)["receipt"], receipt);
    assert_eq!(fs::read(refs).unwrap(), original);
    assert_eq!(
        commit(&source, "refs/heads/task/t").unwrap(),
        usage["usage"]["heads"][0]
    );
    assert!(f.work.exists());
}

#[test]
fn checks_the_whole_plan_before_removing_two_clean_worktrees() {
    let mut f = Fixture::new();
    let a = f.add("a");
    let b = f.add("b");
    let cfg = f.cfg("node");
    let index = a.join(".git/worktrees/a/index");
    let before = fs::metadata(&index).unwrap().modified().unwrap();
    let usage = call(&cfg, &f.request);
    assert!(usage["usage"].get("reason").is_none(), "{usage}");
    assert_eq!(fs::metadata(&index).unwrap().modified().unwrap(), before);
    let command = f.cleanup(&usage["usage"]);
    let pending = f.work.join("repos/b/untracked");
    fs::write(&pending, "do not delete").unwrap();
    assert_eq!(call(&cfg, &command)["receipt"]["state"], "failed");
    assert!(f.work.join("repos/a/tracked").exists());
    assert_eq!(fs::read(&pending).unwrap(), b"do not delete");
    fs::remove_file(pending).unwrap();
    let usage = call(&cfg, &f.request);
    let command = f.cleanup(&usage["usage"]);
    let result = call(&cfg, &command);
    assert_eq!(
        result["receipt"]["repos"],
        json!(["done", "done"]),
        "{result}"
    );
    assert_eq!(result["receipt"]["workspace"], "done");
    assert!(!f.work.exists());
    for source in [a, b] {
        assert_eq!(git(&source, &["branch", "--list", "task/t"]).unwrap(), "");
        assert_eq!(
            git(&source, &["branch", "--show-current"]).unwrap(),
            "main\n"
        );
        assert_eq!(fs::read(source.join("tracked")).unwrap(), b"clean");
    }
}

#[test]
fn preflight_rejects_external_filters_and_unpublished_commits() {
    let mut f = Fixture::new();
    let source = f.add("a");
    let cfg = f.cfg("node");
    git(&source, &["config", "filter.test.clean", "false"]).unwrap();
    assert_eq!(
        call(&cfg, &f.request)["usage"]["reason"],
        "workspace_unverified"
    );
    git(&source, &["config", "--unset", "filter.test.clean"]).unwrap();
    git(
        &f.work.join("repos/a"),
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--allow-empty",
            "-m",
            "unpublished",
        ],
    )
    .unwrap();
    assert_eq!(
        call(&cfg, &f.request)["usage"]["reason"],
        "workspace_unverified"
    );
}

#[test]
fn registered_snapshots_and_additional_clones_must_match_disk() {
    let mut f = Fixture::new();
    let source = f.add("a");
    let cfg = f.cfg("node");
    let sha = commit(&source, "HEAD").unwrap();
    snapshot(&f.work, &source, "a", &sha).unwrap();
    // Match Checkout::run: the clone identity includes the native admin path.
    let additional = f.work.join("additional").join("tools");
    git(
        &f.work,
        &[
            "clone",
            "--no-hardlinks",
            "--",
            source.to_str().unwrap(),
            additional.to_str().unwrap(),
        ],
    )
    .unwrap();
    git(&additional, &["switch", "-c", "task/t"]).unwrap();
    let identity = repository::identity_of(&additional).unwrap();
    let copies = &mut f.request["preflight"]["copies"];
    copies["snapshots"] = json!([{"repoSlug":"a","sha":sha}]);
    copies["additional"] = json!([{"repoSlug":"tools","cloneIdentity":"f".repeat(64)}]);
    assert_eq!(
        call(&cfg, &f.request)["usage"]["reason"],
        "workspace_unverified"
    );
    f.request["preflight"]["copies"]["additional"][0]["cloneIdentity"] = json!(identity);
    let usage = call(&cfg, &f.request);
    assert!(usage["usage"].get("reason").is_none(), "{usage}");
    fs::write(additional.join("pending"), "not published").unwrap();
    let result = call(&cfg, &f.cleanup(&usage["usage"]));
    assert_eq!(result["receipt"]["state"], "failed");
    assert!(f.work.join("repos/a/tracked").exists());
    assert!(additional.join("pending").exists());
    fs::remove_file(additional.join("pending")).unwrap();
    let tracked = additional.join("tracked");
    let mut permissions = fs::metadata(&tracked).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(tracked, permissions).unwrap();
    let fresh = call(&cfg, &f.request);
    assert!(fresh["usage"].get("reason").is_none(), "{fresh}");
    let result = call(&cfg, &f.cleanup(&fresh["usage"]));
    assert_eq!(result["receipt"]["state"], "done", "{result}");
    assert!(!f.work.exists());
    assert_eq!(commit(&source, "HEAD").unwrap(), sha);
}

#[test]
fn detached_snapshot_accepts_the_registered_tip_but_not_an_unpublished_stash() {
    let mut f = Fixture::new();
    let source = f.add("a");
    let cfg = f.cfg("node");
    let tree = git(&source, &["rev-parse", "HEAD^{tree}"]).unwrap();
    let make_commit = |path: &Path, msg: &str| {
        git(
            path,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "commit-tree",
                tree.trim(),
                "-p",
                "HEAD",
                "-m",
                msg,
            ],
        )
        .unwrap()
        .trim()
        .to_owned()
    };
    let sha = make_commit(&source, "detached");
    let dir = snapshot(&f.work, &source, "a", &sha).unwrap();
    f.request["preflight"]["copies"]["snapshots"] = json!([{"repoSlug":"a","sha":sha}]);
    let usage = call(&cfg, &f.request);
    assert!(usage["usage"].get("reason").is_none(), "{usage}");
    let stash = make_commit(&dir, "private");
    git(&dir, &["update-ref", "refs/stash", &stash]).unwrap();
    assert_eq!(
        call(&cfg, &f.request)["usage"]["reason"],
        "workspace_unverified"
    );
    assert_eq!(commit(&dir, "refs/stash").unwrap(), stash);
}

#[test]
fn interrupted_steps_remain_unknown_but_a_durable_prefix_is_conclusive() {
    let f = Fixture::new();
    let cfg = f.cfg("node");
    let owner = cfg.coordinator().unwrap();
    let step = uuid();
    let other = uuid();
    let source = f.root.join("source");
    let mut pending = json!({"state":"unknown","stepId":step,"planDigest":"d".repeat(64),
        "repos":["done","pending"],"workspace":"pending"});
    owner
        .storage_start(
            &step,
            "scope".into(),
            "plan",
            vec![f.work.clone()],
            &pending,
        )
        .unwrap();
    pending["stepId"] = json!(other);
    pending["repos"][1] = json!("unknown");
    owner
        .storage_start(
            &other,
            "scope".into(),
            "plan",
            vec![f.root.join("tasks/another"), source.clone()],
            &pending,
        )
        .unwrap();
    drop(cfg);
    let cfg = f.cfg("node");
    let owner = cfg.coordinator().unwrap();
    let result = owner.storage_lookup(&step, "scope", None).unwrap().unwrap();
    assert_eq!(result["state"], "failed");
    assert_eq!(result["repos"], json!(["done", "pending"]));
    assert_eq!(
        owner.storage_lookup(&other, "scope", None).unwrap(),
        Some(pending)
    );
    assert!(owner.storage_lookup(&other, "another", None).is_err());
    assert!(
        owner
            .storage_lookup(&uuid(), "scope", None)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        owner
            .storage_inspect(&f.work, vec![f.work.clone(), source], || Ok(7))
            .unwrap(),
        7
    );
    assert!(f.work.is_dir());
}

#[test]
fn rescan_does_not_adopt_a_replacement_after_a_confirmed_removal() {
    let f = Fixture::new();
    let repos = f.work.join("repos");
    fs::create_dir_all(repos.join("one")).unwrap();
    fs::create_dir(repos.join("two")).unwrap();
    let mut tree = Inventory::scan(&f.root, &f.work, &|| Ok(())).unwrap();
    let mut changed = false;
    tree.remove(&f.work, Path::new("repos/one"), &|| Ok(()), &mut changed)
        .unwrap();
    assert!(changed && tree == Inventory::scan(&f.root, &f.work, &|| Ok(())).unwrap());
    fs::rename(repos.join("two"), f.root.join("moved")).unwrap();
    fs::create_dir(repos.join("two")).unwrap();
    assert!(tree != Inventory::scan(&f.root, &f.work, &|| Ok(())).unwrap());
    assert!(
        tree.remove(&f.work, Path::new("repos/two"), &|| Ok(()), &mut changed)
            .is_err()
    );
    assert!(repos.join("two").exists());
}
