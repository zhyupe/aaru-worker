//! Archive only an authorized, idle, clean checkout. Never prune unrelated worktrees.
use super::*;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, time::Instant};
use uuid::Uuid;

const OWNER: &str = "WORKTREE_OWNERSHIP_MISMATCH";
const PROTECTED: &str = "WORKTREE_PROTECTED_BRANCH";
const DIRTY: &str = "WORKTREE_REMOVE_FAILED";

fn error(id: &Value, status: u16, code: &str) -> Value {
    json!({"type":"task.error","id":id,"status":status,"code":code,"message":"Worker cleanup did not complete"})
}
fn dir(path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        other => {
            let meta = other?;
            require(meta.is_dir() && !meta.is_symlink() && same(path, &canonical(path)?))?;
            let _pin = identity::workspace(path, &mut Command::new(""))?;
            Ok(true)
        }
    }
}
fn cleanup_plan(input: &Value) -> Option<Value> {
    let mut plan = input["plan"].clone();
    let scope = &input["scope"];
    if plan["taskId"] != scope["taskId"] {
        return None;
    }
    let mut sessions = BTreeSet::new();
    for id in plan["sessionIds"].as_array().into_iter().flatten() {
        if !sessions.insert(Uuid::try_parse(id.as_str()?).ok()?) {
            return None;
        }
    }
    for entry in input["history"].as_array()? {
        if !sessions.remove(&Uuid::try_parse(entry["sessionId"].as_str()?).ok()?) {
            return None;
        }
    }
    if !sessions.is_empty() {
        return None;
    }
    plan["scope"] = scope.clone();
    Some(plan)
}
fn history_keys(input: &Value) -> io::Result<Vec<String>> {
    let scope = &input["scope"];
    let mut keys = Vec::new();
    for item in input["history"]
        .as_array()
        .ok_or(io::ErrorKind::InvalidData)?
    {
        for kind in ["codex", "omp", "claude"] {
            let raw = serde_json::to_vec(&json!([
                scope["projectId"],
                scope["taskId"],
                item["profileId"],
                input["plan"]["workspaceDir"],
                item["sessionId"],
                kind
            ]))?;
            keys.push(format!("{:x}", Sha256::digest(raw)));
        }
    }
    Ok(keys)
}
fn targets(cfg: &Config, plan: &Value, work: &Path) -> io::Result<Vec<PathBuf>> {
    require(cfg.current() && cfg.directory(plan).as_deref() == Some(work))?;
    if dir(work)? {
        dir(&work.join("repos"))?;
    }
    if plan["kind"] == "workspace" {
        return Ok(vec![work.to_owned()]);
    }
    let repo = &plan["repo"];
    let slug = repo["repoSlug"]
        .as_str()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let branch = plan["logicalBranch"]
        .as_str()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut paths = vec![work.join("repos").join(slug)];
    for r in std::iter::once(repo).chain(plan["alternatives"].as_array().into_iter().flatten()) {
        require(r["repoSlug"] == slug && r.get("standalone").is_none())?;
        let source = Path::new(r["sourceDir"].as_str().ok_or(io::ErrorKind::InvalidInput)?);
        require(
            cfg.policy
                .allowed_roots
                .iter()
                .any(|p| contains(p.as_ref(), source))
                && !contains(work, source)
                && dir(source)?,
        )?;
        let store = common(source)?;
        require(
            !contains(work, &store)
                && cfg
                    .policy
                    .allowed_roots
                    .iter()
                    .any(|p| contains(p.as_ref(), &store)),
        )?;
        paths.extend(metadata(&store, branch)?);
    }
    Ok(paths)
}
fn clean(path: &Path) -> io::Result<bool> {
    Ok(git(
        path,
        &[
            "status",
            "--porcelain",
            "--ignored",
            "--untracked-files=all",
            "--ignore-submodules=none",
        ],
    )?
    .is_empty())
}
fn verify_snapshots(root: &Path) -> io::Result<()> {
    for group in fs::read_dir(root)? {
        let group = group?.path();
        require(dir(&group)?)?;
        for entry in fs::read_dir(&group)? {
            let path = entry?.path();
            let sha = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(io::ErrorKind::InvalidInput)?;
            require(
                matches!(sha.len(), 40 | 64)
                    && sha.bytes().all(|b| b.is_ascii_hexdigit())
                    && dir(&path)?
                    && dir(&path.join(".git"))?
                    && same(&common(&path)?, &path.join(".git"))
                    && commit(&path, "HEAD")? == sha
                    && clean(&path)?
                    && git(
                        &path,
                        &["rev-list", "-1", "--branches", "--not", "--remotes=origin"],
                    )?
                    .trim()
                    .is_empty()
                    && git(&path, &["worktree", "list", "--porcelain", "-z"])?
                        .split("\0\0")
                        .filter(|s| !s.is_empty())
                        .count()
                        == 1,
            )?;
        }
    }
    Ok(())
}
fn workspace(work: &Path) -> io::Result<()> {
    if !dir(work)? {
        return Ok(());
    }
    let repos = work.join("repos");
    if dir(&repos)? {
        require(fs::read_dir(&repos)?.next().is_none())?;
    }
    // Do not remove unknown checkout layouts, extra clones or arbitrary files.
    let mut children = Vec::new();
    for item in fs::read_dir(work)? {
        let item = item?;
        let path = item.path();
        let name = item.file_name();
        if name == ".omp" {
            require(dir(&path)?)?;
            fs::remove_dir(path)?;
            continue;
        }
        if name == "repos" {
            continue;
        }
        require(
            matches!(
                name.to_str(),
                Some("scratch" | "logs" | "artifacts" | "snapshots")
            ) && dir(&path)?,
        )?;
        if name == "snapshots" {
            verify_snapshots(&path)?;
        }
        children.push(path);
    }
    if dir(&repos)? {
        fs::remove_dir(&repos)?;
    }
    for child in children {
        require(dir(&child)?)?;
        if child.file_name() == Some(std::ffi::OsStr::new("snapshots")) {
            verify_snapshots(&child)?;
        }
        fs::remove_dir_all(child)?;
    }
    fs::remove_dir(work)
}
fn repository(plan: &Value, work: &Path) -> Result<(), &'static str> {
    let repo = &plan["repo"];
    let source = Path::new(repo["sourceDir"].as_str().ok_or(OWNER)?);
    let branch = plan["logicalBranch"].as_str().ok_or(OWNER)?;
    let target = work
        .join("repos")
        .join(repo["repoSlug"].as_str().ok_or(OWNER)?);
    let name = target.to_str().ok_or(OWNER)?;
    let reference = format!("refs/heads/{branch}");
    let exists = dir(&target).map_err(|_| OWNER)?;
    let primary = common(source).map_err(|_| OWNER)?;
    let mut stores = BTreeSet::new();
    let mut matched = false;
    for candidate in
        std::iter::once(repo).chain(plan["alternatives"].as_array().into_iter().flatten())
    {
        let src = Path::new(candidate["sourceDir"].as_str().ok_or(OWNER)?);
        if branch.eq_ignore_ascii_case(candidate["baseBranch"].as_str().ok_or(OWNER)?) {
            return Err(PROTECTED);
        }
        let store = common(src).map_err(|_| OWNER)?;
        if !stores.insert(store.clone()) {
            continue;
        }
        let listing = git(src, &["worktree", "list", "--porcelain", "-z"]).map_err(|_| OWNER)?;
        for row in listing.split("\0\0").filter(|r| !r.is_empty()) {
            let mut fields = row.split('\0');
            let location = fields
                .next()
                .and_then(|p| p.strip_prefix("worktree "))
                .ok_or(OWNER)?;
            let owns = fields
                .clone()
                .any(|f| f.strip_prefix("branch ") == Some(&reference));
            if same(Path::new(location), &target) {
                if matched
                    || !owns
                    || !same(&store, &primary)
                    || fields.any(|f| f.starts_with("locked"))
                {
                    return Err(OWNER);
                }
                matched = true;
            } else if owns {
                return Err(PROTECTED);
            }
        }
    }
    if !matched {
        return if exists { Err(OWNER) } else { Ok(()) };
    }
    let remote = git(
        source,
        &[
            "for-each-ref",
            "--format=%(symref)",
            "refs/remotes/origin/HEAD",
        ],
    )
    .map_err(|_| OWNER)?;
    if remote.trim_end() == format!("refs/remotes/origin/{branch}") {
        return Err(PROTECTED);
    }
    let head = commit(source, &reference).map_err(|_| OWNER)?;
    if let Some(expected) = plan.get("deliveredHead") {
        if expected != &head {
            return Err("CLEANUP_BLOCKED");
        }
    } else {
        let base = format!("refs/heads/{}", repo["baseBranch"].as_str().ok_or(OWNER)?);
        git(source, &["merge-base", "--is-ancestor", &head, &base]).map_err(|_| DIRTY)?;
    }
    if exists {
        if !same(&common(&target).map_err(|_| OWNER)?, &primary)
            || git(&target, &["symbolic-ref", "HEAD"])
                .map_err(|_| OWNER)?
                .trim_end()
                != reference
            || commit(&target, "HEAD").map_err(|_| OWNER)? != head
        {
            return Err(OWNER);
        }
        if !clean(&target).map_err(|_| DIRTY)? {
            return Err(DIRTY);
        }
    } else {
        let mut count = 0;
        for row in fs::read_dir(primary.join("worktrees")).map_err(|_| OWNER)? {
            let path = row.map_err(|_| OWNER)?.path();
            if !dir(&path).map_err(|_| OWNER)? {
                return Err(OWNER);
            }
            let gitdir = fs::read_to_string(path.join("gitdir")).map_err(|_| OWNER)?;
            if same(Path::new(gitdir.trim_end()), &target.join(".git")) {
                if fs::read_to_string(path.join("HEAD"))
                    .map_err(|_| OWNER)?
                    .trim_end()
                    != format!("ref: {reference}")
                {
                    return Err(OWNER);
                }
                count += 1;
            }
        }
        if count != 1 {
            return Err(OWNER);
        }
    }
    git(source, &["worktree", "remove", "--", name]).map_err(|_| DIRTY)?;
    if plan.get("deliveredHead").is_none() {
        let listing = git(source, &["worktree", "list", "--porcelain", "-z"]).map_err(|_| OWNER)?;
        if listing
            .split('\0')
            .any(|f| f.strip_prefix("branch ") == Some(&reference))
        {
            return Err(PROTECTED);
        }
        git(
            source,
            &["update-ref", "--no-deref", "-d", &reference, &head],
        )
        .map_err(|_| DIRTY)?;
    }
    Ok(())
}

fn execute(
    cfg: &Config,
    input: &Value,
    plan: &Value,
    work: &Path,
    cancel: &AtomicBool,
) -> io::Result<Value> {
    let owner = cfg.coordinator()?;
    let id = &input["id"];
    let key = Uuid::try_parse(id.as_str().ok_or(io::ErrorKind::InvalidInput)?)
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let whole = plan["kind"] == "workspace";
    let until = Instant::now() + Duration::from_secs(58);
    let wait = |path: &Path, exclusive| loop {
        if cancel.load(Ordering::Acquire) || Instant::now() >= until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match owner.pin(path, exclusive) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25))
            }
            other => return other,
        }
    };
    let _pin = wait(work, whole)?;
    let _repo = if whole {
        None
    } else {
        Some(wait(
            &work.join("repos").join(
                plan["repo"]["repoSlug"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidData)?,
            ),
            true,
        )?)
    };
    let keys = history_keys(input)?;
    owner.workspace(
        key,
        cfg.operation_scope(input)?,
        cancel,
        || targets(cfg, plan, work),
        || {
            if cancel.load(Ordering::Acquire) || !cfg.current() || Instant::now() >= until {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if whole {
                if workspace(work).is_err() {
                    return Ok(error(id, 409, DIRTY));
                }
                owner.discard_native(
                    &cfg.records,
                    &cfg.node_id,
                    input["scope"]["taskId"]
                        .as_str()
                        .ok_or(io::ErrorKind::InvalidData)?,
                )?;
                for k in &keys {
                    cfg.discard_history(k)?;
                }
            } else if let Err(code) = repository(plan, work) {
                return Ok(error(id, 409, code));
            }
            Ok(json!({"type":"task.cleaned","id":id}))
        },
    )
}
impl Executor {
    pub(crate) fn cleanup(&mut self, id: &str, input: Value) -> Result<(), (u16, &'static str)> {
        if self.task_slots_full() || self.jobs.contains_key(id) {
            return Err((429, "WORKER_BUSY"));
        }
        let denied = (403, "WORKER_SCOPE_FORBIDDEN");
        let cfg = self.config.clone().ok_or(denied)?;
        if input["scope"]["taskId"] != input["plan"]["taskId"] {
            return Err(denied);
        }
        let plan = cleanup_plan(&input).ok_or((400, "INVALID_WORKER_TASK"))?;
        let work = cfg.directory(&plan).ok_or(denied)?;
        let key = id.to_owned();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let tx = self.tx.clone();
        let thread = thread::Builder::new()
            .spawn(move || {
                let result = execute(&cfg, &input, &plan, &work, &stop).unwrap_or_else(|e| match e
                    .kind()
                {
                    io::ErrorKind::InvalidInput => error(&input["id"], 400, "INVALID_WORKER_TASK"),
                    io::ErrorKind::Interrupted | io::ErrorKind::TimedOut => {
                        error(&input["id"], 504, "WORKER_TIMEOUT")
                    }
                    io::ErrorKind::PermissionDenied => error(&input["id"], 409, OWNER),
                    _ => error(&input["id"], 502, "WORKER_TASK_FAILED"),
                });
                let _ = tx.blocking_send(Event(result.to_string().into_bytes(), Some(key)));
            })
            .map_err(|_| (500, "WORKER_START_FAILED"))?;
        self.jobs.insert(id.into(), Job { thread, cancel });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (tempfile::TempDir, PathBuf, Value) {
        let temp = tempfile::tempdir().unwrap();
        let root = canonical(temp.path()).unwrap();
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        git(&source, &["init", "-b", "main"]).unwrap();
        fs::write(source.join(".gitignore"), "ignored\n").unwrap();
        git(&source, &["add", ".gitignore"]).unwrap();
        git(
            &source,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-m",
                "base",
            ],
        )
        .unwrap();
        let work = root.join("tasks/t");
        let repo = json!({"repoSlug":"fixture","baseBranch":"main","sourceDir":source});
        prepare(&json!({"branch":"task/t","repos":[repo]}), &work, true).unwrap();
        (
            temp,
            work,
            json!({"kind":"repo","logicalBranch":"task/t","repo":repo,"alternatives":[]}),
        )
    }
    #[test]
    fn only_clean_owned_worktrees_can_be_removed() {
        let (_root, work, mut plan) = fixture();
        let path = work.join("repos/fixture");
        let source = Path::new(plan["repo"]["sourceDir"].as_str().unwrap());
        let base = commit(source, "HEAD").unwrap();
        fs::write(source.join("local"), "source").unwrap();
        assert!(workspace(&work).is_err());
        let original = fs::read(path.join(".gitignore")).unwrap();
        for name in ["ignored", "untracked", ".gitignore"] {
            fs::write(path.join(name), "pending").unwrap();
            assert_eq!(repository(&plan, &work), Err(DIRTY));
            assert_eq!(fs::read(path.join(name)).unwrap(), b"pending");
            if name == ".gitignore" {
                fs::write(path.join(name), &original).unwrap()
            } else {
                fs::remove_file(path.join(name)).unwrap()
            }
        }
        assert_eq!(fs::read(source.join("local")).unwrap(), b"source");
        plan["repo"]["baseBranch"] = json!("task/t");
        assert_eq!(repository(&plan, &work), Err(PROTECTED));
        plan["repo"]["baseBranch"] = json!("main");
        plan["deliveredHead"] = json!("a".repeat(40));
        assert_eq!(repository(&plan, &work), Err("CLEANUP_BLOCKED"));
        plan["deliveredHead"] = json!(base);
        assert_eq!(
            git(
                &path,
                &[
                    "status",
                    "--porcelain",
                    "--ignored",
                    "--untracked-files=all",
                    "--ignore-submodules=none"
                ]
            )
            .unwrap(),
            ""
        );
        repository(&plan, &work).unwrap();
        repository(&plan, &work).unwrap();
        assert!(!path.exists());
        assert_eq!(
            commit(
                Path::new(plan["repo"]["sourceDir"].as_str().unwrap()),
                "refs/heads/task/t"
            )
            .unwrap(),
            base
        );
        workspace(&work).unwrap();
        workspace(&work).unwrap();
    }
    #[test]
    fn missing_registration_cleanup_is_scoped() {
        let (_root, work, plan) = fixture();
        let source = Path::new(plan["repo"]["sourceDir"].as_str().unwrap());
        let sibling = work.join("repos/sibling");
        git(
            source,
            &[
                "worktree",
                "add",
                "-b",
                "sibling",
                "--",
                sibling.to_str().unwrap(),
                "main",
            ],
        )
        .unwrap();
        fs::remove_dir_all(work.join("repos/fixture")).unwrap();
        repository(&plan, &work).unwrap();
        assert!(commit(source, "refs/heads/task/t").is_err());
        assert_eq!(
            commit(source, "refs/heads/sibling").unwrap(),
            commit(&sibling, "HEAD").unwrap()
        );
    }
    #[test]
    fn removal_pins_do_not_serialize_ordinary_writers() {
        let root = tempfile::tempdir().unwrap();
        let owner = identity::Coordinator::open(root.path().join("private")).unwrap();
        let path = root.path().join("tree");
        let a = owner.pin(&path, false).unwrap();
        let b = owner.pin(&path, false).unwrap();
        assert!(owner.pin(&path, true).is_err());
        assert!(owner.pin(&root.path().join("other"), true).is_ok());
        drop((a, b));
        let _removal = owner.pin(&path, true).unwrap();
        assert!(owner.pin(&path, false).is_err());
    }
}
