//! Archive only an authorized, idle, clean checkout. Never prune unrelated worktrees.
use super::*;
mod cache;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, time::Instant};
use uuid::Uuid;

const OWNER: &str = "WORKTREE_OWNERSHIP_MISMATCH";
const PROTECTED: &str = "WORKTREE_PROTECTED_BRANCH";
const DIRTY: &str = "WORKTREE_REMOVE_FAILED";

fn error(id: &Value, status: u16, code: &str) -> Value {
    let message = match code {
        OWNER => "任务工作树与登记的仓库、分支或路径不匹配",
        PROTECTED => "受保护的分支不能自动清理",
        DIRTY => "工作区仍有改动、未识别文件或无法安全移除的仓库",
        "UNPUBLISHED_REPOSITORY" => "任务提交尚未在基线或远端跟踪分支中找到",
        "CLEANUP_BLOCKED" => "工作树已偏离交付时的提交",
        "CACHE_CLEANUP_FAILED" => "无法安全清理任务构建缓存",
        _ => "Worker cleanup did not complete",
    };
    json!({"type":"task.error","id":id,"status":status,"code":code,"message":message})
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
fn source_store(cfg: &Config, work: &Path, source: &Path) -> io::Result<PathBuf> {
    let allowed = |path: &Path| {
        !contains(work, path)
            && cfg
                .policy
                .allowed_roots
                .iter()
                .any(|p| contains(p.as_ref(), path))
    };
    require(allowed(source) && dir(source)?)?;
    let store = common(source)?;
    require(allowed(&store))?;
    Ok(store)
}

fn targets(cfg: &Config, plan: &Value, work: &Path) -> io::Result<Vec<PathBuf>> {
    require(cfg.current() && cfg.directory(plan).as_deref() == Some(work))?;
    if dir(work)? {
        dir(&work.join("repos"))?;
    }
    if plan["kind"] == "cache" {
        for repo in plan["repos"]
            .as_array()
            .ok_or(io::ErrorKind::InvalidInput)?
        {
            if dir(&work.join("repos").join(text(&repo["repoSlug"])?))? {
                let source = Path::new(text(&repo["sourceDir"])?);
                require(!contains(source, work) && repo["baseBranch"] != plan["logicalBranch"])?;
                source_store(cfg, work, source)?;
            }
        }
        return Ok(vec![work.to_owned()]);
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
        let store = source_store(cfg, work, source)?;
        paths.extend(metadata(&store, branch)?);
    }
    Ok(paths)
}
// A clean status can hide an in-progress merge or skipped index entries.
fn idle_checkout(path: &Path) -> io::Result<()> {
    let admin = PathBuf::from(git(path, &["rev-parse", "--absolute-git-dir"])?.trim_end());
    require(dir(&admin)?)?;
    for marker in [
        "locked",
        "index.lock",
        "MERGE_HEAD",
        "REVERT_HEAD",
        "CHERRY_PICK_HEAD",
        "BISECT_LOG",
        "rebase-merge",
        "rebase-apply",
        "sequencer",
    ] {
        require(!admin.join(marker).try_exists()?)?;
    }
    require(
        git(path, &["ls-files", "-v", "-z"])?
            .split_terminator('\0')
            .all(|s| s.starts_with("H ")),
    )
}

fn clean(path: &Path) -> io::Result<bool> {
    idle_checkout(path)?;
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
fn text(v: &Value) -> io::Result<&str> {
    v.as_str().ok_or(io::ErrorKind::InvalidInput.into())
}

fn verify_clone(path: &Path, plan: &Value) -> io::Result<()> {
    let name = path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let id = repository::identity_of(path)?;
    require(
        plan["additional"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|item| item["repoSlug"] == name && item["cloneIdentity"] == id)
            && same(&common(path)?, &path.join(".git"))
            && git(path, &["symbolic-ref", "--no-recurse", "HEAD"])?.trim_end()
                == format!("refs/heads/{}", text(&plan["logicalBranch"])?),
    )
}

fn published_clone(path: &Path) -> io::Result<()> {
    require(
        git(
            path,
            &[
                "--no-replace-objects",
                "rev-list",
                "-1",
                "HEAD",
                "--exclude=refs/remotes/*",
                "--all",
                "--not",
                "--remotes=origin",
            ],
        )?
        .is_empty(),
    )
}

fn verify_additional(root: &Path, plan: &Value) -> io::Result<()> {
    for item in fs::read_dir(root)? {
        let path = item?.path();
        require(dir(&path)?)?;
        verify_clone(&path, plan)?;
        published_clone(&path)?;
        // An extra clone can itself own unpublished submodule objects, even
        // after deinit has left an empty directory in its working tree.
        require(
            !path.join(".git/modules").try_exists()?
                && modules_of(
                    root.parent().ok_or(io::ErrorKind::InvalidInput)?,
                    plan,
                    &path,
                )?
                .is_empty()
                && cache::builds(&path)?.0
                && git(&path, &["worktree", "list", "--porcelain", "-z"])?
                    .split("\0\0")
                    .filter(|s| !s.is_empty())
                    .count()
                    == 1,
        )?;
    }
    Ok(())
}

struct Module {
    path: PathBuf,
    linked: Option<PathBuf>,
}

// A populated gitlink may belong to the worktree's private modules directory
// or be a detached worktree of a registered additional checkout.
fn modules_of(work: &Path, plan: &Value, repo: &Path) -> io::Result<Vec<Module>> {
    let mut modules = Vec::new();
    let admin = PathBuf::from(git(repo, &["rev-parse", "--absolute-git-dir"])?.trim_end());
    for line in git(repo, &["ls-files", "--stage", "-z"])?.split_terminator('\0') {
        let Some(rest) = line.strip_prefix("160000 ") else {
            continue;
        };
        let (sha, name) = rest.split_once(" 0\t").ok_or(io::ErrorKind::InvalidData)?;
        let path = repo.join(name);
        require(
            Path::new(name)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
                && contains(repo, &path),
        )?;
        if !dir(&path)? || fs::read_dir(&path)?.next().is_none() {
            require(!admin.join("modules").join(name).try_exists()?)?;
            continue;
        }
        let store = common(&path)?;
        let linked = if same(&store, &admin.join("modules").join(name)) {
            require(!store.join("worktrees").try_exists()?)?;
            None
        } else {
            let parent = store.parent().ok_or(io::ErrorKind::InvalidInput)?;
            require(
                parent
                    .parent()
                    .is_some_and(|p| same(p, &work.join("additional")))
                    && dir(parent)?,
            )?;
            verify_clone(parent, plan)?;
            let listing = git(parent, &["worktree", "list", "--porcelain", "-z"])?;
            require(listing.split("\0\0").any(|row| {
                let mut fields = row.split('\0');
                fields
                    .next()
                    .and_then(|s| s.strip_prefix("worktree "))
                    .is_some_and(|s| same(Path::new(s), &path))
                    && fields.clone().any(|s| s == "detached")
                    && !fields.any(|s| s.starts_with("locked"))
            }))?;
            Some(parent.to_owned())
        };
        require(
            git(&path, &["rev-parse", "--abbrev-ref", "HEAD"])?.trim_end() == "HEAD"
                && commit(&path, "HEAD")? == sha
                && !git(&path, &["ls-files", "--stage", "-z"])?
                    .split_terminator('\0')
                    .any(|s| s.starts_with("160000 ")),
        )?;
        modules.push(Module { path, linked });
    }
    Ok(modules)
}

fn remove_checkout(source: &Path, target: &Path, work: &Path, plan: &Value) -> io::Result<()> {
    let modules = modules_of(work, plan, target)?;
    for module in &modules {
        published_clone(&module.path)?;
        require(cache::builds(&module.path)?.0)?;
    }
    let mut force = false;
    for module in modules {
        if let Some(parent) = module.linked {
            git(
                &parent,
                &[
                    "worktree",
                    "remove",
                    "--",
                    module.path.to_str().ok_or(io::ErrorKind::InvalidData)?,
                ],
            )?;
            // Git considers a missing submodule a deletion, but an empty
            // directory is the normal uninitialized state.
            fs::create_dir(&module.path)?;
        } else {
            // Git refuses to unregister a worktree with initialized modules.
            force = true;
        }
    }
    require(cache::builds(target)?.0)?;
    let name = target.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    if force {
        git(source, &["worktree", "remove", "--force", "--", name])?;
    } else {
        git(source, &["worktree", "remove", "--", name])?;
    }
    Ok(())
}

fn workspace(work: &Path, plan: &Value) -> io::Result<()> {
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
            require(dir(&path)? && fs::read_dir(&path)?.next().is_none())?;
            children.push(path);
            continue;
        }
        if name == "repos" {
            continue;
        }
        require(
            matches!(
                name.to_str(),
                Some(
                    "scratch" | "logs" | "artifacts" | "snapshots" | "additional" | "node_modules"
                )
            ) && dir(&path)?,
        )?;
        if name == "snapshots" {
            verify_snapshots(&path)?;
        } else if name == "additional" {
            verify_additional(&path, plan)?;
        } else if name == "node_modules" {
            require(cache::npm(&path) && !path.join(".git").try_exists()?)?;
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
        if child.ends_with("additional") {
            verify_additional(&child, plan)?;
        }
        if child.ends_with(".omp") {
            fs::remove_dir(child)?;
        } else {
            cache::remove(&child)?;
        }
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
        if !git(
            source,
            &[
                "--no-replace-objects",
                "rev-list",
                "-1",
                &head,
                "--not",
                &base,
                "--remotes=origin",
            ],
        )
        .map_err(|_| DIRTY)?
        .is_empty()
        {
            return Err("UNPUBLISHED_REPOSITORY");
        }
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
        if !cache::builds(&target).map_err(|_| DIRTY)?.0 {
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
    if exists {
        remove_checkout(source, &target, work, plan).map_err(|_| DIRTY)?;
    } else {
        git(source, &["worktree", "remove", "--", name]).map_err(|_| DIRTY)?;
    }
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
    let whole = plan["kind"] != "repo";
    let exclusive = whole || plan.get("additional").is_some();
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
    let _pin = wait(work, exclusive)?;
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
    if plan["kind"] == "workspace" && !dir(work)? && !cancel.load(Ordering::Acquire) {
        targets(cfg, plan, work)?;
        owner.settle_interrupted_archive(key, work, |prior| {
            let mut original = input.clone();
            original["id"] = json!(prior);
            cfg.operation_scope(&original)
        })?;
    }
    owner.workspace(
        key,
        cfg.operation_scope(input)?,
        cancel,
        || targets(cfg, plan, work),
        || {
            if cancel.load(Ordering::Acquire) || !cfg.current() || Instant::now() >= until {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if plan["kind"] == "cache" {
                if cache::reclaim(work, plan).is_err() {
                    return Ok(error(id, 409, "CACHE_CLEANUP_FAILED"));
                }
            } else if whole {
                if workspace(work, plan).is_err() {
                    return Ok(error(id, 409, DIRTY));
                }
                let task = text(&input["scope"]["taskId"])?;
                if owner
                    .discard_native(&cfg.records, &cfg.node_id, task)
                    .is_err()
                    || keys
                        .iter()
                        .try_for_each(|key| cfg.discard_history(key))
                        .is_err()
                {
                    // Record an explicit failure. A missing receipt would prevent
                    // retrying an otherwise idempotent cleanup after a disk error.
                    return Ok(error(id, 502, "WORKER_TASK_FAILED"));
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
        if !self.workspace_cleanup_v2
            && (plan["kind"] == "cache" || plan.get("additional").is_some())
        {
            return Err(denied);
        }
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
        assert!(workspace(&work, &plan).is_err());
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
        workspace(&work, &plan).unwrap();
        workspace(&work, &plan).unwrap();
    }
    #[test]
    fn archive_accepts_a_published_tip_even_when_the_local_base_is_stale() {
        let (_root, work, plan) = fixture();
        let path = work.join("repos/fixture");
        git(
            &path,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-m",
                "delivered",
            ],
        )
        .unwrap();
        assert_eq!(repository(&plan, &work), Err("UNPUBLISHED_REPOSITORY"));
        git(&path, &["update-ref", "refs/remotes/origin/main", "HEAD"]).unwrap();
        repository(&plan, &work).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn reclaim_builds_without_removing_history_or_ignored_user_files() {
        let (_root, work, plan) = fixture();
        let path = work.join("repos/fixture");
        fs::write(
            path.join(".gitignore"),
            "node_modules/\ntarget/\ndist/\n.env\n",
        )
        .unwrap();
        fs::write(path.join("Cargo.toml"), "").unwrap();
        fs::write(path.join("package.json"), "{}").unwrap();
        git(&path, &["add", "."]).unwrap();
        git(
            &path,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-m",
                "setup",
            ],
        )
        .unwrap();
        for file in [
            "repos/fixture/node_modules/.modules.yaml",
            "repos/fixture/target/.rustc_info.json",
            "scratch/tools/node_modules/.package-lock.json",
            "scratch/tools/gopath/pkg/mod/cache/download/example.info",
            "scratch/tools/cargo/registry/CACHEDIR.TAG",
            "scratch/tools/rustup/settings.toml",
            "scratch/tools/rustup/toolchains/stable/lib/rustlib/components",
            "scratch/tools/rustup/toolchains/stable/lib/rustlib/rust-installer-version",
            "repos/fixture/dist/index.html",
            "scratch/uploads/node_modules/.package-lock.json",
            "scratch/draft.md",
            "artifacts/bundle.zip",
            "logs/session",
            "repos/fixture/.env",
        ] {
            let dest = work.join(file);
            fs::create_dir_all(dest.parent().unwrap()).unwrap();
            fs::write(dest, "preserve").unwrap();
        }
        let cache_plan = json!({"kind":"cache","repos":[plan["repo"]],"logicalBranch":"task/t"});
        let mut unrelated = cache_plan.clone();
        unrelated["logicalBranch"] = json!("task/other");
        assert!(cache::reclaim(&work, &unrelated).is_err());
        assert!(work.join("scratch/tools/node_modules").is_dir());
        cache::reclaim(&work, &cache_plan).unwrap();
        cache::reclaim(&work, &cache_plan).unwrap();
        assert!(!path.join("target").exists());
        assert!(!path.join("node_modules").exists());
        assert!(!work.join("scratch/tools/node_modules").exists());
        assert!(!work.join("scratch/tools/gopath/pkg/mod").exists());
        assert!(!work.join("scratch/tools/cargo/registry").exists());
        assert!(!work.join("scratch/tools/rustup/toolchains/stable").exists());
        assert_eq!(fs::read(path.join("dist/index.html")).unwrap(), b"preserve");
        for file in [
            "scratch/draft.md",
            "artifacts/bundle.zip",
            "logs/session",
            "scratch/uploads/node_modules/.package-lock.json",
            "repos/fixture/.env",
        ] {
            assert_eq!(fs::read(work.join(file)).unwrap(), b"preserve");
        }
        let mut release = plan;
        release["deliveredHead"] = json!(commit(&path, "HEAD").unwrap());
        assert_eq!(repository(&release, &work), Err(DIRTY));
        fs::remove_file(path.join(".env")).unwrap();
        fs::create_dir_all(path.join("target")).unwrap();
        fs::write(path.join("target/.rustc_info.json"), "{}").unwrap();
        repository(&release, &work).unwrap();
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn removing_readonly_scratch_does_not_chmod_or_follow_external_links() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let (root, work, plan) = fixture();
        repository(&plan, &work).unwrap();
        let external = root.path().join("keep");
        let readonly = work.join("scratch/gopath/pkg/mod/example");
        for path in [&external, &readonly] {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("go.mod"), "module test").unwrap();
        }
        symlink(&external, readonly.join("link")).unwrap();
        fs::set_permissions(&readonly, fs::Permissions::from_mode(0o555)).unwrap();
        let old = fs::metadata(&external).unwrap().permissions().mode();
        workspace(&work, &plan).unwrap();
        assert!(!work.exists());
        assert_eq!(fs::metadata(&external).unwrap().permissions().mode(), old);
        assert_eq!(fs::read(external.join("go.mod")).unwrap(), b"module test");
    }

    #[test]
    fn archive_checks_additional_clone_identity_and_publication() {
        let (_root, work, mut plan) = fixture();
        repository(&plan, &work).unwrap();
        let extra = work.join("additional/tools");
        fs::create_dir_all(extra.parent().unwrap()).unwrap();
        git(
            &work,
            &[
                "clone",
                "--no-local",
                plan["repo"]["sourceDir"].as_str().unwrap(),
                extra.to_str().unwrap(),
            ],
        )
        .unwrap();
        git(&extra, &["switch", "-c", "task/t"]).unwrap();
        plan["additional"] = json!([{"repoSlug":"tools","cloneIdentity":"a".repeat(64)}]);
        assert!(workspace(&work, &plan).is_err());
        plan["additional"][0]["cloneIdentity"] = json!(repository::identity_of(&extra).unwrap());
        git(
            &extra,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-m",
                "local",
            ],
        )
        .unwrap();
        assert!(workspace(&work, &plan).is_err());
        git(&extra, &["update-ref", "refs/remotes/origin/main", "HEAD"]).unwrap();
        fs::write(extra.join("pending"), "keep").unwrap();
        assert!(workspace(&work, &plan).is_err());
        fs::remove_file(extra.join("pending")).unwrap();
        fs::create_dir(extra.join(".git/modules")).unwrap();
        assert!(workspace(&work, &plan).is_err());
        fs::remove_dir(extra.join(".git/modules")).unwrap();
        workspace(&work, &plan).unwrap();
        assert!(!work.exists());
    }
    #[test]
    fn archive_protects_index_flags_and_pending_operations() {
        let (_root, work, plan) = fixture();
        let checkout = work.join("repos/fixture");
        let admin = PathBuf::from(
            git(&checkout, &["rev-parse", "--absolute-git-dir"])
                .unwrap()
                .trim(),
        );
        fs::write(admin.join("MERGE_HEAD"), commit(&checkout, "HEAD").unwrap()).unwrap();
        assert_eq!(repository(&plan, &work), Err(DIRTY));
        fs::remove_file(admin.join("MERGE_HEAD")).unwrap();
        git(
            &checkout,
            &["update-index", "--skip-worktree", ".gitignore"],
        )
        .unwrap();
        fs::write(checkout.join(".gitignore"), "pending").unwrap();
        assert_eq!(repository(&plan, &work), Err(DIRTY));
        assert_eq!(fs::read(checkout.join(".gitignore")).unwrap(), b"pending");
    }

    #[test]
    fn archive_only_removes_verified_clean_submodules() {
        for linked in [true, false] {
            let (_root, work, mut plan) = fixture();
            let repo = work.join("repos/fixture");
            let source = plan["repo"]["sourceDir"].as_str().unwrap().to_owned();
            let child = repo.join("deps/tools");
            let extra = work.join("additional/tools");
            if linked {
                git(
                    &work,
                    &["clone", "--no-local", &source, extra.to_str().unwrap()],
                )
                .unwrap();
                git(&extra, &["switch", "-c", "task/t"]).unwrap();
                git(
                    &extra,
                    &[
                        "worktree",
                        "add",
                        "--detach",
                        child.to_str().unwrap(),
                        "HEAD",
                    ],
                )
                .unwrap();
                let sha = commit(&child, "HEAD").unwrap();
                git(
                    &repo,
                    &[
                        "update-index",
                        "--add",
                        "--cacheinfo",
                        &format!("160000,{sha},deps/tools"),
                    ],
                )
                .unwrap();
                plan["additional"] = json!([{"repoSlug":"tools","cloneIdentity":repository::identity_of(&extra).unwrap()}]);
            } else {
                git(
                    &repo,
                    &[
                        "-c",
                        "protocol.file.allow=always",
                        "submodule",
                        "add",
                        "--",
                        &source,
                        "deps/tools",
                    ],
                )
                .unwrap();
                git(&child, &["switch", "--detach", "HEAD"]).unwrap();
            }
            git(
                &repo,
                &[
                    "-c",
                    "user.name=fixture",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-m",
                    "add module",
                ],
            )
            .unwrap();
            plan["deliveredHead"] = json!(commit(&repo, "HEAD").unwrap());
            fs::write(child.join("untracked"), "draft").unwrap();
            assert_eq!(repository(&plan, &work), Err(DIRTY));
            assert_eq!(fs::read(child.join("untracked")).unwrap(), b"draft");
            fs::remove_file(child.join("untracked")).unwrap();
            if linked {
                let mut other = plan.clone();
                other["additional"][0]["cloneIdentity"] = json!("0".repeat(64));
                assert_eq!(repository(&other, &work), Err(DIRTY));
                assert!(child.join(".git").is_file());
            }
            repository(&plan, &work).unwrap();
            assert!(!repo.exists());
            if linked {
                assert!(extra.join(".git").is_dir());
                assert!(
                    !git(&extra, &["worktree", "list"])
                        .unwrap()
                        .contains("deps/tools")
                );
            }
            workspace(&work, &plan).unwrap();
            assert!(!work.exists());
        }
    }

    #[test]
    fn only_the_same_interrupted_archive_can_finish_a_missing_workspace_after_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path()).unwrap();
        let home = root.join("work");
        let work = home.join("tasks/t");
        fs::create_dir_all(&work).unwrap();
        let open =
            || identity::execution_in(None, Some(&home), "paired", &root.join("state")).unwrap();
        let old = Uuid::new_v4();
        let request = json!({
            "type":"task.cleanup","id":old.to_string(),
            "scope":{"projectId":"project","taskId":"t","profileId":"profile"},
            "plan":{"kind":"workspace","taskId":"t","workspaceDir":work,"logicalBranch":"task/t","sessionIds":[]},
            "history":[]
        });
        let cancel = AtomicBool::new(false);
        let mut retry = request.clone();
        retry["id"] = json!(Uuid::new_v4().to_string());
        let run = |cfg: &Config, req: &Value| {
            execute(cfg, req, &cleanup_plan(req).unwrap(), &work, &cancel)
        };
        {
            let cfg = open();
            cfg.coordinator()
                .unwrap()
                .workspace(
                    old,
                    cfg.operation_scope(&request).unwrap(),
                    &cancel,
                    || Ok(vec![work.clone()]),
                    || {
                        fs::remove_dir(&work)?;
                        Err(io::Error::other("archive interrupted after removal"))
                    },
                )
                .unwrap_err();
            assert_eq!(
                run(&cfg, &retry).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        let cfg = open();
        let mut changed = retry.clone();
        changed["scope"]["profileId"] = json!("other");
        assert_eq!(
            run(&cfg, &changed).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        fs::create_dir(&work).unwrap();
        assert_eq!(
            run(&cfg, &retry).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        fs::remove_dir(&work).unwrap();
        assert_eq!(run(&cfg, &retry).unwrap()["type"], "task.cleaned");
        let original = run(&cfg, &request).unwrap();
        assert_eq!(original["type"], "task.error");
        assert_eq!(original["code"], "WORKER_RESULT_UNKNOWN");
        assert_eq!(original["id"], request["id"]);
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
