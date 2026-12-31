use super::*;
mod cleanup;
pub(super) mod repository;
mod review;
#[cfg(any(windows, target_os = "linux"))]
pub(super) mod storage;
use crate::identity::{canonical, contains};
use std::path::Path;
pub(super) struct FileEdit;
impl FileEdit {
    // Compute the complete set before reserving anything. The task directory is
    // already bound to this node. Resolve it again after the coordinator wait.
    pub(in crate::execution) fn targets(req: &Value, work: &Path) -> io::Result<Vec<PathBuf>> {
        let edit = &req["edit"];
        let edits = edit
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_else(|| std::slice::from_ref(edit));
        require((1..=32).contains(&edits.len()))?;
        let inputs = req["inputs"]
            .as_array()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let mut paths = Vec::new();
        for entry in edits {
            let slug = entry["repoSlug"]
                .as_str()
                .ok_or(io::ErrorKind::InvalidInput)?;
            let tree = entry["tree"] == true;
            let file = if tree {
                ""
            } else {
                entry["path"].as_str().ok_or(io::ErrorKind::InvalidInput)?
            };
            let input = inputs
                .iter()
                .find(|i| i["repoSlug"] == slug)
                .ok_or(io::ErrorKind::PermissionDenied)?;
            let source = req["plan"]["repos"]
                .as_array()
                .and_then(|repos| repos.iter().find(|r| r["repoSlug"] == slug));
            let root = match (source, input.get("additional")) {
                (Some(repo), None) if repo["read"] != true => "repos",
                (None, Some(extra)) if extra["read"] != true => "additional",
                _ => return Err(io::ErrorKind::PermissionDenied.into()),
            };
            require(
                input["snapshot"].is_null()
                    && input["paths"].as_array().is_none_or(|paths| {
                        paths.is_empty()
                            || !tree
                                && paths.iter().any(|p| {
                                    p.as_str()
                                        .is_some_and(|prefix| Path::new(file).starts_with(prefix))
                                })
                    }),
            )?;
            let mut path = work.join(root).join(slug);
            if !tree {
                path.push(file);
            }
            require(
                (!path.try_exists()? || same(&canonical(&path)?, &path))
                    && !paths
                        .iter()
                        .any(|p: &PathBuf| contains(p, &path) || contains(&path, p)),
            )?;
            paths.push(path);
        }
        paths.sort();
        Ok(paths)
    }
}

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn git(dir: &Path, args: &[&str]) -> io::Result<String> {
    git_output(dir, args, false)
}
fn git_command(dir: &Path, transport: bool) -> io::Result<(Command, impl Sized + use<>)> {
    #[cfg(windows)]
    let binary = PathBuf::from(std::env::var_os("ProgramFiles").ok_or(io::ErrorKind::NotFound)?)
        .join("Git/cmd/git.exe");
    #[cfg(unix)]
    let binary = PathBuf::from("/usr/bin/git");
    let mut cmd = Command::new(binary);
    let _guard = identity::workspace(dir, &mut cmd)?;
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
            && !(transport
                && matches!(
                    key.to_str(),
                    Some(
                        "GIT_SSH_COMMAND"
                            | "GIT_SSH_VARIANT"
                            | "GIT_EXEC_PATH"
                            | "GIT_CONFIG_GLOBAL"
                            | "GIT_CONFIG_NOSYSTEM"
                    )
                ))
        {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .stdin(Stdio::null())
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "submodule.recurse=false",
            "-c",
            if cfg!(windows) {
                "core.hooksPath=NUL"
            } else {
                "core.hooksPath=/dev/null"
            },
        ]);
    Ok((cmd, _guard))
}
fn git_output(dir: &Path, args: &[&str], transport: bool) -> io::Result<String> {
    let (mut cmd, _guard) = git_command(dir, transport)?;
    let merge = args.starts_with(&["--no-replace-objects", "merge-tree"]);
    // A merge simulation must not publish objects to either checkout.
    let _scratch = if merge {
        let scratch = tempfile::tempdir()?;
        let store = common(dir)?.join("objects");
        let entries = std::env::join_paths([store]).map_err(|_| io::ErrorKind::InvalidInput)?;
        cmd.env("GIT_OBJECT_DIRECTORY", scratch.path())
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", entries);
        Some(scratch)
    } else {
        None
    };
    if merge
        || args.starts_with(&["read-tree"])
        || args.starts_with(&["worktree", "add"])
        || args.starts_with(&["switch"])
    {
        let mut config = Command::new(cmd.get_program());
        for (key, value) in cmd.get_envs() {
            match value {
                Some(value) => config.env(key, value),
                None => config.env_remove(key),
            };
        }
        config.current_dir(dir).args([
            "config",
            "--null",
            "--name-only",
            "--get-regexp",
            r"^(filter\..*\.(smudge|process|clean|required)|merge\..*\.driver)$",
        ]);
        let result = config.output()?;
        require(result.status.success() || result.status.code() == Some(1))?;
        let keys = std::str::from_utf8(&result.stdout).map_err(|_| io::ErrorKind::InvalidData)?;
        for key in keys.split_terminator('\0') {
            require(
                key.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b)),
            )?;
            let value = if key.ends_with(".required") || key.starts_with("merge.") {
                "false"
            } else {
                ""
            };
            cmd.arg("-c").arg(format!("{key}={value}"));
        }
    }
    if transport {
        cmd.args([
            "-c",
            "http.followRedirects=false",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.ssh.allow=always",
            "-c",
            "protocol.https.allow=always",
        ]);
    }
    let result = cmd.args(args).output()?;
    if transport && !result.status.success() {
        return Err(repository::failure(&result));
    }
    require(result.status.success() && result.stdout.len() <= 8 * 1024 * 1024)?;
    String::from_utf8(result.stdout).map_err(|_| io::ErrorKind::InvalidData.into())
}

pub(super) fn same(a: &Path, b: &Path) -> bool {
    contains(a, b) && contains(b, a)
}
fn common(dir: &Path) -> io::Result<PathBuf> {
    let result = git(
        dir,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--git-common-dir",
        ],
    )?;
    let mut fields = result.lines();
    let top = canonical(Path::new(fields.next().ok_or(io::ErrorKind::InvalidData)?))?;
    let common = canonical(Path::new(fields.next().ok_or(io::ErrorKind::InvalidData)?))?;
    require(fields.next().is_none() && same(&top, dir))?;
    Ok(common)
}

pub(super) fn prepare(plan: &Value, dir: &Path, write: bool) -> io::Result<()> {
    checkout(plan, dir, write, None)
}

fn checkout(plan: &Value, dir: &Path, write: bool, start: Option<&str>) -> io::Result<()> {
    let triage = plan["kind"] == "triage";
    for name in if triage {
        &["logs"][..]
    } else {
        &["scratch", "artifacts", "logs"][..]
    } {
        identity::session_directory(&dir.join(name))?;
    }
    let repos = dir.join("repos");
    let _root = if write {
        Some(identity::session_directory(&repos)?)
    } else {
        None
    };
    let mut seen = std::collections::HashSet::new();
    for repo in plan["repos"].as_array().unwrap() {
        let source = Path::new(repo["sourceDir"].as_str().unwrap());
        let slug = repo["repoSlug"].as_str().unwrap();
        require(seen.insert(slug))?;
        let store = common(source)?;
        if triage || repo["read"] == true {
            continue;
        }
        let branch = plan["branch"].as_str().unwrap();
        let reference = format!("refs/heads/{branch}");
        let path = repos.join(slug);
        if let Some(binding) = repo.get("standalone") {
            require(same(source, &path))?;
            repository::initial(
                &path,
                &path,
                branch,
                repo["baseBranch"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidData)?,
                binding["url"].as_str().ok_or(io::ErrorKind::InvalidData)?,
                &binding["bindingId"],
                Some(
                    binding["checkoutIdentity"]
                        .as_str()
                        .ok_or(io::ErrorKind::InvalidData)?,
                ),
            )?;
            continue;
        }
        if !path.try_exists()? {
            if !write {
                continue;
            }
            let target = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
            let base = format!("refs/heads/{}", repo["baseBranch"].as_str().unwrap());
            let existing = git(source, &["for-each-ref", "--format=%(refname)", &reference])?;
            if existing.lines().any(|r| r == reference) {
                git(source, &["worktree", "add", "--", target, branch])?;
            } else {
                git(
                    source,
                    &[
                        "worktree",
                        "add",
                        "--no-track",
                        "-b",
                        branch,
                        "--",
                        target,
                        start.unwrap_or(&base),
                    ],
                )?;
            }
        }
        verify_checkout(source, &store, &path, &reference)?;
    }
    Ok(())
}

fn verify_checkout(source: &Path, store: &Path, path: &Path, reference: &str) -> io::Result<()> {
    let _pin = identity::workspace(path, &mut Command::new(""))?;
    let listing = git(source, &["worktree", "list", "--porcelain", "-z"])?;
    require(listing.split("\0\0").any(|row| {
        let mut fields = row.split('\0');
        fields
            .next()
            .and_then(|s| s.strip_prefix("worktree "))
            .is_some_and(|p| same(Path::new(p), path))
            && fields.any(|s| s.strip_prefix("branch ") == Some(reference))
    }))?;
    require(
        same(store, &common(path)?)
            && git(path, &["symbolic-ref", "HEAD"])?.trim_end() == reference,
    )?;
    Ok(())
}

fn commit(source: &Path, reference: &str) -> io::Result<String> {
    let rev = format!("{reference}^{{commit}}");
    let sha = git(
        source,
        &[
            "--no-replace-objects",
            "rev-parse",
            "--verify",
            "--end-of-options",
            &rev,
        ],
    )?
    .trim_end()
    .to_string();
    require(matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()))?;
    Ok(sha)
}

fn snapshot(work: &Path, source: &Path, slug: &str, sha: &str) -> io::Result<PathBuf> {
    let parent = work.join("snapshots").join(slug);
    let _guard = identity::session_directory(&parent)?;
    let dir = parent.join(sha);
    if !dir.try_exists()? {
        let raw = source.to_str().ok_or(io::ErrorKind::InvalidData)?;
        require(git(&parent, &["ls-remote", "--get-url", "--", raw])?.trim_end() == raw)?;
        git(
            &parent,
            &[
                "-c",
                "protocol.allow=never",
                "-c",
                "protocol.file.allow=always",
                "clone",
                "--no-checkout",
                "--no-hardlinks",
                "--local",
                "--",
                raw,
                sha,
            ],
        )?;
        git(&dir, &["switch", "--detach", sha])?;
    }
    let _pin = identity::workspace(&dir, &mut Command::new(""))?;
    require(
        same(&common(&dir)?, &dir.join(".git"))
            && commit(&dir, "HEAD")? == sha
            && git(
                &dir,
                &[
                    "status",
                    "--porcelain",
                    "--ignored",
                    "-uall",
                    "--ignore-submodules=none",
                ],
            )?
            .is_empty(),
    )?;
    Ok(dir)
}

fn check_paths(dir: &Path, options: &Value) -> io::Result<()> {
    for raw in options["paths"].as_array().into_iter().flatten() {
        let mut path = dir.to_owned();
        for part in raw.as_str().unwrap().split('/') {
            path.push(part);
            match path.symlink_metadata() {
                Ok(m) => require(!m.is_symlink() && same(&canonical(&path)?, &path))?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn remote_branch(reference: &str) -> io::Result<Option<String>> {
    if reference == "HEAD"
        || reference.starts_with("refs/tags/")
        || matches!(reference.len(), 40 | 64) && reference.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Ok(None);
    }
    let branch = if let Some(name) = reference
        .strip_prefix("refs/heads/")
        .or_else(|| reference.strip_prefix("refs/remotes/origin/"))
        .or_else(|| reference.strip_prefix("origin/"))
    {
        name
    } else {
        require(!reference.starts_with("refs/"))?;
        reference
    };
    let full = format!("refs/heads/{branch}");
    require(
        !branch.starts_with('-')
            && branch != "HEAD"
            && crate::protocol::repository::full_ref(&full),
    )?;
    Ok(Some(full))
}

// Pin the advertised tip. A concurrent push must never switch the checkout to a
// second observation or cause a fallback to a stale local branch.
fn remote_start(
    source: &Path,
    url: &str,
    name: &str,
    authorize: impl Fn(&Path) -> io::Result<()>,
) -> io::Result<String> {
    let store = common(source)?;
    let check = || -> io::Result<()> {
        authorize(&store)?;
        require(same(&common(source)?, &store) && review::fetch_remote(source, "origin")? == url)?;
        let objects = store.join("objects");
        require(
            same(&canonical(&objects)?, &objects)
                && !objects.join("info/alternates").try_exists()?,
        )?;
        for entry in std::fs::read_dir(&objects)? {
            let entry = entry?;
            let part = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let object_dir = matches!(part.as_str(), "pack" | "info")
                || part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit());
            if object_dir
                && (!entry.file_type()?.is_dir()
                    || !same(&canonical(&entry.path())?, &entry.path()))
            {
                return Err(io::Error::other("NODE_PATH_FORBIDDEN"));
            }
        }
        Ok(())
    };
    check()?;
    let failed = || io::Error::other("REPOSITORY_FETCH_FAILED");
    let seen = review::delivery::observe(url, name).map_err(|_| failed())?;
    let sha = seen["sha"]
        .as_str()
        .ok_or_else(|| io::Error::other("REPOSITORY_REF_MISSING"))?;
    check()?;
    let available = || commit(source, sha).is_ok_and(|id| id == sha);
    if !available() {
        review::delivery::fetch(source, url, name).map_err(|_| failed())?;
        check()?;
        if !available() {
            return Err(failed());
        }
    }
    Ok(sha.to_owned())
}

fn prepare_resource(
    plan: &Value,
    work: &Path,
    options: &Value,
    authorize: impl Fn(&Path) -> io::Result<()>,
) -> io::Result<Value> {
    let repo = &plan["repos"][0];
    let source = Path::new(repo["sourceDir"].as_str().unwrap());
    let base = repo["baseBranch"].as_str().unwrap();
    let slug = repo["repoSlug"].as_str().unwrap();
    let branch = plan["branch"].as_str().unwrap();
    if let Some(result) = repository::project(plan, work, options)? {
        return Ok(result);
    }
    require(!contains(work, source))?;
    common(source)?;
    let mut origins = options["remotes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["name"] == "origin");
    let origin = origins
        .next()
        .map(|o| o["url"].as_str().ok_or(io::ErrorKind::InvalidData))
        .transpose()?;
    if let Some(url) = origin {
        require(origins.next().is_none() && review::fetch_remote(source, "origin")? == url)?;
    }
    let base_ref = format!("refs/heads/{base}");
    let reference = options["ref"].as_str().unwrap_or(&base_ref);
    let read = repo["read"] == true;
    let target = work.join("repos").join(slug);
    let fresh = !read && options["bound"] != true && !target.try_exists()?;
    let mut base_sha = commit(source, &base_ref)?;
    let start = if let Some(url) = origin
        && (read || fresh)
        && let Some(name) = remote_branch(reference)?
        && (read || name == base_ref)
    {
        // No snapshot or task branch has been published yet. A failed
        // observation is a definite precondition failure, never an unknown
        // workspace mutation that would block the next preparation.
        let sha = remote_start(source, url, &name, authorize)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
        if fresh {
            base_sha = sha.clone();
        }
        sha
    } else {
        commit(source, reference)?
    };
    let (target, path, sha, owner) = if read {
        (
            snapshot(work, source, slug, &start)?,
            format!("snapshots/{slug}/{start}"),
            start,
            "snapshot",
        )
    } else {
        require(branch != base)?;
        if fresh {
            let name = format!("refs/heads/{branch}");
            require(
                !git(source, &["for-each-ref", "--format=%(refname)", &name])?
                    .lines()
                    .any(|n| n == name),
            )?;
        }
        checkout(plan, work, true, Some(&start))?;
        let head = commit(&target, "HEAD")?;
        (target, format!("repos/{slug}"), head, "worktree")
    };
    check_paths(&target, options)?;
    Ok(json!({"sourceDir":source,"baseSha":base_sha,"sha":sha,"path":path,"ownership":owner}))
}

// Linked worktrees have distinct indexes but share refs, packed-refs and
// registration records. Use the resolved common directory, never a repo slug.
fn metadata(store: &Path, branch: &str) -> io::Result<Vec<PathBuf>> {
    require(
        !branch.starts_with('/')
            && !branch.contains(['\\', ':'])
            && branch.split('/').all(|p| !matches!(p, "" | "." | "..")),
    )?;
    Ok(vec![
        store.join("worktrees"),
        store.join("packed-refs"),
        store.join("refs/heads").join(branch),
        store.join("logs/refs/heads").join(branch),
    ])
}

fn additional_paths(work: &Path, command: &Value) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    let mut add = |item: &Value| -> io::Result<()> {
        let slug = item["repo"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
        paths.push(work.join("additional").join(slug));
        Ok(())
    };
    if command.get("additionalBase").is_some() {
        add(command)?;
    } else if command["op"] == "review" {
        for item in command["items"]
            .as_array()
            .ok_or(io::ErrorKind::InvalidInput)?
        {
            if item.get("additional").is_some() {
                add(item)?;
            }
        }
    }
    Ok(paths)
}

impl Config {
    fn inspection_targets(&self, work: &Path, input: &Value) -> io::Result<Vec<PathBuf>> {
        let plan = &input["plan"];
        require(self.current() && self.directory(plan).as_deref() == Some(work))?;
        let branch = plan["branch"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
        let mut paths = Vec::new();
        for repo in plan["repos"]
            .as_array()
            .ok_or(io::ErrorKind::InvalidInput)?
        {
            let source = Path::new(
                repo["sourceDir"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidInput)?,
            );
            require(
                same(&canonical(source)?, source)
                    && self
                        .policy
                        .allowed_roots
                        .iter()
                        .any(|r| contains(Path::new(r), source)),
            )?;
            let store = common(source)?;
            let dir = work.join("repos").join(
                repo["repoSlug"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidInput)?,
            );
            paths.extend(metadata(&store, branch)?);
            paths.push(dir);
        }
        paths.extend(additional_paths(work, &input["command"])?);
        Ok(paths)
    }
    pub(super) fn targets(&self, work: &Path, input: &Value) -> io::Result<Vec<PathBuf>> {
        let plan = &input["plan"];
        require(self.current() && self.directory(plan).as_deref() == Some(work))?;
        let mut paths = Vec::new();
        for repo in plan["repos"]
            .as_array()
            .ok_or(io::ErrorKind::InvalidInput)?
        {
            let slug = repo["repoSlug"]
                .as_str()
                .ok_or(io::ErrorKind::InvalidInput)?;
            let source = Path::new(
                repo["sourceDir"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidInput)?,
            );
            if input["type"] == "task.prepare"
                && (repository::cache(input, work, source)
                    || input["options"].get("checkoutIdentity").is_some())
            {
                paths.push(source.to_owned());
                let target = work.join("repos").join(slug);
                if !same(source, &target) {
                    paths.push(target);
                }
                continue;
            }
            let allowed = self
                .policy
                .allowed_roots
                .iter()
                .any(|root| contains(Path::new(root), source));
            require(
                (allowed || (input.get("turn").is_some() && self.local_worktree(plan, repo)))
                    && same(&canonical(source)?, source),
            )?;
            let git_dir = common(source)?;
            if repo["read"] == true {
                // A remote read resolves its SHA only after acquiring the workspace lock.
                paths.push(work.join("snapshots").join(slug));
                continue;
            }
            let target = work.join("repos").join(slug);
            let branch = plan["branch"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
            paths.extend(metadata(&git_dir, branch)?);
            if target.try_exists()? {
                require(same(&canonical(&target)?, &target))?;
            }
            paths.push(target);
        }
        Ok(paths)
    }

    pub(super) fn prepare_turn(
        &self,
        work: &Path,
        input: &Value,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        let plan = &input["plan"];
        let write = input["turn"]["writeMode"] == "write";
        if !write || plan["repos"].as_array().is_some_and(Vec::is_empty) {
            return prepare(plan, work, write);
        }
        let id = uuid::Uuid::try_parse(input["id"].as_str().ok_or(io::ErrorKind::InvalidInput)?)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut ran = false;
        self.coordinator()?.workspace(
            id,
            self.operation_scope(input)?,
            stop,
            || self.targets(work, input),
            || {
                prepare(plan, work, write)?;
                ran = true;
                Ok(Value::Null)
            },
        )?;
        // A prior preparation receipt can never authorize launching another process.
        require(ran)
    }
}
fn execute_resource(
    cfg: &Config,
    input: &Value,
    work: &Path,
    stop: &AtomicBool,
) -> io::Result<Value> {
    let plan = &input["plan"];
    let mut pins = cfg.pin_work(work, plan)?;
    for path in additional_paths(work, &input["command"])? {
        pins.push(cfg.coordinator()?.pin(&path, false)?);
    }
    let id = &input["id"];
    require(!stop.load(Ordering::Acquire) && cfg.current())?;
    if input["type"] == "task.prepare" {
        let key = uuid::Uuid::try_parse(id.as_str().ok_or(io::ErrorKind::InvalidInput)?)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        return cfg.coordinator()?.workspace(
            key,
            cfg.operation_scope(input)?,
            stop,
            || cfg.targets(work, input),
            || {
                let result = prepare_resource(plan, work, &input["options"], |store| {
                    if stop.load(Ordering::Acquire) || !cfg.current() {
                        return Err(io::Error::other("WORKER_SCOPE_FORBIDDEN"));
                    }
                    require(
                        cfg.policy
                            .allowed_roots
                            .iter()
                            .any(|root| contains(Path::new(root), store)),
                    )
                })?;
                Ok(json!({"type":"task.prepared","id":id,"result":result}))
            },
        );
    }
    let result = cfg.coordinator()?.inspect(
        stop,
        || cfg.inspection_targets(work, input),
        || review::check(plan, work, &input["command"], stop, || cfg.current()),
    )?;
    require(!stop.load(Ordering::Acquire) && cfg.current())?;
    Ok(json!({"type":"task.git_result","id":id,"result":result}))
}

impl Executor {
    pub(crate) fn resource(&mut self, id: &str, input: Value) -> Result<(), u16> {
        if self.task_slots_full() || self.jobs.contains_key(id) {
            return Err(429);
        }
        let cfg = self.config.clone().filter(|c| c.current()).ok_or(403u16)?;
        let plan = &input["plan"];
        let work = cfg.directory(plan).ok_or(403u16)?;
        let repos = plan["repos"].as_array().ok_or(403u16)?;
        if plan["kind"] == "triage"
            || (repos.is_empty()
                && !(input["type"] == "task.git"
                    && !additional_paths(&work, &input["command"])
                        .map_err(|_| 403u16)?
                        .is_empty()))
            || (input["type"] == "task.prepare" && repos.len() != 1)
        {
            return Err(403);
        }
        for repo in repos {
            let source = Path::new(repo["sourceDir"].as_str().unwrap());
            if !cfg
                .policy
                .allowed_roots
                .iter()
                .any(|r| contains(Path::new(r), source))
                || (canonical(source).ok().as_deref() != Some(source)
                    && !(input["type"] == "task.prepare"
                        && repository::cache(&input, &work, source)))
            {
                return Err(403);
            }
        }
        let tx = self.tx.clone();
        let key = id.to_owned();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let thread = thread::Builder::new()
            .spawn(move || {
                let result = execute_resource(&cfg, &input, &work, &stop);
                let reply = result.unwrap_or_else(|error| {
                    if error.kind()==io::ErrorKind::WouldBlock {return json!({"type":"task.error","id":key,"status":502,"code":"WORKER_TASK_FAILED","message":"Check original operation before retrying"})}
                    let (status, code, message) = match error.to_string().as_str() {
                        "REPOSITORY_FETCH_FAILED" => (409, "REPOSITORY_FETCH_FAILED", "无法核实或获取远端分支版本，请检查节点网络和仓库读取权限后重试"),
                        "REPOSITORY_REF_MISSING" => (409, "REPOSITORY_REF_MISSING", "指定的远端分支不存在"),
                        "NODE_PATH_FORBIDDEN" => (403, "NODE_PATH_FORBIDDEN", "Git 对象目录无效或包含符号链接"),
                        "WORKER_SCOPE_FORBIDDEN" => (403, "WORKER_SCOPE_FORBIDDEN", "Worker 授权已变更"),
                        _ => (409, "TASK_REPOSITORY_CHANGED", "Could not verify repository binding"),
                    };
                    json!({"type":"task.error","id":key,"status":status,"code":code,"message":message})
                });
                let _ = tx.blocking_send(Event(reply.to_string().into_bytes(), Some(key)));
            })
            .map_err(|_| 500u16)?;
        self.jobs.insert(id.to_owned(), Job { cancel, thread });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn resource(plan: &Value, work: &Path, options: &Value) -> io::Result<Value> {
        prepare_resource(plan, work, options, |_| Ok(()))
    }
    #[test]
    fn prepares_remote_baseline_without_rewriting_checkout_or_reusing_stale_refs() {
        let temp = tempfile::tempdir().unwrap();
        let root = canonical(temp.path()).unwrap();
        let upstream = root.join("upstream");
        let source = root.join("local");
        let work = root.join("task");
        git(&root, &["init", "-b", "main", "upstream"]).unwrap();
        let advance = |msg: &str| {
            git(
                &upstream,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=t@example.invalid",
                    "commit",
                    "--allow-empty",
                    "-m",
                    msg,
                ],
            )
            .unwrap();
            commit(&upstream, "HEAD").unwrap()
        };
        let first = advance("first");
        git(&root, &["clone", upstream.to_str().unwrap(), "local"]).unwrap();
        let next = advance("next");
        let write = json!({"branch":"task/t","repos":[{"sourceDir":source,"repoSlug":"app","baseBranch":"main"}]});
        let mut read = write.clone();
        read["repos"][0]["read"] = json!(true);
        let mut options = json!({"bound":false,"remotes":[{"name":"origin","url":upstream}]});
        let snapshot = resource(&read, &work, &options).unwrap();
        assert_eq!(snapshot["sha"], next);
        for reference in [
            "main",
            "refs/heads/main",
            "origin/main",
            "refs/remotes/origin/main",
        ] {
            options["ref"] = reference.into();
            assert_eq!(resource(&read, &work, &options).unwrap(), snapshot);
        }
        options["ref"] = first.clone().into();
        assert_eq!(resource(&read, &work, &options).unwrap()["sha"], first);
        let tip = advance("newest");
        options["ref"] = "main".into();
        let created = resource(&write, &work, &options).unwrap();
        assert_eq!(created["sha"], tip);
        assert_eq!(created["baseSha"], tip);
        for r in ["HEAD", "refs/heads/main", "refs/remotes/origin/main"] {
            assert_eq!(commit(&source, r).unwrap(), first);
        }
        assert!(!source.join(".git/FETCH_HEAD").exists());
        assert_eq!(
            commit(&work.join(snapshot["path"].as_str().unwrap()), "HEAD").unwrap(),
            next
        );
        let task = work.join("repos/app");
        std::fs::write(task.join("draft"), "keep").unwrap();
        std::fs::rename(&upstream, root.join("offline")).unwrap();
        options["bound"] = true.into();
        assert_eq!(resource(&write, &work, &options).unwrap()["sha"], tip);
        assert_eq!(std::fs::read_to_string(task.join("draft")).unwrap(), "keep");
        assert_eq!(
            resource(&read, &work, &options).unwrap_err().to_string(),
            "REPOSITORY_FETCH_FAILED"
        );
        options["ref"] = first.clone().into();
        assert_eq!(resource(&read, &work, &options).unwrap()["sha"], first);
    }

    #[test]
    fn checkout_preserves_work_and_rejects_branch_drift() {
        let root = tempfile::tempdir().unwrap();
        let source = canonical(root.path()).unwrap();
        git(&source, &["init", "-b", "main"]).unwrap();
        std::fs::write(source.join("tracked"), "base").unwrap();
        std::fs::write(source.join("omitted"), "other").unwrap();
        git(&source, &["add", "tracked", "omitted"]).unwrap();
        git(
            &source,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--allow-empty",
                "-m",
                "initial",
            ],
        )
        .unwrap();
        let work = source.join("tasks/t");
        let plan = json!({"branch":"task/t","repos":[{"sourceDir":source,"repoSlug":"fixture","baseBranch":"main"}]});
        let path = work.join("repos/fixture");
        let options = json!({"bound":false,"remotes":[]});
        let mut read = plan.clone();
        read["repos"][0]["read"] = json!(true);
        let snap = resource(&read, &work, &options).unwrap();
        assert_eq!(snap["ownership"], "snapshot");
        assert_eq!(resource(&read, &work, &options).unwrap(), snap);
        prepare(&plan, &work, false).unwrap();
        assert!(!path.exists());
        assert_eq!(
            resource(&plan, &work, &options).unwrap()["ownership"],
            "worktree"
        );
        let state = tempfile::tempdir().unwrap();
        let home = source.join("tasks");
        let state = canonical(state.path()).unwrap();
        let local = identity::execution_in(None, Some(&home), "stdio", &state).unwrap();
        let mut bound = plan.clone();
        bound["workspaceDir"] = json!(work);
        bound["scope"] = json!({"projectId":"p","taskId":"t","profileId":"a"});
        assert!(local.authorize_turn_sources(&bound).is_some());
        bound["repos"][0]["read"] = json!(true);
        assert!(local.authorize_turn_sources(&bound).is_none());
        bound["repos"][0].as_object_mut().unwrap().remove("read");
        let mut paired = identity::execution_in(None, Some(&home), "https://host", &state).unwrap();
        paired.node_id = "stdio".into();
        assert!(paired.authorize_turn_sources(&bound).is_none());
        bound["repos"][0]["repoSlug"] = json!("missing");
        assert!(local.authorize_turn_sources(&bound).is_none());
        std::fs::write(path.join("pending"), "local").unwrap();
        {
            let stop = AtomicBool::new(false);
            let head = commit(&path, "HEAD").unwrap();
            let verify = json!({"op":"verify","repo":"fixture","branch":"task/t","head":head});
            let check = |req: &Value| review::check(&plan, &work, req, &stop, || true);
            assert_eq!(check(&verify).unwrap(), json!({"op":"verify","sha":head}));
            let mut read_head = json!({"op":"head","repo":"fixture","branch":"task/t"});
            assert_eq!(check(&read_head).unwrap(), json!({"op":"head","sha":head}));
            read_head["branch"] = json!("main");
            assert!(check(&read_head).is_err());
            read_head["branch"] = json!("task/t");
            read_head["repo"] = json!("unbound");
            assert!(check(&read_head).is_err());
            let mut review = json!({"op":"review","repo":"fixture","branch":"task/t","capture":false,"items":[{"repo":"fixture","candidateSha":head,"remote":"origin","remotes":[],"dependsOnRepos":[]} ]});
            review["capture"] = json!(true);
            assert!(check(&review).is_err()); // local-only HEAD cannot be externally reviewed
            review["capture"] = json!(false);
            let local = check(&review).unwrap();
            assert_eq!(local["items"][0]["baseHead"], head);
            assert!(local["items"][0].get("remoteBaseHead").is_none());
            git(
                &source,
                &[
                    "remote",
                    "add",
                    "origin",
                    "https://example.invalid/group/repo",
                ],
            )
            .unwrap();
            git(&source, &["update-ref", "refs/remotes/origin/main", &head]).unwrap();
            review["items"][0]["remotes"] =
                json!([{"name":"origin","url":"https://example.invalid/group/repo/"}]);
            assert_eq!(check(&review).unwrap()["items"][0]["remoteBaseHead"], head);
            let endpoint = json!({"op":"endpoint","repo":"fixture","branch":"task/t","head":head,"remoteName":"origin"});
            let response = check(&endpoint).unwrap();
            {
                let candidate = json!({"op":"candidate","repo":"fixture","branch":"task/t","head":head,"targetBranch":"main","endpointIds":[response["remoteUrlDigest"]]});
                let observe = |f: fn(&str) -> io::Result<String>| {
                    review::inspect_candidate(
                        &work,
                        &plan["repos"][0],
                        "task/t",
                        &candidate,
                        &stop,
                        f,
                    )
                };
                assert!(observe(|_| panic!("dirty candidate must not contact origin")).is_err());
                std::fs::remove_file(path.join("pending")).unwrap();
                assert_eq!(
                    observe(|url| {
                        assert_eq!(url, "https://example.invalid/group/repo");
                        Ok(String::new())
                    })
                    .unwrap()["empty"],
                    true
                );
                let race = review::inspect_candidate(
                    &work,
                    &plan["repos"][0],
                    "task/t",
                    &candidate,
                    &stop,
                    |_| {
                        std::fs::write(path.join("pending"), "local")?;
                        Ok(String::new())
                    },
                );
                assert!(race.is_err());
            }
            assert!(response.get("items").is_none());
            let mut read = json!({"op":"read","repo":"fixture","branch":"task/t","item":{"repoSlug":"fixture","branch":"task/t","remoteName":"origin","targetRef":"refs/heads/task/t","remoteUrlDigest":"0".repeat(64)}});
            assert!(check(&read).is_err());
            read["item"]["remoteUrlDigest"] = response["remoteUrlDigest"].clone();
            read["item"]["targetRef"] = json!("refs/heads/main");
            assert!(check(&read).is_err());
            assert_eq!(response["endpoint"], "https://example.invalid/group/repo");
            git(
                &source,
                &[
                    "remote",
                    "set-url",
                    "--push",
                    "origin",
                    "https://example.invalid/different",
                ],
            )
            .unwrap();
            // A distinct push URL must not block a read-only review or change its baseline.
            review["capture"] = json!(true);
            assert_eq!(
                review::inspect(&plan, &work, &review, &stop, || true).unwrap()["items"][0]["remoteBaseHead"],
                head
            );
            review["capture"] = json!(false);
            assert_eq!(check(&review).unwrap()["items"][0]["remoteBaseHead"], head);
            assert!(check(&endpoint).is_err());
            review["items"][0]["remotes"][0]["url"] = json!("https://example.invalid/different");
            assert!(check(&review).is_err());
            git(&source, &["remote", "remove", "origin"]).unwrap();
            let marker = std::path::PathBuf::from(
                git(&path, &["rev-parse", "--absolute-git-dir"])
                    .unwrap()
                    .trim_end(),
            )
            .join("MERGE_HEAD");
            std::fs::write(&marker, &head).unwrap();
            assert!(check(&verify).is_err());
            std::fs::remove_file(marker).unwrap();
            let mut drift = verify.clone();
            drift["head"] = json!("0".repeat(40));
            assert!(check(&drift).is_err());
            assert_eq!(std::fs::read(path.join("pending")).unwrap(), b"local");
        }
        prepare(&plan, &work, true).unwrap();
        assert_eq!(
            std::fs::read_to_string(path.join("pending")).unwrap(),
            "local"
        );
        git(&path, &["switch", "-c", "different"]).unwrap();
        assert!(prepare(&plan, &work, true).is_err());
    }
}
