//! Git evidence for manual cleanup. Never let Git recursively delete a path:
//! both the checkout and its exact registration are removed by pinned identity.
use super::*;
use crate::identity::{read_transcript, storage::directory_id};
use std::fs;

#[derive(PartialEq, Eq, serde::Serialize)]
pub(super) struct Proof {
    pub head: Option<String>,
    base: String,
    source: FileId,
    store: FileId,
    registration: Option<(PathBuf, String)>,
}

fn git_at(r: &Request<'_>, dir: &Path, args: &[&str]) -> io::Result<String> {
    run_git(r, dir, args, None)
}

pub(super) enum RefUpdate {
    Idle,
    InFlight,
    Interrupted,
}

fn run_git(
    r: &Request<'_>,
    dir: &Path,
    args: &[&str],
    mut updating_ref: Option<&mut RefUpdate>,
) -> io::Result<String> {
    r.check()?;
    let (mut cmd, _guard) = git_command(dir, false)?;
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_ALLOW_PROTOCOL", "")
        .args([
            "--no-replace-objects",
            "--no-optional-locks",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
        ])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Git for Windows can launch another git.exe. Bind the suspended
    // launcher before it can spawn a writer outside the job.
    #[cfg(windows)]
    let tree = Tree::suspended(&mut cmd)?;
    let mut child = cmd.spawn()?;
    #[cfg(windows)]
    if let Err(error) = tree.start_with(&child, || r.authorized()) {
        // Assignment may have failed, leaving a suspended child outside the job.
        let _ = child.kill();
        child.wait()?;
        return Err(error);
    }
    // Once spawned, killing Git cannot prove whether the ref was committed.
    if let Some(pending) = updating_ref.as_deref_mut() {
        *pending = RefUpdate::InFlight;
    }
    let outcome = (|| {
        let pipe = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let output = thread::Builder::new().spawn(move || {
            let mut result = String::new();
            pipe.take(8 * 1024 * 1024 + 1).read_to_string(&mut result)?;
            require(result.len() <= 8 * 1024 * 1024)?;
            Ok::<_, io::Error>(result)
        })?;
        loop {
            r.check()?;
            if let Some(status) = child.try_wait()? {
                return Ok::<_, io::Error>((status, output));
            }
            thread::sleep(Duration::from_millis(2));
        }
    })();
    // Even a reaped launcher is not proof that its descendants have exited.
    // Leave InFlight set if we cannot confirm termination.
    #[cfg(windows)]
    tree.stop(&child)?;
    if outcome.is_err() {
        #[cfg(unix)]
        let _ = child.kill();
        child.wait()?;
    }
    if let Some(pending) = updating_ref {
        *pending = if matches!(&outcome, Ok((status, _)) if status.code().is_some()) {
            RefUpdate::Idle
        } else {
            RefUpdate::Interrupted
        };
    }
    let (status, output) = outcome?;
    let data = output.join().map_err(|_| io::ErrorKind::Other)??;
    require(status.success())?;
    Ok(data)
}

fn exists(path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

// Validate each existing component before Git is allowed to resolve a loose
// ref or write its lock. A dangling link is not an absent directory.
fn check_refs(store: &Path, branch: &str) -> io::Result<()> {
    for path in metadata(store, branch)? {
        let mut current = store.to_owned();
        let suffix = path
            .strip_prefix(store)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        for part in suffix {
            current.push(part);
            if !exists(&current)? {
                break;
            }
            if current == path && path != store.join("worktrees") {
                require(fs::symlink_metadata(&current)?.is_file())?;
            } else {
                directory_id(&current)?;
            }
        }
    }
    Ok(())
}

fn safe_config(r: &Request<'_>, dir: &Path) -> io::Result<()> {
    let store = dir.join(".git");
    directory_id(&store)?;
    read_transcript(&store.join("config"), 1024 * 1024)?;
    for name in [
        "commondir",
        "shallow",
        "info/grafts",
        "objects/info/alternates",
        "config.worktree",
    ] {
        require(!exists(&store.join(name))?)?;
    }
    // Do not even run status when a repository could select an external
    // filter, alternate config, worktree, submodule helper or lazy fetch.
    let config = git_at(
        r,
        dir,
        &[
            "config",
            "--local",
            "--no-includes",
            "--name-only",
            "--null",
            "--list",
        ],
    )?;
    for key in config.split_terminator('\0') {
        let key = key.to_ascii_lowercase();
        require(
            !key.starts_with("filter.")
                && !key.starts_with("include")
                && !key.starts_with("submodule.")
                && !key.starts_with("diff.")
                && !key.ends_with(".promisor")
                && !key.ends_with(".partialclonefilter")
                && !matches!(
                    key.as_str(),
                    "core.worktree"
                        | "core.sparsecheckout"
                        | "extensions.worktreeconfig"
                        | "extensions.partialclone"
                ),
        )?;
    }
    let top = git_at(
        r,
        dir,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--git-common-dir",
        ],
    )?;
    let mut lines = top.lines();
    require(
        lines.next().is_some_and(|s| same(Path::new(s), dir))
            && lines.next().is_some_and(|s| same(Path::new(s), &store))
            && lines.next().is_none(),
    )
}

fn clean(r: &Request<'_>, dir: &Path, admin: &Path) -> io::Result<()> {
    for name in [
        "index.lock",
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_LOG",
        "rebase-merge",
        "rebase-apply",
        "sequencer",
        "locked",
    ] {
        require(!exists(&admin.join(name))?)?;
    }
    let tracked = git_at(r, dir, &["ls-files", "-v", "--stage", "-z"])?;
    require(
        tracked
            .split_terminator('\0')
            .all(|line| line.starts_with("H 100")),
    )?;
    require(
        git_at(
            r,
            dir,
            &[
                "status",
                "--porcelain",
                "-z",
                "--ignored",
                "--untracked-files=all",
                "--ignore-submodules=all",
            ],
        )?
        .is_empty(),
    )
}

fn commit_at(r: &Request<'_>, dir: &Path, reference: &str) -> io::Result<String> {
    let sha = git_at(
        r,
        dir,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{reference}^{{commit}}"),
        ],
    )?;
    let sha = sha.trim_end();
    require(matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()))?;
    Ok(sha.to_owned())
}

fn copy(r: &Request<'_>, path: &Path, item: &Value) -> io::Result<()> {
    let dir = r.work.join(path);
    safe_config(r, &dir)?;
    let listing = git_at(r, &dir, &["worktree", "list", "--porcelain", "-z"])?;
    require(listing.split("\0\0").filter(|s| !s.is_empty()).count() == 1)?;
    let head = commit_at(r, &dir, "HEAD")?;
    if let Some(sha) = item.get("sha") {
        require(sha == &head && listing.split('\0').any(|f| f == "detached"))?;
    } else {
        let branch = text(&r.plan["logicalBranch"])?;
        require(
            item["cloneIdentity"] == repository::identity_of(&dir)?
                && git_at(r, &dir, &["symbolic-ref", "--no-recurse", "HEAD"])?.trim_end()
                    == format!("refs/heads/{branch}"),
        )?;
    }
    let mut revisions = vec![
        "rev-list",
        "-1",
        "HEAD",
        "--exclude=refs/remotes/*",
        "--all",
        "--not",
        "--remotes=origin",
    ];
    if item.get("sha").is_some() {
        // A registered detached snapshot need not be reachable from origin.
        revisions.push(&head);
    }
    require(git_at(r, &dir, &revisions)?.is_empty())?;
    clean(r, &dir, &dir.join(".git"))
}

pub(super) fn copies(r: &Request<'_>, tree: &Inventory) -> io::Result<()> {
    let mut expected = HashMap::new();
    for kind in ["snapshots", "additional"] {
        for item in r.plan["copies"][kind].as_array().into_iter().flatten() {
            let mut path = Path::new(kind).join(text(&item["repoSlug"])?);
            if kind == "snapshots" {
                path.push(text(&item["sha"])?);
            }
            require(expected.insert(path, item).is_none())?;
        }
    }
    for (path, entry) in &tree.entries {
        let depth = if path.starts_with("additional") {
            2
        } else if path.starts_with("snapshots") {
            3
        } else {
            continue;
        };
        let n = path.components().count();
        if n <= depth {
            require(entry.dir)?;
        }
        if n == depth {
            let item = expected
                .remove(path)
                .ok_or(io::ErrorKind::PermissionDenied)?;
            copy(r, path, item)?;
        }
    }
    require(expected.is_empty())
}

pub(super) fn layout(r: &Request<'_>, tree: &Inventory) -> io::Result<()> {
    let mut links = HashMap::new();
    for (path, entry) in &tree.entries {
        let mut components = path.iter();
        let Some(first) = components.next() else {
            continue;
        };
        let group = first.to_str().ok_or(io::ErrorKind::InvalidData)?;
        let next = components.next();
        if next.is_none() {
            require(
                entry.dir
                    && matches!(
                        group,
                        "repos"
                            | "additional"
                            | "snapshots"
                            | "logs"
                            | "scratch"
                            | "uploads"
                            | "artifacts"
                            | ".omp"
                    ),
            )?;
        } else {
            require(group != ".omp")?;
            if group == "repos" && components.next().is_none() {
                require(
                    entry.dir
                        && repos(r.plan)
                            .iter()
                            .any(|repo| repo["repoSlug"].as_str() == next.and_then(|c| c.to_str())),
                )?;
            }
        }
        if !entry.dir && entry.links > 1 {
            // An external alias is not attributable to this task. Also reject
            // links across removal steps: unlink changes their ctime and nlink.
            let step = if group == "repos" { next } else { None };
            let (owner, left) = links.entry(entry.id).or_insert((step, entry.links));
            require(*owner == step && *left != 0)?;
            *left -= 1;
        }
    }
    require(links.values().all(|(_, n)| *n == 0))
}

fn branch_free(
    r: &Request<'_>,
    source: &Path,
    target: &Path,
    reference: &str,
    exists: bool,
) -> io::Result<()> {
    check_refs(&source.join(".git"), text(&r.plan["logicalBranch"])?)?;
    let listing = git_at(r, source, &["worktree", "list", "--porcelain", "-z"])?;
    let mut matched = false;
    for row in listing.split("\0\0").filter(|s| !s.is_empty()) {
        let mut fields = row.split('\0');
        let name = fields
            .next()
            .and_then(|s| s.strip_prefix("worktree "))
            .ok_or(io::ErrorKind::InvalidData)?;
        let owns = fields
            .clone()
            .any(|s| s.strip_prefix("branch ") == Some(reference));
        if same(Path::new(name), target) {
            require(
                !matched
                    && owns
                    && !fields.any(|s| s.starts_with("locked") || s.starts_with("prunable")),
            )?;
            matched = true;
        } else {
            require(!owns)?;
        }
    }
    require(matched == exists)
}

fn registration(r: &Request<'_>, store: &Path, admin: &Path) -> io::Result<(Inventory, String)> {
    let tree = Inventory::scan(store, admin, &|| r.check())?;
    require(
        tree.complete && !tree.missing && tree.entries.values().all(|s| s.dir || s.links == 1),
    )?;
    let mut hash = Sha256::new();
    tree.hash(&mut hash);
    Ok((tree, format!("{:x}", hash.finalize())))
}

pub(super) fn inspect(r: &Request<'_>, repo: &Value, tree: &Inventory) -> io::Result<Proof> {
    let branch = text(&r.plan["logicalBranch"])?;
    let baseline = text(&repo["baseBranch"])?;
    require(!branch.eq_ignore_ascii_case(baseline))?;
    let relative = Path::new("repos").join(text(&repo["repoSlug"])?);
    let target = r.work.join(&relative);
    let source = Path::new(text(&repo["sourceDir"])?);
    let store = source.join(".git");
    let reference = format!("refs/heads/{branch}");
    let mut proof = Proof {
        source: directory_id(source)?,
        store: directory_id(&store)?,
        base: String::new(),
        head: None,
        registration: None,
    };
    safe_config(r, source)?;
    proof.base = commit_at(r, source, &format!("refs/heads/{baseline}"))?;
    let present = tree.entries.contains_key(&relative);
    branch_free(r, source, &target, &reference, present)?;
    let refs = git_at(
        r,
        source,
        &[
            "for-each-ref",
            "--format=%(refname) %(symref)",
            &reference,
            "refs/remotes/origin/HEAD",
        ],
    )?;
    let mut found = false;
    for line in refs.lines() {
        let (name, symref) = line.split_once(' ').ok_or(io::ErrorKind::InvalidData)?;
        require(!symref.eq_ignore_ascii_case(&format!("refs/remotes/origin/{branch}")))?;
        if name == reference {
            require(symref.is_empty())?;
            found = true;
        }
    }
    // Delivery releases the checkout but leaves the branch for archiving.
    if found {
        let head = commit_at(r, source, &reference)?;
        published(r, source, &head, &proof.base)?;
        proof.head = Some(head);
    }
    if !present {
        return Ok(proof);
    }
    // Check both directions of the worktree registration before asking Git
    // anything about the target. No other store or gitfile redirection is valid.
    let gitfile = target.join(".git");
    let pointer = read_transcript(&gitfile, 8192)?;
    let admin = Path::new(
        pointer
            .trim_end()
            .strip_prefix("gitdir: ")
            .ok_or(io::ErrorKind::InvalidData)?,
    );
    require(
        normalized(admin)
            && admin
                .parent()
                .is_some_and(|p| same(p, &store.join("worktrees"))),
    )?;
    let (_, digest) = registration(r, &store, admin)?;
    require(
        same(
            Path::new(read_transcript(&admin.join("gitdir"), 8192)?.trim_end()),
            &gitfile,
        ) && read_transcript(&admin.join("commondir"), 8192)?.trim_end() == "../.."
            && read_transcript(&admin.join("HEAD"), 512)?.trim_end() == format!("ref: {reference}"),
    )?;
    require(Some(commit_at(r, &target, "HEAD")?) == proof.head)?;
    clean(r, &target, admin)?;
    proof.registration = Some((admin.to_owned(), digest));
    Ok(proof)
}

fn published(r: &Request<'_>, source: &Path, head: &str, base: &str) -> io::Result<()> {
    require(
        git_at(
            r,
            source,
            &["rev-list", "-1", head, "--not", base, "--remotes"],
        )?
        .is_empty(),
    )
}

pub(super) fn remove(
    r: &Request<'_>,
    repo: &Value,
    proof: Proof,
    tree: &mut Inventory,
    mutated: &mut bool,
    updating_ref: &mut RefUpdate,
) -> io::Result<()> {
    let Some(head) = proof.head.as_deref() else {
        return Ok(());
    };
    let source = Path::new(text(&repo["sourceDir"])?);
    let store = source.join(".git");
    let relative = Path::new("repos").join(text(&repo["repoSlug"])?);
    let target = r.work.join(&relative);
    let branch = text(&r.plan["logicalBranch"])?;
    let reference = format!("refs/heads/{branch}");
    let confirm = || {
        r.authorized()?;
        require(
            directory_id(source)? == proof.source
                && directory_id(&store)? == proof.store
                && commit_at(r, source, &reference)? == head
                && commit_at(
                    r,
                    source,
                    &format!("refs/heads/{}", text(&repo["baseBranch"])?),
                )? == proof.base,
        )
    };
    if let Some((admin, digest)) = proof.registration {
        confirm()?;
        let (mut registration, current) = registration(r, &store, &admin)?;
        require(current == digest)?;
        tree.remove(&r.work, &relative, &|| r.check(), mutated)?;
        confirm()?;
        require(!exists(&target)?)?;
        registration.remove(&admin, Path::new(""), &|| r.check(), mutated)?;
    }
    confirm()?;
    require(!exists(&target)?)?;
    published(r, source, head, &proof.base)?;
    branch_free(r, source, &target, &reference, false)?;
    // An unexpected tip or symbolic ref must never delete its target.
    r.authorized()?;
    run_git(
        r,
        source,
        &["update-ref", "--no-deref", "-d", &reference, head],
        Some(updating_ref),
    )?;
    *mutated = true;
    Ok(())
}
