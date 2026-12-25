use super::*;
use crate::identity::{canonical, contains};
use std::path::Path;

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn git(dir: &Path, args: &[&str]) -> io::Result<String> {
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
        {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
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
    if args.starts_with(&["worktree", "add"]) {
        let mut config = Command::new(cmd.get_program());
        config.current_dir(dir).args([
            "config",
            "--null",
            "--name-only",
            "--get-regexp",
            r"^filter\..*\.(smudge|process|clean)$",
        ]);
        let result = config.output()?;
        require(result.status.success() || result.status.code() == Some(1))?;
        let keys = std::str::from_utf8(&result.stdout).map_err(|_| io::ErrorKind::InvalidData)?;
        for key in keys.split_terminator('\0') {
            require(
                key.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b)),
            )?;
            cmd.arg("-c").arg(format!("{key}="));
        }
    }
    let result = cmd.args(args).output()?;
    require(result.status.success() && result.stdout.len() <= 8 * 1024 * 1024)?;
    String::from_utf8(result.stdout).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn same(a: &Path, b: &Path) -> bool {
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
                        &base,
                    ],
                )?;
            }
        }
        let _pin = identity::workspace(&path, &mut Command::new(""))?;
        let listing = git(source, &["worktree", "list", "--porcelain", "-z"])?;
        require(listing.split("\0\0").any(|row| {
            let mut fields = row.split('\0');
            fields
                .next()
                .and_then(|s| s.strip_prefix("worktree "))
                .is_some_and(|p| same(Path::new(p), &path))
                && fields.any(|s| s.strip_prefix("branch ") == Some(reference.as_str()))
        }))?;
        require(
            same(&store, &common(&path)?)
                && git(&path, &["symbolic-ref", "HEAD"])?.trim_end() == reference,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checkout_preserves_work_and_rejects_branch_drift() {
        let root = tempfile::tempdir().unwrap();
        let source = canonical(root.path()).unwrap();
        git(&source, &["init", "-b", "main"]).unwrap();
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
        prepare(&plan, &work, false).unwrap();
        assert!(!path.exists());
        prepare(&plan, &work, true).unwrap();
        std::fs::write(path.join("pending"), "local").unwrap();
        prepare(&plan, &work, true).unwrap();
        assert_eq!(
            std::fs::read_to_string(path.join("pending")).unwrap(),
            "local"
        );
        git(&path, &["switch", "-c", "different"]).unwrap();
        assert!(prepare(&plan, &work, true).is_err());
    }
}
