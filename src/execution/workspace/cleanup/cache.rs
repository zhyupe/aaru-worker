//! Reclaim generated folders while retaining the checkout and session evidence.
use super::dir as dir_exists;
use super::*;
use std::path::Component;

fn file(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_file())
}

fn build(dir: &Path) -> io::Result<bool> {
    let Some(parent) = dir.parent() else {
        return Ok(false);
    };
    if !dir_exists(dir)? || dir.join(".git").symlink_metadata().is_ok() {
        return Ok(false);
    }
    Ok(match dir.file_name().and_then(|n| n.to_str()) {
        Some("node_modules") => file(&parent.join("package.json")) || npm(dir),
        Some("target") => {
            file(&parent.join("Cargo.toml"))
                && (file(&dir.join(".rustc_info.json")) || file(&dir.join("CACHEDIR.TAG")))
        }
        Some("dist" | "dist-mojito") => file(&parent.join("package.json")),
        Some("test-results") => file(&dir.join(".last-run.json")),
        _ => false,
    })
}

pub(super) fn npm(dir: &Path) -> bool {
    file(&dir.join(".modules.yaml"))
        || file(&dir.join(".package-lock.json"))
        || file(&dir.join(".pnpm/lock.yaml"))
}

// Only an entire ignored build directory is disposable. Ignored files such as
// .env, partial ignores, tracked files and untracked source still block removal.
pub(super) fn builds(path: &Path) -> io::Result<(bool, Vec<PathBuf>)> {
    idle_checkout(path)?;
    let status = git(
        path,
        &[
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.ignoreStat=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--ignored=matching",
            "--untracked-files=normal",
            "--no-renames",
            "--ignore-submodules=none",
        ],
    )?;
    let mut clean = true;
    let mut paths = Vec::new();
    for item in status.split_terminator('\0') {
        let Some(name) = item.strip_prefix("!! ").and_then(|s| s.strip_suffix('/')) else {
            clean = false;
            continue;
        };
        let relative = Path::new(name);
        require(
            relative
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
        )?;
        let dir = path.join(relative);
        if build(&dir)?
            && git(path, &["--literal-pathspecs", "ls-files", "-z", "--", name])?.is_empty()
        {
            paths.push(dir);
        } else {
            clean = false;
        }
    }
    Ok((clean, paths))
}

fn scratch(parent: &Path, paths: &mut Vec<PathBuf>) -> io::Result<()> {
    if parent.join(".git").try_exists()? {
        return Ok(());
    }
    let modules = parent.join("node_modules");
    if dir_exists(&modules)? && npm(&modules) && !modules.join(".git").try_exists()? {
        paths.push(modules);
    }
    let go = parent.join("gopath/pkg/mod");
    if dir_exists(&go)?
        && dir_exists(&go.join("cache/download"))?
        && !go.join(".git").try_exists()?
    {
        paths.push(go);
    }
    let registry = parent.join("cargo/registry");
    if dir_exists(&registry)? && file(&registry.join("CACHEDIR.TAG")) {
        paths.push(registry);
    }
    let tools = parent.join("rustup/toolchains");
    if dir_exists(&tools)? && file(&parent.join("rustup/settings.toml")) {
        for entry in fs::read_dir(tools)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir()
                && dir_exists(&path)?
                && file(&path.join("lib/rustlib/components"))
                && file(&path.join("lib/rustlib/rust-installer-version"))
            {
                paths.push(path);
            }
        }
    }
    Ok(())
}

pub(super) fn reclaim(work: &Path, plan: &Value) -> io::Result<()> {
    if !dir_exists(work)? {
        return Ok(());
    }
    let mut paths = Vec::new();
    let tmp = work.join("scratch");
    if dir_exists(&tmp)? {
        scratch(&tmp, &mut paths)?;
        for entry in fs::read_dir(&tmp)? {
            let entry = entry?;
            if entry.file_name() != "uploads"
                && entry.file_type()?.is_dir()
                && dir_exists(&entry.path())?
            {
                scratch(&entry.path(), &mut paths)?;
            }
        }
    }
    let modules = work.join("node_modules");
    if dir_exists(&modules)? && npm(&modules) && !modules.join(".git").try_exists()? {
        paths.push(modules);
    }
    let reference = format!("refs/heads/{}", text(&plan["logicalBranch"])?);
    for repo in plan["repos"]
        .as_array()
        .ok_or(io::ErrorKind::InvalidInput)?
    {
        let checkout = work.join("repos").join(text(&repo["repoSlug"])?);
        if !dir_exists(&checkout)? {
            continue;
        }
        let source = Path::new(text(&repo["sourceDir"])?);
        verify_checkout(source, &common(source)?, &checkout, &reference)?;
        paths.extend(builds(&checkout)?.1);
        for module in modules_of(work, plan, &checkout)? {
            paths.extend(builds(&module.path)?.1);
        }
    }
    for item in plan["additional"].as_array().into_iter().flatten() {
        let path = work.join("additional").join(text(&item["repoSlug"])?);
        if dir_exists(&path)? {
            verify_clone(&path, plan)?;
            paths.extend(builds(&path)?.1);
        }
    }
    // Keep rendered pages and test reports until the checkout itself can
    // be released. They may still be needed during the retention period.
    for path in paths {
        if !path.ends_with("dist")
            && !path.ends_with("dist-mojito")
            && !path.ends_with("test-results")
        {
            remove(&path)?;
        }
    }
    Ok(())
}

pub(super) fn remove(path: &Path) -> io::Result<()> {
    if !dir_exists(path)? {
        return Ok(());
    }
    match fs::remove_dir_all(path) {
        #[cfg(unix)]
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            writable_directories(path)?;
            fs::remove_dir_all(path)
        }
        result => result,
    }
}

// Go module caches use read-only directories. Change only the owner's write
// bit on the opened directory, never on a symlink target or a hardlinked file.
#[cfg(unix)]
fn writable_directories(root: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        require(dir_exists(&path)?)?;
        let handle = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&path)?;
        let meta = handle.metadata()?;
        if meta.mode() & 0o200 == 0 {
            require(meta.uid() == rustix::process::geteuid().as_raw())?;
            handle.set_permissions(fs::Permissions::from_mode(meta.mode() | 0o200))?;
        }
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(())
}
