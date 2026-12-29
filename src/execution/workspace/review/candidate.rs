//! Candidate evidence is bound to the checkout and controller's exact command.
//! No remote branch is updated and no approval is granted here.
use super::*;

fn text(value: &Value) -> io::Result<&str> {
    value.as_str().ok_or(io::ErrorKind::InvalidData.into())
}
fn digest(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(unix)]
pub(in crate::execution::workspace) fn directory_id(path: &Path) -> io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    let info = fs::symlink_metadata(path)?;
    require(info.is_dir() && info.ino() != 0)?;
    let created = info
        .created()?
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    Ok(format!(
        "{}:{}:{}",
        info.dev(),
        info.ino(),
        created.as_nanos()
    ))
}
#[cfg(windows)]
pub(in crate::execution::workspace) fn directory_id(path: &Path) -> io::Result<String> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::*;
    let handle = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the directory handle outlives the call and the output is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let ino = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    require(
        ino != 0
            && info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                == FILE_ATTRIBUTE_DIRECTORY,
    )?;
    let time = info.ftCreationTime;
    let created = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    Ok(format!(
        "{}:{}:{}",
        info.dwVolumeSerialNumber,
        ino,
        (i128::from(created) - 116444736000000000) * 100
    ))
}

pub(super) fn checkout_head(
    work: &Path,
    repo: &Value,
    branch: &str,
    req: &Value,
) -> io::Result<(PathBuf, String)> {
    let extra = req.get("additionalBase").is_some();
    let base = text(if extra {
        &req["additionalBase"]
    } else {
        &repo["baseBranch"]
    })?;
    require(base != branch)?;
    if req.get("approval").is_some() {
        require(
            req["targetBranch"] == base
                && req["endpointIds"] == json!([req["approval"]["endpointId"]])
                && text(&req["approval"]["base"])?.len() == text(&req["head"])?.len(),
        )?;
    }
    if !extra && req.get("standalone").is_none() {
        return head(work, repo, branch, &req["head"]);
    }
    let dir = work
        .join(if extra { "additional" } else { "repos" })
        .join(text(&req["repo"])?);
    let admin = dir.join(".git");
    require(
        same(&canonical(&dir)?, &dir)
            && same(&canonical(&admin)?, &admin)
            && same(&common(&dir)?, &admin)
            && same(
                &canonical(Path::new(
                    git(&dir, &["rev-parse", "--absolute-git-dir"])?.trim_end(),
                ))?,
                &admin,
            ),
    )?;
    for marker in [
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "rebase-merge",
        "rebase-apply",
        "sequencer",
    ] {
        require(
            matches!(fs::symlink_metadata(admin.join(marker)),Err(e) if e.kind()==io::ErrorKind::NotFound),
        )?;
    }
    let reference = format!("refs/heads/{branch}");
    git(&dir, &["check-ref-format", &reference])?;
    require(git(&dir, &["symbolic-ref", "--no-recurse", "HEAD"])?.trim_end() == reference)?;
    let sha = commit(&dir, "HEAD")?;
    require(sha == req["head"] && commit(&dir, &reference)? == sha)?;
    let url = literal_remote(&dir, "origin")?;
    if let Some(owner) = req.get("standalone") {
        let format = git(&dir, &["rev-parse", "--show-object-format"])?;
        let format = format.trim_end();
        require(matches!(format, "sha1" | "sha256") && owner["url"] == url)?;
        let ids = [directory_id(&dir)?, directory_id(&admin)?];
        let identity = digest(serde_json::to_vec(&(
            &owner["bindingId"],
            &dir,
            branch,
            base,
            digest(display_endpoint(&url)?),
            format,
            ids,
        ))?);
        require(owner["checkoutIdentity"] == identity)?;
    } else if let Some(clone) = req.get("clone") {
        let identity = digest(format!(
            "{}\0{}\0{}",
            admin.to_str().ok_or(io::ErrorKind::InvalidData)?,
            directory_id(&dir)?,
            directory_id(&admin)?
        ));
        require(extra && clone["identity"] == identity && clone["digest"] == digest(&url))?;
    } else {
        require(extra && req.get("approval").is_none() && req.get("joint").is_none())?;
    }
    if extra && req["joint"] == true {
        require(req["targetBranch"] == base)?;
    }
    Ok((dir, sha))
}

// Zod serializes in schema order. serde_json::Value alone sorts object keys.
fn command_bytes(req: &Value) -> io::Result<String> {
    fn ordered(value: &Value, keys: &[&str]) -> io::Result<String> {
        let mut fields = Vec::new();
        for &name in keys {
            if let Some(v) = value.get(name) {
                let encoded = match name {
                    "approval" => {
                        ordered(v, &["base", "endpointId", "scopeDigest", "mergeResult"])?
                    }
                    "standalone" => ordered(v, &["bindingId", "checkoutIdentity", "url"])?,
                    "clone" => ordered(v, &["identity", "digest"])?,
                    _ => serde_json::to_string(v)?,
                };
                fields.push(format!("\"{name}\":{encoded}"));
            }
        }
        require(value.as_object().is_some_and(|o| o.len() == fields.len()))?;
        Ok(format!("{{{}}}", fields.join(",")))
    }
    ordered(
        req,
        &[
            "repo",
            "branch",
            "op",
            "head",
            "targetBranch",
            "joint",
            "approval",
            "initializedHead",
            "clone",
            "endpointIds",
            "additionalBase",
            "standalone",
        ],
    )
}

fn ancestor(dir: &Path, first: &str, last: &str) -> io::Result<bool> {
    Ok(git(
        dir,
        &[
            "--no-replace-objects",
            "-c",
            "core.commitGraph=false",
            "rev-list",
            "--max-count=1",
            &format!("{last}..{first}"),
            "--",
        ],
    )?
    .is_empty())
}

pub(super) fn evidence(
    work: &Path,
    repo: &Value,
    req: &Value,
    dir: &Path,
    url: &str,
    tip: &str,
    result: &mut Value,
) -> io::Result<()> {
    let head = text(&req["head"])?;
    let base = req["approval"]["base"].as_str();
    require(tip.len() == head.len())?;
    let joint = req["joint"] == true;
    let mut relation = None;
    if joint || base.is_some_and(|b| b != tip) {
        let store = common(dir)?;
        require(
            git(dir, &["rev-parse", "--is-shallow-repository"])?.trim() == "false"
                && matches!(fs::symlink_metadata(store.join("info/grafts")),Err(e) if e.kind()==io::ErrorKind::NotFound),
        )?;
        let scratch = if git(dir, &["--no-replace-objects", "cat-file", "-e", tip]).is_err() {
            Some(delivery::isolated_graph(url, tip, &store)?)
        } else {
            None
        };
        let root = scratch.as_ref().map(|s| canonical(s.path())).transpose()?;
        let dir = root.as_deref().unwrap_or(dir);
        for oid in [Some(head), Some(tip), base, req["initializedHead"].as_str()]
            .into_iter()
            .flatten()
        {
            require(
                oid.len() == head.len()
                    && git(dir, &["--no-replace-objects", "cat-file", "-t", oid])?.trim()
                        == "commit",
            )?;
        }
        if let Some(initial) = req["initializedHead"].as_str() {
            require(ancestor(dir, initial, head)? && ancestor(dir, initial, tip)?)?;
        }
        if joint {
            result["dependencies"] = graph::dependencies(dir, url, head, tip)?;
        }
        if let Some(old) = base.filter(|b| *b != tip) {
            // A later descendant is not the result of this merge. Bind both
            // parents, in order, to the reviewed base and task commit.
            let merged = req["approval"]["mergeResult"] == true
                && git(
                    dir,
                    &[
                        "--no-replace-objects",
                        "-c",
                        "core.commitGraph=false",
                        "rev-list",
                        "--parents",
                        "--max-count=1",
                        tip,
                        "--",
                    ],
                )?
                .trim()
                    == format!("{tip} {old} {head}");
            relation = Some(if merged {
                "merged"
            } else if ancestor(dir, head, tip)? {
                "contains"
            } else if ancestor(dir, old, tip)? {
                "advanced"
            } else {
                "discontinuous"
            });
            result["ancestry"] = json!(relation);
        }
    }
    if base.is_some() {
        let suffix = serde_json::to_string(&(work, &repo["sourceDir"], tip, relation))?;
        result["proofDigest"] = json!(digest(format!("[{},{}", command_bytes(req)?, &suffix[1..])));
    }
    Ok(())
}
