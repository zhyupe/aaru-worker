use super::*;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fs, io::Write};

// Capture only registered worktrees. A read resource is a separate, pinned
// snapshot; never substitute a live source repository for it.
pub(in crate::execution) fn copy_inputs(
    plan: &Value,
    inputs: &Value,
    work: &Path,
    input: &Path,
    stop: &AtomicBool,
) -> io::Result<[u8; 32]> {
    let captured = scan(plan, inputs, work, Some(input), stop)?;
    require(captured == scan(plan, inputs, work, None, stop)?)?;
    Ok(captured)
}

fn scan(
    plan: &Value,
    inputs: &Value,
    work: &Path,
    dest: Option<&Path>,
    stop: &AtomicBool,
) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut bytes = 0usize;
    let mut count = 0usize;
    let mut seen = HashSet::new();
    let repos = plan["repos"]
        .as_array()
        .ok_or(io::ErrorKind::InvalidInput)?;
    require(inputs.is_null() || inputs.as_array().is_some_and(|a| a.len() == repos.len()))?;
    for (index, repo) in repos.iter().enumerate() {
        let input = &inputs[index];
        let snapshot = input["snapshot"].as_str();
        require(
            plan["kind"] != "triage"
                && (repo["read"] == true) == snapshot.is_some()
                && (inputs.is_null() || input["repoSlug"] == repo["repoSlug"]),
        )?;
        let slug = repo["repoSlug"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?;
        require(seen.insert(slug))?;
        let source = Path::new(
            repo["sourceDir"]
                .as_str()
                .ok_or(io::ErrorKind::InvalidInput)?,
        );
        let reference = format!(
            "refs/heads/{}",
            plan["branch"].as_str().ok_or(io::ErrorKind::InvalidInput)?
        );
        let relative = if let Some(sha) = snapshot {
            require(
                matches!(sha.len(), 40 | 64)
                    && sha.bytes().all(|b| b.is_ascii_hexdigit())
                    && commit(source, sha)? == sha,
            )?;
            Path::new("snapshots").join(slug).join(sha)
        } else {
            Path::new("repos").join(slug)
        };
        let root = work.join(&relative);
        let _pin = identity::workspace(&root, &mut Command::new(""))?;
        let store = common(source)?;
        let check = || {
            if let Some(sha) = snapshot {
                require(same(&common(&root)?, &root.join(".git")) && commit(&root, "HEAD")? == sha)
            } else {
                verify_checkout(source, &store, &root, &reference)
            }
        };
        check()?;
        hash.update(Sha256::digest(slug.as_bytes()));
        hash.update(Sha256::digest(git(&root, &["rev-parse", "HEAD"])?));
        let files = if let Some(sha) = snapshot {
            git(
                source,
                &["--no-replace-objects", "ls-tree", "-r", "-z", sha, "--"],
            )?
        } else {
            git(
                &root,
                &[
                    "ls-files",
                    "--cached",
                    "--others",
                    "--exclude-standard",
                    "--deduplicate",
                    "-z",
                    "--",
                ],
            )?
        };
        if let Some(dir) = dest {
            fs::create_dir_all(dir.join(&relative))?;
        }
        for file in files.split_terminator('\0') {
            count += 1;
            require(count <= 50000 && !stop.load(Ordering::Acquire))?;
            let (object, file) = if snapshot.is_some() {
                let (meta, path) = file.split_once('\t').ok_or(io::ErrorKind::InvalidData)?;
                (Some(meta), path)
            } else {
                (None, file)
            };
            if let Some(paths) = input["paths"].as_array()
                && !paths.is_empty()
                && !paths.iter().any(|p| {
                    p.as_str()
                        .is_some_and(|prefix| Path::new(file).starts_with(prefix))
                })
            {
                continue;
            }
            require(
                !file.contains(['\\', ':'])
                    && file.split('/').all(|p| {
                        !matches!(p, "" | "." | "..")
                            && !p.eq_ignore_ascii_case(".git")
                            && !p.ends_with([' ', '.'])
                    }),
            )?;
            let from = root.join(file);
            if object.is_none() && !from.try_exists()? {
                continue;
            }
            let data = identity::attachment(&from, None)?;
            if let Some(meta) = object {
                let oid = meta
                    .strip_prefix("100644 blob ")
                    .or_else(|| meta.strip_prefix("100755 blob "))
                    .ok_or(io::ErrorKind::InvalidData)?;
                require(blob_matches(oid, &data))?;
            }
            bytes += data.len();
            require(bytes <= 256 * 1024 * 1024)?;
            hash.update(Sha256::digest(file.as_bytes()));
            hash.update(Sha256::digest(&data));
            if let Some(dir) = dest {
                let to = dir.join(&relative).join(file);
                fs::create_dir_all(to.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
                fs::File::create_new(to)?.write_all(&data)?;
            }
        }
        check()?;
    }
    Ok(hash.finalize().into())
}
fn blob_matches(oid: &str, data: &[u8]) -> bool {
    let header = format!("blob {}\0", data.len());
    match oid.len() {
        40 => {
            format!(
                "{:x}",
                sha1::Sha1::new()
                    .chain_update(header)
                    .chain_update(data)
                    .finalize()
            ) == oid
        }
        64 => {
            format!(
                "{:x}",
                Sha256::new()
                    .chain_update(header)
                    .chain_update(data)
                    .finalize()
            ) == oid
        }
        _ => false,
    }
}
pub(in crate::execution) struct FileEdit {
    original: identity::Edit,
    path: PathBuf,
    baseline: [u8; 32],
}

impl FileEdit {
    pub(in crate::execution) fn prepare(
        req: &Value,
        work: &Path,
        stage: &mut crate::isolation::Stage,
        baseline: [u8; 32],
    ) -> io::Result<(Self, identity::Edit)> {
        let edit = &req["edit"];
        let slug = edit["repoSlug"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let file = edit["path"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
        let inputs = req["inputs"]
            .as_array()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let index = inputs
            .iter()
            .position(|i| i["repoSlug"] == slug)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let input = &inputs[index];
        require(
            input["snapshot"].is_null()
                && req["plan"]["repos"][index]["read"] != true
                && input["paths"].as_array().is_none_or(|paths| {
                    paths.is_empty()
                        || paths.iter().any(|p| {
                            p.as_str()
                                .is_some_and(|prefix| Path::new(file).starts_with(prefix))
                        })
                }),
        )?;
        let relative = Path::new("repos").join(slug).join(file);
        let path = work.join(&relative);
        let staged = stage.input().join(&relative);
        let bytes = identity::attachment(&path, None)?;
        let original = identity::Edit::capture(&path, &bytes)?;
        stage.grant_file(&relative)?;
        let copy = identity::Edit::capture(&staged, &bytes)?;
        Ok((
            Self {
                original,
                path,
                baseline,
            },
            copy,
        ))
    }

    pub(in crate::execution) fn publish(
        self,
        cfg: &Config,
        req: &Value,
        work: &Path,
        stop: &AtomicBool,
        data: &[u8],
    ) -> io::Result<()> {
        let Self {
            path,
            original,
            baseline,
        } = self;
        let check = || {
            require(
                !stop.load(Ordering::Acquire)
                    && cfg.current()
                    && cfg.directory(&req["plan"]).as_deref() == Some(work)
                    && cfg.runner(&req["turn"], &req["runnerExclusions"]).is_some(),
            )
        };
        let scope = cfg.operation_scope(req)?;
        let digest: [u8; 32] = Sha256::digest(format!("file-edit/{scope}")).into();
        let id = uuid::Uuid::from_bytes(digest[..16].try_into().unwrap());
        cfg.coordinator()?.workspace(
            id,
            scope,
            stop,
            || {
                check()?;
                Ok(vec![path.clone()])
            },
            || {
                require(scan(&req["plan"], &req["inputs"], work, None, stop)? == baseline)?;
                original.publish(data, check)?;
                Ok(json!({"published":true}))
            },
        )?;
        Ok(())
    }
}
