use super::*;
mod tree;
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
            // A gitlink pins another repository, never a blob in this grant.
            // Skip before touching the checkout, even if populated locally.
            if let Some(oid) = object.and_then(|m| m.strip_prefix("160000 commit ")) {
                require(
                    snapshot.is_some_and(|sha| oid.len() == sha.len())
                        && oid.bytes().all(|b| b.is_ascii_hexdigit()),
                )?;
                continue;
            }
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
    originals: Vec<Result<identity::Edit, PathBuf>>,
    trees: Vec<tree::Tree>,
    changes: Vec<tree::Change>,
    baseline: [u8; 32],
}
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
            let index = inputs
                .iter()
                .position(|i| i["repoSlug"] == slug)
                .ok_or(io::ErrorKind::PermissionDenied)?;
            let input = &inputs[index];
            require(
                req["plan"]["repos"][index]["repoSlug"] == slug
                    && input["snapshot"].is_null()
                    && req["plan"]["repos"][index]["read"] != true
                    && input["paths"].as_array().is_none_or(|paths| {
                        paths.is_empty()
                            || !tree
                                && paths.iter().any(|p| {
                                    p.as_str()
                                        .is_some_and(|prefix| Path::new(file).starts_with(prefix))
                                })
                    }),
            )?;
            let mut path = work.join("repos").join(slug);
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

    pub(in crate::execution) fn prepare(
        req: &Value,
        work: &Path,
        stage: &mut crate::isolation::Stage,
        baseline: [u8; 32],
    ) -> io::Result<(Self, Vec<identity::Edit>)> {
        let mut originals = Vec::new();
        let mut copies = Vec::new();
        let mut trees = Vec::new();
        for path in Self::targets(req, work)? {
            let relative = path
                .strip_prefix(work)
                .map_err(|_| io::ErrorKind::PermissionDenied)?;
            let template = req["turn"]["templateId"].is_string();
            if path.is_dir() {
                require(!template)?;
                trees.push(tree::Tree::capture(path.clone(), stage, relative)?);
                continue;
            }
            require(relative.components().count() > 2)?;
            let bytes = match path.symlink_metadata() {
                Ok(_) => {
                    let bytes = identity::attachment(&path, None)?;
                    originals.push(Ok(identity::Edit::capture(&path, &bytes)?));
                    bytes
                }
                Err(e) if !template && e.kind() == io::ErrorKind::NotFound => {
                    let dest = stage.input().join(relative);
                    fs::create_dir_all(dest.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
                    fs::File::create_new(dest)?;
                    originals.push(Err(path.clone()));
                    Vec::new()
                }
                Err(e) => return Err(e),
            };
            stage.grant_file(relative)?;
            copies.push(identity::Edit::capture(
                &stage.input().join(relative),
                &bytes,
            )?);
        }
        Ok((
            Self {
                originals,
                trees,
                changes: Vec::new(),
                baseline,
            },
            copies,
        ))
    }

    pub(in crate::execution) fn collect(&mut self, mut total: usize) -> io::Result<()> {
        for tree in self.trees.drain(..) {
            tree.collect(&mut self.changes, &mut total)?;
        }
        Ok(())
    }

    // The outer durable operation owns all targets through process reap and
    // publication. Never recursively wait on our own file reservations.
    pub(in crate::execution) fn publish(
        self,
        cfg: &Config,
        req: &Value,
        work: &Path,
        stop: &AtomicBool,
        data: Vec<Vec<u8>>,
    ) -> io::Result<()> {
        let check = || {
            require(
                !stop.load(Ordering::Acquire)
                    && cfg.live(req)
                    && cfg.directory(&req["plan"]).as_deref() == Some(work)
                    && cfg.execution_runner(req).is_some(),
            )
        };
        check()?;
        require(
            data.len() == self.originals.len()
                && scan(&req["plan"], &req["inputs"], work, None, stop)? == self.baseline,
        )?;
        for original in &self.originals {
            match original {
                Ok(edit) => edit.verify_original()?,
                Err(path) => require(
                    path.symlink_metadata()
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
                )?,
            }
        }
        let explicit =
            self.originals
                .into_iter()
                .zip(data)
                .filter_map(|(edit, bytes)| match edit {
                    Ok(edit) => Some(tree::Change::Existing(edit, Some(bytes))),
                    Err(path) => (!bytes.is_empty()).then_some(tree::Change::Create(path, bytes)),
                });
        for (index, change) in explicit.chain(self.changes).enumerate() {
            if let Err(e) = change.apply(check) {
                // No automatic rollback or replay after a prefix might have landed.
                if index > 0 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                return Err(e);
            }
        }
        Ok(())
    }
}
