use super::*;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fs, io::Write};

// Capture only registered worktrees. A read resource is a separate, pinned
// snapshot; never substitute a live source repository for it.
pub(in crate::execution) fn copy_inputs(
    plan: &Value,
    work: &Path,
    input: &Path,
    stop: &AtomicBool,
) -> io::Result<()> {
    let captured = scan(plan, work, Some(input), stop)?;
    require(captured == scan(plan, work, None, stop)?)
}

fn scan(plan: &Value, work: &Path, dest: Option<&Path>, stop: &AtomicBool) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut bytes = 0usize;
    let mut count = 0usize;
    let mut seen = HashSet::new();
    for repo in plan["repos"]
        .as_array()
        .ok_or(io::ErrorKind::InvalidInput)?
    {
        require(plan["kind"] != "triage" && repo["read"] != true)?;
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
        let relative = Path::new("repos").join(slug);
        let root = work.join(&relative);
        let _pin = identity::workspace(&root, &mut Command::new(""))?;
        let store = common(source)?;
        verify_checkout(source, &store, &root, &reference)?;
        hash.update(Sha256::digest(slug.as_bytes()));
        hash.update(Sha256::digest(git(&root, &["rev-parse", "HEAD"])?));
        let files = git(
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
        )?;
        if let Some(dir) = dest {
            fs::create_dir_all(dir.join(&relative))?;
        }
        for file in files.split_terminator('\0') {
            count += 1;
            require(count <= 50000 && !stop.load(Ordering::Acquire))?;
            require(
                !file.contains(['\\', ':'])
                    && file.split('/').all(|p| {
                        !matches!(p, "" | "." | "..")
                            && !p.eq_ignore_ascii_case(".git")
                            && !p.ends_with([' ', '.'])
                    }),
            )?;
            let from = root.join(file);
            if !from.try_exists()? {
                continue;
            }
            let data = identity::attachment(&from, None)?;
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
        verify_checkout(source, &store, &root, &reference)?;
    }
    Ok(hash.finalize().into())
}
