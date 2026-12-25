use super::*;
use std::collections::BTreeMap;
type Manifest = BTreeMap<PathBuf, [u8; 32]>;

pub(super) struct Tree {
    host: PathBuf,
    staged: PathBuf,
    before: Manifest,
}

pub(super) enum Change {
    Existing(identity::Edit, Option<Vec<u8>>),
    Create(PathBuf, Vec<u8>),
}

impl Change {
    pub(super) fn apply(self, check: impl Fn() -> io::Result<()>) -> io::Result<()> {
        check()?;
        match self {
            Self::Existing(edit, Some(bytes)) => edit.publish(&bytes, check),
            Self::Existing(edit, None) => edit.remove(),
            Self::Create(path, bytes) => identity::Edit::create(&path, &bytes, check),
        }
    }
}

// Walk the private copy only. Never infer deletes from a missing mount, or
// enumerate the host for publication (it also contains ignored files).
fn manifest(root: &Path) -> io::Result<Manifest> {
    let mut dirs = vec![PathBuf::new()];
    let mut files = Manifest::new();
    let mut count = 0;
    let mut total = 0;
    while let Some(relative) = dirs.pop() {
        let dir = root.join(&relative);
        require(
            relative.components().count() <= 128
                && dir.symlink_metadata()?.is_dir()
                && same(&canonical(&dir)?, &dir),
        )?;
        for entry in fs::read_dir(&dir)? {
            count += 1;
            let entry = entry?;
            let name = entry.file_name();
            let text = name.to_str().ok_or(io::ErrorKind::InvalidData)?;
            require(
                count <= 100000
                    && !text.contains(['\\', ':', '/'])
                    && !text.chars().any(char::is_control)
                    && !text.ends_with([' ', '.'])
                    && !text.eq_ignore_ascii_case(".git")
                    && !text.eq_ignore_ascii_case("git~1"),
            )?;
            let path = relative.join(name);
            let ty = entry.file_type()?;
            if ty.is_dir() {
                dirs.push(path);
                continue;
            }
            require(ty.is_file() && files.len() < 50000)?;
            let bytes = identity::attachment(&entry.path(), None)?;
            total += bytes.len();
            require(total <= 256 * 1024 * 1024)?;
            files.insert(path, Sha256::digest(bytes).into());
        }
    }
    Ok(files)
}
impl Tree {
    pub(super) fn capture(
        host: PathBuf,
        stage: &mut crate::isolation::Stage,
        relative: &Path,
    ) -> io::Result<Self> {
        let staged = stage.input().join(relative);
        fs::create_dir_all(&staged)?;
        let staged = canonical(&staged)?;
        let before = manifest(&staged)?;
        stage.grant_tree(relative)?;
        Ok(Self {
            host,
            staged,
            before,
        })
    }
    pub(super) fn collect(self, changes: &mut Vec<Change>, total: &mut usize) -> io::Result<()> {
        let mut after = manifest(&self.staged)?;
        for (path, expected) in self.before {
            let next = after.remove(&path);
            if next == Some(expected) {
                continue;
            }
            require(changes.len() < 512)?;
            let host = self.host.join(&path);
            let old = identity::attachment(&host, None)?;
            require(<[u8; 32]>::from(Sha256::digest(&old)) == expected)?;
            let edit = identity::Edit::capture(&host, &old)?;
            let data = next
                .map(|hash| changed(&self.staged.join(path), hash, total))
                .transpose()?;
            changes.push(Change::Existing(edit, data));
        }
        for (path, hash) in after {
            let host = self.host.join(&path);
            require(
                changes.len() < 512
                    && host
                        .symlink_metadata()
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
            )?;
            changes.push(Change::Create(
                host,
                changed(&self.staged.join(path), hash, total)?,
            ));
        }
        Ok(())
    }
}
fn changed(path: &Path, hash: [u8; 32], total: &mut usize) -> io::Result<Vec<u8>> {
    let bytes = identity::attachment(path, None)?;
    *total += bytes.len();
    require(*total <= 64 * 1024 * 1024 && <[u8; 32]>::from(Sha256::digest(&bytes)) == hash)?;
    Ok(bytes)
}
