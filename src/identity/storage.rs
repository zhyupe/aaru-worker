//! Metadata-only, no-follow workspace traversal. The plan is an exact set of
//! names and identities. Removal never recurses into a freshly discovered tree.
use super::*;
use std::collections::{BTreeMap, HashMap};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as os;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub id: FileId,
    mount: u64,
    mode: u32,
    pub dir: bool,
    pub len: u64,
    pub links: u32,
    pub modified: i128,
    changed: i128,
}
impl Stamp {
    fn same_directory(&self, other: &Self) -> bool {
        self.dir
            && other.dir
            && self.id == other.id
            && self.mount == other.mount
            && self.mode == other.mode
    }
    fn hash(&self, hash: &mut Sha256) {
        hash.update(self.id.0.to_le_bytes());
        hash.update(self.id.1.to_le_bytes());
        hash.update(self.mount.to_le_bytes());
        hash.update(self.mode.to_le_bytes());
        hash.update(self.len.to_le_bytes());
        hash.update(self.links.to_le_bytes());
        hash.update(self.modified.to_le_bytes());
        hash.update(self.changed.to_le_bytes());
    }
}

type AncestorChain = Vec<(FileId, u64)>;

#[derive(PartialEq, Eq)]
pub(crate) struct Tree {
    // Ancestor identity, not ancestor mtime: sibling tasks are out of scope.
    anchors: AncestorChain,
    pub entries: BTreeMap<PathBuf, Stamp>,
    pub complete: bool,
    pub missing: bool,
}

pub(crate) fn directory_id(path: &Path) -> io::Result<FileId> {
    let guard = Directory::open(path.to_owned(), false)?;
    Ok(os::stamp(&guard, path, None)?.id)
}

fn boundary(root: &Path, work: &Path) -> io::Result<(AncestorChain, Option<Stamp>)> {
    let mut chain = vec![];
    let mut mount = None;
    let mut current = root.to_owned();
    let suffix = work.components().skip(root.components().count());
    for component in std::iter::once(None).chain(suffix.map(Some)) {
        if let Some(part) = component {
            current.push(part);
        }
        let handle = match Directory::open(current.clone(), false) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && !chain.is_empty() => {
                return Ok((chain, None));
            }
            other => other?,
        };
        let entry = os::stamp(&handle, &current, None)?;
        require(entry.dir && entry.mount == *mount.get_or_insert(entry.mount))?;
        if same(&current, work) {
            return Ok((chain, Some(entry)));
        }
        chain.push((entry.id, entry.mount));
    }
    Err(io::ErrorKind::InvalidInput.into())
}
fn same(left: &Path, right: &Path) -> bool {
    contains(left, right) && contains(right, left)
}
impl Tree {
    pub fn scan(root: &Path, work: &Path, check: &impl Fn() -> io::Result<()>) -> io::Result<Self> {
        require(root.is_absolute() && contains(root, work))?;
        check()?;
        let mut tree = Self {
            anchors: vec![],
            entries: BTreeMap::new(),
            complete: false,
            missing: false,
        };
        let Ok((anchors, entry)) = boundary(root, work) else {
            return Ok(tree);
        };
        tree.anchors = anchors;
        tree.complete = true;
        if let Some(entry) = entry {
            tree.entries.insert(PathBuf::new(), entry);
            let mut pending = vec![PathBuf::new()];
            while let Some(relative) = pending.pop() {
                check()?;
                let path = work.join(&relative);
                let mut directory = || -> io::Result<()> {
                    let pin = Directory::open(path.clone(), false)?;
                    let before = tree.entries[&relative];
                    require(os::stamp(&pin, &path, None)? == before)?;
                    os::each(&pin, &path, |name| {
                        if tree.entries.len().is_multiple_of(256) {
                            thread_yield(check)?;
                        }
                        let Ok(child) = os::stamp(&pin, &path, Some(name)) else {
                            tree.complete = false;
                            return Ok(());
                        };
                        if child.mount != entry.mount {
                            tree.complete = false;
                            return Ok(());
                        }
                        let file = relative.join(name);
                        if child.dir {
                            pending.push(file.clone());
                        }
                        require(tree.entries.insert(file, child).is_none())
                    })?;
                    require(os::stamp(&pin, &path, None)? == before)?;
                    pin.verify()
                };
                if directory().is_err() {
                    check()?;
                    tree.complete = false;
                }
            }
        }
        if !boundary(root, work).is_ok_and(|(chain, now)| chain == tree.anchors && now == entry) {
            tree.complete = false;
        }
        tree.missing = entry.is_none() && tree.complete;
        Ok(tree)
    }
    pub fn hash(&self, hash: &mut Sha256) {
        hash.update([u8::from(self.complete), u8::from(self.missing)]);
        hash.update((self.anchors.len() as u64).to_le_bytes());
        for &((dev, ino), mount) in &self.anchors {
            hash.update(dev.to_le_bytes());
            hash.update(ino.to_le_bytes());
            hash.update(mount.to_le_bytes());
        }
        for (name, metadata) in &self.entries {
            let bytes = name.as_os_str().as_encoded_bytes();
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
            metadata.hash(hash);
        }
    }
    pub fn latest(&self) -> Option<i128> {
        self.entries.values().map(|entry| entry.modified).max()
    }
    // Remove exactly the recorded descendant set, from the leaves upwards.
    // A new child makes rmdir fail. Windows uses delete-by-handle; Linux uses
    // a pinned parent and unlinkat, never following a substituted final link.
    pub fn remove(
        &mut self,
        work: &Path,
        subtree: &Path,
        check: &impl Fn() -> io::Result<()>,
        mutated: &mut bool,
    ) -> io::Result<()> {
        require(self.complete && !self.missing && self.entries.contains_key(subtree))?;
        let mut parent = None;
        let mut removed_links = HashMap::<FileId, u32>::new();
        // Only a successful removal may advance its direct parent's stamp.
        // In particular an empty directory must still match its sampled mtime.
        let mut changed = HashMap::<&Path, Stamp>::new();
        for (relative, original) in self
            .entries
            .iter()
            .rev()
            .filter(|(p, _)| p.starts_with(subtree))
        {
            let path = if relative.as_os_str().is_empty() {
                work.to_owned()
            } else {
                work.join(relative)
            };
            let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
            let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
            if parent
                .as_ref()
                .is_none_or(|(p, _): &(PathBuf, Directory)| p != dir)
            {
                check()?;
                let guard = Directory::open(dir.to_owned(), false)?;
                let stamp = os::stamp(&guard, dir, None)?;
                if let Some(p) = relative.parent() {
                    require(*changed.get(p).unwrap_or(&self.entries[p]) == stamp)?;
                } else {
                    require(self.anchors.last() == Some(&(stamp.id, stamp.mount)))?;
                }
                parent = Some((dir.to_owned(), guard));
            }
            let (_, guard) = parent.as_ref().unwrap();
            thread_yield(check)?;
            guard.verify()?;
            if let Some(p) = relative.parent() {
                require(
                    os::stamp(guard, dir, None)? == *changed.get(p).unwrap_or(&self.entries[p]),
                )?;
            }
            let current = os::stamp(guard, dir, Some(name))?;
            if original.dir {
                require(changed.remove(relative.as_path()).unwrap_or(*original) == current)?;
            } else if original.links > 1 {
                let removed = removed_links.entry(original.id).or_default();
                let mut expected = *original;
                if *removed > 0 {
                    expected.links = expected
                        .links
                        .checked_sub(*removed)
                        .ok_or(io::ErrorKind::InvalidData)?;
                    expected.changed = current.changed;
                }
                require(current == expected)?;
                *removed += 1;
            } else {
                require(current == *original)?;
            }
            os::remove(guard, dir, name, current)?;
            *mutated = true;
            if let Some(p) = relative.parent() {
                let after = os::stamp(guard, dir, None)?;
                require(self.entries[p].same_directory(&after))?;
                changed.insert(p, after);
            }
        }
        if let Some(p) = subtree.parent() {
            let after = changed.remove(p).ok_or(io::ErrorKind::InvalidData)?;
            drop(changed);
            *self.entries.get_mut(p).ok_or(io::ErrorKind::InvalidData)? = after;
        }
        self.entries.retain(|p, _| !p.starts_with(subtree));
        Ok(())
    }
}
fn thread_yield(check: &impl Fn() -> io::Result<()>) -> io::Result<()> {
    std::thread::yield_now();
    check()
}
