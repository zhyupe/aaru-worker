//! A PID is never authority to signal a process. Serialize access to each
//! record with a stable, non-inherited lock inode, even across reconnects.
use super::*;
use crate::execution::Record;

pub(crate) struct Lease {
    _lock: File,
    target: CheckedPath,
}

fn lock(root: &Path, key: &str) -> io::Result<Lease> {
    let directory = Directory::open(root.to_owned(), false)?;
    let name = OsString::from(format!("{key}.lock"));
    match directory.create(&name) {
        Ok(_) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    let path = CheckedPath::inspect(directory, name, true)?;
    let file = path.open()?;
    file.try_lock()?;
    path.verify()?;
    let target = CheckedPath::inspect(path.directory, format!("{key}.pid").into(), true)?;
    Ok(Lease {
        _lock: file,
        target,
    })
}

impl Lease {
    pub(crate) fn acquire(root: &Path, task: &str, session: &str) -> io::Result<Self> {
        let prefix = format!("{:x}-", Sha256::digest(task.as_bytes()));
        let key = format!("{prefix}{}", session.to_ascii_lowercase());
        let mut current = lock(root, &key)?;
        current.clean(&key)?;
        // A new session may replace a crashed one under another UUID. Skip
        // busy siblings without touching their records or waiting for them.
        for entry in std::fs::read_dir(root)?.flatten() {
            let name = entry.file_name();
            if let Some(other) = name.to_str().and_then(|n| n.strip_suffix(".pid"))
                && other != key
                && let Some(id) = other.strip_prefix(&prefix)
                && Uuid::try_parse(id).is_ok_and(|u| u.to_string() == id)
                && let Ok(mut sibling) = lock(root, other)
            {
                let _ = sibling.clean(other);
            }
        }
        Ok(current)
    }

    fn clean(&mut self, key: &str) -> io::Result<()> {
        if self.target.id.is_some() {
            let data = self.target.read(4096)?;
            if let Ok(record) = serde_json::from_str::<Record>(&data)
                && record.key == key
            {
                record.reap()?;
            }
            self.clear()?;
        }
        Ok(())
    }

    pub(crate) fn record(&self) -> Record {
        Record {
            key: self
                .target
                .name
                .to_string_lossy()
                .trim_end_matches(".pid")
                .into(),
            nonce: Uuid::new_v4().to_string(),
            pid: 0,
        }
    }

    pub(crate) fn publish(&mut self, record: &Record) -> io::Result<()> {
        let path = &mut self.target;

        path.verify()?;
        let mut file = path.directory.create(&path.name)?;
        path.id = Some(Entry::opened(&file)?.checked(true)?);
        serde_json::to_writer(&mut file, record)?;
        file.sync_all()?;
        drop(file);
        path.verify()
    }

    pub(crate) fn clear(&mut self) -> io::Result<()> {
        if let Some(id) = self.target.id {
            self.target.directory.discard(&self.target.name, id)?;
            self.target.id = None;
        }
        Ok(())
    }
}
