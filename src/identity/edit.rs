use super::*;
use std::fs::Permissions;
use std::time::SystemTime;

const LIMIT: u64 = 10 * 1024 * 1024;

pub(crate) struct Edit {
    target: CheckedPath,
    pin: File,
    version: (SystemTime, Permissions),
    digest: [u8; 32],
}

fn read(target: &CheckedPath) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    target.open()?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    require(bytes.len() as u64 <= LIMIT)?;
    target.verify()?;
    Ok(bytes)
}

fn version(file: &File) -> io::Result<(SystemTime, Permissions)> {
    let info = file.metadata()?;
    let mode = info.permissions();
    require(!mode.readonly())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        require(
            info.uid() == rustix::process::geteuid().as_raw() && info.mode() & 0o7200 == 0o200,
        )?;
    }
    Ok((info.modified()?, mode))
}

impl Edit {
    pub(crate) fn capture(path: &Path, expected: &[u8]) -> io::Result<Self> {
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let target = CheckedPath::inspect(
            Directory::open(absolute(parent)?, false)?,
            name.into(),
            false,
        )?;
        let pin = target.open()?;
        let before = version(&pin)?;
        require(read(&target)? == expected && version(&pin)? == before)?;
        Ok(Self {
            target,
            pin,
            version: before,
            digest: Sha256::digest(expected).into(),
        })
    }

    pub(crate) fn verify_original(&self) -> io::Result<()> {
        require(
            self.version == version(&self.pin)?
                && self.version == version(&self.target.open()?)?
                && self.digest == <[u8; 32]>::from(Sha256::digest(read(&self.target)?)),
        )
    }

    pub(crate) fn create(
        path: &Path,
        bytes: &[u8],
        check: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        require(bytes.len() as u64 <= LIMIT)?;
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let dir = Directory::open(absolute(parent)?, true)?;
        let target = CheckedPath::inspect(
            dir,
            path.file_name().ok_or(io::ErrorKind::InvalidInput)?.into(),
            false,
        )?;
        require(target.id.is_none())?;
        Transaction::begin(target, None)?.publish_checked(|w| w.write_all(bytes), |_| check(), None)
    }

    pub(crate) fn remove(self) -> io::Result<()> {
        self.verify_original()?;
        self.target.directory.discard(
            &self.target.name,
            self.target.id.ok_or(io::ErrorKind::NotFound)?,
        )
    }

    pub(crate) fn contents(self) -> io::Result<Vec<u8>> {
        read(&self.target)
    }

    pub(crate) fn publish(
        self,
        bytes: &[u8],
        authorize: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        require(bytes.len() as u64 <= LIMIT)?;
        let Self {
            target,
            pin,
            version: baseline,
            digest,
        } = self;
        let check = |target: &CheckedPath| {
            require(<[u8; 32]>::from(Sha256::digest(read(target)?)) == digest)?;
            require(version(&target.open()?)? == baseline)?;
            authorize()
        };
        if digest == <[u8; 32]>::from(Sha256::digest(bytes)) {
            return check(&target);
        }
        let mode = if cfg!(unix) {
            Some(baseline.1.clone())
        } else {
            None
        };
        Transaction::begin(target, Some(pin))?.publish_checked(|w| w.write_all(bytes), check, mode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn reject_concurrent_edits_links_and_revocation() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("target");
        let other = dir.path().join("other");
        for case in 0..4 {
            fs::write(&path, b"old")?;
            let edit = Edit::capture(&path, b"old")?;
            match case {
                0 => fs::write(&path, b"user")?,
                1 => {
                    fs::rename(&path, &other)?;
                    fs::write(&path, b"old")?;
                }
                2 => fs::hard_link(&path, &other)?,
                _ => (),
            }
            assert!(edit.publish(b"worker", || require(case != 3)).is_err());
            assert_eq!(
                fs::read(&path)?,
                if case == 0 { &b"user"[..] } else { b"old" }
            );
            if other.exists() {
                fs::remove_file(&other)?;
            }
            assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        }
        Ok(())
    }
}
