use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use rustix::process::geteuid;

use super::{Entry, FileId, require};

impl Entry {
    fn from_stat(stat: Stat) -> Self {
        let kind = FileType::from_raw_mode(stat.st_mode);
        Self {
            id: (stat.st_dev as u64, stat.st_ino as u64),
            directory: kind.is_dir(),
            single_file: kind.is_file() && stat.st_nlink == 1,
            private: stat.st_uid == geteuid().as_raw()
                && stat.st_mode & 0o077 == 0
                && stat.st_mode & 0o400 != 0,
        }
    }

    pub(super) fn opened(file: &File) -> io::Result<Self> {
        Ok(Self::from_stat(fs::fstat(file)?))
    }
}

// Resolve one component at a time. All later file operations, including cleanup
// after an ancestor was moved, are relative to the pinned directory descriptor.
pub(super) struct Directory {
    path: PathBuf,
    pub(super) handle: File,
    chain: Vec<FileId>,
}

fn walk(
    path: &Path,
    create: bool,
    mut record: impl FnMut(FileId) -> io::Result<()>,
) -> io::Result<File> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let access = OFlags::PATH;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let access = OFlags::RDONLY;
    let flags = access | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY;
    let mut parent = fs::open("/", flags, Mode::empty())?;
    for part in path.components().skip(1) {
        let name = part.as_os_str();
        let lookup = || fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW);
        let before = match lookup() {
            Err(Errno::NOENT) if create => {
                match fs::mkdirat(&parent, name, Mode::RWXU) {
                    Ok(()) | Err(Errno::EXIST) => (),
                    Err(e) => return Err(e.into()),
                }
                lookup()?
            }
            result => result?,
        };
        let entry = Entry::from_stat(before);
        require(entry.directory)?;
        record(entry.id)?;
        parent = fs::openat(&parent, name, flags, Mode::empty())?;
        require(Entry::from_stat(fs::fstat(&parent)?).id == entry.id)?;
    }
    Ok(parent.into())
}

impl Directory {
    pub(super) fn open(path: PathBuf, create: bool) -> io::Result<Self> {
        let mut chain = Vec::new();
        let handle = walk(&path, create, |id| {
            chain.push(id);
            Ok(())
        })?;
        Ok(Self {
            path,
            handle,
            chain,
        })
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        let mut ids = self.chain.iter();
        walk(&self.path, false, |id| require(ids.next() == Some(&id)))?;
        Ok(())
    }

    pub(super) fn entry(&self, name: &OsStr) -> io::Result<Entry> {
        Ok(Entry::from_stat(fs::statat(
            &self.handle,
            name,
            AtFlags::SYMLINK_NOFOLLOW,
        )?))
    }

    pub(super) fn read(&self, name: &OsStr) -> io::Result<File> {
        // A swapped FIFO must not block opening; a terminal must not become our controlling tty.
        let flags =
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
        Ok(fs::openat(&self.handle, name, flags, Mode::empty())?.into())
    }

    pub(super) fn create_journal(&self, name: &OsStr) -> io::Result<File> {
        let flags =
            OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::CREATE | OFlags::EXCL;
        Ok(fs::openat(&self.handle, name, flags, Mode::RUSR | Mode::WUSR)?.into())
    }

    pub(super) fn create(&self, name: &OsStr) -> io::Result<File> {
        let flags =
            OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::CREATE | OFlags::EXCL;
        Ok(fs::openat(&self.handle, name, flags, Mode::RUSR | Mode::WUSR)?.into())
    }

    pub(super) fn publish(&self, source: &OsStr, target: &OsStr, replace: bool) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        if !replace {
            return Ok(fs::renameat_with(
                &self.handle,
                source,
                &self.handle,
                target,
                fs::RenameFlags::NOREPLACE,
            )?);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        if !replace {
            fs::linkat(&self.handle, source, &self.handle, target, AtFlags::empty())?;
            return Ok(fs::unlinkat(&self.handle, source, AtFlags::empty())?);
        }
        Ok(fs::renameat(&self.handle, source, &self.handle, target)?)
    }

    pub(super) fn discard(&self, name: &OsStr, id: FileId) -> io::Result<()> {
        require(self.entry(name)?.id == id)?;
        Ok(fs::unlinkat(&self.handle, name, AtFlags::empty())?)
    }
}
