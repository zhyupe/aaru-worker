use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};

use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FileDispositionInfo,
    GetFileInformationByHandle, GetFileType, MOVEFILE_REPLACE_EXISTING, MoveFileExW,
    SetFileInformationByHandle,
};

use super::{Entry, FileId, absolute, contains, require};

// std::fs::canonicalize uses extended-length paths; the TS policy and state
// directory comparisons use DOS paths. Never accept device namespaces.
pub(super) fn prefix(prefix: Prefix<'_>) -> io::Result<PathBuf> {
    match prefix {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
            Ok(PathBuf::from(format!("{}:", char::from(drive))))
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
            let mut path = OsString::from(r"\\");
            path.push(server);
            path.push(r"\");
            path.push(share);
            Ok(path.into())
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

impl Entry {
    pub(super) fn opened(file: &File) -> io::Result<Self> {
        let handle = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the File owns this live handle and info is writable for the call.
        unsafe {
            require(GetFileType(handle) == FILE_TYPE_DISK)?;
            if GetFileInformationByHandle(handle, &mut info) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let attrs = info.dwFileAttributes;
        require(attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE) == 0)?;
        let directory = attrs & FILE_ATTRIBUTE_DIRECTORY != 0;
        let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Ok(Self {
            id: (info.dwVolumeSerialNumber.into(), index),
            directory,
            single_file: !directory && info.nNumberOfLinks == 1,
            // Access is controlled by the user's Windows ACLs, not Unix mode bits.
            private: true,
        })
    }
}

fn attributes(path: &Path) -> io::Result<Entry> {
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    Entry::opened(&file)
}

pub(super) struct Directory {
    path: PathBuf,
    chain: Vec<File>,
}

impl Directory {
    pub(super) fn open(path: PathBuf, create: bool) -> io::Result<Self> {
        let mut current = PathBuf::new();
        let mut extended = PathBuf::new();
        let mut chain = Vec::new();
        // Hold each ancestor without FILE_SHARE_DELETE until the entire read or
        // pairing transaction is complete. Never traverse a junction or symlink.
        let mut options = OpenOptions::new();
        options
            .access_mode(FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
        for component in path.components() {
            current.push(component);
            if matches!(component, Component::Prefix(_)) {
                continue;
            }
            let file = match options.open(&current) {
                Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                    match fs::create_dir(&current) {
                        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                        _ => (),
                    }
                    options.open(&current)?
                }
                result => result?,
            };
            require(Entry::opened(&file)?.directory)?;
            extended = current.canonicalize()?;
            let real = absolute(&extended)?;
            require(contains(&current, &real) && contains(&real, &current))?;
            chain.push(file);
        }
        // MoveFileExW needs the verbatim form to support paths longer than MAX_PATH.
        Ok(Self {
            path: extended,
            chain,
        })
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        for (path, file) in self.path.ancestors().zip(self.chain.iter().rev()) {
            let entry = attributes(path)?;
            require(entry.directory && entry.id == Entry::opened(file)?.id)?;
        }
        Ok(())
    }

    pub(super) fn entry(&self, name: &OsStr) -> io::Result<Entry> {
        attributes(&self.path.join(name))
    }

    pub(super) fn read(&self, name: &OsStr) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path.join(name))
    }

    pub(super) fn create_journal(&self, name: &OsStr) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(
                windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            )
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path.join(name))
    }

    pub(super) fn create(&self, name: &OsStr) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path.join(name))
    }

    pub(super) fn publish(&self, source: &OsStr, target: &OsStr, replace: bool) -> io::Result<()> {
        let wide = |name: &OsStr| -> Vec<u16> {
            self.path
                .join(name)
                .as_os_str()
                .encode_wide()
                .chain([0])
                .collect()
        };
        let from = wide(source);
        let to = wide(target);
        let flags = if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
        // SAFETY: both paths are NUL-terminated, live for the call and use the same directory.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn discard(&self, name: &OsStr, id: FileId) -> io::Result<()> {
        let file = OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path.join(name))?;
        require(Entry::opened(&file)?.id == id)?;
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: mark only the verified handle for deletion, never a fresh lookup by name.
        let deleted = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::from_ref(&info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if deleted == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
