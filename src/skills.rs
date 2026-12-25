//! Per-binding, node-local skill allowlist. Only a supervisor supplies approved
//! handles; lookup never turns model input into a filesystem path.
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek},
};

pub const MAX_SKILL_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum SkillError {
    Unavailable,
    TooLarge,
    InvalidUtf8,
}

#[derive(Default)]
pub struct SkillReader {
    allowed: HashMap<String, Skill>,
}

struct Skill {
    root: File,
    leaf: String,
    file: File,
    digest: [u8; 32],
}

fn identifier(value: &str) -> bool {
    value.len() <= 128
        && value.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}

impl SkillReader {
    /// The trusted mapping pins an already-approved directory and its direct
    /// child. Nested installations supply the supervised parent of the file.
    /// Never resolve a caller-provided path or follow a link to populate it.
    pub fn authorize(
        &mut self,
        id: &str,
        root: File,
        leaf: &str,
        mut file: File,
    ) -> Result<(), SkillError> {
        if !identifier(id) || !identifier(leaf) || self.allowed.contains_key(id) {
            return Err(SkillError::Unavailable);
        }
        let content = read_checked(&root, leaf, &mut file)?;
        self.allowed.insert(
            id.into(),
            Skill {
                root,
                leaf: leaf.into(),
                file,
                digest: Sha256::digest(content.as_bytes()).into(),
            },
        );
        Ok(())
    }

    pub fn read(&mut self, id: &str) -> Result<String, SkillError> {
        let skill = self.allowed.get_mut(id).ok_or(SkillError::Unavailable)?;
        let content = read_checked(&skill.root, &skill.leaf, &mut skill.file)?;
        if Sha256::digest(content.as_bytes())[..] != skill.digest {
            return Err(SkillError::Unavailable);
        }
        Ok(content)
    }
}

fn read_checked(root: &File, leaf: &str, file: &mut File) -> Result<String, SkillError> {
    if !matches_entry(root, leaf, file) {
        return Err(SkillError::Unavailable);
    }
    let size = file.metadata().map_err(|_| SkillError::Unavailable)?.len();
    if size > MAX_SKILL_BYTES as u64 {
        return Err(SkillError::TooLarge);
    }
    file.rewind().map_err(|_| SkillError::Unavailable)?;
    let mut bytes = Vec::with_capacity(size as usize);
    (&mut *file)
        .take(MAX_SKILL_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SkillError::Unavailable)?;
    if bytes.len() > MAX_SKILL_BYTES {
        return Err(SkillError::TooLarge);
    }
    if bytes.len() != size as usize || !matches_entry(root, leaf, file) {
        return Err(SkillError::Unavailable);
    }
    String::from_utf8(bytes).map_err(|_| SkillError::InvalidUtf8)
}

#[cfg(unix)]
fn matches_entry(root: &File, leaf: &str, file: &File) -> bool {
    use rustix::fs::{AtFlags, FileType, fstat, statat};
    let (Ok(parent), Ok(entry), Ok(opened)) = (
        fstat(root),
        statat(root, leaf, AtFlags::SYMLINK_NOFOLLOW),
        fstat(file),
    ) else {
        return false;
    };
    FileType::from_raw_mode(parent.st_mode).is_dir()
        && FileType::from_raw_mode(entry.st_mode).is_file()
        && FileType::from_raw_mode(opened.st_mode).is_file()
        && opened.st_nlink == 1
        && parent.st_dev == opened.st_dev
        && entry.st_dev == opened.st_dev
        && entry.st_ino == opened.st_ino
}

#[cfg(windows)]
fn matches_entry(root: &File, leaf: &str, file: &File) -> bool {
    use std::{
        ffi::OsString,
        fs::OpenOptions,
        os::windows::{ffi::OsStringExt, fs::OpenOptionsExt, io::AsRawHandle},
        path::PathBuf,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW,
        VOLUME_NAME_GUID,
    };

    fn identity(file: &File, directory: bool) -> Option<(u32, u32, u32)> {
        let handle = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: File owns the handle and info is writable for the call.
        unsafe {
            if GetFileType(handle) != FILE_TYPE_DISK
                || GetFileInformationByHandle(handle, &mut info) == 0
            {
                return None;
            }
        }
        let attrs = info.dwFileAttributes;
        if attrs & (FILE_ATTRIBUTE_DEVICE | FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (attrs & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && info.nNumberOfLinks != 1)
        {
            return None;
        }
        Some((
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ))
    }

    fn final_path(file: &File) -> Option<PathBuf> {
        let handle = file.as_raw_handle();
        // SAFETY: the first call queries capacity, the second receives a live
        // buffer of that size. Reject renames that increase the required size.
        let size =
            unsafe { GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, VOLUME_NAME_GUID) };
        if size == 0 || size > 32768 {
            return None;
        }
        let mut path = vec![0u16; size as usize];
        let n =
            unsafe { GetFinalPathNameByHandleW(handle, path.as_mut_ptr(), size, VOLUME_NAME_GUID) };
        (n > 0 && n < size).then(|| OsString::from_wide(&path[..n as usize]).into())
    }

    let (Some(_), Some(id)) = (identity(root, true), identity(file, false)) else {
        return false;
    };
    let (Some(directory), Some(path)) = (final_path(root), final_path(file)) else {
        return false;
    };
    // Check the current entry without following a replacement reparse point.
    // No content is ever read through this name, only through the pinned file.
    path == directory.join(leaf)
        && OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .is_ok_and(|entry| identity(&entry, false) == Some(id))
}

#[cfg(not(any(unix, windows)))]
fn matches_entry(_: &File, _: &str, _: &File) -> bool {
    false
}
