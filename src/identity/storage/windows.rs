use super::*;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use windows_sys::Win32::Storage::FileSystem::*;

fn metadata(file: &File) -> io::Result<Stamp> {
    let entry = Entry::opened(file)?; // refuses all reparse points and devices
    let mut data = BY_HANDLE_FILE_INFORMATION::default();
    let mut times = FILE_BASIC_INFO::default();
    // SAFETY: file owns the live handle and each output is writable for its size.
    unsafe {
        if GetFileInformationByHandle(file.as_raw_handle(), &mut data) == 0
            || GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileBasicInfo,
                std::ptr::from_mut(&mut times).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    require(entry.id.1 != 0 && data.nNumberOfLinks > 0)?;
    let nanos = |time: i64| (i128::from(time) - 116_444_736_000_000_000) * 100;
    Ok(Stamp {
        id: entry.id,
        mount: entry.id.0,
        mode: data.dwFileAttributes,
        dir: entry.directory,
        len: (u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow),
        links: data.nNumberOfLinks,
        modified: nanos(times.LastWriteTime),
        changed: nanos(times.ChangeTime),
    })
}
pub(super) fn stamp(_: &Directory, dir: &Path, name: Option<&OsStr>) -> io::Result<Stamp> {
    let target = name.map(|n| dir.join(n));
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(target.as_deref().unwrap_or(dir))?;
    metadata(&file)
}
pub(super) fn each(
    _: &Directory,
    dir: &Path,
    mut visit: impl FnMut(&OsStr) -> io::Result<()>,
) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        visit(&entry?.file_name())?;
    }
    Ok(())
}
pub(super) fn remove(_: &Directory, dir: &Path, name: &OsStr, entry: Stamp) -> io::Result<()> {
    let file = std::fs::OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir.join(name))?;
    require(metadata(&file)? == entry)?;
    // Ignore the read-only bit on this handle only. Never chmod a path (or
    // another hard link), and keep the normal sharing and delete checks.
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: delete only the verified object; conflicting Windows opens fail closed.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            std::ptr::from_ref(&info).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
