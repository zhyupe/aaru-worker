use super::*;
use rustix::fs::{self, AtFlags, Mode, OFlags, StatxFlags as Fields};
use std::os::unix::ffi::OsStrExt;

pub(super) fn stamp(pin: &Directory, _: &Path, name: Option<&OsStr>) -> io::Result<Stamp> {
    let fields = Fields::TYPE
        | Fields::MODE
        | Fields::INO
        | Fields::NLINK
        | Fields::MTIME
        | Fields::CTIME
        | Fields::SIZE
        | Fields::MNT_ID;
    let result = fs::statx(
        &pin.handle,
        name.unwrap_or(OsStr::new(".")),
        AtFlags::SYMLINK_NOFOLLOW,
        fields,
    )?;
    // st_dev alone cannot distinguish a bind mount on the same filesystem.
    require(
        result.stx_mask & fields.bits() == fields.bits()
            && result.stx_ino != 0
            && result.stx_nlink > 0,
    )?;
    let mode = u32::from(result.stx_mode);
    let kind = fs::FileType::from_raw_mode(mode);
    require(kind.is_dir() || kind.is_file())?;
    let nanos =
        |t: fs::StatxTimestamp| i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec);
    Ok(Stamp {
        id: (
            (u64::from(result.stx_dev_major) << 32) | u64::from(result.stx_dev_minor),
            result.stx_ino,
        ),
        mount: result.stx_mnt_id,
        mode,
        dir: kind.is_dir(),
        len: result.stx_size,
        links: result.stx_nlink,
        modified: nanos(result.stx_mtime),
        changed: nanos(result.stx_ctime),
    })
}
pub(super) fn each(
    pin: &Directory,
    _: &Path,
    mut visit: impl FnMut(&OsStr) -> io::Result<()>,
) -> io::Result<()> {
    let fd = fs::openat(
        &pin.handle,
        ".",
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
    )?;
    for entry in fs::Dir::new(fd)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if !matches!(name, b"." | b"..") {
            visit(OsStr::from_bytes(name))?;
        }
    }
    Ok(())
}
pub(super) fn remove(pin: &Directory, _: &Path, name: &OsStr, entry: Stamp) -> io::Result<()> {
    let flags = if entry.dir {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    };
    fs::unlinkat(&pin.handle, name, flags)?;
    Ok(())
}
