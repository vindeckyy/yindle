//! Hardened filesystem helpers: symlink-safe `O_NOFOLLOW | O_CLOEXEC` opens,
//! directory-anchored `openat` and `openat2(RESOLVE_NO_SYMLINKS)` traversal,
//! atomic secure file writes (`0600`/`0640`), non-replacing renames
//! (`RENAME_NOREPLACE`), advisory file locking (`flock`), OS CSPRNG
//! (`getrandom`), and character-device opens (`O_NOCTTY`).

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))
}

fn fstat_fd(fd: &OwnedFd) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is a plain POD struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open descriptor and `st` is writable.
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

/// Open a regular file with `O_NOFOLLOW | O_CLOEXEC`.
///
/// Rejects symlinks (`ELOOP`) and non-regular files (e.g. FIFOs, devices,
/// directories). When `create` is `true`, passes `mode` to `open(2)` (subject
/// to process umask); use [`atomic_write_secure`] when exact umask-independent
/// permissions are required.
pub fn open_nofollow(path: &Path, write: bool, create: bool, mode: u32) -> io::Result<File> {
    let c_path = path_to_cstring(path)?;
    let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
    flags |= if write { libc::O_RDWR } else { libc::O_RDONLY };
    if create {
        flags |= libc::O_CREAT;
    }

    // SAFETY: `c_path` is a valid NUL-terminated C string.
    let raw = unsafe { libc::open(c_path.as_ptr(), flags, mode as libc::c_uint) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };

    let st = fstat_fd(&owned)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target is not a regular file",
        ));
    }
    Ok(File::from(owned))
}

/// Open an existing regular file read-only with `O_NOFOLLOW | O_CLOEXEC`.
pub fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    open_nofollow(path, false, false, 0)
}

/// Open a regular file for append with `O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC`
/// and explicit permissions `mode` (e.g. `0o640` or `0o600`).
pub fn open_append_nofollow(path: &Path, mode: u32) -> io::Result<File> {
    let c_path = path_to_cstring(path)?;
    let flags =
        libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    // SAFETY: `c_path` is a valid NUL-terminated C string.
    let raw = unsafe { libc::open(c_path.as_ptr(), flags, mode as libc::c_uint) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };

    let st = fstat_fd(&owned)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "append target is not a regular file",
        ));
    }
    Ok(File::from(owned))
}

/// RAII cleanup guard removing a temporary file unless disarmed after rename.
struct TempCleanup(Option<PathBuf>);

impl Drop for TempCleanup {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Atomically write `data` to `path` with explicit permission `mode` (e.g.
/// `0o600` or `0o640`), impervious to symlink races and umask loosening.
///
/// Creates an unpredictable temporary file in `path`'s parent directory using
/// `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, sets exact `mode`
/// via `fchmod`, writes all bytes, optionally `fsync`s the file and parent
/// directory, and atomically renames into place. Cleans up the temporary file
/// on any error.
pub fn atomic_write_secure(path: &Path, data: &[u8], mode: u32, sync: bool) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no filename"))?;

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());

    let mut tmp_path = PathBuf::new();
    let mut created_fd: Option<OwnedFd> = None;

    for _ in 0..32 {
        let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}.{seq}"));
        let c_tmp = path_to_cstring(&tmp_path)?;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `c_tmp` is a valid NUL-terminated C string.
        let raw = unsafe { libc::open(c_tmp.as_ptr(), flags, mode as libc::c_uint) };
        if raw >= 0 {
            // SAFETY: `raw` is a newly created valid file descriptor.
            created_fd = Some(unsafe { OwnedFd::from_raw_fd(raw) });
            break;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
    }

    let owned = created_fd.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to create unique temporary file",
        )
    })?;
    let mut cleanup = TempCleanup(Some(tmp_path.clone()));

    // Enforce exact permissions independent of process umask.
    // SAFETY: `owned` is a valid open file descriptor.
    if unsafe { libc::fchmod(owned.as_raw_fd(), mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut file = File::from(owned);
    file.write_all(data)?;
    if sync {
        file.sync_all()?;
    }
    drop(file);

    std::fs::rename(&tmp_path, path)?;
    cleanup.0 = None;

    if sync {
        // Best-effort directory fsync for rename durability.
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Open a character device with `O_NOCTTY | O_NOFOLLOW | O_CLOEXEC`,
/// verifying via `fstat` that it is indeed a character special device
/// (`S_ISCHR`). Intended for `serial`, `parallel`, and `usb` device backends.
pub fn open_char_device_noctty(path: &Path, write: bool) -> io::Result<File> {
    let c_path = path_to_cstring(path)?;
    let mut flags = libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    flags |= if write { libc::O_RDWR } else { libc::O_RDONLY };

    // SAFETY: `c_path` is a valid NUL-terminated C string.
    let raw = unsafe { libc::open(c_path.as_ptr(), flags) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };

    let st = fstat_fd(&owned)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFCHR {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target is not a character device",
        ));
    }
    Ok(File::from(owned))
}

/// Acquire a non-blocking exclusive advisory lock (`flock(LOCK_EX | LOCK_NB)`)
/// on `file`, retrying on `EINTR`.
///
/// Returns:
/// - `Ok(true)` if the exclusive lock was acquired.
/// - `Ok(false)` if another open file description already holds the lock (`EWOULDBLOCK`).
/// - `Err(err)` on any other OS error (e.g. `EBADF`).
pub fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    try_lock_exclusive_fd(file.as_raw_fd())
}

pub(crate) fn try_lock_exclusive_fd(fd: libc::c_int) -> io::Result<bool> {
    loop {
        // SAFETY: `flock(2)` operates on the descriptor `fd` with plain integer flags.
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => {}
            Some(libc::EWOULDBLOCK) => return Ok(false),
            _ => return Err(err),
        }
    }
}

/// Open an existing directory without following a trailing symlink
/// (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
///
/// Fails with `ELOOP` if `path` is a symlink and `ENOTDIR` if it is not a directory.
pub fn open_dir_nofollow(path: impl AsRef<Path>) -> io::Result<OwnedFd> {
    let c_path = path_to_cstring(path.as_ref())?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_path` is a valid NUL-terminated path string.
    let raw = unsafe { libc::open(c_path.as_ptr(), flags) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid directory file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Open a single direct child entry `name` relative to directory descriptor `dir`
/// with `O_NOFOLLOW | O_CLOEXEC` always enforced alongside `flags`.
///
/// Rejects absolute paths, path separators (`/`), `.`, `..`, empty names, and
/// interior NULs so no intermediate symlink or directory escape is possible.
pub fn openat_nofollow(
    dir: impl AsFd,
    name: impl AsRef<Path>,
    flags: i32,
    mode: u32,
) -> io::Result<File> {
    let name_path = name.as_ref();
    let bytes = name_path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "openat_nofollow requires a single filename component",
        ));
    }
    let c_name = path_to_cstring(name_path)?;
    let effective_flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dir` is a live open descriptor, `c_name` is a valid NUL-terminated C string.
    let raw = unsafe {
        libc::openat(
            dir.as_fd().as_raw_fd(),
            c_name.as_ptr(),
            effective_flags,
            mode as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(target_os = "linux")]
    reject_opath_symlink(&owned, flags)?;
    Ok(File::from(owned))
}

#[cfg(target_os = "linux")]
fn reject_opath_symlink(fd: &OwnedFd, flags: i32) -> io::Result<()> {
    if (flags & libc::O_PATH) == 0 {
        return Ok(());
    }
    // SAFETY: `libc::stat` is plain old data and initialized by `fstat` on success.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a live open descriptor and `st` is valid writable memory.
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        return Err(io::Error::from_raw_os_error(libc::ELOOP));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Open `path` with `flags | O_CLOEXEC`, refusing to traverse symlinks anywhere
/// along the path (every intermediate directory AND the final component).
///
/// Uses Linux `openat2(2)` with `RESOLVE_NO_SYMLINKS`, falling back to
/// component-wise `openat(..., O_NOFOLLOW | O_CLOEXEC)` traversal if `openat2`
/// is unavailable (`ENOSYS`) or blocked by a seccomp filter (`EPERM`).
///
/// Does not support `O_CREAT` / `O_TMPFILE` (no mode argument); returns
/// `InvalidInput` if either flag is passed.
pub fn open_no_symlinks(path: impl AsRef<Path>, flags: i32) -> io::Result<File> {
    let path = path.as_ref();
    let disallow_create = {
        #[cfg(target_os = "linux")]
        {
            // On Linux, `O_TMPFILE` includes `O_DIRECTORY` (`__O_TMPFILE | O_DIRECTORY`),
            // so test exact mask equality to avoid falsely rejecting `O_DIRECTORY`.
            (flags & libc::O_CREAT) != 0 || (flags & libc::O_TMPFILE) == libc::O_TMPFILE
        }
        #[cfg(not(target_os = "linux"))]
        {
            (flags & libc::O_CREAT) != 0
        }
    };
    if disallow_create {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "open_no_symlinks does not accept O_CREAT or O_TMPFILE",
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let c_path = path_to_cstring(path)?;
        let eff_flags = flags | libc::O_CLOEXEC;
        let how = OpenHow {
            flags: u64::from(eff_flags.cast_unsigned()),
            mode: 0,
            resolve: RESOLVE_NO_SYMLINKS,
        };
        // SAFETY: `AT_FDCWD`, `c_path`, and `how` match the Linux `openat2(2)` ABI.
        let raw = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                libc::AT_FDCWD,
                c_path.as_ptr(),
                &raw const how,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if raw >= 0 {
            let fd_num =
                i32::try_from(raw).map_err(|_| io::Error::other("invalid fd from openat2"))?;
            // SAFETY: `fd_num` is a newly opened valid file descriptor.
            return Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd_num) }));
        }
        let err = io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) {
            return Err(err);
        }
    }

    open_no_symlinks_fallback(path, flags)
}

/// Component-wise `openat(..., O_NOFOLLOW | O_CLOEXEC)` traversal ensuring no
/// intermediate directory or final component is a symlink.
pub(crate) fn open_no_symlinks_fallback(path: &Path, flags: i32) -> io::Result<File> {
    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.is_empty() || raw_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty or NUL path",
        ));
    }

    let mut is_abs = false;
    let mut segments: Vec<CString> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => is_abs = true,
            Component::CurDir => {}
            Component::Normal(seg) => {
                segments.push(CString::new(seg.as_bytes()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL")
                })?);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "path traversal ('..') is not allowed in open_no_symlinks",
                ));
            }
        }
    }

    let anchor = if is_abs { c"/" } else { c"." };
    // SAFETY: `anchor` is a static NUL-terminated string.
    let root_raw = unsafe {
        libc::open(
            anchor.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `root_raw` is a newly opened directory descriptor.
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    let Some((last, parents)) = segments.split_last() else {
        // Path was `/` or `.` — return directory fd only for read-only opens.
        if (flags & libc::O_ACCMODE) != libc::O_RDONLY {
            return Err(io::Error::from_raw_os_error(libc::EISDIR));
        }
        return Ok(File::from(dir_fd));
    };

    for seg in parents {
        let dir_flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `dir_fd` is a valid directory fd and `seg` is a NUL-terminated component.
        let next_raw = unsafe { libc::openat(dir_fd.as_raw_fd(), seg.as_ptr(), dir_flags, 0) };
        if next_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `next_raw` is a newly opened valid descriptor.
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }

    let leaf_flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dir_fd` is a valid directory fd and `last` is a NUL-terminated component.
    let leaf_raw = unsafe { libc::openat(dir_fd.as_raw_fd(), last.as_ptr(), leaf_flags, 0) };
    if leaf_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `leaf_raw` is a newly opened valid descriptor.
    let leaf_fd = unsafe { OwnedFd::from_raw_fd(leaf_raw) };
    #[cfg(target_os = "linux")]
    reject_opath_symlink(&leaf_fd, flags)?;
    Ok(File::from(leaf_fd))
}

#[cfg(target_os = "linux")]
const RENAME_NOREPLACE_FLAG: libc::c_uint = 1;

/// Atomically rename `old` to `new`, failing with `AlreadyExists` (`EEXIST`)
/// if `new` already exists (never clobbering an existing file).
///
/// Uses Linux `renameat2(RENAME_NOREPLACE)`, falling back to atomic
/// `hard_link(old, new)` + `remove_file(old)` if the kernel or filesystem does
/// not support `renameat2` (`ENOSYS` / `EINVAL` / `EOPNOTSUPP`).
pub fn rename_noreplace(old: impl AsRef<Path>, new: impl AsRef<Path>) -> io::Result<()> {
    let old = old.as_ref();
    let new = new.as_ref();
    #[cfg(target_os = "linux")]
    {
        let c_old = path_to_cstring(old)?;
        let c_new = path_to_cstring(new)?;
        // SAFETY: `AT_FDCWD`, `c_old`, `c_new`, and `RENAME_NOREPLACE_FLAG` match `renameat2(2)`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                c_old.as_ptr(),
                libc::AT_FDCWD,
                c_new.as_ptr(),
                RENAME_NOREPLACE_FLAG,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
        ) {
            return Err(err);
        }
    }
    rename_noreplace_link_fallback(old, new)
}

pub(crate) fn rename_noreplace_link_fallback(old: &Path, new: &Path) -> io::Result<()> {
    std::fs::hard_link(old, new)?;
    std::fs::remove_file(old)
}

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG
/// (`getrandom(2)` on Linux, retrying `EINTR` and falling back to `/dev/urandom`
/// only on `ENOSYS`). Fails closed if OS randomness is unavailable.
pub fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let mut offset = 0;
        while offset < buf.len() {
            let chunk = &mut buf[offset..];
            // SAFETY: `chunk` is a valid writable byte slice for `chunk.len()` bytes.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_getrandom,
                    chunk.as_mut_ptr().cast::<libc::c_void>(),
                    chunk.len(),
                    0u32,
                )
            };
            if rc > 0 {
                let n = usize::try_from(rc).map_err(|_| io::Error::other("getrandom overflow"))?;
                offset += n.min(chunk.len());
                continue;
            }
            if rc == 0 {
                return Err(io::Error::other("getrandom returned 0 bytes"));
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::ENOSYS) => return fill_random_urandom(&mut buf[offset..]),
                _ => return Err(err),
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        fill_random_urandom(buf)
    }
}

pub(crate) fn fill_random_urandom(buf: &mut [u8]) -> io::Result<()> {
    let mut f = open_no_symlinks(Path::new("/dev/urandom"), libc::O_RDONLY)?;
    f.read_exact(buf)
}
