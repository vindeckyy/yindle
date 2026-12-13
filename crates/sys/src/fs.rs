//! Hardened filesystem helpers: symlink-safe `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`
//! opens, directory-anchored `openat` and `openat2(RESOLVE_NO_SYMLINKS)` traversal,
//! bounded reads, atomic secure file writes (`0600`/`0640`), private directory and
//! `TempDir` creation (`0700`), non-replacing renames (`RENAME_NOREPLACE`), advisory
//! file locking (`flock`), OS CSPRNG (`getrandom` / `getentropy`), and
//! character-device opens (`O_NOCTTY`).

use std::ffi::CString;
use std::fs::{DirBuilder, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};

#[allow(clippy::cast_possible_truncation)]
const fn to_mode_t(mode: u32) -> libc::mode_t {
    (mode & 0o7777) as libc::mode_t
}

#[allow(clippy::unnecessary_cast, clippy::cast_lossless)]
const fn stat_mode_u32(st: &libc::stat) -> u32 {
    st.st_mode as u32
}

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))
}

fn fstat_fd(fd: impl AsFd) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is a plain POD struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open descriptor and `st` is writable.
    if unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

/// Clear `O_NONBLOCK` on an open file descriptor via `fcntl(F_GETFL/F_SETFL)`.
///
/// Useful after opening a regular file or serial character device with
/// `O_NONBLOCK` to avoid blocking in `open(2)` on FIFOs or RS-232 ports lacking
/// Carrier Detect before `fstat` / `CLOCAL` configuration.
pub fn clear_nonblock(fd: impl AsFd) -> io::Result<()> {
    let raw = fd.as_fd().as_raw_fd();
    // SAFETY: `fcntl(F_GETFL)` on a live open fd returns status flags or -1.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) != 0 {
        // SAFETY: `fcntl(F_SETFL)` with masked status flags on a live open fd.
        if unsafe { libc::fcntl(raw, libc::F_SETFL, flags & !libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Format random bytes as lowercase hexadecimal.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn random_hex_128() -> io::Result<String> {
    let mut rnd = [0u8; 16];
    fill_random(&mut rnd)?;
    Ok(hex_encode(&rnd))
}

/// Open a regular file with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY`,
/// verify `S_IFREG` via `fstat` (preventing FIFO hangs), and clear `O_NONBLOCK`.
///
/// Rejects symlinks (`ELOOP`) and non-regular files (e.g. FIFOs, devices,
/// directories). When `create` is `true`, passes `mode` to `open(2)` (subject
/// to process umask); use [`atomic_write_secure`] when exact umask-independent
/// permissions are required.
pub fn open_nofollow(path: &Path, write: bool, create: bool, mode: u32) -> io::Result<File> {
    let c_path = path_to_cstring(path)?;
    let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;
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
    clear_nonblock(&owned)?;
    Ok(File::from(owned))
}

/// Open an existing regular file read-only with
/// `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY`, verify `S_IFREG`
/// via `fstat`, and clear `O_NONBLOCK`.
pub fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    open_nofollow(path, false, false, 0)
}

/// Open a regular file write-only with
/// `O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY` (never passing
/// `O_TRUNC` before `fstat`), verify `S_IFREG` via `fstat`, and clear `O_NONBLOCK`.
///
/// Callers needing truncation should invoke [`File::set_len(0)`](File::set_len)
/// after this call succeeds.
pub fn open_write_nofollow(path: &Path, create: bool, mode: u32) -> io::Result<File> {
    let c_path = path_to_cstring(path)?;
    let mut flags =
        libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;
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
            "write target is not a regular file",
        ));
    }
    clear_nonblock(&owned)?;
    Ok(File::from(owned))
}

/// Open a regular file for append with
/// `O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY`
/// and explicit permissions `mode` (e.g. `0o640` or `0o600`), verifying `S_IFREG`
/// via `fstat` and clearing `O_NONBLOCK`.
pub fn open_append_nofollow(path: &Path, mode: u32) -> io::Result<File> {
    let c_path = path_to_cstring(path)?;
    let flags = libc::O_WRONLY
        | libc::O_CREAT
        | libc::O_APPEND
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC
        | libc::O_NONBLOCK
        | libc::O_NOCTTY;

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
    clear_nonblock(&owned)?;
    Ok(File::from(owned))
}

/// Read an open regular `File` into memory, failing closed with
/// `io::ErrorKind::InvalidData` if its size exceeds `max_bytes`.
pub(crate) fn read_file_bounded_inner(file: File, max_bytes: u64) -> io::Result<Vec<u8>> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target is not a regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum permitted size ({max_bytes} bytes)"),
        ));
    }
    let initial_cap = usize::try_from(meta.len().min(max_bytes).min(64 * 1024)).unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    let read_limit = max_bytes.saturating_add(1);
    file.take(read_limit).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum permitted size ({max_bytes} bytes)"),
        ));
    }
    Ok(buf)
}

/// Open a regular file read-only via [`open_readonly_nofollow`] (symlink-safe,
/// non-blocking FIFO-safe, `S_IFREG`-verified) and read up to `max_bytes`.
///
/// Fails closed with `io::ErrorKind::InvalidData` if the file exceeds
/// `max_bytes` (checked both via `fstat` metadata and dynamically while reading).
pub fn read_file_nofollow_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = open_readonly_nofollow(path)?;
    read_file_bounded_inner(file, max_bytes)
}

/// Open a direct child regular file `name` inside directory descriptor `dir`
/// read-only via [`openat_regular_nofollow`] and read up to `max_bytes`.
///
/// Works identically across Linux, macOS, and BSDs without requiring `/proc/self/fd`.
pub fn read_file_at_nofollow_bounded(
    dir: impl AsFd,
    name: impl AsRef<Path>,
    max_bytes: u64,
) -> io::Result<Vec<u8>> {
    let file = openat_regular_nofollow(dir, name, false, false, 0)?;
    read_file_bounded_inner(file, max_bytes)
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

/// RAII cleanup guard removing a directory-pinned temporary file via `unlinkat`
/// unless disarmed after `renameat`.
struct DirTempCleanup<'a> {
    dir_fd: &'a OwnedFd,
    name: Option<CString>,
}

impl Drop for DirTempCleanup<'_> {
    fn drop(&mut self) {
        if let Some(c_name) = self.name.take() {
            // SAFETY: `dir_fd` is live and `c_name` is a valid NUL-terminated component.
            unsafe {
                libc::unlinkat(self.dir_fd.as_raw_fd(), c_name.as_ptr(), 0);
            }
        }
    }
}

/// Open `parent` as a directory descriptor suitable for `openat`/`renameat`/`unlinkat`
/// pinning. Uses `O_PATH | O_DIRECTORY | O_CLOEXEC` on Linux (so write/exec-only
/// `0o333` parent directories still pin cleanly) and `O_SEARCH`/`O_RDONLY` on BSD/macOS.
fn open_parent_dir_for_pinning(parent: &Path) -> io::Result<Option<OwnedFd>> {
    let c_parent = path_to_cstring(parent)?;
    #[cfg(target_os = "linux")]
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let flags = libc::O_SEARCH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;

    // SAFETY: `c_parent` is a valid NUL-terminated path string.
    let raw = unsafe { libc::open(c_parent.as_ptr(), flags) };
    if raw >= 0 {
        // SAFETY: `raw` is a newly opened valid directory descriptor.
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(raw) }));
    }
    let err = io::Error::last_os_error();
    // On non-Linux Unix without `O_PATH` where a parent directory is write+exec only
    // (`0o333`), opening the directory descriptor may return `EACCES`; fall back
    // to path-based open/rename rather than failing a legitimate write.
    if err.raw_os_error() == Some(libc::EACCES) {
        return Ok(None);
    }
    Err(err)
}

fn atomic_write_pinned(
    parent: &Path,
    parent_fd: &OwnedFd,
    file_name: &str,
    c_target_name: &CString,
    data: &[u8],
    mode: u32,
    sync: bool,
) -> io::Result<()> {
    let mut c_tmp_name = CString::new("").unwrap_or_default();
    let mut created_fd: Option<OwnedFd> = None;

    for _ in 0..32 {
        let suffix = random_hex_128()?;
        let tmp_name = format!(".{file_name}.tmp.{suffix}");
        c_tmp_name = CString::new(tmp_name).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "temp filename contains NUL")
        })?;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `parent_fd` is a valid directory descriptor and `c_tmp_name` is a
        // valid single-component NUL-terminated filename.
        let raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_tmp_name.as_ptr(),
                flags,
                mode as libc::c_uint,
            )
        };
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
    let mut cleanup = DirTempCleanup {
        dir_fd: parent_fd,
        name: Some(c_tmp_name.clone()),
    };

    // Enforce exact permissions independent of process umask.
    // SAFETY: `owned` is a valid open file descriptor.
    if unsafe { libc::fchmod(owned.as_raw_fd(), to_mode_t(mode)) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut file = File::from(owned);
    file.write_all(data)?;
    if sync {
        file.sync_all()?;
    }
    drop(file);

    // SAFETY: `parent_fd` is live and both names are valid NUL-terminated single components.
    let rc = unsafe {
        libc::renameat(
            parent_fd.as_raw_fd(),
            c_tmp_name.as_ptr(),
            parent_fd.as_raw_fd(),
            c_target_name.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    cleanup.name = None;

    if sync {
        // Best-effort directory fsync for rename durability.
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

pub(crate) fn atomic_write_unpinned(
    parent: &Path,
    path: &Path,
    file_name: &str,
    data: &[u8],
    mode: u32,
    sync: bool,
) -> io::Result<()> {
    let mut tmp_path = PathBuf::new();
    let mut created_fd: Option<OwnedFd> = None;

    for _ in 0..32 {
        let suffix = random_hex_128()?;
        tmp_path = parent.join(format!(".{file_name}.tmp.{suffix}"));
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
    if unsafe { libc::fchmod(owned.as_raw_fd(), to_mode_t(mode)) } != 0 {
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
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Atomically write `data` to `path` with explicit permission `mode` (e.g.
/// `0o600` or `0o640`), impervious to symlink races and umask loosening.
///
/// Pins `path`'s parent directory, creates a CSPRNG-named temporary file using
/// `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` (128 bits of entropy
/// from [`fill_random`]), sets exact `mode` via `fchmod`, writes all bytes,
/// optionally `fsync`s the file and parent directory, and atomically renames
/// into place (`renameat`). Cleans up the temporary file on any error.
pub fn atomic_write_secure(path: &Path, data: &[u8], mode: u32, sync: bool) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no filename"))?;
    let c_target_name = CString::new(file_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "filename contains NUL"))?;

    if let Some(parent_fd) = open_parent_dir_for_pinning(parent)? {
        atomic_write_pinned(
            parent,
            &parent_fd,
            file_name,
            &c_target_name,
            data,
            mode,
            sync,
        )
    } else {
        atomic_write_unpinned(parent, path, file_name, data, mode, sync)
    }
}

/// Recursively create directory `path` with restricted permission `mode`
/// (instead of default `0o755` umask-derived permissions), refusing a trailing
/// symlink and enforcing exact `mode` via `fchmod` when the directory is owned
/// by the calling process's effective UID.
pub fn create_dir_all_secure(path: &Path, mode: u32) -> io::Result<()> {
    let masked_mode = mode & 0o7777;
    DirBuilder::new()
        .recursive(true)
        .mode(masked_mode)
        .create(path)?;
    let dir_fd = open_dir_nofollow(path)?;
    let st = fstat_fd(&dir_fd)?;
    let cur_euid = crate::sandbox::euid();
    #[allow(clippy::unnecessary_cast)]
    if (st.st_uid as u32) == cur_euid && (stat_mode_u32(&st) & 0o7777) != masked_mode {
        // SAFETY: `dir_fd` is a valid open directory fd owned by `euid()`.
        if unsafe { libc::fchmod(dir_fd.as_raw_fd(), to_mode_t(masked_mode)) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// RAII private temporary directory created with mode `0o700` (independent of
/// process umask) and an unpredictable 128-bit CSPRNG name via [`fill_random`].
///
/// Automatically removes the directory and its contents on [`Drop`].
#[derive(Debug)]
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Create a new private (`0o700`) temporary directory inside `std::env::temp_dir()`
    /// with a CSPRNG suffix prefixed by `prefix`.
    pub fn new(prefix: &str) -> io::Result<Self> {
        Self::new_in(&std::env::temp_dir(), prefix)
    }

    /// Create a new private (`0o700`) temporary directory directly inside `parent`
    /// with a CSPRNG suffix prefixed by `prefix`.
    pub fn new_in(parent: &Path, prefix: &str) -> io::Result<Self> {
        if prefix.contains('/') || prefix.contains('\0') || prefix == "." || prefix == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TempDir prefix must be a single path component without '/' or NUL",
            ));
        }
        for _ in 0..32 {
            let suffix = random_hex_128()?;
            let candidate = parent.join(format!("{prefix}{suffix}"));
            let c_path = path_to_cstring(&candidate)?;
            // SAFETY: `c_path` is a valid NUL-terminated path string; `mkdir` fails
            // atomically with `EEXIST` if the entry already exists (including symlinks).
            if unsafe { libc::mkdir(c_path.as_ptr(), 0o700 as libc::mode_t) } == 0 {
                // Tighten via `fchmod` on a symlink-safe descriptor to guarantee exact
                // `0o700` regardless of process umask.
                let dir_fd = open_dir_nofollow(&candidate)?;
                // SAFETY: `dir_fd` is a freshly created directory owned by us.
                if unsafe { libc::fchmod(dir_fd.as_raw_fd(), 0o700 as libc::mode_t) } != 0 {
                    let err = io::Error::last_os_error();
                    let _ = std::fs::remove_dir(&candidate);
                    return Err(err);
                }
                return Ok(Self { path: candidate });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(err);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to create unique temporary directory",
        ))
    }

    /// Return the path of this temporary directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Open a character device with `O_NOCTTY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`,
/// verifying via `fstat` that it is indeed a character special device
/// (`S_ISCHR`), then clearing `O_NONBLOCK`. Intended for `serial`, `parallel`,
/// and `usb` device backends.
pub fn open_char_device_noctty(path: &Path, write: bool) -> io::Result<File> {
    let c_path = path_to_cstring(path)?;
    let mut flags = libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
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
    clear_nonblock(&owned)?;
    Ok(File::from(owned))
}

/// Open a character device refusing symlinks along every path component
/// ([`open_no_symlinks`]) with `O_NOCTTY | O_NONBLOCK | O_CLOEXEC` and verifying
/// `S_ISCHR` via `fstat`, leaving `O_NONBLOCK` enabled so callers (such as
/// RS-232 serial setup) can configure `CLOCAL` before calling [`clear_nonblock`].
pub fn open_char_device_nonblock(path: &Path, write: bool) -> io::Result<File> {
    let mut flags = libc::O_NOCTTY | libc::O_NONBLOCK;
    flags |= if write { libc::O_RDWR } else { libc::O_RDONLY };
    let file = open_no_symlinks(path, flags)?;
    let owned = OwnedFd::from(file);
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

/// Acquire a blocking exclusive advisory lock (`flock(LOCK_EX)`) on an open
/// file or directory descriptor, retrying on `EINTR`.
pub fn flock_exclusive(fd: impl AsFd) -> io::Result<()> {
    let raw = fd.as_fd().as_raw_fd();
    loop {
        // SAFETY: `flock(2)` operates on the live descriptor `raw` with plain integer flags.
        if unsafe { libc::flock(raw, libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

/// Release an advisory lock (`flock(LOCK_UN)`) on an open file or directory
/// descriptor, retrying on `EINTR`.
pub fn flock_unlock(fd: impl AsFd) -> io::Result<()> {
    let raw = fd.as_fd().as_raw_fd();
    loop {
        // SAFETY: `flock(2)` operates on the live descriptor `raw` with plain integer flags.
        if unsafe { libc::flock(raw, libc::LOCK_UN) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

/// RAII guard for an exclusive advisory lock (`flock(LOCK_EX)`) tied to the
/// lifetime of an open file or directory descriptor.
///
/// Releases the lock via `flock(LOCK_UN)` on [`Drop`]. Because the guard holds
/// only a shared [`BorrowedFd`], callers can continue using `&file` for
/// `metadata()`, `set_permissions()`, `sync_all()`, and `openat_*` calls while
/// holding the lock.
#[derive(Debug)]
pub struct FlockGuard<'a> {
    fd: BorrowedFd<'a>,
}

impl<'a> FlockGuard<'a> {
    /// Acquire a blocking exclusive advisory lock (`flock(LOCK_EX)`) on `fd`,
    /// retrying `EINTR`.
    pub fn lock_exclusive(fd: &'a impl AsFd) -> io::Result<Self> {
        let borrowed = fd.as_fd();
        flock_exclusive(borrowed)?;
        Ok(Self { fd: borrowed })
    }

    /// Attempt to acquire a non-blocking exclusive advisory lock
    /// (`flock(LOCK_EX | LOCK_NB)`) on `fd`, retrying `EINTR`.
    ///
    /// Returns `Ok(Some(guard))` if acquired or `Ok(None)` if another open file
    /// description already holds the lock (`EWOULDBLOCK`).
    pub fn try_lock_exclusive(fd: &'a impl AsFd) -> io::Result<Option<Self>> {
        let borrowed = fd.as_fd();
        if try_lock_exclusive_fd(borrowed.as_raw_fd())? {
            Ok(Some(Self { fd: borrowed }))
        } else {
            Ok(None)
        }
    }
}

impl Drop for FlockGuard<'_> {
    fn drop(&mut self) {
        let _ = flock_unlock(self.fd);
    }
}

/// Open an existing directory without following a trailing symlink
/// (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`).
///
/// Returns a [`File`] (implementing [`AsFd`], `metadata()`, `set_permissions()`,
/// and `sync_all()`) and works across Linux, macOS, and BSDs. Fails with `ELOOP`
/// if `path` is a symlink and `ENOTDIR` if it is not a directory.
pub fn open_dir_nofollow(path: impl AsRef<Path>) -> io::Result<File> {
    let c_path = path_to_cstring(path.as_ref())?;
    let flags =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `c_path` is a valid NUL-terminated path string.
    let raw = unsafe { libc::open(c_path.as_ptr(), flags) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid directory file descriptor.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(raw) }))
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

/// Open a direct child regular file `name` inside directory descriptor `dir`
/// with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY`, verify `S_IFREG` via
/// `fstat` (preventing FIFO hangs and non-regular opens), and clear `O_NONBLOCK`.
///
/// Never passes `O_TRUNC` before `fstat`. Works on all Unix platforms without
/// relying on Linux `/proc/self/fd`.
pub fn openat_regular_nofollow(
    dir: impl AsFd,
    name: impl AsRef<Path>,
    write: bool,
    create: bool,
    mode: u32,
) -> io::Result<File> {
    let mut flags = libc::O_NONBLOCK | libc::O_NOCTTY;
    flags |= if write { libc::O_RDWR } else { libc::O_RDONLY };
    if create {
        flags |= libc::O_CREAT;
    }
    let file = openat_nofollow(dir, name, flags, mode)?;
    let owned = OwnedFd::from(file);
    let st = fstat_fd(&owned)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target is not a regular file",
        ));
    }
    clear_nonblock(&owned)?;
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

/// Validate that `path` is non-empty, NUL-free, and contains no `..` traversal
/// components so Linux `openat2` and the component-wise fallback share identical
/// path semantics.
fn validate_no_symlinks_path(path: &Path) -> io::Result<()> {
    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.is_empty() || raw_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty or NUL path",
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir | Component::Prefix(_)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path traversal ('..') is not allowed in open_no_symlinks",
            ));
        }
    }
    Ok(())
}

/// Open `path` with `flags | O_CLOEXEC`, refusing to traverse symlinks anywhere
/// along the path (every intermediate directory AND the final component) and
/// rejecting `..` traversal components consistently across all kernels.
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

    validate_no_symlinks_path(path)?;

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
    validate_no_symlinks_path(path)?;
    let raw_bytes = path.as_os_str().as_bytes();
    let has_trailing_slash = raw_bytes.ends_with(b"/");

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
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC,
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
        #[cfg(target_os = "linux")]
        let dir_flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let dir_flags = libc::O_RDONLY
            | libc::O_DIRECTORY
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_CLOEXEC;
        // SAFETY: `dir_fd` is a valid directory fd and `seg` is a NUL-terminated component.
        let next_raw = unsafe { libc::openat(dir_fd.as_raw_fd(), seg.as_ptr(), dir_flags, 0) };
        if next_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `next_raw` is a newly opened valid descriptor.
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }

    let mut leaf_flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if has_trailing_slash {
        leaf_flags |= libc::O_DIRECTORY;
    }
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
    if let Err(err) = std::fs::remove_file(old) {
        let _ = std::fs::remove_file(new);
        return Err(err);
    }
    Ok(())
}

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG:
/// - Linux: `getrandom(2)` (retrying `EINTR` and falling back to `/dev/urandom`
///   only on `ENOSYS`).
/// - macOS / iOS / FreeBSD / OpenBSD / NetBSD / `DragonFly`: `getentropy(2)` in
///   256-byte chunks (zero per-call file descriptor opens).
///
/// Fails closed if OS randomness is unavailable.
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
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        // POSIX/Apple/BSD `getentropy(2)` caps each call at 256 bytes.
        for chunk in buf.chunks_mut(256) {
            // SAFETY: `chunk` is a valid writable buffer of at most 256 bytes.
            if unsafe { libc::getentropy(chunk.as_mut_ptr().cast::<libc::c_void>(), chunk.len()) }
                != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        fill_random_urandom(buf)
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn fill_random_urandom(buf: &mut [u8]) -> io::Result<()> {
    let mut f = open_no_symlinks(Path::new("/dev/urandom"), libc::O_RDONLY)?;
    f.read_exact(buf)
}
