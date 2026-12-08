//! Process privilege drop, resource limits (`setrlimit`), process niceness /
//! umask, `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE`, Linux Landlock filesystem
//! and TCP network sandboxing, seccomp-BPF network socket confinement, and
//! TOCTOU-free `O_PATH | O_NOFOLLOW` + `fstat` + `execveat(AT_EMPTY_PATH)`.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use crate::nss::name_of_uid;

/// Set `PR_SET_NO_NEW_PRIVS` on the calling thread (prevents privilege
/// escalation via setuid/setgid/file capabilities across `execve`).
pub fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` has no pointer arguments.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Disable core dumps and non-privileged `ptrace` attachment on the current
/// process via `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` (CS-05).
pub fn set_non_dumpable() -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` takes only plain integer arguments.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Set the process file creation mask (`umask(2)`) and return the previous mask.
#[must_use]
pub fn set_umask(mask: u32) -> u32 {
    // SAFETY: `umask(2)` always succeeds and has no memory-safety preconditions.
    unsafe { libc::umask(mask as libc::mode_t) }
}

/// Adjust process scheduling priority (`setpriority(PRIO_PROCESS, 0, niceness)`).
/// Values are clamped to `0..=19` (only lowering priority).
pub fn set_nice(niceness: i32) -> io::Result<()> {
    let clamped = niceness.clamp(0, 19);
    // SAFETY: `setpriority` takes plain integers and adjusts current process priority.
    let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, clamped) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) trait PrivDropOps {
    fn initgroups(&mut self, user: &CStr, gid: u32) -> io::Result<()>;
    fn clear_groups(&mut self) -> io::Result<()>;
    fn setgid(&mut self, gid: u32) -> io::Result<()>;
    fn setuid(&mut self, uid: u32) -> io::Result<()>;
    fn get_effective_ids(&self) -> (u32, u32);
    fn no_new_privs(&mut self) -> io::Result<()>;
}

pub(crate) struct OsPrivDropOps;

impl PrivDropOps for OsPrivDropOps {
    fn initgroups(&mut self, user: &CStr, gid: u32) -> io::Result<()> {
        // SAFETY: `user` is a valid NUL-terminated C string.
        if unsafe { libc::initgroups(user.as_ptr(), gid as libc::gid_t) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn clear_groups(&mut self) -> io::Result<()> {
        // SAFETY: clearing supplementary groups with count 0 and null list is valid.
        if unsafe { libc::setgroups(0, std::ptr::null()) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn setgid(&mut self, gid: u32) -> io::Result<()> {
        // SAFETY: `setgid` takes a plain integer GID.
        if unsafe { libc::setgid(gid as libc::gid_t) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn setuid(&mut self, uid: u32) -> io::Result<()> {
        // SAFETY: `setuid` permanently drops effective/saved/real UID when root.
        if unsafe { libc::setuid(uid as libc::uid_t) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn get_effective_ids(&self) -> (u32, u32) {
        // SAFETY: `geteuid`/`getegid` always succeed.
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    fn no_new_privs(&mut self) -> io::Result<()> {
        set_no_new_privs()
    }
}

pub(crate) fn drop_privileges_with_ops<O: PrivDropOps>(
    uid: u32,
    gid: u32,
    username: Option<&str>,
    ops: &mut O,
) -> io::Result<()> {
    if uid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to drop privileges to uid 0 (root)",
        ));
    }
    if gid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to drop privileges to gid 0 (root group)",
        ));
    }

    let resolved_name;
    let user_opt = match username {
        Some(u) if !u.is_empty() => Some(u),
        _ => {
            resolved_name = name_of_uid(uid);
            resolved_name.as_deref()
        }
    };

    if let Some(u) = user_opt {
        let c_user = CString::new(u)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "username contains NUL"))?;
        ops.initgroups(&c_user, gid)?;
    } else {
        ops.clear_groups()?;
    }

    ops.setgid(gid)?;
    ops.setuid(uid)?;

    let (actual_user, actual_group) = ops.get_effective_ids();
    if actual_user != uid || actual_group != gid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "privilege drop verification failed",
        ));
    }

    ops.no_new_privs()
}

/// Permanently drop process privileges to `(uid, gid)` and lock out privilege
/// re-acquisition via `PR_SET_NO_NEW_PRIVS`.
///
/// Order of operations:
/// 1. Rejects `uid == 0` and `gid == 0` (refuses to run unprivileged workers as
///    root user or root group, SBX-03).
/// 2. Updates supplementary groups via `initgroups` (if `username` is given or
///    resolvable from `uid`) or clears them with `setgroups(0, NULL)`.
/// 3. Calls `setgid(gid)` then `setuid(uid)`.
/// 4. Verifies `geteuid() == uid && getegid() == gid`.
/// 5. Enables `PR_SET_NO_NEW_PRIVS`.
pub fn drop_privileges(uid: u32, gid: u32, username: Option<&str>) -> io::Result<()> {
    drop_privileges_with_ops(uid, gid, username, &mut OsPrivDropOps)
}

/// Process resource limits applied via `setrlimit(2)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rlimits {
    /// `RLIMIT_CPU` — maximum CPU seconds.
    pub cpu_secs: Option<u64>,
    /// `RLIMIT_AS` — maximum virtual address space in bytes.
    pub address_space_bytes: Option<u64>,
    /// `RLIMIT_FSIZE` — maximum file size written in bytes.
    pub file_size_bytes: Option<u64>,
    /// `RLIMIT_NOFILE` — maximum open file descriptors.
    pub nofile: Option<u64>,
    /// `RLIMIT_NPROC` — maximum processes/threads for the user.
    pub nproc: Option<u64>,
    /// `RLIMIT_CORE` — maximum core dump size in bytes (`Some(0)` disables core dumps).
    pub core_bytes: Option<u64>,
}

impl Rlimits {
    /// Safe default resource limits for untrusted filter/backend subprocesses.
    ///
    /// Includes `RLIMIT_NPROC = Some(64)` to prevent fork bombs under a shared
    /// unprivileged UID (SBX-07).
    #[must_use]
    pub const fn filter_default() -> Self {
        Self {
            cpu_secs: Some(300),
            address_space_bytes: Some(2 * 1024 * 1024 * 1024), // 2 GiB
            file_size_bytes: Some(1024 * 1024 * 1024),         // 1 GiB
            nofile: Some(256),
            nproc: Some(64),
            core_bytes: Some(0),
        }
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(crate) type RlimitResource = libc::__rlimit_resource_t;
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub(crate) type RlimitResource = libc::c_int;

/// Apply one `rlimit`, clamping against the existing hard limit so unprivileged
/// callers can safely lower limits without hitting `EPERM`.
pub(crate) fn apply_one_rlimit(resource: RlimitResource, limit: u64) -> io::Result<()> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `cur` is a valid writable `libc::rlimit`.
    if unsafe { libc::getrlimit(resource, &raw mut cur) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let capped = if cur.rlim_max == libc::RLIM_INFINITY {
        limit
    } else {
        limit.min(cur.rlim_max)
    };
    let next = libc::rlimit {
        rlim_cur: capped,
        rlim_max: capped,
    };
    // SAFETY: `next` is a valid initialized `libc::rlimit`.
    if unsafe { libc::setrlimit(resource, &raw const next) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Apply all configured resource limits in `limits` to the current process.
pub fn set_rlimits(limits: &Rlimits) -> io::Result<()> {
    let entries = [
        (libc::RLIMIT_CPU, limits.cpu_secs),
        (libc::RLIMIT_AS, limits.address_space_bytes),
        (libc::RLIMIT_FSIZE, limits.file_size_bytes),
        (libc::RLIMIT_NOFILE, limits.nofile),
        (libc::RLIMIT_NPROC, limits.nproc),
        (libc::RLIMIT_CORE, limits.core_bytes),
    ];
    for (res, val) in entries {
        if let Some(v) = val {
            apply_one_rlimit(res, v)?;
        }
    }
    Ok(())
}

/// Linux Landlock filesystem access-right bitflags (`<linux/landlock.h>`).
pub mod landlock_access {
    /// Execute a file (`LANDLOCK_ACCESS_FS_EXECUTE`).
    pub const EXECUTE: u64 = 1 << 0;
    /// Open a file with write access (`LANDLOCK_ACCESS_FS_WRITE_FILE`).
    pub const WRITE_FILE: u64 = 1 << 1;
    /// Open a file with read access (`LANDLOCK_ACCESS_FS_READ_FILE`).
    pub const READ_FILE: u64 = 1 << 2;
    /// Open/list a directory (`LANDLOCK_ACCESS_FS_READ_DIR`).
    pub const READ_DIR: u64 = 1 << 3;
    /// Remove/rename an empty directory (`LANDLOCK_ACCESS_FS_REMOVE_DIR`).
    pub const REMOVE_DIR: u64 = 1 << 4;
    /// Unlink/rename a file (`LANDLOCK_ACCESS_FS_REMOVE_FILE`).
    pub const REMOVE_FILE: u64 = 1 << 5;
    /// Create a character device (`LANDLOCK_ACCESS_FS_MAKE_CHAR`).
    pub const MAKE_CHAR: u64 = 1 << 6;
    /// Create a directory (`LANDLOCK_ACCESS_FS_MAKE_DIR`).
    pub const MAKE_DIR: u64 = 1 << 7;
    /// Create a regular file (`LANDLOCK_ACCESS_FS_MAKE_REG`).
    pub const MAKE_REG: u64 = 1 << 8;
    /// Create a UNIX socket (`LANDLOCK_ACCESS_FS_MAKE_SOCK`).
    pub const MAKE_SOCK: u64 = 1 << 9;
    /// Create a FIFO (`LANDLOCK_ACCESS_FS_MAKE_FIFO`).
    pub const MAKE_FIFO: u64 = 1 << 10;
    /// Create a block device (`LANDLOCK_ACCESS_FS_MAKE_BLOCK`).
    pub const MAKE_BLOCK: u64 = 1 << 11;
    /// Create a symlink (`LANDLOCK_ACCESS_FS_MAKE_SYM`).
    pub const MAKE_SYM: u64 = 1 << 12;
    /// Link/rename across directories — ABI v2+ (`LANDLOCK_ACCESS_FS_REFER`).
    pub const REFER: u64 = 1 << 13;
    /// Truncate files — ABI v3+ (`LANDLOCK_ACCESS_FS_TRUNCATE`).
    pub const TRUNCATE: u64 = 1 << 14;
    /// Device ioctl — ABI v5+ (`LANDLOCK_ACCESS_FS_IOCTL_DEV`).
    pub const IOCTL_DEV: u64 = 1 << 15;

    /// Convenience mask: read files and directories.
    pub const READ_ONLY: u64 = READ_FILE | READ_DIR;
    /// Convenience mask: read and execute binaries/libraries.
    pub const READ_EXEC: u64 = READ_FILE | READ_DIR | EXECUTE;
    /// Convenience mask: read, write, create, remove, and truncate files/dirs.
    pub const READ_WRITE: u64 = READ_FILE
        | READ_DIR
        | WRITE_FILE
        | REMOVE_FILE
        | REMOVE_DIR
        | MAKE_REG
        | MAKE_DIR
        | TRUNCATE;

    /// Access bits valid on non-directory (regular file / device) `parent_fd` targets.
    pub(crate) const FILE_ONLY_MASK: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;
}

/// Linux Landlock network access-right bitflags (`<linux/landlock.h>`, ABI v4+).
pub mod landlock_net_access {
    /// Bind a TCP socket to a local port (`LANDLOCK_ACCESS_NET_BIND_TCP`).
    pub const BIND_TCP: u64 = 1 << 0;
    /// Connect a TCP socket to a remote port (`LANDLOCK_ACCESS_NET_CONNECT_TCP`).
    pub const CONNECT_TCP: u64 = 1 << 1;
    /// Both TCP bind and TCP connect (`BIND_TCP | CONNECT_TCP`).
    pub const ALL_TCP: u64 = BIND_TCP | CONNECT_TCP;
}

/// Network confinement policy applied during sandboxing (SBX-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPolicy {
    /// Deny outbound/inbound network access (default for filters and local
    /// device backends). On Landlock ABI >= 4 this handles `BIND_TCP | CONNECT_TCP`
    /// with no allow rules; pair with [`apply_network_seccomp`] to also block
    /// UDP / raw / netlink sockets and cover kernels with Landlock ABI < 4.
    DenyAll,
    /// Explicitly allow network sockets (for network backends such as `ipp`,
    /// `socket`, `lpd`, `snmp`, `dnssd`).
    AllowAll,
}

/// One filesystem hierarchy permission rule for [`apply_landlock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockRule {
    /// Directory or file path to grant access beneath.
    pub path: PathBuf,
    /// Bitmask of [`landlock_access`] rights to grant.
    pub access: u64,
}

/// Outcome of calling [`apply_landlock`] / [`apply_landlock_with_net`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockStatus {
    /// Landlock ruleset was created and enforced for the calling thread.
    Enforced {
        /// Kernel Landlock ABI version detected.
        abi: u32,
    },
    /// Kernel does not support Landlock (`ENOSYS`) or Landlock LSM is disabled (`EOPNOTSUPP`).
    Unsupported,
}

/// Require that a [`LandlockStatus`] actually achieved kernel enforcement,
/// failing closed with `io::ErrorKind::Unsupported` if unavailable (SBX-08).
pub fn require_landlock_enforced(status: LandlockStatus) -> io::Result<u32> {
    match status {
        LandlockStatus::Enforced { abi } => Ok(abi),
        LandlockStatus::Unsupported => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "strict sandboxing requires Linux Landlock LSM, which is unavailable on this kernel",
        )),
    }
}

/// Outcome of calling [`apply_network_seccomp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompStatus {
    /// Seccomp-BPF socket filter was installed for the calling thread.
    Enforced,
    /// Kernel or target architecture does not support the seccomp-BPF filter.
    Unsupported,
}

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

#[repr(C)]
struct LandlockRulesetAttrV1 {
    handled_access_fs: u64,
}

#[repr(C)]
struct LandlockRulesetAttrV4 {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Compute the full handled filesystem access bitmask supported by `abi`.
#[must_use]
pub(crate) const fn landlock_handled_fs_for_abi(abi: u32) -> u64 {
    use landlock_access as ll;
    let mut mask = ll::EXECUTE
        | ll::WRITE_FILE
        | ll::READ_FILE
        | ll::READ_DIR
        | ll::REMOVE_DIR
        | ll::REMOVE_FILE
        | ll::MAKE_CHAR
        | ll::MAKE_DIR
        | ll::MAKE_REG
        | ll::MAKE_SOCK
        | ll::MAKE_FIFO
        | ll::MAKE_BLOCK
        | ll::MAKE_SYM;
    if abi >= 2 {
        mask |= ll::REFER;
    }
    if abi >= 3 {
        mask |= ll::TRUNCATE;
    }
    if abi >= 5 {
        mask |= ll::IOCTL_DEV;
    }
    mask
}

/// Compute the handled Landlock network access bitmask for `(abi, net)` (SBX-01).
#[must_use]
pub(crate) const fn landlock_handled_net_for_abi(abi: u32, net: NetworkPolicy) -> u64 {
    match net {
        NetworkPolicy::DenyAll if abi >= 4 => landlock_net_access::ALL_TCP,
        NetworkPolicy::DenyAll | NetworkPolicy::AllowAll => 0,
    }
}

/// Return `true` if `path` contains any `..` (`ParentDir`) or `.` (`CurDir`)
/// component — checking both `Path::components()` and raw `/`-separated byte
/// segments so Rust's `Path::components()` normalization of interior `.` cannot
/// hide a relative segment (SBX-06).
#[must_use]
pub fn path_has_dot_components(path: &Path) -> bool {
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return true;
    }
    path.as_os_str()
        .as_bytes()
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
}

/// Probe the running Linux kernel's Landlock ABI version (`>= 1`), or `None`
/// if Landlock is unavailable or disabled.
#[must_use]
pub fn landlock_abi_version() -> Option<u32> {
    // SAFETY: querying ABI version passes NULL attr, size 0, and
    // `LANDLOCK_CREATE_RULESET_VERSION` per `landlock_create_ruleset(2)`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc >= 1 {
        u32::try_from(rc).ok()
    } else {
        None
    }
}

/// Apply a Linux Landlock filesystem and network sandbox to the calling thread
/// with default [`NetworkPolicy::DenyAll`] network confinement (SBX-01).
///
/// See [`apply_landlock_with_net`] to explicitly opt network backends into
/// [`NetworkPolicy::AllowAll`].
pub fn apply_landlock(rules: &[LandlockRule]) -> io::Result<LandlockStatus> {
    apply_landlock_with_net(rules, NetworkPolicy::DenyAll)
}

fn create_landlock_ruleset(handled_fs: u64, handled_net: u64) -> io::Result<Option<OwnedFd>> {
    let ruleset_raw = if handled_net != 0 {
        let attr = LandlockRulesetAttrV4 {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        };
        // SAFETY: `attr` is a valid 16-byte `landlock_ruleset_attr` supported on
        // Landlock ABI >= 4 (caller only passes non-zero `handled_net` when `abi >= 4`).
        unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const attr,
                std::mem::size_of::<LandlockRulesetAttrV4>(),
                0u32,
            )
        }
    } else {
        let attr = LandlockRulesetAttrV1 {
            handled_access_fs: handled_fs,
        };
        // SAFETY: `attr` is a valid 8-byte `landlock_ruleset_attr` compatible
        // with all Landlock ABI versions >= 1.
        unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const attr,
                std::mem::size_of::<LandlockRulesetAttrV1>(),
                0u32,
            )
        }
    };
    if ruleset_raw < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
            return Ok(None);
        }
        return Err(err);
    }
    let ruleset_fd_num =
        i32::try_from(ruleset_raw).map_err(|_| io::Error::other("invalid landlock ruleset fd"))?;
    // SAFETY: `ruleset_fd_num` is a freshly returned Landlock ruleset fd.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(ruleset_fd_num) }))
}

/// Apply a Linux Landlock filesystem (and on ABI >= 4, TCP network) sandbox to
/// the calling thread.
///
/// - Rejects any rule path containing `..` or `.` segments (`InvalidInput`, SBX-06).
/// - If the kernel does not support Landlock or it is disabled, returns
///   `Ok(LandlockStatus::Unsupported)` (callers requiring strict enforcement
///   should check via [`require_landlock_enforced`]).
/// - Missing paths in `rules` (`ENOENT`) are skipped so distro-portable rule
///   lists (e.g. `/usr/local/lib`, `/lib64`) work seamlessly.
/// - Automatically masks directory-only access flags when a rule targets a
///   non-directory file, enables `PR_SET_NO_NEW_PRIVS`, and calls
///   `landlock_restrict_self(2)`.
pub fn apply_landlock_with_net(
    rules: &[LandlockRule],
    net: NetworkPolicy,
) -> io::Result<LandlockStatus> {
    for rule in rules {
        if path_has_dot_components(&rule.path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "landlock rule path must not contain '.' or '..': {}",
                    rule.path.display()
                ),
            ));
        }
    }

    let Some(abi) = landlock_abi_version() else {
        return Ok(LandlockStatus::Unsupported);
    };

    let handled_fs = landlock_handled_fs_for_abi(abi);
    let handled_net = landlock_handled_net_for_abi(abi, net);
    let Some(ruleset_fd) = create_landlock_ruleset(handled_fs, handled_net)? else {
        return Ok(LandlockStatus::Unsupported);
    };

    for rule in rules {
        let Ok(c_path) = CString::new(rule.path.as_os_str().as_bytes()) else {
            continue;
        };
        // SAFETY: `c_path` is a valid NUL-terminated path string.
        let path_raw = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if path_raw < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                continue;
            }
            return Err(err);
        }
        // SAFETY: `path_raw` is a newly opened `O_PATH` file descriptor.
        let path_fd = unsafe { OwnedFd::from_raw_fd(path_raw) };

        // Determine if target is a directory; non-directories reject dir-only bits.
        // SAFETY: `libc::stat` is a plain POD struct.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `path_fd` is valid; `st` is a valid writable `stat` buffer.
        if unsafe { libc::fstat(path_fd.as_raw_fd(), &raw mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let mut allowed = rule.access & handled_fs;
        if !is_dir {
            allowed &= landlock_access::FILE_ONLY_MASK;
        }
        if allowed == 0 {
            continue;
        }

        let path_attr = LandlockPathBeneathAttr {
            allowed_access: allowed,
            parent_fd: path_fd.as_raw_fd(),
        };
        // SAFETY: `ruleset_fd` and `path_attr` are valid for `landlock_add_rule`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd.as_raw_fd(),
                LANDLOCK_RULE_PATH_BENEATH,
                &raw const path_attr,
                0u32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    set_no_new_privs()?;

    // SAFETY: `ruleset_fd` is a valid Landlock ruleset fd and `NO_NEW_PRIVS` is set.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            ruleset_fd.as_raw_fd(),
            0u32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(LandlockStatus::Enforced { abi })
}

// ---------------------------------------------------------------------------
// Seccomp-BPF network socket confinement (SBX-01)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_wraps)]
const fn current_audit_arch() -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(0xC000_003E) // AUDIT_ARCH_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(0xC000_00B7) // AUDIT_ARCH_AARCH64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        None
    }
}

/// Build the minimal Linux seccomp-BPF program that denies `socket(domain, ...)`
/// with `EACCES` for every address family except `AF_UNIX` (blocking `AF_INET`,
/// `AF_INET6`, `AF_PACKET`, `AF_NETLINK`, etc.) and denies foreign/compat ABI
/// syscalls (SBX-01).
#[cfg(target_os = "linux")]
fn build_network_seccomp_bpf(audit_arch: u32) -> Option<[SockFilter; 9]> {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const OFFSET_NR: u32 = 0;
    const OFFSET_ARCH: u32 = 4;
    #[cfg(target_endian = "little")]
    const OFFSET_ARGS0_LO: u32 = 16;
    #[cfg(target_endian = "big")]
    const OFFSET_ARGS0_LO: u32 = 20;

    let sys_socket = u32::try_from(libc::SYS_socket).ok()?;
    let af_unix = u32::try_from(libc::AF_UNIX).ok()?;
    let eacces = u32::try_from(libc::EACCES).ok()? & 0xFFFF;
    let deny = SECCOMP_RET_ERRNO | eacces;

    Some([
        // [0] Load seccomp_data.arch
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_ARCH,
        },
        // [1] If arch == expected jump to [3]; else fall through to [2] (deny)
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: audit_arch,
        },
        // [2] Deny foreign/compat ABI
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: deny,
        },
        // [3] Load seccomp_data.nr
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_NR,
        },
        // [4] If nr == SYS_socket fall through to [5]; else jump to [8] (allow)
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 3,
            k: sys_socket,
        },
        // [5] Load args[0] (socket domain)
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_ARGS0_LO,
        },
        // [6] If domain == AF_UNIX jump to [8] (allow); else fall through to [7] (deny)
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: af_unix,
        },
        // [7] Deny non-AF_UNIX socket creation with EACCES
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: deny,
        },
        // [8] Allow
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ])
}

/// Install a seccomp-BPF filter on the calling thread that rejects non-`AF_UNIX`
/// `socket(2)` calls (`AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_NETLINK`, …) with
/// `EACCES`, confining filters and local device backends from network access
/// across all protocols (TCP, UDP, raw) and on kernels with Landlock ABI < 4
/// (SBX-01).
///
/// Enables `PR_SET_NO_NEW_PRIVS` before installing the filter.
pub fn apply_network_seccomp() -> io::Result<SeccompStatus> {
    #[cfg(target_os = "linux")]
    {
        let Some(arch) = current_audit_arch() else {
            return Ok(SeccompStatus::Unsupported);
        };
        let Some(filter) = build_network_seccomp_bpf(arch) else {
            return Ok(SeccompStatus::Unsupported);
        };
        set_no_new_privs()?;
        let prog = SockFprog {
            len: u16::try_from(filter.len()).unwrap_or(0),
            filter: filter.as_ptr(),
        };
        // SAFETY: `PR_SET_NO_NEW_PRIVS` is enabled above and `prog` points to
        // a valid, stack-resident classic BPF filter array for the duration of
        // the `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` call.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const prog,
                0,
                0,
            )
        };
        if rc == 0 {
            return Ok(SeccompStatus::Enforced);
        }
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) {
            return Ok(SeccompStatus::Unsupported);
        }
        Err(err)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(SeccompStatus::Unsupported)
    }
}

// ---------------------------------------------------------------------------
// TOCTOU-free executable open (`O_PATH | O_NOFOLLOW`) + `fstat` + `execveat`
// (SBX-04)
// ---------------------------------------------------------------------------

/// A pinned executable descriptor opened with `O_PATH | O_NOFOLLOW | O_CLOEXEC`
/// together with `fstat(2)` metadata captured from that exact inode (SBX-04).
#[derive(Debug)]
pub struct ExecutableFd {
    fd: OwnedFd,
    path: PathBuf,
    is_file: bool,
    mode: u32,
    uid: u32,
    dev: u64,
    ino: u64,
}

impl ExecutableFd {
    /// Original path from which this descriptor was opened.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the pinned descriptor is a regular file (`S_ISREG`).
    #[must_use]
    pub const fn is_file(&self) -> bool {
        self.is_file
    }

    /// File mode bits from `fstat(2)`.
    #[must_use]
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    /// Owner UID from `fstat(2)`.
    #[must_use]
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// Device ID (`st_dev`) from `fstat(2)`.
    #[must_use]
    pub const fn dev(&self) -> u64 {
        self.dev
    }

    /// Inode number (`st_ino`) from `fstat(2)`.
    #[must_use]
    pub const fn ino(&self) -> u64 {
        self.ino
    }
}

/// Open `path` without following symlinks (`O_PATH | O_NOFOLLOW | O_CLOEXEC`)
/// and capture its `fstat(2)` metadata atomically from the opened descriptor,
/// eliminating path-swap TOCTOU between validation and [`execveat_fd`] (SBX-04).
pub fn open_exec_nofollow(path: impl AsRef<Path>) -> io::Result<ExecutableFd> {
    let path = path.as_ref();
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))?;

    // SAFETY: `c_path` is a valid NUL-terminated path string.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid `O_PATH` file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: `libc::stat` is a plain POD struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open descriptor and `st` is writable.
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }

    // `O_PATH | O_NOFOLLOW` opens a symlink itself as an `O_PATH` fd rather than
    // failing with `ELOOP`, so check `S_IFLNK` explicitly to reject symlinks atomically.
    if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to execute symlink: {}", path.display()),
        ));
    }

    #[allow(clippy::unnecessary_cast)]
    Ok(ExecutableFd {
        fd,
        path: path.to_path_buf(),
        is_file: (st.st_mode & libc::S_IFMT) == libc::S_IFREG,
        mode: st.st_mode as u32,
        uid: st.st_uid as u32,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    })
}

/// Execute the already-validated [`ExecutableFd`] directly via Linux
/// `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` so the kernel never re-resolves
/// the executable path after validation (SBX-04).
///
/// Handling of `#!` shebang scripts:
/// - For ELF binaries, `execveat` on the `O_PATH | O_CLOEXEC` descriptor
///   replaces the process image immediately.
/// - For `#!` scripts, Linux rejects `execveat(AT_EMPTY_PATH)` with `ENOENT`
///   when `FD_CLOEXEC` is set because the interpreter needs `/dev/fd/<fd>`.
///   In that case we re-open `/proc/self/fd/<fd>` with `O_RDONLY` (verifying
///   the exact `(st_dev, st_ino)` matches `exec_fd` and confirming the `#!`
///   magic header) and retry `execveat(rd_fd, "", ..., AT_EMPTY_PATH)`,
///   preserving full inode pinning with zero path TOCTOU.
pub fn execveat_fd<S: std::hash::BuildHasher>(
    exec_fd: &ExecutableFd,
    argv0: &str,
    args: &[String],
    env: &HashMap<String, String, S>,
) -> io::Result<()> {
    let mut argv_c: Vec<CString> = Vec::with_capacity(1 + args.len());
    argv_c.push(
        CString::new(argv0)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "argv0 contains NUL"))?,
    );
    for a in args {
        argv_c.push(
            CString::new(a.as_str())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "arg contains NUL"))?,
        );
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let mut env_c: Vec<CString> = Vec::with_capacity(env.len());
    for (k, v) in env {
        let mut entry = String::with_capacity(k.len() + 1 + v.len());
        entry.push_str(k);
        entry.push('=');
        entry.push_str(v);
        env_c.push(
            CString::new(entry)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "env contains NUL"))?,
        );
    }
    let mut env_ptrs: Vec<*const libc::c_char> = env_c.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    #[cfg(target_os = "linux")]
    {
        // Attempt 1: direct `execveat(AT_EMPTY_PATH)` on the pinned `O_PATH | O_CLOEXEC` fd.
        // SAFETY: `exec_fd.fd`, `c""`, `argv_ptrs`, and `env_ptrs` are valid NUL-terminated
        // arguments matching `execveat(2)`.
        let _ = unsafe {
            libc::syscall(
                libc::SYS_execveat,
                exec_fd.fd.as_raw_fd(),
                c"".as_ptr(),
                argv_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        };
        let first_err = io::Error::last_os_error();

        // Attempt 2: `#!` shebang script with `O_CLOEXEC` returns `ENOENT` on Linux.
        // Re-open the exact same pinned inode via `/proc/self/fd/<fd>` without `O_CLOEXEC`,
        // verify `(st_dev, st_ino)` and `#!` header, and retry `execveat(AT_EMPTY_PATH)`.
        if first_err.raw_os_error() == Some(libc::ENOENT) {
            if let Some(script_fd) = reopen_pinned_script_fd(exec_fd) {
                // SAFETY: `script_fd` is a verified `O_RDONLY` fd for the exact pinned inode;
                // `argv_ptrs` and `env_ptrs` remain valid NUL-terminated arrays.
                let _ = unsafe {
                    libc::syscall(
                        libc::SYS_execveat,
                        script_fd.as_raw_fd(),
                        c"".as_ptr(),
                        argv_ptrs.as_ptr(),
                        env_ptrs.as_ptr(),
                        libc::AT_EMPTY_PATH,
                    )
                };
                return Err(io::Error::last_os_error());
            }
        }

        // Attempt 3: kernels older than Linux 3.19 lacking `SYS_execveat` (`ENOSYS`).
        if first_err.raw_os_error() == Some(libc::ENOSYS) {
            return execve_verified_fallback(exec_fd, &argv_ptrs, &env_ptrs);
        }

        Err(first_err)
    }

    #[cfg(not(target_os = "linux"))]
    {
        execve_verified_fallback(exec_fd, &argv_ptrs, &env_ptrs)
    }
}

/// Re-open a pinned `O_PATH` executable fd via `/proc/self/fd/<fd>` as
/// `O_RDONLY` (without `O_CLOEXEC`) ONLY if its `(st_dev, st_ino)` matches
/// `exec_fd` and its first two bytes are `#!`.
#[cfg(target_os = "linux")]
pub(crate) fn reopen_pinned_script_fd(exec_fd: &ExecutableFd) -> Option<OwnedFd> {
    let proc_path = CString::new(format!("/proc/self/fd/{}", exec_fd.fd.as_raw_fd())).ok()?;
    // SAFETY: `proc_path` is a valid NUL-terminated path into procfs.
    let raw = unsafe { libc::open(proc_path.as_ptr(), libc::O_RDONLY) };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a newly opened valid file descriptor.
    let rd_fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: `libc::stat` is a plain POD struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `rd_fd` is a valid descriptor and `st` is writable.
    if unsafe { libc::fstat(rd_fd.as_raw_fd(), &raw mut st) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    if (st.st_dev as u64) != exec_fd.dev || (st.st_ino as u64) != exec_fd.ino {
        return None;
    }

    let mut magic = [0u8; 2];
    // SAFETY: `rd_fd` is readable and `magic` is a valid 2-byte buffer.
    let n = unsafe {
        libc::pread(
            rd_fd.as_raw_fd(),
            magic.as_mut_ptr().cast::<libc::c_void>(),
            magic.len(),
            0,
        )
    };
    if n == 2 && &magic == b"#!" {
        Some(rd_fd)
    } else {
        None
    }
}

pub(crate) fn execve_verified_fallback(
    exec_fd: &ExecutableFd,
    argv_ptrs: &[*const libc::c_char],
    env_ptrs: &[*const libc::c_char],
) -> io::Result<()> {
    let c_path = CString::new(exec_fd.path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))?;
    // SAFETY: `libc::stat` is a plain POD struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid C string and `st` is writable.
    if unsafe { libc::lstat(c_path.as_ptr(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || (st.st_dev as u64) != exec_fd.dev
        || (st.st_ino as u64) != exec_fd.ino
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "executable changed on disk after validation",
        ));
    }
    // SAFETY: `c_path`, `argv_ptrs`, and `env_ptrs` are valid NUL-terminated arrays.
    let _ = unsafe { libc::execve(c_path.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr()) };
    Err(io::Error::last_os_error())
}
