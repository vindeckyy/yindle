//! Process identity (`euid`/`egid`), privilege drop (`setresuid`/`setresgid` +
//! `getresuid`/`getresgid` verification), resource limits (`setrlimit`), process
//! niceness / umask, `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE` / `PT_DENY_ATTACH`,
//! Linux Landlock filesystem and TCP network sandboxing (with `O_NOFOLLOW` on
//! writable and env-derived rule paths), seccomp-BPF network socket confinement
//! (blocking x32 ABI and `io_uring` bypasses), and TOCTOU-free executable pinning.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::nss::name_of_uid;

/// Return the calling process's effective user ID directly via `geteuid(2)`.
///
/// Unlike `/proc/self/status` fallbacks, this works reliably on Linux
/// (including procfs-less containers/chroots), macOS, and BSDs and never
/// returns a sentinel `u32::MAX`.
#[must_use]
pub fn euid() -> u32 {
    // SAFETY: `geteuid(2)` is always safe and infallible on Unix.
    #[allow(clippy::unnecessary_cast)]
    unsafe {
        libc::geteuid() as u32
    }
}

/// Return the calling process's effective group ID directly via `getegid(2)`.
///
/// Unlike `/proc/self/status` fallbacks, this works reliably on Linux
/// (including procfs-less containers/chroots), macOS, and BSDs and never
/// returns a sentinel `u32::MAX`.
#[must_use]
pub fn egid() -> u32 {
    // SAFETY: `getegid(2)` is always safe and infallible on Unix.
    #[allow(clippy::unnecessary_cast)]
    unsafe {
        libc::getegid() as u32
    }
}

/// Return `(euid(), egid())` directly via `geteuid(2)` / `getegid(2)`.
#[must_use]
pub fn current_euid_egid() -> (u32, u32) {
    (euid(), egid())
}

/// Set `PR_SET_NO_NEW_PRIVS` on the calling thread on Linux (prevents privilege
/// escalation via setuid/setgid/file capabilities across `execve`).
///
/// On non-Linux Unix targets without `PR_SET_NO_NEW_PRIVS`, this is a no-op
/// returning `Ok(())`.
pub fn set_no_new_privs() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` has no pointer arguments.
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(())
    }
}

/// Disable core dumps and non-privileged `ptrace` attachment on the current
/// process (`prctl(PR_SET_DUMPABLE, 0, ...)` on Linux, `ptrace(PT_DENY_ATTACH)`
/// on macOS) (CS-05).
pub fn set_non_dumpable() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` takes only plain integer arguments.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `ptrace(PT_DENY_ATTACH, 0, NULL, 0)` is a Darwin-documented
        // hardening request preventing non-root debugger attachment.
        let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Ok(())
    }
}

/// Set the process file creation mask (`umask(2)`) and return the previous mask.
#[must_use]
pub fn set_umask(mask: u32) -> u32 {
    #[allow(
        clippy::unnecessary_cast,
        clippy::cast_possible_truncation,
        clippy::cast_lossless
    )]
    // SAFETY: `umask(2)` always succeeds and has no memory-safety preconditions.
    unsafe {
        libc::umask(mask as libc::mode_t) as u32
    }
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

/// Snapshot of real, effective, and saved user/group IDs used to verify
/// complete permanent privilege drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProcessIds {
    pub(crate) ruid: u32,
    pub(crate) euid: u32,
    pub(crate) suid: u32,
    pub(crate) rgid: u32,
    pub(crate) egid: u32,
    pub(crate) sgid: u32,
}

pub(crate) trait PrivDropOps {
    fn initgroups(&mut self, user: &CStr, gid: u32) -> io::Result<()>;
    fn clear_groups(&mut self) -> io::Result<()>;
    fn setgid(&mut self, gid: u32) -> io::Result<()>;
    fn setuid(&mut self, uid: u32) -> io::Result<()>;
    fn get_process_ids(&self) -> io::Result<ProcessIds>;
    fn no_new_privs(&mut self) -> io::Result<()>;
}

pub(crate) struct OsPrivDropOps;

impl PrivDropOps for OsPrivDropOps {
    fn initgroups(&mut self, user: &CStr, gid: u32) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        let rc = {
            let base = libc::c_int::try_from(gid)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "gid out of range"))?;
            // SAFETY: `user` is a valid NUL-terminated C string.
            unsafe { libc::initgroups(user.as_ptr(), base) }
        };
        #[cfg(not(target_os = "macos"))]
        let rc = {
            // SAFETY: `user` is a valid NUL-terminated C string.
            unsafe { libc::initgroups(user.as_ptr(), gid as libc::gid_t) }
        };
        if rc == 0 {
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
        let g = gid as libc::gid_t;
        #[cfg(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        // SAFETY: `setresgid` sets real, effective, and saved GID atomically.
        let rc = unsafe { libc::setresgid(g, g, g) };
        #[cfg(not(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        // SAFETY: `setgid` takes a plain integer GID.
        let rc = unsafe { libc::setgid(g) };

        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn setuid(&mut self, uid: u32) -> io::Result<()> {
        let u = uid as libc::uid_t;
        #[cfg(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        // SAFETY: `setresuid` sets real, effective, and saved UID atomically.
        let rc = unsafe { libc::setresuid(u, u, u) };
        #[cfg(not(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        // SAFETY: `setuid` permanently drops effective/saved/real UID when root.
        let rc = unsafe { libc::setuid(u) };

        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[allow(clippy::similar_names)]
    fn get_process_ids(&self) -> io::Result<ProcessIds> {
        #[cfg(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        {
            let mut ruid: libc::uid_t = 0;
            let mut euid_v: libc::uid_t = 0;
            let mut suid: libc::uid_t = 0;
            // SAFETY: all three out-pointers are valid writable stack variables.
            if unsafe { libc::getresuid(&raw mut ruid, &raw mut euid_v, &raw mut suid) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut rgid: libc::gid_t = 0;
            let mut egid_v: libc::gid_t = 0;
            let mut sgid: libc::gid_t = 0;
            // SAFETY: all three out-pointers are valid writable stack variables.
            if unsafe { libc::getresgid(&raw mut rgid, &raw mut egid_v, &raw mut sgid) } != 0 {
                return Err(io::Error::last_os_error());
            }
            #[allow(clippy::unnecessary_cast)]
            Ok(ProcessIds {
                ruid: ruid as u32,
                euid: euid_v as u32,
                suid: suid as u32,
                rgid: rgid as u32,
                egid: egid_v as u32,
                sgid: sgid as u32,
            })
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        {
            // SAFETY: `getuid`/`geteuid`/`getgid`/`getegid` always succeed.
            #[allow(clippy::unnecessary_cast)]
            let (ruid, euid_v, rgid, egid_v) = unsafe {
                (
                    libc::getuid() as u32,
                    libc::geteuid() as u32,
                    libc::getgid() as u32,
                    libc::getegid() as u32,
                )
            };
            Ok(ProcessIds {
                ruid,
                euid: euid_v,
                suid: euid_v,
                rgid,
                egid: egid_v,
                sgid: egid_v,
            })
        }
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

    let ids = ops.get_process_ids()?;
    if ids.ruid != uid
        || ids.euid != uid
        || ids.suid != uid
        || ids.rgid != gid
        || ids.egid != gid
        || ids.sgid != gid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "privilege drop verification failed (real/effective/saved ID mismatch)",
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
/// 3. Calls `setresgid(gid, gid, gid)` then `setresuid(uid, uid, uid)` on
///    Linux/BSD (or `setgid`/`setuid` on platforms without `setres*`).
/// 4. Verifies all real, effective, and saved UID/GID values via
///    `getresuid`/`getresgid` (ensuring saved UID/GID cannot retain `0`).
/// 5. Enables `PR_SET_NO_NEW_PRIVS`.
pub fn drop_privileges(uid: u32, gid: u32, username: Option<&str>) -> io::Result<()> {
    drop_privileges_with_ops(uid, gid, username, &mut OsPrivDropOps)
}

pub(crate) fn drop_group_privileges_with_ops<O: PrivDropOps>(
    gid: u32,
    ops: &mut O,
) -> io::Result<()> {
    if gid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to drop group privileges to gid 0 (root group)",
        ));
    }
    ops.clear_groups()?;
    ops.setgid(gid)?;

    let ids = ops.get_process_ids()?;
    if ids.rgid != gid || ids.egid != gid || ids.sgid != gid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "group privilege drop verification failed (real/effective/saved GID mismatch)",
        ));
    }
    Ok(())
}

/// Drop supplementary groups and primary/effective/saved GID to `gid` while
/// retaining the caller's current UID (for `0700` root backends running with
/// non-zero CUPS `Group`, `CRYPTO-15`).
///
/// Order of operations:
/// 1. Rejects `gid == 0`.
/// 2. Clears all supplementary groups via `setgroups(0, NULL)`.
/// 3. Calls `setresgid(gid, gid, gid)` on Linux/BSD (or `setgid(gid)` on macOS).
/// 4. Verifies real, effective, and saved GID match `gid`.
pub fn drop_group_privileges(gid: u32) -> io::Result<()> {
    drop_group_privileges_with_ops(gid, &mut OsPrivDropOps)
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

/// Apply one `rlimit`, clamping against `RLIM_INFINITY` and existing soft/hard
/// limits so unprivileged callers safely lower limits without hitting `EPERM`
/// or inadvertently raising an already-tighter soft limit.
pub(crate) fn apply_one_rlimit(resource: RlimitResource, limit: u64) -> io::Result<()> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `cur` is a valid writable `libc::rlimit`.
    if unsafe { libc::getrlimit(resource, &raw mut cur) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // On macOS `RLIM_INFINITY` is `i64::MAX` (`< u64::MAX`), whereas on Linux it equals `u64::MAX`.
    #[allow(clippy::unnecessary_min_or_max)]
    let clamped_limit = limit.min(libc::RLIM_INFINITY);
    let next_max = if cur.rlim_max == libc::RLIM_INFINITY {
        clamped_limit
    } else {
        clamped_limit.min(cur.rlim_max)
    };
    let next_cur = if cur.rlim_cur == libc::RLIM_INFINITY {
        next_max
    } else {
        next_max.min(cur.rlim_cur)
    };
    let next = libc::rlimit {
        rlim_cur: next_cur,
        rlim_max: next_max,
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
            #[cfg(target_os = "macos")]
            if let Err(err) = apply_one_rlimit(res, v) {
                // On macOS (especially Apple Silicon), processes map hundreds of
                // GiB of virtual guard/dyld-shared-cache space at startup so
                // XNU rejects `RLIMIT_AS` below current virtual size with `EINVAL`.
                if res == libc::RLIMIT_AS && err.raw_os_error() == Some(libc::EINVAL) {
                    continue;
                }
                return Err(err);
            }
            #[cfg(not(target_os = "macos"))]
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
    #[cfg(target_os = "linux")]
    pub(crate) const FILE_ONLY_MASK: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;

    /// Access bits that grant write, create, remove, rename, truncate, or device ioctl rights.
    pub(crate) const WRITE_OR_MODIFY_MASK: u64 = WRITE_FILE
        | REMOVE_DIR
        | REMOVE_FILE
        | MAKE_CHAR
        | MAKE_DIR
        | MAKE_REG
        | MAKE_SOCK
        | MAKE_FIFO
        | MAKE_BLOCK
        | MAKE_SYM
        | REFER
        | TRUNCATE
        | IOCTL_DEV;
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
///
/// Writable rules and non-system / env-derived paths are automatically opened
/// with `O_NOFOLLOW` (rejecting symlinks atomically with `ELOOP`). Use
/// [`LandlockPathRule`] + [`apply_landlock_rules`] when you need explicit
/// per-rule symlink control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockRule {
    /// Directory or file path to grant access beneath.
    pub path: PathBuf,
    /// Bitmask of [`landlock_access`] rights to grant.
    pub access: u64,
}

/// One filesystem hierarchy permission rule with explicit symlink-following
/// control for [`apply_landlock_rules`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockPathRule {
    /// Directory or file path to grant access beneath.
    pub path: PathBuf,
    /// Bitmask of [`landlock_access`] rights to grant.
    pub access: u64,
    /// When `false` (default for writable and env-derived paths), opens `path`
    /// with `O_NOFOLLOW` and rejects symlinks with `ELOOP`. Only set `true`
    /// for fixed distro read-only system symlink targets such as `/lib` or `/bin`.
    pub follow_symlinks: bool,
}

impl LandlockPathRule {
    /// Create a rule that refuses to follow a trailing symlink (`O_NOFOLLOW`).
    #[must_use]
    pub fn nofollow(path: impl Into<PathBuf>, access: u64) -> Self {
        Self {
            path: path.into(),
            access,
            follow_symlinks: false,
        }
    }

    /// Create a rule that permits following a distro symlink (intended ONLY for
    /// fixed read-only system paths such as `/lib` -> `/usr/lib`).
    #[must_use]
    pub fn follow_symlinks(path: impl Into<PathBuf>, access: u64) -> Self {
        Self {
            path: path.into(),
            access,
            follow_symlinks: true,
        }
    }
}

/// Fixed read-only distro system paths that may legitimately be symlinks
/// (e.g. `/lib` -> `/usr/lib`, `/etc/localtime` -> `/usr/share/zoneinfo/...`).
const DISTRO_SYMLINK_RO_PATHS: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/fonts",
    "/etc/ssl",
    "/etc/ssl/certs",
    "/etc/ssl/cert.pem",
    "/etc/ssl/openssl.cnf",
    "/etc/pki",
    "/etc/pki/ca-trust",
    "/etc/pki/tls/certs",
    "/etc/pki/tls/cert.pem",
    "/etc/pki/tls/openssl.cnf",
    "/etc/ca-certificates",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/protocols",
    "/etc/services",
    "/etc/passwd",
    "/etc/group",
    "/etc/papersize",
    "/etc/ghostscript",
    "/etc/foomatic",
    "/etc/ImageMagick-6",
    "/etc/ImageMagick-7",
    "/etc/sane.d",
    "/etc/xdg",
    "/opt",
    "/var/lib/ghostscript",
    "/var/lib/color",
    "/var/lib/colord",
    "/var/lib/cups",
    "/proc/self",
    "/sys/class/usbmisc",
    "/sys/class/usb",
    "/sys/devices",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
];

/// Decide whether a [`LandlockRule`] must be opened with `O_NOFOLLOW`:
/// - Always `true` when `access` includes any write/create/remove/truncate/ioctl bit.
/// - Always `true` for env-derived or non-system paths (everything outside
///   `DISTRO_SYMLINK_RO_PATHS`).
#[must_use]
pub(crate) fn landlock_rule_should_nofollow(path: &Path, access: u64) -> bool {
    if (access & landlock_access::WRITE_OR_MODIFY_MASK) != 0 {
        return true;
    }
    !path
        .to_str()
        .is_some_and(|s| DISTRO_SYMLINK_RO_PATHS.contains(&s))
}

/// Outcome of calling [`apply_landlock`] / [`apply_landlock_with_net`] /
/// [`apply_landlock_rules`].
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

#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttrV1 {
    handled_access_fs: u64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttrV4 {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[cfg(target_os = "linux")]
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Compute the full handled filesystem access bitmask supported by `abi`.
#[cfg(any(target_os = "linux", test))]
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
#[cfg(any(target_os = "linux", test))]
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
/// if Landlock is unavailable or disabled (or on non-Linux targets).
#[must_use]
pub fn landlock_abi_version() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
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
    #[cfg(not(target_os = "linux"))]
    {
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

#[cfg(target_os = "linux")]
pub(crate) fn create_landlock_ruleset(
    handled_fs: u64,
    handled_net: u64,
) -> io::Result<Option<OwnedFd>> {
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
/// Automatically applies `O_NOFOLLOW` (and rejects `S_IFLNK` with `ELOOP`) for
/// all writable rules and all non-system / env-derived rule paths.
pub fn apply_landlock_with_net(
    rules: &[LandlockRule],
    net: NetworkPolicy,
) -> io::Result<LandlockStatus> {
    let path_rules: Vec<LandlockPathRule> = rules
        .iter()
        .map(|r| LandlockPathRule {
            path: r.path.clone(),
            access: r.access,
            follow_symlinks: !landlock_rule_should_nofollow(&r.path, r.access),
        })
        .collect();
    apply_landlock_rules(&path_rules, net)
}

/// Apply a Linux Landlock filesystem (and on ABI >= 4, TCP network) sandbox with
/// explicit per-rule [`LandlockPathRule::follow_symlinks`] control.
///
/// - Rejects any rule path containing `..` or `.` segments (`InvalidInput`, SBX-06).
/// - When `rule.follow_symlinks` is `false` (or `rule.access` grants any write
///   right), opens `rule.path` with `O_PATH | O_NOFOLLOW | O_CLOEXEC` and fails
///   closed with `ELOOP` if `fstat` reveals `S_IFLNK`.
/// - Missing paths in `rules` (`ENOENT`) are skipped so distro-portable rule
///   lists work seamlessly.
pub fn apply_landlock_rules(
    rules: &[LandlockPathRule],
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

    #[cfg(target_os = "linux")]
    {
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
            // Always refuse symlinks on writable rules even if a caller set
            // `follow_symlinks: true` accidentally.
            let nofollow =
                !rule.follow_symlinks || (rule.access & landlock_access::WRITE_OR_MODIFY_MASK) != 0;
            let open_flags =
                libc::O_PATH | libc::O_CLOEXEC | if nofollow { libc::O_NOFOLLOW } else { 0 };
            // SAFETY: `c_path` is a valid NUL-terminated path string.
            let path_raw = unsafe { libc::open(c_path.as_ptr(), open_flags) };
            if path_raw < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    continue;
                }
                return Err(err);
            }
            // SAFETY: `path_raw` is a newly opened `O_PATH` file descriptor.
            let path_fd = unsafe { OwnedFd::from_raw_fd(path_raw) };

            // SAFETY: `libc::stat` is a plain POD struct.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `path_fd` is valid; `st` is a valid writable `stat` buffer.
            if unsafe { libc::fstat(path_fd.as_raw_fd(), &raw mut st) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // `O_PATH | O_NOFOLLOW` opens a symlink itself rather than failing with
            // `ELOOP`, so explicitly reject `S_IFLNK` atomically here.
            if nofollow && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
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

    #[cfg(not(target_os = "linux"))]
    {
        let _ = net;
        Ok(LandlockStatus::Unsupported)
    }
}

// ---------------------------------------------------------------------------
// Seccomp-BPF network socket confinement (SBX-01)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SockFilter {
    pub(crate) code: u16,
    pub(crate) jt: u8,
    pub(crate) jf: u8,
    pub(crate) k: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Parameters describing the target architecture's seccomp-BPF network filter.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct SeccompBpfConfig {
    pub(crate) audit_arch: u32,
    pub(crate) sys_socket: u32,
    pub(crate) af_unix: u32,
    pub(crate) eacces: u32,
    pub(crate) sys_io_uring_setup: u32,
    pub(crate) sys_io_uring_enter: u32,
    pub(crate) sys_io_uring_register: u32,
    pub(crate) deny_x32: bool,
    pub(crate) sys_socketcall: Option<u32>,
    pub(crate) args0_lo_offset: u32,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) const BPF_LD_W_ABS: u16 = 0x20;
#[cfg(any(target_os = "linux", test))]
pub(crate) const BPF_JMP_JEQ_K: u16 = 0x15;
#[cfg(any(target_os = "linux", test))]
pub(crate) const BPF_JMP_JGE_K: u16 = 0x35;
#[cfg(any(target_os = "linux", test))]
pub(crate) const BPF_RET_K: u16 = 0x06;
#[cfg(any(target_os = "linux", test))]
pub(crate) const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
#[cfg(any(target_os = "linux", test))]
pub(crate) const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
#[cfg(any(target_os = "linux", test))]
pub(crate) const X32_SYSCALL_BIT: u32 = 0x4000_0000;
#[cfg(any(target_os = "linux", test))]
pub(crate) const SECCOMP_OFFSET_NR: u32 = 0;
#[cfg(any(target_os = "linux", test))]
pub(crate) const SECCOMP_OFFSET_ARCH: u32 = 4;

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_wraps)]
const fn current_audit_arch() -> Option<u32> {
    #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
    {
        Some(0xC000_003E) // AUDIT_ARCH_X86_64
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        Some(0xC000_00B7) // AUDIT_ARCH_AARCH64
    }
    #[cfg(all(target_arch = "riscv64", target_endian = "little"))]
    {
        Some(0xC000_00F3) // AUDIT_ARCH_RISCV64
    }
    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    {
        Some(0x4000_0028) // AUDIT_ARCH_ARM
    }
    #[cfg(all(target_arch = "loongarch64", target_endian = "little"))]
    {
        Some(0xC000_0102) // AUDIT_ARCH_LOONGARCH64
    }
    #[cfg(all(target_arch = "powerpc64", target_endian = "little"))]
    {
        Some(0xC000_0015) // AUDIT_ARCH_PPC64LE
    }
    #[cfg(all(target_arch = "s390x", target_endian = "big"))]
    {
        Some(0x8000_0016) // AUDIT_ARCH_S390X
    }
    #[cfg(all(target_arch = "x86", target_endian = "little"))]
    {
        Some(0x4000_0003) // AUDIT_ARCH_I386
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_endian = "little"),
        all(target_arch = "riscv64", target_endian = "little"),
        all(target_arch = "arm", target_endian = "little"),
        all(target_arch = "loongarch64", target_endian = "little"),
        all(target_arch = "powerpc64", target_endian = "little"),
        all(target_arch = "s390x", target_endian = "big"),
        all(target_arch = "x86", target_endian = "little"),
    )))]
    {
        None
    }
}

/// Build the Linux seccomp-BPF program that:
/// 1. Denies foreign/compat ABIs (`seccomp_data.arch != audit_arch`).
/// 2. On `x86_64` (`deny_x32 = true`), denies all x32 ABI syscalls
///    (`nr >= 0x4000_0000`, closing the `0x4000_0000 | SYS_socket` bypass).
/// 3. Denies `io_uring_setup`, `io_uring_enter`, and `io_uring_register`
///    (closing the `IORING_OP_SOCKET` bypass on Linux >= 5.19).
/// 4. On architectures with legacy `SYS_socketcall`, denies `SYS_socketcall`.
/// 5. Denies `socket(domain, ...)` with `EACCES` for every address family
///    except `AF_UNIX` (blocking `AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_NETLINK`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_network_seccomp_bpf_for_config(
    cfg: SeccompBpfConfig,
) -> Option<Vec<SockFilter>> {
    let deny = SECCOMP_RET_ERRNO | (cfg.eacces & 0xFFFF);

    // Precompute exact indices of the terminal [DENY] and [ALLOW] instructions.
    // Layout:
    //   [0] LD arch
    //   [1] JEQ audit_arch -> jt=0, jf=DENY
    //   [2] LD nr
    //   [optional] JGE 0x4000_0000 -> jt=DENY, jf=0
    //   [+] JEQ io_uring_setup     -> jt=DENY, jf=0
    //   [+] JEQ io_uring_enter     -> jt=DENY, jf=0
    //   [+] JEQ io_uring_register  -> jt=DENY, jf=0
    //   [optional] JEQ socketcall  -> jt=DENY, jf=0
    //   [+] JEQ sys_socket         -> jt=0, jf=ALLOW
    //   [+] LD args[0]_lo
    //   [+] JEQ af_unix            -> jt=ALLOW, jf=0 (falls through to DENY)
    //   [deny_idx]  RET deny
    //   [allow_idx] RET SECCOMP_RET_ALLOW
    let deny_idx =
        3 + usize::from(cfg.deny_x32) + 3 + usize::from(cfg.sys_socketcall.is_some()) + 3;
    let allow_idx = deny_idx + 1;

    let mut prog = Vec::with_capacity(allow_idx + 1);
    let jump_offset = |cur: usize, target: usize| -> Option<u8> {
        let delta = target.checked_sub(cur.checked_add(1)?)?;
        u8::try_from(delta).ok()
    };

    // [0] Load seccomp_data.arch
    prog.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_OFFSET_ARCH,
    });
    // [1] If arch == expected fall through; else jump to DENY
    let idx = prog.len();
    prog.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: jump_offset(idx, deny_idx)?,
        k: cfg.audit_arch,
    });
    // [2] Load seccomp_data.nr
    prog.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_OFFSET_NR,
    });

    // Optional x86_64 x32 ABI block: reject nr >= 0x4000_0000
    if cfg.deny_x32 {
        let idx = prog.len();
        prog.push(SockFilter {
            code: BPF_JMP_JGE_K,
            jt: jump_offset(idx, deny_idx)?,
            jf: 0,
            k: X32_SYSCALL_BIT,
        });
    }

    // Deny io_uring syscalls (closes IORING_OP_SOCKET bypass)
    for nr in [
        cfg.sys_io_uring_setup,
        cfg.sys_io_uring_enter,
        cfg.sys_io_uring_register,
    ] {
        let idx = prog.len();
        prog.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: jump_offset(idx, deny_idx)?,
            jf: 0,
            k: nr,
        });
    }

    // Optional legacy socketcall block on architectures that have SYS_socketcall
    if let Some(nr) = cfg.sys_socketcall {
        let idx = prog.len();
        prog.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: jump_offset(idx, deny_idx)?,
            jf: 0,
            k: nr,
        });
    }

    // If nr == SYS_socket fall through to domain check; else jump to ALLOW
    let idx = prog.len();
    prog.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: jump_offset(idx, allow_idx)?,
        k: cfg.sys_socket,
    });
    // Load args[0] low 32 bits (socket domain)
    prog.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: cfg.args0_lo_offset,
    });
    // If domain == AF_UNIX jump to ALLOW; else fall through to DENY
    let idx = prog.len();
    prog.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: jump_offset(idx, allow_idx)?,
        jf: 0,
        k: cfg.af_unix,
    });

    debug_assert_eq!(prog.len(), deny_idx);
    // [deny_idx] Deny with EACCES
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: deny,
    });
    debug_assert_eq!(prog.len(), allow_idx);
    // [allow_idx] Allow
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    Some(prog)
}

#[cfg(target_os = "linux")]
fn build_network_seccomp_bpf(audit_arch: u32) -> Option<Vec<SockFilter>> {
    #[cfg(target_endian = "little")]
    const OFFSET_ARGS0_LO: u32 = 16;
    #[cfg(target_endian = "big")]
    const OFFSET_ARGS0_LO: u32 = 20;

    let sys_socket = u32::try_from(libc::SYS_socket).ok()?;
    let af_unix = u32::try_from(libc::AF_UNIX).ok()?;
    let eacces = u32::try_from(libc::EACCES).ok()? & 0xFFFF;
    let sys_io_uring_setup = u32::try_from(libc::SYS_io_uring_setup).ok()?;
    let sys_io_uring_enter = u32::try_from(libc::SYS_io_uring_enter).ok()?;
    let sys_io_uring_register = u32::try_from(libc::SYS_io_uring_register).ok()?;

    let deny_x32 = cfg!(all(target_arch = "x86_64", target_pointer_width = "64"));

    #[cfg(any(target_arch = "x86", target_arch = "powerpc64", target_arch = "s390x"))]
    let sys_socketcall = u32::try_from(libc::SYS_socketcall).ok();
    #[cfg(not(any(target_arch = "x86", target_arch = "powerpc64", target_arch = "s390x")))]
    let sys_socketcall = None;

    build_network_seccomp_bpf_for_config(SeccompBpfConfig {
        audit_arch,
        sys_socket,
        af_unix,
        eacces,
        sys_io_uring_setup,
        sys_io_uring_enter,
        sys_io_uring_register,
        deny_x32,
        sys_socketcall,
        args0_lo_offset: OFFSET_ARGS0_LO,
    })
}

/// Install a seccomp-BPF filter on the calling thread that rejects non-`AF_UNIX`
/// `socket(2)` calls (`AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_NETLINK`, …),
/// `io_uring_*` syscalls, and (on `x86_64`) x32 ABI syscalls with `EACCES`,
/// confining filters and local device backends from network access across all
/// protocols (TCP, UDP, raw) and on kernels with Landlock ABI < 4 (SBX-01).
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
        // a valid classic BPF filter array for the duration of the
        // `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` call.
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
/// (or `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on non-Linux Unix)
/// together with `fstat(2)` metadata captured from that exact inode (SBX-04).
#[derive(Debug)]
pub struct ExecutableFd {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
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

/// Open `path` without following symlinks (`O_PATH | O_NOFOLLOW | O_CLOEXEC` on
/// Linux, `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on non-Linux Unix)
/// and capture its `fstat(2)` metadata atomically from the opened descriptor,
/// eliminating path-swap TOCTOU between validation and [`execveat_fd`] (SBX-04).
pub fn open_exec_nofollow(path: impl AsRef<Path>) -> io::Result<ExecutableFd> {
    let path = path.as_ref();
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))?;

    #[cfg(target_os = "linux")]
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;

    // SAFETY: `c_path` is a valid NUL-terminated path string.
    let raw = unsafe { libc::open(c_path.as_ptr(), flags) };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to execute symlink: {}", path.display()),
            ));
        }
        return Err(err);
    }
    // SAFETY: `raw` is a newly opened valid file descriptor.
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

    #[allow(
        clippy::unnecessary_cast,
        clippy::cast_sign_loss,
        clippy::cast_lossless
    )]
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
/// Rejects empty environment keys or keys containing `'='` or NUL with
/// `InvalidInput`.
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
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "env key must be non-empty and must not contain '=' or NUL",
            ));
        }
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
    #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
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

// ---------------------------------------------------------------------------
// Safe POSIX signaling (`kill_pid` / `kill_process_group`) and child FD wiring
// (`wire_child_fds`) for `#![forbid(unsafe_code)]` callers (BUG-14 / BUG-91)
// ---------------------------------------------------------------------------

/// POSIX `SIGTERM` signal number for [`kill_pid`] / [`kill_process_group`].
pub const SIGTERM: i32 = libc::SIGTERM;
/// POSIX `SIGKILL` signal number for [`kill_pid`] / [`kill_process_group`].
pub const SIGKILL: i32 = libc::SIGKILL;
/// POSIX `SIGINT` signal number for [`kill_pid`] / [`kill_process_group`].
pub const SIGINT: i32 = libc::SIGINT;
/// POSIX `SIGHUP` signal number for [`kill_pid`] / [`kill_process_group`].
pub const SIGHUP: i32 = libc::SIGHUP;

/// Deliver signal `sig` to a single process `pid` via `kill(2)`.
///
/// Strictly rejects `pid <= 1`, `pid > i32::MAX`, and `sig < 0` with
/// `io::ErrorKind::InvalidInput` so `kill(0, ...)`, `kill(-1, ...)`, and
/// `kill(1, ...)` can never fire.
pub fn kill_pid(pid: u32, sig: i32) -> io::Result<()> {
    if pid <= 1 || sig < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to signal unsafe pid {pid} with sig {sig}"),
        ));
    }
    let raw_pid = libc::pid_t::try_from(pid).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("pid {pid} exceeds pid_t::MAX"),
        )
    })?;
    // SAFETY: `raw_pid > 1` and `sig >= 0`; `kill(2)` has no memory-safety preconditions.
    if unsafe { libc::kill(raw_pid, sig as libc::c_int) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Deliver signal `sig` to process group `pgid` via `killpg(2)`.
///
/// Strictly rejects `pgid <= 1`, `pgid > i32::MAX`, and `sig < 0` with
/// `io::ErrorKind::InvalidInput` so `kill(0, ...)` (caller's process group)
/// and `kill(-1, ...)` (broadcast to all processes, which `killpg(1, ...)`
/// triggers on POSIX) can never fire.
pub fn kill_process_group(pgid: u32, sig: i32) -> io::Result<()> {
    if pgid <= 1 || sig < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to signal unsafe process group {pgid} with sig {sig}"),
        ));
    }
    let raw_pgid = libc::pid_t::try_from(pgid).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("pgid {pgid} exceeds pid_t::MAX"),
        )
    })?;
    // SAFETY: `raw_pgid > 1` and `sig >= 0`; `killpg(2)` has no memory-safety preconditions.
    if unsafe { libc::killpg(raw_pgid, sig as libc::c_int) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Duplicate each `(src, dst)` descriptor pair onto exact target descriptor
/// `dst` with `FD_CLOEXEC` cleared on `dst`, resolving any collision where a
/// source descriptor equals another mapping's target descriptor via temporary
/// `fcntl(F_DUPFD_CLOEXEC, max_dst + 1)`.
///
/// Async-signal-safe: performs zero heap allocations and invokes only `fcntl`
/// and `dup2` (retrying `EINTR`).
///
/// SAFETY: caller must ensure all `src` descriptors are live open descriptors,
/// all `dst` descriptors are in `0..RawFd::MAX` and distinct, and `pairs` is
/// invoked in an isolated child process (or on test-owned descriptors).
pub(crate) unsafe fn apply_child_fd_mappings(pairs: &mut [(RawFd, RawFd)]) -> io::Result<()> {
    let mut max_dst: RawFd = 2;
    for &(_, dst) in pairs.iter() {
        if dst > max_dst {
            max_dst = dst;
        }
    }
    // Zero-allocation error construction: `apply_child_fd_mappings` runs inside `pre_exec`.
    let min_temp_fd = max_dst
        .checked_add(1)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;

    // Phase 1: move any source FD that collides with another mapping's target FD
    // to a temporary `FD_CLOEXEC` descriptor strictly above `max_dst`.
    for i in 0..pairs.len() {
        let src = pairs[i].0;
        let collides = pairs
            .iter()
            .enumerate()
            .any(|(j, &(_, dst))| j != i && dst == src);
        if collides {
            // SAFETY: `F_DUPFD_CLOEXEC` duplicates `src` to an unused fd `>= min_temp_fd`
            // with `FD_CLOEXEC` set atomically; async-signal-safe.
            let tmp = unsafe { libc::fcntl(src, libc::F_DUPFD_CLOEXEC, min_temp_fd) };
            if tmp < 0 {
                return Err(io::Error::last_os_error());
            }
            pairs[i].0 = tmp;
        }
    }

    // Phase 2: place every source onto its exact target FD with `FD_CLOEXEC` cleared.
    for &(src, dst) in pairs.iter() {
        if src == dst {
            // `dup2(fd, fd)` is a no-op and preserves `FD_CLOEXEC`; clear it explicitly.
            // SAFETY: `fcntl(F_GETFD/F_SETFD)` on live fd `dst` is async-signal-safe.
            let flags = unsafe { libc::fcntl(dst, libc::F_GETFD) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if (flags & libc::FD_CLOEXEC) != 0
                // SAFETY: clearing `FD_CLOEXEC` on live fd `dst` is async-signal-safe.
                && unsafe { libc::fcntl(dst, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } != 0
            {
                return Err(io::Error::last_os_error());
            }
        } else {
            loop {
                // SAFETY: `dup2` is async-signal-safe and atomically clears `FD_CLOEXEC` on `dst`.
                if unsafe { libc::dup2(src, dst) } >= 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINTR) {
                    return Err(err);
                }
            }
        }
    }

    Ok(())
}

/// Wire exact child file descriptors (e.g. CUPS backchannel fd 3 and
/// sidechannel fd 4) onto `cmd` via a collision-free, async-signal-safe
/// `pre_exec` hook.
///
/// Behavior and invariants:
/// - Validates upfront that all target FDs are in `0..RawFd::MAX` and distinct
///   (returning `InvalidInput` otherwise) and ensures every source [`OwnedFd`]
///   has `FD_CLOEXEC` set in the parent so unrelated threads/spawns never leak it.
/// - Handles arbitrary collisions between source and target FDs (including
///   swap cycles like `(3 -> 4, 4 -> 3)` and chains like `(3 -> 4, 4 -> 5)`)
///   via temporary `fcntl(F_DUPFD_CLOEXEC, ...)` above all target FDs.
/// - Clears `FD_CLOEXEC` on every target FD in the child while keeping source
///   and temporary FDs `FD_CLOEXEC` so they close automatically on `exec`.
/// - `mappings` are moved into `cmd` and closed in the parent when `cmd` is
///   dropped; callers should drop `cmd` promptly after `cmd.spawn()` so pipe
///   write/read ends do not remain open in the parent.
pub fn wire_child_fds(cmd: &mut Command, mappings: Vec<(OwnedFd, RawFd)>) -> io::Result<()> {
    if mappings.is_empty() {
        return Ok(());
    }
    for (i, (src, dst)) in mappings.iter().enumerate() {
        if *dst < 0 || *dst == RawFd::MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("target fd must be in 0..RawFd::MAX (got {dst})"),
            ));
        }
        if mappings[..i].iter().any(|&(_, prev_dst)| prev_dst == *dst) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("duplicate target fd {dst} in wire_child_fds"),
            ));
        }
        if !crate::systemd::set_cloexec(src.as_raw_fd()) {
            return Err(io::Error::last_os_error());
        }
    }

    // Pre-allocate `(src, dst)` scratch buffer in the parent so `pre_exec`
    // performs zero heap allocations (async-signal-safe).
    let mut pairs: Vec<(RawFd, RawFd)> = mappings
        .iter()
        .map(|(src, dst)| (src.as_raw_fd(), *dst))
        .collect();

    // SAFETY: the `pre_exec` closure performs only async-signal-safe `fcntl`
    // and `dup2` syscalls on pre-validated, live `OwnedFd`s owned by the closure.
    unsafe {
        cmd.pre_exec(move || {
            let _keep_alive = &mappings;
            // SAFETY: all `src` FDs in `pairs` remain live via `_keep_alive`,
            // and all `dst` FDs were validated non-negative and distinct above.
            apply_child_fd_mappings(&mut pairs)
        });
    }
    Ok(())
}
