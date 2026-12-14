//! Socket credential/family queries and local interface IP/subnet enumeration
//! via `getifaddrs(3)` (for `@LOCAL` and `@IF(name)` ACL matching).

use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::ptr;
use std::time::Duration;

/// A local network interface address & netmask discovered via `getifaddrs(3)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInterface {
    /// Interface name (e.g. `"lo"`, `"eth0"`, `"wlan0"`).
    pub name: String,
    /// Interface IP address.
    pub addr: IpAddr,
    /// Associated subnet mask, if reported by the kernel.
    pub netmask: Option<IpAddr>,
    /// True if `IFF_LOOPBACK` is set.
    pub is_loopback: bool,
    /// True if `IFF_UP` is set.
    pub is_up: bool,
}

/// Copy a `sockaddr` payload into a fresh, properly aligned `T`.
///
/// `sa` arrives as a `*const sockaddr` (alignment 2), which may be less
/// aligned than `sockaddr_in`/`sockaddr_in6` (alignment 4); casting the
/// pointer and dereferencing it would be UB on an under-aligned address.
/// Copying the bytes into a stack-allocated `T` is always safe instead.
/// Callers must guarantee `sa` points to at least `size_of::<T>()`
/// readable bytes of a valid `T` payload (checked via `sa_family` first).
///
/// SAFETY: `sa` must be non-null and point to a valid `T` value.
unsafe fn read_sockaddr<T>(sa: *const libc::sockaddr) -> T {
    let mut out = std::mem::MaybeUninit::<T>::uninit();
    // SAFETY: `sa` is valid for `size_of::<T>()` bytes per the caller, and
    // the copy targets only `u8` pointers, so no alignment is assumed.
    unsafe {
        std::ptr::copy_nonoverlapping(
            sa.cast::<u8>(),
            out.as_mut_ptr().cast::<u8>(),
            std::mem::size_of::<T>(),
        );
        out.assume_init()
    }
}

/// Convert a `sockaddr` pointer (`AF_INET` or `AF_INET6`) to `IpAddr`.
unsafe fn sockaddr_to_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: `sa` was verified non-null and comes from `getifaddrs(3)`.
    let family = i32::from(unsafe { (*sa).sa_family });
    if family == libc::AF_INET {
        // SAFETY: `AF_INET` guarantees `sa` points to a valid `sockaddr_in`.
        let sin = unsafe { read_sockaddr::<libc::sockaddr_in>(sa) };
        Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
            sin.sin_addr.s_addr,
        ))))
    } else if family == libc::AF_INET6 {
        // SAFETY: `AF_INET6` guarantees `sa` points to a valid `sockaddr_in6`.
        let sin6 = unsafe { read_sockaddr::<libc::sockaddr_in6>(sa) };
        Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
    } else {
        None
    }
}

/// RAII guard for `getifaddrs(3)` list freeing.
struct IfAddrsGuard(*mut libc::ifaddrs);

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `getifaddrs(3)`.
            unsafe {
                libc::freeifaddrs(self.0);
            }
        }
    }
}

/// Enumerate all local IPv4 and IPv6 interface addresses and subnet masks via
/// `getifaddrs(3)`.
#[must_use]
pub fn local_interfaces() -> Vec<LocalInterface> {
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer for `getifaddrs(3)`.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 || head.is_null() {
        return Vec::new();
    }
    let _guard = IfAddrsGuard(head);

    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` walks a valid linked list returned by `getifaddrs(3)`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() {
            // SAFETY: `ifa.ifa_addr` is checked for null inside `sockaddr_to_ip`.
            if let Some(addr) = unsafe { sockaddr_to_ip(ifa.ifa_addr) } {
                // SAFETY: `ifa.ifa_name` is a NUL-terminated kernel interface name.
                let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                // SAFETY: `ifa.ifa_netmask` is checked for null inside `sockaddr_to_ip`.
                let netmask = unsafe { sockaddr_to_ip(ifa.ifa_netmask) };
                let flags = ifa.ifa_flags;
                let is_loopback = (flags & u32::try_from(libc::IFF_LOOPBACK).unwrap_or(0)) != 0;
                let is_up = (flags & u32::try_from(libc::IFF_UP).unwrap_or(0)) != 0;
                out.push(LocalInterface {
                    name,
                    addr,
                    netmask,
                    is_loopback,
                    is_up,
                });
            }
        }
        cur = ifa.ifa_next;
    }
    out
}

/// Validate a `SO_PEERCRED` `getsockopt` result, requiring both `rc == 0`
/// and a full `size_of::<libc::ucred>()` payload so a short read can never
/// fall back to zeroed `uid == 0` (PEER-01).
#[cfg(target_os = "linux")]
pub(crate) const fn parse_peer_cred_result(
    rc: libc::c_int,
    len: libc::socklen_t,
    uc: libc::ucred,
) -> Option<(i32, u32, u32)> {
    if rc == 0 && (len as usize) == std::mem::size_of::<libc::ucred>() {
        Some((uc.pid, uc.uid, uc.gid))
    } else {
        None
    }
}

/// `SO_PEERCRED` (Linux) / `getpeereid` + `LOCAL_PEERPID` (macOS/BSD) on an
/// `AF_UNIX` stream socket — the `(pid, uid, gid)` of the connected peer, the
/// `cupsdAuthorize`/`PeerCred` path that lets local clients authenticate as
/// their real user without a password.
/// Returns `None` when the socket is not `AF_UNIX`, `getsockopt`/`getpeereid`
/// fails, or the kernel returns a truncated credential payload.
#[must_use]
pub fn peer_cred(fd: RawFd) -> Option<(i32, u32, u32)> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `ucred` is a plain POD; all-zero is a valid bit pattern.
        let mut uc: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>())
            .unwrap_or(libc::socklen_t::MAX);
        // SAFETY: `uc`/`len` are valid out-params; `fd` may be any fd.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut uc).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        parse_peer_cred_result(rc, len, uc)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: `uid` and `gid` are valid writable out-parameters for `getpeereid`.
        if unsafe { libc::getpeereid(fd, &raw mut uid, &raw mut gid) } != 0 {
            return None;
        }
        #[cfg(target_os = "macos")]
        let pid = {
            let mut p: libc::pid_t = 0;
            let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::pid_t>())
                .unwrap_or(libc::socklen_t::MAX);
            // SAFETY: `p` and `len` are valid out-parameters for `LOCAL_PEERPID`.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERPID,
                    (&raw mut p).cast::<libc::c_void>(),
                    &raw mut len,
                )
            };
            if rc == 0 && (len as usize) == std::mem::size_of::<libc::pid_t>() {
                p
            } else {
                0
            }
        };
        #[cfg(not(target_os = "macos"))]
        let pid: i32 = 0;
        #[allow(clippy::unnecessary_cast)]
        Some((pid as i32, uid as u32, gid as u32))
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        let _ = fd;
        None
    }
}

/// `getsockname(2)` `sa_family` for an fd — `AF_UNIX` vs `AF_INET`/`AF_INET6`.
/// Returns the family constant, or `-1` on error.
#[must_use]
pub fn socket_family(fd: RawFd) -> i32 {
    // SAFETY: `sockaddr_storage` is a plain POD; all-zero is a valid pattern.
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_storage>())
        .unwrap_or(libc::socklen_t::MAX);
    // SAFETY: `ss`/`len` are valid out-params; `fd` may be any fd.
    let rc = unsafe { libc::getsockname(fd, (&raw mut ss).cast::<libc::sockaddr>(), &raw mut len) };
    if rc == 0 {
        i32::from(ss.ss_family)
    } else {
        -1
    }
}

/// Query `IPV6_V6ONLY` via `getsockopt(2)` on a socket file descriptor
/// (`CRYPTO-06` / `BUG-24`).
///
/// Returns `Some(true)` if the socket is IPv6-only (`IPV6_V6ONLY != 0`),
/// `Some(false)` if dual-stack (`IPV6_V6ONLY == 0`), or `None` if `fd` is
/// invalid, not an IPv6 socket, or the kernel rejects the query.
#[must_use]
pub fn socket_ipv6_v6only(fd: RawFd) -> Option<bool> {
    if fd < 0 {
        return None;
    }
    let mut val: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .unwrap_or(libc::socklen_t::MAX);
    // SAFETY: `val` and `len` are valid writable out-parameters for `getsockopt(2)`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            (&raw mut val).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc == 0 && (len as usize) == std::mem::size_of::<libc::c_int>() {
        Some(val != 0)
    } else {
        None
    }
}

/// Maximum usable byte length of a filesystem Unix domain socket path
/// (`sizeof(sockaddr_un.sun_path) - 1`, excluding trailing NUL) (`BUG-112`).
///
/// Returns `107` on Linux and `103` on macOS/BSD.
#[must_use]
pub const fn max_sun_path() -> usize {
    // SAFETY: `sun_path` is a fixed-size byte array field of `libc::sockaddr_un`;
    // `size_of_val` on a zeroed POD value inspects only its compile-time type size.
    let probe: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    std::mem::size_of_val(&probe.sun_path).saturating_sub(1)
}

/// Apply `SO_RCVTIMEO` and `SO_SNDTIMEO` to a socket file descriptor (`BUG-45`).
///
/// Rejects zero durations (`InvalidInput`) so a non-zero sub-microsecond
/// duration never collapses to an infinite kernel timeout (`{0, 0}`).
/// Returns `ENOTSOCK` when `fd` is not a socket (e.g. a pipe or regular file).
pub fn set_socket_timeouts(fd: RawFd, timeout: Duration) -> io::Result<()> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid negative file descriptor",
        ));
    }
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket timeout must be non-zero",
        ));
    }
    // `time_t` / `suseconds_t` are deprecated aliases on musl until libc flips
    // them to 64-bit (rust-lang/libc#1848). Release builds deny warnings, so
    // silence just these names. Width is unchanged: `i64` on 64-bit Linux,
    // `i32` `suseconds_t` on macOS and 32-bit.
    #[allow(deprecated)]
    let secs = libc::time_t::try_from(timeout.as_secs()).unwrap_or(libc::time_t::MAX);
    #[allow(deprecated, clippy::unnecessary_fallible_conversions)]
    let mut micros = libc::suseconds_t::try_from(timeout.subsec_micros()).unwrap_or(0);
    if secs == 0 && micros == 0 {
        micros = 1;
    }
    let tv = libc::timeval {
        tv_sec: secs,
        tv_usec: micros,
    };
    let tv_len = libc::socklen_t::try_from(std::mem::size_of::<libc::timeval>())
        .unwrap_or(libc::socklen_t::MAX);
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: `tv` is an initialized `libc::timeval` and `tv_len` matches its size.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&raw const tv).cast::<libc::c_void>(),
                tv_len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_to_ip_rejects_null() {
        // SAFETY: null is the input under test; the function checks for it first.
        assert!(unsafe { sockaddr_to_ip(ptr::null()) }.is_none());
    }

    #[test]
    fn max_sun_path_matches_platform_limit() {
        let max_len = max_sun_path();
        #[cfg(target_os = "linux")]
        assert_eq!(max_len, 107);
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        assert_eq!(max_len, 103);
        assert!((90..=255).contains(&max_len));
    }

    #[test]
    fn socket_ipv6_v6only_reports_v6_and_rejects_invalid_fd() {
        use std::os::fd::AsRawFd;
        assert_eq!(socket_ipv6_v6only(-1), None);
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(socket_ipv6_v6only(v4.as_raw_fd()), None);
        if let Ok(v6) = std::net::TcpListener::bind("[::1]:0") {
            assert!(socket_ipv6_v6only(v6.as_raw_fd()).is_some());
        }
    }
}
