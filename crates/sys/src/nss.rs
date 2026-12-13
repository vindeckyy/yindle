//! Reentrant NSS lookups (`getgrnam_r`, `getpwnam_r`, `getpwuid_r`,
//! `getgrgid_r`, `getgrouplist`), UID-consistent identity resolution, and
//! hardened shadow password verification (`getspnam_r` + dynamically resolved
//! `crypt_r`).

use std::ffi::{CStr, CString};
use std::fmt;
use std::io;
use std::ops::Deref;
use std::ptr;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, OnceLock};
#[cfg(any(target_os = "linux", test))]
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

/// Initial scratch buffer size for reentrant `*_r` NSS calls.
const INITIAL_BUF_LEN: usize = 1024;
/// Upper bound on dynamic `ERANGE` buffer growth (4 MiB).
const MAX_BUF_LEN: usize = 4 * 1024 * 1024;
/// Size of our heap-allocated `crypt_data` workspace in `u64` words (256 KiB).
/// Comfortably exceeds glibc (~131 KiB), libxcrypt (32 KiB), and musl (260 B).
const CRYPT_DATA_WORDS: usize = 32_768;
/// Maximum permitted username / group name length (NSS-02 / PAM-USER-01).
pub const MAX_USERNAME_LEN: usize = 256;
/// Earliest plausible UTC day number since 1970-01-01 (2000-01-01 = day 10,957).
/// Clocks before this (including pre-epoch or 1970 RTC-loss) fail closed on
/// shadow expiry checks (NSS-05).
const MIN_SANE_EPOCH_DAYS: i64 = 10_957;

/// Fallback SHA-512 crypt setting used when `crypt_gensalt_rn` is unavailable
/// or rejects all host-configured prefixes.
#[cfg(target_os = "linux")]
const DUMMY_SHADOW_HASH: &CStr = c"$6$yindledummy00001$5nQ8xK2vR9mL4pW7jT1yC6bH3fD0sA8eG2kN5uV9wX1zM4qP7rS0tB3vY6nJ8cL2mK5pQ8rT1wX4yZ7aB0cD1eF/";

/// Validate a username before passing it to NSS (`getpwnam_r`/`getspnam_r`) or
/// PAM (`pam_start`) (NSS-02 / PAM-USER-01).
///
/// Rules:
/// - Non-empty and at most [`MAX_USERNAME_LEN`] (256) bytes.
/// - Only ASCII `[A-Za-z0-9._-]` characters (rejects all C0/C1 control chars
///   including CR, LF, NUL, DEL, whitespace, `:`, `/`, `+`, etc.).
/// - Must not start with `+` or `-` (prevents `nss_compat` NIS include tokens
///   and CLI option confusion).
#[must_use]
pub fn is_valid_username(user: &str) -> bool {
    let bytes = user.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_USERNAME_LEN {
        return false;
    }
    if matches!(bytes[0], b'+' | b'-') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate a group name before calling `getgrnam_r`: non-empty, <= 256 bytes,
/// no leading `+`/`-`, and no C0/C1 control characters (including CR/LF/NUL).
fn is_valid_group_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_USERNAME_LEN {
        return false;
    }
    if name.starts_with('+') || name.starts_with('-') {
        return false;
    }
    !name.chars().any(char::is_control)
}

/// Clear thread-local `errno` immediately before invoking a reentrant `*_r`
/// NSS call so [`is_erange`] never observes a stale `ERANGE` (NSS-06).
pub(crate) fn clear_errno() {
    #[cfg(target_os = "linux")]
    // SAFETY: `__errno_location` returns a valid thread-local pointer to `errno`
    // on both glibc and musl Linux targets.
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    // SAFETY: `__error` returns a valid thread-local pointer to `errno`.
    unsafe {
        *libc::__error() = 0;
    }
}

/// Verify that an NSS-returned C string pointer is non-null and matches
/// `expected` byte-for-byte (NSS-03).
pub(crate) unsafe fn nss_name_matches(expected: &CStr, returned: *const libc::c_char) -> bool {
    if returned.is_null() {
        return false;
    }
    // SAFETY: caller guarantees `returned` is a valid NUL-terminated string when non-null.
    unsafe { CStr::from_ptr(returned) }.to_bytes() == expected.to_bytes()
}

/// Function signature of `crypt_r(3)`.
type CryptRFn = unsafe extern "C" fn(
    key: *const libc::c_char,
    salt: *const libc::c_char,
    data: *mut libc::c_void,
) -> *mut libc::c_char;

/// Function signature of libxcrypt `crypt_gensalt_rn(3)`.
#[cfg(target_os = "linux")]
pub(crate) type CryptGensaltRnFn = unsafe extern "C" fn(
    prefix: *const libc::c_char,
    count: libc::c_ulong,
    rbytes: *const libc::c_char,
    nrbytes: libc::c_int,
    output: *mut libc::c_char,
    output_size: libc::c_int,
) -> *mut libc::c_char;

/// Cached dynamic lookup result for `crypt_r` (only caches successful loads).
/// The `dlopen` handle is intentionally leaked for process lifetime so the
/// resolved function pointer remains valid across all threads.
static CRYPT_R_SYM: OnceLock<CryptRFn> = OnceLock::new();
static CRYPT_R_LOCK: Mutex<()> = Mutex::new(());

/// Versioned libcrypt shared-object candidates only (NSS-07: never probe
/// unversioned `libcrypt.so`).
const VERSIONED_LIBCRYPT: &[&CStr] = &[c"libcrypt.so.2", c"libcrypt.so.1"];

/// On musl, `crypt_r` lives inside libc itself with no standalone `libcrypt.so.*`.
/// On glibc, reject ambient `RTLD_DEFAULT` and load only versioned `libcrypt.so.*`.
const ALLOW_RTLD_DEFAULT_LIBCRYPT: bool = cfg!(target_env = "musl");

/// Resolve `sym_name` by probing each versioned library in `candidates` via
/// `dlopen`. Falls back to `RTLD_DEFAULT` only when `allow_default_fallback` is
/// explicitly `true` (e.g., musl where `crypt_r` is built into libc).
pub(crate) fn resolve_sym_dynamic(
    candidates: &[&CStr],
    sym_name: &CStr,
    allow_default_fallback: bool,
) -> Option<*mut libc::c_void> {
    for lib in candidates {
        // SAFETY: `lib` and `sym_name` are valid NUL-terminated C strings.
        // On success, the library handle is intentionally retained for the
        // lifetime of the process so the returned symbol pointer stays valid.
        unsafe {
            let handle = libc::dlopen(lib.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
            if handle.is_null() {
                continue;
            }
            let ptr = libc::dlsym(handle, sym_name.as_ptr());
            if !ptr.is_null() {
                return Some(ptr);
            }
            libc::dlclose(handle);
        }
    }

    if !allow_default_fallback {
        return None;
    }

    // Fallback for musl / static libc where the symbol lives in libc itself.
    // SAFETY: `RTLD_DEFAULT` and `sym_name` are valid arguments to `dlsym`.
    let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, sym_name.as_ptr()) };
    if ptr.is_null() {
        None
    } else {
        Some(ptr)
    }
}

/// Resolve `crypt_r` dynamically at runtime without linking a hardcoded soname.
/// Search order: `libcrypt.so.2` -> `libcrypt.so.1` (plus `RTLD_DEFAULT` on musl).
/// Only successful resolutions are cached so transient `dlopen` errors recover.
pub(crate) fn resolve_crypt_r() -> Option<CryptRFn> {
    if let Some(&f) = CRYPT_R_SYM.get() {
        return Some(f);
    }
    let _guard = CRYPT_R_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(&f) = CRYPT_R_SYM.get() {
        return Some(f);
    }
    let ptr = resolve_sym_dynamic(VERSIONED_LIBCRYPT, c"crypt_r", ALLOW_RTLD_DEFAULT_LIBCRYPT)?;
    // SAFETY: `crypt_r` matches the C ABI signature `CryptRFn`.
    let f = unsafe { std::mem::transmute::<*mut libc::c_void, CryptRFn>(ptr) };
    let _ = CRYPT_R_SYM.set(f);
    Some(f)
}

#[cfg(target_os = "linux")]
pub(crate) fn resolve_crypt_gensalt_rn() -> Option<CryptGensaltRnFn> {
    let ptr = resolve_sym_dynamic(
        VERSIONED_LIBCRYPT,
        c"crypt_gensalt_rn",
        ALLOW_RTLD_DEFAULT_LIBCRYPT,
    )?;
    // SAFETY: `crypt_gensalt_rn` matches the C ABI signature `CryptGensaltRnFn`.
    Some(unsafe { std::mem::transmute::<*mut libc::c_void, CryptGensaltRnFn>(ptr) })
}

/// Zeroize a byte slice using volatile writes so the compiler cannot elide it.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf {
        // SAFETY: `b` is a valid, aligned, mutable reference to a `u8`.
        unsafe {
            ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Zeroize a `Vec<u8>` including all spare capacity (`0..capacity`) without
/// reallocating (CS-08).
pub fn zeroize_vec(buf: &mut Vec<u8>) {
    let cap = buf.capacity();
    if cap > 0 {
        // Resize up to existing capacity (never reallocates) so spare tail bytes
        // are also scrubbed with volatile zero writes.
        buf.resize(cap, 0);
        zeroize_bytes(buf.as_mut_slice());
    }
    buf.clear();
}

/// Zeroize a `String`'s entire backing allocation (including spare capacity)
/// without reallocating (CS-08).
pub fn zeroize_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    zeroize_vec(&mut bytes);
}

/// Zeroize a `u64` slice using volatile writes.
fn zeroize_words(buf: &mut [u64]) {
    for w in buf {
        // SAFETY: `w` is a valid, aligned, mutable reference to a `u64`.
        unsafe {
            ptr::write_volatile(w, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Owned string whose entire heap buffer (including spare capacity) is scrubbed
/// with volatile zero writes on drop (CS-08).
pub struct ZeroizingString(String);

impl ZeroizingString {
    /// Wrap a `String` so its backing buffer is scrubbed on drop.
    #[must_use]
    pub const fn new(s: String) -> Self {
        Self(s)
    }

    /// Borrow the underlying string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingString(<redacted>)")
    }
}

impl Deref for ZeroizingString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        zeroize_string(&mut self.0);
    }
}

/// Owned C string whose heap allocation (including spare capacity) is scrubbed
/// with volatile zero writes before deallocation.
pub(crate) struct ZeroizingCString(pub(crate) Option<CString>);

impl ZeroizingCString {
    pub(crate) fn new(s: &str) -> Option<Self> {
        CString::new(s).ok().map(|c| Self(Some(c)))
    }

    pub(crate) fn as_c_str(&self) -> &CStr {
        self.0.as_deref().unwrap_or(c"")
    }

    #[cfg(test)]
    pub(crate) fn into_zeroized_bytes(mut self) -> Vec<u8> {
        match self.0.take() {
            Some(c) => {
                let mut bytes = c.into_bytes_with_nul();
                let len = bytes.len();
                zeroize_vec(&mut bytes);
                // Re-expose zeroed length for test assertion without reallocating.
                bytes.resize(len, 0);
                bytes
            }
            None => Vec::new(),
        }
    }
}

impl Drop for ZeroizingCString {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            let mut bytes = c.into_bytes_with_nul();
            zeroize_vec(&mut bytes);
        }
    }
}

/// Constant-time byte-slice equality check (evaluates every byte even when
/// lengths differ, avoiding early-exit timing side channels).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= usize::from(ba ^ bb);
    }
    std::hint::black_box(diff) == 0
}

/// Compute a password hash using dynamically resolved reentrant `crypt_r`.
///
/// Returns `None` if `crypt_r` is unavailable, inputs contain interior NULs,
/// or `crypt_r` rejects the setting/salt (returns `NULL` or an error token
/// starting with `*`).
#[must_use]
pub fn crypt_r_hash(password: &str, setting: &str) -> Option<String> {
    let crypt_fn = resolve_crypt_r()?;
    let c_pass = ZeroizingCString::new(password)?;
    let c_salt = ZeroizingCString::new(setting)?;
    crypt_r_cstr(crypt_fn, c_pass.as_c_str(), c_salt.as_c_str()).map(|z| z.to_owned())
}

pub(crate) fn crypt_r_cstr(
    crypt_fn: CryptRFn,
    c_pass: &CStr,
    c_salt: &CStr,
) -> Option<ZeroizingString> {
    // Heap-allocate zeroed, 8-byte aligned storage for `struct crypt_data`
    // (`initialized == 0` in all implementations).
    let mut data: Vec<u64> = vec![0u64; CRYPT_DATA_WORDS];
    // SAFETY: `c_pass` and `c_salt` are NUL-terminated C strings; `data` is a
    // zeroed, 8-byte-aligned 256 KiB buffer larger than `struct crypt_data` on
    // glibc, libxcrypt, and musl; `crypt_fn` is the resolved `crypt_r` symbol.
    let res = unsafe {
        let ptr = crypt_fn(
            c_pass.as_ptr(),
            c_salt.as_ptr(),
            data.as_mut_ptr().cast::<libc::c_void>(),
        );
        if ptr.is_null() {
            None
        } else {
            let mut s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
            // libxcrypt returns "*0" or "*1" on malformed salt rather than NULL.
            if s.is_empty() || s.starts_with('*') {
                zeroize_string(&mut s);
                None
            } else {
                Some(ZeroizingString::new(s))
            }
        }
    };
    zeroize_words(&mut data);
    res
}

/// Check if an error code / `errno` indicates `ERANGE`.
pub(crate) fn is_erange(rc: libc::c_int) -> bool {
    rc == libc::ERANGE
        || (rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ERANGE))
}

/// Look up a group id by name using reentrant `getgrnam_r` with dynamic
/// `ERANGE` buffer growth.
///
/// Returns `None` if the group does not exist, fails validation, or lookup fails.
#[must_use]
pub fn gid_of(name: &str) -> Option<u32> {
    gid_of_with_buf(name, INITIAL_BUF_LEN)
}

pub(crate) fn gid_of_with_buf(name: &str, initial_buf_len: usize) -> Option<u32> {
    if !is_valid_group_name(name) {
        return None;
    }
    let c = CString::new(name).ok()?;
    let mut buf_len = initial_buf_len.max(1);
    loop {
        let mut buf = vec![0u8; buf_len];
        // SAFETY: `libc::group` is a plain C POD struct.
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = ptr::null_mut();
        clear_errno();
        // SAFETY: `c` is a valid C string; `grp`, `buf`, and `result` are valid
        // caller-owned out-parameters for `getgrnam_r`.
        let rc = unsafe {
            libc::getgrnam_r(
                c.as_ptr(),
                &raw mut grp,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &raw mut result,
            )
        };
        if rc == 0 {
            if result.is_null() {
                return None;
            }
            // SAFETY: `getgrnam_r` succeeded with non-null `result`.
            if !unsafe { nss_name_matches(&c, grp.gr_name) } {
                return None;
            }
            return Some(grp.gr_gid);
        }
        if is_erange(rc) && buf_len < MAX_BUF_LEN {
            buf_len = (buf_len.saturating_mul(2)).min(MAX_BUF_LEN);
            continue;
        }
        return None;
    }
}

/// Look up a group name by id using reentrant `getgrgid_r` with dynamic
/// `ERANGE` buffer growth.
#[must_use]
pub fn group_name_of_gid(gid: u32) -> Option<String> {
    group_name_of_gid_with_buf(gid, INITIAL_BUF_LEN)
}

pub(crate) fn group_name_of_gid_with_buf(gid: u32, initial_buf_len: usize) -> Option<String> {
    let mut buf_len = initial_buf_len.max(1);
    loop {
        let mut buf = vec![0u8; buf_len];
        // SAFETY: `libc::group` is a plain C POD struct.
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = ptr::null_mut();
        clear_errno();
        // SAFETY: `grp`, `buf`, and `result` are valid caller-owned buffers for `getgrgid_r`.
        let rc = unsafe {
            libc::getgrgid_r(
                gid,
                &raw mut grp,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &raw mut result,
            )
        };
        if rc == 0 {
            if result.is_null() || grp.gr_name.is_null() || grp.gr_gid != gid {
                return None;
            }
            // SAFETY: `getgrgid_r` succeeded with non-null `result`, so `grp.gr_name`
            // points to a valid NUL-terminated string inside `buf`.
            return Some(unsafe { CStr::from_ptr(grp.gr_name).to_string_lossy().into_owned() });
        }
        if is_erange(rc) && buf_len < MAX_BUF_LEN {
            buf_len = (buf_len.saturating_mul(2)).min(MAX_BUF_LEN);
            continue;
        }
        return None;
    }
}

/// Look up `(uid, gid)` for a username using reentrant `getpwnam_r`,
/// verifying username syntax (NSS-02) and returned `pw_name` match (NSS-03).
pub(crate) fn passwd_ids_of_with_buf(name: &str, initial_buf_len: usize) -> Option<(u32, u32)> {
    if !is_valid_username(name) {
        return None;
    }
    let c = CString::new(name).ok()?;
    let mut buf_len = initial_buf_len.max(1);
    loop {
        let mut buf = vec![0u8; buf_len];
        // SAFETY: `libc::passwd` is a plain C POD struct.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = ptr::null_mut();
        clear_errno();
        // SAFETY: `c` is a valid C string; `pwd`, `buf`, and `result` are valid
        // caller-owned out-parameters for `getpwnam_r`.
        let rc = unsafe {
            libc::getpwnam_r(
                c.as_ptr(),
                &raw mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &raw mut result,
            )
        };
        if rc == 0 {
            if result.is_null() {
                return None;
            }
            // SAFETY: `getpwnam_r` succeeded with non-null `result`.
            if !unsafe { nss_name_matches(&c, pwd.pw_name) } {
                return None;
            }
            return Some((pwd.pw_uid, pwd.pw_gid));
        }
        if is_erange(rc) && buf_len < MAX_BUF_LEN {
            buf_len = (buf_len.saturating_mul(2)).min(MAX_BUF_LEN);
            continue;
        }
        return None;
    }
}

/// Look up `(name, primary_gid)` by UID using reentrant `getpwuid_r`, verifying
/// `pwd.pw_uid == uid`.
pub(crate) fn passwd_by_uid_with_buf(uid: u32, initial_buf_len: usize) -> Option<(String, u32)> {
    let mut buf_len = initial_buf_len.max(1);
    loop {
        let mut buf = vec![0u8; buf_len];
        // SAFETY: `libc::passwd` is a plain C POD struct.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = ptr::null_mut();
        clear_errno();
        // SAFETY: `pwd`, `buf`, and `result` are valid caller-owned buffers for `getpwuid_r`.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &raw mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &raw mut result,
            )
        };
        if rc == 0 {
            if result.is_null() || pwd.pw_name.is_null() || pwd.pw_uid != uid {
                return None;
            }
            // SAFETY: `getpwuid_r` succeeded with non-null `result`, so `pwd.pw_name`
            // points to a valid NUL-terminated string inside `buf`.
            let name = unsafe { CStr::from_ptr(pwd.pw_name).to_string_lossy().into_owned() };
            return Some((name, pwd.pw_gid));
        }
        if is_erange(rc) && buf_len < MAX_BUF_LEN {
            buf_len = (buf_len.saturating_mul(2)).min(MAX_BUF_LEN);
            continue;
        }
        return None;
    }
}

/// Look up a user id by name using reentrant `getpwnam_r` with dynamic
/// `ERANGE` buffer growth.
///
/// Returns `None` if the user does not exist or lookup fails.
#[must_use]
pub fn uid_of(name: &str) -> Option<u32> {
    passwd_ids_of_with_buf(name, INITIAL_BUF_LEN).map(|(uid, _)| uid)
}

/// Look up a user's primary group id by username using reentrant `getpwnam_r`.
#[must_use]
pub fn user_primary_gid(name: &str) -> Option<u32> {
    passwd_ids_of_with_buf(name, INITIAL_BUF_LEN).map(|(_, gid)| gid)
}

/// Look up a user name by id using reentrant `getpwuid_r` with dynamic
/// `ERANGE` buffer growth.
#[must_use]
pub fn name_of_uid(uid: u32) -> Option<String> {
    name_of_uid_with_buf(uid, INITIAL_BUF_LEN)
}

pub(crate) fn name_of_uid_with_buf(uid: u32, initial_buf_len: usize) -> Option<String> {
    passwd_by_uid_with_buf(uid, initial_buf_len).map(|(name, _)| name)
}

/// Resolved, round-trip-verified NSS user identity carrying `(name, uid, gid, groups)`
/// so callers never perform decoupled name-only re-lookups (NSS-04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUser {
    /// Canonical username.
    pub name: String,
    /// Numeric UID verified to round-trip to `name`.
    pub uid: u32,
    /// Primary GID for `uid`.
    pub gid: u32,
    /// Group names for `(name, gid)`.
    pub groups: Vec<String>,
}

/// Resolve group names for an already-validated `(user, primary_gid)` pair
/// via `getgrouplist` + `getgrgid_r`.
pub(crate) fn groups_for_user_gid(
    user: &str,
    primary_gid: u32,
    initial_cap: libc::c_int,
) -> Vec<String> {
    #[cfg(target_os = "macos")]
    type GroupListGid = libc::c_int;
    #[cfg(not(target_os = "macos"))]
    type GroupListGid = libc::gid_t;

    let Ok(c) = CString::new(user) else {
        return Vec::new();
    };
    // Always pass at least 1 slot: macOS `getgrouplist(3)` treats `ngroups == 0`
    // as returning 0 instead of `-1` (overflow), whereas `>= 1` triggers growth.
    let mut ngroups: libc::c_int = initial_cap.max(1);
    let mut gids = vec![0 as GroupListGid; usize::try_from(ngroups).unwrap_or(0)];

    #[allow(clippy::cast_possible_wrap, clippy::unnecessary_cast)]
    let base_gid = primary_gid as GroupListGid;

    // Retry if the user belongs to more groups than the current capacity.
    // Note: glibc sets `*ngroups` to the required size on `-1`, whereas macOS/Darwin
    // may leave `*ngroups` unchanged when the buffer is too small, so double capacity
    // whenever `count <= ngroups`.
    for _ in 0..12 {
        let mut count = ngroups;
        // SAFETY: `c` is a valid C string; `gids` has room for `count` entries.
        let rc =
            unsafe { libc::getgrouplist(c.as_ptr(), base_gid, gids.as_mut_ptr(), &raw mut count) };
        if rc >= 0 {
            let n = usize::try_from(count.max(0)).unwrap_or(0).min(gids.len());
            gids.truncate(n);
            #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
            return gids
                .into_iter()
                .filter_map(|g| group_name_of_gid(g as u32))
                .collect();
        }
        let next_cap = if count > ngroups {
            count
        } else {
            ngroups.max(16).saturating_mul(2)
        };
        if next_cap <= ngroups || next_cap > 65_536 {
            return Vec::new();
        }
        ngroups = next_cap;
        gids.resize(usize::try_from(ngroups).unwrap_or(0), 0);
    }
    Vec::new()
}

/// Resolve a username to a consistent [`ResolvedUser`] verifying the
/// `name -> (uid, gid) -> name` round-trip and verifying `(uid, gid)` remains
/// unchanged after group resolution (NSS-04).
#[must_use]
pub fn resolve_user_by_name(user: &str) -> Option<ResolvedUser> {
    resolve_user_by_name_with_ops(
        user,
        |u| passwd_ids_of_with_buf(u, INITIAL_BUF_LEN),
        |uid| passwd_by_uid_with_buf(uid, INITIAL_BUF_LEN),
        |u, gid| groups_for_user_gid(u, gid, 16),
    )
}

pub(crate) fn resolve_user_by_name_with_ops<FByName, FByUid, FGroups>(
    user: &str,
    by_name: FByName,
    by_uid: FByUid,
    groups_fn: FGroups,
) -> Option<ResolvedUser>
where
    FByName: Fn(&str) -> Option<(u32, u32)>,
    FByUid: Fn(u32) -> Option<(String, u32)>,
    FGroups: Fn(&str, u32) -> Vec<String>,
{
    if !is_valid_username(user) {
        return None;
    }
    let (uid, gid) = by_name(user)?;
    let (rt_name, rt_gid) = by_uid(uid)?;
    if rt_name != user || rt_gid != gid {
        return None;
    }
    let groups = groups_fn(user, gid);
    // Confirm the mapping did not shift mid-lookup (e.g. account recreated).
    if by_name(user) != Some((uid, gid)) {
        return None;
    }
    Some(ResolvedUser {
        name: rt_name,
        uid,
        gid,
        groups,
    })
}

/// Resolve a numeric UID (e.g. from `SO_PEERCRED`) to a consistent
/// [`ResolvedUser`], verifying the `uid -> (name, gid) -> (uid, gid)`
/// round-trip before returning groups (NSS-04).
#[must_use]
pub fn resolve_user_by_uid(uid: u32) -> Option<ResolvedUser> {
    resolve_user_by_uid_with_ops(
        uid,
        |id| passwd_by_uid_with_buf(id, INITIAL_BUF_LEN),
        |name| passwd_ids_of_with_buf(name, INITIAL_BUF_LEN),
        |u, gid| groups_for_user_gid(u, gid, 16),
    )
}

pub(crate) fn resolve_user_by_uid_with_ops<FByUid, FByName, FGroups>(
    uid: u32,
    by_uid: FByUid,
    by_name: FByName,
    groups_fn: FGroups,
) -> Option<ResolvedUser>
where
    FByUid: Fn(u32) -> Option<(String, u32)>,
    FByName: Fn(&str) -> Option<(u32, u32)>,
    FGroups: Fn(&str, u32) -> Vec<String>,
{
    let (name, gid) = by_uid(uid)?;
    if !is_valid_username(&name) {
        return None;
    }
    if by_name(&name) != Some((uid, gid)) {
        return None;
    }
    let groups = groups_fn(&name, gid);
    if by_name(&name) != Some((uid, gid)) {
        return None;
    }
    Some(ResolvedUser {
        name,
        uid,
        gid,
        groups,
    })
}

/// Group names a user belongs to (`getpwnam_r` + `name<->uid` round-trip check
/// + `getgrouplist` + `getgrgid_r`).
///
/// Fully thread-safe: uses no non-reentrant static NSS buffers.
#[must_use]
pub fn groups_of(user: &str) -> Vec<String> {
    groups_of_with_cap(user, 16)
}

pub(crate) fn groups_of_with_cap(user: &str, initial_cap: libc::c_int) -> Vec<String> {
    resolve_user_by_name_with_ops(
        user,
        |u| passwd_ids_of_with_buf(u, INITIAL_BUF_LEN),
        |uid| passwd_by_uid_with_buf(uid, INITIAL_BUF_LEN),
        |u, gid| groups_for_user_gid(u, gid, initial_cap),
    )
    .map_or_else(Vec::new, |u| u.groups)
}

/// Return `true` only for modern modular crypt shadow hash prefixes.
///
/// Explicitly rejects empty/locked/placeholder hashes and legacy weak formats:
/// - Classic 13-char DES (no `$` prefix; silently truncates passwords at 8 bytes)
/// - BSDI extended DES (`_...`)
/// - MD5 crypt (`$1$`), Apache MD5 (`$apr1$`), `SunMD5` (`$md5`), NT MD4 (`$3$`), SHA-1 (`$sha1$`)
fn is_supported_shadow_hash(pwdp: &str) -> bool {
    const ALLOWED_PREFIXES: &[&str] = &[
        "$5$",        // SHA-256 crypt
        "$6$",        // SHA-512 crypt
        "$2a$",       // bcrypt
        "$2b$",       // bcrypt
        "$2y$",       // bcrypt
        "$y$",        // yescrypt
        "$gy$",       // gost-yescrypt
        "$7$",        // scrypt
        "$argon2i$",  // Argon2i
        "$argon2d$",  // Argon2d
        "$argon2id$", // Argon2id
    ];
    !pwdp.contains('\0')
        && ALLOWED_PREFIXES
            .iter()
            .any(|prefix| pwdp.starts_with(prefix) && pwdp.len() > prefix.len())
}

/// Validate a shadow password hash string and shadow expiry fields (`shadow(5)`).
///
/// Rejects:
/// - Empty hashes (passwordless accounts)
/// - Locked/disabled hashes starting with `!` or `*` (e.g., `!`, `!!`, `*`, `*LK*`, `!$6$...`)
/// - Placeholder `"x"`
/// - Legacy weak DES (13-char / BSDI `_`) and MD5 (`$1$` / `$apr1$`) hashes
/// - Accounts whose `sp_expire` date (`>= 0`) is on or before `today_days`
/// - Accounts forced to change password (`sp_lstchg == 0`)
/// - Accounts whose password has exceeded maximum age (`sp_lstchg > 0 && sp_max >= 0 && today_days > sp_lstchg + sp_max`),
///   regardless of `sp_inact`: HTTP Basic authentication is non-interactive and cannot
///   perform a password rotation during the `sp_inact` grace window, matching `pam_acct_mgmt`.
#[must_use]
pub fn is_shadow_entry_usable(
    pwdp: &str,
    lstchg: i64,
    max: i64,
    inact: i64,
    expire: i64,
    today_days: i64,
) -> bool {
    if !is_supported_shadow_hash(pwdp) {
        return false;
    }
    // Account expiration (`sp_expire` is days since 1970-01-01; -1 = never expires).
    if expire >= 0 && today_days >= expire {
        return false;
    }
    // Forced password change on next login (`sp_lstchg == 0`).
    if lstchg == 0 {
        return false;
    }
    // Maximum password age (`sp_max`); non-interactive HTTP Basic auth cannot update
    // expired passwords during any `sp_inact` grace window, so `sp_max` alone governs
    // denial here (which also subsumes `sp_lstchg + sp_max + sp_inact` for `sp_inact >= 0`).
    let _ = inact;
    !(lstchg > 0 && max >= 0 && today_days > lstchg.saturating_add(max))
}

/// Convert `now` to UTC day number since 1970-01-01, failing closed (`None`)
/// on pre-epoch clocks or implausible pre-2000 system clocks (NSS-05).
pub(crate) fn epoch_days_from_time(now: SystemTime) -> Option<i64> {
    let elapsed = now.duration_since(UNIX_EPOCH).ok()?;
    let days = i64::try_from(elapsed.as_secs() / 86_400).ok()?;
    if days < MIN_SANE_EPOCH_DAYS {
        return None;
    }
    Some(days)
}

/// Current UTC day number since 1970-01-01 (matches `shadow(5)` day fields),
/// returning `None` (fail closed) on clock error (NSS-05).
fn current_epoch_days() -> Option<i64> {
    epoch_days_from_time(SystemTime::now())
}

/// Reentrant `getspnam_r` lookup returning owned shadow metadata, zeroizing
/// the scratch buffer before returning.
#[cfg(target_os = "linux")]
pub(crate) struct ShadowEntry {
    pub(crate) pwdp: String,
    pub(crate) lstchg: i64,
    pub(crate) max: i64,
    pub(crate) inact: i64,
    pub(crate) expire: i64,
}

#[cfg(target_os = "linux")]
impl Drop for ShadowEntry {
    fn drop(&mut self) {
        zeroize_string(&mut self.pwdp);
    }
}

#[cfg(target_os = "linux")]
fn lookup_shadow_with_buf(user: &CStr, initial_buf_len: usize) -> Option<ShadowEntry> {
    let mut buf_len = initial_buf_len.max(1);
    loop {
        let mut buf = vec![0u8; buf_len];
        // SAFETY: `libc::spwd` is a plain C POD struct.
        let mut sp: libc::spwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::spwd = ptr::null_mut();
        clear_errno();
        // SAFETY: `user` is a valid C string; `sp`, `buf`, and `result` are valid
        // caller-owned out-parameters for `getspnam_r`.
        let rc = unsafe {
            libc::getspnam_r(
                user.as_ptr(),
                &raw mut sp,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &raw mut result,
            )
        };
        if rc == 0 {
            let name_ok = !result.is_null()
                && !sp.sp_pwdp.is_null()
                // SAFETY: `getspnam_r` succeeded with non-null `result`.
                && unsafe { nss_name_matches(user, sp.sp_namp) };
            let out = if name_ok {
                // SAFETY: `getspnam_r` succeeded with non-null `result` and `sp.sp_pwdp`,
                // pointing to a valid NUL-terminated string within `buf`.
                let pwdp = unsafe { CStr::from_ptr(sp.sp_pwdp).to_string_lossy().into_owned() };
                #[allow(clippy::unnecessary_cast)]
                Some(ShadowEntry {
                    pwdp,
                    lstchg: sp.sp_lstchg as i64,
                    max: sp.sp_max as i64,
                    inact: sp.sp_inact as i64,
                    expire: sp.sp_expire as i64,
                })
            } else {
                None
            };
            zeroize_vec(&mut buf);
            return out;
        }
        zeroize_vec(&mut buf);
        if is_erange(rc) && buf_len < MAX_BUF_LEN {
            buf_len = (buf_len.saturating_mul(2)).min(MAX_BUF_LEN);
            continue;
        }
        return None;
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct DummyCryptSetting {
    pub(crate) setting: CString,
    pub(crate) min_duration: Duration,
}

/// Fixed minimum timing floor enforced even when host dummy hashing is very fast
/// (NSS-01).
#[cfg(any(target_os = "linux", test))]
pub(crate) const MIN_TIMING_FLOOR: Duration = Duration::from_millis(20);

/// Tight upper ceiling (250 ms) for calibrated and observed shadow timing floors
/// so scheduler stalls or unusually slow hashes can never `DoS` auth workers.
#[cfg(any(target_os = "linux", test))]
pub(crate) const MAX_OBSERVED_FLOOR: Duration = Duration::from_millis(250);

/// Maximum number of recent thread-CPU cost samples retained in [`TimingFloorWindow`].
#[cfg(any(target_os = "linux", test))]
pub(crate) const TIMING_WINDOW_CAP: usize = 8;

/// Idle expiration TTL after which observed timing samples decay away completely.
#[cfg(target_os = "linux")]
pub(crate) const TIMING_SAMPLE_TTL: Duration = Duration::from_secs(300);

/// Bounded, TTL-decaying sliding-window estimator replacing the old monotonic
/// `OBSERVED_FLOOR_NS` high-water latch (CRYPTO-AUTH-04 / BUG-BINS-02).
///
/// Uses the lower median of up to [`TIMING_WINDOW_CAP`] recent thread-CPU
/// durations clamped to [`MAX_OBSERVED_FLOOR`] (250 ms), evicting any sample
/// older than `ttl`. A single outlier spike cannot permanently latch the auth
/// timing floor.
#[cfg(any(target_os = "linux", test))]
pub(crate) struct TimingFloorWindow {
    samples: Vec<(Instant, u64)>,
}

#[cfg(any(target_os = "linux", test))]
impl TimingFloorWindow {
    pub(crate) const fn new() -> Self {
        Self {
            samples: Vec::new(),
        }
    }

    fn evict_expired(&mut self, now: Instant, ttl: Duration) {
        self.samples
            .retain(|&(ts, _)| now.saturating_duration_since(ts) <= ttl);
    }

    pub(crate) fn record_with_ttl(&mut self, now: Instant, dur: Duration, ttl: Duration) {
        self.evict_expired(now, ttl);
        let max_ns = u64::try_from(MAX_OBSERVED_FLOOR.as_nanos()).unwrap_or(250_000_000);
        let ns = u64::try_from(dur.as_nanos()).unwrap_or(max_ns).min(max_ns);
        if self.samples.len() >= TIMING_WINDOW_CAP {
            self.samples.remove(0);
        }
        self.samples.push((now, ns));
    }

    pub(crate) fn current_floor_with_ttl(
        &mut self,
        now: Instant,
        base: Duration,
        ttl: Duration,
    ) -> Duration {
        self.evict_expired(now, ttl);
        let clamped_base = base.clamp(MIN_TIMING_FLOOR, MAX_OBSERVED_FLOOR);
        if self.samples.is_empty() {
            return clamped_base;
        }
        let mut vals = [0u64; TIMING_WINDOW_CAP];
        let count = self.samples.len().min(TIMING_WINDOW_CAP);
        for (dst, &(_, ns)) in vals.iter_mut().zip(self.samples.iter()).take(count) {
            *dst = ns;
        }
        vals[..count].sort_unstable();
        // Lower median: a single outlier immediately clears as soon as one normal
        // measurement arrives, while steady-state real hashes keep the floor matched.
        let median = Duration::from_nanos(vals[(count - 1) / 2]);
        clamped_base
            .max(median)
            .clamp(MIN_TIMING_FLOOR, MAX_OBSERVED_FLOOR)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn record(&mut self, now: Instant, dur: Duration) {
        self.record_with_ttl(now, dur, TIMING_SAMPLE_TTL);
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn current_floor(&mut self, now: Instant, base: Duration) -> Duration {
        self.current_floor_with_ttl(now, base, TIMING_SAMPLE_TTL)
    }
}

/// Read the calling thread's CPU time (`CLOCK_THREAD_CPUTIME_ID`) so OS
/// scheduler preemptions, CFS throttling, and VM steal time do not inflate
/// measured `crypt_r` cost.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn thread_cpu_time() -> Option<Duration> {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        // SAFETY: `libc::timespec` is a plain POD struct.
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: `clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut ts)` writes the
        // calling thread's CPU clock into `ts`.
        if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut ts) } != 0 {
            return None;
        }
        let secs = u64::try_from(ts.tv_sec).ok()?;
        let nanos = u32::try_from(ts.tv_nsec).ok()?;
        if nanos >= 1_000_000_000 {
            return None;
        }
        Some(Duration::new(secs, nanos))
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn measure_cpu_or_wall<T, F: FnOnce() -> T>(f: F) -> (T, Duration) {
    let cpu_start = thread_cpu_time();
    let wall_start = Instant::now();
    let out = f();
    let dur = cpu_start
        .and_then(|start| thread_cpu_time()?.checked_sub(start))
        .unwrap_or_else(|| wall_start.elapsed());
    (out, dur)
}

#[cfg(target_os = "linux")]
static DUMMY_CRYPT_SETTING: OnceLock<DummyCryptSetting> = OnceLock::new();
#[cfg(target_os = "linux")]
static DUMMY_INIT_LOCK: Mutex<()> = Mutex::new(());
/// Bounded, decaying sliding window of observed real `crypt_r` thread-CPU costs.
#[cfg(target_os = "linux")]
static OBSERVED_TIMING_WINDOW: Mutex<TimingFloorWindow> = Mutex::new(TimingFloorWindow::new());

/// Compute the calibrated timing floor from two dummy calibration probes:
/// `max(d1, d2).clamp(MIN_TIMING_FLOOR, MAX_OBSERVED_FLOOR)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn compute_timing_floor(d1: Duration, d2: Duration) -> Duration {
    d1.max(d2).clamp(MIN_TIMING_FLOOR, MAX_OBSERVED_FLOOR)
}

#[cfg(target_os = "linux")]
pub(crate) fn parse_login_defs_crypt_config(
    contents: &str,
) -> Option<(&'static CStr, libc::c_ulong)> {
    let mut method: Option<String> = None;
    let mut yescrypt_cost: Option<libc::c_ulong> = None;
    let mut bcrypt_cost: Option<libc::c_ulong> = None;
    let mut sha_min_rounds: Option<libc::c_ulong> = None;
    let mut sha_max_rounds: Option<libc::c_ulong> = None;

    for raw_line in contents.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(key), Some(val)) = (parts.next(), parts.next()) else {
            continue;
        };
        match key {
            "ENCRYPT_METHOD" => method = Some(val.to_ascii_uppercase()),
            "YESCRYPT_COST_FACTOR" => yescrypt_cost = val.parse().ok(),
            "BCRYPT_WORK_FACTOR" => bcrypt_cost = val.parse().ok(),
            "SHA_CRYPT_MIN_ROUNDS" => sha_min_rounds = val.parse().ok(),
            "SHA_CRYPT_MAX_ROUNDS" => sha_max_rounds = val.parse().ok(),
            _ => {}
        }
    }

    match method.as_deref()? {
        "YESCRYPT" => Some((c"$y$", yescrypt_cost.unwrap_or(0))),
        "BCRYPT" => Some((c"$2b$", bcrypt_cost.unwrap_or(0))),
        "SHA512" => Some((c"$6$", sha_max_rounds.max(sha_min_rounds).unwrap_or(0))),
        "SHA256" => Some((c"$5$", sha_max_rounds.max(sha_min_rounds).unwrap_or(0))),
        _ => None,
    }
}

/// Generate a crypt salt setting via `crypt_gensalt_rn`.
///
/// First lets libxcrypt source its own OS randomness (`NULL, 0`). If that fails,
/// fills 32 bytes from the OS CSPRNG ([`crate::fs::fill_random`]) instead of
/// using a fixed constant (RNG-03), scrubbing the entropy buffer before return.
#[cfg(target_os = "linux")]
pub(crate) fn gensalt_setting(
    gensalt_fn: CryptGensaltRnFn,
    prefix: Option<&CStr>,
    count: libc::c_ulong,
) -> Option<CString> {
    let prefix_ptr = prefix.map_or(ptr::null(), CStr::as_ptr);
    let mut out = [0u8; 512];
    let out_len = libc::c_int::try_from(out.len()).unwrap_or(512);

    // Attempt 1: let libxcrypt obtain OS entropy directly (`NULL, 0`).
    if let Some(setting) = invoke_gensalt_rn(
        gensalt_fn,
        prefix_ptr,
        count,
        ptr::null(),
        0,
        &mut out,
        out_len,
    ) {
        return Some(setting);
    }

    // Attempt 2 (RNG-03): supply 32 fresh bytes from OS CSPRNG (`getrandom`/urandom).
    let mut rbytes = [0u8; 32];
    if crate::fs::fill_random(&mut rbytes).is_err() {
        return None;
    }
    let res = invoke_gensalt_rn(
        gensalt_fn,
        prefix_ptr,
        count,
        rbytes.as_ptr().cast::<libc::c_char>(),
        libc::c_int::try_from(rbytes.len()).unwrap_or(32),
        &mut out,
        out_len,
    );
    zeroize_bytes(&mut rbytes);
    res
}

#[cfg(target_os = "linux")]
fn invoke_gensalt_rn(
    gensalt_fn: CryptGensaltRnFn,
    prefix_ptr: *const libc::c_char,
    count: libc::c_ulong,
    rbytes_ptr: *const libc::c_char,
    nrbytes: libc::c_int,
    out: &mut [u8; 512],
    out_len: libc::c_int,
) -> Option<CString> {
    out.fill(0);
    // SAFETY: `prefix_ptr` is NULL or a valid NUL-terminated C string;
    // `rbytes_ptr` is NULL (with `nrbytes == 0`) or valid for `nrbytes` bytes;
    // `out` has `out_len` writable bytes.
    let res = unsafe {
        gensalt_fn(
            prefix_ptr,
            count,
            rbytes_ptr,
            nrbytes,
            out.as_mut_ptr().cast::<libc::c_char>(),
            out_len,
        )
    };
    if res.is_null() {
        return None;
    }
    // SAFETY: on non-null return `crypt_gensalt_rn` wrote a NUL-terminated
    // salt setting into `out`.
    let candidate = unsafe { CStr::from_ptr(out.as_ptr().cast::<libc::c_char>()) };
    let bytes = candidate.to_bytes();
    if !bytes.is_empty() && !bytes.starts_with(b"*") {
        Some(candidate.to_owned())
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn select_dummy_crypt_setting(crypt_fn: CryptRFn) -> DummyCryptSetting {
    let mut candidates: Vec<CString> = Vec::new();
    if let Some(gensalt_fn) = resolve_crypt_gensalt_rn() {
        if let Ok(login_defs) = std::fs::read_to_string("/etc/login.defs") {
            if let Some((prefix, count)) = parse_login_defs_crypt_config(&login_defs) {
                if let Some(s) = gensalt_setting(gensalt_fn, Some(prefix), count) {
                    candidates.push(s);
                }
                if count != 0 {
                    if let Some(s) = gensalt_setting(gensalt_fn, Some(prefix), 0) {
                        candidates.push(s);
                    }
                }
            }
        }
        if let Some(s) = gensalt_setting(gensalt_fn, None, 0) {
            candidates.push(s);
        }
    }
    candidates.push(DUMMY_SHADOW_HASH.to_owned());

    for cand in candidates {
        // `ZeroizingString` returned by `crypt_r_cstr` is automatically wiped on drop (CS-08).
        let (probe1, d1) =
            measure_cpu_or_wall(|| crypt_r_cstr(crypt_fn, c"yindle-dummy-probe", &cand));
        if probe1.is_some() {
            let (_, d2) =
                measure_cpu_or_wall(|| crypt_r_cstr(crypt_fn, c"yindle-dummy-probe", &cand));
            return DummyCryptSetting {
                setting: cand,
                min_duration: compute_timing_floor(d1, d2),
            };
        }
    }

    DummyCryptSetting {
        setting: DUMMY_SHADOW_HASH.to_owned(),
        min_duration: MIN_TIMING_FLOOR,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn dummy_crypt_setting(crypt_fn: CryptRFn) -> &'static DummyCryptSetting {
    if let Some(cached) = DUMMY_CRYPT_SETTING.get() {
        return cached;
    }
    let _guard = DUMMY_INIT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    DUMMY_CRYPT_SETTING.get_or_init(|| select_dummy_crypt_setting(crypt_fn))
}

/// Verify `pass` against an already-fetched optional `ShadowEntry` at day `today`.
///
/// Always executes `crypt_r` (falling back to a host-matched dummy setting via
/// `/etc/login.defs` and `crypt_gensalt_rn` when the clock is untrusted, or the
/// entry is absent, unusable, or rejected by `crypt_r`) and pads to the larger
/// of `max(d1, d2)`, `MIN_TIMING_FLOOR`, and any higher observed real-entry
/// cost before returning (NSS-01). Discarded dummy outputs are wiped on drop (CS-08).
#[cfg(target_os = "linux")]
pub(crate) fn verify_shadow_entry(
    entry: Option<ShadowEntry>,
    pass: &str,
    today: Option<i64>,
) -> bool {
    let started = Instant::now();
    let Some(crypt_fn) = resolve_crypt_r() else {
        return false;
    };
    let dummy = dummy_crypt_setting(crypt_fn);
    let (matched, real_cpu_elapsed) =
        verify_shadow_entry_inner(crypt_fn, &dummy.setting, entry, pass, today);
    let now = Instant::now();
    let floor = {
        let mut win = OBSERVED_TIMING_WINDOW
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(real_dur) = real_cpu_elapsed {
            win.record(now, real_dur);
        }
        win.current_floor(now, dummy.min_duration)
    };
    if let Some(remaining) = floor.checked_sub(started.elapsed()) {
        if !remaining.is_zero() {
            std::thread::sleep(remaining);
        }
    }
    matched
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_shadow_entry_inner(
    crypt_fn: CryptRFn,
    dummy_salt: &CStr,
    entry: Option<ShadowEntry>,
    pass: &str,
    today: Option<i64>,
) -> (bool, Option<Duration>) {
    let Some(cp) = ZeroizingCString::new(pass) else {
        let _ = crypt_r_cstr(crypt_fn, c"", dummy_salt);
        return (false, None);
    };

    let (Some(today_days), Some(entry)) = (today, entry) else {
        let _ = crypt_r_cstr(crypt_fn, cp.as_c_str(), dummy_salt);
        return (false, None);
    };

    let usable = !pass.is_empty()
        && is_shadow_entry_usable(
            &entry.pwdp,
            entry.lstchg,
            entry.max,
            entry.inact,
            entry.expire,
            today_days,
        );

    if !usable {
        let _ = crypt_r_cstr(crypt_fn, cp.as_c_str(), dummy_salt);
        return (false, None);
    }

    let Some(stored_cstr) = ZeroizingCString::new(entry.pwdp.as_str()) else {
        let _ = crypt_r_cstr(crypt_fn, cp.as_c_str(), dummy_salt);
        return (false, None);
    };

    let (hashed_opt, crypt_cpu_elapsed) =
        measure_cpu_or_wall(|| crypt_r_cstr(crypt_fn, cp.as_c_str(), stored_cstr.as_c_str()));
    let Some(hashed) = hashed_opt else {
        let _ = crypt_r_cstr(crypt_fn, cp.as_c_str(), dummy_salt);
        return (false, None);
    };
    let matched = constant_time_eq(hashed.as_bytes(), entry.pwdp.as_bytes());
    // `hashed` is a `ZeroizingString` whose entire capacity is wiped on drop.
    drop(hashed);
    (matched, Some(crypt_cpu_elapsed))
}

/// Verify a local password against `/etc/shadow` using reentrant `getspnam_r`
/// and dynamically resolved `crypt_r`.
///
/// Security properties:
/// - Validates username syntax (`[A-Za-z0-9._-]`, <= 256 bytes, no leading `+`/`-`).
/// - Verifies `sp_namp` returned by `getspnam_r` matches the requested username.
/// - Fails closed if the system clock is invalid (pre-epoch or pre-2000).
/// - Rejects empty/locked (`!`, `*`, `!!`) and expired accounts (`sp_expire`, `sp_max`, `sp_lstchg == 0`).
/// - Always executes `crypt_r` (using a host-matched dummy setting when the user
///   is unknown, locked, expired, malformed, or `/etc/shadow` is unreadable) and
///   pads to the larger of `max(d1, d2)`, `MIN_TIMING_FLOOR`, and observed real
///   entry cost to prevent account/cost timing oracles.
/// - Compares password hashes in constant time and zeroizes all temporary buffers.
#[must_use]
pub fn check_password(user: &str, pass: &str) -> bool {
    let today = current_epoch_days();
    #[cfg(target_os = "linux")]
    let entry = if is_valid_username(user) {
        CString::new(user)
            .ok()
            .and_then(|cu| lookup_shadow_with_buf(&cu, INITIAL_BUF_LEN))
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    {
        verify_shadow_entry(entry, pass, today)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (user, pass, today);
        false
    }
}

/// Verify `(user, pass)` against `/etc/shadow` and return a UID-bound,
/// round-trip-verified [`ResolvedUser`] so password verification and group
/// resolution cannot diverge across concurrent account re-creation (NSS-04).
#[must_use]
pub fn check_password_with_identity(user: &str, pass: &str) -> Option<ResolvedUser> {
    check_password_with_identity_ops(
        user,
        pass,
        |u| passwd_ids_of_with_buf(u, INITIAL_BUF_LEN),
        check_password,
        resolve_user_by_name,
    )
}

pub(crate) fn check_password_with_identity_ops<FIds, FCheck, FResolve>(
    user: &str,
    pass: &str,
    ids_fn: FIds,
    check_fn: FCheck,
    resolve_fn: FResolve,
) -> Option<ResolvedUser>
where
    FIds: Fn(&str) -> Option<(u32, u32)>,
    FCheck: Fn(&str, &str) -> bool,
    FResolve: Fn(&str) -> Option<ResolvedUser>,
{
    if !is_valid_username(user) {
        let _ = check_fn(user, pass);
        return None;
    }
    let pre_ids = ids_fn(user);
    if !check_fn(user, pass) {
        return None;
    }
    let resolved = resolve_fn(user)?;
    if pre_ids != Some((resolved.uid, resolved.gid)) {
        return None;
    }
    Some(resolved)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn shadow_lookup_retries_on_tiny_buffer() {
        // A 4-byte scratch buffer forces `ERANGE` retries before the entry fits.
        // Root reads /etc/shadow; unprivileged callers get a clean `None`.
        let entry = lookup_shadow_with_buf(c"root", 4);
        // SAFETY: `geteuid` always succeeds.
        if unsafe { libc::geteuid() } == 0 {
            assert!(entry.is_some());
        } else {
            assert!(entry.is_none());
        }
    }
}
