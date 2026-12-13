//! Runtime-loaded PAM authentication via `dlopen("libpam.so.0")`.
//!
//! No compile-time dependency on `libpam-dev` is required. Distinguishes a
//! genuinely absent PAM library (`ENOENT` -> [`PamOutcome::Unavailable`], cached
//! for a short TTL to avoid serializing requests) from any transient or hard
//! `dlopen`/`dlsym` failure ([`PamOutcome::LoadFailed`], never cached and always
//! fail-closed so callers never silently downgrade to `/etc/shadow`).

use std::ffi::{CStr, CString};
use std::io;
use std::ptr;
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::nss::{clear_errno, is_valid_username, zeroize_bytes, zeroize_vec, ZeroizingCString};

// Linux-PAM constants (`<security/_pam_types.h>`).
const PAM_SUCCESS: libc::c_int = 0;
const PAM_BUF_ERR: libc::c_int = 5;
const PAM_AUTH_ERR: libc::c_int = 7;
const PAM_CONV_ERR: libc::c_int = 19;

/// `PAM_USER` item selector for `pam_get_item(3)`.
pub(crate) const PAM_USER_ITEM: libc::c_int = 2;
/// `PAM_RHOST` item selector for `pam_set_item(3)` (identical `4` on Linux-PAM and `OpenPAM`).
pub(crate) const PAM_RHOST_ITEM: libc::c_int = 4;

/// Maximum permitted `PAM_RHOST` length.
const MAX_RHOST_LEN: usize = 256;

pub(crate) const PAM_PROMPT_ECHO_OFF: libc::c_int = 1;
pub(crate) const PAM_PROMPT_ECHO_ON: libc::c_int = 2;
pub(crate) const PAM_ERROR_MSG: libc::c_int = 3;
pub(crate) const PAM_TEXT_INFO: libc::c_int = 4;

const PAM_SILENT: libc::c_int = 0x8000;
const PAM_DISALLOW_NULL_AUTHTOK: libc::c_int = 0x0001;

/// TTL for caching a verified `ENOENT` (library absent) negative PAM probe
/// (PAM-LOAD-01). Transient `LoadFailed` errors are NEVER cached.
const PAM_ABSENT_TTL: Duration = Duration::from_secs(30);

/// Opaque PAM handle.
#[repr(C)]
pub(crate) struct PamHandle {
    _opaque: [u8; 0],
}

/// `struct pam_message`.
#[repr(C)]
pub(crate) struct PamMessage {
    pub(crate) msg_style: libc::c_int,
    pub(crate) msg: *const libc::c_char,
}

/// `struct pam_response`.
#[repr(C)]
pub(crate) struct PamResponse {
    pub(crate) resp: *mut libc::c_char,
    pub(crate) resp_retcode: libc::c_int,
}

type PamConvFn = unsafe extern "C" fn(
    num_msg: libc::c_int,
    msg: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata_ptr: *mut libc::c_void,
) -> libc::c_int;

/// `struct pam_conv`.
#[repr(C)]
pub(crate) struct PamConv {
    pub(crate) conv: Option<PamConvFn>,
    pub(crate) appdata_ptr: *mut libc::c_void,
}

type PamStartFn = unsafe extern "C" fn(
    service_name: *const libc::c_char,
    user: *const libc::c_char,
    pam_conversation: *const PamConv,
    pamh: *mut *mut PamHandle,
) -> libc::c_int;

type PamAuthenticateFn =
    unsafe extern "C" fn(pamh: *mut PamHandle, flags: libc::c_int) -> libc::c_int;

type PamAcctMgmtFn = unsafe extern "C" fn(pamh: *mut PamHandle, flags: libc::c_int) -> libc::c_int;

type PamGetItemFn = unsafe extern "C" fn(
    pamh: *const PamHandle,
    item_type: libc::c_int,
    item: *mut *const libc::c_void,
) -> libc::c_int;

type PamSetItemFn = unsafe extern "C" fn(
    pamh: *mut PamHandle,
    item_type: libc::c_int,
    item: *const libc::c_void,
) -> libc::c_int;

type PamEndFn = unsafe extern "C" fn(pamh: *mut PamHandle, pam_status: libc::c_int) -> libc::c_int;

#[derive(Clone, Copy)]
pub(crate) struct PamApi {
    pub(crate) start: PamStartFn,
    pub(crate) authenticate: PamAuthenticateFn,
    pub(crate) acct_mgmt: PamAcctMgmtFn,
    pub(crate) get_item: PamGetItemFn,
    pub(crate) set_item: PamSetItemFn,
    pub(crate) end: PamEndFn,
}

/// Reason why dynamic PAM loading did not return a [`PamApi`] (AUTH-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PamLoadError {
    /// The versioned platform PAM shared library (`libpam.so.0` / `libpam.2.dylib`)
    /// was genuinely absent on disk (`ENOENT`).
    Absent,
    /// A PAM library was present or `dlopen`/`dlsym` failed for a non-`ENOENT`
    /// reason (e.g. `EMFILE`, `ENOMEM`, `EACCES`, corrupt ELF, missing transitive
    /// dependency, or missing symbol). Callers MUST fail closed.
    LoadFailed,
}

/// Classify a failed `dlopen(lib_name)` as genuinely absent (`true`) vs a
/// transient/hard load failure (`false`) (AUTH-02).
pub(crate) fn is_dlopen_absent(
    lib_name: &str,
    saved_errno: Option<i32>,
    dlerr: Option<&str>,
) -> bool {
    if let Some(code) = saved_errno {
        if code != 0 && code != libc::ENOENT {
            return false;
        }
    }
    if let Some(msg) = dlerr {
        let lower = msg.to_ascii_lowercase();
        let lib_lower = lib_name.to_ascii_lowercase();
        // Linux glibc/musl format: "<lib>: cannot open shared object file: No such file or directory"
        let linux_absent = (lower.starts_with(&format!("{lib_lower}:"))
            || lower.contains(&format!(" {lib_lower}:")))
            && lower.contains("no such file or directory");
        // macOS dyld format: "dlopen(<lib>, ...): tried: ... (no such file)" without transitive dep errors
        let macos_absent = lower.starts_with(&format!("dlopen({lib_lower},"))
            && (lower.contains("(no such file)") || lower.contains("no such file or directory"))
            && !lower.contains("referenced from:");
        return linux_absent || macos_absent;
    }
    saved_errno == Some(libc::ENOENT)
}

/// Cache for dynamic PAM resolution:
/// - Positive `PamApi` loads are cached permanently in `OnceLock` (lock-free fast path).
/// - Verified `PamLoadError::Absent` (`ENOENT`) results are cached for a short TTL
///   (`PAM_ABSENT_TTL`) so repeated requests do not serialize on failed `dlopen`s
///   (PAM-LOAD-01).
/// - `PamLoadError::LoadFailed` is NEVER cached so transient errors (`EMFILE`,
///   package upgrades) recover immediately on the next request while failing closed.
pub(crate) struct PamApiCache {
    loaded: OnceLock<PamApi>,
    absent_until: RwLock<Option<Instant>>,
    load_lock: Mutex<()>,
}

impl PamApiCache {
    pub(crate) const fn new() -> Self {
        Self {
            loaded: OnceLock::new(),
            absent_until: RwLock::new(None),
            load_lock: Mutex::new(()),
        }
    }

    pub(crate) fn load_with<F>(
        &self,
        now: Instant,
        absent_ttl: Duration,
        loader: F,
    ) -> Result<PamApi, PamLoadError>
    where
        F: FnOnce() -> Result<PamApi, PamLoadError>,
    {
        if let Some(&api) = self.loaded.get() {
            return Ok(api);
        }
        {
            let guard = self
                .absent_until
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_some_and(|deadline| now < deadline) {
                return Err(PamLoadError::Absent);
            }
        }
        let _serialize = self
            .load_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&api) = self.loaded.get() {
            return Ok(api);
        }
        {
            let guard = self
                .absent_until
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_some_and(|deadline| now < deadline) {
                return Err(PamLoadError::Absent);
            }
        }
        match loader() {
            Ok(api) => {
                let _ = self.loaded.set(api);
                let mut guard = self
                    .absent_until
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = None;
                Ok(self.loaded.get().copied().unwrap_or(api))
            }
            Err(PamLoadError::Absent) => {
                let mut guard = self
                    .absent_until
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = now.checked_add(absent_ttl);
                Err(PamLoadError::Absent)
            }
            Err(PamLoadError::LoadFailed) => {
                // Intentionally NOT cached so transient failures recover immediately.
                Err(PamLoadError::LoadFailed)
            }
        }
    }
}

static PAM_CACHE: PamApiCache = PamApiCache::new();

pub(crate) fn load_pam_from(candidates: &[&CStr]) -> Result<PamApi, PamLoadError> {
    for lib in candidates {
        let lib_str = lib.to_str().unwrap_or("");
        // SAFETY: `lib` and symbol names are valid NUL-terminated C strings.
        // Callers hold `PAM_CACHE.load_lock` when invoking this dynamically so
        // `dlerror()` is serialized. On success, the library handle is
        // intentionally retained for process lifetime.
        unsafe {
            // Clear stale errno and dlerror before probing `dlopen`.
            clear_errno();
            let _ = libc::dlerror();

            // Use `RTLD_GLOBAL` so PAM modules not explicitly linked with `-lpam`
            // can resolve `pam_get_user`/`pam_get_item`/`pam_set_data` symbols
            // from the process global symbol table (BUG-BINS-13).
            let handle = libc::dlopen(lib.as_ptr(), libc::RTLD_LAZY | libc::RTLD_GLOBAL);
            if handle.is_null() {
                let saved_errno = io::Error::last_os_error().raw_os_error();
                let dlerr_ptr = libc::dlerror();
                let dlerr = if dlerr_ptr.is_null() {
                    None
                } else {
                    Some(CStr::from_ptr(dlerr_ptr).to_string_lossy().into_owned())
                };
                if is_dlopen_absent(lib_str, saved_errno, dlerr.as_deref()) {
                    continue;
                }
                return Err(PamLoadError::LoadFailed);
            }
            let p_start = libc::dlsym(handle, c"pam_start".as_ptr());
            let p_auth = libc::dlsym(handle, c"pam_authenticate".as_ptr());
            let p_acct = libc::dlsym(handle, c"pam_acct_mgmt".as_ptr());
            let p_get_item = libc::dlsym(handle, c"pam_get_item".as_ptr());
            let p_set_item = libc::dlsym(handle, c"pam_set_item".as_ptr());
            let p_end = libc::dlsym(handle, c"pam_end".as_ptr());
            if !p_start.is_null()
                && !p_auth.is_null()
                && !p_acct.is_null()
                && !p_get_item.is_null()
                && !p_set_item.is_null()
                && !p_end.is_null()
            {
                return Ok(PamApi {
                    start: std::mem::transmute::<*mut libc::c_void, PamStartFn>(p_start),
                    authenticate: std::mem::transmute::<*mut libc::c_void, PamAuthenticateFn>(
                        p_auth,
                    ),
                    acct_mgmt: std::mem::transmute::<*mut libc::c_void, PamAcctMgmtFn>(p_acct),
                    get_item: std::mem::transmute::<*mut libc::c_void, PamGetItemFn>(p_get_item),
                    set_item: std::mem::transmute::<*mut libc::c_void, PamSetItemFn>(p_set_item),
                    end: std::mem::transmute::<*mut libc::c_void, PamEndFn>(p_end),
                });
            }
            libc::dlclose(handle);
            // Library existed and opened, but lacked required PAM symbols -> hard failure.
            return Err(PamLoadError::LoadFailed);
        }
    }
    Err(PamLoadError::Absent)
}

/// Versioned platform-canonical PAM shared library candidates ONLY
/// (never probe unversioned `libpam.so`, matching `NSS-07` / `CRYPTO-AUTH-15`).
#[cfg(target_os = "linux")]
pub(crate) const VERSIONED_LIBPAM: &[&CStr] = &[c"libpam.so.0"];
#[cfg(target_os = "macos")]
pub(crate) const VERSIONED_LIBPAM: &[&CStr] = &[c"libpam.2.dylib"];
#[cfg(target_os = "freebsd")]
pub(crate) const VERSIONED_LIBPAM: &[&CStr] = &[c"libpam.so.6"];
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
pub(crate) const VERSIONED_LIBPAM: &[&CStr] = &[c"libpam.so.0"];

fn load_pam_api() -> Result<PamApi, PamLoadError> {
    PAM_CACHE.load_with(Instant::now(), PAM_ABSENT_TTL, || {
        load_pam_from(VERSIONED_LIBPAM)
    })
}

/// Outcome of a PAM authentication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PamOutcome {
    /// Both `pam_authenticate` and `pam_acct_mgmt` returned `PAM_SUCCESS`.
    /// Carries the canonical username re-read via `pam_get_item(PAM_USER)`
    /// after authentication (PAM-ID-01).
    Authenticated(String),
    /// PAM was available and rejected authentication or account validity
    /// with the given PAM return code.
    Denied(i32),
    /// The versioned platform PAM library (`libpam.so.0` / `libpam.2.dylib`)
    /// is genuinely absent (`ENOENT`) on this system.
    Unavailable,
    /// `libpam` failed to load due to a non-`ENOENT` error (e.g. `EMFILE`,
    /// `EACCES`, corrupt binary, missing dependency, or missing symbol).
    /// Callers MUST fail closed and MUST NOT fall back to `/etc/shadow` (AUTH-02).
    LoadFailed,
}

/// Returns `true` if the versioned platform PAM library is dynamically loadable.
#[must_use]
pub fn pam_available() -> bool {
    load_pam_api().is_ok()
}

/// Application data passed into the PAM conversation callback.
pub(crate) struct ConvData {
    user: Vec<u8>,
    pass: Vec<u8>,
    /// Tracks whether the password has already been supplied to a
    /// `PAM_PROMPT_ECHO_OFF` prompt (PAM-CONV-01). Subsequent echo-off prompts
    /// (such as OTP/2FA/PIN) are rejected with `PAM_CONV_ERR`.
    password_supplied: bool,
}

impl ConvData {
    pub(crate) fn new(user: &CStr, pass: &CStr) -> Self {
        Self {
            user: user.to_bytes_with_nul().to_vec(),
            pass: pass.to_bytes_with_nul().to_vec(),
            password_supplied: false,
        }
    }
}

impl Drop for ConvData {
    fn drop(&mut self) {
        zeroize_vec(&mut self.pass);
        zeroize_vec(&mut self.user);
    }
}

/// Allocate a NUL-terminated copy using C `malloc` because Linux-PAM frees
/// every non-null `pam_response.resp` with C `free(3)` (via `_pam_drop_reply`).
unsafe fn c_dup_bytes(bytes_with_nul: &[u8]) -> *mut libc::c_char {
    // SAFETY: caller ensures `bytes_with_nul` ends with NUL; `libc::malloc`
    // returns either NULL or a valid allocation of `bytes_with_nul.len()` bytes.
    let ptr = unsafe { libc::malloc(bytes_with_nul.len()) };
    if ptr.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: `ptr` is freshly allocated for `bytes_with_nul.len()` bytes and
    // non-overlapping with `bytes_with_nul`.
    unsafe {
        ptr::copy_nonoverlapping(
            bytes_with_nul.as_ptr(),
            ptr.cast::<u8>(),
            bytes_with_nul.len(),
        );
    }
    ptr.cast::<libc::c_char>()
}

/// RAII owner for a `calloc`-allocated `PamResponse` array while `pam_conv_cb`
/// is populating it (PAM-MEM-01).
///
/// Ownership and memory-scrubbing contract (`pam_conv(3)` / Linux-PAM):
/// - If any error occurs before returning `PAM_SUCCESS`, dropping this guard
///   volatile-zeroizes every populated `resp` C string and frees both the
///   strings and the `PamResponse` array via [`free_responses`].
/// - On `PAM_SUCCESS`, [`Self::into_raw`] transfers exclusive ownership of the
///   array and all `resp` allocations to libpam. Per the Linux-PAM ABI, the
///   calling module / `_pam_drop_reply()` overwrites and `free(3)`s every reply
///   buffer before `pam_authenticate` returns; the application MUST NOT retain
///   or scrub `*resp` after returning `PAM_SUCCESS` (doing so would cause
///   use-after-free or double-free).
/// - To minimize plaintext lifetime on our side, `ConvData::pass` is scrubbed
///   immediately once handed out to the single permitted `PAM_PROMPT_ECHO_OFF`
///   prompt.
struct PamResponseGuard {
    arr: *mut PamResponse,
    populated: usize,
}

impl PamResponseGuard {
    unsafe fn new(arr: *mut PamResponse) -> Self {
        Self { arr, populated: 0 }
    }

    fn into_raw(mut self) -> *mut PamResponse {
        let ptr = self.arr;
        self.arr = ptr::null_mut();
        self.populated = 0;
        ptr
    }
}

impl Drop for PamResponseGuard {
    fn drop(&mut self) {
        if !self.arr.is_null() {
            // SAFETY: `self.arr` is still owned by us (error path) and has
            // `self.populated` initialized response slots.
            unsafe {
                free_responses(self.arr, self.populated);
            }
        }
    }
}

/// PAM conversation callback feeding username/password non-interactively.
///
/// Security invariants:
/// - Supplies the password ONLY to the first `PAM_PROMPT_ECHO_OFF` prompt and
///   immediately scrubs our local `ConvData::pass` copy; any subsequent
///   `PAM_PROMPT_ECHO_OFF` prompt (e.g. OTP/2FA/PIN) fails closed with
///   `PAM_CONV_ERR` so the password is never leaked (PAM-CONV-01).
/// - All error paths scrub and free partially constructed responses via
///   [`PamResponseGuard`]; on `PAM_SUCCESS`, ownership transfers to libpam
///   which scrubs and frees via `_pam_drop_reply()` (PAM-MEM-01).
pub(crate) unsafe extern "C" fn pam_conv_cb(
    num_msg: libc::c_int,
    msg: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata_ptr: *mut libc::c_void,
) -> libc::c_int {
    // Always initialize `*resp = NULL` on entry per `pam_conv(3)` so early
    // error returns never leave uninitialized caller stack pointers (BUG-BINS-13).
    if !resp.is_null() {
        // SAFETY: `resp` was verified non-null; caller owns the output slot.
        unsafe {
            *resp = ptr::null_mut();
        }
    }
    if num_msg <= 0 || msg.is_null() || resp.is_null() || appdata_ptr.is_null() {
        return PAM_CONV_ERR;
    }
    let Ok(count) = usize::try_from(num_msg) else {
        return PAM_CONV_ERR;
    };
    // Cap to avoid absurd allocations from a misbehaving module.
    if count > 128 {
        return PAM_CONV_ERR;
    }

    // SAFETY: `appdata_ptr` points to a live, caller-owned `ConvData` for the
    // synchronous duration of `pam_authenticate`/`pam_acct_mgmt`.
    let data = unsafe { &mut *appdata_ptr.cast::<ConvData>() };

    // SAFETY: `calloc` allocates `count` zeroed `PamResponse` entries using the
    // C allocator as required by the Linux-PAM ABI (`_pam_drop_reply` calls `free`).
    let out =
        unsafe { libc::calloc(count, std::mem::size_of::<PamResponse>()) }.cast::<PamResponse>();
    if out.is_null() {
        return PAM_BUF_ERR;
    }
    // SAFETY: `out` is non-null and freshly allocated with `calloc`.
    let mut guard = unsafe { PamResponseGuard::new(out) };

    for i in 0..count {
        // SAFETY: `msg` points to an array of `count` `*const PamMessage` pointers.
        let m_ptr = unsafe { *msg.add(i) };
        if m_ptr.is_null() {
            return PAM_CONV_ERR;
        }
        // SAFETY: `m_ptr` was checked non-null and provided by PAM.
        let style = unsafe { (*m_ptr).msg_style };
        // SAFETY: `guard.arr` has `count` elements, `i < count`.
        let slot = unsafe { &mut *guard.arr.add(i) };
        match style {
            PAM_PROMPT_ECHO_OFF => {
                if data.password_supplied {
                    // Reject secondary echo-off prompts (e.g. OTP/2FA/PIN) so the
                    // account password is never sent to a second prompt (PAM-CONV-01).
                    return PAM_CONV_ERR;
                }
                // SAFETY: `data.pass` is NUL-terminated.
                let dup = unsafe { c_dup_bytes(&data.pass) };
                if dup.is_null() {
                    return PAM_BUF_ERR;
                }
                data.password_supplied = true;
                // Scrub local password copy immediately after handing off the single reply.
                zeroize_vec(&mut data.pass);
                slot.resp = dup;
                slot.resp_retcode = 0;
                guard.populated = i + 1;
            }
            PAM_PROMPT_ECHO_ON => {
                // SAFETY: `data.user` is NUL-terminated.
                let dup = unsafe { c_dup_bytes(&data.user) };
                if dup.is_null() {
                    return PAM_BUF_ERR;
                }
                slot.resp = dup;
                slot.resp_retcode = 0;
                guard.populated = i + 1;
            }
            PAM_ERROR_MSG | PAM_TEXT_INFO => {
                slot.resp = ptr::null_mut();
                slot.resp_retcode = 0;
                guard.populated = i + 1;
            }
            _ => {
                return PAM_CONV_ERR;
            }
        }
    }

    // Transfer exclusive ownership of `out` and its `resp` strings to libpam.
    let raw = guard.into_raw();
    // SAFETY: `resp` was verified non-null by the check above.
    unsafe {
        *resp = raw;
    }
    PAM_SUCCESS
}

/// Zeroize and free a partially populated `PamResponse` array allocated with `calloc`/`malloc`.
pub(crate) unsafe fn free_responses(arr: *mut PamResponse, populated: usize) {
    for i in 0..populated {
        // SAFETY: `arr` has at least `populated` entries allocated via `calloc`.
        let resp_ptr = unsafe { (*arr.add(i)).resp };
        if !resp_ptr.is_null() {
            // SAFETY: `resp_ptr` is a NUL-terminated C string allocated via `libc::malloc`.
            unsafe {
                let len = libc::strlen(resp_ptr);
                if len > 0 {
                    zeroize_bytes(std::slice::from_raw_parts_mut(resp_ptr.cast::<u8>(), len));
                }
                libc::free(resp_ptr.cast::<libc::c_void>());
            }
        }
    }
    // SAFETY: `arr` was allocated with `libc::calloc`.
    unsafe { libc::free(arr.cast::<libc::c_void>()) };
}

/// RAII guard ensuring `pam_end` is always called on an initialized `PamHandle`.
struct PamGuard {
    api: PamApi,
    handle: *mut PamHandle,
    last_status: libc::c_int,
}

impl Drop for PamGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was initialized by `pam_start` and has not
            // yet been closed.
            unsafe {
                (self.api.end)(self.handle, self.last_status);
            }
        }
    }
}

/// Authenticate `(user, pass)` against PAM `service` (typically `"cups"`).
///
/// Validates `user` syntax (`[A-Za-z0-9._-]`, <= 256 bytes, no leading `+`/`-`,
/// no ASCII control chars), runs `pam_start` -> `pam_authenticate` ->
/// `pam_acct_mgmt` -> `pam_get_item(PAM_USER)` -> `pam_end`, and returns the
/// canonical `PAM_USER` inside [`PamOutcome::Authenticated`].
#[must_use]
pub fn pam_authenticate(service: &str, user: &str, pass: &str) -> PamOutcome {
    pam_authenticate_with_rhost(service, user, pass, None)
}

/// Authenticate `(user, pass)` against PAM `service`, optionally setting
/// `PAM_RHOST` via `pam_set_item(3)` so host-aware modules (`pam_access`,
/// `pam_faillock`, audit logs) receive the remote peer address.
#[must_use]
pub fn pam_authenticate_with_rhost(
    service: &str,
    user: &str,
    pass: &str,
    rhost: Option<&str>,
) -> PamOutcome {
    match load_pam_api() {
        Ok(api) => run_pam_with_api_and_rhost(api, service, user, pass, rhost),
        Err(PamLoadError::Absent) => PamOutcome::Unavailable,
        Err(PamLoadError::LoadFailed) => PamOutcome::LoadFailed,
    }
}

#[cfg(test)]
pub(crate) fn run_pam_with_api(api: PamApi, service: &str, user: &str, pass: &str) -> PamOutcome {
    run_pam_with_api_and_rhost(api, service, user, pass, None)
}

pub(crate) fn run_pam_with_api_and_rhost(
    api: PamApi,
    service: &str,
    user: &str,
    pass: &str,
    rhost: Option<&str>,
) -> PamOutcome {
    if service.is_empty()
        || service.chars().any(char::is_control)
        || !is_valid_username(user)
        || pass.is_empty()
    {
        return PamOutcome::Denied(PAM_CONV_ERR);
    }
    let c_rhost = match rhost {
        Some(host) if !host.is_empty() => {
            if host.len() > MAX_RHOST_LEN || host.chars().any(char::is_control) {
                return PamOutcome::Denied(PAM_CONV_ERR);
            }
            let Ok(ch) = CString::new(host) else {
                return PamOutcome::Denied(PAM_CONV_ERR);
            };
            Some(ch)
        }
        _ => None,
    };
    let (Ok(c_service), Some(c_user), Some(c_pass)) = (
        CString::new(service),
        ZeroizingCString::new(user),
        ZeroizingCString::new(pass),
    ) else {
        return PamOutcome::Denied(PAM_CONV_ERR);
    };

    let mut conv_data = ConvData::new(c_user.as_c_str(), c_pass.as_c_str());
    // Scrub and drop the intermediate `ZeroizingCString` password copy immediately.
    drop(c_pass);

    let conv = PamConv {
        conv: Some(pam_conv_cb),
        appdata_ptr: (&raw mut conv_data).cast::<libc::c_void>(),
    };

    let mut handle: *mut PamHandle = ptr::null_mut();
    // SAFETY: `c_service`, `c_user`, `conv`, and `handle` are valid pointers
    // with lifetimes spanning the PAM session.
    let start_rc = unsafe {
        (api.start)(
            c_service.as_ptr(),
            c_user.as_c_str().as_ptr(),
            &raw const conv,
            &raw mut handle,
        )
    };
    if start_rc != PAM_SUCCESS || handle.is_null() {
        // Never report `Denied(0)` if a buggy PAM returned `PAM_SUCCESS` with NULL handle.
        let rc = if start_rc == PAM_SUCCESS {
            PAM_AUTH_ERR
        } else {
            start_rc
        };
        return PamOutcome::Denied(rc);
    }

    let mut guard = PamGuard {
        api,
        handle,
        last_status: start_rc,
    };

    if let Some(ref ch) = c_rhost {
        // SAFETY: `guard.handle` is an active PAM handle and `ch` is a valid
        // NUL-terminated C string; `pam_set_item(PAM_RHOST)` copies the string.
        let rhost_rc = unsafe {
            (api.set_item)(
                guard.handle,
                PAM_RHOST_ITEM,
                ch.as_ptr().cast::<libc::c_void>(),
            )
        };
        if rhost_rc != PAM_SUCCESS {
            guard.last_status = rhost_rc;
            return PamOutcome::Denied(rhost_rc);
        }
    }

    let flags = PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK;
    // SAFETY: `guard.handle` is a valid active PAM handle; `conv_data` stays
    // alive until after `guard` drops.
    let auth_rc = unsafe { (api.authenticate)(guard.handle, flags) };
    guard.last_status = auth_rc;
    if auth_rc != PAM_SUCCESS {
        return PamOutcome::Denied(auth_rc);
    }

    // SAFETY: `guard.handle` is a valid authenticated PAM handle.
    let acct_rc = unsafe { (api.acct_mgmt)(guard.handle, flags) };
    guard.last_status = acct_rc;
    if acct_rc != PAM_SUCCESS {
        return PamOutcome::Denied(acct_rc);
    }

    // PAM-ID-01: re-read canonical `PAM_USER` after authentication & account
    // management (before `pam_end` frees PAM-owned items) so directory-mapped
    // accounts authorize under the canonical identity, never the raw client string.
    let mut item_ptr: *const libc::c_void = ptr::null();
    // SAFETY: `guard.handle` is a valid active PAM handle; `item_ptr` is a valid out-pointer.
    let item_rc = unsafe { (api.get_item)(guard.handle, PAM_USER_ITEM, &raw mut item_ptr) };
    if item_rc != PAM_SUCCESS {
        guard.last_status = item_rc;
        return PamOutcome::Denied(item_rc);
    }
    if item_ptr.is_null() {
        return PamOutcome::Denied(PAM_AUTH_ERR);
    }
    // SAFETY: `pam_get_item(PAM_USER)` returned `PAM_SUCCESS` with a non-null
    // NUL-terminated C string owned by the active PAM handle. Copy to owned
    // `String` before `guard` drops and invokes `pam_end`.
    let Ok(canonical_user) = unsafe { CStr::from_ptr(item_ptr.cast::<libc::c_char>()) }.to_str()
    else {
        return PamOutcome::Denied(PAM_AUTH_ERR);
    };
    if !is_valid_username(canonical_user) {
        return PamOutcome::Denied(PAM_AUTH_ERR);
    }

    PamOutcome::Authenticated(canonical_user.to_owned())
}

/// Convenience wrapper calling [`pam_authenticate`] for the `"cups"` PAM service.
#[must_use]
pub fn pam_authenticate_cups(user: &str, pass: &str) -> PamOutcome {
    pam_authenticate("cups", user, pass)
}

/// Convenience wrapper calling [`pam_authenticate_with_rhost`] for the `"cups"` PAM service.
#[must_use]
pub fn pam_authenticate_cups_with_rhost(user: &str, pass: &str, rhost: Option<&str>) -> PamOutcome {
    pam_authenticate_with_rhost("cups", user, pass, rhost)
}
