//! sys — the only workspace crate permitted to contain `unsafe` code:
//! reentrant NSS lookups, dynamically loaded `crypt_r` & PAM, privilege drop,
//! resource limits, Linux Landlock sandboxing, symlink-safe file I/O, systemd
//! socket activation / notifications, local interface enumeration, and termios.
//!
//! Everything else in the workspace is `#![forbid(unsafe_code)]`.
//! Keep this crate small and audit-friendly.

#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(unix)]
mod fs;
#[cfg(unix)]
mod net;
#[cfg(unix)]
mod nss;
#[cfg(unix)]
mod pam;
#[cfg(unix)]
mod sandbox;
#[cfg(unix)]
mod systemd;
#[cfg(unix)]
mod termios;

#[cfg(unix)]
pub use fs::{
    atomic_write_secure, fill_random, open_append_nofollow, open_char_device_noctty,
    open_dir_nofollow, open_no_symlinks, open_nofollow, open_readonly_nofollow, openat_nofollow,
    rename_noreplace, try_lock_exclusive,
};
#[cfg(unix)]
pub use net::{local_interfaces, peer_cred, socket_family, LocalInterface};
#[cfg(unix)]
pub use nss::{
    check_password, check_password_with_identity, constant_time_eq, crypt_r_hash, gid_of,
    group_name_of_gid, groups_of, is_shadow_entry_usable, is_valid_username, name_of_uid,
    resolve_user_by_name, resolve_user_by_uid, uid_of, user_primary_gid, ResolvedUser,
    MAX_USERNAME_LEN,
};
#[cfg(unix)]
pub use pam::{pam_authenticate, pam_authenticate_cups, pam_available, PamOutcome};
#[cfg(unix)]
pub use sandbox::{
    apply_landlock, apply_landlock_with_net, apply_network_seccomp, drop_privileges, execveat_fd,
    landlock_abi_version, landlock_access, landlock_net_access, open_exec_nofollow,
    path_has_dot_components, require_landlock_enforced, set_nice, set_no_new_privs,
    set_non_dumpable, set_rlimits, set_umask, ExecutableFd, LandlockRule, LandlockStatus,
    NetworkPolicy, Rlimits, SeccompStatus,
};
#[cfg(unix)]
pub use systemd::{
    gethostname, sd_listen_fds, sd_notify, sd_notify_to_socket, sd_notify_unset_env,
};
#[cfg(unix)]
pub use termios::Termios;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::sync::Mutex;

    /// Serializes tests that temporarily mutate process environment variables.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn root_and_missing_nss_lookups() {
        assert_eq!(uid_of("root"), Some(0));
        assert_eq!(gid_of("root"), Some(0));
        assert_eq!(user_primary_gid("root"), Some(0));
        assert_eq!(name_of_uid(0).as_deref(), Some("root"));
        assert_eq!(group_name_of_gid(0).as_deref(), Some("root"));
        assert_eq!(uid_of("definitely-not-a-user-xyz"), None);
        assert_eq!(gid_of("definitely-not-a-group-xyz"), None);
        assert_eq!(name_of_uid(u32::MAX - 7), None);
        assert_eq!(group_name_of_gid(u32::MAX - 7), None);
        assert!(uid_of("bad\0user").is_none());
        assert!(gid_of("bad\0group").is_none());
        assert_eq!(groups_of("definitely-not-a-user-xyz"), Vec::<String>::new());
        assert_eq!(groups_of("bad\0user"), Vec::<String>::new());
        assert_ne!(groups_of("root"), Vec::<String>::new());
    }

    #[test]
    fn erange_dynamic_buffer_growth() {
        // Start with tiny 4-byte scratch buffer to force ERANGE retries.
        assert_eq!(nss::gid_of_with_buf("root", 4), Some(0));
        assert_eq!(nss::gid_of_with_buf("definitely-not-a-group-xyz", 4), None);
        assert_eq!(nss::passwd_ids_of_with_buf("root", 4), Some((0, 0)));
        assert_eq!(
            nss::passwd_ids_of_with_buf("definitely-not-a-user-xyz", 4),
            None
        );
        assert_eq!(nss::name_of_uid_with_buf(0, 4).as_deref(), Some("root"));
        assert_eq!(nss::name_of_uid_with_buf(u32::MAX - 7, 4), None);
        assert_eq!(
            nss::group_name_of_gid_with_buf(0, 4).as_deref(),
            Some("root")
        );
        assert_eq!(nss::group_name_of_gid_with_buf(u32::MAX - 7, 4), None);
        // Exercise `getgrouplist` growth loop starting with capacity 0.
        assert_ne!(nss::groups_of_with_cap("root", 0), Vec::<String>::new());
        // Exercise dynamic symbol resolver (versioned libcrypt only, RTLD_DEFAULT gated, NSS-07).
        assert!(
            nss::resolve_sym_dynamic(&[c"libnonexistent_pw_99.so"], c"no_such_sym_pw", false)
                .is_none()
        );
        assert!(nss::resolve_sym_dynamic(&[c"libcrypt.so.1"], c"no_such_sym_pw", false).is_none());
        assert!(nss::resolve_sym_dynamic(&[], c"strlen", false).is_none());
        assert!(nss::resolve_sym_dynamic(&[], c"strlen", true).is_some());
        // Exercise PAM dynamic loader: missing library -> Absent; present lib lacking PAM syms -> LoadFailed (AUTH-02).
        assert_eq!(
            pam::load_pam_from(&[c"libnonexistent_pam_99.so"]).err(),
            Some(pam::PamLoadError::Absent)
        );
        assert_eq!(
            pam::load_pam_from(&[c"libcrypt.so.1"]).err(),
            Some(pam::PamLoadError::LoadFailed)
        );
    }

    #[test]
    fn shadow_entry_end_to_end_verification() {
        let salt = "$6$testverify012345$";
        let real_hash = crypt_r_hash("CorrectHorse99!", salt).expect("crypt_r hash");
        let make_entry = |pwdp: &str, expire: i64| nss::ShadowEntry {
            pwdp: pwdp.to_string(),
            lstchg: 19_000,
            max: 99_999,
            inact: -1,
            expire,
        };

        assert!(nss::verify_shadow_entry(
            Some(make_entry(&real_hash, -1)),
            "CorrectHorse99!",
            Some(20_000)
        ));
        // NSS-05: None (clock error) fails closed even with valid password and hash!
        assert!(!nss::verify_shadow_entry(
            Some(make_entry(&real_hash, -1)),
            "CorrectHorse99!",
            None
        ));
        assert!(!nss::verify_shadow_entry(
            Some(make_entry(&real_hash, -1)),
            "WrongPassword!",
            Some(20_000)
        ));
        assert!(!nss::verify_shadow_entry(
            Some(make_entry(&real_hash, -1)),
            "",
            Some(20_000)
        ));
        assert!(!nss::verify_shadow_entry(
            Some(make_entry(&real_hash, 19_500)),
            "CorrectHorse99!",
            Some(20_000)
        ));
        assert!(!nss::verify_shadow_entry(
            Some(make_entry("!locked", -1)),
            "CorrectHorse99!",
            Some(20_000)
        ));
        assert!(!nss::verify_shadow_entry(
            Some(make_entry("$6$bad\0hash", -1)),
            "CorrectHorse99!",
            Some(20_000)
        ));
        assert!(!nss::verify_shadow_entry(
            Some(make_entry("$invalid$hash", -1)),
            "CorrectHorse99!",
            Some(20_000)
        ));
        assert!(!nss::verify_shadow_entry(
            None,
            "CorrectHorse99!",
            Some(20_000)
        ));
        assert!(!nss::verify_shadow_entry(
            Some(make_entry(&real_hash, -1)),
            "bad\0pass",
            Some(20_000)
        ));

        // L-1 regression: expired `sp_max` must reject even when `sp_inact = -1`,
        // and non-interactive auth also rejects past `sp_max` when `sp_inact >= 0`.
        let mut aging_entry = make_entry(&real_hash, -1);
        aging_entry.lstchg = 19_000;
        aging_entry.max = 90;
        aging_entry.inact = -1;
        let ok_edge = nss::ShadowEntry {
            pwdp: aging_entry.pwdp.clone(),
            ..aging_entry
        };
        assert!(nss::verify_shadow_entry(
            Some(ok_edge),
            "CorrectHorse99!",
            Some(19_090)
        ));
        let exp_edge = nss::ShadowEntry {
            pwdp: aging_entry.pwdp.clone(),
            ..aging_entry
        };
        assert!(!nss::verify_shadow_entry(
            Some(exp_edge),
            "CorrectHorse99!",
            Some(19_091)
        ));
        aging_entry.inact = 10;
        assert!(!nss::verify_shadow_entry(
            Some(aging_entry),
            "CorrectHorse99!",
            Some(19_091)
        ));
    }

    #[test]
    fn concurrent_nss_and_crypt_thread_safety() {
        let handles: Vec<_> = (0..8)
            .map(|i| {
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        assert_eq!(uid_of("root"), Some(0));
                        assert_eq!(gid_of("root"), Some(0));
                        assert_eq!(name_of_uid(0).as_deref(), Some("root"));
                        assert_eq!(group_name_of_gid(0).as_deref(), Some("root"));
                        assert_ne!(groups_of("root"), Vec::<String>::new());
                        let salt = format!("$6$saltthread{i:04}$");
                        let h = crypt_r_hash("hunter2", &salt).expect("crypt_r must succeed");
                        assert!(h.starts_with(&salt));
                        assert_eq!(crypt_r_hash("hunter2", &h).as_deref(), Some(h.as_str()));
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("worker thread panicked");
        }
    }

    #[test]
    fn constant_time_and_shadow_validation() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abc", b"abcdef"));

        let valid_hash = "$6$saltsalt$abcdefghijklmnop";
        assert!(is_shadow_entry_usable(
            valid_hash, 19_000, 99_999, -1, -1, 20_000
        ));
        // Empty, locked, placeholder, malformed
        assert!(!is_shadow_entry_usable("", 19_000, 99_999, -1, -1, 20_000));
        assert!(!is_shadow_entry_usable("!", 19_000, 99_999, -1, -1, 20_000));
        assert!(!is_shadow_entry_usable(
            "!!", 19_000, 99_999, -1, -1, 20_000
        ));
        assert!(!is_shadow_entry_usable("*", 19_000, 99_999, -1, -1, 20_000));
        assert!(!is_shadow_entry_usable(
            "!$6$locked",
            19_000,
            99_999,
            -1,
            -1,
            20_000
        ));
        assert!(!is_shadow_entry_usable("x", 19_000, 99_999, -1, -1, 20_000));
        assert!(!is_shadow_entry_usable(
            "short", 19_000, 99_999, -1, -1, 20_000
        ));
        // Account expired (`sp_expire`)
        assert!(!is_shadow_entry_usable(
            valid_hash, 19_000, 99_999, -1, 20_000, 20_000
        ));
        assert!(!is_shadow_entry_usable(
            valid_hash, 19_000, 99_999, -1, 19_999, 20_000
        ));
        assert!(is_shadow_entry_usable(
            valid_hash, 19_000, 99_999, -1, 20_001, 20_000
        ));
        // Forced password change (`sp_lstchg == 0`)
        assert!(!is_shadow_entry_usable(
            valid_hash, 0, 99_999, -1, -1, 20_000
        ));
        // Password max-age (`sp_max`) expires regardless of `sp_inact`
        assert!(is_shadow_entry_usable(
            valid_hash, 19_000, 90, -1, -1, 19_090
        ));
        assert!(!is_shadow_entry_usable(
            valid_hash, 19_000, 90, -1, -1, 19_091
        ));
        assert!(is_shadow_entry_usable(
            valid_hash, 19_000, 90, 10, -1, 19_090
        ));
        assert!(!is_shadow_entry_usable(
            valid_hash, 19_000, 90, 10, -1, 19_091
        ));
        assert!(!is_shadow_entry_usable(
            valid_hash, 19_000, 90, 10, -1, 19_100
        ));
        assert!(!is_shadow_entry_usable(
            valid_hash, 19_000, 90, 10, -1, 19_101
        ));
        // Aging disabled when `sp_max < 0` or `sp_lstchg < 0`
        assert!(is_shadow_entry_usable(
            valid_hash, 19_000, -1, -1, -1, 25_000
        ));
        assert!(is_shadow_entry_usable(valid_hash, -1, 90, -1, -1, 25_000));

        // Unknown / NUL / empty inputs fail cleanly without panicking
        assert!(!check_password("definitely-not-a-user-xyz", "wrong"));
        assert!(!check_password("root", ""));
        assert!(!check_password("bad\0user", "pass"));
        assert!(!check_password("root", "bad\0pass"));
        assert!(crypt_r_hash("pass", "bad\0salt").is_none());
        assert!(crypt_r_hash("pass", "$invalid$").is_none());
    }

    #[test]
    fn pam_runtime_authenticate() {
        let avail = pam_available();
        let res = pam_authenticate_cups("definitely-not-a-user-xyz", "wrongpass");
        if avail {
            assert!(matches!(res, PamOutcome::Denied(_)));
            assert!(matches!(
                pam_authenticate("", "user", "pass"),
                PamOutcome::Denied(_)
            ));
            assert!(matches!(
                pam_authenticate("cups", "bad\0user", "pass"),
                PamOutcome::Denied(_)
            ));
        } else {
            assert_eq!(res, PamOutcome::Unavailable);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pam_session_state_machine() {
        use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

        static START_RC: AtomicI32 = AtomicI32::new(0);
        static AUTH_RC: AtomicI32 = AtomicI32::new(0);
        static ACCT_RC: AtomicI32 = AtomicI32::new(0);
        static ITEM_RC: AtomicI32 = AtomicI32::new(0);
        static ITEM_MODE: AtomicI32 = AtomicI32::new(0);
        static END_CALLS: AtomicUsize = AtomicUsize::new(0);

        unsafe extern "C" fn fake_start(
            _svc: *const libc::c_char,
            _user: *const libc::c_char,
            _conv: *const pam::PamConv,
            pamh: *mut *mut pam::PamHandle,
        ) -> libc::c_int {
            let rc = START_RC.load(Ordering::SeqCst);
            if rc == 0 {
                // SAFETY: non-null sentinel pointer; only passed back to `fake_auth`/`fake_end`.
                unsafe {
                    *pamh = std::ptr::dangling_mut::<pam::PamHandle>();
                }
            }
            rc
        }
        unsafe extern "C" fn fake_auth(_h: *mut pam::PamHandle, _f: libc::c_int) -> libc::c_int {
            AUTH_RC.load(Ordering::SeqCst)
        }
        unsafe extern "C" fn fake_acct(_h: *mut pam::PamHandle, _f: libc::c_int) -> libc::c_int {
            ACCT_RC.load(Ordering::SeqCst)
        }
        unsafe extern "C" fn fake_get_item(
            _h: *const pam::PamHandle,
            item_type: libc::c_int,
            item: *mut *const libc::c_void,
        ) -> libc::c_int {
            assert_eq!(item_type, pam::PAM_USER_ITEM);
            let rc = ITEM_RC.load(Ordering::SeqCst);
            if rc != 0 {
                return rc;
            }
            let ptr: *const libc::c_char = match ITEM_MODE.load(Ordering::SeqCst) {
                0 => c"alice_canonical".as_ptr(),
                1 => std::ptr::null(),
                2 => c"bad\nuser".as_ptr(),
                _ => c"\xff\xfe".as_ptr(),
            };
            // SAFETY: caller passes valid out-pointer `item`.
            unsafe {
                *item = ptr.cast::<libc::c_void>();
            }
            0
        }
        unsafe extern "C" fn fake_end(_h: *mut pam::PamHandle, _s: libc::c_int) -> libc::c_int {
            END_CALLS.fetch_add(1, Ordering::SeqCst);
            0
        }

        let api = pam::PamApi {
            start: fake_start,
            authenticate: fake_auth,
            acct_mgmt: fake_acct,
            get_item: fake_get_item,
            end: fake_end,
        };

        // 1. Full success returns canonical PAM_USER re-read via `pam_get_item` (PAM-ID-01).
        START_RC.store(0, Ordering::SeqCst);
        AUTH_RC.store(0, Ordering::SeqCst);
        ACCT_RC.store(0, Ordering::SeqCst);
        ITEM_RC.store(0, Ordering::SeqCst);
        ITEM_MODE.store(0, Ordering::SeqCst);
        END_CALLS.store(0, Ordering::SeqCst);
        assert_eq!(
            pam::run_pam_with_api(api, "cups", "alice", "secret"),
            PamOutcome::Authenticated("alice_canonical".into())
        );
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 1);

        // 1b. PAM_USER item failure / null / invalid username / invalid UTF-8 all fail closed.
        ITEM_RC.store(26, Ordering::SeqCst);
        assert_eq!(
            pam::run_pam_with_api(api, "cups", "alice", "secret"),
            PamOutcome::Denied(26)
        );
        ITEM_RC.store(0, Ordering::SeqCst);
        for mode in [1, 2, 3] {
            ITEM_MODE.store(mode, Ordering::SeqCst);
            assert!(matches!(
                pam::run_pam_with_api(api, "cups", "alice", "secret"),
                PamOutcome::Denied(_)
            ));
        }
        ITEM_MODE.store(0, Ordering::SeqCst);
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 5);

        // 2. Account management failure (e.g., expired account)
        ACCT_RC.store(13, Ordering::SeqCst);
        assert_eq!(
            pam::run_pam_with_api(api, "cups", "alice", "secret"),
            PamOutcome::Denied(13)
        );
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 6);

        // 3. Authentication failure
        AUTH_RC.store(7, Ordering::SeqCst);
        assert_eq!(
            pam::run_pam_with_api(api, "cups", "alice", "secret"),
            PamOutcome::Denied(7)
        );
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 7);

        // 4. pam_start failure (pam_end must NOT be called)
        START_RC.store(26, Ordering::SeqCst);
        assert_eq!(
            pam::run_pam_with_api(api, "cups", "alice", "secret"),
            PamOutcome::Denied(26)
        );
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 7);

        // 5. PAM-USER-01: invalid usernames/service control chars rejected before pam_start.
        START_RC.store(0, Ordering::SeqCst);
        AUTH_RC.store(0, Ordering::SeqCst);
        ACCT_RC.store(0, Ordering::SeqCst);
        for (svc, u, p) in [
            ("cups\n", "alice", "secret"),
            ("cups", "+root", "secret"),
            ("cups", "-root", "secret"),
            ("cups", "alice\r\n", "secret"),
            ("cups", "alice", ""),
            ("cups", "alice", "bad\0pass"),
        ] {
            assert!(matches!(
                pam::run_pam_with_api(api, svc, u, p),
                PamOutcome::Denied(_)
            ));
        }
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 7);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pam_cache_ttl_absent_and_never_caches_load_failed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        unsafe extern "C" fn stub_start(
            _s: *const libc::c_char,
            _u: *const libc::c_char,
            _c: *const pam::PamConv,
            h: *mut *mut pam::PamHandle,
        ) -> libc::c_int {
            // SAFETY: caller passes valid out-pointer `h`; stub handle is never dereferenced.
            unsafe {
                *h = std::ptr::NonNull::<pam::PamHandle>::dangling().as_ptr();
            }
            0
        }
        unsafe extern "C" fn stub_auth(_h: *mut pam::PamHandle, _f: libc::c_int) -> libc::c_int {
            0
        }
        unsafe extern "C" fn stub_acct(_h: *mut pam::PamHandle, _f: libc::c_int) -> libc::c_int {
            0
        }
        unsafe extern "C" fn stub_get_item(
            _h: *const pam::PamHandle,
            _t: libc::c_int,
            item: *mut *const libc::c_void,
        ) -> libc::c_int {
            // SAFETY: caller passes valid out-pointer `item`.
            unsafe {
                *item = c"alice".as_ptr().cast::<libc::c_void>();
            }
            0
        }
        unsafe extern "C" fn stub_end(_h: *mut pam::PamHandle, _s: libc::c_int) -> libc::c_int {
            0
        }

        let api = pam::PamApi {
            start: stub_start,
            authenticate: stub_auth,
            acct_mgmt: stub_acct,
            get_item: stub_get_item,
            end: stub_end,
        };

        // AUTH-02 classifier unit checks
        assert!(pam::is_dlopen_absent(
            "libpam.so.0",
            Some(libc::ENOENT),
            Some("libpam.so.0: cannot open shared object file: No such file or directory")
        ));
        assert!(pam::is_dlopen_absent(
            "libpam.so.0",
            Some(0),
            Some("Error loading shared library libpam.so.0: No such file or directory")
        ));
        assert!(pam::is_dlopen_absent(
            "libpam.so.0",
            Some(libc::ENOENT),
            None
        ));
        // Missing transitive dep (libaudit) must NOT be classified as PAM absent!
        assert!(!pam::is_dlopen_absent(
            "libpam.so.0",
            Some(libc::ENOENT),
            Some("libaudit.so.1: cannot open shared object file: No such file or directory")
        ));
        // EMFILE / EACCES must NEVER be classified as absent!
        assert!(!pam::is_dlopen_absent(
            "libpam.so.0",
            Some(libc::EMFILE),
            Some("libpam.so.0: cannot open shared object file: Too many open files")
        ));
        assert!(!pam::is_dlopen_absent(
            "libpam.so.0",
            Some(libc::EACCES),
            Some("libpam.so.0: cannot open shared object file: Permission denied")
        ));
        assert!(!pam::is_dlopen_absent("libpam.so.0", None, None));

        let cache = pam::PamApiCache::new();
        let calls = AtomicUsize::new(0);
        let t0 = Instant::now();
        let ttl = Duration::from_secs(30);

        // 1. LoadFailed is NEVER cached (L-3 + AUTH-02): next call retries immediately.
        assert_eq!(
            cache
                .load_with(t0, ttl, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(pam::PamLoadError::LoadFailed)
                })
                .err(),
            Some(pam::PamLoadError::LoadFailed)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. Absent IS cached for `ttl` (PAM-LOAD-01).
        assert_eq!(
            cache
                .load_with(t0, ttl, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(pam::PamLoadError::Absent)
                })
                .err(),
            Some(pam::PamLoadError::Absent)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // Within TTL: loader is NOT invoked again.
        assert_eq!(
            cache
                .load_with(t0 + Duration::from_secs(10), ttl, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(api)
                })
                .err(),
            Some(pam::PamLoadError::Absent)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 3. Past TTL: re-probes and permanently caches Ok(api).
        assert!(cache
            .load_with(t0 + Duration::from_secs(31), ttl, || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(api)
            })
            .is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // 4. Subsequent call hits OnceLock fast path without calling loader.
        assert!(cache
            .load_with(t0 + Duration::from_secs(100), ttl, || {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(pam::PamLoadError::Absent)
            })
            .is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Exercise stub function pointers via run_pam_with_api.
        assert_eq!(
            pam::run_pam_with_api(api, "cups", "alice", "secret"),
            PamOutcome::Authenticated("alice".into())
        );

        // Empty candidate slice -> Absent
        assert_eq!(
            pam::load_pam_from(&[]).err(),
            Some(pam::PamLoadError::Absent)
        );
    }

    #[test]
    fn dummy_crypt_selection_login_defs_and_zeroize_cstring() {
        let z = nss::ZeroizingCString::new("s3cr3t-pass").expect("valid password");
        assert_eq!(z.as_c_str(), c"s3cr3t-pass");
        let zeroed = z.into_zeroized_bytes();
        assert_eq!(zeroed.len(), "s3cr3t-pass".len() + 1);
        assert!(zeroed.iter().all(|&b| b == 0));
        assert!(nss::ZeroizingCString::new("bad\0pw").is_none());
        let empty_zeroed = nss::ZeroizingCString(None).into_zeroized_bytes();
        assert_eq!(empty_zeroed, [] as [u8; 0]);

        #[cfg(target_os = "linux")]
        {
            for (defs, want) in [
                ("# comment\nBARE_DIRECTIVE\nENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 7\n", Some((c"$y$", 7))),
                ("ENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 20000\nSHA_CRYPT_MAX_ROUNDS 10000\n", Some((c"$6$", 20_000))),
                ("ENCRYPT_METHOD BCRYPT\nBCRYPT_WORK_FACTOR 10\n", Some((c"$2b$", 10))),
                ("ENCRYPT_METHOD SHA256\n", Some((c"$5$", 0))),
                ("ENCRYPT_METHOD DES\n", None),
                ("ENCRYPT_METHOD\n", None),
            ] {
                let got = nss::parse_login_defs_crypt_config(defs);
                assert_eq!(got, want);
            }
            if let Some(gf) = nss::resolve_crypt_gensalt_rn() {
                assert!(nss::gensalt_setting(gf, Some(c"$6$"), 5000).is_some());
                assert!(nss::gensalt_setting(gf, None, 0).is_some());
                assert!(nss::gensalt_setting(gf, Some(c"$invalid-prefix$"), 0).is_none());
            }

            let crypt_fn = nss::resolve_crypt_r().expect("crypt_r available");
            let dummy = nss::dummy_crypt_setting(crypt_fn);
            let dummy_str = dummy.setting.to_str().expect("valid UTF-8 setting");
            assert!(
                dummy_str.starts_with('$'),
                "expected valid crypt setting, got {dummy_str}"
            );
            // Verify `crypt_r_hash` accepts the selected dummy setting.
            assert!(crypt_r_hash("probe-pass", dummy_str).is_some());
            // On hosts configured with YESCRYPT (like modern Debian/Ubuntu/Fedora/Arch),
            // verify the dummy setting upgrades past legacy `$6$` to `$y$`.
            if let Ok(defs) = std::fs::read_to_string("/etc/login.defs") {
                if let Some((prefix, _)) = nss::parse_login_defs_crypt_config(&defs) {
                    if let Ok(p) = prefix.to_str() {
                        assert!(
                            dummy_str.starts_with(p),
                            "expected dummy setting {dummy_str} to match login.defs prefix {p}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn drop_privileges_ordering_and_verification() {
        struct MockOps {
            log: Vec<&'static str>,
            euid: u32,
            egid: u32,
        }
        impl sandbox::PrivDropOps for MockOps {
            fn initgroups(&mut self, _u: &std::ffi::CStr, _g: u32) -> std::io::Result<()> {
                self.log.push("initgroups");
                Ok(())
            }
            fn clear_groups(&mut self) -> std::io::Result<()> {
                self.log.push("clear_groups");
                Ok(())
            }
            fn setgid(&mut self, _g: u32) -> std::io::Result<()> {
                self.log.push("setgid");
                Ok(())
            }
            fn setuid(&mut self, _u: u32) -> std::io::Result<()> {
                self.log.push("setuid");
                Ok(())
            }
            fn get_effective_ids(&self) -> (u32, u32) {
                (self.euid, self.egid)
            }
            fn no_new_privs(&mut self) -> std::io::Result<()> {
                self.log.push("no_new_privs");
                Ok(())
            }
        }

        let mut ops = MockOps {
            log: Vec::new(),
            euid: 1000,
            egid: 1000,
        };
        sandbox::drop_privileges_with_ops(1000, 1000, Some("lp"), &mut ops).unwrap();
        assert_eq!(
            ops.log,
            vec!["initgroups", "setgid", "setuid", "no_new_privs"]
        );

        // Unknown uid with no username clears supplementary groups via setgroups(0).
        let mut ops2 = MockOps {
            log: Vec::new(),
            euid: 999_991,
            egid: 999_991,
        };
        sandbox::drop_privileges_with_ops(999_991, 999_991, None, &mut ops2).unwrap();
        assert_eq!(
            ops2.log,
            vec!["clear_groups", "setgid", "setuid", "no_new_privs"]
        );

        // Verification mismatch fails closed.
        let mut ops3 = MockOps {
            log: Vec::new(),
            euid: 0,
            egid: 1000,
        };
        assert_eq!(
            sandbox::drop_privileges_with_ops(1000, 1000, Some("lp"), &mut ops3)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );

        // NUL username rejected.
        let mut ops4 = MockOps {
            log: Vec::new(),
            euid: 1000,
            egid: 1000,
        };
        assert_eq!(
            sandbox::drop_privileges_with_ops(1000, 1000, Some("bad\0u"), &mut ops4)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pam_conversation_callback() {
        // Directly test PAM conversation callback across all message styles.
        let user = CString::new("alice").unwrap();
        let pass = CString::new("s3cr3t").unwrap();
        let mut data = pam::ConvData::new(&user, &pass);
        let msgs = [
            pam::PamMessage {
                msg_style: pam::PAM_PROMPT_ECHO_OFF,
                msg: c"Password:".as_ptr(),
            },
            pam::PamMessage {
                msg_style: pam::PAM_PROMPT_ECHO_ON,
                msg: c"Login:".as_ptr(),
            },
            pam::PamMessage {
                msg_style: pam::PAM_ERROR_MSG,
                msg: c"err".as_ptr(),
            },
            pam::PamMessage {
                msg_style: pam::PAM_TEXT_INFO,
                msg: c"info".as_ptr(),
            },
        ];
        let mut msg_ptrs: Vec<*const pam::PamMessage> =
            msgs.iter().map(std::ptr::from_ref).collect();
        let mut resp_ptr: *mut pam::PamResponse = std::ptr::null_mut();

        // SAFETY: `msg_ptrs`, `resp_ptr`, and `data` match Linux-PAM callback contract.
        let rc = unsafe {
            pam::pam_conv_cb(
                i32::try_from(msg_ptrs.len()).unwrap(),
                msg_ptrs.as_mut_ptr(),
                &raw mut resp_ptr,
                (&raw mut data).cast::<libc::c_void>(),
            )
        };
        assert_eq!(rc, 0);
        assert!(!resp_ptr.is_null());
        // SAFETY: `resp_ptr` has 4 responses allocated by `pam_conv_cb`.
        unsafe {
            let r0 = std::ffi::CStr::from_ptr((*resp_ptr.add(0)).resp)
                .to_str()
                .unwrap();
            let r1 = std::ffi::CStr::from_ptr((*resp_ptr.add(1)).resp)
                .to_str()
                .unwrap();
            assert_eq!(r0, "s3cr3t");
            assert_eq!(r1, "alice");
            assert!((*resp_ptr.add(2)).resp.is_null());
            assert!((*resp_ptr.add(3)).resp.is_null());
            pam::free_responses(resp_ptr, 4);
        }

        // An empty password yields an empty response, exercising the
        // zero-length branch of `free_responses`.
        let empty_pass = CString::new("").unwrap();
        let mut empty_data = pam::ConvData::new(&user, &empty_pass);
        let empty_msgs = [pam::PamMessage {
            msg_style: pam::PAM_PROMPT_ECHO_OFF,
            msg: c"Password:".as_ptr(),
        }];
        let mut empty_ptrs: Vec<*const pam::PamMessage> =
            empty_msgs.iter().map(std::ptr::from_ref).collect();
        let mut empty_resp: *mut pam::PamResponse = std::ptr::null_mut();
        // SAFETY: `empty_ptrs`, `empty_resp`, and `empty_data` match the Linux-PAM callback contract.
        let rc = unsafe {
            pam::pam_conv_cb(
                i32::try_from(empty_ptrs.len()).unwrap(),
                empty_ptrs.as_mut_ptr(),
                &raw mut empty_resp,
                (&raw mut empty_data).cast::<libc::c_void>(),
            )
        };
        assert_eq!(rc, 0);
        assert!(!empty_resp.is_null());
        // SAFETY: `empty_resp` has 1 empty response allocated by `pam_conv_cb`.
        unsafe {
            assert_eq!(
                std::ffi::CStr::from_ptr((*empty_resp.add(0)).resp)
                    .to_str()
                    .unwrap(),
                ""
            );
            pam::free_responses(empty_resp, 1);
        }

        // Error paths in callback: invalid count, null message, unknown style.
        // SAFETY: testing null/invalid argument rejection.
        unsafe {
            assert_ne!(
                pam::pam_conv_cb(
                    0,
                    msg_ptrs.as_mut_ptr(),
                    &raw mut resp_ptr,
                    std::ptr::null_mut()
                ),
                0
            );
            assert_ne!(
                pam::pam_conv_cb(
                    200,
                    msg_ptrs.as_mut_ptr(),
                    &raw mut resp_ptr,
                    (&raw mut data).cast::<libc::c_void>()
                ),
                0
            );
            let mut null_msg = [std::ptr::null::<pam::PamMessage>()];
            assert_ne!(
                pam::pam_conv_cb(
                    1,
                    null_msg.as_mut_ptr(),
                    &raw mut resp_ptr,
                    (&raw mut data).cast::<libc::c_void>()
                ),
                0
            );
            let bad_msg = pam::PamMessage {
                msg_style: 99,
                msg: std::ptr::null(),
            };
            let mut bad_ptrs = [std::ptr::from_ref(&bad_msg)];
            assert_ne!(
                pam::pam_conv_cb(
                    1,
                    bad_ptrs.as_mut_ptr(),
                    &raw mut resp_ptr,
                    (&raw mut data).cast::<libc::c_void>()
                ),
                0
            );
        }
    }

    #[test]
    fn systemd_listen_fds_cloexec_and_env_unset() {
        let _guard = ENV_LOCK.lock().unwrap();
        // Wrong PID clears env and returns empty.
        std::env::set_var("LISTEN_PID", "99999999");
        std::env::set_var("LISTEN_FDS", "2");
        std::env::set_var("LISTEN_FDNAMES", "a:b");
        assert!(sd_listen_fds().is_empty());
        assert!(std::env::var_os("LISTEN_PID").is_none());
        assert!(std::env::var_os("LISTEN_FDS").is_none());
        assert!(std::env::var_os("LISTEN_FDNAMES").is_none());

        // Matching PID with 0 or invalid fds clears env.
        std::env::set_var("LISTEN_PID", std::process::id().to_string());
        std::env::set_var("LISTEN_FDS", "0");
        assert!(sd_listen_fds().is_empty());
        assert!(std::env::var_os("LISTEN_PID").is_none());
        std::env::set_var("LISTEN_PID", std::process::id().to_string());
        std::env::set_var("LISTEN_FDS", "-3");
        assert!(sd_listen_fds().is_empty());
        assert!(std::env::var_os("LISTEN_FDS").is_none());

        // No activation variables at all: both `remove_var` guards take
        // their false path and the call returns empty.
        assert!(sd_listen_fds().is_empty());

        // Test `adopt_listen_fds` on a fresh pipe descriptor without touching fd 3.
        let mut fds = [0i32; 2];
        // SAFETY: `fds` is a valid 2-int array for `pipe(2)`.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: closing write end immediately; read end will be adopted.
        let _write_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let adopted = systemd::adopt_listen_fds(fds[0], 1);
        assert_eq!(adopted.len(), 1);
        // SAFETY: checking `FD_CLOEXEC` flag on adopted valid fd.
        let flags = unsafe { libc::fcntl(adopted[0].as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        // Adopting an invalid fd is skipped safely.
        assert!(systemd::adopt_listen_fds(999_999, 1).is_empty());
    }

    #[test]
    fn systemd_notify_fs_and_abstract_sockets() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("NOTIFY_SOCKET");
        assert!(!sd_notify("READY=1").unwrap());
        std::env::set_var("NOTIFY_SOCKET", "");
        assert!(!sd_notify("READY=1").unwrap());
        assert!(!sd_notify_unset_env("", true).unwrap());
        assert!(std::env::var_os("NOTIFY_SOCKET").is_none());

        let dir = std::env::temp_dir().join(format!("pw-sys-notify-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("notify.sock");
        let _ = std::fs::remove_file(&sock_path);
        let srv = UnixDatagram::bind(&sock_path).unwrap();

        std::env::set_var("NOTIFY_SOCKET", &sock_path);
        assert!(sd_notify_unset_env("READY=1", true).unwrap());
        assert!(std::env::var_os("NOTIFY_SOCKET").is_none());

        let mut buf = [0u8; 64];
        let n = srv.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);

        // Abstract namespace validation & invalid socket rejection.
        assert!(sd_notify_to_socket("relative/path", "READY=1").is_err());
        assert!(sd_notify_to_socket("/", "READY=1").is_err());
        let too_long = format!("/{}", "a".repeat(200));
        assert!(sd_notify_to_socket(&too_long, "READY=1").is_err());
        // Unbound abstract socket exercises the abstract path builder and fails with ECONNREFUSED.
        let abstract_name = format!("@yindle-nonexistent-test-{}", std::process::id());
        assert!(sd_notify_to_socket(&abstract_name, "READY=1").is_err());
    }

    #[test]
    fn hostname_and_network_helpers() {
        let h = gethostname().expect("gethostname must return non-empty name");
        assert_ne!(h, "");

        let ifaces = local_interfaces();
        assert!(
            ifaces.iter().any(|i| i.is_loopback && i.addr.is_loopback()),
            "expected loopback interface from getifaddrs"
        );

        let (a, _b) = UnixStream::pair().unwrap();
        let (pid, uid, gid) = peer_cred(a.as_raw_fd()).expect("peer_cred on unix socket");
        assert_eq!(pid, i32::try_from(std::process::id()).unwrap());
        // SAFETY: `getuid`/`getgid` always succeed.
        unsafe {
            assert_eq!(uid, libc::getuid());
            assert_eq!(gid, libc::getgid());
        }
        assert!(peer_cred(-1).is_none());

        assert_eq!(socket_family(a.as_raw_fd()), libc::AF_UNIX);
        assert_eq!(socket_family(-1), -1);
    }

    #[test]
    fn sandbox_helpers_umask_nice_rlimits_privdrop_and_landlock() {
        let prev = set_umask(0o077);
        assert_eq!(set_umask(prev), 0o077);

        // Niceness 0 should always succeed.
        set_nice(0).expect("set_nice(0) should succeed");

        // `drop_privileges` refuses uid 0 AND gid 0 (SBX-03) and handles unprivileged EPERM cleanly.
        assert_eq!(
            drop_privileges(0, 0, Some("root")).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            drop_privileges(65534, 0, Some("nobody"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        // SAFETY: `geteuid` always succeeds.
        if unsafe { libc::geteuid() } != 0 {
            assert!(drop_privileges(65534, 65534, None).is_err());
            assert!(drop_privileges(65534, 65534, Some("nobody")).is_err());
        }

        // Exercise real OsPrivDropOps methods safely with our own current IDs.
        {
            use sandbox::PrivDropOps;
            let mut os_ops = sandbox::OsPrivDropOps;
            let (cur_user, cur_group) = os_ops.get_effective_ids();
            assert!(os_ops.setgid(cur_group).is_ok());
            assert!(os_ops.setuid(cur_user).is_ok());
            if cur_user != 0 {
                assert!(os_ops.initgroups(c"root", 0).is_err());
                assert!(os_ops.clear_groups().is_err());
                assert!(os_ops.setgid(0).is_err());
                assert!(os_ops.setuid(0).is_err());
            }
        }
        // Invalid rlimit resource returns EINVAL cleanly.
        assert!(sandbox::apply_one_rlimit(999_999, 10).is_err());

        // `Rlimits` default (no-op) & applying safe limits (SBX-07: nproc = Some(64)).
        set_rlimits(&Rlimits::default()).expect("empty Rlimits is a no-op");
        let def = Rlimits::filter_default();
        assert_eq!(def.core_bytes, Some(0));
        assert_eq!(def.nproc, Some(64));
        let soft = Rlimits {
            core_bytes: Some(0),
            cpu_secs: Some(u64::MAX),
            address_space_bytes: Some(u64::MAX),
            file_size_bytes: Some(u64::MAX),
            nofile: Some(u64::MAX),
            nproc: Some(u64::MAX),
        };
        set_rlimits(&soft).expect("set_rlimits capped to existing hard limits should succeed");

        // Landlock ABI helper coverage across ABI versions 1..=5 (FS + Net, SBX-01).
        let m1 = sandbox::landlock_handled_fs_for_abi(1);
        let m2 = sandbox::landlock_handled_fs_for_abi(2);
        let m3 = sandbox::landlock_handled_fs_for_abi(3);
        let m5 = sandbox::landlock_handled_fs_for_abi(5);
        assert_ne!(m1, 0);
        assert!(m2 > m1);
        assert!(m3 > m2);
        assert!(m5 > m3);
        assert_eq!(
            sandbox::landlock_handled_net_for_abi(3, NetworkPolicy::DenyAll),
            0
        );
        assert_eq!(
            sandbox::landlock_handled_net_for_abi(4, NetworkPolicy::DenyAll),
            landlock_net_access::ALL_TCP
        );
        assert_eq!(
            sandbox::landlock_handled_net_for_abi(5, NetworkPolicy::AllowAll),
            0
        );
        assert_eq!(
            require_landlock_enforced(LandlockStatus::Enforced { abi: 5 }).unwrap(),
            5
        );
        assert_eq!(
            require_landlock_enforced(LandlockStatus::Unsupported)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn sandbox_landlock_isolation() {
        // Verify non-ENOENT path error propagation in `apply_landlock` (e.g. ENOTDIR).
        let tmp = std::env::temp_dir().join(format!("pw-landlock-{}", std::process::id()));
        let allowed_dir = tmp.join("allowed");
        let denied_dir = tmp.join("denied");
        std::fs::create_dir_all(&allowed_dir).unwrap();
        std::fs::create_dir_all(&denied_dir).unwrap();
        let allowed_file = allowed_dir.join("ok.txt");
        let denied_file = denied_dir.join("secret.txt");
        std::fs::write(&allowed_file, b"ok").unwrap();
        std::fs::write(&denied_file, b"no").unwrap();

        if landlock_abi_version().is_some() {
            let not_dir_err = apply_landlock(&[LandlockRule {
                path: allowed_file.join("child"), // ENOTDIR
                access: landlock_access::READ_ONLY,
            }]);
            assert!(not_dir_err.is_err());
        }

        let rules = vec![
            LandlockRule {
                path: allowed_dir.clone(),
                access: landlock_access::READ_ONLY,
            },
            LandlockRule {
                path: allowed_file.clone(),
                access: landlock_access::READ_ONLY,
            },
            LandlockRule {
                path: tmp.join("does-not-exist"),
                access: landlock_access::READ_ONLY,
            },
            LandlockRule {
                path: std::path::PathBuf::from("bad\0path"),
                access: landlock_access::READ_ONLY,
            },
            LandlockRule {
                path: allowed_file.clone(),
                access: landlock_access::READ_DIR, // masked to 0 for regular file -> skipped
            },
        ];

        let af = allowed_file.clone();
        let df = denied_file.clone();
        let status = std::thread::spawn(move || {
            use sandbox::PrivDropOps;
            let mut os_ops = sandbox::OsPrivDropOps;
            os_ops
                .no_new_privs()
                .expect("PR_SET_NO_NEW_PRIVS on worker thread");
            let st = apply_landlock(&rules).expect("apply_landlock should not fail");
            if let LandlockStatus::Enforced { abi } = st {
                assert!(abi >= 1);
                assert!(std::fs::read(&af).is_ok());
                assert!(std::fs::read(&df).is_err());
            }
            st
        })
        .join()
        .unwrap();

        if landlock_abi_version().is_some() {
            assert!(matches!(status, LandlockStatus::Enforced { .. }));
        } else {
            assert_eq!(status, LandlockStatus::Unsupported);
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn secure_fs_helpers_nofollow_atomic_and_chardev() {
        let dir = std::env::temp_dir().join(format!("pw-sys-fs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let target = dir.join("secret.conf");
        atomic_write_secure(&target, b"first", 0o600, true).unwrap();
        let meta = std::fs::metadata(&target).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&target).unwrap(), b"first");

        // Atomic overwrite with 0o640.
        atomic_write_secure(&target, b"second", 0o640, false).unwrap();
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"second");

        // `open_readonly_nofollow` succeeds on regular file, fails on symlink and directory.
        let mut f = open_readonly_nofollow(&target).unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "second");

        let link = dir.join("sym.conf");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_readonly_nofollow(&link).is_err());
        assert!(open_readonly_nofollow(&dir).is_err());
        assert!(open_readonly_nofollow(std::path::Path::new("bad\0path")).is_err());
        assert!(open_append_nofollow(&link, 0o600).is_err());
        assert!(open_append_nofollow(&dir, 0o600).is_err());
        // `open_append_nofollow` rejects a non-regular file `open(2)` accepts.
        assert!(open_append_nofollow(std::path::Path::new("/dev/null"), 0o600).is_err());
        assert!(atomic_write_secure(&dir, b"x", 0o600, false).is_err());
        assert!(atomic_write_secure(&dir.join("no-such-dir/file"), b"x", 0o600, false).is_err());
        assert!(atomic_write_secure(&dir.join("bad\0name"), b"x", 0o600, false).is_err());
        assert!(open_nofollow(&target, true, false, 0o600).is_ok());

        // `open_append_nofollow` appends cleanly on regular file.
        {
            use std::io::Write;
            let mut af = open_append_nofollow(&target, 0o640).unwrap();
            af.write_all(b"-more").unwrap();
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"second-more");

        // `open_nofollow` create mode works.
        let created = dir.join("created.txt");
        let _cf = open_nofollow(&created, true, true, 0o600).unwrap();
        assert!(created.exists());

        // `open_char_device_noctty`: `/dev/null` is a char device; regular file is rejected.
        let devnull = open_char_device_noctty(std::path::Path::new("/dev/null"), true).unwrap();
        drop(devnull);
        assert!(open_char_device_noctty(&target, false).is_err());
        assert!(open_char_device_noctty(std::path::Path::new("/nonexistent/dev"), false).is_err());
        assert!(atomic_write_secure(std::path::Path::new("/"), b"x", 0o600, false).is_err());

        // A write-only parent dir defeats the post-rename directory fsync's
        // `File::open(parent)` (EACCES without read permission); the write
        // itself still succeeds. Only observable off-root (CI); as root the
        // open succeeds and the line stays uncovered locally.
        let wronly = dir.join("wronly");
        std::fs::create_dir(&wronly).unwrap();
        std::fs::set_permissions(&wronly, std::fs::Permissions::from_mode(0o333)).unwrap();
        atomic_write_secure(&wronly.join("f"), b"x", 0o600, true).unwrap();
        std::fs::set_permissions(&wronly, std::fs::Permissions::from_mode(0o755)).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn termios_baud_parity_bits_flow_and_pty() {
        for rate in [
            50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38_400,
            57_600, 115_200, 230_400,
        ] {
            assert!(Termios::baud(rate).is_some(), "rate {rate}");
        }
        assert!(Termios::baud(12345).is_none());

        // Invalid fd checks
        assert!(Termios::get(-1).is_none());
        assert!(Termios::get_modem_bits(-1).is_none());
        assert!(!Termios::set_dtr(-1, true));
        assert!(Termios::is_dsr_ready(-1).is_none());
        Termios::drain(-1);

        // Open a real PTY master via `/dev/ptmx` to exercise tcgetattr/tcsetattr/drain.
        // SAFETY: `open("/dev/ptmx", ...)` returns a valid PTY fd or -1.
        let ptmx_raw = unsafe {
            libc::open(
                c"/dev/ptmx".as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if ptmx_raw >= 0 {
            // SAFETY: `ptmx_raw` is a newly opened valid fd.
            let ptmx = unsafe { OwnedFd::from_raw_fd(ptmx_raw) };
            let mut tio = Termios::get(ptmx.as_raw_fd()).expect("tcgetattr on ptmx");
            tio.set_baud(Termios::baud(115_200).unwrap());
            for p in ["odd", "even", "space", "mark", "none"] {
                tio.set_parity(p);
            }
            for b in ["5", "6", "7", "8"] {
                tio.set_bits(b);
            }
            tio.set_flow("soft");
            assert!(!tio.is_dtrdsr());
            tio.set_flow("hard");
            assert!(!tio.is_dtrdsr());
            tio.set_flow("none");
            assert!(!tio.is_dtrdsr());
            // `set()` with DTR/DSR flow off takes the false path of its guard.
            assert!(tio.set(ptmx.as_raw_fd()));
            tio.set_flow("dtrdsr");
            assert!(tio.is_dtrdsr());
            assert!(tio.set(ptmx.as_raw_fd()));
            Termios::drain(ptmx.as_raw_fd());
            let _ = Termios::is_dsr_ready(ptmx.as_raw_fd());
            let _ = Termios::set_dtr(ptmx.as_raw_fd(), false);
        }
    }

    #[test]
    fn peer_cred_short_len_and_systemd_fd_hole_stop() {
        // PEER-01: short `len` must return None even when rc == 0 and zeroed ucred has uid == 0.
        let zero_uc = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        assert_eq!(net::parse_peer_cred_result(0, 0, zero_uc), None);
        let full_len = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>()).unwrap();
        assert_eq!(net::parse_peer_cred_result(0, full_len - 1, zero_uc), None);
        assert_eq!(
            net::parse_peer_cred_result(0, full_len, zero_uc),
            Some((0, 0, 0))
        );
        assert_eq!(net::parse_peer_cred_result(-1, full_len, zero_uc), None);

        // FD-01: `adopt_listen_fds` MUST break on the first invalid fd instead of skipping holes.
        let mut p1 = [0i32; 2];
        let mut p2 = [0i32; 2];
        // SAFETY: `p1` is a valid 2-int array for `pipe(2)`.
        assert_eq!(unsafe { libc::pipe(p1.as_mut_ptr()) }, 0);
        // SAFETY: `p2` is a valid 2-int array for `pipe(2)`.
        assert_eq!(unsafe { libc::pipe(p2.as_mut_ptr()) }, 0);
        // SAFETY: `p1[1]` is a newly opened pipe write fd owned by this test.
        let _w1 = unsafe { OwnedFd::from_raw_fd(p1[1]) };
        // SAFETY: `p2[1]` is a newly opened pipe write fd owned by this test.
        let _w2 = unsafe { OwnedFd::from_raw_fd(p2[1]) };
        // Place two open descriptors at high fd numbers `base` and `base + 2`, with `base + 1` closed.
        let base = 200;
        // SAFETY: clearing target slots before placing test fds.
        unsafe {
            libc::close(base);
            libc::close(base + 1);
            libc::close(base + 2);
            assert_eq!(libc::dup2(p1[0], base), base);
            assert_eq!(libc::dup2(p2[0], base + 2), base + 2);
            libc::close(p1[0]);
            libc::close(p2[0]);
        }
        let adopted = systemd::adopt_listen_fds(base, 3);
        assert_eq!(adopted.len(), 1, "must break at closed hole base+1");
        assert_eq!(adopted[0].as_raw_fd(), base);
        // `base + 2` must still be open and NOT adopted (and NOT marked FD_CLOEXEC by adopt_listen_fds).
        // SAFETY: `base + 2` is owned by this test until wrapped and dropped below.
        let untouched = unsafe { OwnedFd::from_raw_fd(base + 2) };
        // SAFETY: querying flags on open fd.
        let flags = unsafe { libc::fcntl(untouched.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn pam_conv_single_password_prompt_only() {
        // PAM-CONV-01: second PAM_PROMPT_ECHO_OFF (e.g. OTP/2FA) MUST fail with PAM_CONV_ERR
        // both within a single batch and across a second callback invocation.
        let user = CString::new("alice").unwrap();
        let pass = CString::new("s3cr3t").unwrap();
        let mut data = pam::ConvData::new(&user, &pass);

        // Case A: two echo-off prompts in one call -> PAM_CONV_ERR (and resp untouched).
        let two_off = [
            pam::PamMessage {
                msg_style: pam::PAM_PROMPT_ECHO_OFF,
                msg: c"Password:".as_ptr(),
            },
            pam::PamMessage {
                msg_style: pam::PAM_PROMPT_ECHO_OFF,
                msg: c"OTP:".as_ptr(),
            },
        ];
        let mut ptrs: Vec<*const pam::PamMessage> =
            two_off.iter().map(std::ptr::from_ref).collect();
        let mut resp: *mut pam::PamResponse = std::ptr::null_mut();
        // SAFETY: valid test callback arguments.
        let rc = unsafe {
            pam::pam_conv_cb(
                2,
                ptrs.as_mut_ptr(),
                &raw mut resp,
                (&raw mut data).cast::<libc::c_void>(),
            )
        };
        assert_ne!(rc, 0);
        assert!(resp.is_null());

        // Case B: first call supplies password; second call for OTP fails closed.
        let mut data2 = pam::ConvData::new(&user, &pass);
        let one_off = [pam::PamMessage {
            msg_style: pam::PAM_PROMPT_ECHO_OFF,
            msg: c"Password:".as_ptr(),
        }];
        let mut one_ptr = [std::ptr::from_ref(&one_off[0])];
        let mut resp1: *mut pam::PamResponse = std::ptr::null_mut();
        // SAFETY: valid test callback arguments.
        let rc1 = unsafe {
            pam::pam_conv_cb(
                1,
                one_ptr.as_mut_ptr(),
                &raw mut resp1,
                (&raw mut data2).cast::<libc::c_void>(),
            )
        };
        assert_eq!(rc1, 0);
        assert!(!resp1.is_null());
        // SAFETY: freeing response returned by `pam_conv_cb`.
        unsafe {
            assert_eq!(
                std::ffi::CStr::from_ptr((*resp1).resp).to_str().unwrap(),
                "s3cr3t"
            );
            pam::free_responses(resp1, 1);
        }
        let mut resp2: *mut pam::PamResponse = std::ptr::null_mut();
        // SAFETY: valid test callback arguments for second prompt.
        let rc2 = unsafe {
            pam::pam_conv_cb(
                1,
                one_ptr.as_mut_ptr(),
                &raw mut resp2,
                (&raw mut data2).cast::<libc::c_void>(),
            )
        };
        assert_ne!(rc2, 0);
        assert!(resp2.is_null());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn nss_hardening_username_matching_timing_clock_errno_zeroize_and_rng() {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        // NSS-02: username validation
        assert!(is_valid_username("root"));
        assert!(is_valid_username("alice.smith_01-a"));
        assert!(is_valid_username(&"a".repeat(MAX_USERNAME_LEN)));
        for bad in [
            "",
            "+root",
            "-root",
            "alice\r\n",
            "alice\nbob",
            "alice\0bob",
            "alice\x1fbob",
            "alice\x7fbob",
            "alice\u{0085}bob",
            "alice bob",
            "alice:bob",
            "alice/bob",
            &"a".repeat(MAX_USERNAME_LEN + 1),
        ] {
            assert!(!is_valid_username(bad), "should reject username {bad:?}");
            assert_eq!(uid_of(bad), None);
        }
        assert_eq!(gid_of("+wheel"), None);
        assert_eq!(gid_of("-wheel"), None);
        assert_eq!(gid_of("bad\ngroup"), None);
        assert_eq!(gid_of(""), None);

        // NSS-03: returned name matcher checks null, mismatch, exact match
        // SAFETY: testing static CStr pointers and null.
        unsafe {
            assert!(!nss::nss_name_matches(c"root", std::ptr::null()));
            assert!(!nss::nss_name_matches(c"root", c"other".as_ptr()));
            assert!(nss::nss_name_matches(c"root", c"root".as_ptr()));
        }

        // NSS-04: UID-consistent resolution & round-trip mismatch rejection
        let root_resolved = resolve_user_by_name("root").expect("resolve root by name");
        assert_eq!(root_resolved.name, "root");
        assert_eq!(root_resolved.uid, 0);
        assert_eq!(root_resolved.gid, 0);
        assert_ne!(root_resolved.groups, Vec::<String>::new());

        let root_by_uid = resolve_user_by_uid(0).expect("resolve root by uid");
        assert_eq!(root_by_uid, root_resolved);
        assert!(resolve_user_by_name("+root").is_none());
        assert!(resolve_user_by_uid(u32::MAX - 7).is_none());

        // Mock round-trip mismatch & mid-lookup shift in resolve_user_by_name_with_ops
        assert!(nss::resolve_user_by_name_with_ops(
            "alice",
            |_| Some((1000, 1000)),
            |_| Some(("bob".into(), 1000)), // UID maps back to different name!
            |_, _| vec!["wheel".into()],
        )
        .is_none());
        let shifted_calls = std::cell::Cell::new(0);
        assert!(nss::resolve_user_by_name_with_ops(
            "alice",
            |_| {
                let n = shifted_calls.get();
                shifted_calls.set(n + 1);
                if n == 0 {
                    Some((1000, 1000))
                } else {
                    Some((2000, 2000)) // UID shifted mid-lookup!
                }
            },
            |_| Some(("alice".into(), 1000)),
            |_, _| vec!["lpadmin".into()],
        )
        .is_none());
        // Mock round-trip mismatch in resolve_user_by_uid_with_ops
        assert!(nss::resolve_user_by_uid_with_ops(
            1000,
            |_| Some(("alice".into(), 1000)),
            |_| Some((2000, 1000)),
            |_, _| vec!["lpadmin".into()],
        )
        .is_none());
        assert!(nss::resolve_user_by_uid_with_ops(
            1000,
            |_| Some(("+invalid".into(), 1000)),
            |_| Some((1000, 1000)),
            |_, _| vec![],
        )
        .is_none());
        let shifted_uid_calls = std::cell::Cell::new(0);
        assert!(nss::resolve_user_by_uid_with_ops(
            1000,
            |_| Some(("alice".into(), 1000)),
            |_| {
                let n = shifted_uid_calls.get();
                shifted_uid_calls.set(n + 1);
                if n == 0 {
                    Some((1000, 1000))
                } else {
                    Some((2000, 1000))
                }
            },
            |_, _| vec![],
        )
        .is_none());

        // check_password_with_identity_ops: success, UID shift, invalid username
        let mock_u = ResolvedUser {
            name: "alice".into(),
            uid: 1000,
            gid: 1000,
            groups: vec!["lpadmin".into()],
        };
        assert_eq!(
            nss::check_password_with_identity_ops(
                "alice",
                "pw",
                |_| Some((1000, 1000)),
                |_, _| true,
                |_| Some(mock_u.clone()),
            ),
            Some(mock_u.clone())
        );
        // UID changed between pre-check and post-check -> None!
        assert!(nss::check_password_with_identity_ops(
            "alice",
            "pw",
            |_| Some((999, 999)),
            |_, _| true,
            |_| Some(mock_u.clone()),
        )
        .is_none());
        assert!(check_password_with_identity("+invalid", "pw").is_none());
        assert!(check_password_with_identity("definitely-not-a-user-xyz", "pw").is_none());

        // NSS-01: timing floor uses max(d1, d2) with fixed minimum, never capped at 250ms
        assert_eq!(
            nss::compute_timing_floor(Duration::from_millis(10), Duration::from_millis(400)),
            Duration::from_millis(400)
        );
        assert_eq!(
            nss::compute_timing_floor(Duration::from_millis(1), Duration::from_millis(2)),
            nss::MIN_TIMING_FLOOR
        );

        // NSS-05: pre-epoch and 1970 clocks fail closed (None)
        assert_eq!(
            nss::epoch_days_from_time(UNIX_EPOCH - Duration::from_secs(10)),
            None
        );
        assert_eq!(nss::epoch_days_from_time(UNIX_EPOCH), None);
        assert!(nss::epoch_days_from_time(SystemTime::now()).is_some());

        // NSS-06: clear_errno clears stale ERANGE before NSS calls
        #[cfg(target_os = "linux")]
        {
            // SAFETY: setting thread-local errno to test `clear_errno()`.
            unsafe {
                *libc::__errno_location() = libc::ERANGE;
            }
            assert!(nss::is_erange(-1));
            nss::clear_errno();
            assert!(!nss::is_erange(-1));
            // Also run lookup after poisoning errno with ERANGE.
            // SAFETY: setting thread-local errno before lookup.
            unsafe {
                *libc::__errno_location() = libc::ERANGE;
            }
            assert_eq!(uid_of("definitely-not-a-user-xyz"), None);
        }

        // CS-08: spare capacity beyond `len` is zeroized in `zeroize_vec` / `zeroize_string`.
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(b"secret-payload-and-tail-bytes!!!");
        let ptr = v.as_ptr();
        v.truncate(6); // bytes 6..32 are now spare capacity
        nss::zeroize_vec(&mut v);
        assert_eq!(v, [] as [u8; 0]);
        assert_eq!(v.capacity(), 64);
        assert_eq!(v.as_ptr(), ptr);
        // SAFETY: `v` still owns its 64-byte allocation, and `zeroize_vec` initialized
        // and wrote 0 to all 64 bytes before `clear()`.
        let all_zero = unsafe { std::slice::from_raw_parts(ptr, 64) }
            .iter()
            .all(|&b| b == 0);
        assert!(all_zero, "spare capacity must be zeroized");
        let mut s = String::with_capacity(32);
        s.push_str("sensitive-hash");
        nss::zeroize_string(&mut s);
        assert_eq!(s, "");

        // RNG-03: gensalt_setting falls back to OS CSPRNG (`fill_random`) when `(NULL, 0)` fails.
        #[cfg(target_os = "linux")]
        {
            unsafe extern "C" fn stub_gensalt_requires_rbytes(
                _prefix: *const libc::c_char,
                _count: libc::c_ulong,
                rbytes: *const libc::c_char,
                nrbytes: libc::c_int,
                output: *mut libc::c_char,
                output_size: libc::c_int,
            ) -> *mut libc::c_char {
                if rbytes.is_null() || nrbytes < 16 || output_size < 16 {
                    return std::ptr::null_mut();
                }
                // SAFETY: caller passes valid `rbytes` of length `nrbytes` and writable `output`.
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        rbytes.cast::<u8>(),
                        usize::try_from(nrbytes).unwrap(),
                    )
                };
                // Reject all-zero entropy.
                if slice.iter().all(|&b| b == 0) {
                    return std::ptr::null_mut();
                }
                let out_s = b"$6$csprngsalt01$\0";
                // SAFETY: `output` has at least `output_size` bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(out_s.as_ptr(), output.cast::<u8>(), out_s.len());
                }
                output
            }
            let generated = nss::gensalt_setting(stub_gensalt_requires_rbytes, Some(c"$6$"), 0)
                .expect("CSPRNG fallback should supply random bytes");
            assert_eq!(generated.to_str().unwrap(), "$6$csprngsalt01$");
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sandbox_net_confinement_seccomp_dot_rejection_and_safe_sys_helpers() {
        // CS-05: set_non_dumpable sets PR_GET_DUMPABLE == 0 (restore afterwards for test process).
        // SAFETY: `prctl(PR_GET_DUMPABLE)` takes no pointer arguments.
        let prev_dump = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        set_non_dumpable().expect("set_non_dumpable");
        // SAFETY: `prctl(PR_GET_DUMPABLE)` takes no pointer arguments.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
        if prev_dump >= 0 {
            // SAFETY: restoring previous dumpable state for the shared test harness.
            let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, prev_dump, 0, 0, 0) };
        }

        // SBX-06: path_has_dot_components & apply_landlock reject `.` and `..`.
        assert!(path_has_dot_components(std::path::Path::new("/tmp/../etc")));
        assert!(path_has_dot_components(std::path::Path::new("/tmp/./etc")));
        assert!(path_has_dot_components(std::path::Path::new("/tmp/.")));
        assert!(!path_has_dot_components(std::path::Path::new("/tmp/ok")));
        assert_eq!(
            apply_landlock(&[LandlockRule {
                path: std::path::PathBuf::from("/tmp/../etc"),
                access: landlock_access::READ_ONLY,
            }])
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            apply_landlock(&[LandlockRule {
                path: std::path::PathBuf::from("/tmp/./etc"),
                access: landlock_access::READ_ONLY,
            }])
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::InvalidInput
        );

        // SBX-01: live thread confinement via Landlock NetworkPolicy::DenyAll + apply_network_seccomp()
        let net_res = std::thread::spawn(|| {
            let st_ll = apply_landlock_with_net(
                &[LandlockRule {
                    path: std::path::PathBuf::from("/tmp"),
                    access: landlock_access::READ_ONLY,
                }],
                NetworkPolicy::DenyAll,
            )
            .expect("apply_landlock_with_net");
            let st_sc = apply_network_seccomp().expect("apply_network_seccomp");
            assert_eq!(st_sc, SeccompStatus::Enforced);
            // AF_INET & AF_INET6 socket creation MUST fail with EACCES!
            // SAFETY: `socket(2)` takes plain integer constants.
            let s4 = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            assert!(s4 < 0, "expected AF_INET socket to be blocked by seccomp");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EACCES)
            );
            // SAFETY: `socket(2)` takes plain integer constants.
            let s6 = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
            assert!(
                s6 < 0,
                "expected AF_INET6 UDP socket to be blocked by seccomp"
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EACCES)
            );
            // AF_UNIX (used by CUPS sidechannel) MUST still succeed!
            assert!(UnixStream::pair().is_ok());
            st_ll
        })
        .join()
        .unwrap();
        if landlock_abi_version().is_some() {
            assert!(matches!(net_res, LandlockStatus::Enforced { .. }));
        }

        // Also exercise Landlock NetworkPolicy::AllowAll path in a dedicated thread.
        let allow_res = std::thread::spawn(|| {
            apply_landlock_with_net(
                &[LandlockRule {
                    path: std::path::PathBuf::from("/tmp"),
                    access: landlock_access::READ_ONLY,
                }],
                NetworkPolicy::AllowAll,
            )
            .expect("apply_landlock AllowAll")
        })
        .join()
        .unwrap();
        if landlock_abi_version().is_some() {
            assert!(matches!(allow_res, LandlockStatus::Enforced { .. }));
        }

        // Coordinator #12 safe helpers: fill_random, try_lock_exclusive, open_dir_nofollow,
        // openat_nofollow, open_no_symlinks (+ fallback), rename_noreplace (+ fallback), open_exec_nofollow.
        fill_random(&mut []).expect("empty random ok");
        let mut r1 = [0u8; 32];
        let mut r2 = [0u8; 32];
        fill_random(&mut r1).expect("fill_random 1");
        fill_random(&mut r2).expect("fill_random 2");
        assert_ne!(r1, [0u8; 32]);
        assert_ne!(r1, r2);
        let mut r3 = [0u8; 16];
        fs::fill_random_urandom(&mut r3).expect("fill_random_urandom");
        assert_ne!(r3, [0u8; 16]);

        let dir = std::env::temp_dir().join(format!("pw-sys-helpers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();

        // try_lock_exclusive
        let lock_path = dir.join("daemon.lock");
        std::fs::write(&lock_path, b"").unwrap();
        let f1 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        let f2 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(try_lock_exclusive(&f1).unwrap());
        assert!(!try_lock_exclusive(&f2).unwrap());
        drop(f1);
        assert!(try_lock_exclusive(&f2).unwrap());
        assert!(fs::try_lock_exclusive_fd(-1).is_err());

        // open_dir_nofollow + openat_nofollow
        let sub = dir.join("ssl");
        std::fs::create_dir_all(&sub).unwrap();
        let key_path = sub.join("server.key");
        std::fs::write(&key_path, b"KEYDATA").unwrap();
        let dir_fd = open_dir_nofollow(&sub).expect("open_dir_nofollow");
        let mut kf = openat_nofollow(&dir_fd, "server.key", libc::O_RDONLY, 0).expect("openat");
        let mut buf = String::new();
        kf.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "KEYDATA");
        // Reject bad names in openat_nofollow
        for bad_name in ["", ".", "..", "a/b", "/abs", "bad\0name"] {
            assert!(openat_nofollow(&dir_fd, bad_name, libc::O_RDONLY, 0).is_err());
        }
        // Reject symlink dir and non-dir in open_dir_nofollow; symlink leaf in openat_nofollow
        let dir_sym = dir.join("ssl_sym");
        std::os::unix::fs::symlink(&sub, &dir_sym).unwrap();
        assert!(open_dir_nofollow(&dir_sym).is_err());
        assert!(open_dir_nofollow(&key_path).is_err());
        let leaf_sym = sub.join("key_sym");
        std::os::unix::fs::symlink(&key_path, &leaf_sym).unwrap();
        assert!(openat_nofollow(&dir_fd, "key_sym", libc::O_RDONLY, 0).is_err());
        #[cfg(target_os = "linux")]
        {
            assert!(openat_nofollow(&dir_fd, "server.key", libc::O_PATH, 0).is_ok());
            assert_eq!(
                openat_nofollow(&dir_fd, "key_sym", libc::O_PATH, 0)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ELOOP)
            );
        }

        // open_no_symlinks + component-wise fallback
        assert!(open_no_symlinks(&key_path, libc::O_RDONLY).is_ok());
        assert!(open_no_symlinks(&leaf_sym, libc::O_RDONLY).is_err());
        assert!(open_no_symlinks(dir_sym.join("server.key"), libc::O_RDONLY).is_err());
        assert_eq!(
            open_no_symlinks(&key_path, libc::O_RDONLY | libc::O_CREAT)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        // O_DIRECTORY must work on real dirs (must NOT trip O_TMPFILE bit overlap) and fail on symlinks.
        assert!(open_no_symlinks(&sub, libc::O_RDONLY | libc::O_DIRECTORY).is_ok());
        assert!(open_no_symlinks(&dir_sym, libc::O_RDONLY | libc::O_DIRECTORY).is_err());
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                open_no_symlinks(&sub, libc::O_RDWR | libc::O_TMPFILE)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
            // O_PATH succeeds on real file and rejects trailing symlink with ELOOP on BOTH openat2 & fallback.
            assert!(open_no_symlinks(&key_path, libc::O_PATH).is_ok());
            assert_eq!(
                open_no_symlinks(&leaf_sym, libc::O_PATH)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ELOOP)
            );
            assert!(fs::open_no_symlinks_fallback(&key_path, libc::O_PATH).is_ok());
            assert_eq!(
                fs::open_no_symlinks_fallback(&leaf_sym, libc::O_PATH)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ELOOP)
            );
        }
        assert!(fs::open_no_symlinks_fallback(&sub, libc::O_RDONLY | libc::O_DIRECTORY).is_ok());
        assert!(
            fs::open_no_symlinks_fallback(&dir_sym, libc::O_RDONLY | libc::O_DIRECTORY).is_err()
        );
        assert!(fs::open_no_symlinks_fallback(&key_path, libc::O_RDONLY).is_ok());
        assert!(fs::open_no_symlinks_fallback(&leaf_sym, libc::O_RDONLY).is_err());
        assert!(
            fs::open_no_symlinks_fallback(&dir_sym.join("server.key"), libc::O_RDONLY).is_err()
        );
        assert!(fs::open_no_symlinks_fallback(std::path::Path::new(""), libc::O_RDONLY).is_err());
        assert!(
            fs::open_no_symlinks_fallback(&dir.join("ssl/../ssl/server.key"), libc::O_RDONLY)
                .is_err()
        );
        assert!(fs::open_no_symlinks_fallback(std::path::Path::new("/"), libc::O_RDONLY).is_ok());
        assert!(fs::open_no_symlinks_fallback(std::path::Path::new("."), libc::O_RDONLY).is_ok());
        assert!(fs::open_no_symlinks_fallback(std::path::Path::new("/"), libc::O_RDWR).is_err());
        assert!(fs::open_no_symlinks_fallback(
            std::path::Path::new("/nonexistent_sys_dir_xyz/file"),
            libc::O_RDONLY
        )
        .is_err());

        // rename_noreplace + link fallback
        let src1 = dir.join("src1");
        let dst1 = dir.join("dst1");
        std::fs::write(&src1, b"v1").unwrap();
        rename_noreplace(&src1, &dst1).expect("rename_noreplace fresh");
        assert!(!src1.exists());
        assert_eq!(std::fs::read(&dst1).unwrap(), b"v1");
        // Must NOT clobber existing dst1!
        let src2 = dir.join("src2");
        std::fs::write(&src2, b"v2").unwrap();
        assert_eq!(
            rename_noreplace(&src2, &dst1).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&dst1).unwrap(), b"v1");
        assert_eq!(std::fs::read(&src2).unwrap(), b"v2");
        // Link fallback path
        let dst2 = dir.join("dst2");
        fs::rename_noreplace_link_fallback(&src2, &dst2).expect("link fallback fresh");
        assert_eq!(std::fs::read(&dst2).unwrap(), b"v2");
        let src3 = dir.join("src3");
        std::fs::write(&src3, b"v3").unwrap();
        assert_eq!(
            fs::rename_noreplace_link_fallback(&src3, &dst2)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AlreadyExists
        );

        // SBX-04: open_exec_nofollow + reopen_pinned_script_fd + execveat_fd error paths
        let script = dir.join("run.sh");
        std::fs::write(&script, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let efd = open_exec_nofollow(&script).expect("open_exec_nofollow");
        assert_eq!(efd.path(), script.as_path());
        assert!(efd.is_file());
        assert_ne!(efd.mode() & 0o111, 0);
        assert_ne!(efd.ino(), 0);
        let _ = efd.dev();
        let _ = efd.uid();
        #[cfg(target_os = "linux")]
        assert!(sandbox::reopen_pinned_script_fd(&efd).is_some());
        // Non-shebang file returns None from reopen_pinned_script_fd
        let non_script = dir.join("data.bin");
        std::fs::write(&non_script, b"NOT_SHEBANG").unwrap();
        let efd_bin = open_exec_nofollow(&non_script).expect("open non_script");
        #[cfg(target_os = "linux")]
        assert!(sandbox::reopen_pinned_script_fd(&efd_bin).is_none());
        // Symlink rejected atomically
        let sym_exec = dir.join("sym.sh");
        std::os::unix::fs::symlink(&script, &sym_exec).unwrap();
        assert_eq!(
            open_exec_nofollow(&sym_exec).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(open_exec_nofollow(std::path::Path::new("/bad\0exec")).is_err());
        // execveat_fd NUL rejection & in-process error paths (bad shebang interpreter + non-exec file)
        let empty_env: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        assert!(execveat_fd(&efd, "bad\0argv0", &[], &empty_env).is_err());
        assert!(execveat_fd(&efd, "ok", &["bad\0arg".into()], &empty_env).is_err());
        let bad_env = std::collections::HashMap::from([("K".into(), "bad\0v".into())]);
        assert!(execveat_fd(&efd, "ok", &[], &bad_env).is_err());

        // Exercise both attempt 1 (ENOENT on CLOEXEC script) and attempt 2 (reopen_pinned_script_fd
        // + execveat returning ENOENT for nonexistent interpreter) cleanly in-process!
        let bad_interp_script = dir.join("bad_interp.sh");
        std::fs::write(&bad_interp_script, b"#!/nonexistent/sys-interp-xyz\n").unwrap();
        std::fs::set_permissions(&bad_interp_script, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let efd_bad_interp = open_exec_nofollow(&bad_interp_script).expect("open bad_interp");
        let sample_env = std::collections::HashMap::from([("PRINTER".into(), "p1".into())]);
        assert_eq!(
            execveat_fd(&efd_bad_interp, "p1", &["arg1".into()], &sample_env)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );

        // Non-executable file fails in-process with PermissionDenied on both execveat and fallback.
        std::fs::set_permissions(&non_script, std::fs::Permissions::from_mode(0o644)).unwrap();
        let efd_noexec = open_exec_nofollow(&non_script).expect("open non_exec");
        assert!(execveat_fd(&efd_noexec, "noexec", &[], &empty_env).is_err());
        let null_argv = [c"noexec".as_ptr(), std::ptr::null()];
        let null_env = [std::ptr::null()];
        assert!(sandbox::execve_verified_fallback(&efd_noexec, &null_argv, &null_env).is_err());

        // Replace file at path with a new inode: fallback MUST detect (dev, ino) mismatch!
        let swapped = dir.join("swap.sh");
        std::fs::write(&swapped, b"#!/nonexistent/a\n").unwrap();
        std::fs::set_permissions(&swapped, std::fs::Permissions::from_mode(0o755)).unwrap();
        let efd_swap = open_exec_nofollow(&swapped).expect("open swap");
        std::fs::remove_file(&swapped).unwrap();
        assert!(sandbox::execve_verified_fallback(&efd_swap, &null_argv, &null_env).is_err());
        std::fs::write(&swapped, b"#!/nonexistent/b\n").unwrap();
        assert_eq!(
            sandbox::execve_verified_fallback(&efd_swap, &null_argv, &null_env)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
