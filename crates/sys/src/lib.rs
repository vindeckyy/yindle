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
    atomic_write_secure, clear_nonblock, create_dir_all_secure, fill_random, flock_exclusive,
    flock_unlock, open_append_nofollow, open_char_device_noctty, open_char_device_nonblock,
    open_dir_nofollow, open_no_symlinks, open_nofollow, open_readonly_nofollow,
    open_write_nofollow, openat_nofollow, openat_regular_nofollow, read_file_at_nofollow_bounded,
    read_file_nofollow_bounded, rename_noreplace, try_lock_exclusive, FlockGuard, TempDir,
};
#[cfg(unix)]
pub use net::{
    local_interfaces, max_sun_path, peer_cred, set_socket_timeouts, socket_family,
    socket_ipv6_v6only, LocalInterface,
};
#[cfg(unix)]
pub use nss::{
    check_password, check_password_with_identity, constant_time_eq, crypt_r_hash, gid_of,
    group_name_of_gid, groups_of, is_shadow_entry_usable, is_valid_username, name_of_uid,
    resolve_user_by_name, resolve_user_by_uid, uid_of, user_primary_gid, zeroize_bytes,
    zeroize_string, zeroize_vec, ResolvedUser, ZeroizingString, MAX_USERNAME_LEN,
};
#[cfg(unix)]
pub use pam::{
    pam_authenticate, pam_authenticate_cups, pam_authenticate_cups_with_rhost,
    pam_authenticate_with_rhost, pam_available, PamOutcome,
};
#[cfg(unix)]
pub use sandbox::{
    apply_landlock, apply_landlock_rules, apply_landlock_with_net, apply_network_seccomp,
    current_euid_egid, drop_group_privileges, drop_privileges, egid, euid, execveat_fd, kill_pid,
    kill_process_group, landlock_abi_version, landlock_access, landlock_net_access,
    open_exec_nofollow, path_has_dot_components, require_landlock_enforced, set_nice,
    set_no_new_privs, set_non_dumpable, set_rlimits, set_umask, wire_child_fds, ExecutableFd,
    LandlockPathRule, LandlockRule, LandlockStatus, NetworkPolicy, Rlimits, SeccompStatus, SIGHUP,
    SIGINT, SIGKILL, SIGTERM,
};
#[cfg(unix)]
pub use systemd::{
    gethostname, sd_listen_fds, sd_notify, sd_notify_to_socket, sd_notify_unset_env,
};
#[cfg(unix)]
pub use termios::{open_pty_pair, Termios};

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
        #[cfg(target_os = "macos")]
        let root_group = "wheel";
        #[cfg(not(target_os = "macos"))]
        let root_group = "root";

        assert_eq!(uid_of("root"), Some(0));
        assert_eq!(gid_of(root_group), Some(0));
        assert_eq!(user_primary_gid("root"), Some(0));
        assert_eq!(name_of_uid(0).as_deref(), Some("root"));
        assert_eq!(group_name_of_gid(0).as_deref(), Some(root_group));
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
        #[cfg(target_os = "macos")]
        let root_group = "wheel";
        #[cfg(not(target_os = "macos"))]
        let root_group = "root";

        // Start with tiny 4-byte scratch buffer to force ERANGE retries.
        assert_eq!(nss::gid_of_with_buf(root_group, 4), Some(0));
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
            Some(root_group)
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
        #[cfg(target_os = "linux")]
        let non_pam_lib = c"libcrypt.so.1";
        #[cfg(target_os = "macos")]
        let non_pam_lib = c"/usr/lib/libSystem.B.dylib";
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let non_pam_lib = c"libc.so";
        assert_eq!(
            pam::load_pam_from(&[non_pam_lib]).err(),
            Some(pam::PamLoadError::LoadFailed)
        );
    }

    #[cfg(target_os = "linux")]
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
        #[cfg(target_os = "macos")]
        let root_group = "wheel";
        #[cfg(not(target_os = "macos"))]
        let root_group = "root";

        let handles: Vec<_> = (0..8)
            .map(|i| {
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        assert_eq!(uid_of("root"), Some(0));
                        assert_eq!(gid_of(root_group), Some(0));
                        assert_eq!(name_of_uid(0).as_deref(), Some("root"));
                        assert_eq!(group_name_of_gid(0).as_deref(), Some(root_group));
                        assert_ne!(groups_of("root"), Vec::<String>::new());
                        #[cfg(target_os = "linux")]
                        {
                            let salt = format!("$6$saltthread{i:04}$");
                            let h = crypt_r_hash("hunter2", &salt).expect("crypt_r must succeed");
                            assert!(h.starts_with(&salt));
                            assert_eq!(crypt_r_hash("hunter2", &h).as_deref(), Some(h.as_str()));
                        }
                        #[cfg(not(target_os = "linux"))]
                        let _ = i;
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
        unsafe extern "C" fn fake_set_item(
            _h: *mut pam::PamHandle,
            _item_type: libc::c_int,
            _item: *const libc::c_void,
        ) -> libc::c_int {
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
            set_item: fake_set_item,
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
        // 6. Exercise `set_item` via `run_pam_with_api_and_rhost`.
        assert_eq!(
            pam::run_pam_with_api_and_rhost(api, "cups", "alice", "secret", Some("127.0.0.1")),
            PamOutcome::Authenticated("alice_canonical".into())
        );
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 8);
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
        unsafe extern "C" fn stub_set_item(
            _h: *mut pam::PamHandle,
            _t: libc::c_int,
            _item: *const libc::c_void,
        ) -> libc::c_int {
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
            set_item: stub_set_item,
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

        // Exercise stub function pointers via run_pam_with_api and run_pam_with_api_and_rhost.
        assert_eq!(
            pam::run_pam_with_api(api, "cups", "alice", "secret"),
            PamOutcome::Authenticated("alice".into())
        );
        assert_eq!(
            pam::run_pam_with_api_and_rhost(api, "cups", "alice", "secret", Some("127.0.0.1")),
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
    #[allow(clippy::too_many_lines)]
    fn drop_privileges_ordering_and_verification() {
        struct MockOps {
            log: Vec<&'static str>,
            ids: sandbox::ProcessIds,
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
            fn get_process_ids(&self) -> std::io::Result<sandbox::ProcessIds> {
                Ok(self.ids)
            }
            fn no_new_privs(&mut self) -> std::io::Result<()> {
                self.log.push("no_new_privs");
                Ok(())
            }
        }

        let make_ids = |u: u32, g: u32| sandbox::ProcessIds {
            ruid: u,
            euid: u,
            suid: u,
            rgid: g,
            egid: g,
            sgid: g,
        };

        let mut ops = MockOps {
            log: Vec::new(),
            ids: make_ids(1000, 1000),
        };
        sandbox::drop_privileges_with_ops(1000, 1000, Some("lp"), &mut ops).unwrap();
        assert_eq!(
            ops.log,
            vec!["initgroups", "setgid", "setuid", "no_new_privs"]
        );

        // Unknown uid with no username clears supplementary groups via setgroups(0).
        let mut ops2 = MockOps {
            log: Vec::new(),
            ids: make_ids(999_991, 999_991),
        };
        sandbox::drop_privileges_with_ops(999_991, 999_991, None, &mut ops2).unwrap();
        assert_eq!(
            ops2.log,
            vec!["clear_groups", "setgid", "setuid", "no_new_privs"]
        );

        // Verification mismatch fails closed across ALL real/effective/saved UID & GID slots.
        for bad_ids in [
            sandbox::ProcessIds {
                ruid: 0,
                ..make_ids(1000, 1000)
            },
            sandbox::ProcessIds {
                euid: 0,
                ..make_ids(1000, 1000)
            },
            sandbox::ProcessIds {
                suid: 0,
                ..make_ids(1000, 1000)
            },
            sandbox::ProcessIds {
                rgid: 0,
                ..make_ids(1000, 1000)
            },
            sandbox::ProcessIds {
                egid: 0,
                ..make_ids(1000, 1000)
            },
            sandbox::ProcessIds {
                sgid: 0,
                ..make_ids(1000, 1000)
            },
        ] {
            let mut ops_bad = MockOps {
                log: Vec::new(),
                ids: bad_ids,
            };
            assert_eq!(
                sandbox::drop_privileges_with_ops(1000, 1000, Some("lp"), &mut ops_bad)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied,
                "expected mismatch failure for {bad_ids:?}"
            );
        }

        // NUL username rejected.
        let mut ops4 = MockOps {
            log: Vec::new(),
            ids: make_ids(1000, 1000),
        };
        assert_eq!(
            sandbox::drop_privileges_with_ops(1000, 1000, Some("bad\0u"), &mut ops4)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );

        // CRYPTO-15: `drop_group_privileges` clears supplementary groups and sets/verifies GID
        // while keeping UID 0 untouched, rejects gid 0, and fails on any GID slot mismatch.
        assert_eq!(
            drop_group_privileges(0).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        let mut ops_grp = MockOps {
            log: Vec::new(),
            ids: make_ids(0, 7),
        };
        sandbox::drop_group_privileges_with_ops(7, &mut ops_grp).unwrap();
        assert_eq!(ops_grp.log, vec!["clear_groups", "setgid"]);

        for bad_gid_ids in [
            sandbox::ProcessIds {
                rgid: 0,
                ..make_ids(0, 7)
            },
            sandbox::ProcessIds {
                egid: 0,
                ..make_ids(0, 7)
            },
            sandbox::ProcessIds {
                sgid: 0,
                ..make_ids(0, 7)
            },
        ] {
            let mut ops_bad_g = MockOps {
                log: Vec::new(),
                ids: bad_gid_ids,
            };
            assert_eq!(
                sandbox::drop_group_privileges_with_ops(7, &mut ops_bad_g)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }

        // BUG-45: `set_socket_timeouts` applies SO_RCVTIMEO/SO_SNDTIMEO on live sockets
        // and rejects zero duration / negative fd / non-socket files.
        assert_eq!(
            set_socket_timeouts(-1, std::time::Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let (mut s_a, _s_b) = UnixStream::pair().expect("unix pair");
        assert_eq!(
            set_socket_timeouts(s_a.as_raw_fd(), std::time::Duration::ZERO)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        set_socket_timeouts(s_a.as_raw_fd(), std::time::Duration::from_millis(50))
            .expect("set_socket_timeouts on unix socket");
        let mut b = [0u8; 1];
        let err = s_a.read(&mut b).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "expected timeout/wouldblock after SO_RCVTIMEO, got {err:?}"
        );
        let devnull = std::fs::File::open("/dev/null").expect("open /dev/null");
        assert!(
            set_socket_timeouts(devnull.as_raw_fd(), std::time::Duration::from_secs(1)).is_err()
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
            let ids = os_ops.get_process_ids().expect("get_process_ids");
            assert_eq!(ids.euid, euid());
            assert_eq!(ids.egid, egid());
            assert!(os_ops.setgid(ids.egid).is_ok());
            assert!(os_ops.setuid(ids.euid).is_ok());
            if ids.euid != 0 {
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

        // Open a real PTY pair to exercise tcgetattr/tcsetattr/drain on both Linux and macOS.
        let (_ptmx, slave, _) = open_pty_pair().expect("open_pty_pair");
        let tty_fd = slave.as_raw_fd();
        let mut tio = Termios::get(tty_fd).expect("Termios::get on PTY slave");
        assert!(tio.set_baud(Termios::baud(115_200).unwrap()));
        for p in ["odd", "even", "space", "mark", "none"] {
            tio.set_parity(p);
        }
        for b in ["5", "6", "7", "8"] {
            tio.set_bits(b);
        }
        tio.set_stop_bits("2");
        tio.set_stop_bits("1");
        tio.set_flow("soft");
        assert!(!tio.is_dtrdsr());
        tio.set_flow("hard");
        assert!(!tio.is_dtrdsr());
        tio.set_flow("none");
        assert!(!tio.is_dtrdsr());
        // `set()` with DTR/DSR flow off takes the false path of its guard.
        assert!(tio.set(tty_fd));
        tio.set_flow("dtrdsr");
        assert!(tio.is_dtrdsr());
        assert!(tio.set(tty_fd));
        Termios::drain(tty_fd);
        let _ = Termios::is_dsr_ready(tty_fd);
        let _ = Termios::set_dtr(tty_fd, false);
    }

    #[test]
    fn peer_cred_short_len_and_systemd_fd_hole_stop() {
        #[cfg(target_os = "linux")]
        {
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
        }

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

        // NSS-01 / CRYPTO-AUTH-04: timing floor clamps max(d1, d2) into [MIN_TIMING_FLOOR, MAX_OBSERVED_FLOOR] (250ms).
        assert_eq!(
            nss::compute_timing_floor(Duration::from_millis(10), Duration::from_millis(80)),
            Duration::from_millis(80)
        );
        assert_eq!(
            nss::compute_timing_floor(Duration::from_millis(10), Duration::from_millis(400)),
            nss::MAX_OBSERVED_FLOOR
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
        // CS-05: set_non_dumpable disables core dumps / ptrace attachment.
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `prctl(PR_GET_DUMPABLE)` takes no pointer arguments.
            let prev_dump = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
            set_non_dumpable().expect("set_non_dumpable");
            // SAFETY: `prctl(PR_GET_DUMPABLE)` takes no pointer arguments.
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
            if prev_dump >= 0 {
                // SAFETY: restoring previous dumpable state for the shared test harness.
                let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, prev_dump, 0, 0, 0) };
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            set_non_dumpable().expect("set_non_dumpable");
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
            #[cfg(target_os = "linux")]
            {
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
                // io_uring_setup MUST also fail with EACCES (CRYPTO-AUTH-01 / BUG-BINS-01)!
                // SAFETY: `SYS_io_uring_setup` with 0/NULL is intercepted by seccomp before kernel execution.
                let ur = unsafe {
                    libc::syscall(
                        libc::SYS_io_uring_setup,
                        0u32,
                        std::ptr::null_mut::<libc::c_void>(),
                    )
                };
                assert!(ur < 0, "expected io_uring_setup to be blocked by seccomp");
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EACCES)
                );
                // On x86_64, x32 ABI `0x4000_0000 | SYS_socket` MUST fail with EACCES!
                #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
                {
                    let x32_nr = libc::c_long::from(sandbox::X32_SYSCALL_BIT) | libc::SYS_socket;
                    // SAFETY: intercepted by seccomp before execution.
                    let sx = unsafe { libc::syscall(x32_nr, libc::AF_INET, libc::SOCK_STREAM, 0) };
                    assert!(
                        sx < 0,
                        "expected x32 socket syscall to be blocked by seccomp"
                    );
                    assert_eq!(
                        std::io::Error::last_os_error().raw_os_error(),
                        Some(libc::EACCES)
                    );
                }
                // AF_UNIX (used by CUPS sidechannel) MUST still succeed!
                assert!(UnixStream::pair().is_ok());
            }
            #[cfg(not(target_os = "linux"))]
            assert_eq!(st_sc, SeccompStatus::Unsupported);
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
        #[cfg(not(target_os = "linux"))]
        assert!(efd_bin.is_file());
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

    // -----------------------------------------------------------------------
    // Wave 1 security & bug-fix regression tests
    // -----------------------------------------------------------------------

    #[test]
    fn euid_egid_and_fill_random_multi_chunk() {
        // CRYPTO-TLS-02 / BUG-CORE-01: safe libc-backed euid/egid never return u32::MAX sentinel.
        // SAFETY: `geteuid` and `getegid` are always safe.
        #[allow(clippy::unnecessary_cast)]
        let (os_user, os_group) = unsafe { (libc::geteuid() as u32, libc::getegid() as u32) };
        assert_eq!(euid(), os_user);
        assert_eq!(egid(), os_group);
        assert_eq!(current_euid_egid(), (os_user, os_group));
        assert_ne!(euid(), u32::MAX);
        assert_ne!(egid(), u32::MAX);

        // CRYPTO-TLS-11: fill_random handles empty, small, exact-256, and >256 byte buffers
        // (exercising multi-chunk getentropy on macOS/BSD and getrandom on Linux).
        for len in [0usize, 1, 16, 256, 257, 600] {
            let mut a = vec![0u8; len];
            let mut b = vec![0u8; len];
            fill_random(&mut a).expect("fill_random a");
            fill_random(&mut b).expect("fill_random b");
            if len >= 16 {
                assert!(a.iter().any(|&x| x != 0), "len={len} all zero");
                assert_ne!(a, b, "len={len} repeated CSPRNG output");
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fs_fifo_nonblock_bounded_reads_tempdir_and_trailing_slash() {
        // CRYPTO-TLS-11: TempDir creates 0o700 private directory with CSPRNG name and cleans up on drop.
        let tmp = TempDir::new("yindle-sys-test-").expect("TempDir::new");
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
        let tmp_mode = std::fs::symlink_metadata(&root)
            .expect("stat tempdir")
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(tmp_mode, 0o700, "TempDir must be mode 0o700");

        let nested_tmp = TempDir::new_in(&root, "sub-").expect("TempDir::new_in");
        let nested_path = nested_tmp.path().to_path_buf();
        assert_eq!(
            std::fs::symlink_metadata(&nested_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        drop(nested_tmp);
        assert!(!nested_path.exists(), "TempDir must remove itself on drop");

        // Bad TempDir prefixes rejected.
        for bad_prefix in ["a/b", "bad\0p", ".", ".."] {
            assert_eq!(
                TempDir::new_in(&root, bad_prefix).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }

        // create_dir_all_secure sets exact requested mode (not default 0o755) and rejects symlinks.
        let priv_dir = root.join("nested/private");
        create_dir_all_secure(&priv_dir, 0o700).expect("create_dir_all_secure 0700");
        assert_eq!(
            std::fs::symlink_metadata(&priv_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        // Tightens an already-existing 0o755 directory owned by us to 0o700.
        std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        create_dir_all_secure(&priv_dir, 0o700).expect("tighten existing dir");
        assert_eq!(
            std::fs::symlink_metadata(&priv_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        let dir_link = root.join("dir_link");
        std::os::unix::fs::symlink(&priv_dir, &dir_link).unwrap();
        assert!(create_dir_all_secure(&dir_link, 0o700).is_err());

        // CRYPTO-TLS-03 / BUG-BINS-12: FIFOs must fail immediately (O_NONBLOCK) without blocking!
        let fifo = root.join("trap.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path for `mkfifo`.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        assert!(open_readonly_nofollow(&fifo).is_err());
        assert!(open_nofollow(&fifo, true, false, 0o600).is_err());
        assert!(open_write_nofollow(&fifo, false, 0o600).is_err());
        assert!(open_append_nofollow(&fifo, 0o600).is_err());
        assert!(read_file_nofollow_bounded(&fifo, 1024).is_err());
        let dir_fd = open_dir_nofollow(&root).expect("open_dir_nofollow root");
        assert!(openat_regular_nofollow(&dir_fd, "trap.fifo", false, false, 0).is_err());
        assert!(read_file_at_nofollow_bounded(&dir_fd, "trap.fifo", 1024).is_err());

        // Verify regular file opens clear O_NONBLOCK after fstat confirms S_IFREG.
        let reg = root.join("regular.txt");
        atomic_write_secure(&reg, b"0123456789", 0o600, false).expect("atomic_write_secure");
        for opened in [
            open_readonly_nofollow(&reg).unwrap(),
            open_write_nofollow(&reg, false, 0o600).unwrap(),
            open_append_nofollow(&reg, 0o600).unwrap(),
            openat_regular_nofollow(&dir_fd, "regular.txt", false, false, 0).unwrap(),
        ] {
            // SAFETY: querying file status flags on a live open File.
            let fl = unsafe { libc::fcntl(opened.as_raw_fd(), libc::F_GETFL) };
            assert!(fl >= 0);
            assert_eq!(
                fl & libc::O_NONBLOCK,
                0,
                "O_NONBLOCK must be cleared after S_IFREG verification"
            );
        }

        // open_write_nofollow creates a new regular file and does not truncate before fstat.
        let wfile = root.join("written.txt");
        {
            use std::io::Write;
            let mut f = open_write_nofollow(&wfile, true, 0o600).unwrap();
            f.write_all(b"hello").unwrap();
        }
        assert_eq!(read_file_nofollow_bounded(&wfile, 5).unwrap(), b"hello");

        // Bounded reads: exact size succeeds; max_bytes + 1 fails closed with InvalidData.
        assert_eq!(read_file_nofollow_bounded(&reg, 10).unwrap(), b"0123456789");
        assert_eq!(
            read_file_nofollow_bounded(&reg, 9).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(
            read_file_at_nofollow_bounded(&dir_fd, "regular.txt", 10).unwrap(),
            b"0123456789"
        );
        assert_eq!(
            read_file_at_nofollow_bounded(&dir_fd, "regular.txt", 9)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        let sym = root.join("sym.txt");
        std::os::unix::fs::symlink(&reg, &sym).unwrap();
        assert!(read_file_nofollow_bounded(&sym, 1024).is_err());
        assert!(read_file_at_nofollow_bounded(&dir_fd, "sym.txt", 1024).is_err());

        // open_char_device_nonblock leaves O_NONBLOCK set until clear_nonblock is called.
        let devnull = open_char_device_nonblock(std::path::Path::new("/dev/null"), true)
            .expect("open_char_device_nonblock /dev/null");
        // SAFETY: querying flags on open File.
        let fl_before = unsafe { libc::fcntl(devnull.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(fl_before & libc::O_NONBLOCK, 0);
        clear_nonblock(&devnull).expect("clear_nonblock");
        // SAFETY: querying flags on open File.
        let fl_after = unsafe { libc::fcntl(devnull.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(fl_after & libc::O_NONBLOCK, 0);
        assert!(open_char_device_nonblock(&reg, false).is_err());

        // BUG-BINS-12: `open_no_symlinks` and fallback both reject `..` AND trailing `/` on regular files.
        let dotdot = root.join("nested/../regular.txt");
        assert_eq!(
            open_no_symlinks(&dotdot, libc::O_RDONLY)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            fs::open_no_symlinks_fallback(&dotdot, libc::O_RDONLY)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let trailing_slash_reg = std::path::PathBuf::from(format!("{}/", reg.display()));
        assert!(
            open_no_symlinks(&trailing_slash_reg, libc::O_RDONLY).is_err(),
            "trailing slash on regular file must fail"
        );
        assert!(
            fs::open_no_symlinks_fallback(&trailing_slash_reg, libc::O_RDONLY).is_err(),
            "fallback must also reject trailing slash on regular file"
        );
        let trailing_slash_dir = std::path::PathBuf::from(format!("{}/", priv_dir.display()));
        assert!(fs::open_no_symlinks_fallback(&trailing_slash_dir, libc::O_RDONLY).is_ok());

        drop(dir_fd);
        drop(tmp);
        assert!(!root.exists());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sandbox_seccomp_bpf_blocks_x32_iouring_socketcall_and_net() {
        /// Minimal exact classic-BPF interpreter for `struct seccomp_data`
        /// (64-byte packet: nr@0, arch@4, ip@8, args[0..6]@16..64).
        fn eval_seccomp_bpf(
            prog: &[sandbox::SockFilter],
            arch: u32,
            nr: u32,
            arg0: u64,
            big_endian: bool,
        ) -> u32 {
            let mut pkt = [0u8; 64];
            let put32 = |buf: &mut [u8], off: usize, v: u32| {
                let bytes = if big_endian {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                };
                buf[off..off + 4].copy_from_slice(&bytes);
            };
            put32(&mut pkt, 0, nr);
            put32(&mut pkt, 4, arch);
            let arg0_bytes = if big_endian {
                arg0.to_be_bytes()
            } else {
                arg0.to_le_bytes()
            };
            pkt[16..24].copy_from_slice(&arg0_bytes);

            let mut acc: u32 = 0;
            let mut pc: usize = 0;
            let mut steps = 0;
            while pc < prog.len() {
                steps += 1;
                assert!(steps <= 64, "cBPF loop detected");
                let insn = prog[pc];
                pc += 1;
                match insn.code {
                    sandbox::BPF_LD_W_ABS => {
                        let off = usize::try_from(insn.k).unwrap();
                        let b: [u8; 4] = pkt[off..off + 4].try_into().unwrap();
                        acc = if big_endian {
                            u32::from_be_bytes(b)
                        } else {
                            u32::from_le_bytes(b)
                        };
                    }
                    sandbox::BPF_JMP_JEQ_K => {
                        pc += usize::from(if acc == insn.k { insn.jt } else { insn.jf });
                    }
                    sandbox::BPF_JMP_JGE_K => {
                        pc += usize::from(if acc >= insn.k { insn.jt } else { insn.jf });
                    }
                    sandbox::BPF_RET_K => return insn.k,
                    other => panic!("unexpected BPF opcode {other:#x}"),
                }
            }
            panic!("cBPF fell off end of program");
        }

        const AUDIT_X86_64: u32 = 0xC000_003E;
        const AUDIT_AARCH64: u32 = 0xC000_00B7;
        const AUDIT_S390X: u32 = 0x8000_0016;
        const EACCES_LINUX: u32 = 13;
        let deny = sandbox::SECCOMP_RET_ERRNO | EACCES_LINUX;

        // 1. x86_64 profile (deny_x32 = true, io_uring = 425/426/427, SYS_socket = 41)
        let x86_64_prog =
            sandbox::build_network_seccomp_bpf_for_config(sandbox::SeccompBpfConfig {
                audit_arch: AUDIT_X86_64,
                sys_socket: 41,
                af_unix: 1,
                eacces: EACCES_LINUX,
                sys_io_uring_setup: 425,
                sys_io_uring_enter: 426,
                sys_io_uring_register: 427,
                deny_x32: true,
                sys_socketcall: None,
                args0_lo_offset: 16,
            })
            .expect("x86_64 BPF");

        // Wrong arch (e.g. i386 compat) -> DENY
        assert_eq!(
            eval_seccomp_bpf(&x86_64_prog, 0x4000_0003, 1, 0, false),
            deny
        );
        // x32 ABI bypass attempts (CRYPTO-AUTH-01 / BUG-BINS-01) -> DENY
        assert_eq!(
            eval_seccomp_bpf(&x86_64_prog, AUDIT_X86_64, 0x4000_0000 | 0x29, 2, false),
            deny
        );
        assert_eq!(
            eval_seccomp_bpf(&x86_64_prog, AUDIT_X86_64, 0x4000_0000 | 0x29, 1, false),
            deny
        );
        assert_eq!(
            eval_seccomp_bpf(&x86_64_prog, AUDIT_X86_64, 0x4000_0000, 0, false),
            deny
        );
        // io_uring bypass attempts -> DENY
        for nr in [425, 426, 427] {
            assert_eq!(
                eval_seccomp_bpf(&x86_64_prog, AUDIT_X86_64, nr, 0, false),
                deny
            );
        }
        // Non-AF_UNIX socket domains -> DENY; AF_UNIX -> ALLOW
        for domain in [2u64, 10, 16, 17] {
            assert_eq!(
                eval_seccomp_bpf(&x86_64_prog, AUDIT_X86_64, 41, domain, false),
                deny
            );
        }
        assert_eq!(
            eval_seccomp_bpf(&x86_64_prog, AUDIT_X86_64, 41, 1, false),
            sandbox::SECCOMP_RET_ALLOW
        );
        // Normal syscalls -> ALLOW
        for nr in [0u32, 1, 2, 257, 231] {
            assert_eq!(
                eval_seccomp_bpf(&x86_64_prog, AUDIT_X86_64, nr, 0, false),
                sandbox::SECCOMP_RET_ALLOW
            );
        }

        // 2. aarch64 profile (deny_x32 = false, SYS_socket = 198, io_uring = 425/426/427)
        let aarch64_prog =
            sandbox::build_network_seccomp_bpf_for_config(sandbox::SeccompBpfConfig {
                audit_arch: AUDIT_AARCH64,
                sys_socket: 198,
                af_unix: 1,
                eacces: EACCES_LINUX,
                sys_io_uring_setup: 425,
                sys_io_uring_enter: 426,
                sys_io_uring_register: 427,
                deny_x32: false,
                sys_socketcall: None,
                args0_lo_offset: 16,
            })
            .expect("aarch64 BPF");
        for nr in [425, 426, 427] {
            assert_eq!(
                eval_seccomp_bpf(&aarch64_prog, AUDIT_AARCH64, nr, 0, false),
                deny
            );
        }
        assert_eq!(
            eval_seccomp_bpf(&aarch64_prog, AUDIT_AARCH64, 198, 2, false),
            deny
        );
        assert_eq!(
            eval_seccomp_bpf(&aarch64_prog, AUDIT_AARCH64, 198, 1, false),
            sandbox::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_seccomp_bpf(&aarch64_prog, AUDIT_AARCH64, 63, 0, false),
            sandbox::SECCOMP_RET_ALLOW
        );

        // 3. s390x big-endian profile with SYS_socketcall = 102
        let s390x_prog = sandbox::build_network_seccomp_bpf_for_config(sandbox::SeccompBpfConfig {
            audit_arch: AUDIT_S390X,
            sys_socket: 359,
            af_unix: 1,
            eacces: EACCES_LINUX,
            sys_io_uring_setup: 425,
            sys_io_uring_enter: 426,
            sys_io_uring_register: 427,
            deny_x32: false,
            sys_socketcall: Some(102),
            args0_lo_offset: 20,
        })
        .expect("s390x BPF");
        assert_eq!(
            eval_seccomp_bpf(&s390x_prog, AUDIT_S390X, 102, 0, true),
            deny
        );
        assert_eq!(
            eval_seccomp_bpf(&s390x_prog, AUDIT_S390X, 359, 2, true),
            deny
        );
        assert_eq!(
            eval_seccomp_bpf(&s390x_prog, AUDIT_S390X, 359, 1, true),
            sandbox::SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn sandbox_landlock_nofollow_policy_and_execveat_env_keys() {
        // CRYPTO-AUTH-14: writable rules and env-derived/non-system paths MUST use O_NOFOLLOW.
        assert!(sandbox::landlock_rule_should_nofollow(
            std::path::Path::new("/tmp"),
            landlock_access::READ_WRITE
        ));
        assert!(sandbox::landlock_rule_should_nofollow(
            std::path::Path::new("/var/cache/cups"),
            landlock_access::READ_WRITE
        ));
        assert!(sandbox::landlock_rule_should_nofollow(
            std::path::Path::new("/var/spool/cups/d00001-001"),
            landlock_access::READ_FILE
        ));
        assert!(sandbox::landlock_rule_should_nofollow(
            std::path::Path::new("/etc/cups/ppd"),
            landlock_access::READ_ONLY
        ));
        // Even a distro system path gets O_NOFOLLOW if writable!
        assert!(sandbox::landlock_rule_should_nofollow(
            std::path::Path::new("/lib"),
            landlock_access::READ_WRITE
        ));
        // Fixed read-only distro symlink targets permit symlink following.
        assert!(!sandbox::landlock_rule_should_nofollow(
            std::path::Path::new("/lib"),
            landlock_access::READ_EXEC
        ));
        assert!(!sandbox::landlock_rule_should_nofollow(
            std::path::Path::new("/etc/localtime"),
            landlock_access::READ_ONLY
        ));

        // Explicit LandlockPathRule constructors + dot-component rejection.
        let r_nofol = LandlockPathRule::nofollow("/tmp/work", landlock_access::READ_WRITE);
        assert!(!r_nofol.follow_symlinks);
        let r_fol = LandlockPathRule::follow_symlinks("/lib", landlock_access::READ_EXEC);
        assert!(r_fol.follow_symlinks);
        assert_eq!(
            apply_landlock_rules(
                &[LandlockPathRule::nofollow(
                    "/tmp/../etc",
                    landlock_access::READ_ONLY
                )],
                NetworkPolicy::DenyAll,
            )
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::InvalidInput
        );

        // On Linux kernels with Landlock, verify symlink writable rule fails closed with ELOOP.
        #[cfg(target_os = "linux")]
        if landlock_abi_version().is_some() {
            let td = TempDir::new("yindle-ll-sym-").unwrap();
            let real_dir = td.path().join("real");
            let sym_dir = td.path().join("sym");
            std::fs::create_dir(&real_dir).unwrap();
            std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
            let err = apply_landlock(&[LandlockRule {
                path: sym_dir,
                access: landlock_access::READ_WRITE,
            }])
            .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        }

        // BUG-BINS-14: execveat_fd rejects empty env keys and keys containing '='.
        let td = TempDir::new("yindle-exec-env-").unwrap();
        let bin = td.path().join("dummy.sh");
        std::fs::write(&bin, b"#!/nonexistent/interp\n").unwrap();
        let efd = open_exec_nofollow(&bin).unwrap();
        let empty_key = std::collections::HashMap::from([(String::new(), "v".into())]);
        assert_eq!(
            execveat_fd(&efd, "dummy", &[], &empty_key)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let eq_key = std::collections::HashMap::from([("FOO=BAR".into(), "baz".into())]);
        assert_eq!(
            execveat_fd(&efd, "dummy", &[], &eq_key).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn nss_timing_window_cpu_clock_weak_hashes_and_zeroize_exports() {
        use std::time::{Duration, Instant};

        // CRYPTO-AUTH-04 / BUG-BINS-02: thread CPU clock available and monotonic.
        let cpu1 = nss::thread_cpu_time().expect("CLOCK_THREAD_CPUTIME_ID");
        let cpu2 = nss::thread_cpu_time().expect("CLOCK_THREAD_CPUTIME_ID");
        assert!(cpu2 >= cpu1);

        // Sliding-window decaying estimator: single 5s stall is clamped to 250ms,
        // NEVER latches permanently, clears on next normal sample, and decays after TTL.
        let mut win = nss::TimingFloorWindow::new();
        let base = Duration::from_millis(20);
        let ttl = Duration::from_secs(60);
        let t0 = Instant::now();

        assert_eq!(win.current_floor_with_ttl(t0, base, ttl), base);

        // Single huge 5-second scheduling stall -> strictly capped at 250ms!
        win.record_with_ttl(t0, Duration::from_secs(5), ttl);
        assert_eq!(
            win.current_floor_with_ttl(t0, base, ttl),
            nss::MAX_OBSERVED_FLOOR
        );

        // One subsequent normal 35ms hash -> lower-median immediately drops to 35ms!
        let t1 = t0 + Duration::from_secs(1);
        win.record_with_ttl(t1, Duration::from_millis(35), ttl);
        assert_eq!(
            win.current_floor_with_ttl(t1, base, ttl),
            Duration::from_millis(35)
        );

        // Steady-state 80ms hashes keep floor at 80ms even with an injected 5s spike.
        let mut win2 = nss::TimingFloorWindow::new();
        for ms in [80u64, 82, 79, 5000, 81, 80, 83, 78] {
            win2.record_with_ttl(t1, Duration::from_millis(ms), ttl);
        }
        let steady = win2.current_floor_with_ttl(t1, base, ttl);
        assert!(
            steady >= Duration::from_millis(79) && steady <= Duration::from_millis(83),
            "expected steady median near 80ms, got {steady:?}"
        );

        // After TTL passes with no new samples, observed samples expire back to base!
        let t_expired = t1 + ttl + Duration::from_secs(1);
        assert_eq!(win2.current_floor_with_ttl(t_expired, base, ttl), base);

        // CRYPTO-AUTH-15: reject legacy weak DES, BSDI DES, MD5 ($1$, $apr1$, $md5), NT ($3$), SHA-1.
        for weak in [
            "aaKNIEDa68a6M",              // 13-char DES
            "_J9..rasmBYk8r9AiWNc",       // BSDI extended DES
            "$1$saltsalt$abcdefghijklmn", // MD5 crypt
            "$apr1$saltsalt$abcdef",      // Apache MD5
            "$md5$rounds=1000$salt$hash", // SunMD5
            "$3$$8846f7eaee8fb117ad06",   // NT MD4
            "$sha1$480000$salt$hash",     // SHA-1 crypt
            "$6$",                        // empty suffix
            "$6$bad\0hash",               // NUL byte
            "$invalid$saltsalt$hash",     // unknown prefix
        ] {
            assert!(
                !is_shadow_entry_usable(weak, 19_000, 99_999, -1, -1, 20_000),
                "expected weak/invalid shadow hash to be rejected: {weak:?}"
            );
        }

        // Modern strong modular crypt formats accepted.
        for strong in [
            "$5$saltsalt$abcdefghijklmnop",
            "$6$saltsalt$abcdefghijklmnop",
            "$2a$10$abcdefghijklmnopqrstuv",
            "$2b$10$abcdefghijklmnopqrstuv",
            "$2y$10$abcdefghijklmnopqrstuv",
            "$y$j9T$saltsalt$hashpayload",
            "$gy$j9T$saltsalt$hashpayload",
            "$7$CU..../....saltsalt$hash",
            "$argon2i$v=19$m=65536,t=2,p=1$salt$hash",
            "$argon2d$v=19$m=65536,t=2,p=1$salt$hash",
            "$argon2id$v=19$m=65536,t=2,p=1$salt$hash",
        ] {
            assert!(
                is_shadow_entry_usable(strong, 19_000, 99_999, -1, -1, 20_000),
                "expected modern shadow hash to be accepted: {strong:?}"
            );
        }

        // CRYPTO-AUTH-15: verify crate-root volatile zeroize exports & ZeroizingString redaction.
        let mut raw = *b"top-secret-key!";
        zeroize_bytes(&mut raw);
        assert_eq!(raw, [0u8; 15]);
        let mut vec_secret = b"bearer-token".to_vec();
        zeroize_vec(&mut vec_secret);
        assert_eq!(vec_secret, [] as [u8; 0]);
        let mut str_secret = String::from("password123");
        zeroize_string(&mut str_secret);
        assert_eq!(str_secret, "");
        let zs = ZeroizingString::new("my-secret-value".into());
        assert_eq!(zs.as_str(), "my-secret-value");
        assert_eq!(format!("{zs:?}"), "ZeroizingString(<redacted>)");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pam_versioned_only_rhost_null_handle_and_conv_resp_init() {
        use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
        use std::sync::Mutex as StdMutex;

        static NULL_HANDLE: AtomicI32 = AtomicI32::new(0);
        static SET_ITEM_RC: AtomicI32 = AtomicI32::new(0);
        static SET_ITEM_CALLS: AtomicUsize = AtomicUsize::new(0);
        static LAST_RHOST: StdMutex<Option<String>> = StdMutex::new(None);
        static END_CALLS: AtomicUsize = AtomicUsize::new(0);

        unsafe extern "C" fn mock_start(
            _s: *const libc::c_char,
            _u: *const libc::c_char,
            _c: *const pam::PamConv,
            pamh: *mut *mut pam::PamHandle,
        ) -> libc::c_int {
            // SAFETY: valid out-pointer `pamh`.
            unsafe {
                *pamh = if NULL_HANDLE.load(Ordering::SeqCst) != 0 {
                    std::ptr::null_mut()
                } else {
                    std::ptr::dangling_mut::<pam::PamHandle>()
                };
            }
            0
        }
        unsafe extern "C" fn mock_auth(_h: *mut pam::PamHandle, _f: libc::c_int) -> libc::c_int {
            0
        }
        unsafe extern "C" fn mock_acct(_h: *mut pam::PamHandle, _f: libc::c_int) -> libc::c_int {
            0
        }
        unsafe extern "C" fn mock_get_item(
            _h: *const pam::PamHandle,
            _t: libc::c_int,
            item: *mut *const libc::c_void,
        ) -> libc::c_int {
            // SAFETY: valid out-pointer `item`.
            unsafe {
                *item = c"alice".as_ptr().cast::<libc::c_void>();
            }
            0
        }
        unsafe extern "C" fn mock_set_item(
            _h: *mut pam::PamHandle,
            item_type: libc::c_int,
            item: *const libc::c_void,
        ) -> libc::c_int {
            SET_ITEM_CALLS.fetch_add(1, Ordering::SeqCst);
            assert_eq!(item_type, pam::PAM_RHOST_ITEM);
            assert!(!item.is_null());
            // SAFETY: `item` is a valid NUL-terminated C string passed by `run_pam_with_api_and_rhost`.
            let s = unsafe { std::ffi::CStr::from_ptr(item.cast::<libc::c_char>()) }
                .to_str()
                .unwrap()
                .to_owned();
            *LAST_RHOST.lock().unwrap() = Some(s);
            SET_ITEM_RC.load(Ordering::SeqCst)
        }
        unsafe extern "C" fn mock_end(_h: *mut pam::PamHandle, _s: libc::c_int) -> libc::c_int {
            END_CALLS.fetch_add(1, Ordering::SeqCst);
            0
        }

        // CRYPTO-AUTH-15: unversioned `libpam.so` MUST NOT be in VERSIONED_LIBPAM!
        assert_ne!(pam::VERSIONED_LIBPAM.len(), 0);
        for lib in pam::VERSIONED_LIBPAM {
            assert_ne!(
                lib.to_str().unwrap_or(""),
                "libpam.so",
                "unversioned libpam.so must not be probed"
            );
        }

        // BUG-BINS-13: `pam_conv_cb` MUST initialize `*resp = NULL` on ALL error paths
        // even when caller passed an uninitialized/non-null sentinel pointer.
        let user = CString::new("alice").unwrap();
        let pass = CString::new("s3cr3t").unwrap();
        let mut data = pam::ConvData::new(&user, &pass);
        let sentinel = std::ptr::dangling_mut::<pam::PamResponse>();
        let mut resp_slot = sentinel;
        let bad_msg = pam::PamMessage {
            msg_style: 99,
            msg: std::ptr::null(),
        };
        let mut bad_ptrs = [std::ptr::from_ref(&bad_msg)];
        // SAFETY: exercising `pam_conv_cb` error returns with pre-poisoned `*resp`.
        unsafe {
            assert_ne!(
                pam::pam_conv_cb(
                    0,
                    bad_ptrs.as_mut_ptr(),
                    &raw mut resp_slot,
                    (&raw mut data).cast::<libc::c_void>()
                ),
                0
            );
            assert!(resp_slot.is_null(), "*resp must be nulled on num_msg<=0");

            resp_slot = sentinel;
            assert_ne!(
                pam::pam_conv_cb(
                    200,
                    bad_ptrs.as_mut_ptr(),
                    &raw mut resp_slot,
                    (&raw mut data).cast::<libc::c_void>()
                ),
                0
            );
            assert!(resp_slot.is_null(), "*resp must be nulled on count>128");

            resp_slot = sentinel;
            assert_ne!(
                pam::pam_conv_cb(
                    1,
                    bad_ptrs.as_mut_ptr(),
                    &raw mut resp_slot,
                    (&raw mut data).cast::<libc::c_void>()
                ),
                0
            );
            assert!(resp_slot.is_null(), "*resp must be nulled on bad msg_style");
        }

        let api = pam::PamApi {
            start: mock_start,
            authenticate: mock_auth,
            acct_mgmt: mock_acct,
            get_item: mock_get_item,
            set_item: mock_set_item,
            end: mock_end,
        };

        // 1. Null handle with start_rc == 0 must return non-zero Denied (never Denied(0)).
        NULL_HANDLE.store(1, Ordering::SeqCst);
        let outcome = pam::run_pam_with_api_and_rhost(api, "cups", "alice", "pw", None);
        assert!(matches!(outcome, PamOutcome::Denied(code) if code != 0));
        NULL_HANDLE.store(0, Ordering::SeqCst);

        // 2. rhost = Some("192.0.2.10") invokes pam_set_item(PAM_RHOST, "192.0.2.10").
        SET_ITEM_CALLS.store(0, Ordering::SeqCst);
        SET_ITEM_RC.store(0, Ordering::SeqCst);
        END_CALLS.store(0, Ordering::SeqCst);
        *LAST_RHOST.lock().unwrap() = None;
        assert_eq!(
            pam::run_pam_with_api_and_rhost(api, "cups", "alice", "pw", Some("192.0.2.10")),
            PamOutcome::Authenticated("alice".into())
        );
        assert_eq!(SET_ITEM_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(LAST_RHOST.lock().unwrap().as_deref(), Some("192.0.2.10"));
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 1);

        // 3. pam_set_item failure fails closed and still calls pam_end.
        SET_ITEM_RC.store(5, Ordering::SeqCst);
        assert_eq!(
            pam::run_pam_with_api_and_rhost(api, "cups", "alice", "pw", Some("2001:db8::1")),
            PamOutcome::Denied(5)
        );
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 2);
        SET_ITEM_RC.store(0, Ordering::SeqCst);

        // 4. Control characters / NUL / overly long rhost rejected before pam_start.
        let before_end = END_CALLS.load(Ordering::SeqCst);
        for bad_rhost in ["192.0.2.1\n", "192.0.2.1\0x", &"a".repeat(300)] {
            assert!(matches!(
                pam::run_pam_with_api_and_rhost(api, "cups", "alice", "pw", Some(bad_rhost)),
                PamOutcome::Denied(_)
            ));
        }
        assert_eq!(END_CALLS.load(Ordering::SeqCst), before_end);

        // 5. Public wrapper exercises live code path safely.
        let _ = pam_authenticate_cups_with_rhost(
            "definitely-not-a-user-xyz",
            "wrong",
            Some("127.0.0.1"),
        );
    }

    #[test]
    fn systemd_interior_nul_and_termios_hardening() {
        // BUG-BINS-24: interior NUL on filesystem NOTIFY_SOCKET must return InvalidInput.
        assert_eq!(
            sd_notify_to_socket("/run/foo\0/bar", "READY=1")
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            sd_notify_to_socket("/run/notify\0", "READY=1")
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );

        // BUG-BINS-25, BUG-BINS-08 & BUG-43: termios raw mode (incl. IXOFF/IXANY/ONLCR/ECHOE),
        // stop bits, baud propagation, drain.
        let mut tio = Termios::zeroed_for_test();
        tio.set_oflag_lflag_bits_for_test(
            libc::OPOST | libc::ONLCR,
            libc::ICANON | libc::ECHO | libc::ECHOE | libc::ISIG,
        );
        tio.set_iflag_bits_for_test(libc::ICRNL | libc::IXOFF | libc::IXANY);

        tio.set_raw();
        let (in_flags, out_flags, ctrl_flags, local_flags) = tio.raw_flags();
        assert_eq!(
            out_flags & (libc::OPOST | libc::ONLCR),
            0,
            "set_raw must clear OPOST/ONLCR"
        );
        assert_eq!(
            local_flags & (libc::ICANON | libc::ECHO | libc::ECHOE | libc::ISIG),
            0,
            "set_raw must clear ICANON/ECHO/ECHOE/ISIG"
        );
        assert_eq!(
            in_flags & (libc::ICRNL | libc::IXOFF | libc::IXANY),
            0,
            "set_raw must clear ICRNL/IXOFF/IXANY"
        );
        assert_ne!(ctrl_flags & libc::CLOCAL, 0, "set_raw must set CLOCAL");
        assert_ne!(ctrl_flags & libc::CREAD, 0, "set_raw must set CREAD");

        // set_flow must clear IXANY in every mode (including soft/xon).
        for flow in ["soft", "xon", "hard", "rtscts", "dtrdsr", "none"] {
            tio.set_iflag_bits_for_test(libc::IXANY);
            tio.set_flow(flow);
            let (cur_in, _, _, _) = tio.raw_flags();
            assert_eq!(
                cur_in & libc::IXANY,
                0,
                "set_flow({flow:?}) must clear IXANY"
            );
        }

        // set_stop_bits toggles CSTOPB.
        tio.set_stop_bits("2");
        assert_ne!(tio.raw_flags().2 & libc::CSTOPB, 0);
        tio.set_stop_bits("1");
        assert_eq!(tio.raw_flags().2 & libc::CSTOPB, 0);

        // set_baud / try_set_baud return success on valid baud rate.
        let b115200 = Termios::baud(115_200).unwrap();
        assert!(tio.set_baud(b115200));
        assert!(tio.try_set_baud(Termios::baud(9600).unwrap()).is_ok());

        // try_drain on invalid fd returns Err cleanly.
        assert!(Termios::try_drain(-1).is_err());
    }

    #[test]
    fn signal_helpers_guard_unsafe_ids_and_terminate_child_and_pgrp() {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        // Guard strictly against pid/pgid 0, 1, > i32::MAX, and negative signals.
        let over_max = u32::try_from(i32::MAX).unwrap() + 1;
        for bad_id in [0u32, 1, over_max, u32::MAX] {
            assert_eq!(
                kill_pid(bad_id, SIGTERM).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
            assert_eq!(
                kill_process_group(bad_id, SIGTERM).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            kill_pid(12345, -1).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kill_process_group(12345, -1).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(SIGTERM, libc::SIGTERM);
        assert_eq!(SIGKILL, libc::SIGKILL);
        assert_eq!(SIGINT, libc::SIGINT);
        assert_eq!(SIGHUP, libc::SIGHUP);

        // Real child termination via `kill_pid`.
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        kill_pid(child.id(), SIGTERM).expect("kill_pid SIGTERM");
        let status = child.wait().expect("wait child");
        assert!(!status.success());

        // Real process-group termination via `kill_process_group`.
        let mut grp_leader = Command::new("/bin/sh")
            .args(["-c", "sleep 30 & wait"])
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn pgrp leader");
        let pgid = grp_leader.id();
        kill_process_group(pgid, SIGKILL).expect("kill_process_group SIGKILL");
        let grp_status = grp_leader.wait().expect("wait pgrp leader");
        assert!(!grp_status.success());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wire_child_fds_subprocess_and_collision_handling() {
        use std::io::Write;
        use std::os::fd::RawFd;
        use std::process::{Command, Stdio};

        fn make_pipe() -> (OwnedFd, OwnedFd) {
            let mut fds = [0i32; 2];
            // SAFETY: `fds` is a valid 2-int array for `pipe(2)`.
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            // SAFETY: `fds[0]` and `fds[1]` are newly opened distinct descriptors.
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
        }

        // Validation: empty mappings ok; negative, `RawFd::MAX`, or duplicate targets rejected.
        let mut check_cmd = Command::new("/bin/true");
        wire_child_fds(&mut check_cmd, Vec::new()).expect("empty mappings ok");
        let (r_bad, _w_bad) = make_pipe();
        assert_eq!(
            wire_child_fds(&mut check_cmd, vec![(r_bad, -1)])
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let (r_max, _w_max) = make_pipe();
        assert_eq!(
            wire_child_fds(&mut check_cmd, vec![(r_max, RawFd::MAX)])
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        // Zero-allocation `pre_exec` overflow guard returns `EINVAL` before touching any fd.
        // SAFETY: `apply_child_fd_mappings` rejects `RawFd::MAX` before issuing any syscalls.
        let max_err =
            unsafe { crate::sandbox::apply_child_fd_mappings(&mut [(0, RawFd::MAX)]) }.unwrap_err();
        assert_eq!(max_err.raw_os_error(), Some(libc::EINVAL));
        let (r_dup1, _w_dup1) = make_pipe();
        let (r_dup2, _w_dup2) = make_pipe();
        assert_eq!(
            wire_child_fds(&mut check_cmd, vec![(r_dup1, 3), (r_dup2, 3)])
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );

        // Subprocess read from exact fd 3 (backchannel) and fd 4 (sidechannel).
        let (r3, w3) = make_pipe();
        let (r4, w4) = make_pipe();
        let mut f3 = std::fs::File::from(w3);
        let mut f4 = std::fs::File::from(w4);
        f3.write_all(b"BC-PAYLOAD").unwrap();
        drop(f3);
        f4.write_all(b"SC-PAYLOAD").unwrap();
        drop(f4);

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", r#"printf "%s|%s" "$(cat <&3)" "$(cat <&4)""#])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        wire_child_fds(&mut cmd, vec![(r3, 3), (r4, 4)]).expect("wire_child_fds 3 & 4");
        let child = cmd.spawn().expect("spawn sh reading fd 3 & 4");
        drop(cmd);
        let out = child.wait_with_output().expect("wait sh");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, b"BC-PAYLOAD|SC-PAYLOAD");

        // Subprocess write to fd 3; dropping `cmd` closes parent's write end so parent observes EOF.
        let (parent_r, child_w) = make_pipe();
        let mut wcmd = Command::new("/bin/sh");
        wcmd.args(["-c", "printf 'FROM-CHILD-FD3' >&3"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        wire_child_fds(&mut wcmd, vec![(child_w, 3)]).expect("wire_child_fds write fd 3");
        let mut wchild = wcmd.spawn().expect("spawn sh writing fd 3");
        drop(wcmd);
        let mut buf = String::new();
        std::fs::File::from(parent_r)
            .read_to_string(&mut buf)
            .unwrap();
        assert!(wchild.wait().unwrap().success());
        assert_eq!(buf, "FROM-CHILD-FD3");

        // Deterministic collision test: exact swap cycle `(210 -> 211, 211 -> 210)`,
        // identity `(212 -> 212)` with `FD_CLOEXEC` clearing, and chain `(213 -> 214, 214 -> 215)`.
        let payloads = ["SWAP_A", "SWAP_B", "IDENT_C", "CHAIN_1", "CHAIN_2"];
        let mut pipes = Vec::new();
        for p in payloads {
            let (r, w) = make_pipe();
            let mut wf = std::fs::File::from(w);
            wf.write_all(p.as_bytes()).unwrap();
            drop(wf);
            pipes.push(r);
        }
        let slots = [210, 211, 212, 213, 214, 215];
        // SAFETY: placing test-owned pipe read ends on private high FD slots 210..=214.
        unsafe {
            for &s in &slots {
                libc::close(s);
            }
            for (idx, p) in pipes.iter().enumerate() {
                let target = slots[idx];
                assert_eq!(libc::dup2(p.as_raw_fd(), target), target);
                assert!(systemd::set_cloexec(target));
            }
        }
        drop(pipes);

        let mut pairs = [(210, 211), (211, 210), (212, 212), (213, 214), (214, 215)];
        // SAFETY: all source FDs 210..=214 are live test-owned pipe fds and targets are distinct.
        unsafe {
            sandbox::apply_child_fd_mappings(&mut pairs).expect("apply_child_fd_mappings");
        }
        // Close any temporary relocated descriptors (`> 215`) created during Phase 1.
        for &(src, _) in &pairs {
            if src > 215 {
                // SAFETY: `src` is a temporary FD_CLOEXEC duplicate owned by this test.
                unsafe {
                    let fl = libc::fcntl(src, libc::F_GETFD);
                    assert_ne!(fl & libc::FD_CLOEXEC, 0, "temp fd must be FD_CLOEXEC");
                    libc::close(src);
                }
            }
        }
        // Close original fd 213 (was only a source, not a target).
        // SAFETY: closing test-owned fd 213.
        unsafe {
            libc::close(213);
        }

        for (fd_num, expected) in [
            (210, "SWAP_B"),
            (211, "SWAP_A"),
            (212, "IDENT_C"),
            (214, "CHAIN_1"),
            (215, "CHAIN_2"),
        ] {
            // SAFETY: `fd_num` is a live mapped target fd owned by this test.
            let fl = unsafe { libc::fcntl(fd_num, libc::F_GETFD) };
            assert_eq!(
                fl & libc::FD_CLOEXEC,
                0,
                "target fd {fd_num} must have FD_CLOEXEC cleared"
            );
            // SAFETY: taking ownership of test fd `fd_num` to read and close it.
            let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd_num) });
            let mut got = String::new();
            f.read_to_string(&mut got).unwrap();
            assert_eq!(got, expected, "mismatch on mapped target fd {fd_num}");
        }
    }

    #[test]
    fn open_dir_nofollow_file_and_flock_guard_serialization() {
        let tmp = TempDir::new("yindle-flock-").expect("TempDir::new");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let child_file = root.join("cert.pem");
        atomic_write_secure(&child_file, b"CERT-DATA", 0o600, false).unwrap();

        // `open_dir_nofollow` returns `std::fs::File` supporting metadata + AsFd + flock.
        let dir1: std::fs::File = open_dir_nofollow(&root).expect("open_dir_nofollow 1");
        let dir2: std::fs::File = open_dir_nofollow(&root).expect("open_dir_nofollow 2");
        assert!(dir1.metadata().unwrap().is_dir());

        // `FlockGuard::lock_exclusive` holds lock while `&dir1` stays usable for openat/metadata.
        let guard = FlockGuard::lock_exclusive(&dir1).expect("FlockGuard::lock_exclusive");
        assert!(dir1.metadata().unwrap().is_dir());
        assert_eq!(
            read_file_at_nofollow_bounded(&dir1, "cert.pem", 64).unwrap(),
            b"CERT-DATA"
        );
        // Contended second descriptor sees `Ok(None)` via non-blocking try_lock_exclusive.
        assert!(FlockGuard::try_lock_exclusive(&dir2)
            .expect("try_lock_exclusive contended")
            .is_none());
        drop(guard);

        // Once guard drops, second descriptor acquires immediately.
        let guard2 = FlockGuard::try_lock_exclusive(&dir2)
            .expect("try_lock_exclusive uncontended")
            .expect("expected lock after guard drop");
        assert!(FlockGuard::try_lock_exclusive(&dir1)
            .expect("contended from dir1")
            .is_none());
        drop(guard2);

        // Manual `flock_exclusive` + `flock_unlock` works across threads.
        flock_exclusive(&dir1).expect("flock_exclusive");
        assert!(!try_lock_exclusive(&dir2).unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            flock_exclusive(&dir2).expect("blocking flock_exclusive in worker");
            tx.send(()).unwrap();
            flock_unlock(&dir2).expect("flock_unlock in worker");
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(30))
                .is_err(),
            "worker must block while dir1 holds flock"
        );
        flock_unlock(&dir1).expect("flock_unlock");
        rx.recv_timeout(std::time::Duration::from_secs(2))
            .expect("worker should acquire lock promptly after unlock");
        t.join().unwrap();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fs_unpinned_write_bounded_read_and_error_paths() {
        let tmp = TempDir::new("yindle-fs-cov-").expect("TempDir::new");
        let root = std::fs::canonicalize(tmp.path()).unwrap();

        // 1. `atomic_write_unpinned`: sync=true, sync=false, missing parent, and rename-over-dir
        //    (which triggers `TempCleanup::drop`).
        let dst_sync = root.join("unpinned-sync.txt");
        fs::atomic_write_unpinned(&root, &dst_sync, "unpinned-sync.txt", b"s1", 0o600, true)
            .expect("unpinned sync");
        assert_eq!(std::fs::read(&dst_sync).unwrap(), b"s1");
        assert_eq!(
            std::fs::metadata(&dst_sync).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let dst_nosync = root.join("unpinned-nosync.txt");
        fs::atomic_write_unpinned(
            &root,
            &dst_nosync,
            "unpinned-nosync.txt",
            b"s2",
            0o640,
            false,
        )
        .expect("unpinned nosync");
        assert_eq!(std::fs::read(&dst_nosync).unwrap(), b"s2");
        assert_eq!(
            std::fs::metadata(&dst_nosync).unwrap().permissions().mode() & 0o777,
            0o640
        );

        let missing_dir = root.join("missing-parent");
        assert!(fs::atomic_write_unpinned(
            &missing_dir,
            &missing_dir.join("x"),
            "x",
            b"y",
            0o600,
            false,
        )
        .is_err());

        let target_dir = root.join("existing-dir");
        std::fs::create_dir(&target_dir).unwrap();
        assert!(fs::atomic_write_unpinned(
            &root,
            &target_dir,
            "existing-dir",
            b"fail",
            0o600,
            false,
        )
        .is_err());
        // TempCleanup must remove the temporary file after rename failure.
        let leftover: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".existing-dir.tmp.")
            })
            .collect();
        assert!(leftover.is_empty());

        // 2. `atomic_write_secure` inside a read-only dir (`openat` EACCES) and over an existing
        //    directory (`renameat` EISDIR -> `DirTempCleanup::drop`).
        assert!(atomic_write_secure(&target_dir, b"dir-fail", 0o600, false).is_err());
        let ro_dir = root.join("ro");
        std::fs::create_dir(&ro_dir).unwrap();
        let ro_src = ro_dir.join("old.txt");
        std::fs::write(&ro_src, b"keep").unwrap();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        if euid() != 0 {
            assert!(atomic_write_secure(&ro_dir.join("denied.txt"), b"x", 0o600, false).is_err());
            // `rename_noreplace_link_fallback`: hard_link succeeds into writable dir, then
            // `remove_file(old)` fails with EACCES -> cleans up `new` and returns Err!
            let moved_dst = root.join("moved-fail.txt");
            assert!(fs::rename_noreplace_link_fallback(&ro_src, &moved_dst).is_err());
            assert!(!moved_dst.exists());
        }
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Write-only dir (`0o200`) triggers `open_parent_dir_for_pinning` EACCES fallback on macOS.
        #[cfg(target_os = "macos")]
        {
            let wo_dir = root.join("wo");
            std::fs::create_dir(&wo_dir).unwrap();
            std::fs::set_permissions(&wo_dir, std::fs::Permissions::from_mode(0o200)).unwrap();
            let _ = atomic_write_secure(&wo_dir.join("f"), b"x", 0o600, false);
            std::fs::set_permissions(&wo_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        // 3. `open_write_nofollow` on non-regular `/dev/null` and NUL paths across fs helpers,
        //    `clear_nonblock` when already clear, `read_file_bounded_inner` on `/dev/null`
        //    (+ `/proc/version` dynamic limit on Linux), `TempDir::new_in` on missing/NUL parent,
        //    `create_dir_all_secure` in read-only dir, and `openat_regular_nofollow` create=true.
        assert!(open_write_nofollow(std::path::Path::new("/tmp/bad\0w"), false, 0).is_err());
        assert!(open_append_nofollow(std::path::Path::new("/tmp/bad\0a"), 0o600).is_err());
        assert!(
            atomic_write_secure(std::path::Path::new("/tmp/bad\0dir/f"), b"x", 0o600, false)
                .is_err()
        );
        assert!(
            fs::atomic_write_unpinned(&root, &dst_sync, "bad\0name", b"x", 0o600, false).is_err()
        );
        assert!(open_char_device_noctty(std::path::Path::new("/dev/bad\0c"), false).is_err());
        assert!(open_char_device_nonblock(&root.join("no-such-dev"), false).is_err());
        assert!(open_dir_nofollow(std::path::Path::new("/tmp/bad\0d")).is_err());
        assert!(TempDir::new_in(std::path::Path::new("/tmp/bad\0parent"), "pfx-").is_err());
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        if euid() != 0 {
            assert!(create_dir_all_secure(&ro_dir.join("sub/nested"), 0o700).is_err());
        }
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            open_write_nofollow(std::path::Path::new("/dev/null"), false, 0)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let reg_file = std::fs::File::open(&dst_sync).unwrap();
        clear_nonblock(&reg_file).expect("clear_nonblock when already blocking is a no-op");
        let devnull_ro = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(
            fs::read_file_bounded_inner(devnull_ro, 64)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        #[cfg(target_os = "linux")]
        {
            // `/proc/version` reports st_size == 0 while yielding > 2 bytes, exercising the
            // post-read dynamic size guard in `read_file_bounded_inner`.
            if std::path::Path::new("/proc/version").exists() {
                assert_eq!(
                    read_file_nofollow_bounded(std::path::Path::new("/proc/version"), 2)
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::InvalidData
                );
            }
            // Also verify `open_no_symlinks` on missing path hits Linux `openat2` error return.
            assert!(open_no_symlinks(root.join("no-such-openat2"), libc::O_RDONLY).is_err());
        }
        assert!(TempDir::new_in(&missing_dir, "pfx-").is_err());

        let dir_fd = open_dir_nofollow(&root).unwrap();
        let mut created = openat_regular_nofollow(&dir_fd, "created.txt", true, true, 0o600)
            .expect("openat_regular_nofollow create");
        std::io::Write::write_all(&mut created, b"new").unwrap();
        assert_eq!(std::fs::read(root.join("created.txt")).unwrap(), b"new");
        // Relative `./.` path exercises `Component::CurDir` in `open_no_symlinks_fallback`.
        assert!(fs::open_no_symlinks_fallback(std::path::Path::new("./."), libc::O_RDONLY).is_ok());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn nss_dynamic_sym_crypt_r_cstr_and_linux_shadow_edges() {
        unsafe extern "C" fn stub_crypt_ok(
            _k: *const libc::c_char,
            _s: *const libc::c_char,
            _d: *mut libc::c_void,
        ) -> *mut libc::c_char {
            c"$6$salt$stubhash".as_ptr().cast_mut()
        }
        unsafe extern "C" fn stub_crypt_null(
            _k: *const libc::c_char,
            _s: *const libc::c_char,
            _d: *mut libc::c_void,
        ) -> *mut libc::c_char {
            std::ptr::null_mut()
        }
        unsafe extern "C" fn stub_crypt_star(
            _k: *const libc::c_char,
            _s: *const libc::c_char,
            _d: *mut libc::c_void,
        ) -> *mut libc::c_char {
            c"*0".as_ptr().cast_mut()
        }
        unsafe extern "C" fn stub_crypt_empty(
            _k: *const libc::c_char,
            _s: *const libc::c_char,
            _d: *mut libc::c_void,
        ) -> *mut libc::c_char {
            c"".as_ptr().cast_mut()
        }
        #[cfg(target_os = "linux")]
        unsafe extern "C" fn stub_gensalt_star(
            _p: *const libc::c_char,
            _c: libc::c_ulong,
            _r: *const libc::c_char,
            _nr: libc::c_int,
            out: *mut libc::c_char,
            out_size: libc::c_int,
        ) -> *mut libc::c_char {
            if out.is_null() || out_size < 3 {
                return std::ptr::null_mut();
            }
            // SAFETY: `out` has at least 3 writable bytes.
            unsafe {
                *out = b'*'.cast_signed();
                *out.add(1) = b'0'.cast_signed();
                *out.add(2) = 0;
            }
            out
        }

        // 1. `resolve_sym_dynamic`: real library hit, missing symbol (`dlclose`), missing lib,
        //    and `RTLD_DEFAULT` hit + miss.
        #[cfg(target_os = "macos")]
        let sys_lib = c"libSystem.B.dylib";
        #[cfg(not(target_os = "macos"))]
        let sys_lib = c"libc.so.6";
        assert!(nss::resolve_sym_dynamic(&[sys_lib], c"getpid", false).is_some());
        assert!(nss::resolve_sym_dynamic(&[sys_lib], c"yindle_missing_sym_xyz", false).is_none());
        assert!(
            nss::resolve_sym_dynamic(&[c"libyindle_missing_xyz.so.99"], c"getpid", false).is_none()
        );
        assert!(nss::resolve_sym_dynamic(&[], c"getpid", true).is_some());
        assert!(nss::resolve_sym_dynamic(&[], c"yindle_missing_sym_xyz", true).is_none());

        // 2. `ZeroizingString` Deref + Debug.
        let zs = ZeroizingString::new("top-secret".into());
        let deref_s: &str = &zs;
        assert_eq!(deref_s, "top-secret");
        assert!(format!("{zs:?}").contains("redacted"));

        // 3. `crypt_r_cstr` + `zeroize_words` across valid, NULL, `*0`, and empty returns.
        assert_eq!(
            nss::crypt_r_cstr(stub_crypt_ok, c"pw", c"$6$salt$")
                .unwrap()
                .as_str(),
            "$6$salt$stubhash"
        );
        assert!(nss::crypt_r_cstr(stub_crypt_null, c"pw", c"$6$salt$").is_none());
        assert!(nss::crypt_r_cstr(stub_crypt_star, c"pw", c"$6$salt$").is_none());
        assert!(nss::crypt_r_cstr(stub_crypt_empty, c"pw", c"$6$salt$").is_none());

        // 4. `is_erange` errno fallback + `groups_for_user_gid` NUL & small cap growth +
        //    `TimingFloorWindow` cap eviction.
        nss::clear_errno();
        assert!(!nss::is_erange(-1));
        #[cfg(target_os = "linux")]
        // SAFETY: `__errno_location` returns a valid thread-local errno pointer.
        unsafe {
            *libc::__errno_location() = libc::ERANGE;
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        // SAFETY: `__error` returns a valid thread-local errno pointer.
        unsafe {
            *libc::__error() = libc::ERANGE;
        }
        assert!(nss::is_erange(-1));
        nss::clear_errno();

        assert_eq!(
            nss::groups_for_user_gid("bad\0user", 0, 16),
            [] as [String; 0]
        );
        // `constant_time_eq` with `a.len() < b.len()` and `a.len() > b.len()`.
        assert!(!constant_time_eq(b"a", b"abc"));
        assert!(!constant_time_eq(b"abcd", b"ab"));
        assert!(constant_time_eq(b"same", b"same"));
        // `resolve_user_by_name_with_ops` & `resolve_user_by_uid_with_ops` mismatch branches.
        let by_name_some = |_: &str| Some((100, 100));
        let by_name_none = |_: &str| None;
        let by_uid_some = |_: u32| Some(("alice".into(), 100));
        let by_uid_none = |_: u32| None;
        let empty_groups = |_: &str, _: u32| Vec::new();
        assert!(nss::resolve_user_by_name_with_ops(
            "alice",
            by_name_some,
            by_uid_some,
            empty_groups
        )
        .is_some());
        assert!(nss::resolve_user_by_name_with_ops(
            "alice",
            by_name_none,
            by_uid_some,
            empty_groups
        )
        .is_none());
        assert!(nss::resolve_user_by_name_with_ops(
            "alice",
            by_name_some,
            by_uid_none,
            empty_groups
        )
        .is_none());
        assert!(
            nss::resolve_user_by_uid_with_ops(100, by_uid_none, by_name_some, empty_groups)
                .is_none()
        );
        assert!(nss::check_password_with_identity_ops(
            "alice",
            "pw",
            by_name_some,
            |_, _| true,
            |_| None,
        )
        .is_none());
        assert!(nss::epoch_days_from_time(std::time::UNIX_EPOCH).is_none());
        if let Some(me) = name_of_uid(euid()) {
            let _ = nss::groups_for_user_gid(&me, egid(), 1);
        }

        let mut win = nss::TimingFloorWindow::new();
        let now = std::time::Instant::now();
        let ttl = std::time::Duration::from_secs(60);
        for i in 0..=nss::TIMING_WINDOW_CAP {
            win.record_with_ttl(
                now,
                std::time::Duration::from_millis(25 + u64::try_from(i).unwrap_or(0)),
                ttl,
            );
        }
        assert!(
            win.current_floor_with_ttl(now, nss::MIN_TIMING_FLOOR, ttl) >= nss::MIN_TIMING_FLOOR
        );

        // 5. Linux-only shadow & dummy crypt fallback branches.
        #[cfg(target_os = "linux")]
        {
            assert!(nss::gensalt_setting(stub_gensalt_star, Some(c"$6$"), 0).is_none());

            let fallback_dummy = nss::select_dummy_crypt_setting(stub_crypt_null);
            assert_eq!(fallback_dummy.min_duration, nss::MIN_TIMING_FLOOR);

            let valid_entry = nss::ShadowEntry {
                pwdp: "$6$salt0123456789$validhashpayload".into(),
                lstchg: 19_000,
                max: 99_999,
                inact: -1,
                expire: -1,
            };
            let (matched, dur) = nss::verify_shadow_entry_inner(
                stub_crypt_null,
                c"$6$dummy$",
                Some(valid_entry),
                "pw",
                Some(20_000),
            );
            assert!(!matched);
            assert!(dur.is_none());
            assert!(!check_password("+invalid", "pw"));
            assert!(!check_password("definitely-not-a-user-xyz", "pw"));
        }
    }

    /// `thread::spawn` panics on `EAGAIN` when the runner's nproc limit is
    /// already saturated by the rest of `cargo test --workspace`. Recreate the
    /// closure and back off until a slot frees up.
    fn spawn_when_ready<T, F>(mut build: impl FnMut() -> F) -> std::thread::JoinHandle<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let mut delay = std::time::Duration::from_millis(20);
        let mut last_err = None;
        for _ in 0..20 {
            match std::thread::Builder::new().spawn(build()) {
                Ok(handle) => return handle,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    last_err = Some(err);
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(std::time::Duration::from_millis(400));
                }
                Err(err) => panic!("failed to spawn thread: {err}"),
            }
        }
        panic!(
            "failed to spawn thread: {}",
            last_err.map_or_else(|| "unknown".to_string(), |err| err.to_string())
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sandbox_pam_termios_net_and_systemd_edges() {
        struct FailPrivOps {
            fail_at: &'static str,
        }
        impl sandbox::PrivDropOps for FailPrivOps {
            fn initgroups(&mut self, _: &std::ffi::CStr, _: u32) -> std::io::Result<()> {
                if self.fail_at == "initgroups" {
                    Err(std::io::Error::other("initgroups fail"))
                } else {
                    Ok(())
                }
            }
            fn clear_groups(&mut self) -> std::io::Result<()> {
                if self.fail_at == "clear_groups" {
                    Err(std::io::Error::other("clear_groups fail"))
                } else {
                    Ok(())
                }
            }
            fn setgid(&mut self, _: u32) -> std::io::Result<()> {
                if self.fail_at == "setgid" {
                    Err(std::io::Error::other("setgid fail"))
                } else {
                    Ok(())
                }
            }
            fn setuid(&mut self, _: u32) -> std::io::Result<()> {
                if self.fail_at == "setuid" {
                    Err(std::io::Error::other("setuid fail"))
                } else {
                    Ok(())
                }
            }
            fn get_process_ids(&self) -> std::io::Result<sandbox::ProcessIds> {
                Err(std::io::Error::other("get_ids fail"))
            }
            fn no_new_privs(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        unsafe extern "C" fn s_start(
            _: *const libc::c_char,
            _: *const libc::c_char,
            _: *const pam::PamConv,
            pamh: *mut *mut pam::PamHandle,
        ) -> libc::c_int {
            static mut FAKE_H: u8 = 0;
            // SAFETY: caller passes valid `pamh` out-pointer.
            unsafe {
                *pamh = (&raw mut FAKE_H).cast::<pam::PamHandle>();
            }
            0
        }
        unsafe extern "C" fn s_auth(_: *mut pam::PamHandle, _: libc::c_int) -> libc::c_int {
            0
        }
        unsafe extern "C" fn s_get(
            _: *const pam::PamHandle,
            _: libc::c_int,
            _: *mut *const libc::c_void,
        ) -> libc::c_int {
            7
        }
        unsafe extern "C" fn s_set(
            _: *mut pam::PamHandle,
            _: libc::c_int,
            _: *const libc::c_void,
        ) -> libc::c_int {
            0
        }

        // 1. `open_pty_pair` + `Termios` modem bits + `tcsetattr_retry` error path.
        let (mut master, slave, slave_path) = open_pty_pair().expect("open_pty_pair");
        assert!(slave_path.starts_with("/dev/"));
        let sfd = slave.as_raw_fd();
        let tio = Termios::get(sfd).expect("Termios::get on PTY slave");
        let _ = Termios::get_modem_bits(sfd);
        let _ = Termios::is_dsr_ready(sfd);
        assert!(termios::tcsetattr_retry(-1, tio.raw_ref()).is_err());
        #[cfg(target_os = "linux")]
        {
            let mut bad_tio = tio.clone();
            let _ = bad_tio.try_set_baud(0x7fff_ffff);
        }
        // Verify master/slave round-trip without blocking.
        let mut raw_tio = tio.clone();
        raw_tio.set_raw();
        assert!(raw_tio.set(sfd));
        std::io::Write::write_all(&mut master, b"Z").unwrap();
        let mut ch = [0u8; 1];
        std::io::Read::read_exact(&mut (&slave), &mut ch).unwrap();
        assert_eq!(ch, [b'Z']);
        assert!(tio.set(sfd));

        // 2. `net::set_socket_timeouts`: sub-microsecond rounds up to 1us cleanly.
        let (u1, _u2) = UnixStream::pair().unwrap();
        set_socket_timeouts(u1.as_raw_fd(), std::time::Duration::from_nanos(500))
            .expect("sub-microsecond timeout clamps to 1us");

        // 3. `pam`: corrupt shared library file (`LoadFailed` on Linux), NULL `resp` guard,
        //    and `PamApiCache` concurrent double-checked lock paths (both Ok and Absent).
        let tmp = TempDir::new("yindle-edges-").expect("TempDir::new");
        let corrupt_lib = tmp.path().join("corrupt.so");
        std::fs::write(&corrupt_lib, b"not-an-elf-or-macho").unwrap();
        let c_corrupt = CString::new(corrupt_lib.to_str().unwrap()).unwrap();
        let corrupt_res = pam::load_pam_from(&[c_corrupt.as_c_str()]);
        #[cfg(target_os = "linux")]
        assert_eq!(corrupt_res.err(), Some(pam::PamLoadError::LoadFailed));
        #[cfg(not(target_os = "linux"))]
        assert!(corrupt_res.is_err());

        // `pam_conv_cb` with NULL `resp` fails safely without dereferencing.
        // SAFETY: passing NULL `resp` exercises the null-guard path in `pam_conv_cb`.
        let null_resp_rc = unsafe {
            pam::pam_conv_cb(
                1,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_ne!(null_resp_rc, 0);

        let dummy_api = pam::PamApi {
            start: s_start,
            authenticate: s_auth,
            acct_mgmt: s_auth,
            get_item: s_get,
            set_item: s_set,
            end: s_auth,
        };
        // Exercise all 4 stub callbacks cleanly through `run_pam_with_api_and_rhost`.
        assert_eq!(
            pam::run_pam_with_api_and_rhost(dummy_api, "cups", "alice", "pw", Some("127.0.0.1")),
            PamOutcome::Denied(7)
        );
        // `is_dlopen_absent` secondary phrasing patterns on Linux & macOS.
        assert!(pam::is_dlopen_absent(
            "libpam.2.dylib",
            None,
            Some("dlopen(libpam.2.dylib, 5): no such file or directory")
        ));
        assert!(pam::is_dlopen_absent(
            "libpam.so.0",
            None,
            Some("error loading libpam.so.0: No such file or directory")
        ));
        assert!(pam::is_dlopen_absent(
            "libpam.so.0",
            Some(libc::ENOENT),
            None
        ));

        let cache_ok = std::sync::Arc::new(pam::PamApiCache::new());
        let now = std::time::Instant::now();
        let ttl = std::time::Duration::from_secs(30);
        let (t1, rx1) = {
            let cache_ok = std::sync::Arc::clone(&cache_ok);
            let mut started = None;
            let handle = spawn_when_ready(|| {
                let c1 = std::sync::Arc::clone(&cache_ok);
                let (tx1, rx1) = std::sync::mpsc::channel();
                started = Some(rx1);
                move || {
                    c1.load_with(now, ttl, || {
                        tx1.send(()).unwrap();
                        std::thread::sleep(std::time::Duration::from_millis(30));
                        Ok(dummy_api)
                    })
                    .is_ok()
                }
            });
            (handle, started.take().expect("spawn recorded a receiver"))
        };
        rx1.recv().unwrap();
        assert!(cache_ok.load_with(now, ttl, || Ok(dummy_api)).is_ok());
        assert!(t1.join().unwrap());

        let cache_abs = std::sync::Arc::new(pam::PamApiCache::new());
        let (t2, rx2) = {
            let cache_abs = std::sync::Arc::clone(&cache_abs);
            let mut started = None;
            let handle = spawn_when_ready(|| {
                let c2 = std::sync::Arc::clone(&cache_abs);
                let (tx2, rx2) = std::sync::mpsc::channel();
                started = Some(rx2);
                move || {
                    c2.load_with(now, ttl, || {
                        tx2.send(()).unwrap();
                        std::thread::sleep(std::time::Duration::from_millis(30));
                        Err(pam::PamLoadError::Absent)
                    })
                    .err()
                }
            });
            (handle, started.take().expect("spawn recorded a receiver"))
        };
        rx2.recv().unwrap();
        let abs_res = cache_abs.load_with(now, ttl, || Err(pam::PamLoadError::Absent));
        assert_eq!(abs_res.err(), Some(pam::PamLoadError::Absent));
        assert_eq!(t2.join().unwrap(), Some(pam::PamLoadError::Absent));

        // `drop_privileges_with_ops` & `drop_group_privileges_with_ops` error propagation.
        for fail_at in ["initgroups", "setgid", "setuid", "get_ids"] {
            let mut ops = FailPrivOps { fail_at };
            assert!(sandbox::drop_privileges_with_ops(100, 100, Some("alice"), &mut ops).is_err());
        }
        assert!(sandbox::drop_privileges_with_ops(
            100,
            100,
            None,
            &mut FailPrivOps {
                fail_at: "clear_groups",
            }
        )
        .is_err());
        for fail_at in ["clear_groups", "setgid", "get_ids"] {
            let mut ops = FailPrivOps { fail_at };
            assert!(sandbox::drop_group_privileges_with_ops(100, &mut ops).is_err());
        }
        assert!(sandbox::PrivDropOps::no_new_privs(&mut FailPrivOps { fail_at: "" }).is_ok());
        #[cfg(target_os = "macos")]
        {
            // Overflowing `gid > c_int::MAX` triggers InvalidInput in macOS `initgroups`.
            let mut os_ops = sandbox::OsPrivDropOps;
            assert_eq!(
                sandbox::PrivDropOps::initgroups(&mut os_ops, c"root", u32::MAX)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }

        // `sd_listen_fds_from` with matching `LISTEN_PID` & `LISTEN_FDS=1` on a guaranteed-closed fd.
        {
            let _env_guard = ENV_LOCK.lock().unwrap();
            std::env::set_var("LISTEN_PID", std::process::id().to_string());
            std::env::set_var("LISTEN_FDS", "1");
            std::env::set_var("LISTEN_FDNAMES", "ipp");
            assert_eq!(systemd::sd_listen_fds_from(999_999).len(), 0);
            assert!(std::env::var_os("LISTEN_PID").is_none());
            assert!(std::env::var_os("LISTEN_FDS").is_none());
            assert!(std::env::var_os("LISTEN_FDNAMES").is_none());
        }

        // 4. `sandbox`: `open_exec_nofollow` missing + symlink loop (`ELOOP`), `kill_pid` &
        //    `kill_process_group` ESRCH, `apply_child_fd_mappings` EBADF errors, macOS
        //    `RLIMIT_AS` EINVAL tolerance, and Linux `create_landlock_ruleset(0, 0)` EINVAL.
        assert!(open_exec_nofollow(tmp.path().join("no-such-bin")).is_err());
        let loop_a = tmp.path().join("loop_a");
        let loop_b = tmp.path().join("loop_b");
        std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
        std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();
        assert_eq!(
            open_exec_nofollow(loop_a.join("bin")).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );

        let mut short_child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let dead_pid = short_child.id();
        let _ = short_child.wait();
        assert!(kill_pid(dead_pid, 0).is_err());
        assert!(kill_process_group(dead_pid, 0).is_err());

        // SAFETY: negative fds fail safely with `EBADF` without modifying valid descriptors.
        unsafe {
            assert!(sandbox::apply_child_fd_mappings(&mut [(-1, 210), (210, 211)]).is_err());
            assert!(sandbox::apply_child_fd_mappings(&mut [(-1, -1)]).is_err());
            assert!(sandbox::apply_child_fd_mappings(&mut [(-1, 210)]).is_err());
        }

        #[cfg(target_os = "macos")]
        {
            // On macOS, `RLIMIT_AS` below current virtual size returns `EINVAL` and is skipped.
            let tiny_as = Rlimits {
                address_space_bytes: Some(1024),
                ..Rlimits::default()
            };
            set_rlimits(&tiny_as).expect("macOS RLIMIT_AS EINVAL is tolerated");
        }

        #[cfg(target_os = "linux")]
        {
            if landlock_abi_version().is_some() {
                assert!(sandbox::create_landlock_ruleset(0, 0).is_err());
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sys_security_boundary_and_error_matrix() {
        // 1. Username validation boundaries (`NSS-02` / `PAM-USER-01`).
        let max_valid = "a".repeat(MAX_USERNAME_LEN);
        let over_max = "a".repeat(MAX_USERNAME_LEN + 1);
        assert!(is_valid_username(&max_valid));
        assert!(!is_valid_username(&over_max));
        assert!(!is_valid_username(""));
        for good in ["root", "user.name", "user_1-2", "A0._-z"] {
            assert!(is_valid_username(good), "should accept {good}");
        }
        for bad in [
            "+nis", "-flag", "a b", "a:b", "a/b", "a\nb", "a\rb", "a\x7fb", "a\0b", "café",
        ] {
            assert!(!is_valid_username(bad), "should reject {bad:?}");
        }

        // 2. Shadow hash allowlist & expiry matrix (`shadow(5)`).
        for prefix in [
            "$5$",
            "$6$",
            "$2a$",
            "$2b$",
            "$2y$",
            "$y$",
            "$gy$",
            "$7$",
            "$argon2i$",
            "$argon2d$",
            "$argon2id$",
        ] {
            let h = format!("{prefix}salt$payload");
            assert!(is_shadow_entry_usable(&h, 19_000, 90, -1, -1, 19_090));
            assert!(!is_shadow_entry_usable(&h, 19_000, 90, -1, -1, 19_091));
            assert!(!is_shadow_entry_usable(&h, 0, 90, -1, -1, 19_000));
            assert!(!is_shadow_entry_usable(&h, 19_000, -1, -1, 19_000, 19_000));
            assert!(is_shadow_entry_usable(&h, 19_000, -1, -1, 19_001, 19_000));
            assert!(!is_shadow_entry_usable(prefix, 19_000, -1, -1, -1, 19_000));
        }
        for weak in [
            "",
            "!",
            "!!",
            "*",
            "*LK*",
            "x",
            "aa12345678901",
            "_J9..rasmBYk8r9AiWNc",
            "$1$salt$hash",
            "$apr1$salt$hash",
            "$md5$salt$hash",
            "$3$nt$hash",
            "$sha1$salt$hash",
        ] {
            assert!(!is_shadow_entry_usable(weak, 19_000, -1, -1, -1, 19_000));
        }

        // 3. All 18 supported POSIX baud rates + rejected rates.
        for rate in [
            50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19_200, 38_400,
            57_600, 115_200, 230_400,
        ] {
            assert!(Termios::baud(rate).is_some(), "rate {rate} must map");
        }
        for bad_rate in [0, 1, 9601, 115_201, u32::MAX] {
            assert!(Termios::baud(bad_rate).is_none());
        }

        // 4. Landlock dot-component & nofollow policy matrix.
        for dotted in [".", "..", "/a/./b", "/a/../b", "a/.", "a/.."] {
            assert!(path_has_dot_components(std::path::Path::new(dotted)));
        }
        for clean in ["/usr/lib", "/var/spool/cups", "/a/.hidden", "/a/..hidden"] {
            assert!(!path_has_dot_components(std::path::Path::new(clean)));
        }
        assert!(!sandbox::landlock_rule_should_nofollow(
            std::path::Path::new("/usr"),
            landlock_access::READ_EXEC,
        ));
        assert!(sandbox::landlock_rule_should_nofollow(
            std::path::Path::new("/usr"),
            landlock_access::READ_WRITE,
        ));
        assert!(sandbox::landlock_rule_should_nofollow(
            std::path::Path::new("/tmp/custom"),
            landlock_access::READ_ONLY,
        ));

        // 5. Socket helpers & zeroization edge cases.
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let null_f = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(socket_family(v4.as_raw_fd()), libc::AF_INET);
        assert_eq!(socket_family(-1), -1);
        assert!(peer_cred(null_f.as_raw_fd()).is_none());
        assert!(peer_cred(-1).is_none());
        assert_eq!(
            set_socket_timeouts(-1, std::time::Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            set_socket_timeouts(v4.as_raw_fd(), std::time::Duration::ZERO)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert!(
            set_socket_timeouts(null_f.as_raw_fd(), std::time::Duration::from_secs(1)).is_err()
        );

        let mut empty_v: Vec<u8> = Vec::new();
        zeroize_vec(&mut empty_v);
        assert_eq!(empty_v, [] as [u8; 0]);
        let mut spare_v = Vec::with_capacity(32);
        spare_v.extend_from_slice(b"secret-payload");
        zeroize_vec(&mut spare_v);
        assert_eq!(spare_v, [] as [u8; 0]);
        let mut s = String::with_capacity(32);
        s.push_str("secret-string");
        zeroize_string(&mut s);
        assert_eq!(s, "");
    }
}
