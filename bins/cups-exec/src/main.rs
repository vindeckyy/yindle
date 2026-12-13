//! `cups-exec` — Yindle sandbox launcher matching CUPS `scheduler/cups-exec.c`.
//!
//! Usage:
//!   `cups-exec <sandbox-profile> <uid> <gid> <nice> <path> [argv0 args...]`
//!
//! Applies process hardening in order:
//! 1. Validates CLI arguments, profile, and clean Landlock rule paths (SBX-06).
//! 2. Pins the target executable with `O_PATH | O_NOFOLLOW | O_CLOEXEC` and
//!    verifies its `fstat(2)` metadata atomically (eliminating exec TOCTOU, SBX-04).
//! 3. `set_nice` (clamped `0..=19`) and `set_umask(0o077)`.
//! 4. `set_rlimits` (`Rlimits::filter_default()` including `RLIMIT_NPROC = 64`, SBX-07).
//! 5. `drop_privileges` (strictly enforced when running as root; refuses `gid 0`
//!    for non-root `uid` and resolves primary GID instead of inheriting root's
//!    `egid 0` per SBX-03; fails closed if a non-root process requests a
//!    different uid/gid).
//! 6. `set_no_new_privs` (`PR_SET_NO_NEW_PRIVS`).
//! 7. Linux Landlock filesystem + TCP network confinement (`apply_landlock_with_net`,
//!    SBX-01, SBX-02, SBX-05, SBX-08) and seccomp-BPF socket filter for
//!    non-network stages (`apply_network_seccomp`, SBX-01).
//! 8. `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` on the pinned descriptor
//!    with sanitized environment and requested `argv0` (SBX-04).

mod plan;

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use plan::{
    build_plan, current_euid_egid, parse_args, scrub_exec_env, validate_program_metadata,
    SandboxPlan,
};
use sys::{
    require_landlock_enforced, ExecutableFd, LandlockRule, LandlockStatus, NetworkPolicy, Rlimits,
    SeccompStatus,
};

/// Abstraction over OS sandboxing and `execveat` syscalls for deterministic testing.
trait ExecOps {
    type TargetHandle;

    fn current_euid_egid(&self) -> (u32, u32);
    fn resolve_primary_gid(&self, uid: u32) -> Option<u32>;
    fn open_and_validate_target(
        &self,
        path: &Path,
        eff_user: u32,
    ) -> io::Result<Self::TargetHandle>;
    fn set_nice(&mut self, nice: i32) -> io::Result<()>;
    fn set_umask(&mut self, mask: u32) -> u32;
    fn set_rlimits(&mut self, limits: &Rlimits) -> io::Result<()>;
    fn drop_privileges(&mut self, uid: u32, gid: u32) -> io::Result<()>;
    fn drop_group_privileges(&mut self, gid: u32) -> io::Result<()>;
    fn set_non_dumpable(&mut self) -> io::Result<()>;
    fn set_no_new_privs(&mut self) -> io::Result<()>;
    fn apply_landlock_with_net(
        &mut self,
        rules: &[LandlockRule],
        net: NetworkPolicy,
    ) -> io::Result<LandlockStatus>;
    fn apply_network_seccomp(&mut self) -> io::Result<SeccompStatus>;
    fn exec_target(
        &mut self,
        target: Self::TargetHandle,
        argv0: &str,
        args: &[String],
        env: &HashMap<String, String>,
    ) -> io::Result<()>;
}

struct OsExecOps;

impl ExecOps for OsExecOps {
    type TargetHandle = ExecutableFd;

    fn current_euid_egid(&self) -> (u32, u32) {
        current_euid_egid()
    }

    fn resolve_primary_gid(&self, uid: u32) -> Option<u32> {
        sys::name_of_uid(uid)
            .and_then(|name| sys::user_primary_gid(&name))
            .filter(|&g| g != 0)
    }

    fn open_and_validate_target(&self, path: &Path, eff_user: u32) -> io::Result<ExecutableFd> {
        // SBX-04: Open once with `O_PATH | O_NOFOLLOW | O_CLOEXEC` and validate
        // the `fstat` metadata from that exact descriptor (no path TOCTOU).
        let exec_fd = sys::open_exec_nofollow(path)?;
        validate_program_metadata(
            exec_fd.path(),
            exec_fd.is_file(),
            exec_fd.mode(),
            exec_fd.uid(),
            eff_user,
        )?;
        Ok(exec_fd)
    }

    fn set_nice(&mut self, nice: i32) -> io::Result<()> {
        sys::set_nice(nice)
    }

    fn set_umask(&mut self, mask: u32) -> u32 {
        sys::set_umask(mask)
    }

    fn set_rlimits(&mut self, limits: &Rlimits) -> io::Result<()> {
        sys::set_rlimits(limits)
    }

    fn drop_privileges(&mut self, uid: u32, gid: u32) -> io::Result<()> {
        sys::drop_privileges(uid, gid, None)
    }

    fn drop_group_privileges(&mut self, gid: u32) -> io::Result<()> {
        sys::drop_group_privileges(gid)
    }

    fn set_non_dumpable(&mut self) -> io::Result<()> {
        sys::set_non_dumpable()
    }

    fn set_no_new_privs(&mut self) -> io::Result<()> {
        sys::set_no_new_privs()
    }

    fn apply_landlock_with_net(
        &mut self,
        rules: &[LandlockRule],
        net: NetworkPolicy,
    ) -> io::Result<LandlockStatus> {
        sys::apply_landlock_with_net(rules, net)
    }

    fn apply_network_seccomp(&mut self) -> io::Result<SeccompStatus> {
        sys::apply_network_seccomp()
    }

    fn exec_target(
        &mut self,
        target: ExecutableFd,
        argv0: &str,
        args: &[String],
        env: &HashMap<String, String>,
    ) -> io::Result<()> {
        sys::execveat_fd(&target, argv0, args, env)
    }
}

/// Execute a validated [`SandboxPlan`] through `ops`.
fn execute_plan<O: ExecOps, W: Write>(
    plan: &SandboxPlan,
    env: &HashMap<String, String>,
    ops: &mut O,
    err_out: &mut W,
) -> io::Result<()> {
    let (eff_user, eff_group) = ops.current_euid_egid();
    let target = ops.open_and_validate_target(&plan.program, eff_user)?;

    match ops.set_nice(plan.nice) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
        Err(e) => return Err(e),
    }

    let _ = ops.set_umask(plan.umask);
    ops.set_rlimits(&plan.rlimits)?;

    let mut no_new_privs_done = false;
    if eff_user == 0 {
        let drop_user = plan.uid.unwrap_or(0);
        if drop_user == 0 {
            if !plan.mode.is_backend() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to execute filter as uid 0 (root)",
                ));
            }
            // CRYPTO-15: Root backends with an explicit non-zero target GID
            // must clear supplementary groups and drop primary/effective/saved GID.
            if let Some(drop_group) = plan.gid {
                if drop_group != 0 {
                    ops.drop_group_privileges(drop_group)?;
                }
            }
        } else {
            // SBX-03: Never allow a non-root UID to run with root GID 0 (either
            // explicitly requested or inherited from cupsd's egid 0). Resolve the
            // target user's primary non-zero GID when GID was omitted, else fail closed.
            let drop_group = match plan.gid {
                Some(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing to drop non-root uid to gid 0 (root group)",
                    ));
                }
                Some(g) => g,
                None => ops.resolve_primary_gid(drop_user).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "cannot resolve non-zero primary gid for uid {drop_user}; refusing to inherit gid {eff_group}"
                        ),
                    )
                })?,
            };
            ops.drop_privileges(drop_user, drop_group)?;
            no_new_privs_done = true;
        }
    } else {
        if let Some(u) = plan.uid {
            if u != eff_user {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("cannot drop privileges to uid {u} while running as uid {eff_user}"),
                ));
            }
        }
        if let Some(g) = plan.gid {
            if g != eff_group {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("cannot drop privileges to gid {g} while running as gid {eff_group}"),
                ));
            }
        }
    }

    // CRYPTO-33: Mark process non-dumpable after any UID/GID transitions so
    // same-UID filters/backends cannot ptrace each other or dump memory.
    ops.set_non_dumpable()?;

    if plan.mode.is_enabled() {
        apply_sandbox_confinement(plan, eff_user, no_new_privs_done, ops, err_out)?;
    }

    let clean_env = scrub_exec_env(env);
    ops.exec_target(target, &plan.argv0, &plan.args, &clean_env)
}

fn apply_sandbox_confinement<O: ExecOps, W: Write>(
    plan: &SandboxPlan,
    eff_user: u32,
    no_new_privs_done: bool,
    ops: &mut O,
    err_out: &mut W,
) -> io::Result<()> {
    if !no_new_privs_done {
        ops.set_no_new_privs()?;
    }
    let net_policy = if plan.mode.allows_network() {
        NetworkPolicy::AllowAll
    } else {
        NetworkPolicy::DenyAll
    };
    let status = ops.apply_landlock_with_net(&plan.landlock_rules, net_policy)?;
    if status == LandlockStatus::Unsupported {
        // SBX-08: Fail closed when strict enforcement is required (root or
        // explicit `require-landlock`), and explicitly report degradation
        // otherwise instead of silently discarding the status.
        if plan.mode.is_strict() && (plan.require_landlock || eff_user == 0) {
            require_landlock_enforced(status)?;
        }
        let _ = writeln!(
            err_out,
            "cups-exec: warning: Landlock LSM unavailable on this kernel; degraded to NO_NEW_PRIVS + rlimits"
        );
    }
    if !plan.mode.allows_network() {
        // CRYPTO-02: Inspect returned SeccompStatus instead of discarding it.
        let seccomp_status = ops.apply_network_seccomp()?;
        if seccomp_status == SeccompStatus::Unsupported {
            if plan.mode.is_strict() && (plan.require_landlock || eff_user == 0) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "strict sandboxing requires seccomp-BPF network confinement, which is unavailable on this platform",
                ));
            }
            let _ = writeln!(
                err_out,
                "cups-exec: warning: seccomp-BPF network confinement unavailable on this platform"
            );
        }
    }
    Ok(())
}

/// Top-level testable CLI runner returning a UNIX exit code.
fn run_with_ops<O: ExecOps, W: Write>(
    argv: &[String],
    env: &HashMap<String, String>,
    ops: &mut O,
    err_out: &mut W,
) -> u8 {
    let req = match parse_args(argv) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(err_out, "cups-exec: {e}");
            return 1;
        }
    };
    let plan = match build_plan(req, env) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(err_out, "cups-exec: {e}");
            return 1;
        }
    };
    match execute_plan(&plan, env, ops, err_out) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(err_out, "cups-exec: {e}");
            1
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    let env: HashMap<String, String> = std::env::vars().collect();
    let mut ops = OsExecOps;
    let mut stderr = io::stderr();
    ExitCode::from(run_with_ops(&argv, &env, &mut ops, &mut stderr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use plan::{
        parse_profile, parse_profile_text, resolve_backend_device_paths, validate_abs_rule_path,
        validate_program_metadata, validate_program_path_syntax, ProfileMode, DEFAULT_UMASK,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let d =
            std::env::temp_dir().join(format!("pw-exec-unit-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("mkdir");
        d
    }

    type RecordedExec = (PathBuf, String, Vec<String>, HashMap<String, String>);

    #[allow(clippy::struct_excessive_bools)]
    struct MockExecOps {
        ids: (u32, u32),
        resolved_primary_gid: Option<u32>,
        target_ok: bool,
        nice_err: Option<io::ErrorKind>,
        umask_set: Option<u32>,
        rlimits_set: Option<Rlimits>,
        dropped: Option<(u32, u32)>,
        dropped_group_only: Option<u32>,
        non_dumpable_called: bool,
        nnp_called: bool,
        landlock_status: LandlockStatus,
        landlock_rules: Option<usize>,
        landlock_net: Option<NetworkPolicy>,
        seccomp_status: SeccompStatus,
        seccomp_called: bool,
        exec_called: Option<RecordedExec>,
    }

    impl MockExecOps {
        fn new(uid: u32, gid: u32) -> Self {
            Self {
                ids: (uid, gid),
                resolved_primary_gid: None,
                target_ok: true,
                nice_err: None,
                umask_set: None,
                rlimits_set: None,
                dropped: None,
                dropped_group_only: None,
                non_dumpable_called: false,
                nnp_called: false,
                landlock_status: LandlockStatus::Enforced { abi: 5 },
                landlock_rules: None,
                landlock_net: None,
                seccomp_status: SeccompStatus::Enforced,
                seccomp_called: false,
                exec_called: None,
            }
        }
    }

    impl ExecOps for MockExecOps {
        type TargetHandle = PathBuf;

        fn current_euid_egid(&self) -> (u32, u32) {
            self.ids
        }
        fn resolve_primary_gid(&self, _uid: u32) -> Option<u32> {
            self.resolved_primary_gid
        }
        fn open_and_validate_target(&self, path: &Path, _eff_user: u32) -> io::Result<PathBuf> {
            if self.target_ok {
                Ok(path.to_path_buf())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "bad target",
                ))
            }
        }
        fn set_nice(&mut self, _nice: i32) -> io::Result<()> {
            match self.nice_err {
                Some(k) => Err(io::Error::new(k, "nice err")),
                None => Ok(()),
            }
        }
        fn set_umask(&mut self, mask: u32) -> u32 {
            self.umask_set = Some(mask);
            0o022
        }
        fn set_rlimits(&mut self, limits: &Rlimits) -> io::Result<()> {
            self.rlimits_set = Some(*limits);
            Ok(())
        }
        fn drop_privileges(&mut self, uid: u32, gid: u32) -> io::Result<()> {
            self.dropped = Some((uid, gid));
            Ok(())
        }
        fn drop_group_privileges(&mut self, gid: u32) -> io::Result<()> {
            self.dropped_group_only = Some(gid);
            Ok(())
        }
        fn set_non_dumpable(&mut self) -> io::Result<()> {
            self.non_dumpable_called = true;
            Ok(())
        }
        fn set_no_new_privs(&mut self) -> io::Result<()> {
            self.nnp_called = true;
            Ok(())
        }
        fn apply_landlock_with_net(
            &mut self,
            rules: &[LandlockRule],
            net: NetworkPolicy,
        ) -> io::Result<LandlockStatus> {
            self.landlock_rules = Some(rules.len());
            self.landlock_net = Some(net);
            Ok(self.landlock_status)
        }
        fn apply_network_seccomp(&mut self) -> io::Result<SeccompStatus> {
            self.seccomp_called = true;
            Ok(self.seccomp_status)
        }
        fn exec_target(
            &mut self,
            target: PathBuf,
            argv0: &str,
            args: &[String],
            env: &HashMap<String, String>,
        ) -> io::Result<()> {
            self.exec_called = Some((target, argv0.to_string(), args.to_vec(), env.clone()));
            Ok(())
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn profile_and_arg_parsing() {
        assert_eq!(
            parse_profile("none").expect("ok").mode,
            ProfileMode::Off { is_backend: false }
        );
        assert_eq!(
            parse_profile("off").expect("ok").mode,
            ProfileMode::Off { is_backend: false }
        );
        assert_eq!(
            parse_profile("off-backend").expect("ok").mode,
            ProfileMode::Off { is_backend: true }
        );
        assert_eq!(
            parse_profile("none-backend").expect("ok").mode,
            ProfileMode::Off { is_backend: true }
        );
        assert_eq!(
            parse_profile("strict").expect("ok").mode,
            ProfileMode::Strict {
                is_backend: false,
                allow_network: false
            }
        );
        assert_eq!(
            parse_profile("strict-backend").expect("ok").mode,
            ProfileMode::Strict {
                is_backend: true,
                allow_network: false
            }
        );
        assert_eq!(
            parse_profile("strict-net-backend").expect("ok").mode,
            ProfileMode::Strict {
                is_backend: true,
                allow_network: true
            }
        );
        assert_eq!(
            parse_profile("relaxed").expect("ok").mode,
            ProfileMode::Relaxed {
                is_backend: false,
                allow_network: false
            }
        );
        assert_eq!(
            parse_profile("relaxed-backend").expect("ok").mode,
            ProfileMode::Relaxed {
                is_backend: true,
                allow_network: false
            }
        );
        assert_eq!(
            parse_profile("relaxed-net-backend").expect("ok").mode,
            ProfileMode::Relaxed {
                is_backend: true,
                allow_network: true
            }
        );
        assert!(parse_profile("").is_err());
        assert!(parse_profile("bad\0prof").is_err());
        assert!(parse_profile("bogus").is_err());
        assert!(parse_profile("/etc/../etc/passwd").is_err());
        assert!(parse_profile("/etc/./profile").is_err());

        let parsed = parse_profile_text(
            r"
# comment
; semicolon comment
(version 1)
mode=relaxed-backend
allow-network=true
require-landlock=true
umask=0o077
allow-read=/opt/read
allow-write=/var/tmp/write
allow-exec=/opt/bin
rlimit-cpu=60
rlimit-as=1048576
rlimit-fsize=2048
rlimit-nofile=128
rlimit-nproc=32
rlimit-core=0
",
        )
        .expect("parse profile text");
        assert_eq!(
            parsed.mode,
            ProfileMode::Relaxed {
                is_backend: true,
                allow_network: true
            }
        );
        assert!(parsed.mode.allows_network());
        assert!(parsed.require_landlock);
        assert_eq!(parsed.umask, 0o077);
        assert_eq!(parsed.rlimits.cpu_secs, Some(60));
        assert_eq!(parsed.rlimits.address_space_bytes, Some(1_048_576));
        assert_eq!(parsed.rlimits.file_size_bytes, Some(2048));
        assert_eq!(parsed.rlimits.nofile, Some(128));
        assert_eq!(parsed.rlimits.nproc, Some(32));
        assert_eq!(parsed.rlimits.core_bytes, Some(0));
        assert_eq!(parsed.allow_read, vec![PathBuf::from("/opt/read")]);
        assert_eq!(parsed.allow_write, vec![PathBuf::from("/var/tmp/write")]);
        assert_eq!(parsed.allow_exec, vec![PathBuf::from("/opt/bin")]);

        // Test remaining mode variants in profile files.
        assert_eq!(
            parse_profile_text("mode=off\nallow-network=false\n")
                .expect("ok")
                .mode,
            ProfileMode::Off { is_backend: false }
        );
        assert_eq!(
            parse_profile_text("mode=off-backend\n").expect("ok").mode,
            ProfileMode::Off { is_backend: true }
        );
        // CRYPTO-33: `allow-network=true` before `mode=strict-backend` must succeed.
        assert_eq!(
            parse_profile_text("allow-network=true\nmode=strict-backend\n")
                .expect("allow-network before mode")
                .mode,
            ProfileMode::Strict {
                is_backend: true,
                allow_network: true,
            }
        );
        // And `allow-network=true` before `mode=strict` (filter) must still fail closed.
        assert!(parse_profile_text("allow-network=true\nmode=strict\n").is_err());
        assert_eq!(
            parse_profile_text("mode=strict\nallow-network=no\n")
                .expect("ok")
                .mode,
            ProfileMode::Strict {
                is_backend: false,
                allow_network: false
            }
        );
        assert_eq!(
            parse_profile_text("mode=strict-backend").expect("ok").mode,
            ProfileMode::Strict {
                is_backend: true,
                allow_network: false
            }
        );
        assert_eq!(
            parse_profile_text("mode=relaxed").expect("ok").mode,
            ProfileMode::Relaxed {
                is_backend: false,
                allow_network: false
            }
        );

        for bad in [
            "no_equals_sign",
            "mode=bogus",
            "mode=strict\nallow-network=true",
            "allow-network=maybe",
            "require-landlock=maybe",
            "umask=999",
            "allow-read=relative/path",
            "allow-write=/tmp/../escape",
            "allow-read=/tmp/./curdir",
            "rlimit-cpu=abc",
            "rlimit-nproc=abc",
            "unknown-key=1",
        ] {
            assert!(parse_profile_text(bad).is_err(), "expected err for {bad}");
        }

        // Profile file from disk + CRYPTO-33 oversize (>64 KiB) rejection.
        let dir = temp_dir("prof");
        let prof_file = dir.join("custom.sb");
        fs::write(&prof_file, "mode=strict\nallow-read=/tmp\n").expect("write");
        let loaded = parse_profile(prof_file.to_str().expect("str")).expect("load");
        assert_eq!(
            loaded.mode,
            ProfileMode::Strict {
                is_backend: false,
                allow_network: false
            }
        );
        let oversize_file = dir.join("oversize.sb");
        let mut big = "mode=strict\n".to_string();
        big.push_str(&"#".repeat(65 * 1024));
        big.push_str("\nrequire-landlock=true\n");
        fs::write(&oversize_file, &big).expect("write oversize");
        let err = parse_profile(oversize_file.to_str().expect("str")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&dir);

        // CLI parse_args
        let argv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(parse_args(&argv(&["cups-exec", "strict"])).is_err());
        assert!(parse_args(&argv(&[
            "cups-exec",
            "strict",
            "bad",
            "0",
            "0",
            "/bin/true"
        ]))
        .is_err());
        assert!(parse_args(&argv(&[
            "cups-exec",
            "strict",
            "0",
            "bad",
            "0",
            "/bin/true"
        ]))
        .is_err());
        assert!(parse_args(&argv(&[
            "cups-exec",
            "strict",
            "0",
            "0",
            "bad",
            "/bin/true"
        ]))
        .is_err());

        let req = parse_args(&argv(&[
            "cups-exec",
            "strict",
            "-1",
            "-",
            "-5",
            "/usr/lib/cups/filter/f1",
        ]))
        .expect("ok");
        assert_eq!(req.uid, None);
        assert_eq!(req.gid, None);
        assert_eq!(req.nice, 0);
        assert_eq!(req.argv0, "/usr/lib/cups/filter/f1");
        assert_eq!(req.args, Vec::<String>::new());

        let req2 = parse_args(&argv(&[
            "cups-exec",
            "relaxed",
            "7",
            "7",
            "99",
            "/usr/lib/cups/filter/f1",
            "myq",
            "1",
            "alice",
            "title",
            "1",
            "",
            "/var/spool/cups/d00001-001",
        ]))
        .expect("ok2");
        assert_eq!(req2.uid, Some(7));
        assert_eq!(req2.gid, Some(7));
        assert_eq!(req2.nice, 19);
        assert_eq!(req2.argv0, "myq");
        assert_eq!(req2.args.len(), 6);

        // Upstream CUPS 2.4+ flag form (`-g`, `-n`, `-u`)
        let req_flag = parse_args(&argv(&[
            "cups-exec",
            "-g",
            "7",
            "-u",
            "7",
            "-n",
            "10",
            "strict",
            "/usr/lib/cups/filter/f1",
            "myq",
            "arg1",
        ]))
        .expect("flag form");
        assert_eq!(req_flag.uid, Some(7));
        assert_eq!(req_flag.gid, Some(7));
        assert_eq!(req_flag.nice, 10);
        assert_eq!(req_flag.argv0, "myq");
        assert_eq!(req_flag.args, vec!["arg1"]);

        let req_flag_no_argv0 = parse_args(&argv(&[
            "cups-exec",
            "-u",
            "-",
            "off",
            "/usr/lib/cups/filter/f1",
        ]))
        .expect("flag form no argv0");
        assert_eq!(req_flag_no_argv0.argv0, "/usr/lib/cups/filter/f1");

        assert!(parse_args(&argv(&["cups-exec", "-u"])).is_err());
        assert!(parse_args(&argv(&["cups-exec", "-g"])).is_err());
        assert!(parse_args(&argv(&["cups-exec", "-n"])).is_err());
        assert!(parse_args(&argv(&["cups-exec", "-n", "bad", "strict", "/bin/true"])).is_err());
        assert!(parse_args(&argv(&["cups-exec", "-u", "7", "strict"])).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn path_validation_plan_narrow_dev_and_env_scrubbing() {
        assert!(validate_program_path_syntax("").is_err());
        assert!(validate_program_path_syntax("relative/bin").is_err());
        assert!(validate_program_path_syntax("/bin/bad\0x").is_err());
        assert!(validate_program_path_syntax("/bin/bad\nx").is_err());
        assert!(validate_program_path_syntax("/usr/lib/../bin/sh").is_err());
        assert!(validate_program_path_syntax("/usr/./bin/sh").is_err());
        assert!(validate_program_path_syntax("/usr/bin/true").is_ok());

        // SBX-06: validate_abs_rule_path rejects `.`, `..`, controls, relative
        assert!(validate_abs_rule_path("/tmp/../etc").is_err());
        assert!(validate_abs_rule_path("/tmp/./etc").is_err());
        assert!(validate_abs_rule_path("/tmp/.").is_err());
        assert!(validate_abs_rule_path("rel/path").is_err());
        assert!(validate_abs_rule_path("/tmp/ok").is_ok());

        // SBX-02: device URI narrowing
        assert_eq!(
            resolve_backend_device_paths("serial:/dev/ttyUSB0?baud=115200"),
            vec![PathBuf::from("/dev/ttyUSB0")]
        );
        assert_eq!(
            resolve_backend_device_paths("serial:///dev/ttyS1?bits=8"),
            vec![PathBuf::from("/dev/ttyS1")]
        );
        assert_eq!(
            resolve_backend_device_paths("parallel:/dev/lp0"),
            vec![PathBuf::from("/dev/lp0")]
        );
        assert_eq!(
            resolve_backend_device_paths("parallel:///dev/parport/0"),
            vec![PathBuf::from("/dev/parport/0")]
        );
        assert_eq!(
            resolve_backend_device_paths("usb:///dev/usb/lp0"),
            vec![PathBuf::from("/dev/usb/lp0")]
        );
        assert_eq!(
            resolve_backend_device_paths("usb://Acme/Laser?serial=123"),
            vec![PathBuf::from("/dev/usb"), PathBuf::from("/dev/bus/usb")]
        );
        for blocked_uri in [
            "serial:/dev/mem",
            "serial:/dev/kmsg",
            "serial:/dev/sda1",
            "serial:/dev/../dev/ttyS0",
            "parallel:/dev/port",
            "usb:///dev/mem",
            "usb:///dev/ttyS0",
            "ipp://printer.local/ipp/print",
            "file:///dev/null",
            "serial:/dev/ttyS0\n",
            "no-scheme",
        ] {
            assert_eq!(
                resolve_backend_device_paths(blocked_uri),
                Vec::<PathBuf>::new(),
                "expected no /dev rule for {blocked_uri}"
            );
        }

        let p = Path::new("/usr/lib/cups/filter/f1");
        assert!(validate_program_metadata(p, true, 0o755, 0, 0).is_ok());
        assert!(validate_program_metadata(p, false, 0o755, 0, 0).is_err());
        assert!(validate_program_metadata(p, true, 0o644, 0, 0).is_err());
        assert!(validate_program_metadata(p, true, 0o775, 0, 0).is_err());
        assert!(validate_program_metadata(p, true, 0o4755, 0, 0).is_err());
        assert!(validate_program_metadata(p, true, 0o755, 1000, 0).is_err());
        assert!(validate_program_metadata(p, true, 0o755, 1000, 1000).is_ok());
        assert!(validate_program_metadata(p, true, 0o755, 0, 1000).is_ok());
        assert!(validate_program_metadata(p, true, 0o755, 2000, 1000).is_err());

        // SBX-04: live OsExecOps open_and_validate_target rejects symlink atomically
        let dir = temp_dir("disk");
        let bin = dir.join("tool");
        fs::write(&bin, "#!/bin/sh\nexit 0\n").expect("write");
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        let os_ops = OsExecOps;
        let (euid, _) = os_ops.current_euid_egid();
        assert!(os_ops.open_and_validate_target(&bin, euid).is_ok());
        let link = dir.join("sym");
        std::os::unix::fs::symlink(&bin, &link).expect("symlink");
        assert!(os_ops.open_and_validate_target(&link, euid).is_err());
        let _ = fs::remove_dir_all(&dir);

        // CRYPTO-33: `current_euid_egid()` delegates to `sys::current_euid_egid()` (no /proc fallback).
        assert_eq!(current_euid_egid(), sys::current_euid_egid());
        assert_ne!(current_euid_egid().0, u32::MAX);

        // Plan building across modes with full CUPS env + spool file arg + profile paths
        let mut env = HashMap::new();
        env.insert("CUPS_SERVERBIN".into(), "/usr/lib/cups".into());
        env.insert("CUPS_DATADIR".into(), "/usr/share/cups".into());
        env.insert("CUPS_SERVERROOT".into(), "/etc/cups".into());
        env.insert("CUPS_CACHEDIR".into(), "/var/cache/cups".into());
        env.insert("TMPDIR".into(), "/var/spool/cups/tmp".into());
        env.insert("PPD".into(), "/etc/cups/ppd/q.ppd".into());
        env.insert("DEVICE_URI".into(), "serial:/dev/ttyUSB0?baud=9600".into());
        env.insert("LD_PRELOAD".into(), "/evil.so".into());
        env.insert("DYLD_INSERT_LIBRARIES".into(), "/evil.dylib".into());
        env.insert("BASH_ENV".into(), "/evil.sh".into());
        env.insert("SHELLOPTS".into(), "xtrace".into());
        env.insert("PS4".into(), "$(id)".into());
        env.insert("PYTHONHOME".into(), "/tmp/py".into());
        env.insert("MALLOC_TRACE".into(), "/tmp/trace".into());
        env.insert("BASH_FUNC_evil%%".into(), "() { id; }".into());
        env.insert("OPENSSL_CONF".into(), "/tmp/evil.cnf".into());
        env.insert("OPENSSL_ENGINES".into(), "/tmp/eng".into());
        env.insert("OPENSSL_MODULES".into(), "/tmp/mod".into());
        env.insert("GS_OPTIONS".into(), "-dNOSAFER".into());
        env.insert("GS_LIB".into(), "/tmp/gs".into());
        env.insert("PYTHONUSERBASE".into(), "/tmp/pybase".into());
        env.insert("PYTHONINSPECT".into(), "1".into());
        env.insert("PERL5DB".into(), "BEGIN{system}".into());
        env.insert("PERLIO_DEBUG".into(), "/tmp/dbg".into());
        env.insert("ZDOTDIR".into(), "/tmp/zsh".into());
        env.insert("FPATH".into(), "/tmp/fpath".into());
        env.insert("PROMPT_COMMAND".into(), "id".into());
        env.insert("CURL_HOME".into(), "/tmp/curl".into());
        env.insert(
            "GLIBC_TUNABLES".into(),
            "glibc.malloc.tcache_count=0".into(),
        );
        env.insert("SSL_CERT_FILE".into(), "/tmp/ca.pem".into());
        env.insert("CUPS_CA_BUNDLE".into(), "/tmp/ca.pem".into());
        env.insert("YINDLE_MTLS_CA".into(), "/tmp/mtls.pem".into());
        env.insert("BAD=KEY".into(), "injected".into());
        env.insert(String::new(), "empty-key".into());
        env.insert("abé".into(), "utf8-ok-1".into());
        env.insert("éx".into(), "utf8-ok-2".into());
        env.insert("abcdé".into(), "utf8-ok-3".into());
        env.insert("PRINTER".into(), "q".into());

        let clean = scrub_exec_env(&env);
        for stripped in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "BASH_ENV",
            "SHELLOPTS",
            "PS4",
            "PYTHONHOME",
            "MALLOC_TRACE",
            "BASH_FUNC_evil%%",
            "OPENSSL_CONF",
            "OPENSSL_ENGINES",
            "OPENSSL_MODULES",
            "GS_OPTIONS",
            "GS_LIB",
            "PYTHONUSERBASE",
            "PYTHONINSPECT",
            "PERL5DB",
            "PERLIO_DEBUG",
            "ZDOTDIR",
            "FPATH",
            "PROMPT_COMMAND",
            "CURL_HOME",
            "GLIBC_TUNABLES",
            "SSL_CERT_FILE",
            "CUPS_CA_BUNDLE",
            "YINDLE_MTLS_CA",
            "BAD=KEY",
            "",
        ] {
            assert!(
                !clean.contains_key(stripped),
                "expected {stripped:?} to be scrubbed"
            );
        }
        assert_eq!(clean.get("abé").map(String::as_str), Some("utf8-ok-1"));
        assert_eq!(clean.get("éx").map(String::as_str), Some("utf8-ok-2"));
        assert_eq!(clean.get("abcdé").map(String::as_str), Some("utf8-ok-3"));
        assert_eq!(clean.get("PRINTER").map(String::as_str), Some("q"));

        let argv_vec = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let req_strict = parse_args(&argv_vec(&[
            "cups-exec",
            "strict-backend",
            "7",
            "7",
            "0",
            "/usr/lib/cups/backend/serial",
            "q",
            "1",
            "u",
            "t",
            "1",
            "",
            "/var/spool/cups/d00001-001",
        ]))
        .expect("req");
        let plan_b = build_plan(req_strict, &env).expect("build plan");
        // SBX-02: NEVER blanket `/dev`; ONLY narrow `/dev/ttyUSB0`.
        assert!(!plan_b
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/dev")));
        assert!(plan_b
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/dev/ttyUSB0")));
        // SBX-05: NEVER blanket `/etc/cups`; ONLY `/etc/cups/ppd` & `/etc/cups/interfaces`.
        assert!(!plan_b
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/etc/cups")));
        assert!(plan_b
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/etc/cups/ppd")));
        assert!(plan_b
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/var/spool/cups/d00001-001")));
        // SBX-07: RLIMIT_NPROC default is set.
        assert_eq!(plan_b.rlimits.nproc, Some(64));

        // CRYPTO-28: Non-network backend must NOT get `/etc/ssl`, `/etc/pki`, or any TLS trust store.
        for forbidden in [
            "/etc/ssl",
            "/etc/pki",
            "/etc/ssl/certs",
            "/etc/ssl/private",
            "/etc/pki/ca-trust",
            "/etc/pki/tls/private",
        ] {
            assert!(
                !plan_b
                    .landlock_rules
                    .iter()
                    .any(|r| r.path == Path::new(forbidden)),
                "non-network backend must not receive {forbidden}"
            );
        }
        // CRYPTO-28: Network backend gets explicit public CA paths ONLY (never blanket `/etc/ssl` or `/etc/pki`).
        let req_net = parse_args(&argv_vec(&[
            "cups-exec",
            "strict-net-backend",
            "7",
            "7",
            "0",
            "/usr/lib/cups/backend/ipp",
        ]))
        .expect("req net");
        let plan_net = build_plan(req_net, &env).expect("plan net");
        assert!(!plan_net
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/etc/ssl") || r.path == Path::new("/etc/pki")));
        for required_tls in [
            "/etc/ssl/certs",
            "/etc/ssl/cert.pem",
            "/etc/ssl/openssl.cnf",
            "/etc/pki/ca-trust",
            "/etc/pki/tls/certs",
            "/etc/pki/tls/cert.pem",
            "/etc/pki/tls/openssl.cnf",
        ] {
            assert!(
                plan_net
                    .landlock_rules
                    .iter()
                    .any(|r| r.path == Path::new(required_tls)
                        && r.access == sys::landlock_access::READ_ONLY),
                "network backend missing explicit RO TLS path {required_tls}"
            );
        }

        // SBX-02 & BUG-41: USB logical URI grants `/dev/usb` & `/dev/bus/usb` RW+IOCTL+READ_DIR,
        // read-only sysfs (`/sys/class/usbmisc`, `/sys/class/usb`, `/sys/devices`), and `/dev`
        // directory enumeration (`READ_DIR` ONLY — never file read/write/ioctl on `/dev`).
        let mut usb_env = env.clone();
        usb_env.insert("DEVICE_URI".into(), "usb://HP/LaserJet?serial=ABC".into());
        let req_usb = parse_args(&argv_vec(&[
            "cups-exec",
            "strict-backend",
            "7",
            "7",
            "0",
            "/usr/lib/cups/backend/usb",
        ]))
        .expect("req usb");
        let plan_usb = build_plan(req_usb, &usb_env).expect("plan usb");
        let dev_rule = plan_usb
            .landlock_rules
            .iter()
            .find(|r| r.path == Path::new("/dev"))
            .expect("logical usb:// must grant /dev READ_DIR for /dev/usblp* enumeration");
        assert_eq!(dev_rule.access, sys::landlock_access::READ_DIR);
        for sysfs in ["/sys/class/usbmisc", "/sys/class/usb", "/sys/devices"] {
            assert!(
                plan_usb
                    .landlock_rules
                    .iter()
                    .any(|r| r.path == Path::new(sysfs)
                        && r.access == sys::landlock_access::READ_ONLY),
                "logical usb:// missing RO sysfs path {sysfs}"
            );
        }
        assert!(plan_usb
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/dev/usb")));
        assert!(plan_usb
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/dev/bus/usb")));
        // Direct node `usb:///dev/usb/lp0` must NOT grant `/dev` or `/sys/*`.
        let mut usb_direct_env = env.clone();
        usb_direct_env.insert("DEVICE_URI".into(), "usb:///dev/usb/lp0".into());
        let req_usb_direct = parse_args(&argv_vec(&[
            "cups-exec",
            "strict-backend",
            "7",
            "7",
            "0",
            "/usr/lib/cups/backend/usb",
        ]))
        .expect("req usb direct");
        let plan_usb_direct = build_plan(req_usb_direct, &usb_direct_env).expect("plan direct");
        assert!(!plan_usb_direct
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/dev") || r.path == Path::new("/sys/devices")));

        // SBX-06: `TMPDIR=/tmp/../etc` or `CUPS_CACHEDIR=/var/./cache` MUST be rejected!
        for (bad_key, bad_val) in [
            ("TMPDIR", "/tmp/../etc"),
            ("TMPDIR", "/tmp/./etc"),
            ("CUPS_CACHEDIR", "/var/cache/../etc"),
            ("CUPS_SERVERBIN", "/usr/lib/./cups"),
            ("PPD", "/etc/cups/ppd/../printers.conf"),
        ] {
            let mut bad_env = env.clone();
            bad_env.insert(bad_key.into(), bad_val.into());
            let r = parse_args(&argv_vec(&[
                "cups-exec",
                "strict",
                "-",
                "-",
                "0",
                "/usr/lib/cups/filter/f1",
            ]))
            .expect("parse");
            assert!(
                build_plan(r, &bad_env).is_err(),
                "expected build_plan to reject {bad_key}={bad_val}"
            );
        }

        // SBX-06: spool arg with `..` rejected
        let r_bad_spool = parse_args(&argv_vec(&[
            "cups-exec",
            "strict",
            "-",
            "-",
            "0",
            "/usr/lib/cups/filter/f1",
            "q",
            "1",
            "u",
            "t",
            "1",
            "",
            "/var/spool/cups/../etc/shadow",
        ]))
        .expect("parse");
        assert!(build_plan(r_bad_spool, &env).is_err());

        let req_off = parse_args(&argv_vec(&[
            "cups-exec",
            "off",
            "-",
            "-",
            "0",
            "/usr/lib/cups/filter/f1",
        ]))
        .expect("off");
        assert_eq!(
            build_plan(req_off, &env).expect("off plan").landlock_rules,
            Vec::new()
        );

        let mut req_rel = parse_args(&argv_vec(&[
            "cups-exec",
            "relaxed",
            "-",
            "-",
            "0",
            "/usr/lib/cups/filter/f1",
        ]))
        .expect("rel");
        req_rel.profile.allow_read.push(PathBuf::from("/opt/r"));
        req_rel.profile.allow_write.push(PathBuf::from("/opt/w"));
        req_rel.profile.allow_exec.push(PathBuf::from("/opt/e"));
        let plan_r = build_plan(req_rel, &env).expect("rel plan");
        // SBX-05: relaxed no longer grants blanket `/etc` or `/var/lib`.
        assert!(!plan_r
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/etc")));
        assert!(!plan_r
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/var/lib")));
        assert!(plan_r
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/etc/ghostscript")));
        assert!(plan_r
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/opt/r")));
        assert!(plan_r
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/opt/w")));
        assert!(plan_r
            .landlock_rules
            .iter()
            .any(|r| r.path == Path::new("/opt/e")));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn execute_plan_all_privilege_network_and_error_paths() {
        let env = HashMap::from([
            ("PRINTER".to_string(), "p1".to_string()),
            ("LD_PRELOAD".to_string(), "/evil.so".to_string()),
        ]);
        let argv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let mut err = Vec::new();

        // 1. Root drops privileges to 7:7 for strict filter; network denied (Landlock + seccomp).
        let mut ops_root = MockExecOps::new(0, 0);
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "7",
                    "7",
                    "5",
                    "/usr/lib/cups/filter/f",
                    "p1",
                    "a"
                ]),
                &env,
                &mut ops_root,
                &mut err,
            ),
            0
        );
        assert_eq!(ops_root.umask_set, Some(DEFAULT_UMASK));
        assert_eq!(ops_root.dropped, Some((7, 7)));
        assert!(ops_root.non_dumpable_called);
        assert!(!ops_root.nnp_called); // already done by drop_privileges
        assert!(ops_root.landlock_rules.is_some());
        assert_eq!(ops_root.landlock_net, Some(NetworkPolicy::DenyAll));
        assert!(ops_root.seccomp_called);
        let (prog, argv0, child_args, child_env) = ops_root.exec_called.expect("exec");
        assert_eq!(prog, PathBuf::from("/usr/lib/cups/filter/f"));
        assert_eq!(argv0, "p1");
        assert_eq!(child_args, vec!["a"]);
        assert!(!child_env.contains_key("LD_PRELOAD"));
        assert_eq!(child_env.get("PRINTER").map(String::as_str), Some("p1"));

        // 1b. SBX-01: `strict-net-backend` explicitly opts into NetworkPolicy::AllowAll and skips net seccomp.
        let mut ops_net = MockExecOps::new(0, 0);
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict-net-backend",
                    "7",
                    "7",
                    "0",
                    "/usr/lib/cups/backend/ipp",
                ]),
                &env,
                &mut ops_net,
                &mut err,
            ),
            0
        );
        assert_eq!(ops_net.landlock_net, Some(NetworkPolicy::AllowAll));
        assert!(!ops_net.seccomp_called);

        // 2. Root refuses to run a filter as uid 0.
        let mut ops_root_filter0 = MockExecOps::new(0, 0);
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "0",
                    "0",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_root_filter0,
                &mut err,
            ),
            1
        );
        assert!(String::from_utf8_lossy(&err).contains("uid 0"));

        // 2b. SBX-03: Root refuses non-root uid with explicit gid 0 OR missing gid without non-zero primary gid.
        let mut ops_gid0 = MockExecOps::new(0, 0);
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "65534",
                    "0",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_gid0,
                &mut err,
            ),
            1
        );
        assert!(String::from_utf8_lossy(&err).contains("gid 0"));

        let mut ops_nogid = MockExecOps::new(0, 0);
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "65534",
                    "-",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_nogid,
                &mut err,
            ),
            1
        );
        assert!(String::from_utf8_lossy(&err).contains("primary gid"));

        // 2c. SBX-03: When gid is `-` and primary gid resolves non-zero, uses resolved primary gid.
        let mut ops_resolved_gid = MockExecOps::new(0, 0);
        ops_resolved_gid.resolved_primary_gid = Some(631);
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "631",
                    "-",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_resolved_gid,
                &mut err,
            ),
            0
        );
        assert_eq!(ops_resolved_gid.dropped, Some((631, 631)));

        // 3. Root permits strict-backend as uid 0 (for root-owned device backends) with NNP + Landlock + seccomp.
        let mut ops_root_backend0 = MockExecOps::new(0, 0);
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict-backend",
                    "0",
                    "0",
                    "0",
                    "/usr/lib/cups/backend/usb"
                ]),
                &env,
                &mut ops_root_backend0,
                &mut err,
            ),
            0
        );
        assert!(ops_root_backend0.non_dumpable_called);
        assert_eq!(ops_root_backend0.dropped_group_only, None);
        assert!(ops_root_backend0.nnp_called);
        assert!(ops_root_backend0.landlock_rules.is_some());
        assert_eq!(ops_root_backend0.landlock_net, Some(NetworkPolicy::DenyAll));
        assert!(ops_root_backend0.seccomp_called);

        // 3a. CRYPTO-15: Root backend with non-zero gid drops supplementary groups + GID;
        //     `off-backend` permits uid 0 while `off` (filter) refuses uid 0!
        let mut ops_root_backend_gid = MockExecOps::new(0, 0);
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict-backend",
                    "0",
                    "7",
                    "0",
                    "/usr/lib/cups/backend/usb"
                ]),
                &env,
                &mut ops_root_backend_gid,
                &mut err,
            ),
            0
        );
        assert_eq!(ops_root_backend_gid.dropped, None);
        assert_eq!(ops_root_backend_gid.dropped_group_only, Some(7));
        assert!(ops_root_backend_gid.non_dumpable_called);

        let mut ops_off_backend = MockExecOps::new(0, 0);
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "off-backend",
                    "0",
                    "7",
                    "0",
                    "/usr/lib/cups/backend/usb"
                ]),
                &env,
                &mut ops_off_backend,
                &mut err,
            ),
            0
        );
        assert_eq!(ops_off_backend.dropped_group_only, Some(7));
        assert!(ops_off_backend.non_dumpable_called);
        assert!(!ops_off_backend.nnp_called);

        let mut ops_off_filter0 = MockExecOps::new(0, 0);
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&["cups-exec", "off", "0", "7", "0", "/usr/lib/cups/filter/f"]),
                &env,
                &mut ops_off_filter0,
                &mut err,
            ),
            1
        );
        assert!(String::from_utf8_lossy(&err).contains("uid 0"));

        // 3c. CRYPTO-02: SeccompStatus::Unsupported fails closed on root strict OR
        //     non-root strict + require-landlock, and warns otherwise.
        let mut ops_root_no_sc = MockExecOps::new(0, 0);
        ops_root_no_sc.seccomp_status = SeccompStatus::Unsupported;
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "7",
                    "7",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_root_no_sc,
                &mut err,
            ),
            1
        );
        assert!(String::from_utf8_lossy(&err).contains("seccomp-BPF"));

        let mut ops_user_no_sc = MockExecOps::new(1000, 1000);
        ops_user_no_sc.seccomp_status = SeccompStatus::Unsupported;
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "1000",
                    "1000",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_user_no_sc,
                &mut err,
            ),
            0
        );
        assert!(String::from_utf8_lossy(&err).contains("warning: seccomp-BPF"));

        let mut req_sc_env = env.clone();
        req_sc_env.insert("YINDLE_REQUIRE_LANDLOCK".into(), "1".into());
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "1000",
                    "1000",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &req_sc_env,
                &mut ops_user_no_sc,
                &mut err,
            ),
            1
        );
        assert!(String::from_utf8_lossy(&err).contains("seccomp-BPF"));

        let mut ops_root_rel_no_sc = MockExecOps::new(0, 0);
        ops_root_rel_no_sc.seccomp_status = SeccompStatus::Unsupported;
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "relaxed",
                    "7",
                    "7",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_root_rel_no_sc,
                &mut err,
            ),
            0
        );
        assert!(String::from_utf8_lossy(&err).contains("warning: seccomp-BPF"));

        // 3b. SBX-08: Landlock unsupported fails closed under root strict OR YINDLE_REQUIRE_LANDLOCK=1,
        //     and reports explicit warning when unprivileged non-strict/best-effort.
        let mut ops_root_no_ll = MockExecOps::new(0, 0);
        ops_root_no_ll.landlock_status = LandlockStatus::Unsupported;
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "7",
                    "7",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_root_no_ll,
                &mut err,
            ),
            1
        );
        assert!(String::from_utf8_lossy(&err).contains("Landlock"));

        let mut ops_user_no_ll = MockExecOps::new(1000, 1000);
        ops_user_no_ll.landlock_status = LandlockStatus::Unsupported;
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "1000",
                    "1000",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_user_no_ll,
                &mut err,
            ),
            0
        );
        assert!(String::from_utf8_lossy(&err).contains("warning: Landlock LSM unavailable"));

        let mut req_ll_env = env.clone();
        req_ll_env.insert("YINDLE_REQUIRE_LANDLOCK".into(), "1".into());
        err.clear();
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "1000",
                    "1000",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &req_ll_env,
                &mut ops_user_no_ll,
                &mut err,
            ),
            1
        );

        // 4. Unprivileged rejects different uid or different gid.
        let mut ops_u = MockExecOps::new(1000, 1000);
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "7",
                    "1000",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_u,
                &mut err,
            ),
            1
        );
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "1000",
                    "7",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_u,
                &mut err,
            ),
            1
        );

        // 5. Unprivileged matching uid/gid + nice EACCES degrades gracefully.
        ops_u.nice_err = Some(io::ErrorKind::PermissionDenied);
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "1000",
                    "1000",
                    "5",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_u,
                &mut err,
            ),
            0
        );
        assert!(ops_u.nnp_called);

        // 6. Non-permission nice error propagates.
        ops_u.nice_err = Some(io::ErrorKind::InvalidInput);
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "1000",
                    "1000",
                    "5",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_u,
                &mut err,
            ),
            1
        );

        // 7. Off mode skips NNP, Landlock, and seccomp.
        let mut ops_off = MockExecOps::new(1000, 1000);
        assert_eq!(
            run_with_ops(
                &argv(&["cups-exec", "off", "-", "-", "0", "/usr/lib/cups/filter/f"]),
                &env,
                &mut ops_off,
                &mut err,
            ),
            0
        );
        assert!(!ops_off.nnp_called);
        assert!(ops_off.landlock_rules.is_none());
        assert!(!ops_off.seccomp_called);

        // 8. Target validation failure, plan error, & arg parse failure return 1.
        let mut ops_bad = MockExecOps::new(1000, 1000);
        ops_bad.target_ok = false;
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "-",
                    "-",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &env,
                &mut ops_bad,
                &mut err,
            ),
            1
        );
        let mut bad_tmp_env = env.clone();
        bad_tmp_env.insert("TMPDIR".into(), "/tmp/../etc".into());
        assert_eq!(
            run_with_ops(
                &argv(&[
                    "cups-exec",
                    "strict",
                    "-",
                    "-",
                    "0",
                    "/usr/lib/cups/filter/f"
                ]),
                &bad_tmp_env,
                &mut ops_bad,
                &mut err,
            ),
            1
        );
        assert_eq!(
            run_with_ops(&argv(&["cups-exec"]), &env, &mut ops_bad, &mut err),
            1
        );
    }
}
