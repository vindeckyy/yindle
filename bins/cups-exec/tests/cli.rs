use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

#[test]
#[allow(clippy::too_many_lines)]
fn cups_exec_cli_sandbox_enforcement_and_execveat() {
    let bin = env!("CARGO_BIN_EXE_cups-exec");

    // Missing arguments -> exit 1 with usage message.
    let usage = Command::new(bin).output().expect("run usage");
    assert_eq!(usage.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&usage.stderr).contains("usage:"));

    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pw-cupsexec-cli-{}-{id}", std::process::id()));
    let forbidden_dir =
        std::env::temp_dir().join(format!("pw-cupsexec-secret-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&forbidden_dir);
    fs::create_dir_all(&dir).expect("mkdir");
    fs::create_dir_all(&forbidden_dir).expect("mkdir secret");

    let secret_file = forbidden_dir.join("secret.txt");
    fs::write(&secret_file, b"TOP_SECRET").expect("write secret");

    let script = dir.join("probe.sh");
    // Pure POSIX shell builtins (zero subshell forks) so:
    // - `/proc/self/status` and `/proc/self/limits` reflect the exec'd PID under strict Landlock (Linux),
    // - `RLIMIT_NPROC = 64` (SBX-07) works cleanly even on developer hosts with >64 threads.
    fs::write(
        &script,
        r#"#!/bin/sh
set -eu
nnp="na"
nproc_lim="na"
if [ -r /proc/self/status ]; then
    nnp=""
    while IFS= read -r line; do
        case "$line" in
            NoNewPrivs:*)
                rest="${line#NoNewPrivs:}"
                while [ "${rest#	}" != "$rest" ] || [ "${rest# }" != "$rest" ]; do
                    rest="${rest#	}"
                    rest="${rest# }"
                done
                nnp="$rest"
                ;;
        esac
    done < /proc/self/status
fi
if [ -r /proc/self/limits ]; then
    nproc_lim=""
    while IFS= read -r line; do
        case "$line" in
            "Max processes"*)
                rest="${line#Max processes}"
                while [ "${rest# }" != "$rest" ]; do rest="${rest# }"; done
                nproc_lim="${rest%% *}"
                ;;
        esac
    done < /proc/self/limits
fi
printf 'args=%s,%s printer=%s bashenv=%s openssl=%s gs=%s nnp=%s nproc=%s umask=' \
    "$1" "$2" "${PRINTER:-}" "${BASH_ENV:-}" "${OPENSSL_CONF:-}" "${GS_OPTIONS:-}" "$nnp" "$nproc_lim"
umask
"#,
    )
    .expect("write script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");

    // 1. Run under `strict` profile keeping current uid/gid (`- -`), verifying umask 0077,
    //    BASH_ENV/OPENSSL_CONF/GS_OPTIONS stripped, PRINTER kept, and `#!` execveat.
    let out = Command::new(bin)
        .args([
            "strict",
            "-",
            "-",
            "5",
            script.to_str().expect("str"),
            "custom-argv0",
            "hello",
            "world",
        ])
        .env("PRINTER", "laser1")
        .env("BASH_ENV", "/tmp/injected.sh")
        .env("OPENSSL_CONF", "/tmp/evil.cnf")
        .env("GS_OPTIONS", "-dNOSAFER")
        .env("TMPDIR", &dir)
        .output()
        .expect("run strict");
    assert!(
        out.status.success(),
        "cups-exec strict failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("args=hello,world"), "stdout={stdout}");
    assert!(stdout.contains("printer=laser1"), "stdout={stdout}");
    assert!(stdout.contains("bashenv= "), "stdout={stdout}");
    assert!(stdout.contains("openssl= "), "stdout={stdout}");
    assert!(stdout.contains("gs= "), "stdout={stdout}");
    assert!(stdout.contains("umask=0077"), "stdout={stdout}");
    #[cfg(target_os = "linux")]
    {
        assert!(stdout.contains("nnp=1"), "stdout={stdout}");
        // Verify SBX-07 RLIMIT_NPROC=64 actually took effect in the kernel.
        let nproc_val: u64 = stdout
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("nproc="))
            .expect("nproc field")
            .parse()
            .expect("numeric nproc");
        assert!(
            nproc_val <= 64,
            "expected RLIMIT_NPROC <= 64, got {nproc_val}"
        );
    }

    // 1b. Direct native binary execution via `execveat(AT_EMPTY_PATH)` (Linux) or
    //     verified fallback (macOS/BSD) under `strict` (SBX-04).
    let native_shell = ["/bin/sh", "/usr/bin/dash", "/usr/bin/bash"]
        .into_iter()
        .filter_map(|p| fs::canonicalize(p).ok())
        .find(|p| {
            #[cfg(target_os = "linux")]
            {
                fs::read(p).is_ok_and(|b| b.starts_with(b"\x7fELF"))
            }
            #[cfg(not(target_os = "linux"))]
            {
                p.is_file()
            }
        })
        .expect("canonical native shell binary");
    let elf_out = Command::new(bin)
        .args([
            "strict",
            "-",
            "-",
            "0",
            native_shell.to_str().expect("shell str"),
            "sh",
            "-c",
            "printf elf-ok",
        ])
        .env("TMPDIR", &dir)
        .output()
        .expect("run native shell under strict");
    assert!(
        elf_out.status.success(),
        "cups-exec native exec failed: {}",
        String::from_utf8_lossy(&elf_out.stderr)
    );
    assert_eq!(elf_out.stdout, b"elf-ok");

    // 2. When the kernel supports Landlock, verify reading a file outside allowed
    //    Landlock paths is actually blocked (`EACCES`).
    if sys::landlock_abi_version().is_some() {
        let reader_script = dir.join("read_secret.sh");
        fs::write(
            &reader_script,
            format!("#!/bin/sh\nexec cat \"{}\"\n", secret_file.display()),
        )
        .expect("write reader");
        fs::set_permissions(&reader_script, fs::Permissions::from_mode(0o755)).expect("chmod");

        let blocked = Command::new(bin)
            .args([
                "strict",
                "-",
                "-",
                "0",
                reader_script.to_str().expect("str"),
            ])
            .env("TMPDIR", &dir)
            .output()
            .expect("run blocked");
        assert!(
            !blocked.status.success(),
            "expected Landlock to deny reading {}",
            secret_file.display()
        );
    }

    // 3. Run under `off` profile.
    let off = Command::new(bin)
        .args([
            "off",
            "-",
            "-",
            "0",
            script.to_str().expect("str"),
            "myjob",
            "a",
            "b",
        ])
        .output()
        .expect("run off");
    assert!(off.status.success());

    // 4. Reject symlink target atomically via `O_PATH | O_NOFOLLOW` (SBX-04).
    let sym = dir.join("sym.sh");
    std::os::unix::fs::symlink(&script, &sym).expect("symlink");
    let bad_sym = Command::new(bin)
        .args(["strict", "-", "-", "0", sym.to_str().expect("str")])
        .output()
        .expect("run sym");
    assert_eq!(bad_sym.status.code(), Some(1));

    // 5. Reject world-writable executable.
    let ww = dir.join("ww.sh");
    fs::write(&ww, "#!/bin/sh\nexit 0\n").expect("write");
    fs::set_permissions(&ww, fs::Permissions::from_mode(0o777)).expect("chmod");
    let bad_ww = Command::new(bin)
        .args(["strict", "-", "-", "0", ww.to_str().expect("str")])
        .output()
        .expect("run ww");
    assert_eq!(bad_ww.status.code(), Some(1));

    // 6. Executable with nonexistent interpreter passes all sandbox setup (nice, umask,
    //    rlimits, no_new_privs, Landlock, seccomp) and fails cleanly at execveat with exit 1.
    let bad_interp = dir.join("bad_interp.sh");
    fs::write(&bad_interp, "#!/nonexistent/yindle-interp-xyz\n").expect("write");
    fs::set_permissions(&bad_interp, fs::Permissions::from_mode(0o755)).expect("chmod");
    let bad_exec = Command::new(bin)
        .args(["strict", "-", "-", "0", bad_interp.to_str().expect("str")])
        .env("TMPDIR", &dir)
        .output()
        .expect("run bad interp");
    assert_eq!(bad_exec.status.code(), Some(1));

    // 7. SBX-06: Reject traversal in TMPDIR (`TMPDIR=/tmp/../etc`).
    let bad_tmp = Command::new(bin)
        .args(["strict", "-", "-", "0", script.to_str().expect("str")])
        .env("TMPDIR", "/tmp/../etc")
        .output()
        .expect("run bad tmpdir");
    assert_eq!(bad_tmp.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_tmp.stderr).contains(".."));

    // 8. CRYPTO-15: `off-backend` executes cleanly.
    let off_b = Command::new(bin)
        .args([
            "off-backend",
            "-",
            "-",
            "0",
            script.to_str().expect("str"),
            "myjob",
            "a",
            "b",
        ])
        .output()
        .expect("run off-backend");
    assert!(off_b.status.success());

    // 9. CRYPTO-33: Reject oversize profile file (> 64 KiB).
    let oversize = dir.join("oversize.profile");
    let mut prof_data = "mode=strict\n".to_string();
    prof_data.push_str(&"#".repeat(65 * 1024));
    fs::write(&oversize, prof_data).expect("write oversize");
    let bad_prof = Command::new(bin)
        .args([
            oversize.to_str().expect("str"),
            "-",
            "-",
            "0",
            script.to_str().expect("str"),
        ])
        .output()
        .expect("run oversize");
    assert_eq!(bad_prof.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&forbidden_dir);
}
