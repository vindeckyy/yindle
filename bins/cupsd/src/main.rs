//! `cupsd` binary entrypoint.

#![forbid(unsafe_code)]

fn allow_core_dumps_env() -> bool {
    std::env::var("YINDLE_ALLOW_CORE_DUMPS")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn disable_core_dumps() -> std::io::Result<()> {
    // Phase 2 (after `yindle-sys` exposes `set_non_dumpable`): also invoke
    // `sys::set_non_dumpable()?` (`PR_SET_DUMPABLE = 0`) here for CS-05.
    sys::set_rlimits(&sys::Rlimits {
        core_bytes: Some(0),
        ..sys::Rlimits::default()
    })
}

fn enforce_core_dump_hardening(
    res: std::io::Result<()>,
    allow_core_dumps: bool,
) -> Result<(), String> {
    match res {
        Ok(()) => Ok(()),
        Err(err) if allow_core_dumps => {
            eprintln!("cupsd: warning: failed to disable core dumps (allowed by env): {err}");
            Ok(())
        }
        Err(err) => Err(format!(
            "cupsd: fatal: failed to disable core dumps (RLIMIT_CORE=0): {err}"
        )),
    }
}

fn main() -> std::process::ExitCode {
    if let Err(msg) = enforce_core_dump_hardening(disable_core_dumps(), allow_core_dumps_env()) {
        eprintln!("{msg}");
        return std::process::ExitCode::from(1);
    }
    cupsd::run_cli(std::env::args_os().skip(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlimit_core_zero_succeeds_at_startup() {
        assert!(disable_core_dumps().is_ok());
        assert!(enforce_core_dump_hardening(Ok(()), false).is_ok());
        assert!(enforce_core_dump_hardening(
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied"
            )),
            false,
        )
        .is_err());
        assert!(enforce_core_dump_hardening(
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied"
            )),
            true,
        )
        .is_ok());
        assert!(!allow_core_dumps_env() || std::env::var("YINDLE_ALLOW_CORE_DUMPS").is_ok());
    }
}
