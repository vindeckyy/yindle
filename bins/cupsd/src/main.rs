//! `cupsd` binary entrypoint.

#![forbid(unsafe_code)]

fn disable_core_dumps() -> std::io::Result<()> {
    sys::set_rlimits(&sys::Rlimits {
        core_bytes: Some(0),
        ..sys::Rlimits::default()
    })
}

fn main() -> std::process::ExitCode {
    if let Err(err) = disable_core_dumps() {
        eprintln!("cupsd: warning: failed to disable core dumps (RLIMIT_CORE=0): {err}");
    }
    cupsd::run_cli(std::env::args_os().skip(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlimit_core_zero_succeeds_at_startup() {
        assert!(disable_core_dumps().is_ok());
    }
}
