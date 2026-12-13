//! Argument parsing, profile loading, path verification, and Linux Landlock
//! ruleset planning for `cups-exec`.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use sys::{landlock_access, path_has_dot_components, LandlockRule, Rlimits};

/// Default file creation umask enforced by `cups-exec` (`077`).
pub const DEFAULT_UMASK: u32 = 0o077;

/// Maximum profile file size read from disk (64 KiB).
const MAX_PROFILE_BYTES: u64 = 64 * 1024;

/// Parsed sandbox profile mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileMode {
    /// No Landlock, seccomp, or `NO_NEW_PRIVS` enforcement (`none`/`off` for
    /// filters; `off-backend`/`none-backend` for backends, `CRYPTO-15`).
    Off {
        /// `true` for backend processes (`off-backend` / `none-backend`).
        is_backend: bool,
    },
    /// Relaxed Landlock enforcement (`relaxed` / `relaxed-backend` / `relaxed-net-backend`).
    Relaxed {
        /// `true` for backend processes.
        is_backend: bool,
        /// `true` only when a network backend explicitly opts into network sockets (SBX-01).
        allow_network: bool,
    },
    /// Strict Landlock enforcement (`strict` / `strict-backend` / `strict-net-backend`).
    Strict {
        /// `true` for backend processes.
        is_backend: bool,
        /// `true` only when a network backend explicitly opts into network sockets (SBX-01).
        allow_network: bool,
    },
}

impl ProfileMode {
    /// Returns `true` if this profile targets a backend process.
    #[must_use]
    pub const fn is_backend(self) -> bool {
        match self {
            Self::Off { is_backend }
            | Self::Relaxed { is_backend, .. }
            | Self::Strict { is_backend, .. } => is_backend,
        }
    }

    /// Returns `true` if this profile explicitly allows network sockets (only
    /// possible for opted-in backend profiles; filters are always confined, SBX-01).
    #[must_use]
    pub const fn allows_network(self) -> bool {
        match self {
            Self::Off { .. } => true,
            Self::Relaxed {
                is_backend,
                allow_network,
            }
            | Self::Strict {
                is_backend,
                allow_network,
            } => is_backend && allow_network,
        }
    }

    /// Returns `true` if sandboxing (`NO_NEW_PRIVS` + Landlock + network confinement) is active.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off { .. })
    }

    /// Returns `true` if this profile uses strict enforcement.
    #[must_use]
    pub const fn is_strict(self) -> bool {
        matches!(self, Self::Strict { .. })
    }
}

/// Extra rules parsed from a profile file (or empty for built-in named profiles).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSpec {
    /// Sandbox enforcement mode.
    pub mode: ProfileMode,
    /// Umask to apply (`0o077` default).
    pub umask: u32,
    /// Resource limits to apply (`Rlimits::filter_default()` default).
    pub rlimits: Rlimits,
    /// Extra read-only Landlock paths.
    pub allow_read: Vec<PathBuf>,
    /// Extra read-write Landlock paths.
    pub allow_write: Vec<PathBuf>,
    /// Extra read-exec Landlock paths.
    pub allow_exec: Vec<PathBuf>,
    /// Fail closed if kernel Landlock LSM is unavailable under strict mode (SBX-08).
    pub require_landlock: bool,
}

impl ProfileSpec {
    /// Create a default [`ProfileSpec`] for a named [`ProfileMode`].
    #[must_use]
    pub const fn for_mode(mode: ProfileMode) -> Self {
        Self {
            mode,
            umask: DEFAULT_UMASK,
            rlimits: Rlimits::filter_default(),
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            allow_exec: Vec::new(),
            require_landlock: false,
        }
    }
}

/// Parsed CLI arguments for `cups-exec`:
/// `cups-exec <sandbox-profile> <uid> <gid> <nice> <path> [argv0 args...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    /// Resolved profile specification.
    pub profile: ProfileSpec,
    /// Requested target UID (`None` when `"-"` / `"-1"`).
    pub uid: Option<u32>,
    /// Requested target GID (`None` when `"-"` / `"-1"`).
    pub gid: Option<u32>,
    /// Clamped niceness (`0..=19`).
    pub nice: i32,
    /// Absolute path to executable to launch.
    pub program: PathBuf,
    /// `argv[0]` to pass to the target executable.
    pub argv0: String,
    /// Arguments (`argv[1..]`) to pass to the target executable.
    pub args: Vec<String>,
}

/// Complete sandbox execution plan derived from [`ExecRequest`] + environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPlan {
    /// Sandbox mode.
    pub mode: ProfileMode,
    /// Target UID (`None` = keep current).
    pub uid: Option<u32>,
    /// Target GID (`None` = keep current / resolve primary GID when root drops).
    pub gid: Option<u32>,
    /// Clamped niceness (`0..=19`).
    pub nice: i32,
    /// File creation mask.
    pub umask: u32,
    /// Resource limits.
    pub rlimits: Rlimits,
    /// Linux Landlock ruleset (empty when `mode == ProfileMode::Off`).
    pub landlock_rules: Vec<LandlockRule>,
    /// Fail closed when Landlock LSM is unavailable under strict mode (SBX-08).
    pub require_landlock: bool,
    /// Executable path.
    pub program: PathBuf,
    /// `argv[0]`.
    pub argv0: String,
    /// Remaining arguments.
    pub args: Vec<String>,
}

/// Return current process effective `(uid, gid)` directly via `geteuid(2)` /
/// `getegid(2)` (`CRYPTO-33`; never parses `/proc/self/status`).
#[must_use]
pub fn current_euid_egid() -> (u32, u32) {
    sys::current_euid_egid()
}

fn parse_named_mode(token: &str) -> Option<ProfileMode> {
    match token.to_ascii_lowercase().as_str() {
        "none" | "off" | "none-filter" | "off-filter" => {
            Some(ProfileMode::Off { is_backend: false })
        }
        "none-backend" | "off-backend" => Some(ProfileMode::Off { is_backend: true }),
        "strict" | "strict-filter" => Some(ProfileMode::Strict {
            is_backend: false,
            allow_network: false,
        }),
        "strict-backend" => Some(ProfileMode::Strict {
            is_backend: true,
            allow_network: false,
        }),
        "strict-net-backend" => Some(ProfileMode::Strict {
            is_backend: true,
            allow_network: true,
        }),
        "relaxed" | "relaxed-filter" => Some(ProfileMode::Relaxed {
            is_backend: false,
            allow_network: false,
        }),
        "relaxed-backend" => Some(ProfileMode::Relaxed {
            is_backend: true,
            allow_network: false,
        }),
        "relaxed-net-backend" => Some(ProfileMode::Relaxed {
            is_backend: true,
            allow_network: true,
        }),
        _ => None,
    }
}

/// Parse a named profile or load a profile file from disk.
///
/// Enforces a strict `MAX_PROFILE_BYTES` cap (reading `MAX_PROFILE_BYTES + 1`
/// and rejecting oversize profiles with `InvalidData`, `CRYPTO-33`).
pub fn parse_profile(token: &str) -> io::Result<ProfileSpec> {
    if token.is_empty() || token.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty or NUL sandbox profile",
        ));
    }

    if let Some(mode) = parse_named_mode(token) {
        return Ok(ProfileSpec::for_mode(mode));
    }

    if token.starts_with('/') {
        let path = validate_abs_rule_path(token)?;
        let bytes = sys::read_file_nofollow_bounded(&path, MAX_PROFILE_BYTES)?;
        let text = String::from_utf8(bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "sandbox profile file is not valid UTF-8",
            )
        })?;
        return parse_profile_text(&text);
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("unknown sandbox profile '{token}'"),
    ))
}

/// Parse key-value directives from a sandbox profile file.
///
/// Supports `mode=strict|relaxed|off|off-backend|strict-backend|strict-net-backend|relaxed-backend|relaxed-net-backend`,
/// `allow-read=/path`, `allow-write=/path`, `allow-exec=/path`, `allow-network=true|false`,
/// `require-landlock=true|false`, `umask=077`, `rlimit-cpu=N`, `rlimit-as=N`,
/// `rlimit-fsize=N`, `rlimit-nofile=N`, `rlimit-nproc=N`, `rlimit-core=N`.
/// Comments (`#`, `;`) and legacy Seatbelt S-expressions (`(`) are ignored cleanly
/// with `Strict` as the safe default.
pub fn parse_profile_text(text: &str) -> io::Result<ProfileSpec> {
    let mut spec = ProfileSpec::for_mode(ProfileMode::Strict {
        is_backend: false,
        allow_network: false,
    });
    let mut allow_network_override: Option<bool> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with('(')
        {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("malformed profile line: '{line}'"),
            ));
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();
        apply_profile_directive(&mut spec, &mut allow_network_override, &key, val)?;
    }

    // CRYPTO-33: Validate and apply `allow-network` after parsing the complete
    // profile so directive order (`allow-network=true` before `mode=strict-backend`)
    // does not cause false rejections.
    if let Some(allow) = allow_network_override {
        match &mut spec.mode {
            ProfileMode::Strict {
                is_backend,
                allow_network,
            }
            | ProfileMode::Relaxed {
                is_backend,
                allow_network,
            } => {
                if allow && !*is_backend {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "allow-network=true is permitted only for backend profiles",
                    ));
                }
                *allow_network = allow;
            }
            ProfileMode::Off { .. } => {}
        }
    }

    Ok(spec)
}

fn parse_bool_field(key: &str, val: &str) -> io::Result<bool> {
    match val.to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid boolean value for {key}: '{val}'"),
        )),
    }
}

fn apply_profile_directive(
    spec: &mut ProfileSpec,
    allow_network_override: &mut Option<bool>,
    key: &str,
    val: &str,
) -> io::Result<()> {
    match key {
        "mode" => {
            spec.mode = parse_named_mode(val).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid profile mode '{val}'"),
                )
            })?;
        }
        "allow-network" => {
            *allow_network_override = Some(parse_bool_field(key, val)?);
        }
        "require-landlock" => spec.require_landlock = parse_bool_field(key, val)?,
        "umask" => {
            let trimmed = val.strip_prefix("0o").unwrap_or(val);
            spec.umask = u32::from_str_radix(trimmed, 8).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid umask '{val}'"),
                )
            })?;
        }
        "allow-read" => spec.allow_read.push(validate_abs_rule_path(val)?),
        "allow-write" => spec.allow_write.push(validate_abs_rule_path(val)?),
        "allow-exec" => spec.allow_exec.push(validate_abs_rule_path(val)?),
        "rlimit-cpu" => spec.rlimits.cpu_secs = Some(parse_u64_field(key, val)?),
        "rlimit-as" => spec.rlimits.address_space_bytes = Some(parse_u64_field(key, val)?),
        "rlimit-fsize" => spec.rlimits.file_size_bytes = Some(parse_u64_field(key, val)?),
        "rlimit-nofile" => spec.rlimits.nofile = Some(parse_u64_field(key, val)?),
        "rlimit-nproc" => spec.rlimits.nproc = Some(parse_u64_field(key, val)?),
        "rlimit-core" => spec.rlimits.core_bytes = Some(parse_u64_field(key, val)?),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown profile directive '{key}'"),
            ));
        }
    }
    Ok(())
}

fn parse_u64_field(key: &str, val: &str) -> io::Result<u64> {
    val.parse::<u64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid numeric value for {key}: '{val}'"),
        )
    })
}

/// Validate a Landlock rule path: must be absolute, free of NUL/control bytes,
/// and contain no `.` (`CurDir`) or `..` (`ParentDir`) components (SBX-06).
pub fn validate_abs_rule_path(val: &str) -> io::Result<PathBuf> {
    if val.is_empty()
        || !val.starts_with('/')
        || val.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("rule path must be a clean absolute path: '{val}'"),
        ));
    }
    let p = PathBuf::from(val);
    if path_has_dot_components(&p) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("rule path must not contain '.' or '..': '{val}'"),
        ));
    }
    Ok(p)
}

fn parse_optional_id(raw: &str, label: &str) -> io::Result<Option<u32>> {
    if raw == "-" || raw == "-1" {
        return Ok(None);
    }
    raw.parse::<u32>().map(Some).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {label} '{raw}'"),
        )
    })
}

/// Validate target executable path syntax (absolute, no NUL, no control chars, no `.`/`..`).
pub fn validate_program_path_syntax(raw: &str) -> io::Result<PathBuf> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("program path must be a clean absolute path: '{raw}'"),
        ));
    }
    let path = PathBuf::from(raw);
    if path_has_dot_components(&path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("program path traversal ('.' or '..') rejected: '{raw}'"),
        ));
    }
    Ok(path)
}

/// Pure metadata check for target executable (testable without root, applied to
/// `fstat(2)` metadata captured atomically from an `O_PATH | O_NOFOLLOW` fd).
pub fn validate_program_metadata(
    path: &Path,
    is_file: bool,
    mode: u32,
    owner_uid: u32,
    eff_user: u32,
) -> io::Result<()> {
    if !is_file {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("target is not a regular file: {}", path.display()),
        ));
    }
    if (mode & 0o111) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("target is not executable: {}", path.display()),
        ));
    }
    if (mode & 0o022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing group- or world-writable target: {}",
                path.display()
            ),
        ));
    }
    if (mode & 0o6000) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing setuid/setgid target: {}", path.display()),
        ));
    }
    if eff_user == 0 {
        if owner_uid != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "root cups-exec requires root-owned target: {}",
                    path.display()
                ),
            ));
        }
    } else if owner_uid != 0 && owner_uid != eff_user {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "target owned by untrusted uid {owner_uid}: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Parse full `cups-exec` argv supporting both:
/// - Positional form: `cups-exec <sandbox-profile> <uid> <gid> <nice> <path> [argv0 args...]`
/// - Flag form (CUPS 2.4+): `cups-exec [-g gid] [-n nice] [-u uid] <sandbox-profile> <path> [argv0 args...]`
pub fn parse_args(argv: &[String]) -> io::Result<ExecRequest> {
    if argv.len() >= 2 && matches!(argv[1].as_str(), "-g" | "-n" | "-u") {
        return parse_flag_args(argv);
    }
    if argv.len() < 6 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: cups-exec <sandbox-profile> <uid> <gid> <nice> <path> [argv0 args...]",
        ));
    }

    let profile = parse_profile(&argv[1])?;
    let uid = parse_optional_id(&argv[2], "uid")?;
    let gid = parse_optional_id(&argv[3], "gid")?;
    let raw_nice: i32 = argv[4].parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid nice value '{}'", argv[4]),
        )
    })?;
    let nice = raw_nice.clamp(0, 19);
    let program = validate_program_path_syntax(&argv[5])?;

    let (argv0, child_args) = if argv.len() >= 7 {
        (argv[6].clone(), argv[7..].to_vec())
    } else {
        (program.to_string_lossy().into_owned(), Vec::new())
    };

    Ok(ExecRequest {
        profile,
        uid,
        gid,
        nice,
        program,
        argv0,
        args: child_args,
    })
}

fn parse_flag_args(argv: &[String]) -> io::Result<ExecRequest> {
    let mut uid = None;
    let mut gid = None;
    let mut nice = 0i32;
    let mut idx = 1usize;

    while idx < argv.len() {
        match argv[idx].as_str() {
            "-u" => {
                idx += 1;
                let v = argv.get(idx).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "option '-u' requires uid")
                })?;
                uid = parse_optional_id(v, "uid")?;
                idx += 1;
            }
            "-g" => {
                idx += 1;
                let v = argv.get(idx).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "option '-g' requires gid")
                })?;
                gid = parse_optional_id(v, "gid")?;
                idx += 1;
            }
            "-n" => {
                idx += 1;
                let v = argv.get(idx).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "option '-n' requires nice")
                })?;
                let raw: i32 = v.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("invalid nice '{v}'"))
                })?;
                nice = raw.clamp(0, 19);
                idx += 1;
            }
            _ => break,
        }
    }

    if argv.len().saturating_sub(idx) < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: cups-exec [-g gid] [-n nice] [-u uid] <sandbox-profile> <path> [argv0 args...]",
        ));
    }

    let profile = parse_profile(&argv[idx])?;
    let program = validate_program_path_syntax(&argv[idx + 1])?;
    let (argv0, child_args) = if argv.len() > idx + 2 {
        (argv[idx + 2].clone(), argv[idx + 3..].to_vec())
    } else {
        (program.to_string_lossy().into_owned(), Vec::new())
    };

    Ok(ExecRequest {
        profile,
        uid,
        gid,
        nice,
        program,
        argv0,
        args: child_args,
    })
}

/// Derive narrowed printer device path(s) from `DEVICE_URI` for local hardware
/// backends (`serial:`, `parallel:`, `usb:`). Never grants blanket `/dev` or
/// non-printer devices (`/dev/mem`, `/dev/kmsg`, `/dev/sd*`, etc.) (SBX-02).
#[must_use]
pub fn resolve_backend_device_paths(device_uri: &str) -> Vec<PathBuf> {
    if device_uri.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Vec::new();
    }
    let Some((raw_scheme, raw_rest)) = device_uri.split_once(':') else {
        return Vec::new();
    };
    let scheme = raw_scheme.to_ascii_lowercase();
    let without_query = raw_rest.split(['?', '#']).next().unwrap_or("");

    let valid_dev_suffix = |rest: &str, allow_alpha: bool| -> bool {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (allow_alpha && b.is_ascii_alphabetic()))
    };

    let extract_clean_dev = |rest: &str| -> Option<String> {
        let path_str = if let Some(after) = rest.strip_prefix("///") {
            format!("/{after}")
        } else if rest.starts_with('/') && !rest.starts_with("//") {
            rest.to_string()
        } else {
            return None;
        };
        let p = Path::new(&path_str);
        if path_has_dot_components(p) {
            return None;
        }
        Some(path_str)
    };

    match scheme.as_str() {
        "serial" => {
            if let Some(s) = extract_clean_dev(without_query) {
                for prefix in ["/dev/ttyS", "/dev/ttyUSB", "/dev/ttyACM", "/dev/ttyAMA"] {
                    if let Some(rest) = s.strip_prefix(prefix) {
                        if valid_dev_suffix(rest, true) {
                            return vec![PathBuf::from(s)];
                        }
                    }
                }
            }
            Vec::new()
        }
        "parallel" => {
            if let Some(s) = extract_clean_dev(without_query) {
                for prefix in ["/dev/lp", "/dev/parport/", "/dev/parport"] {
                    if let Some(rest) = s.strip_prefix(prefix) {
                        if valid_dev_suffix(rest, false) {
                            return vec![PathBuf::from(s)];
                        }
                    }
                }
            }
            Vec::new()
        }
        "usb" => {
            if let Some(s) = extract_clean_dev(without_query) {
                for prefix in ["/dev/usb/lp", "/dev/usblp"] {
                    if let Some(rest) = s.strip_prefix(prefix) {
                        if valid_dev_suffix(rest, false) {
                            return vec![PathBuf::from(s)];
                        }
                    }
                }
                return Vec::new();
            }
            if without_query.starts_with("//") && !without_query.starts_with("///") {
                return vec![PathBuf::from("/dev/usb"), PathBuf::from("/dev/bus/usb")];
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

/// Return `true` when `device_uri` is a logical `usb://Make/Model?...` URI
/// (requiring sysfs IEEE-1284 lookup and `/dev` directory enumeration, `BUG-41`).
#[must_use]
pub fn is_logical_usb_uri(device_uri: &str) -> bool {
    if device_uri.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return false;
    }
    let Some((raw_scheme, raw_rest)) = device_uri.split_once(':') else {
        return false;
    };
    if !raw_scheme.eq_ignore_ascii_case("usb") {
        return false;
    }
    let without_query = raw_rest.split(['?', '#']).next().unwrap_or("");
    without_query.starts_with("//") && !without_query.starts_with("///")
}

/// Build the full [`SandboxPlan`] (including Linux Landlock rules) from a parsed
/// [`ExecRequest`] and environment snapshot.
///
/// Rejects any Landlock rule path containing `.` or `..` components (SBX-06).
pub fn build_plan<S: std::hash::BuildHasher>(
    req: ExecRequest,
    env: &HashMap<String, String, S>,
) -> io::Result<SandboxPlan> {
    let landlock_rules = if req.profile.mode.is_enabled() {
        build_landlock_rules(&req, env)?
    } else {
        Vec::new()
    };

    let require_landlock = req.profile.require_landlock
        || env
            .get("YINDLE_REQUIRE_LANDLOCK")
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

    Ok(SandboxPlan {
        mode: req.profile.mode,
        uid: req.uid,
        gid: req.gid,
        nice: req.nice,
        umask: req.profile.umask,
        rlimits: req.profile.rlimits,
        landlock_rules,
        require_landlock,
        program: req.program,
        argv0: req.argv0,
        args: req.args,
    })
}

fn build_landlock_rules<S: std::hash::BuildHasher>(
    req: &ExecRequest,
    env: &HashMap<String, String, S>,
) -> io::Result<Vec<LandlockRule>> {
    let mut rules = Vec::new();
    let is_backend = req.profile.mode.is_backend();
    let is_relaxed = matches!(req.profile.mode, ProfileMode::Relaxed { .. });
    let allows_network = req.profile.mode.allows_network();

    push_system_rules(&mut rules, is_relaxed, allows_network);
    push_cups_and_profile_rules(&mut rules, req, env, is_backend, is_relaxed)?;

    // Defense-in-depth (SBX-06): verify every rule path has no `.` / `..`.
    for rule in &rules {
        if path_has_dot_components(&rule.path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "landlock rule path contains '.' or '..': {}",
                    rule.path.display()
                ),
            ));
        }
    }
    Ok(rules)
}

fn push_system_rules(rules: &mut Vec<LandlockRule>, is_relaxed: bool, allows_network: bool) {
    for p in ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"] {
        rules.push(LandlockRule {
            path: PathBuf::from(p),
            access: landlock_access::READ_EXEC,
        });
    }

    for p in [
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/alternatives",
        "/etc/fonts",
        "/etc/localtime",
        "/etc/nsswitch.conf",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/protocols",
        "/etc/services",
        "/etc/passwd",
        "/etc/group",
        "/proc/self",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
    ] {
        rules.push(LandlockRule {
            path: PathBuf::from(p),
            access: landlock_access::READ_ONLY,
        });
    }

    // CRYPTO-28: Never grant blanket `/etc/ssl` or `/etc/pki` (which expose
    // `/etc/ssl/private` and `/etc/pki/tls/private` to root backends). Grant
    // explicit public trust-store/config paths ONLY when network access is allowed.
    if allows_network {
        for p in [
            "/etc/ssl/certs",
            "/etc/ssl/cert.pem",
            "/etc/ssl/openssl.cnf",
            "/etc/pki/ca-trust",
            "/etc/pki/tls/certs",
            "/etc/pki/tls/cert.pem",
            "/etc/pki/tls/openssl.cnf",
            "/etc/ca-certificates",
        ] {
            rules.push(LandlockRule {
                path: PathBuf::from(p),
                access: landlock_access::READ_ONLY,
            });
        }
    }

    rules.push(LandlockRule {
        path: PathBuf::from("/dev/null"),
        access: landlock_access::READ_FILE | landlock_access::WRITE_FILE,
    });

    // SBX-05: Narrow `relaxed` rules — never grant blanket `/etc` or `/var/lib`.
    if is_relaxed {
        for p in [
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
        ] {
            rules.push(LandlockRule {
                path: PathBuf::from(p),
                access: landlock_access::READ_ONLY,
            });
        }
    }
}

fn validate_optional_env_path<S: std::hash::BuildHasher>(
    env: &HashMap<String, String, S>,
    key: &str,
) -> io::Result<Option<PathBuf>> {
    match env.get(key) {
        Some(val) if !val.is_empty() => validate_abs_rule_path(val).map(Some),
        _ => Ok(None),
    }
}

fn push_cups_and_profile_rules<S: std::hash::BuildHasher>(
    rules: &mut Vec<LandlockRule>,
    req: &ExecRequest,
    env: &HashMap<String, String, S>,
    is_backend: bool,
    is_relaxed: bool,
) -> io::Result<()> {
    // Grant execute/read access to the target executable itself.
    rules.push(LandlockRule {
        path: req.program.clone(),
        access: landlock_access::READ_EXEC,
    });

    if let Some(sb) = validate_optional_env_path(env, "CUPS_SERVERBIN")? {
        rules.push(LandlockRule {
            path: sb,
            access: landlock_access::READ_EXEC,
        });
    }
    if let Some(dir) = validate_optional_env_path(env, "CUPS_DATADIR")? {
        rules.push(LandlockRule {
            path: dir,
            access: landlock_access::READ_ONLY,
        });
    }
    // SBX-05: Expose only safe `ppd/` and `interfaces/` subdirs of `CUPS_SERVERROOT`,
    // never `printers.conf` / `ssl/` / `cupsd.conf`.
    if let Some(root) = validate_optional_env_path(env, "CUPS_SERVERROOT")? {
        rules.push(LandlockRule {
            path: root.join("ppd"),
            access: landlock_access::READ_ONLY,
        });
        rules.push(LandlockRule {
            path: root.join("interfaces"),
            access: landlock_access::READ_ONLY,
        });
    }
    if let Some(ppd) = validate_optional_env_path(env, "PPD")? {
        rules.push(LandlockRule {
            path: ppd,
            access: landlock_access::READ_FILE,
        });
    }

    // If the final CUPS filter argument is an absolute file path (argv[6] spool file),
    // validate it has no `.`/`..` and grant read-only access to it (SBX-06).
    if req.args.len() >= 6 {
        let candidate = &req.args[5];
        if candidate.starts_with('/') {
            let p = validate_abs_rule_path(candidate)?;
            rules.push(LandlockRule {
                path: p,
                access: landlock_access::READ_FILE,
            });
        }
    }

    // SBX-06: Reject traversal/dot components in `TMPDIR` (never allow `TMPDIR=/tmp/../etc`).
    let tmp_dir = match validate_optional_env_path(env, "TMPDIR")? {
        Some(p) => p,
        None => PathBuf::from("/tmp"),
    };
    rules.push(LandlockRule {
        path: tmp_dir,
        access: landlock_access::READ_WRITE,
    });

    if let Some(cache) = validate_optional_env_path(env, "CUPS_CACHEDIR")? {
        rules.push(LandlockRule {
            path: cache,
            access: if is_backend || is_relaxed {
                landlock_access::READ_WRITE
            } else {
                landlock_access::READ_ONLY
            },
        });
    }

    if is_backend {
        if let Some(uri) = env.get("DEVICE_URI") {
            push_backend_device_rules(rules, uri);
        }
    }

    for p in &req.profile.allow_read {
        rules.push(LandlockRule {
            path: p.clone(),
            access: landlock_access::READ_ONLY,
        });
    }
    for p in &req.profile.allow_write {
        rules.push(LandlockRule {
            path: p.clone(),
            access: landlock_access::READ_WRITE,
        });
    }
    for p in &req.profile.allow_exec {
        rules.push(LandlockRule {
            path: p.clone(),
            access: landlock_access::READ_EXEC,
        });
    }
    Ok(())
}

/// Narrow backend `/dev` write/ioctl rules to the resolved target printer
/// device node(s) from `DEVICE_URI` (SBX-02) and add sysfs + `/dev` `READ_DIR`
/// for logical `usb://Make/Model?...` printers (`BUG-41`).
fn push_backend_device_rules(rules: &mut Vec<LandlockRule>, uri: &str) {
    for dev in resolve_backend_device_paths(uri) {
        let is_usb_dir = dev == Path::new("/dev/usb") || dev == Path::new("/dev/bus/usb");
        let mut access =
            landlock_access::READ_FILE | landlock_access::WRITE_FILE | landlock_access::IOCTL_DEV;
        if is_usb_dir {
            access |= landlock_access::READ_DIR;
        }
        rules.push(LandlockRule { path: dev, access });
    }
    if is_logical_usb_uri(uri) {
        for sysfs in ["/sys/class/usbmisc", "/sys/class/usb", "/sys/devices"] {
            rules.push(LandlockRule {
                path: PathBuf::from(sysfs),
                access: landlock_access::READ_ONLY,
            });
        }
        rules.push(LandlockRule {
            path: PathBuf::from("/dev"),
            access: landlock_access::READ_DIR,
        });
    }
}

/// Filter dangerous dynamic-linker, shell/interpreter, OpenSSL/Ghostscript,
/// TLS trust/downgrade, and malformed variables from an environment map before
/// `execveat` (defense-in-depth aligned with `CRYPTO-12` and `CRYPTO-33`).
#[must_use]
pub fn scrub_exec_env<S: std::hash::BuildHasher>(
    env: &HashMap<String, String, S>,
) -> HashMap<String, String> {
    const DANGEROUS_PREFIXES: &[&[u8]] = &[
        b"LD_",
        b"DYLD_",
        b"BASH_FUNC_",
        b"OPENSSL_",
        b"YINDLE_MTLS_",
        b"PRESSWORK_MTLS_",
        b"YINDLE_REQUIRE_",
        b"GS_",
        b"PYTHON",
        b"PERL",
        b"RUBY",
    ];
    const DANGEROUS_EXACT: &[&str] = &[
        "BASH_ENV",
        "CDPATH",
        "CUPS_CA_BUNDLE",
        "CUPS_IPP_ALLOW_CLEARTEXT_AUTH",
        "CURL_HOME",
        "ENV",
        "FPATH",
        "GCONV_PATH",
        "GETCONF_DIR",
        "GLIBC_TUNABLES",
        "GS_LIB",
        "GS_OPTIONS",
        "HOSTALIASES",
        "IFS",
        "LOCPATH",
        "MALLOC_TRACE",
        "NLSPATH",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PERL5DB",
        "PERL5LIB",
        "PERL5OPT",
        "PERLIO_DEBUG",
        "PERLLIB",
        "PERL_HASH_SEED",
        "PROMPT_COMMAND",
        "PS4",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "RES_OPTIONS",
        "RESOLV_HOST_CONF",
        "RIP_MAX_CACHE",
        "RUBYLIB",
        "RUBYOPT",
        "SHELLOPTS",
        "SSL_CERT_DIR",
        "SSL_CERT_FILE",
        "ZDOTDIR",
    ];
    let mut out = HashMap::new();
    for (k, v) in env {
        let bytes = k.as_bytes();
        if bytes.is_empty()
            || bytes
                .iter()
                .any(|&b| b == b'=' || b == 0 || b < 0x20 || b == 0x7f)
            || v.contains('\0')
        {
            continue;
        }
        let has_bad_prefix = DANGEROUS_PREFIXES
            .iter()
            .any(|p| bytes.len() >= p.len() && bytes[..p.len()].eq_ignore_ascii_case(p));
        let is_bad = has_bad_prefix || DANGEROUS_EXACT.iter().any(|d| d.eq_ignore_ascii_case(k));
        if !is_bad {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}
