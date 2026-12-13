//! Executable path validation, URI scheme validation, and environment
//! sanitization for the filter+backend pipeline.

use std::collections::HashMap;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Maximum length of a URI scheme (RFC 3986).
const MAX_URI_SCHEME_LEN: usize = 64;

/// Parse effective `(uid, gid)` from Linux `/proc/self/status` contents.
#[must_use]
pub fn parse_proc_status_ids(status: &str) -> Option<(u32, u32)> {
    let mut eff_user = None;
    let mut eff_group = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            eff_user = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            eff_group = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok());
        }
    }
    match (eff_user, eff_group) {
        (Some(u), Some(g)) => Some((u, g)),
        _ => None,
    }
}

/// Return the current process's effective `(euid, egid)` safely via `yindle-sys`.
#[must_use]
pub fn current_euid_egid() -> (u32, u32) {
    sys::current_euid_egid()
}

/// Strictly validate a CUPS device URI scheme per RFC 3986 (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`).
///
/// Rejects missing `:`, empty schemes, `/`, `..`, whitespace, control characters,
/// and non-ASCII bytes before the backend executable name is resolved.
pub fn validate_uri_scheme(device_uri: &str) -> io::Result<String> {
    if device_uri.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device URI contains control characters",
        ));
    }
    let Some((scheme, _rest)) = device_uri.split_once(':') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device URI missing ':' scheme separator",
        ));
    };
    if scheme.is_empty() || scheme.len() > MAX_URI_SCHEME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device URI scheme is empty or too long",
        ));
    }
    let bytes = scheme.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device URI scheme must start with an ASCII letter",
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device URI scheme contains disallowed characters",
        ));
    }
    if scheme.contains("..") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device URI scheme contains '..'",
        ));
    }
    Ok(scheme.to_ascii_lowercase())
}

/// Resolve and validate the backend program name for `device_uri`.
///
/// Maps CUPS's historical aliases (`http`, `https`, `ipps` -> `ipp`).
pub fn try_backend_for_uri(device_uri: &str) -> io::Result<String> {
    let scheme = validate_uri_scheme(device_uri)?;
    Ok(match scheme.as_str() {
        "http" | "https" | "ipps" => "ipp".to_string(),
        _ => scheme,
    })
}

/// Policy governing ownership, permissions, symlink handling, and trusted
/// directories for filter and backend executables.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct SecurityPolicy {
    /// Require executables to be owned by `uid 0` (root).
    /// Automatically enabled when running as root (`euid == 0`).
    pub require_root_owner: bool,
    /// Allowed owner UIDs when `require_root_owner` is `false`.
    pub allowed_uids: Vec<u32>,
    /// Reject executables writable by group or others (`mode & 0o022 != 0`).
    pub reject_group_or_world_writable: bool,
    /// Reject setuid/setgid executables (`mode & 0o6000 != 0`).
    pub reject_setuid_setgid: bool,
    /// Reject symlinks as filter/backend target paths.
    pub reject_symlinks: bool,
    /// Additional trusted directories explicitly allowed for absolute executable paths.
    pub allow_extra_trusted_dirs: Vec<PathBuf>,
}

impl SecurityPolicy {
    /// Strict production policy: root-owned only, non-group/world-writable,
    /// no setuid/setgid, no symlinks, no extra directories.
    #[must_use]
    pub fn strict() -> Self {
        Self {
            require_root_owner: true,
            allowed_uids: vec![0],
            reject_group_or_world_writable: true,
            reject_setuid_setgid: true,
            reject_symlinks: true,
            allow_extra_trusted_dirs: Vec::new(),
        }
    }

    /// Default policy for the current process: strict root-only when running as
    /// root (`euid == 0`), or allowing root + current `euid` in unprivileged
    /// development/test runs while keeping all permission/symlink/containment checks.
    #[must_use]
    pub fn for_current_process() -> Self {
        let (euid, _) = current_euid_egid();
        Self::for_euid(euid)
    }

    /// Construct a policy for a specific effective UID (testable helper).
    #[must_use]
    pub fn for_euid(euid: u32) -> Self {
        if euid == 0 {
            Self::strict()
        } else {
            Self {
                require_root_owner: false,
                allowed_uids: vec![0, euid],
                reject_group_or_world_writable: true,
                reject_setuid_setgid: true,
                reject_symlinks: true,
                allow_extra_trusted_dirs: Vec::new(),
            }
        }
    }
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self::for_current_process()
    }
}

/// Validate a raw filter or backend program name before resolving it on disk.
pub fn validate_program_name(program: &str) -> io::Result<()> {
    if program.is_empty() || program == "-" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty or passthrough '-' executable name",
        ));
    }
    if program
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable name contains control or whitespace characters",
        ));
    }
    if program.contains('\\') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable name contains backslash",
        ));
    }
    for comp in Path::new(program).components() {
        if matches!(comp, Component::ParentDir) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "executable path traversal ('..') is forbidden",
            ));
        }
    }
    Ok(())
}

/// Resolve and security-verify a filter or backend executable under `trusted_dir`.
///
/// - Bare filenames (e.g. `"pdftoraster"`, `"ipp"`) are resolved inside `trusted_dir`.
/// - Relative paths containing `/` (e.g. `"sub/foo"`, `"../evil"`) are rejected.
/// - Absolute paths are rejected unless they canonicalize inside `trusted_dir` or
///   one of `policy.allow_extra_trusted_dirs`.
/// - Verifies ownership and non-group/world-writability (`mode & 0o022 == 0`) on
///   `trusted_dir` and every ancestor directory up to `/` (`CRYPTO-35`).
/// - Opens the target with `sys::open_exec_nofollow` (`O_NOFOLLOW` + atomic `fstat`),
///   verifying regular file, execute bits, non-group/world-writable, non-setuid/setgid,
///   and UID ownership.
pub fn resolve_trusted_executable(
    trusted_dir: &Path,
    program: &str,
    policy: &SecurityPolicy,
) -> io::Result<PathBuf> {
    resolve_trusted_executable_with_upg(trusted_dir, program, policy, None)
}

/// Variant of [`resolve_trusted_executable`] supporting a per-file User Private Group
/// (`0775`, owned by `(uid, gid)`, never world-writable) allowance for unprivileged
/// developer builds (`CRYPTO-14`). Always ignored when `policy.require_root_owner` is `true`.
pub fn resolve_trusted_executable_with_upg(
    trusted_dir: &Path,
    program: &str,
    policy: &SecurityPolicy,
    allow_upg_for: Option<(u32, u32)>,
) -> io::Result<PathBuf> {
    let exec_fd = open_trusted_executable_with_upg(trusted_dir, program, policy, allow_upg_for)?;
    Ok(exec_fd.path().to_path_buf())
}

/// Resolve, verify, and return a pinned [`sys::ExecutableFd`] (`O_NOFOLLOW` + atomic
/// `fstat`) for direct TOCTOU-free execution via [`exec_verified_executable`] (`CRYPTO-35`).
pub fn open_trusted_executable(
    trusted_dir: &Path,
    program: &str,
    policy: &SecurityPolicy,
) -> io::Result<sys::ExecutableFd> {
    open_trusted_executable_with_upg(trusted_dir, program, policy, None)
}

/// Variant of [`open_trusted_executable`] with optional per-file UPG `(uid, gid)`
/// group-write allowance (`CRYPTO-14`, `CRYPTO-35`).
pub fn open_trusted_executable_with_upg(
    trusted_dir: &Path,
    program: &str,
    policy: &SecurityPolicy,
    allow_upg_for: Option<(u32, u32)>,
) -> io::Result<sys::ExecutableFd> {
    validate_program_name(program)?;

    let candidate = if program.starts_with('/') {
        PathBuf::from(program)
    } else if program.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "relative executable paths containing '/' are forbidden",
        ));
    } else {
        trusted_dir.join(program)
    };

    let mut allowed_roots = Vec::with_capacity(1 + policy.allow_extra_trusted_dirs.len());
    if let Ok(canon_dir) = std::fs::canonicalize(trusted_dir) {
        allowed_roots.push(canon_dir);
    }
    for extra in &policy.allow_extra_trusted_dirs {
        if let Ok(canon_extra) = std::fs::canonicalize(extra) {
            allowed_roots.push(canon_extra);
        }
    }
    if allowed_roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "trusted executable directory not found: {}",
                trusted_dir.display()
            ),
        ));
    }

    open_verified_executable_path(&candidate, &allowed_roots, policy, allow_upg_for)
}

/// Execute a previously verified [`sys::ExecutableFd`] directly via `execveat(AT_EMPTY_PATH)`
/// (or inode-verified fallback on non-Linux Unix), eliminating verify-to-exec TOCTOU (`CRYPTO-35`).
pub fn exec_verified_executable<S: std::hash::BuildHasher>(
    exec_fd: &sys::ExecutableFd,
    argv0: &str,
    args: &[String],
    env: &HashMap<String, String, S>,
) -> io::Result<()> {
    sys::execveat_fd(exec_fd, argv0, args, env)
}

/// Verify an executable path against canonicalized `allowed_roots` and `policy`.
pub fn verify_executable_path(
    candidate: &Path,
    allowed_roots: &[PathBuf],
    policy: &SecurityPolicy,
) -> io::Result<PathBuf> {
    verify_executable_path_with_upg(candidate, allowed_roots, policy, None)
}

/// Variant of [`verify_executable_path`] supporting per-file UPG `(uid, gid)` tolerance
/// (`CRYPTO-14`, `CRYPTO-35`).
pub fn verify_executable_path_with_upg(
    candidate: &Path,
    allowed_roots: &[PathBuf],
    policy: &SecurityPolicy,
    allow_upg_for: Option<(u32, u32)>,
) -> io::Result<PathBuf> {
    let exec_fd = open_verified_executable_path(candidate, allowed_roots, policy, allow_upg_for)?;
    Ok(exec_fd.path().to_path_buf())
}

fn open_verified_executable_path(
    candidate: &Path,
    allowed_roots: &[PathBuf],
    policy: &SecurityPolicy,
    allow_upg_for: Option<(u32, u32)>,
) -> io::Result<sys::ExecutableFd> {
    // Pin the candidate atomically when symlinks are forbidden so a symlink swap
    // cannot occur between symlink check and canonicalization.
    let pinned_candidate = if policy.reject_symlinks {
        Some(sys::open_exec_nofollow(candidate)?)
    } else {
        None
    };

    let canon = std::fs::canonicalize(candidate)?;
    if !allowed_roots.iter().any(|root| canon.starts_with(root)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "executable escapes trusted directory: {}",
                candidate.display()
            ),
        ));
    }

    // CRYPTO-35: Verify ownership and non-writability on the parent directory and
    // every ancestor directory up to `/`.
    let parent = canon.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("executable has no parent directory: {}", canon.display()),
        )
    })?;
    verify_directory_chain(parent, policy, allow_upg_for)?;

    // Open the canonical path with O_NOFOLLOW + atomic fstat and verify inode identity
    // matches `pinned_candidate` when symlink rejection is enabled.
    let exec_fd = sys::open_exec_nofollow(&canon)?;
    if let Some(ref pinned) = pinned_candidate {
        if exec_fd.dev() != pinned.dev() || exec_fd.ino() != pinned.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "executable inode changed during verification: {}",
                    canon.display()
                ),
            ));
        }
    }

    let eff_upg = if policy.require_root_owner {
        None
    } else {
        allow_upg_for
    };
    let owner_gid = if eff_upg.is_some() {
        // Read gid from canonical symlink_metadata and cross-check inode match.
        let m = std::fs::symlink_metadata(&canon)?;
        if m.dev() != exec_fd.dev() || m.ino() != exec_fd.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "executable inode changed during gid check: {}",
                    canon.display()
                ),
            ));
        }
        Some(m.gid())
    } else {
        None
    };

    verify_executable_metadata_inner(
        exec_fd.path(),
        exec_fd.is_file(),
        exec_fd.mode(),
        exec_fd.uid(),
        owner_gid,
        policy,
        eff_upg,
    )?;
    Ok(exec_fd)
}

/// Verify ownership and non-group/world-writability (`mode & 0o022 == 0`) on
/// `dir` and every ancestor directory up to `/` (`CRYPTO-35`).
pub fn verify_directory_chain(
    dir: &Path,
    policy: &SecurityPolicy,
    allow_upg_for: Option<(u32, u32)>,
) -> io::Result<()> {
    let eff_upg = if policy.require_root_owner {
        None
    } else {
        allow_upg_for
    };
    let mut cur: Option<&Path> = Some(dir);
    let mut is_direct_parent = true;
    while let Some(d) = cur {
        let meta = std::fs::symlink_metadata(d)?;
        if !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("trusted ancestor is not a directory: {}", d.display()),
            ));
        }
        let uid = meta.uid();
        let gid = meta.gid();
        let mode = meta.mode();
        if policy.require_root_owner {
            if uid != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "trusted directory not owned by root (uid {uid}): {}",
                        d.display()
                    ),
                ));
            }
        } else if !policy.allowed_uids.contains(&uid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "trusted directory owned by untrusted uid {uid}: {}",
                    d.display()
                ),
            ));
        }

        if policy.reject_group_or_world_writable && (mode & 0o022) != 0 {
            let upg_ok = eff_upg == Some((uid, gid)) && (mode & 0o002) == 0;
            // In unprivileged mode ONLY, a root-owned sticky strict ancestor (e.g.
            // `/tmp` mode 1777 on Linux) prevents non-owners from renaming/unlinking
            // owned child directories. Root/strict mode NEVER permits any `0o022` dir.
            let sticky_root_ancestor =
                !is_direct_parent && !policy.require_root_owner && uid == 0 && (mode & 0o1000) != 0;
            if !upg_ok && !sticky_root_ancestor {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing group- or world-writable trusted directory: {}",
                        d.display()
                    ),
                ));
            }
        }

        is_direct_parent = false;
        cur = d.parent().filter(|p| *p != d);
    }
    Ok(())
}

/// Pure metadata permission & ownership verification (unit-testable for root,
/// setuid, world-writable, non-regular, and non-executable cases without root).
pub fn verify_executable_metadata(
    path: &Path,
    is_file: bool,
    mode: u32,
    owner_uid: u32,
    policy: &SecurityPolicy,
) -> io::Result<()> {
    verify_executable_metadata_inner(path, is_file, mode, owner_uid, None, policy, None)
}

/// Pure metadata permission & ownership verification with per-file UPG `(uid, gid)`
/// group-write tolerance (`CRYPTO-14`).
pub fn verify_executable_metadata_with_upg(
    path: &Path,
    is_file: bool,
    mode: u32,
    owner_user: u32,
    owner_group: u32,
    policy: &SecurityPolicy,
    allow_upg_for: Option<(u32, u32)>,
) -> io::Result<()> {
    let eff_upg = if policy.require_root_owner {
        None
    } else {
        allow_upg_for
    };
    verify_executable_metadata_inner(
        path,
        is_file,
        mode,
        owner_user,
        Some(owner_group),
        policy,
        eff_upg,
    )
}

fn verify_executable_metadata_inner(
    path: &Path,
    is_file: bool,
    mode: u32,
    owner_user: u32,
    owner_group: Option<u32>,
    policy: &SecurityPolicy,
    allow_upg_for: Option<(u32, u32)>,
) -> io::Result<()> {
    if !is_file {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("executable is not a regular file: {}", path.display()),
        ));
    }
    if (mode & 0o111) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("executable lacks execute permission: {}", path.display()),
        ));
    }
    if policy.reject_group_or_world_writable && (mode & 0o022) != 0 {
        let upg_ok = !policy.require_root_owner
            && (mode & 0o002) == 0
            && owner_group.is_some_and(|g| allow_upg_for == Some((owner_user, g)));
        if !upg_ok {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing group- or world-writable executable: {}",
                    path.display()
                ),
            ));
        }
    }
    if policy.reject_setuid_setgid && (mode & 0o6000) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing setuid/setgid executable: {}", path.display()),
        ));
    }
    if policy.require_root_owner {
        if owner_user != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "executable not owned by root (uid {owner_user}): {}",
                    path.display()
                ),
            ));
        }
    } else if !policy.allowed_uids.contains(&owner_user) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "executable owned by untrusted uid {owner_user}: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Strip NUL, CR, and LF bytes from an environment variable value (`CRYPTO-12`).
#[must_use]
pub fn sanitize_env_value(val: &str) -> String {
    val.chars()
        .filter(|&c| !matches!(c, '\0' | '\r' | '\n'))
        .collect()
}

/// Return `true` iff `name` is a strict POSIX environment variable identifier
/// (`[A-Za-z_][A-Za-z0-9_]*`), rejecting `=`, `\0`, whitespace, and controls.
#[must_use]
pub fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Comprehensive pipeline environment denylist (`CRYPTO-12`), enforced
/// independently of `cups-config` updates so filters/backends never receive
/// dynamic-linker (`LD_*`, `DYLD_*`), shell/interpreter, OpenSSL/Ghostscript,
/// glibc, or TLS trust/downgrade variables.
#[must_use]
pub fn is_prohibited_pipeline_env(name: &str) -> bool {
    const PROHIBITED_PREFIXES: &[&[u8]] = &[
        b"LD_",
        b"DYLD_",
        b"BASH_FUNC_",
        b"OPENSSL_",
        b"YINDLE_MTLS_",
        b"PRESSWORK_MTLS_",
        b"YINDLE_REQUIRE_",
    ];
    const PROHIBITED_EXACT: &[&str] = &[
        "BASH_ENV",
        "CDPATH",
        "CUPS_CA_BUNDLE",
        "CUPS_DOCUMENT_NAME",
        "CUPS_DOCUMENT_NUMBER",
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
        "PERL5LIB",
        "PERL5OPT",
        "PERLLIB",
        "PERL_HASH_SEED",
        "PROMPT_COMMAND",
        "PS4",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "RESOLV_HOST_CONF",
        "RES_OPTIONS",
        "RIP_MAX_CACHE",
        "RUBYLIB",
        "RUBYOPT",
        "SHELLOPTS",
        "SSL_CERT_DIR",
        "SSL_CERT_FILE",
        "ZDOTDIR",
    ];

    if cups_config::is_prohibited_env(name) {
        return true;
    }
    let bytes = name.as_bytes();
    if PROHIBITED_PREFIXES
        .iter()
        .any(|p| bytes.len() >= p.len() && bytes[..p.len()].eq_ignore_ascii_case(p))
    {
        return true;
    }
    PROHIBITED_EXACT
        .iter()
        .any(|p| p.eq_ignore_ascii_case(name))
}

/// Filter user/config extra environment variables (`PassEnv`/`SetEnv`), removing
/// prohibited, dynamic-linker (`LD_*`, `DYLD_*`), shell/interpreter injection,
/// OpenSSL/Ghostscript, TLS trust/downgrade, credential, and malformed variables,
/// and stripping `\r`/`\n` from retained values (`CRYPTO-12`).
#[must_use]
pub fn sanitize_extra_env<S: std::hash::BuildHasher>(
    raw: &HashMap<String, String, S>,
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (k, v) in raw {
        if !is_valid_env_name(k) || v.contains('\0') || is_prohibited_pipeline_env(k) {
            continue;
        }
        out.insert(k.clone(), sanitize_env_value(v));
    }
    out
}
