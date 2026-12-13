//! Filter and backend sandboxing configuration, Linux Landlock filesystem and
//! TCP network ruleset construction, seccomp-BPF network confinement,
//! `yindle-sys::sandbox` orchestration, and `cups-exec` invocation planning.

use std::io;
use std::path::{Path, PathBuf};

use cups_config::{Config, Sandboxing};
use sys::{
    landlock_access, path_has_dot_components, require_landlock_enforced, LandlockRule,
    LandlockStatus, NetworkPolicy, Rlimits, SeccompStatus,
};

use crate::security::current_euid_egid;

/// Default umask for filter and backend subprocesses (CUPS `077`).
pub const DEFAULT_FILTER_UMASK: u32 = 0o077;

/// Return `true` if `scheme` (a validated CUPS device-URI scheme or backend
/// name) legitimately requires outbound/inbound network sockets (SBX-01).
#[must_use]
pub fn is_network_backend_scheme(scheme: &str) -> bool {
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "ipp" | "ipps" | "http" | "https" | "socket" | "lpd" | "snmp" | "dnssd"
    )
}

/// Return `true` if `path` is a clean absolute path with no NUL, control chars,
/// `.` (`CurDir`), or `..` (`ParentDir`) components (SBX-06).
#[must_use]
pub fn is_clean_abs_rule_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    !raw.is_empty()
        && raw.starts_with('/')
        && !raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        && !path_has_dot_components(path)
}

/// Validate that a device path targets a narrow, allowlisted printer device
/// node or USB printer directory (never blanket `/dev`, `/dev/mem`, `/dev/kmsg`,
/// `/dev/sd*`, `/dev/port`, etc.) (SBX-02).
#[must_use]
pub fn is_allowed_backend_device_path(path: &Path) -> bool {
    if !is_clean_abs_rule_path(path) {
        return false;
    }
    let Some(s) = path.to_str() else {
        return false;
    };
    if s == "/dev/usb" || s == "/dev/bus/usb" {
        return true;
    }
    // Single-component suffix helper: remaining bytes must be non-empty ASCII digits
    // (or alphanumerics for tty names) with no '/'.
    let valid_dev_suffix = |rest: &str, allow_alpha: bool| -> bool {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (allow_alpha && b.is_ascii_alphabetic()))
    };

    if let Some(rest) = s.strip_prefix("/dev/usb/lp") {
        return valid_dev_suffix(rest, false);
    }
    if let Some(rest) = s.strip_prefix("/dev/usblp") {
        return valid_dev_suffix(rest, false);
    }
    if let Some(rest) = s.strip_prefix("/dev/lp") {
        return valid_dev_suffix(rest, false);
    }
    if let Some(rest) = s.strip_prefix("/dev/parport/") {
        return valid_dev_suffix(rest, false);
    }
    if let Some(rest) = s.strip_prefix("/dev/parport") {
        return valid_dev_suffix(rest, false);
    }
    for prefix in ["/dev/ttyS", "/dev/ttyUSB", "/dev/ttyACM", "/dev/ttyAMA"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            return valid_dev_suffix(rest, true);
        }
    }
    false
}

/// Derive the narrow list of `/dev` printer device node(s) or USB printer
/// directories that a backend needs write/ioctl access to for `device_uri`
/// (SBX-02).
///
/// - `serial:/dev/ttyS0?...` / `serial:///dev/ttyUSB0` -> `[PathBuf::from("/dev/ttyS0")]`
/// - `parallel:/dev/lp0` / `parallel:///dev/parport/0` -> `[PathBuf::from("/dev/lp0")]`
/// - `usb:///dev/usb/lp0` / `usb:/dev/usblp0` -> `[PathBuf::from("/dev/usb/lp0")]`
/// - `usb://Make/Model?serial=...` -> `["/dev/usb", "/dev/bus/usb"]`
/// - Network backends (`ipp`, `socket`, `lpd`, `snmp`, `dnssd`), `file://`, and
///   disallowed paths (`/dev/mem`, `/dev/kmsg`, `/dev/sda`, traversal) -> `[]`.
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

    let extract_dev_path = |rest: &str| -> Option<PathBuf> {
        let path_str = if let Some(after) = rest.strip_prefix("///") {
            format!("/{after}")
        } else if rest.starts_with('/') && !rest.starts_with("//") {
            rest.to_string()
        } else {
            return None;
        };
        let p = PathBuf::from(path_str);
        is_allowed_backend_device_path(&p).then_some(p)
    };

    match scheme.as_str() {
        "serial" => extract_dev_path(without_query)
            .filter(|p| {
                let s = p.to_string_lossy();
                s.starts_with("/dev/ttyS")
                    || s.starts_with("/dev/ttyUSB")
                    || s.starts_with("/dev/ttyACM")
                    || s.starts_with("/dev/ttyAMA")
            })
            .into_iter()
            .collect(),
        "parallel" => extract_dev_path(without_query)
            .filter(|p| {
                let s = p.to_string_lossy();
                s.starts_with("/dev/lp") || s.starts_with("/dev/parport")
            })
            .into_iter()
            .collect(),
        "usb" => {
            if let Some(node) = extract_dev_path(without_query).filter(|p| {
                let s = p.to_string_lossy();
                s.starts_with("/dev/usb/lp") || s.starts_with("/dev/usblp")
            }) {
                vec![node]
            } else if without_query.starts_with("//") && !without_query.starts_with("///") {
                // Logical `usb://Make/Model?...` URI: narrow to USB printer dirs only,
                // never blanket `/dev`.
                vec![PathBuf::from("/dev/usb"), PathBuf::from("/dev/bus/usb")]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

/// Sandboxing configuration for pipeline subprocesses.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct SandboxConfig {
    /// CUPS `Sandboxing` level (`Strict`, `Relaxed`, `Off`).
    pub mode: Sandboxing,
    /// Target user UID (`User` from `cups-files.conf`).
    pub uid: Option<u32>,
    /// Target group GID (`Group` from `cups-files.conf`).
    pub gid: Option<u32>,
    /// Optional username for `initgroups(3)` during privilege drop.
    pub username: Option<String>,
    /// `FilterNice` niceness (`0..=19`).
    pub nice: i32,
    /// File creation umask (default `0o077`).
    pub umask: u32,
    /// Resource limits (`Rlimits::filter_default()` by default).
    pub rlimits: Option<Rlimits>,
    /// Optional explicit path to the `cups-exec` sandbox launcher binary.
    pub cups_exec_path: Option<PathBuf>,
    /// Additional read-only paths granted in Landlock rulesets.
    pub extra_read_paths: Vec<PathBuf>,
    /// Additional read-write paths granted in Landlock rulesets.
    pub extra_write_paths: Vec<PathBuf>,
    /// Allow narrowed printer device writes/ioctl derived from `device_uri` /
    /// `device_paths` for local device backends (SBX-02; never grants blanket `/dev`).
    pub allow_device_write: bool,
    /// Explicitly allow network sockets for network backends (`ipp`, `socket`,
    /// `lpd`, `snmp`, `dnssd`); ignored for untrusted filters (SBX-01).
    pub allow_network: bool,
    /// Require kernel Landlock enforcement under `Sandboxing::Strict`, failing
    /// closed when the kernel lacks Landlock support (SBX-08).
    /// Root execution (`euid == 0`) always fails closed under `Strict`.
    pub require_landlock: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            mode: Sandboxing::Strict,
            uid: None,
            gid: None,
            username: None,
            nice: 0,
            umask: DEFAULT_FILTER_UMASK,
            rlimits: Some(Rlimits::filter_default()),
            cups_exec_path: None,
            extra_read_paths: Vec::new(),
            extra_write_paths: Vec::new(),
            allow_device_write: false,
            allow_network: false,
            require_landlock: false,
        }
    }
}

impl SandboxConfig {
    /// Construct a [`SandboxConfig`] directly from a loaded [`cups_config::Config`].
    #[must_use]
    pub fn from_cups_config(cfg: &Config) -> Self {
        let server_bin = cfg.files.server_bin.as_deref().unwrap_or("/usr/lib/cups");
        let cups_exec_candidate = PathBuf::from(server_bin).join("daemon").join("cups-exec");
        let cups_exec_path = cups_exec_candidate.is_file().then_some(cups_exec_candidate);
        let uid = (cfg.files.user != 0).then_some(cfg.files.user);
        let username = uid.and_then(sys::name_of_uid);
        // SBX-03: `Group root` (`Group 0`) with a non-root `User` must NOT
        // collapse to `None` (which would inherit cupsd's egid 0). Resolve the
        // target user's primary GID, or preserve `Some(0)` so validation fails closed.
        let gid = if cfg.files.group != 0 {
            Some(cfg.files.group)
        } else if let Some(ref uname) = username {
            Some(sys::user_primary_gid(uname).unwrap_or(0))
        } else if uid.is_some() {
            Some(0)
        } else {
            None
        };

        Self {
            mode: cfg.files.sandboxing,
            uid,
            gid,
            username,
            nice: cfg.cupsd.filter_nice.clamp(0, 19),
            umask: DEFAULT_FILTER_UMASK,
            rlimits: Some(Rlimits::filter_default()),
            cups_exec_path,
            extra_read_paths: Vec::new(),
            extra_write_paths: Vec::new(),
            allow_device_write: false,
            allow_network: false,
            require_landlock: false,
        }
    }
}

/// Path context used to generate a stage's Linux Landlock filesystem ruleset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LandlockContext {
    /// `CUPS_SERVERBIN` directory (filters/backends/daemons).
    pub server_bin: Option<PathBuf>,
    /// `CUPS_DATADIR` directory (MIME, fonts, banners, PPDs).
    pub data_dir: Option<PathBuf>,
    /// `CUPS_SERVERROOT` directory (only safe `ppd/` and `interfaces/` subdirs are exposed).
    pub server_root: Option<PathBuf>,
    /// `CUPS_CACHEDIR` directory.
    pub cache_dir: Option<PathBuf>,
    /// Temporary writable directory (`TMPDIR`).
    pub temp_dir: Option<PathBuf>,
    /// Input spool data file (read-only).
    pub spool_file: Option<PathBuf>,
    /// Queue PPD file (read-only).
    pub ppd_file: Option<PathBuf>,
    /// Extra read-only paths.
    pub extra_read_paths: Vec<PathBuf>,
    /// Extra read-write paths.
    pub extra_write_paths: Vec<PathBuf>,
    /// Allow narrowed printer device access derived from `device_uri` / `device_paths` (SBX-02).
    pub allow_device_write: bool,
    /// Backend `DEVICE_URI` used to derive the narrow target device node under `/dev` (SBX-02).
    pub device_uri: Option<String>,
    /// Explicit pre-validated printer device node path(s) (SBX-02).
    pub device_paths: Vec<PathBuf>,
    /// Explicitly allow network sockets for a network backend stage (SBX-01).
    pub allow_network: bool,
}

/// Build the Linux Landlock ruleset for a filter or backend stage.
///
/// Returns an empty rule list when `mode == Sandboxing::Off`.
/// Any path containing `.` or `..` components is rejected/omitted (SBX-06).
#[must_use]
pub fn build_landlock_rules(
    mode: Sandboxing,
    is_backend: bool,
    ctx: &LandlockContext,
) -> Vec<LandlockRule> {
    if mode == Sandboxing::Off {
        return Vec::new();
    }

    let mut rules = Vec::new();
    push_system_landlock_rules(&mut rules, mode);
    push_cups_landlock_rules(&mut rules, mode, is_backend, ctx);
    rules
}

fn push_clean_rule(rules: &mut Vec<LandlockRule>, path: PathBuf, access: u64) {
    if is_clean_abs_rule_path(&path) {
        rules.push(LandlockRule { path, access });
    }
}

fn push_system_landlock_rules(rules: &mut Vec<LandlockRule>, mode: Sandboxing) {
    // System libraries, runtime binaries, and dynamic loader.
    for path in ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"] {
        rules.push(LandlockRule {
            path: PathBuf::from(path),
            access: landlock_access::READ_EXEC,
        });
    }

    // Minimal system read-only metadata needed by libc, TLS, DNS, fonts, and locales.
    for path in [
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/alternatives",
        "/etc/fonts",
        "/etc/ssl",
        "/etc/pki",
        "/etc/ca-certificates",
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
            path: PathBuf::from(path),
            access: landlock_access::READ_ONLY,
        });
    }

    // `/dev/null` must be readable and writable.
    rules.push(LandlockRule {
        path: PathBuf::from("/dev/null"),
        access: landlock_access::READ_FILE | landlock_access::WRITE_FILE,
    });

    // SBX-05: Narrow `Relaxed` to driver/font/color/Ghostscript data paths —
    // never blanket `/etc` (which contains `cups/printers.conf` and system secrets)
    // and never blanket `/var/lib`.
    if mode == Sandboxing::Relaxed {
        for path in [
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
                path: PathBuf::from(path),
                access: landlock_access::READ_ONLY,
            });
        }
    }
}

fn push_cups_landlock_rules(
    rules: &mut Vec<LandlockRule>,
    mode: Sandboxing,
    is_backend: bool,
    ctx: &LandlockContext,
) {
    if let Some(ref server_bin) = ctx.server_bin {
        push_clean_rule(rules, server_bin.clone(), landlock_access::READ_EXEC);
    }
    if let Some(ref data_dir) = ctx.data_dir {
        push_clean_rule(rules, data_dir.clone(), landlock_access::READ_ONLY);
    }
    // SBX-05: Do NOT grant read access to all of `CUPS_SERVERROOT` (which holds
    // `printers.conf`, `ssl/`, `cupsd.conf`); expose only `ppd/` and `interfaces/`.
    if let Some(ref server_root) = ctx.server_root {
        if is_clean_abs_rule_path(server_root) {
            push_clean_rule(rules, server_root.join("ppd"), landlock_access::READ_ONLY);
            push_clean_rule(
                rules,
                server_root.join("interfaces"),
                landlock_access::READ_ONLY,
            );
        }
    }
    for p in [&ctx.spool_file, &ctx.ppd_file].into_iter().flatten() {
        push_clean_rule(rules, p.clone(), landlock_access::READ_FILE);
    }
    for p in &ctx.extra_read_paths {
        push_clean_rule(rules, p.clone(), landlock_access::READ_ONLY);
    }

    // Writable scratch / temp / cache directories.
    // BUG-118: Fail closed when an explicit `temp_dir` is unclean (do NOT fall
    // back to granting READ_WRITE on `/tmp`). Only default to `/tmp` when `None`.
    match ctx.temp_dir {
        Some(ref p) => {
            if is_clean_abs_rule_path(p) {
                push_clean_rule(rules, p.clone(), landlock_access::READ_WRITE);
            }
        }
        None => {
            push_clean_rule(rules, PathBuf::from("/tmp"), landlock_access::READ_WRITE);
        }
    }
    if let Some(ref cache_dir) = ctx.cache_dir {
        push_clean_rule(
            rules,
            cache_dir.clone(),
            if is_backend || mode == Sandboxing::Relaxed {
                landlock_access::READ_WRITE
            } else {
                landlock_access::READ_ONLY
            },
        );
    }
    for p in &ctx.extra_write_paths {
        push_clean_rule(rules, p.clone(), landlock_access::READ_WRITE);
    }

    // SBX-02 / BUG-118: Narrow backend `/dev` write/ioctl access strictly to
    // resolved, allowlisted target printer device node(s) ONLY when
    // `ctx.allow_device_write` is explicitly enabled — NEVER blanket `/dev`.
    if is_backend && ctx.allow_device_write {
        let mut dev_targets: Vec<PathBuf> = Vec::new();
        if let Some(ref uri) = ctx.device_uri {
            dev_targets.extend(resolve_backend_device_paths(uri));
        }
        for p in &ctx.device_paths {
            if is_allowed_backend_device_path(p) && !dev_targets.contains(p) {
                dev_targets.push(p.clone());
            }
        }
        for dev in dev_targets {
            let is_usb_dir = dev == Path::new("/dev/usb") || dev == Path::new("/dev/bus/usb");
            let mut access = landlock_access::READ_FILE
                | landlock_access::WRITE_FILE
                | landlock_access::IOCTL_DEV;
            if is_usb_dir {
                access |= landlock_access::READ_DIR;
            }
            push_clean_rule(rules, dev, access);
        }
    }
}

/// Map `(Sandboxing, is_backend)` to the profile argument passed to `cups-exec`.
///
/// Denies network access by default; use [`sandbox_profile_name_for_stage`] to
/// opt recognized network backends into `strict-net-backend` / `relaxed-net-backend`.
#[must_use]
pub const fn sandbox_profile_name(mode: Sandboxing, is_backend: bool) -> &'static str {
    sandbox_profile_name_for_stage(mode, is_backend, false)
}

/// Map `(Sandboxing, is_backend, allow_network)` to the `cups-exec` profile name
/// (SBX-01). Filters (`is_backend == false`) are NEVER granted network access.
#[must_use]
pub const fn sandbox_profile_name_for_stage(
    mode: Sandboxing,
    is_backend: bool,
    allow_network: bool,
) -> &'static str {
    match (mode, is_backend, allow_network) {
        (Sandboxing::Off, false, _) => "none",
        (Sandboxing::Off, true, _) => "off-backend",
        (Sandboxing::Relaxed, false, _) => "relaxed",
        (Sandboxing::Relaxed, true, false) => "relaxed-backend",
        (Sandboxing::Relaxed, true, true) => "relaxed-net-backend",
        (Sandboxing::Strict, false, _) => "strict",
        (Sandboxing::Strict, true, false) => "strict-backend",
        (Sandboxing::Strict, true, true) => "strict-net-backend",
    }
}

/// Return `true` if `cfg` specifies custom `cups-exec` profile overrides beyond
/// built-in named profile defaults (`umask`, `rlimits`, `extra_read_paths`, or
/// `extra_write_paths`).
#[must_use]
pub fn has_custom_cups_exec_profile_overrides(cfg: &SandboxConfig) -> bool {
    cfg.umask != DEFAULT_FILTER_UMASK
        || cfg.rlimits != Some(Rlimits::filter_default())
        || !cfg.extra_read_paths.is_empty()
        || !cfg.extra_write_paths.is_empty()
}

/// Render a `cups-exec` key=value profile file carrying all [`SandboxConfig`]
/// overrides (`mode`, `require-landlock`, `umask`, `rlimit-*`, `allow-read`,
/// `allow-write`) for `CRYPTO-13`.
pub fn render_cups_exec_profile(
    mode: Sandboxing,
    is_backend: bool,
    allow_network: bool,
    cfg: &SandboxConfig,
) -> io::Result<String> {
    use std::fmt::Write as _;

    let profile_name = sandbox_profile_name_for_stage(mode, is_backend, allow_network);
    let mut out = String::new();
    let _ = writeln!(out, "mode={profile_name}");
    if cfg.require_landlock {
        let _ = writeln!(out, "require-landlock=true");
    }
    let _ = writeln!(out, "umask=0o{:03o}", cfg.umask & 0o777);
    if let Some(ref rl) = cfg.rlimits {
        if let Some(v) = rl.cpu_secs {
            let _ = writeln!(out, "rlimit-cpu={v}");
        }
        if let Some(v) = rl.address_space_bytes {
            let _ = writeln!(out, "rlimit-as={v}");
        }
        if let Some(v) = rl.file_size_bytes {
            let _ = writeln!(out, "rlimit-fsize={v}");
        }
        if let Some(v) = rl.nofile {
            let _ = writeln!(out, "rlimit-nofile={v}");
        }
        if let Some(v) = rl.nproc {
            let _ = writeln!(out, "rlimit-nproc={v}");
        }
        if let Some(v) = rl.core_bytes {
            let _ = writeln!(out, "rlimit-core={v}");
        }
    }
    for p in &cfg.extra_read_paths {
        if !is_clean_abs_rule_path(p) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unclean extra_read_paths entry: {}", p.display()),
            ));
        }
        let s = p.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "non-UTF8 extra_read_paths entry",
            )
        })?;
        let _ = writeln!(out, "allow-read={s}");
    }
    for p in &cfg.extra_write_paths {
        if !is_clean_abs_rule_path(p) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unclean extra_write_paths entry: {}", p.display()),
            ));
        }
        let s = p.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "non-UTF8 extra_write_paths entry",
            )
        })?;
        let _ = writeln!(out, "allow-write={s}");
    }
    Ok(out)
}

/// Build the `cups-exec` command-line argument vector:
/// `<profile> <uid> <gid> <nice> <path> <argv0> [args...]`.
#[must_use]
pub fn build_cups_exec_args(
    profile: &str,
    uid: u32,
    gid: u32,
    nice: i32,
    program: &Path,
    argv0: &str,
    stage_args: &[String],
) -> Vec<String> {
    let mut out = Vec::with_capacity(6 + stage_args.len());
    out.push(profile.to_string());
    out.push(uid.to_string());
    out.push(gid.to_string());
    out.push(nice.clamp(0, 19).to_string());
    out.push(program.to_string_lossy().into_owned());
    out.push(argv0.to_string());
    out.extend(stage_args.iter().cloned());
    out
}

/// Outcome report returned by [`apply_current_process_sandbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct SandboxReport {
    /// Previous process umask before applying `cfg.umask`.
    pub umask_prev: u32,
    /// Whether `set_nice` succeeded.
    pub nice_applied: bool,
    /// Whether `set_rlimits` was applied.
    pub rlimits_applied: bool,
    /// Whether `drop_privileges` executed.
    pub privdrop_applied: bool,
    /// Whether privilege drop was skipped because the caller is already unprivileged.
    pub privdrop_skipped_unprivileged: bool,
    /// Whether `PR_SET_NO_NEW_PRIVS` was enabled.
    pub no_new_privs_applied: bool,
    /// Landlock enforcement outcome (`None` when `Sandboxing::Off`).
    pub landlock_status: Option<LandlockStatus>,
    /// True if Landlock was requested (`mode != Off`) but unavailable on the
    /// host kernel and degraded to `NO_NEW_PRIVS` + rlimits (SBX-08).
    pub landlock_degraded: bool,
    /// Seccomp-BPF network socket filter status (`None` when `Off` or network
    /// was explicitly opted in for a network backend) (SBX-01).
    pub seccomp_net_status: Option<SeccompStatus>,
}

/// Abstraction over `yindle-sys::sandbox` syscalls for deterministic testing.
pub trait SandboxOps {
    /// Return current effective `(uid, gid)`.
    fn current_euid_egid(&self) -> (u32, u32);
    /// Apply `umask(2)`.
    fn set_umask(&mut self, mask: u32) -> u32;
    /// Apply `setpriority`.
    fn set_nice(&mut self, nice: i32) -> io::Result<()>;
    /// Apply `setrlimit`.
    fn set_rlimits(&mut self, limits: &Rlimits) -> io::Result<()>;
    /// Permanently drop privileges to `(uid, gid)`.
    fn drop_privileges(&mut self, uid: u32, gid: u32, username: Option<&str>) -> io::Result<()>;
    /// Enable `PR_SET_NO_NEW_PRIVS`.
    fn set_no_new_privs(&mut self) -> io::Result<()>;
    /// Apply Linux Landlock ruleset with explicit network confinement policy (SBX-01).
    fn apply_landlock_with_net(
        &mut self,
        rules: &[LandlockRule],
        net: NetworkPolicy,
    ) -> io::Result<LandlockStatus>;
    /// Apply seccomp-BPF network socket confinement for non-network stages (SBX-01).
    fn apply_network_seccomp(&mut self) -> io::Result<SeccompStatus>;
}

/// Live OS implementation backed by `yindle-sys::sandbox`.
pub struct OsSandboxOps;

impl SandboxOps for OsSandboxOps {
    fn current_euid_egid(&self) -> (u32, u32) {
        current_euid_egid()
    }

    fn set_umask(&mut self, mask: u32) -> u32 {
        sys::set_umask(mask)
    }

    fn set_nice(&mut self, nice: i32) -> io::Result<()> {
        sys::set_nice(nice)
    }

    fn set_rlimits(&mut self, limits: &Rlimits) -> io::Result<()> {
        sys::set_rlimits(limits)
    }

    fn drop_privileges(&mut self, uid: u32, gid: u32, username: Option<&str>) -> io::Result<()> {
        sys::drop_privileges(uid, gid, username)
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
}

/// Apply the full [`SandboxConfig`] to the current process using `ops`.
///
/// Order of operations:
/// 1. `umask` (`0o077` default).
/// 2. `set_nice` (clamped `0..=19`; EACCES/EPERM degrades gracefully when unprivileged).
/// 3. `set_rlimits` (if configured; default includes `RLIMIT_NPROC = Some(64)`).
/// 4. `drop_privileges` (strictly enforced when running as root; refuses `gid == 0`
///    for non-root `uid` per SBX-03; gracefully skipped when already running
///    unprivileged in dev/tests).
/// 5. `set_no_new_privs` (always enabled unless `Sandboxing::Off` and privdrop skipped).
/// 6. `apply_landlock_with_net` (when `mode != Sandboxing::Off`, failing closed on
///    `LandlockStatus::Unsupported` when `Strict` requires enforcement per SBX-08).
/// 7. `apply_network_seccomp` (when `mode != Sandboxing::Off` and network access is
///    not explicitly opted in for a network backend per SBX-01).
pub fn apply_sandbox_with_ops<O: SandboxOps>(
    cfg: &SandboxConfig,
    is_backend: bool,
    ctx: &LandlockContext,
    ops: &mut O,
) -> io::Result<SandboxReport> {
    let umask_prev = ops.set_umask(cfg.umask);

    let nice_applied = match ops.set_nice(cfg.nice.clamp(0, 19)) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => false,
        Err(e) => return Err(e),
    };

    let rlimits_applied = if let Some(ref rl) = cfg.rlimits {
        ops.set_rlimits(rl)?;
        true
    } else {
        false
    };

    let (eff_user, eff_group) = ops.current_euid_egid();
    let mut privdrop_applied = false;
    let mut privdrop_skipped_unprivileged = false;
    let mut no_new_privs_applied = false;

    if let Some(target_uid) = cfg.uid {
        if eff_user == 0 {
            // SBX-03: Never allow non-root uid to run with gid 0 or silently skip drop.
            let target_gid = cfg.gid.unwrap_or(0);
            if target_uid == 0 || target_gid == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to drop privileges with uid 0 or gid 0 (root)",
                ));
            }
            ops.drop_privileges(target_uid, target_gid, cfg.username.as_deref())?;
            privdrop_applied = true;
            no_new_privs_applied = true;
        } else if target_uid != eff_user || cfg.gid.is_some_and(|g| g != eff_group) {
            // Running unprivileged in dev/tests: cannot switch to another UID,
            // degrade gracefully and still lock down NO_NEW_PRIVS + Landlock.
            privdrop_skipped_unprivileged = true;
        }
    } else if eff_user == 0 && !is_backend && cfg.mode != Sandboxing::Off {
        // CRYPTO-13: Never allow a sandboxed filter to remain uid 0 when `uid` is None.
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to execute sandboxed filter as uid 0 (root) without target uid",
        ));
    }

    if !no_new_privs_applied && cfg.mode != Sandboxing::Off {
        ops.set_no_new_privs()?;
        no_new_privs_applied = true;
    }

    let allow_net = is_backend && (cfg.allow_network || ctx.allow_network);
    let net_policy = if allow_net {
        NetworkPolicy::AllowAll
    } else {
        NetworkPolicy::DenyAll
    };

    let mut landlock_degraded = false;
    let landlock_status = if cfg.mode == Sandboxing::Off {
        None
    } else {
        // BUG-118: Fail closed if an explicit `temp_dir` is unclean rather than
        // falling back to `/tmp`.
        if let Some(ref td) = ctx.temp_dir {
            if !is_clean_abs_rule_path(td) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unclean temp_dir path: {}", td.display()),
                ));
            }
        }
        let rules = build_landlock_rules(cfg.mode, is_backend, ctx);
        let status = ops.apply_landlock_with_net(&rules, net_policy)?;
        if status == LandlockStatus::Unsupported {
            if cfg.mode == Sandboxing::Strict && (cfg.require_landlock || eff_user == 0) {
                require_landlock_enforced(status)?;
            }
            landlock_degraded = true;
            eprintln!(
                "WARNING: pipeline sandbox: {:?} mode requested, but kernel Landlock LSM is unavailable; degraded to NO_NEW_PRIVS",
                cfg.mode
            );
        }
        Some(status)
    };

    let seccomp_net_status = if cfg.mode != Sandboxing::Off && !allow_net {
        Some(ops.apply_network_seccomp()?)
    } else {
        None
    };

    Ok(SandboxReport {
        umask_prev,
        nice_applied,
        rlimits_applied,
        privdrop_applied,
        privdrop_skipped_unprivileged,
        no_new_privs_applied,
        landlock_status,
        landlock_degraded,
        seccomp_net_status,
    })
}

/// Apply [`SandboxConfig`] to the live calling process via `yindle-sys::sandbox`.
pub fn apply_current_process_sandbox(
    cfg: &SandboxConfig,
    is_backend: bool,
    ctx: &LandlockContext,
) -> io::Result<SandboxReport> {
    apply_sandbox_with_ops(cfg, is_backend, ctx, &mut OsSandboxOps)
}
