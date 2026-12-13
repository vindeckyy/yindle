//! cups-config — parsers for the CUPS configuration files
//! (`cupsd.conf`, `cups-files.conf`) with semantics ported from
//! `scheduler/conf.c` upstream.
//!
//! ```
//! let text = b"LogLevel warn\nPort 631\n";
//! let (cfg, diags) = cups_config::parse_cupsd_conf(&text[..], "cupsd.conf");
//! assert_eq!(cfg.max_clients, 100);
//! assert!(!diags.has_errors());
//! ```

mod acl;
mod audit;
mod config;
mod lexer;
mod types;
mod vars;

pub use acl::{parse_aaa, parse_aaa_with_resolver, Diag, Location, Severity};
pub use audit::{
    audit_config, audit_paths, audit_readers, audit_readers_no_dns, audit_readers_with_resolvers,
    uncovered_mutating_ops, AuditSeverity, AuditedDirective, ConfigAuditReport, DirectiveStatus,
    SecurityFinding, MUTATING_IPP_OPS,
};
pub use config::{
    default_listeners, default_policy, is_prohibited_env, is_valid_env_name, no_dns_resolver,
    read_cups_files_conf, read_cupsd_conf, read_cupsd_conf_no_dns, read_cupsd_conf_with_resolver,
    CupsFilesConfig, CupsdConfig, DiagSink, Diagnostic, Diagnostics, Policy, PolicyOp,
    PROHIBITED_ENV,
};
pub use lexer::{conf_lines, ConfLine, ConfLines};
pub use types::{
    limit, AccessLogLevel, AuthLevel, AuthType, BrowseProtocols, Encryption, ErrorPolicy,
    FatalErrors, HostMask, IpNet, ListenAddr, Listener, LogLevel, LogTimeFormat, OrderType,
    PeerCred, PrintcapFormat, Sandboxing, Satisfy, TlsOptions, TlsVersion,
};

use std::path::{Path, PathBuf};

/// Combined runtime configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// `cupsd.conf` contents.
    pub cupsd: CupsdConfig,
    /// `cups-files.conf` contents.
    pub files: CupsFilesConfig,
}

/// Path set resolved from env + cups-files.conf.
#[derive(Debug, Clone)]
pub struct Paths {
    /// `CUPS_SERVERROOT` or default `/etc/cups`.
    pub server_root: PathBuf,
    /// `cupsd.conf` location.
    pub cupsd_conf: PathBuf,
    /// `cups-files.conf` location.
    pub cups_files_conf: PathBuf,
}

impl Paths {
    /// Resolve like cupsd: `CUPS_SERVERROOT` env, `-c` override handled
    /// by the caller (pass `Some` for it).
    pub fn resolve(server_root_arg: Option<&Path>) -> Self {
        let root = server_root_arg
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("CUPS_SERVERROOT").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/etc/cups"));
        Self {
            cupsd_conf: root.join("cupsd.conf"),
            cups_files_conf: root.join("cups-files.conf"),
            server_root: root,
        }
    }
}

/// Parse `cupsd.conf` from a reader (convenience wrapper).
pub fn parse_cupsd_conf<R: std::io::BufRead>(r: R, filename: &str) -> (CupsdConfig, Diagnostics) {
    let mut cfg = CupsdConfig::defaults();
    let mut diags = Diagnostics {
        fatal: cfg.fatal_errors,
        ..Diagnostics::default()
    };
    read_cupsd_conf(r, filename, &mut cfg, &mut diags);
    (cfg, diags)
}

/// Parse `cupsd.conf` from a reader without performing live DNS queries (`BUG-62`).
pub fn parse_cupsd_conf_no_dns<R: std::io::BufRead>(
    r: R,
    filename: &str,
) -> (CupsdConfig, Diagnostics) {
    let mut cfg = CupsdConfig::defaults();
    let mut diags = Diagnostics {
        fatal: cfg.fatal_errors,
        ..Diagnostics::default()
    };
    read_cupsd_conf_no_dns(r, filename, &mut cfg, &mut diags);
    (cfg, diags)
}

/// Parse `cupsd.conf` from a reader using a caller-supplied hostname resolver (`BUG-62`).
pub fn parse_cupsd_conf_with_resolver<R: std::io::BufRead>(
    r: R,
    filename: &str,
    fatal: FatalErrors,
    resolve_host: &dyn Fn(&str) -> Result<Vec<std::net::IpAddr>, String>,
) -> (CupsdConfig, Diagnostics) {
    let mut cfg = CupsdConfig::defaults();
    cfg.fatal_errors = fatal;
    let mut diags = Diagnostics {
        fatal,
        ..Diagnostics::default()
    };
    read_cupsd_conf_with_resolver(r, filename, &mut cfg, &mut diags, resolve_host);
    (cfg, diags)
}

/// Parse `cups-files.conf` from a reader (convenience wrapper).
pub fn parse_cups_files_conf<R: std::io::BufRead>(
    r: R,
    filename: &str,
    server_root: &str,
) -> (CupsFilesConfig, FatalErrors, Diagnostics) {
    let mut cfg = CupsFilesConfig::defaults();
    let mut fatal = FatalErrors::default();
    let mut diags = Diagnostics {
        fatal,
        ..Diagnostics::default()
    };
    read_cups_files_conf(
        r,
        filename,
        &mut cfg,
        server_root,
        &mut fatal,
        &mut diags,
        &|_| None,
        &|_| None,
    );
    (cfg, fatal, diags)
}

/// Result of a full `cupsd -t`-style validation pass.
pub struct LoadOutcome {
    /// The merged config (valid even when `ok == false` if non-fatal).
    pub config: Config,
    /// All diagnostics from both files.
    pub diagnostics: Vec<Diagnostic>,
    /// Whether the parse succeeded (mirrors `cupsdReadConfiguration`).
    pub ok: bool,
}

/// Opened configuration file paired with its Unix `(uid, mode)` metadata.
pub(crate) type OpenedConfigFile = (std::fs::File, Option<(u32, u32)>);

/// Open a configuration file safely (rejecting symlinks and non-regular files)
/// and validate its ownership/permission bits.
///
/// Returns:
/// - `Ok(None)` when `optional == true` and the file does not exist (`NotFound`).
/// - `Ok(Some((file, unix_uid_mode)))` when safe to read.
/// - `Err(())` when missing (if required), a symlink/non-regular file, unreadable,
///   or rejected by `FatalErrors::PERMISSIONS`.
#[cfg_attr(not(unix), allow(unused_variables))]
pub(crate) fn open_config_file(
    path: &Path,
    optional: bool,
    fatal: FatalErrors,
    diags: &mut Diagnostics,
) -> Result<Option<OpenedConfigFile>, ()> {
    let path_str = path.to_string_lossy().to_string();
    let push_err = |diags: &mut Diagnostics, message: String| {
        diags.entries.push(Diagnostic {
            severity: Severity::Error,
            file: path_str.clone(),
            line: 0,
            message,
        });
    };

    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => {
            diags.entries.push(Diagnostic {
                severity: Severity::Info,
                file: path_str,
                line: 0,
                message: format!("No {}, using defaults.", path.display()),
            });
            return Ok(None);
        }
        Err(e) => {
            push_err(diags, format!("Unable to open \"{path_str}\" - {e}"));
            return Err(());
        }
    };

    if meta.file_type().is_symlink() {
        push_err(
            diags,
            format!("Configuration file \"{path_str}\" must not be a symbolic link."),
        );
        return Err(());
    }
    if !meta.file_type().is_file() {
        push_err(
            diags,
            format!("Configuration file \"{path_str}\" is not a regular file."),
        );
        return Err(());
    }

    #[cfg(unix)]
    let open_res = sys::open_readonly_nofollow(path);
    #[cfg(not(unix))]
    let open_res = std::fs::File::open(path);

    let file = match open_res {
        Ok(f) => f,
        Err(e) => {
            push_err(diags, format!("Unable to read \"{path_str}\" - {e}"));
            return Err(());
        }
    };

    #[cfg(unix)]
    let unix_meta = {
        use std::os::unix::fs::MetadataExt;
        match file.metadata() {
            Ok(fd_meta) => {
                if !fd_meta.file_type().is_file() {
                    push_err(
                        diags,
                        format!("Configuration file \"{path_str}\" is not a regular file."),
                    );
                    return Err(());
                }
                let uid = fd_meta.uid();
                let mode = fd_meta.mode() & 0o7777;
                if !check_config_file_permissions(
                    &path_str,
                    uid,
                    mode,
                    current_effective_uid(),
                    fatal,
                    diags,
                ) {
                    return Err(());
                }
                Some((uid, mode))
            }
            Err(e) => {
                push_err(
                    diags,
                    format!("Unable to stat \"{}\" - {e}", path.display()),
                );
                return Err(());
            }
        }
    };
    #[cfg(not(unix))]
    let unix_meta: Option<(u32, u32)> = None;

    Ok(Some((file, unix_meta)))
}

/// Validate config file ownership and permission bits against the process
/// effective UID and `FatalErrors::PERMISSIONS`.
///
/// Returns `false` when `FatalErrors::PERMISSIONS` requires aborting before
/// reading the file. Any `Severity::Error` recorded in `diags` also causes
/// [`load`] and [`audit_paths`] to report failure (`ok == false`).
pub(crate) fn check_config_file_permissions(
    path_str: &str,
    file_uid: u32,
    mode: u32,
    effective_uid: u32,
    fatal: FatalErrors,
    diags: &mut Diagnostics,
) -> bool {
    let perms = mode & 0o7777;
    let fatal_perm = fatal.has(FatalErrors::PERMISSIONS);
    let mut allow_continue = true;

    // World-writable config files are always an error regardless of effective UID.
    if (perms & 0o002) != 0 {
        diags.entries.push(Diagnostic {
            severity: Severity::Error,
            file: path_str.to_string(),
            line: 0,
            message: format!(
                "Configuration file \"{path_str}\" has insecure world-writable permissions (0{perms:03o})."
            ),
        });
        if fatal_perm {
            allow_continue = false;
        }
    }

    if effective_uid == 0 {
        // Root-started cupsd strictly requires root ownership and no group/world write bits.
        if file_uid != 0 {
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: path_str.to_string(),
                line: 0,
                message: format!(
                    "Configuration file \"{path_str}\" is owned by UID {file_uid}, expected root (UID 0)."
                ),
            });
            if fatal_perm {
                allow_continue = false;
            }
        }
        if (perms & 0o020) != 0 {
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: path_str.to_string(),
                line: 0,
                message: format!(
                    "Configuration file \"{path_str}\" has insecure group-writable permissions (0{perms:03o})."
                ),
            });
            if fatal_perm {
                allow_continue = false;
            }
        }
    } else {
        // Non-root validation (e.g. `cupsd -t` on repo checkouts / unit test tempfiles):
        // reject foreign owners and group-writable files when `FatalErrors permissions`
        // is enabled, otherwise warn without breaking umask 0002 (0664) checkouts.
        if file_uid != 0 && file_uid != effective_uid {
            let sev = if fatal_perm {
                allow_continue = false;
                Severity::Error
            } else {
                Severity::Warn
            };
            diags.entries.push(Diagnostic {
                severity: sev,
                file: path_str.to_string(),
                line: 0,
                message: format!(
                    "Configuration file \"{path_str}\" is owned by UID {file_uid}, expected UID 0 or {effective_uid}."
                ),
            });
        }
        if (perms & 0o020) != 0 {
            if fatal_perm {
                allow_continue = false;
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: path_str.to_string(),
                    line: 0,
                    message: format!(
                        "Configuration file \"{path_str}\" has insecure group-writable permissions (0{perms:03o})."
                    ),
                });
            } else {
                diags.entries.push(Diagnostic {
                    severity: Severity::Warn,
                    file: path_str.to_string(),
                    line: 0,
                    message: format!(
                        "Configuration file \"{path_str}\" is group-writable (0{perms:03o}); consider chmod 0640 or 0600."
                    ),
                });
            }
        }
    }

    allow_continue
}

#[cfg(unix)]
pub(crate) fn current_effective_uid() -> u32 {
    sys::euid()
}

/// Load + validate `cups-files.conf` then `cupsd.conf` from `paths`,
/// with system user/group resolution.
///
/// Mirrors `cupsdReadConfiguration`'s order and failure behavior:
/// missing cups-files.conf → INFO + defaults; missing cupsd.conf →
/// fatal. Applies the default-policy synthesis and listener defaults.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn load(paths: &Paths) -> LoadOutcome {
    let mut files = CupsFilesConfig::defaults();
    let mut cupsd = CupsdConfig::defaults();
    let mut diags = Diagnostics::default();
    let mut ok = true;

    let server_root = paths.server_root.to_string_lossy().to_string();

    // cups-files.conf — optional; absent means defaults.
    match open_config_file(&paths.cups_files_conf, true, cupsd.fatal_errors, &mut diags) {
        Ok(Some((f, files_meta))) => {
            let prev_fatal = cupsd.fatal_errors;
            let mut fatal = cupsd.fatal_errors;
            let r = std::io::BufReader::new(f);
            if !read_cups_files_conf(
                r,
                &paths.cups_files_conf.to_string_lossy(),
                &mut files,
                &server_root,
                &mut fatal,
                &mut diags,
                &resolve_group,
                &resolve_user,
            ) {
                ok = false;
            }
            cupsd.fatal_errors = fatal;
            diags.fatal = fatal;
            // Re-validate cups-files.conf permissions if it newly enabled `FatalErrors permissions`.
            #[cfg(unix)]
            if !prev_fatal.has(FatalErrors::PERMISSIONS) && fatal.has(FatalErrors::PERMISSIONS) {
                if let Some((uid, mode)) = files_meta {
                    let path_str = paths.cups_files_conf.to_string_lossy().to_string();
                    if !check_config_file_permissions(
                        &path_str,
                        uid,
                        mode,
                        current_effective_uid(),
                        fatal,
                        &mut diags,
                    ) {
                        ok = false;
                    }
                }
            }
            #[cfg(not(unix))]
            let _ = (prev_fatal, files_meta);
        }
        Ok(None) => {}
        Err(()) => {
            return LoadOutcome {
                config: Config { cupsd, files },
                diagnostics: diags.entries,
                ok: false,
            };
        }
    }

    // Resolve default SystemGroup names to GIDs when not overridden in cups-files.conf.
    if files.system_groups.is_empty() && !files.system_group_names.is_empty() {
        for gname in &files.system_group_names {
            if let Some(gid) = resolve_group(gname) {
                files.system_groups.push(gid);
            }
        }
    }

    // cupsd.conf — required.
    match open_config_file(&paths.cupsd_conf, false, cupsd.fatal_errors, &mut diags) {
        Ok(Some((f, _))) => {
            let r = std::io::BufReader::new(f);
            if !read_cupsd_conf(
                r,
                &paths.cupsd_conf.to_string_lossy(),
                &mut cupsd,
                &mut diags,
            ) {
                ok = false;
            }
        }
        Ok(None) | Err(()) => {
            return LoadOutcome {
                config: Config { cupsd, files },
                diagnostics: diags.entries,
                ok: false,
            };
        }
    }

    // Default policy synthesis and explicit DefaultPolicy validation (conf.c ~1441).
    config::finalize_default_policy(&mut cupsd, &paths.cupsd_conf.to_string_lossy(), &mut diags);

    default_listeners(&mut cupsd);

    // CFG-01: any Error-severity diagnostic makes configuration load fail closed.
    if diags.has_errors() {
        ok = false;
    }

    LoadOutcome {
        config: Config { cupsd, files },
        diagnostics: diags.entries,
        ok,
    }
}

#[cfg(unix)]
fn resolve_group(name: &str) -> Option<u32> {
    sys::gid_of(name)
}

#[cfg(not(unix))]
fn resolve_group(_name: &str) -> Option<u32> {
    None
}

#[cfg(unix)]
fn resolve_user(name: &str) -> Option<u32> {
    sys::uid_of(name)
}

#[cfg(not(unix))]
fn resolve_user(_name: &str) -> Option<u32> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn current_effective_uid_matches_sys_euid() {
        assert_eq!(current_effective_uid(), sys::euid());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn check_config_file_permissions_root_and_nonroot_matrix() {
        // Root process (euid == 0): strict root ownership and no group/world write bits.
        let mut d = Diagnostics::default();
        assert!(check_config_file_permissions(
            "cupsd.conf",
            0,
            0o640,
            0,
            FatalErrors::CONFIG,
            &mut d
        ));
        assert!(d.entries.is_empty());

        // Root + non-root owner -> Error (and abort under PERMISSIONS).
        let mut d = Diagnostics::default();
        assert!(check_config_file_permissions(
            "cupsd.conf",
            1000,
            0o640,
            0,
            FatalErrors::CONFIG,
            &mut d
        ));
        assert!(d.has_errors());

        let mut d = Diagnostics::default();
        assert!(!check_config_file_permissions(
            "cupsd.conf",
            1000,
            0o640,
            0,
            FatalErrors::PERMISSIONS,
            &mut d
        ));
        assert!(d.has_errors());

        // Root + group-writable (0660) -> Error (and abort under PERMISSIONS).
        let mut d = Diagnostics::default();
        assert!(check_config_file_permissions(
            "cupsd.conf",
            0,
            0o660,
            0,
            FatalErrors::CONFIG,
            &mut d
        ));
        assert!(d.has_errors());

        let mut d = Diagnostics::default();
        assert!(!check_config_file_permissions(
            "cupsd.conf",
            0,
            0o660,
            0,
            FatalErrors::PERMISSIONS,
            &mut d
        ));
        assert!(d.has_errors());

        // Root + world-writable (0646) -> Error (and abort under PERMISSIONS).
        let mut d = Diagnostics::default();
        assert!(!check_config_file_permissions(
            "cupsd.conf",
            0,
            0o646,
            0,
            FatalErrors::PERMISSIONS,
            &mut d
        ));
        assert!(d.has_errors());

        // Non-root (euid == 1000): own 0640 or root 0640 -> clean.
        let mut d = Diagnostics::default();
        assert!(check_config_file_permissions(
            "cupsd.conf",
            1000,
            0o640,
            1000,
            FatalErrors::CONFIG,
            &mut d
        ));
        assert!(check_config_file_permissions(
            "cupsd.conf",
            0,
            0o640,
            1000,
            FatalErrors::CONFIG,
            &mut d
        ));
        assert!(d.entries.is_empty());

        // Non-root + group-writable (0664): Warn under CONFIG, Error+abort under PERMISSIONS.
        let mut d = Diagnostics::default();
        assert!(check_config_file_permissions(
            "cupsd.conf",
            1000,
            0o664,
            1000,
            FatalErrors::CONFIG,
            &mut d
        ));
        assert!(!d.has_errors());
        assert!(d.entries.iter().any(|e| e.severity == Severity::Warn));

        let mut d = Diagnostics::default();
        assert!(!check_config_file_permissions(
            "cupsd.conf",
            1000,
            0o664,
            1000,
            FatalErrors::PERMISSIONS,
            &mut d
        ));
        assert!(d.has_errors());

        // Non-root + foreign owner: Warn under CONFIG, Error+abort under PERMISSIONS.
        let mut d = Diagnostics::default();
        assert!(check_config_file_permissions(
            "cupsd.conf",
            2000,
            0o640,
            1000,
            FatalErrors::CONFIG,
            &mut d
        ));
        assert!(!d.has_errors());
        assert!(d.entries.iter().any(|e| e.severity == Severity::Warn));

        let mut d = Diagnostics::default();
        assert!(!check_config_file_permissions(
            "cupsd.conf",
            2000,
            0o640,
            1000,
            FatalErrors::PERMISSIONS,
            &mut d
        ));
        assert!(d.has_errors());

        // Non-root + world-writable (0666): always Error!
        let mut d = Diagnostics::default();
        assert!(check_config_file_permissions(
            "cupsd.conf",
            1000,
            0o666,
            1000,
            FatalErrors::CONFIG,
            &mut d
        ));
        assert!(d.has_errors());
    }

    #[test]
    fn unit_wrappers_keychain_and_no_dns_coverage() {
        let def = CupsFilesConfig::defaults();
        assert_eq!(
            def.effective_server_keychain(Path::new("/etc/cups")),
            Path::new("/etc/cups/ssl")
        );
        assert!(no_dns_resolver("localhost").is_ok());
        assert!(no_dns_resolver("remote.invalid").is_err());

        let (cfg, diags) = parse_cupsd_conf_no_dns(b"Listen localhost:631\n".as_slice(), "f");
        assert!(!diags.has_errors());
        assert_ne!(cfg.listeners, Vec::<Listener>::new());

        let (cfg2, diags2) = parse_cupsd_conf(b"LogLevel warn\n".as_slice(), "f");
        assert!(!diags2.has_errors());
        assert_eq!(cfg2.log_level, LogLevel::Warn);

        let (_acfg, arep) = audit_readers_no_dns(
            b"LogLevel warn\n".as_slice(),
            "cupsd.conf",
            None::<(&[u8], &str)>,
            "/etc/cups",
        );
        assert!(arep.ok);
        let _ = HostMask::parse_list("from 127.0.0.1 all").collect::<Vec<_>>();
    }
}
