//! Enterprise `cupsd doctor` diagnostics subcommand.
//!
//! Validates configuration syntax & security posture, runtime directories and
//! permissions, MIME database loading, helper/backend/filter/`cups-exec` binary
//! presence & permissions, TLS certificate/key health, PAM/NSS availability,
//! and host conflicts (such as stock CUPS `AppArmor` profiles).

use std::fmt::Write as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use cups_config::{Config, Encryption, ListenAddr, Paths};

use crate::cli::{effective_server_root, push_json_str, resolve_paths, CliArgs};

/// Diagnostic status for a single doctor check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    /// Check passed cleanly.
    Pass,
    /// Non-fatal operational or security warning.
    Warn,
    /// Blocking error that prevents safe production startup.
    Fail,
}

impl CheckStatus {
    /// Short fixed-width badge for table output.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }

    /// Lowercase string for JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// One diagnostic check row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    /// Check category / name.
    pub name: String,
    /// Pass / Warn / Fail verdict.
    pub status: CheckStatus,
    /// Summary of what was observed.
    pub message: String,
    /// Optional actionable remediation hint.
    pub hint: Option<String>,
}

/// Complete result of running `cupsd doctor`.
#[derive(Debug, Clone)]
pub struct DoctorReport {
    /// Ordered list of diagnostic checks.
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    /// Count checks matching `status`.
    #[must_use]
    pub fn count(&self, status: CheckStatus) -> usize {
        self.checks.iter().filter(|c| c.status == status).count()
    }

    /// `true` iff zero checks ended with [`CheckStatus::Fail`].
    #[must_use]
    pub fn ok(&self) -> bool {
        self.count(CheckStatus::Fail) == 0
    }

    /// Render a crisp human-readable pass/warn/fail diagnostic table.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::from("Yindle cupsd doctor\n");
        out.push_str("------------------------------------------------------------------------\n");
        for c in &self.checks {
            let _ = writeln!(out, "[{:4}] {:<24} {}", c.status.badge(), c.name, c.message);
            if let Some(ref hint) = c.hint {
                let _ = writeln!(out, "       hint: {hint}");
            }
        }
        out.push_str("------------------------------------------------------------------------\n");
        let _ = writeln!(
            out,
            "Summary: {} passed, {} warnings, {} failed",
            self.count(CheckStatus::Pass),
            self.count(CheckStatus::Warn),
            self.count(CheckStatus::Fail)
        );
        out
    }

    /// Render the report as structured JSON (`cupsd doctor --json`).
    #[must_use]
    pub fn render_json(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            "{{\"ok\":{},\"summary\":{{\"pass\":{},\"warn\":{},\"fail\":{}}},\"checks\":[",
            self.ok(),
            self.count(CheckStatus::Pass),
            self.count(CheckStatus::Warn),
            self.count(CheckStatus::Fail),
        );
        for (i, c) in self.checks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(&mut out, &c.name);
            out.push_str(",\"status\":");
            push_json_str(&mut out, c.status.as_str());
            out.push_str(",\"message\":");
            push_json_str(&mut out, &c.message);
            out.push_str(",\"hint\":");
            match &c.hint {
                Some(h) => push_json_str(&mut out, h),
                None => out.push_str("null"),
            }
            out.push('}');
        }
        out.push_str("]}\n");
        out
    }
}

/// Injectable host environment paths so unit tests can exercise host conflict
/// checks without reading system `/etc` files.
#[derive(Debug, Clone)]
pub struct DoctorEnv {
    /// Path to stock CUPS `AppArmor` profile (default `/etc/apparmor.d/usr.sbin.cupsd`).
    pub apparmor_profile: PathBuf,
    /// Path to PAM service config (default `/etc/pam.d/cups`).
    pub pam_service_file: PathBuf,
}

impl Default for DoctorEnv {
    fn default() -> Self {
        Self {
            apparmor_profile: PathBuf::from("/etc/apparmor.d/usr.sbin.cupsd"),
            pam_service_file: PathBuf::from("/etc/pam.d/cups"),
        }
    }
}

/// Run `cupsd doctor` for the CLI arguments and return `(ok, rendered_output)`.
#[must_use]
pub fn run_doctor_cli(args: &CliArgs) -> (bool, String) {
    let paths = resolve_paths(args);
    let report = run_doctor(&paths, &DoctorEnv::default());
    let out = if args.json {
        report.render_json()
    } else {
        report.render_text()
    };
    (report.ok(), out)
}

/// Run all diagnostic checks for `paths` and `env`.
#[must_use]
pub fn run_doctor(paths: &Paths, env: &DoctorEnv) -> DoctorReport {
    let mut checks = Vec::new();
    let (cfg, audit) = cups_config::audit_paths(paths);

    // 1. Config syntax & security audit.
    if audit.has_errors() {
        checks.push(DoctorCheck {
            name: "config.syntax".into(),
            status: CheckStatus::Fail,
            message: format!(
                "Configuration errors detected in {}",
                paths.cupsd_conf.display()
            ),
            hint: Some("Run `cupsd --check-config` for line-by-line diagnostics.".into()),
        });
    } else if audit.has_high_findings() || audit.has_warnings() {
        checks.push(DoctorCheck {
            name: "config.audit".into(),
            status: CheckStatus::Warn,
            message: format!(
                "Configuration valid with {} security/migration finding(s)",
                audit.findings.len()
            ),
            hint: Some("Run `cupsd --check-config` to review and remediate warnings.".into()),
        });
    } else {
        checks.push(DoctorCheck {
            name: "config.audit".into(),
            status: CheckStatus::Pass,
            message: format!(
                "Configuration syntax and security audit clean ({})",
                paths.cupsd_conf.display()
            ),
            hint: None,
        });
    }

    let server_root = effective_server_root(&cfg, paths);
    let request_root = PathBuf::from(
        cfg.files
            .request_root
            .as_deref()
            .unwrap_or("/var/spool/cups"),
    );
    let cache_dir = PathBuf::from(cfg.files.cache_dir.as_deref().unwrap_or("/var/cache/cups"));
    let temp_dir = cfg
        .files
        .temp_dir
        .as_deref()
        .map_or_else(|| request_root.join("tmp"), PathBuf::from);
    let state_dir = PathBuf::from(cfg.files.state_dir.as_deref().unwrap_or("/run/cups"));
    let log_dir = cfg
        .files
        .error_log
        .as_deref()
        .and_then(|p| Path::new(p).parent().map(Path::to_path_buf))
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("/var/log/cups"));
    let data_dir = PathBuf::from(cfg.files.data_dir.as_deref().unwrap_or("/usr/share/cups"));
    let server_bin = PathBuf::from(cfg.files.server_bin.as_deref().unwrap_or("/usr/lib/cups"));

    // 2. Runtime directories & permissions.
    checks.push(check_directory(
        "dir.server_root",
        &server_root,
        true,
        false,
    ));
    checks.push(check_directory(
        "dir.request_root",
        &request_root,
        true,
        true,
    ));
    checks.push(check_directory("dir.cache_dir", &cache_dir, false, false));
    checks.push(check_directory("dir.temp_dir", &temp_dir, false, false));
    checks.push(check_directory("dir.log_dir", &log_dir, false, false));
    checks.push(check_directory("dir.run_dir", &state_dir, false, false));

    // 3. MIME database.
    checks.push(check_mime_db(&data_dir, &server_root));

    // 4. Backends, filters, and cups-exec binaries.
    checks.push(check_binaries(&server_bin));

    // 5. TLS certificate / private key health.
    checks.push(check_tls(&cfg, &server_root));

    // 6. PAM / NSS availability.
    checks.push(check_pam_nss(&cfg, env));

    // 7. Host conflicts (AppArmor / listener sockets).
    checks.push(check_host_conflicts(&cfg, env));

    DoctorReport { checks }
}

fn check_directory(name: &str, path: &Path, required: bool, check_private: bool) -> DoctorCheck {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return DoctorCheck {
            name: name.into(),
            status: if required {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            message: format!("{} does not exist", path.display()),
            hint: Some(format!("Create directory: mkdir -p {}", path.display())),
        };
    };
    if meta.file_type().is_symlink() {
        return DoctorCheck {
            name: name.into(),
            status: CheckStatus::Fail,
            message: format!("{} is a symlink (expected real directory)", path.display()),
            hint: Some(format!(
                "Replace symlink {} with a real directory.",
                path.display()
            )),
        };
    }
    if !meta.is_dir() {
        return DoctorCheck {
            name: name.into(),
            status: CheckStatus::Fail,
            message: format!("{} is not a directory", path.display()),
            hint: Some(format!("Replace {} with a directory.", path.display())),
        };
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o002) != 0 && (meta.permissions().mode() & 0o1000) == 0 {
        return DoctorCheck {
            name: name.into(),
            status: CheckStatus::Warn,
            message: format!("{} is world-writable (mode {:04o})", path.display(), mode),
            hint: Some(format!(
                "Tighten permissions: chmod 0750 {}",
                path.display()
            )),
        };
    }
    if check_private && (mode & 0o007) != 0 {
        return DoctorCheck {
            name: name.into(),
            status: CheckStatus::Warn,
            message: format!(
                "{} is world-accessible (mode {:04o}); spool files should be private",
                path.display(),
                mode
            ),
            hint: Some(format!(
                "Tighten permissions: chmod 0710 {}",
                path.display()
            )),
        };
    }
    DoctorCheck {
        name: name.into(),
        status: CheckStatus::Pass,
        message: format!("{} (mode {:04o})", path.display(), mode),
        hint: None,
    }
}

fn check_mime_db(data_dir: &Path, server_root: &Path) -> DoctorCheck {
    match mime_db::MimeDb::load_standard(data_dir, server_root) {
        Ok(db) if !db.types.is_empty() && !db.convs.is_empty() => DoctorCheck {
            name: "mime.database".into(),
            status: CheckStatus::Pass,
            message: format!(
                "Loaded {} MIME type(s) and {} conversion rule(s)",
                db.types.len(),
                db.convs.len()
            ),
            hint: None,
        },
        Ok(db) => DoctorCheck {
            name: "mime.database".into(),
            status: CheckStatus::Warn,
            message: format!(
                "MIME DB incomplete ({} types, {} convs) under {} / {}",
                db.types.len(),
                db.convs.len(),
                data_dir.display(),
                server_root.display()
            ),
            hint: Some(format!(
                "Install mime.types and mime.convs in {}/mime.",
                data_dir.display()
            )),
        },
        Err(e) => DoctorCheck {
            name: "mime.database".into(),
            status: CheckStatus::Fail,
            message: format!("Failed to load MIME DB: {e}"),
            hint: Some("Check permissions on DataDir/mime and ServerRoot.".into()),
        },
    }
}

fn check_binaries(server_bin: &Path) -> DoctorCheck {
    let backend_dir = server_bin.join("backend");
    let filter_dir = server_bin.join("filter");
    let cgi_dir = server_bin.join("cgi-bin");
    let cups_exec = server_bin.join("daemon").join("cups-exec");
    let policy = pipeline::SecurityPolicy::for_euid(sys::euid());

    let mut backends = 0usize;
    let mut filters = 0usize;
    let mut cgis = 0usize;
    let mut insecure: Vec<String> = Vec::new();

    for (dir, label, counter) in [
        (&backend_dir, "backend", &mut backends),
        (&filter_dir, "filter", &mut filters),
        (&cgi_dir, "cgi-bin", &mut cgis),
    ] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                let Ok(m) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if m.file_type().is_symlink() {
                    insecure.push(format!("symlink {label} {}", p.display()));
                    continue;
                }
                let mode = m.permissions().mode();
                if m.is_file() && (mode & 0o111) != 0 {
                    *counter += 1;
                    if let Err(e) =
                        pipeline::verify_executable_metadata(&p, true, mode, m.uid(), &policy)
                    {
                        insecure.push(format!("{label} {} ({e})", p.display()));
                    }
                }
            }
        }
    }

    let has_cups_exec = match std::fs::symlink_metadata(&cups_exec) {
        Ok(m) if m.file_type().is_symlink() => {
            insecure.push(format!("symlink cups-exec {}", cups_exec.display()));
            false
        }
        Ok(m) => {
            let mode = m.permissions().mode();
            if let Err(e) = pipeline::verify_executable_metadata(
                &cups_exec,
                m.is_file(),
                mode,
                m.uid(),
                &policy,
            ) {
                insecure.push(format!("cups-exec {} ({e})", cups_exec.display()));
                false
            } else {
                true
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            insecure.push(format!("cups-exec {} ({e})", cups_exec.display()));
            false
        }
    };

    if !insecure.is_empty() {
        return DoctorCheck {
            name: "bin.executables".into(),
            status: CheckStatus::Fail,
            message: format!("Insecure executable(s): {}", insecure.join("; ")),
            hint: Some(
                "Ensure backend/, filter/, cgi-bin/, and daemon/cups-exec are non-symlink regular files without group/world write or setuid/setgid bits (`chmod 0755`, owned by root or daemon user)."
                    .into(),
            ),
        };
    }

    if backends == 0 || !has_cups_exec {
        return DoctorCheck {
            name: "bin.executables".into(),
            status: CheckStatus::Warn,
            message: format!(
                "{backends} backend(s), {filters} filter(s), {cgis} cgi(s), cups-exec={}",
                if has_cups_exec { "present" } else { "missing" }
            ),
            hint: Some(format!(
                "Ensure backends and daemon/cups-exec are installed under {}.",
                server_bin.display()
            )),
        };
    }

    DoctorCheck {
        name: "bin.executables".into(),
        status: CheckStatus::Pass,
        message: format!(
            "{backends} backend(s), {filters} filter(s), {cgis} cgi(s), cups-exec present"
        ),
        hint: None,
    }
}

const CERT_EXPIRY_WARN_WINDOW: Duration = Duration::from_secs(30 * 86_400);
const MAX_MTLS_PEM_BYTES: u64 = 1024 * 1024;

fn config_needs_tls(cfg: &Config) -> bool {
    if cfg.cupsd.listeners.iter().any(|l| l.ssl)
        || matches!(
            cfg.cupsd.default_encryption,
            Encryption::Required | Encryption::Always
        )
    {
        return true;
    }
    if cfg
        .cupsd
        .locations
        .iter()
        .any(|l| matches!(l.encryption, Encryption::Required | Encryption::Always))
    {
        return true;
    }
    cfg.cupsd.policies.iter().any(|pol| {
        pol.ops
            .iter()
            .any(|o| matches!(o.loc.encryption, Encryption::Required | Encryption::Always))
    })
}

fn evaluate_cert_validity(
    ssl_dir: &Path,
    cert_count: usize,
    validity: cups_tls::CertValidity,
    now: SystemTime,
    key_mode: u32,
) -> DoctorCheck {
    let start_rfc = validity.not_before_rfc3339();
    let end_rfc = validity.not_after_rfc3339();
    let start_date = start_rfc.split('T').next().unwrap_or(&start_rfc);
    let end_date = end_rfc.split('T').next().unwrap_or(&end_rfc);
    if validity.is_expired_at(now) {
        return DoctorCheck {
            name: "tls.identity".into(),
            status: CheckStatus::Fail,
            message: format!(
                "TLS certificate in {} EXPIRED on {end_date} (notBefore {start_date})",
                ssl_dir.display()
            ),
            hint: Some(
                "Delete expired self-signed server.crt/server.key or deploy a renewed certificate."
                    .into(),
            ),
        };
    }
    if validity.is_not_yet_valid_at(now) {
        return DoctorCheck {
            name: "tls.identity".into(),
            status: CheckStatus::Fail,
            message: format!(
                "TLS certificate in {} is not yet valid until {start_date} (notAfter {end_date})",
                ssl_dir.display()
            ),
            hint: Some("Verify system clock (NTP/RTC) or regenerate server.crt/server.key.".into()),
        };
    }
    if validity
        .not_after
        .duration_since(now)
        .is_ok_and(|rem| rem < CERT_EXPIRY_WARN_WINDOW)
    {
        return DoctorCheck {
            name: "tls.identity".into(),
            status: CheckStatus::Warn,
            message: format!(
                "TLS certificate in {} expires soon on {end_date} (valid {start_date}..{end_date}, key mode {:04o})",
                ssl_dir.display(),
                key_mode
            ),
            hint: Some("Rotate server.crt/server.key before expiry.".into()),
        };
    }
    DoctorCheck {
        name: "tls.identity".into(),
        status: CheckStatus::Pass,
        message: format!(
            "Valid certificate chain ({cert_count} cert(s)) in {} (valid {start_date}..{end_date}, key mode {:04o})",
            ssl_dir.display(),
            key_mode
        ),
        hint: None,
    }
}

fn check_tls(cfg: &Config, server_root: &Path) -> DoctorCheck {
    check_tls_at(cfg, server_root, SystemTime::now())
}

#[allow(clippy::too_many_lines)]
fn check_tls_at(cfg: &Config, server_root: &Path, now: SystemTime) -> DoctorCheck {
    let ssl_dir = crate::server::effective_ssl_dir(cfg, server_root);
    let tls_required = config_needs_tls(cfg);

    // Non-mutating TLS directory, cert, key, and auto-discovered client-CA/CRL inspection (`CRYPTO-41`).
    let insp = cups_tls::inspect_at(&ssl_dir, now);

    // Validate `SSLOptions` and any mTLS CA/CRL configuration without mutating disk.
    let mut cfg_errors: Vec<String> = Vec::new();
    match crate::server::build_tls_config(&cfg.cupsd.tls_options, &ssl_dir) {
        Ok(tls_cfg) => {
            match &tls_cfg.client_auth {
                cups_tls::ClientAuth::RequiredCaFile(p)
                | cups_tls::ClientAuth::OptionalCaFile(p) => {
                    match sys::read_file_nofollow_bounded(p, MAX_MTLS_PEM_BYTES) {
                        Ok(pem) => {
                            if let Err(e) = cups_tls::validate_client_ca_pem_at(&pem, now) {
                                cfg_errors.push(format!("invalid mTLS CA {}: {e}", p.display()));
                            }
                        }
                        Err(e) => {
                            cfg_errors.push(format!("unreadable mTLS CA {}: {e}", p.display()));
                        }
                    }
                }
                cups_tls::ClientAuth::RequiredCaPem(pem)
                | cups_tls::ClientAuth::OptionalCaPem(pem) => {
                    if let Err(e) = cups_tls::validate_client_ca_pem_at(pem, now) {
                        cfg_errors.push(format!("invalid inline mTLS CA: {e}"));
                    }
                }
                cups_tls::ClientAuth::None => {}
            }
            for crl in &tls_cfg.client_crls {
                match crl {
                    cups_tls::ClientCrl::File(p) => {
                        match sys::read_file_nofollow_bounded(p, MAX_MTLS_PEM_BYTES) {
                            Ok(pem) => {
                                if let Err(e) = cups_tls::validate_client_crl_pem(&pem) {
                                    cfg_errors
                                        .push(format!("invalid mTLS CRL {}: {e}", p.display()));
                                }
                            }
                            Err(e) => {
                                cfg_errors
                                    .push(format!("unreadable mTLS CRL {}: {e}", p.display()));
                            }
                        }
                    }
                    cups_tls::ClientCrl::Pem(pem) => {
                        if let Err(e) = cups_tls::validate_client_crl_pem(pem) {
                            cfg_errors.push(format!("invalid inline mTLS CRL: {e}"));
                        }
                    }
                }
            }
        }
        Err(e) => cfg_errors.push(format!("invalid TLS/mTLS configuration: {e}")),
    }

    if let Some(Err(ref e)) = insp.client_ca {
        cfg_errors.push(format!("invalid client-ca.pem: {e}"));
    }
    if let Some(Err(ref e)) = insp.client_crl {
        cfg_errors.push(format!("invalid client-crl.pem: {e}"));
    }

    if !cfg_errors.is_empty() {
        return DoctorCheck {
            name: "tls.identity".into(),
            status: CheckStatus::Fail,
            message: cfg_errors.join("; "),
            hint: Some(
                "Fix SSLOptions and verify mTLS client CA/CRL bundles are valid, non-expired regular PEM files."
                    .into(),
            ),
        };
    }

    if insp.is_absent() && insp.errors.is_empty() {
        if cfg.files.create_self_signed_certs {
            return DoctorCheck {
                name: "tls.identity".into(),
                status: CheckStatus::Warn,
                message: format!(
                    "No certificate in {}; self-signed pair will be generated on first start",
                    ssl_dir.display()
                ),
                hint: Some("Deploy a CA-signed server.crt/server.key for production.".into()),
            };
        }
        return DoctorCheck {
            name: "tls.identity".into(),
            status: if tls_required {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            message: format!(
                "No certificate in {} and CreateSelfSignedCerts is disabled",
                ssl_dir.display()
            ),
            hint: Some(
                "Install server.crt and server.key (0600) or enable CreateSelfSignedCerts.".into(),
            ),
        };
    }

    let key_mode = insp.key_mode.map_or(0, |m| m & 0o777);
    if let Some(validity) = insp.leaf_validity {
        if validity.is_expired_at(now) || validity.is_not_yet_valid_at(now) {
            return evaluate_cert_validity(&ssl_dir, insp.cert_count, validity, now, key_mode);
        }
    }

    if !insp.is_ok() {
        let detail = if insp.errors.is_empty() {
            "TLS certificate/key validation failed".to_string()
        } else {
            insp.errors.join("; ")
        };
        return DoctorCheck {
            name: "tls.identity".into(),
            status: CheckStatus::Fail,
            message: format!("Invalid TLS certificate/key in {}: {detail}", ssl_dir.display()),
            hint: Some(
                "Verify server.crt and server.key match, are regular non-symlink files, and have safe ownership/permissions (0600 or root:lp 0640)."
                    .into(),
            ),
        };
    }

    if insp.dir_needs_tighten || insp.key_needs_tighten || !insp.warnings.is_empty() {
        let mut warn_parts = insp.warnings.clone();
        if warn_parts.is_empty() {
            if insp.dir_needs_tighten {
                warn_parts.push(format!(
                    "ssl directory {} permissions {:04o} should be tightened to 0700",
                    ssl_dir.display(),
                    insp.dir_mode.unwrap_or(0)
                ));
            }
            if insp.key_needs_tighten {
                warn_parts.push(format!(
                    "server.key permissions {key_mode:04o} should be tightened to 0600"
                ));
            }
        }
        return DoctorCheck {
            name: "tls.identity".into(),
            status: CheckStatus::Warn,
            message: format!(
                "TLS identity valid with permission warning(s) in {}: {}",
                ssl_dir.display(),
                warn_parts.join("; ")
            ),
            hint: Some(format!(
                "Tighten permissions: chmod 0700 {} && chmod 0600 {}/server.key",
                ssl_dir.display(),
                ssl_dir.display()
            )),
        };
    }

    if let Some(validity) = insp.leaf_validity {
        evaluate_cert_validity(&ssl_dir, insp.cert_count, validity, now, key_mode)
    } else {
        DoctorCheck {
            name: "tls.identity".into(),
            status: CheckStatus::Fail,
            message: format!(
                "Unable to parse leaf certificate validity in {}",
                ssl_dir.display()
            ),
            hint: Some("Verify server.crt contains a valid X.509 certificate.".into()),
        }
    }
}

fn check_pam_nss(cfg: &Config, env: &DoctorEnv) -> DoctorCheck {
    let pam_lib = sys::pam_available();
    let pam_conf = env.pam_service_file.is_file();
    let user_ok = sys::name_of_uid(cfg.files.user).is_some();
    let group_ok = sys::group_name_of_gid(cfg.files.group).is_some();
    let resolved_sys_groups = cfg
        .files
        .system_group_names
        .iter()
        .filter(|g| sys::gid_of(g).is_some())
        .count();

    if !user_ok || !group_ok {
        return DoctorCheck {
            name: "auth.pam_nss".into(),
            status: CheckStatus::Warn,
            message: format!(
                "PAM lib={}, pam.d={}, User uid {} resolved={}, Group gid {} resolved={}",
                pam_lib, pam_conf, cfg.files.user, user_ok, cfg.files.group, group_ok
            ),
            hint: Some("Verify User/Group directives in cups-files.conf exist in NSS.".into()),
        };
    }
    if !pam_lib || !pam_conf || resolved_sys_groups == 0 {
        return DoctorCheck {
            name: "auth.pam_nss".into(),
            status: CheckStatus::Warn,
            message: format!(
                "PAM lib={}, {}={}, SystemGroup resolved {}/{}",
                pam_lib,
                env.pam_service_file.display(),
                pam_conf,
                resolved_sys_groups,
                cfg.files.system_group_names.len()
            ),
            hint: Some(
                "Install /etc/pam.d/cups and ensure at least one SystemGroup exists on this host."
                    .into(),
            ),
        };
    }
    DoctorCheck {
        name: "auth.pam_nss".into(),
        status: CheckStatus::Pass,
        message: format!(
            "PAM available, {} present, {resolved_sys_groups}/{} SystemGroup(s) resolved",
            env.pam_service_file.display(),
            cfg.files.system_group_names.len()
        ),
        hint: None,
    }
}

fn check_host_conflicts(cfg: &Config, env: &DoctorEnv) -> DoctorCheck {
    let mut warnings = Vec::new();
    if env.apparmor_profile.exists() {
        warnings.push(format!(
            "AppArmor profile {} exists and may restrict Yindle paths",
            env.apparmor_profile.display()
        ));
    }
    for ln in &cfg.cupsd.listeners {
        if let ListenAddr::Unix(ref sock) = ln.addr {
            if std::fs::symlink_metadata(sock).is_ok() {
                warnings.push(format!(
                    "Unix socket {} already exists (another cupsd may be running)",
                    sock.display()
                ));
            }
        }
    }
    if warnings.is_empty() {
        DoctorCheck {
            name: "host.conflicts".into(),
            status: CheckStatus::Pass,
            message: "No AppArmor profile or stale Unix socket conflicts detected".into(),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "host.conflicts".into(),
            status: CheckStatus::Warn,
            message: warnings.join("; "),
            hint: Some(
                "Review AppArmor/SELinux profiles or stop conflicting CUPS daemon before starting."
                    .into(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::UNIX_EPOCH;

    fn tmp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "yindle-cupsd-doc-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn doctor_reports_healthy_warn_and_fail_states() {
        let base = tmp_dir("healthy");
        let etc = base.join("etc");
        let spool = base.join("spool");
        let cache = base.join("cache");
        let tmp = base.join("tmp");
        let logs = base.join("logs");
        let run = base.join("run");
        let mime = base.join("data").join("mime");
        let bin = base.join("bin");
        let ssl = etc.join("ssl");
        for d in [
            &etc,
            &spool,
            &cache,
            &tmp,
            &logs,
            &run,
            &mime,
            &bin.join("backend"),
            &bin.join("filter"),
            &bin.join("daemon"),
            &ssl,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o710)).unwrap();
        std::fs::write(mime.join("mime.types"), "text/plain txt\n").unwrap();
        std::fs::write(
            mime.join("mime.convs"),
            "text/plain application/vnd.cups-raw 0 -\n",
        )
        .unwrap();
        std::fs::write(bin.join("backend").join("file"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            bin.join("backend").join("file"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(bin.join("daemon").join("cups-exec"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            bin.join("daemon").join("cups-exec"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let _ = cups_tls::load_or_create(&ssl, "localhost").unwrap();

        let pam_file = base.join("pam_cups");
        std::fs::write(&pam_file, "auth required pam_unix.so\n").unwrap();

        let (user_id, group_id) = sys::current_euid_egid();
        let cur_user = sys::name_of_uid(user_id).unwrap_or_else(|| "nobody".into());
        let cur_group = sys::group_name_of_gid(group_id).unwrap_or_else(|| "nogroup".into());
        std::fs::write(
            etc.join("cups-files.conf"),
            format!(
                "User {cur_user}\nGroup {cur_group}\nSystemGroup {cur_group}\nServerRoot {}\nRequestRoot {}\nCacheDir {}\nTempDir {}\nStateDir {}\nDataDir {}\nServerBin {}\nServerKeychain {}\nErrorLog {}\nFileDevice No\n",
                etc.display(),
                spool.display(),
                cache.display(),
                tmp.display(),
                run.display(),
                base.join("data").display(),
                bin.display(),
                ssl.display(),
                logs.join("error_log").display(),
            ),
        )
        .unwrap();
        std::fs::write(
            etc.join("cupsd.conf"),
            "LogLevel warn\nListen localhost:8631\nDefaultAuthType Basic\nSSLOptions MinTLS1.2 DenyCBC\nMaxRequestSize 64m\nMaxClients 100\n<Location />\n  Order allow,deny\n</Location>\n<Location /admin>\n  AuthType Default\n  Require user @SYSTEM\n  Encryption Required\n  Order allow,deny\n</Location>\n",
        )
        .unwrap();

        let paths = Paths {
            server_root: etc.clone(),
            cupsd_conf: etc.join("cupsd.conf"),
            cups_files_conf: etc.join("cups-files.conf"),
        };
        let env = DoctorEnv {
            apparmor_profile: base.join("no-apparmor"),
            pam_service_file: pam_file,
        };
        let rep = run_doctor(&paths, &env);
        assert!(rep.ok(), "unexpected failures: {}", rep.render_text());
        assert!(rep.render_text().contains("[PASS]"));
        assert!(rep.render_json().contains("\"ok\":true"));

        // Now trigger warnings and failures: AppArmor profile, existing sock,
        // world-writable backend, corrupt cert, missing config
        let aa = base.join("apparmor");
        std::fs::write(&aa, "# profile").unwrap();
        let sock = run.join("cups.sock");
        std::fs::write(&sock, "").unwrap();
        std::fs::write(
            etc.join("cupsd.conf"),
            format!("Listen {}\nListen localhost:8631\n", sock.display()),
        )
        .unwrap();
        std::fs::set_permissions(
            bin.join("backend").join("file"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        std::fs::write(ssl.join("server.crt"), "CORRUPT").unwrap();
        std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o777)).unwrap();
        let not_a_dir = base.join("notadir");
        std::fs::write(&not_a_dir, "x").unwrap();

        let bad_env = DoctorEnv {
            apparmor_profile: aa,
            pam_service_file: base.join("missing-pam"),
        };
        let rep2 = run_doctor(&paths, &bad_env);
        assert!(!rep2.ok());
        let txt2 = rep2.render_text();
        assert!(txt2.contains("[FAIL]"));
        assert!(txt2.contains("[WARN]"));
        assert!(txt2.contains("AppArmor"));
        assert!(rep2.render_json().contains("\"ok\":false"));

        // Missing config + missing TLS with CreateSelfSignedCerts No + empty MIME
        let bad_paths = Paths {
            server_root: base.join("missing_root"),
            cupsd_conf: base.join("missing_root").join("cupsd.conf"),
            cups_files_conf: base.join("missing_root").join("cups-files.conf"),
        };
        let rep3 = run_doctor(&bad_paths, &bad_env);
        assert!(!rep3.ok());

        // Exercise CLI wrapper
        let (ok_cli, out_cli) = run_doctor_cli(&CliArgs {
            cupsd_conf: Some(bad_paths.cupsd_conf),
            json: true,
            ..CliArgs::default()
        });
        assert!(!ok_cli);
        assert!(out_cli.contains("\"checks\""));

        // Direct directory helper edge cases
        assert_eq!(
            check_directory("t", &not_a_dir, true, false).status,
            CheckStatus::Fail
        );
        assert_eq!(
            check_directory("t", &base.join("absent"), false, false).status,
            CheckStatus::Warn
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_component_checks_cover_warn_and_fail_branches() {
        let base =
            std::env::temp_dir().join(format!("yindle-cupsd-doctor-parts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // MIME: types without convs -> Warn; no sources at all -> Warn/Fail (never Pass).
        let data = base.join("data");
        std::fs::create_dir_all(data.join("mime")).unwrap();
        std::fs::write(data.join("mime").join("mime.types"), "text/plain txt\n").unwrap();
        assert_eq!(check_mime_db(&data, &base).status, CheckStatus::Warn);
        assert_ne!(
            check_mime_db(&base.join("nope"), &base.join("nope2")).status,
            CheckStatus::Pass
        );

        // Binaries: world-writable backend -> Fail; backend without cups-exec -> Warn; full -> Pass.
        let sb = base.join("serverbin");
        for d in ["backend", "filter", "daemon"] {
            std::fs::create_dir_all(sb.join(d)).unwrap();
        }
        let be = sb.join("backend").join("socket");
        std::fs::write(&be, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&be, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(sb.join("backend").join("README"), "doc").unwrap();
        let flt = sb.join("filter").join("pdftopdf");
        std::fs::write(&flt, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&flt, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(check_binaries(&sb).status, CheckStatus::Warn);
        let ce = sb.join("daemon").join("cups-exec");
        std::fs::write(&ce, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&ce, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(check_binaries(&sb).status, CheckStatus::Pass);
        std::fs::set_permissions(&be, std::fs::Permissions::from_mode(0o757)).unwrap();
        assert_eq!(check_binaries(&sb).status, CheckStatus::Fail);

        // TLS: missing + CreateSelfSignedCerts No -> Warn (no SSL listener) / Fail (SSLListen).
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.create_self_signed_certs = false;
        cfg.files.server_keychain = Some(base.join("ssl").to_string_lossy().into_owned());
        assert_eq!(check_tls(&cfg, &base).status, CheckStatus::Warn);
        cfg.cupsd.listeners.push(cups_config::Listener {
            addr: cups_config::ListenAddr::Tcp("127.0.0.1:0".parse().unwrap()),
            ssl: true,
        });
        assert_eq!(check_tls(&cfg, &base).status, CheckStatus::Fail);

        // PAM/NSS: unresolvable User/Group -> Warn.
        let env = DoctorEnv {
            apparmor_profile: base.join("no-apparmor"),
            pam_service_file: base.join("no-pam"),
        };
        cfg.files.user = 4_294_000_000;
        cfg.files.group = 4_294_000_000;
        assert_eq!(check_pam_nss(&cfg, &env).status, CheckStatus::Warn);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn tls01_doctor_surfaces_and_enforces_certificate_validity_dates() {
        let base = tmp_dir("tls01_dates");
        let ssl = base.join("ssl");
        std::fs::create_dir_all(&ssl).unwrap();
        std::fs::set_permissions(&ssl, std::fs::Permissions::from_mode(0o700)).unwrap();

        let write_cert = |not_before, not_after| {
            let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
            params.not_before = not_before;
            params.not_after = not_after;
            let kp = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&kp).unwrap();
            std::fs::write(ssl.join("server.crt"), cert.pem()).unwrap();
            std::fs::write(ssl.join("server.key"), kp.serialize_pem()).unwrap();
            std::fs::set_permissions(
                ssl.join("server.key"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        };

        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.server_keychain = Some(ssl.to_string_lossy().into_owned());

        // 1. 1970..1972 expired self-signed cert (uninitialized RTC bug!) -> FAIL!
        write_cert(
            rcgen::date_time_ymd(1970, 1, 1),
            rcgen::date_time_ymd(1972, 3, 6),
        );
        let expired = check_tls(&cfg, &base);
        assert_eq!(expired.status, CheckStatus::Fail);
        assert!(expired.message.contains("EXPIRED"), "{}", expired.message);
        assert!(
            expired.message.contains("1972-03-06"),
            "{}",
            expired.message
        );

        // 2. Future (not-yet-valid, GeneralizedTime > 2050) cert -> FAIL!
        write_cert(
            rcgen::date_time_ymd(2099, 1, 1),
            rcgen::date_time_ymd(2099, 12, 31),
        );
        let future = check_tls(&cfg, &base);
        assert_eq!(future.status, CheckStatus::Fail);
        assert!(
            future.message.contains("not yet valid"),
            "{}",
            future.message
        );
        assert!(future.message.contains("2099-01-01"), "{}", future.message);

        // 3. Expiring soon (<30 days) -> WARN!
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        write_cert(
            epoch + std::time::Duration::from_secs(now_secs.saturating_sub(86_400)),
            epoch + std::time::Duration::from_secs(now_secs + 7 * 86_400),
        );
        let soon = check_tls(&cfg, &base);
        assert_eq!(soon.status, CheckStatus::Warn);
        assert!(soon.message.contains("expires soon"), "{}", soon.message);

        // 4. Healthy cert -> PASS with valid date range surfaced!
        write_cert(
            epoch + std::time::Duration::from_secs(now_secs.saturating_sub(86_400)),
            epoch + std::time::Duration::from_secs(now_secs + 365 * 86_400),
        );
        let ok = check_tls(&cfg, &base);
        assert_eq!(ok.status, CheckStatus::Pass);
        assert!(ok.message.contains("valid "), "{}", ok.message);

        // Symlinked server.crt must not be followed by non-mutating `check_tls`.
        let real_crt = base.join("real.crt");
        std::fs::copy(ssl.join("server.crt"), &real_crt).unwrap();
        std::fs::remove_file(ssl.join("server.crt")).unwrap();
        std::os::unix::fs::symlink(&real_crt, ssl.join("server.crt")).unwrap();
        let sym_res = check_tls(&cfg, &base);
        assert_eq!(sym_res.status, CheckStatus::Fail);

        // Oversized (>1 MiB) cert file fails cleanly without allocating unbounded memory.
        std::fs::remove_file(ssl.join("server.crt")).unwrap();
        std::fs::write(
            ssl.join("server.crt"),
            vec![b'A'; usize::try_from(MAX_MTLS_PEM_BYTES).unwrap() + 64],
        )
        .unwrap();
        let big_res = check_tls(&cfg, &base);
        assert_eq!(big_res.status, CheckStatus::Fail);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn crypto41_bug84_non_mutating_tls_inspection_and_binary_hardening() {
        let base = tmp_dir("crypto41_bug84");
        let ssl = base.join("ssl");
        let bin = base.join("bin");
        for d in [
            &ssl,
            &bin.join("backend"),
            &bin.join("filter"),
            &bin.join("cgi-bin"),
            &bin.join("daemon"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let _ = cups_tls::load_or_create(&ssl, "localhost").unwrap();
        // Deliberately loosen permissions on ssl dir and server.key to verify
        // `doctor` reports `Warn` WITHOUT mutating permissions on disk (`CRYPTO-41`).
        std::fs::set_permissions(&ssl, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(
            ssl.join("server.key"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();

        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.server_keychain = Some(ssl.to_string_lossy().into_owned());
        cfg.files.server_bin = Some(bin.to_string_lossy().into_owned());

        let tls_warn = check_tls(&cfg, &base);
        assert_eq!(tls_warn.status, CheckStatus::Warn, "{tls_warn:?}");
        // Permissions on disk MUST be completely unchanged!
        assert_eq!(
            std::fs::symlink_metadata(&ssl)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::symlink_metadata(ssl.join("server.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );

        // Tighten permissions back and test invalid SSLOptions & corrupt client-crl.pem -> Fail!
        std::fs::set_permissions(&ssl, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            ssl.join("server.key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let mut bad_opts_cfg = cfg.clone();
        bad_opts_cfg.cupsd.tls_options.max_version = cups_config::TlsVersion::Ssl3;
        assert_eq!(check_tls(&bad_opts_cfg, &base).status, CheckStatus::Fail);

        let mut ca_params = rcgen::CertificateParams::new(vec!["doc-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        std::fs::write(
            ssl.join("client-ca.pem"),
            ca_params.self_signed(&ca_kp).unwrap().pem(),
        )
        .unwrap();
        std::fs::write(ssl.join("client-crl.pem"), b"not-a-valid-crl").unwrap();
        assert_eq!(check_tls(&cfg, &base).status, CheckStatus::Fail);

        // BUG-84: check_binaries inspects filter/, cgi-bin/, backend/, and daemon/cups-exec.
        let good_be = bin.join("backend").join("okbe");
        std::fs::write(&good_be, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&good_be, std::fs::Permissions::from_mode(0o755)).unwrap();
        let good_flt = bin.join("filter").join("okflt");
        std::fs::write(&good_flt, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&good_flt, std::fs::Permissions::from_mode(0o755)).unwrap();
        let good_cgi = bin.join("cgi-bin").join("admin.cgi");
        std::fs::write(&good_cgi, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&good_cgi, std::fs::Permissions::from_mode(0o755)).unwrap();
        let good_exec = bin.join("daemon").join("cups-exec");
        std::fs::write(&good_exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&good_exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(check_binaries(&bin).status, CheckStatus::Pass);

        // World-writable filter -> Fail!
        std::fs::set_permissions(&good_flt, std::fs::Permissions::from_mode(0o777)).unwrap();
        let flt_fail = check_binaries(&bin);
        assert_eq!(flt_fail.status, CheckStatus::Fail, "{flt_fail:?}");
        std::fs::set_permissions(&good_flt, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Symlinked cups-exec -> Fail!
        let sym_target = base.join("exec_target");
        std::fs::write(&sym_target, b"#!/bin/sh\n").unwrap();
        std::fs::remove_file(&good_exec).unwrap();
        std::os::unix::fs::symlink(&sym_target, &good_exec).unwrap();
        let exec_fail = check_binaries(&bin);
        assert_eq!(exec_fail.status, CheckStatus::Fail, "{exec_fail:?}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_covers_symlink_dir_mime_err_exec_errors_and_mtls_ca_crl() {
        let base = tmp_dir("extra_branches");

        // 1. Symlinked directory -> Fail.
        let real_dir = base.join("real_dir");
        std::fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = base.join("sym_dir");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        let dir_chk = check_directory("dir.sym", &sym_dir, true, false);
        assert_eq!(dir_chk.status, CheckStatus::Fail);
        assert!(dir_chk.message.contains("symlink"), "{}", dir_chk.message);

        // 2. MIME load error (mime.types is a directory -> EISDIR even as root) -> Fail.
        let mime_data = base.join("mime_err");
        std::fs::create_dir_all(mime_data.join("mime").join("mime.types")).unwrap();
        let mime_chk = check_mime_db(&mime_data, &base);
        assert_eq!(mime_chk.status, CheckStatus::Fail);
        assert!(mime_chk.message.contains("Failed to load MIME DB"));

        // 3. check_binaries: symlink backend, world-writable cups-exec, and ENOTDIR on daemon/cups-exec.
        let bin = base.join("bin");
        for d in ["backend", "filter", "cgi-bin", "daemon"] {
            std::fs::create_dir_all(bin.join(d)).unwrap();
        }
        let target = base.join("target_exec");
        std::fs::write(&target, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&target, bin.join("backend").join("symbe")).unwrap();
        let ce = bin.join("daemon").join("cups-exec");
        std::fs::write(&ce, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&ce, std::fs::Permissions::from_mode(0o777)).unwrap();
        let bin_fail = check_binaries(&bin);
        assert_eq!(bin_fail.status, CheckStatus::Fail);
        assert!(bin_fail.message.contains("symlink backend"));
        assert!(bin_fail.message.contains("cups-exec"));

        // Replace `daemon` directory with a regular file so `daemon/cups-exec` yields ENOTDIR.
        std::fs::remove_dir_all(bin.join("daemon")).unwrap();
        std::fs::write(bin.join("daemon"), b"not-a-dir").unwrap();
        std::fs::remove_file(bin.join("backend").join("symbe")).unwrap();
        let enotdir_fail = check_binaries(&bin);
        assert_eq!(enotdir_fail.status, CheckStatus::Fail);
        assert!(enotdir_fail.message.contains("cups-exec"));

        // 4. mTLS client-ca.pem + client-crl.pem validation paths in check_tls_at.
        let ssl = base.join("ssl");
        std::fs::create_dir_all(&ssl).unwrap();
        std::fs::set_permissions(&ssl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = cups_tls::load_or_create(&ssl, "localhost").unwrap();

        let now = SystemTime::now();
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);

        let mut ca_params = rcgen::CertificateParams::new(vec!["yindle-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        ca_params.not_before = epoch + Duration::from_secs(now_secs.saturating_sub(86_400));
        ca_params.not_after = epoch + Duration::from_secs(now_secs + 60 * 86_400);
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        std::fs::write(ssl.join("client-ca.pem"), ca_cert.pem()).unwrap();

        let crl_params = rcgen::CertificateRevocationListParams {
            this_update: epoch + Duration::from_secs(now_secs.saturating_sub(3600)),
            next_update: epoch + Duration::from_secs(now_secs + 30 * 86_400),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        let issuer = rcgen::Issuer::new(ca_params, ca_kp);
        let crl = crl_params.signed_by(&issuer).unwrap();
        std::fs::write(ssl.join("client-crl.pem"), crl.pem().unwrap()).unwrap();

        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.server_keychain = Some(ssl.to_string_lossy().into_owned());

        // Valid CA + valid CRL -> Pass.
        let pass_mtls = check_tls_at(&cfg, &base, now);
        assert_eq!(pass_mtls.status, CheckStatus::Pass, "{pass_mtls:?}");

        // Evaluated after CA expiry (but before server cert expiry) -> Fail on invalid mTLS CA.
        let after_ca_expiry = now + Duration::from_secs(90 * 86_400);
        let exp_ca = check_tls_at(&cfg, &base, after_ca_expiry);
        assert_eq!(exp_ca.status, CheckStatus::Fail, "{exp_ca:?}");
        assert!(exp_ca.message.contains("invalid mTLS CA"), "{exp_ca:?}");

        // Corrupt client-ca.pem -> Fail via insp.client_ca error.
        std::fs::write(ssl.join("client-ca.pem"), b"not-a-valid-ca").unwrap();
        let bad_ca = check_tls_at(&cfg, &base, now);
        assert_eq!(bad_ca.status, CheckStatus::Fail, "{bad_ca:?}");
        assert!(bad_ca.message.contains("client-ca.pem"), "{bad_ca:?}");

        // 5. config_needs_tls branches (default_encryption, location, policy).
        let mut tls_cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        tls_cfg.cupsd.listeners.clear();
        tls_cfg.cupsd.locations.clear();
        tls_cfg.cupsd.policies.clear();
        tls_cfg.cupsd.default_encryption = Encryption::IfRequested;
        assert!(!config_needs_tls(&tls_cfg));
        let mut pol = cups_config::default_policy();
        pol.ops[0].loc.encryption = Encryption::Required;
        tls_cfg.cupsd.policies.push(pol);
        assert!(config_needs_tls(&tls_cfg));
        tls_cfg.cupsd.policies.clear();
        let mut loc = cups_config::Location::new("/admin");
        loc.encryption = Encryption::Always;
        tls_cfg.cupsd.locations.push(loc);
        assert!(config_needs_tls(&tls_cfg));
        tls_cfg.cupsd.locations.clear();
        tls_cfg.cupsd.default_encryption = Encryption::Always;
        assert!(config_needs_tls(&tls_cfg));

        let _ = std::fs::remove_dir_all(&base);
    }
}
