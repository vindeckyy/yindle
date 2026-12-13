//! Configuration audit & migration linter (`cupsd --check-config`).
//!
//! Classifies every directive parsed from `cupsd.conf` and `cups-files.conf`
//! (supported, deprecated, moved, or unknown/ignored) and flags security
//! misconfigurations such as `FileDevice Yes`, `Satisfy Any` bypassing auth,
//! wildcard listeners, weak TLS settings, or missing admin restrictions.

use std::fmt::Write as _;
use std::io::{BufRead, Read as _};

use crate::acl::{Location, Severity};
use crate::config::{
    canonicalize_location_path, default_listeners, finalize_default_policy, no_dns_resolver,
    read_cups_files_conf, read_cupsd_conf_with_resolver, system_resolve_host, CupsFilesConfig,
    CupsdConfig, Diagnostic, Diagnostics, Policy,
};
use crate::lexer::ConfLines;
use crate::types::{
    limit, AuthLevel, AuthType, Encryption, FatalErrors, HostMask, ListenAddr, Sandboxing, Satisfy,
    TlsVersion,
};
use crate::{open_config_file, Config, Paths};

/// Every mutating IPP operation that must be covered by an explicit `<Limit>`
/// inside a `<Policy>` rather than silently falling through to `<Limit All>`.
pub const MUTATING_IPP_OPS: &[u16] = {
    use ipp_codec::ops::op;
    &[
        op::PRINT_JOB,
        op::PRINT_URI,
        op::CREATE_JOB,
        op::SEND_DOCUMENT,
        op::SEND_URI,
        op::CANCEL_JOB,
        op::HOLD_JOB,
        op::RELEASE_JOB,
        op::RESTART_JOB,
        op::PAUSE_PRINTER,
        op::RESUME_PRINTER,
        op::PURGE_JOBS,
        op::SET_PRINTER_ATTRIBUTES,
        op::SET_JOB_ATTRIBUTES,
        op::CREATE_JOB_SUBSCRIPTIONS,
        op::RENEW_SUBSCRIPTION,
        op::CANCEL_SUBSCRIPTION,
        op::ENABLE_PRINTER,
        op::DISABLE_PRINTER,
        op::PAUSE_PRINTER_AFTER_CURRENT_JOB,
        op::HOLD_NEW_JOBS,
        op::RELEASE_HELD_NEW_JOBS,
        op::DEACTIVATE_PRINTER,
        op::ACTIVATE_PRINTER,
        op::RESTART_PRINTER,
        op::SHUTDOWN_PRINTER,
        op::STARTUP_PRINTER,
        op::REPROCESS_JOB,
        op::CANCEL_CURRENT_JOB,
        op::SUSPEND_CURRENT_JOB,
        op::RESUME_JOB,
        op::PROMOTE_JOB,
        op::SCHEDULE_JOB_AFTER,
        op::CANCEL_JOBS,
        op::CANCEL_MY_JOBS,
        op::CLOSE_JOB,
        op::CUPS_ADD_MODIFY_PRINTER,
        op::CUPS_DELETE_PRINTER,
        op::CUPS_ADD_MODIFY_CLASS,
        op::CUPS_DELETE_CLASS,
        op::CUPS_ACCEPT_JOBS,
        op::CUPS_REJECT_JOBS,
        op::CUPS_SET_DEFAULT,
        op::CUPS_MOVE_JOB,
        op::CUPS_AUTHENTICATE_JOB,
    ]
};

/// Secondary mutating IPP operations whose runtime authorization falls back to a
/// canonical parent operation before `<Limit All>`.
const FALLBACK_MUTATING_IPP_OPS: &[(u16, u16)] = {
    use ipp_codec::ops::op;
    &[
        (op::CANCEL_DOCUMENT, op::CANCEL_JOB),
        (op::SET_DOCUMENT_ATTRIBUTES, op::SET_JOB_ATTRIBUTES),
        (op::RESUBMIT_JOB, op::RESTART_JOB),
        (op::CUPS_CREATE_LOCAL_PRINTER, op::CUPS_ADD_MODIFY_PRINTER),
    ]
};

/// Enumerate every mutating IPP operation in [`MUTATING_IPP_OPS`] (and
/// fallback-mapped mutating ops) that is not covered by an explicit `<Limit>`
/// in `policy`.
#[must_use]
pub fn uncovered_mutating_ops(policy: &Policy) -> Vec<u16> {
    let has_op = |code: u16| policy.ops.iter().any(|p| p.op == u32::from(code));
    let mut missing = Vec::new();
    for &op in MUTATING_IPP_OPS {
        if !has_op(op) {
            missing.push(op);
        }
    }
    for &(op, parent) in FALLBACK_MUTATING_IPP_OPS {
        if !has_op(op) && !has_op(parent) {
            missing.push(op);
        }
    }
    missing
}

/// Select the active `<Location>` matching `(req_path, method_bit)` using the
/// exact same longest-prefix, narrowest-method-mask, first-match tie-break
/// semantics as `authz::find_best_location`.
fn active_location_for<'a>(
    locations: &'a [Location],
    req_path: &str,
    method_bit: u32,
) -> Option<&'a Location> {
    let req_canon = canonicalize_location_path(req_path);
    let mut best: Option<(&Location, usize, u32)> = None;
    for loc in locations {
        if (loc.limit & method_bit) == 0 {
            continue;
        }
        let lp = canonicalize_location_path(&loc.path);
        let match_len = if lp == "/" {
            1
        } else if req_canon == lp
            || (req_canon.starts_with(&lp) && req_canon.as_bytes().get(lp.len()) == Some(&b'/'))
        {
            lp.len()
        } else {
            continue;
        };
        let specificity = loc.limit.count_ones();
        let replace = match best {
            None => true,
            Some((_, best_len, best_spec)) => {
                match_len > best_len || (match_len == best_len && specificity < best_spec)
            }
        };
        if replace {
            best = Some((loc, match_len, specificity));
        }
    }
    best.map(|(loc, _, _)| loc)
}

/// Classification of one directive encountered in `cupsd.conf` or `cups-files.conf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectiveStatus {
    /// Recognized and active in Yindle.
    Supported,
    /// Recognized for compatibility, but deprecated upstream.
    Deprecated,
    /// Valid `cups-files.conf` directive misplaced in `cupsd.conf`.
    Moved,
    /// Unknown or ignored directive.
    Unknown,
}

/// One audited directive line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditedDirective {
    /// Source file label.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// Directive name as written.
    pub name: String,
    /// Classification status.
    pub status: DirectiveStatus,
    /// Optional human-readable hint or replacement.
    pub note: Option<String>,
}

/// Severity level for a configuration security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuditSeverity {
    /// Informational hardening suggestion.
    Info,
    /// Operational or security warning.
    Warning,
    /// High-risk misconfiguration that weakens authentication or isolation.
    High,
}

/// One security or operational finding emitted by [`audit_config`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityFinding {
    /// Finding severity.
    pub severity: AuditSeverity,
    /// Stable machine-readable finding code (e.g. `"FILE_DEVICE_ENABLED"`).
    pub code: &'static str,
    /// Human-readable description of the risk.
    pub message: String,
    /// Suggested remediation.
    pub remediation: String,
}

/// Full report returned by [`audit_config`], [`audit_readers`], and [`audit_paths`].
#[derive(Debug, Clone)]
pub struct ConfigAuditReport {
    /// Classified directives from raw source files (empty for [`audit_config`] on a pre-parsed [`Config`]).
    pub directives: Vec<AuditedDirective>,
    /// Security and hardening findings detected in the effective configuration.
    pub findings: Vec<SecurityFinding>,
    /// Parser diagnostics emitted while loading configuration files.
    pub diagnostics: Vec<Diagnostic>,
    /// `true` if configuration parsed without fatal errors.
    pub ok: bool,
}

impl ConfigAuditReport {
    /// True if any parser error occurred or `ok` is `false`.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.ok
            || self
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error)
    }

    /// True if any finding of severity `Warning` or higher, or any parser warning, exists.
    #[must_use]
    pub fn has_warnings(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity >= AuditSeverity::Warning)
            || self
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Warn)
    }

    /// True if any `High`-severity security finding was reported.
    #[must_use]
    pub fn has_high_findings(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity == AuditSeverity::High)
    }

    /// Number of directives classified with `status`.
    #[must_use]
    pub fn directive_count(&self, status: DirectiveStatus) -> usize {
        self.directives
            .iter()
            .filter(|d| d.status == status)
            .count()
    }

    /// Render a concise, human-readable audit report suitable for `cupsd --check-config`.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Config check: {} (directives: {} supported, {} deprecated, {} moved, {} unknown; findings: {}, diagnostics: {})",
            if self.has_errors() { "FAILED" } else { "OK" },
            self.directive_count(DirectiveStatus::Supported),
            self.directive_count(DirectiveStatus::Deprecated),
            self.directive_count(DirectiveStatus::Moved),
            self.directive_count(DirectiveStatus::Unknown),
            self.findings.len(),
            self.diagnostics.len(),
        );
        for d in &self.directives {
            if d.status != DirectiveStatus::Supported {
                let _ = writeln!(
                    out,
                    "  [{:?}] {}:{} {} {}",
                    d.status,
                    d.file,
                    d.line,
                    d.name,
                    d.note.as_deref().unwrap_or("")
                );
            }
        }
        for f in &self.findings {
            let _ = writeln!(
                out,
                "  [{:?}] {}: {} (remediation: {})",
                f.severity, f.code, f.message, f.remediation
            );
        }
        for diag in &self.diagnostics {
            let _ = writeln!(
                out,
                "  [{:?}] {}:{} {}",
                diag.severity, diag.file, diag.line, diag.message
            );
        }
        out
    }
}

/// Known `cupsd.conf` top-level and block directives.
const CUPSD_SUPPORTED: &[&str] = &[
    "<Location",
    "</Location>",
    "<Limit",
    "</Limit>",
    "<LimitExcept",
    "</LimitExcept>",
    "<Policy",
    "</Policy>",
    "AccessLogLevel",
    "Allow",
    "AuthType",
    "AutoPurgeJobs",
    "BrowseDNSSDSubTypes",
    "BrowseIPPSOnly",
    "BrowseLocalProtocols",
    "BrowseWebIF",
    "Browsing",
    "Classification",
    "ClassifyOverride",
    "DefaultAuthType",
    "DefaultEncryption",
    "DefaultLanguage",
    "DefaultLeaseDuration",
    "DefaultPaperSize",
    "DefaultPolicy",
    "DefaultShared",
    "Deny",
    "DirtyCleanInterval",
    "DNSSDComputerName",
    "DNSSDHostName",
    "Encryption",
    "ErrorPolicy",
    "FilterLimit",
    "FilterNice",
    "GSSServiceName",
    "HostNameLookups",
    "IdleExitTimeout",
    "JobKillDelay",
    "JobPrivateAccess",
    "JobPrivateValues",
    "JobRetryInterval",
    "JobRetryLimit",
    "KeepAlive",
    "LimitRequestBody",
    "Listen",
    "LogDebugHistory",
    "LogLevel",
    "LogTimeFormat",
    "MaxActiveJobs",
    "MaxClients",
    "MaxClientsPerHost",
    "MaxCopies",
    "MaxEvents",
    "MaxHoldTime",
    "MaxJobs",
    "MaxJobsPerPrinter",
    "MaxJobsPerUser",
    "MaxJobTime",
    "MaxLeaseDuration",
    "MaxLogSize",
    "MaxRequestSize",
    "MaxSubscriptions",
    "MaxSubscriptionsPerJob",
    "MaxSubscriptionsPerPrinter",
    "MaxSubscriptionsPerUser",
    "MultipleOperationTimeout",
    "Order",
    "PageLogFormat",
    "Port",
    "PreserveJobFiles",
    "PreserveJobHistory",
    "ReadyPaperSizes",
    "ReloadTimeout",
    "Require",
    "RootCertDuration",
    "SSLListen",
    "SSLOptions",
    "SSLPort",
    "Satisfy",
    "ServerAdmin",
    "ServerAlias",
    "ServerName",
    "ServerTokens",
    "StrictConformance",
    "SubscriptionPrivateAccess",
    "SubscriptionPrivateValues",
    "Timeout",
    "WebInterface",
];

/// Deprecated `cupsd.conf` directives (parsed with a warning).
const CUPSD_DEPRECATED: &[(&str, &str)] = &[
    (
        "AuthClass",
        "Use `Require valid-user` or `Require user @SYSTEM`.",
    ),
    ("AuthGroupName", "Use `Require user @<group>`."),
    ("BrowseProtocols", "Use `BrowseLocalProtocols`."),
    ("FaxRetryInterval", "Use `JobRetryInterval`."),
    ("FaxRetryLimit", "Use `JobRetryLimit`."),
    ("LaunchdTimeout", "Use `IdleExitTimeout`."),
];

/// Directives that moved from `cupsd.conf` to `cups-files.conf`.
const CUPSD_MOVED: &[&str] = &[
    "AccessLog",
    "CacheDir",
    "ConfigFilePerm",
    "DataDir",
    "DocumentRoot",
    "ErrorLog",
    "FatalErrors",
    "FileDevice",
    "Group",
    "LogFilePerm",
    "PageLog",
    "PassEnv",
    "Printcap",
    "PrintcapFormat",
    "RemoteRoot",
    "RequestRoot",
    "ServerBin",
    "ServerCertificate",
    "ServerKey",
    "ServerKeychain",
    "ServerRoot",
    "SetEnv",
    "StateDir",
    "SystemGroup",
    "SystemGroupAuthKey",
    "TempDir",
    "User",
];

/// Known `cups-files.conf` directives.
const CUPSFILES_SUPPORTED: &[&str] = &[
    "AccessLog",
    "CacheDir",
    "ConfigFilePerm",
    "CreateSelfSignedCerts",
    "DataDir",
    "DocumentRoot",
    "ErrorLog",
    "FatalErrors",
    "FileDevice",
    "Group",
    "LogFileGroup",
    "LogFilePerm",
    "OAuthGroup",
    "OAuthScopes",
    "OAuthServer",
    "PageLog",
    "PassEnv",
    "PeerCred",
    "Printcap",
    "PrintcapFormat",
    "RemoteRoot",
    "RequestRoot",
    "Sandboxing",
    "ServerBin",
    "ServerKeychain",
    "ServerRoot",
    "SetEnv",
    "StateDir",
    "StripUserDomain",
    "SyncOnClose",
    "SystemGroup",
    "SystemGroupAuthKey",
    "TempDir",
    "User",
];

const CUPSFILES_DEPRECATED: &[(&str, &str)] = &[
    ("ServerCertificate", "Use `ServerKeychain` instead."),
    ("ServerKey", "Use `ServerKeychain` instead."),
];

/// Classify all directives in a `cupsd.conf` byte slice.
fn classify_cupsd_directives(bytes: &[u8], filename: &str) -> Vec<AuditedDirective> {
    let mut out = Vec::new();
    for line in ConfLines::new(bytes).flatten() {
        let name = line.name;
        let (status, note) = if let Some((_, hint)) = CUPSD_DEPRECATED
            .iter()
            .find(|(d, _)| d.eq_ignore_ascii_case(&name))
        {
            (DirectiveStatus::Deprecated, Some((*hint).to_string()))
        } else if CUPSD_MOVED.iter().any(|d| d.eq_ignore_ascii_case(&name)) {
            (
                DirectiveStatus::Moved,
                Some("Move this directive to cups-files.conf.".to_string()),
            )
        } else if CUPSD_SUPPORTED
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&name))
        {
            (DirectiveStatus::Supported, None)
        } else {
            (
                DirectiveStatus::Unknown,
                Some("Directive is unknown and ignored.".to_string()),
            )
        };
        out.push(AuditedDirective {
            file: filename.to_string(),
            line: line.linenum,
            name,
            status,
            note,
        });
    }
    out
}

/// Classify all directives in a `cups-files.conf` byte slice.
fn classify_files_directives(bytes: &[u8], filename: &str) -> Vec<AuditedDirective> {
    let mut out = Vec::new();
    for line in ConfLines::new(bytes).flatten() {
        let name = line.name;
        let (status, note) = if let Some((_, hint)) = CUPSFILES_DEPRECATED
            .iter()
            .find(|(d, _)| d.eq_ignore_ascii_case(&name))
        {
            (DirectiveStatus::Deprecated, Some((*hint).to_string()))
        } else if CUPSFILES_SUPPORTED
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&name))
        {
            (DirectiveStatus::Supported, None)
        } else {
            (
                DirectiveStatus::Unknown,
                Some("Directive is unknown and ignored.".to_string()),
            )
        };
        out.push(AuditedDirective {
            file: filename.to_string(),
            line: line.linenum,
            name,
            status,
            note,
        });
    }
    out
}

/// Audit a parsed [`Config`] for security misconfigurations and operational risks.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn audit_config(cfg: &Config) -> ConfigAuditReport {
    let mut findings = Vec::new();

    // 1. FileDevice enabled
    if let Some(pat) = &cfg.files.file_device {
        findings.push(SecurityFinding {
            severity: AuditSeverity::High,
            code: "FILE_DEVICE_ENABLED",
            message: format!(
                "FileDevice is enabled (pattern \"{pat}\"), allowing file:// device writes."
            ),
            remediation: "Set `FileDevice No` in cups-files.conf unless strictly required.".into(),
        });
    }

    // 2. Empty SystemGroup
    if cfg.files.system_group_names.is_empty() {
        findings.push(SecurityFinding {
            severity: AuditSeverity::High,
            code: "EMPTY_SYSTEM_GROUP",
            message: "No SystemGroup names are configured; @SYSTEM authorization checks cannot match any admin group.".into(),
            remediation: "Set `SystemGroup lpadmin` (or `sys root wheel`) in cups-files.conf.".into(),
        });
    }

    // 3. Running as root UID
    if cfg.files.user == 0 {
        findings.push(SecurityFinding {
            severity: AuditSeverity::High,
            code: "ROOT_WORKER_USER",
            message: "Configured worker `User` resolves to UID 0 (root).".into(),
            remediation: "Set `User lp` (non-privileged account) in cups-files.conf.".into(),
        });
    }

    // 4. Sandboxing disabled
    if cfg.files.sandboxing == Sandboxing::Off {
        findings.push(SecurityFinding {
            severity: AuditSeverity::Warning,
            code: "SANDBOXING_OFF",
            message: "Filter/backend sandboxing is disabled (`Sandboxing Off`).".into(),
            remediation: "Set `Sandboxing Strict` or `Sandboxing Relaxed` in cups-files.conf."
                .into(),
        });
    }

    // 5. Wildcard / non-loopback listeners
    let mut has_non_loopback = false;
    for l in &cfg.cupsd.listeners {
        if let ListenAddr::Tcp(sa) = l.addr {
            if sa.ip().is_unspecified() {
                has_non_loopback = true;
                findings.push(SecurityFinding {
                    severity: if l.ssl {
                        AuditSeverity::Warning
                    } else {
                        AuditSeverity::High
                    },
                    code: "WILDCARD_LISTEN",
                    message: format!(
                        "Listener binds unspecified wildcard address {sa} (ssl={}).",
                        l.ssl
                    ),
                    remediation: "Bind `Listen localhost:631` or an explicit interface IP, and use TLS (`SSLListen` / `Encryption Required`).".into(),
                });
            } else if !sa.ip().is_loopback() {
                has_non_loopback = true;
            }
        }
    }

    // 6. WebInterface exposed remotely
    if cfg.cupsd.web_interface && has_non_loopback {
        findings.push(SecurityFinding {
            severity: AuditSeverity::Warning,
            code: "REMOTE_WEB_INTERFACE",
            message: "WebInterface is enabled while listening on a non-loopback TCP address.".into(),
            remediation: "Restrict `/admin` with `Encryption Required` and explicit `Allow` rules, or set `WebInterface No`.".into(),
        });
    }

    // 7. `Satisfy Any` on Locations or Policy Limits (with auth: High; without Require: Warning, CRYPTO-04)
    for loc in &cfg.cupsd.locations {
        if loc.satisfy == Satisfy::Any {
            let requires_auth = loc.auth_level != AuthLevel::Anon || !loc.names.is_empty();
            if requires_auth {
                findings.push(SecurityFinding {
                    severity: AuditSeverity::High,
                    code: "LOCATION_SATISFY_ANY",
                    message: format!(
                        "<Location {}> uses `Satisfy Any` with authentication required, allowing host ACL matches to bypass auth.",
                        loc.path
                    ),
                    remediation: "Use `Satisfy All` (the secure default) on authenticated locations.".into(),
                });
            } else {
                findings.push(SecurityFinding {
                    severity: AuditSeverity::Warning,
                    code: "LOCATION_SATISFY_ANY_NO_REQUIRE",
                    message: format!(
                        "<Location {}> uses `Satisfy Any` without an active `Require` rule; remove `Satisfy Any` to avoid host ACL ambiguity.",
                        loc.path
                    ),
                    remediation: "Use `Satisfy All` unless an explicit `Require` rule is configured.".into(),
                });
            }
        }
    }
    for pol in &cfg.cupsd.policies {
        let mut reported_high = false;
        let mut reported_no_req = false;
        for op in &pol.ops {
            if op.loc.satisfy == Satisfy::Any {
                let requires_auth =
                    op.loc.auth_level != AuthLevel::Anon || !op.loc.names.is_empty();
                if requires_auth && !reported_high {
                    findings.push(SecurityFinding {
                        severity: AuditSeverity::High,
                        code: "POLICY_SATISFY_ANY",
                        message: format!(
                            "<Policy {}> op 0x{:04x} uses `Satisfy Any` with authentication required, allowing host ACL matches to bypass auth.",
                            pol.name, op.op
                        ),
                        remediation: "Use `Satisfy All` inside `<Policy>` `<Limit>` blocks.".into(),
                    });
                    reported_high = true;
                } else if !requires_auth && !reported_no_req {
                    findings.push(SecurityFinding {
                        severity: AuditSeverity::Warning,
                        code: "POLICY_SATISFY_ANY_NO_REQUIRE",
                        message: format!(
                            "<Policy {}> op 0x{:04x} uses `Satisfy Any` without an active `Require` rule.",
                            pol.name, op.op
                        ),
                        remediation: "Use `Satisfy All` inside `<Policy>` `<Limit>` blocks unless an explicit `Require` rule is configured.".into(),
                    });
                    reported_no_req = true;
                }
                if reported_high && reported_no_req {
                    break;
                }
            }
        }
    }

    // 8. Missing `/admin` restriction (evaluate the active first-match blocks
    //    that `authz` selects at runtime for GET and POST on `/admin`).
    let active_admin_blocks: Vec<&Location> = [limit::GET, limit::POST]
        .into_iter()
        .filter_map(|bit| active_location_for(&cfg.cupsd.locations, "/admin", bit))
        .collect();
    let admin_is_authenticated = active_admin_blocks.len() == 2
        && active_admin_blocks.iter().all(|l| {
            canonicalize_location_path(&l.path) == "/admin"
                && l.auth_level != AuthLevel::Anon
                && l.auth_type != AuthType::None
        });
    if !admin_is_authenticated {
        findings.push(SecurityFinding {
            severity: AuditSeverity::Warning,
            code: "MISSING_ADMIN_LOCATION_AUTH",
            message: "No authenticated `<Location /admin>` block covers GET/POST requests.".into(),
            remediation: "Add `<Location /admin>` with `AuthType Default` and `Require user @SYSTEM`.".into(),
        });
    }

    // 9. Remote listener without TLS on active `/admin`, `/admin/conf`, or any `@SYSTEM` location (`CRYPTO-26`)
    if has_non_loopback {
        let mut checked_paths: Vec<String> = vec!["/admin".to_string(), "/admin/conf".to_string()];
        for loc in &cfg.cupsd.locations {
            let requires_system = loc.auth_level != AuthLevel::Anon
                && loc.auth_type != AuthType::None
                && loc.names.iter().any(|n| n.eq_ignore_ascii_case("@SYSTEM"));
            if requires_system {
                let cp = canonicalize_location_path(&loc.path);
                if !checked_paths.contains(&cp) {
                    checked_paths.push(cp);
                }
            }
        }
        let mut reported_plaintext_paths: Vec<String> = Vec::new();
        for target_path in &checked_paths {
            for bit in [limit::GET, limit::POST] {
                if let Some(active) = active_location_for(&cfg.cupsd.locations, target_path, bit) {
                    let active_canon = canonicalize_location_path(&active.path);
                    let relevant = active_canon == *target_path
                        || (target_path == "/admin/conf" && active_canon == "/admin");
                    if relevant
                        && !matches!(active.encryption, Encryption::Required | Encryption::Always)
                        && !reported_plaintext_paths.contains(&active_canon)
                    {
                        reported_plaintext_paths.push(active_canon.clone());
                        findings.push(SecurityFinding {
                            severity: AuditSeverity::High,
                            code: "ADMIN_PLAINTEXT_REMOTE",
                            message: format!(
                                "`<Location {active_canon}>` does not require TLS while listening on a non-loopback address."
                            ),
                            remediation: format!(
                                "Add `Encryption Required` inside `<Location {active_canon}>`."
                            ),
                        });
                    }
                }
            }
        }
    }

    // 10. DefaultAuthType None
    if cfg.cupsd.default_auth_type == AuthType::None {
        findings.push(SecurityFinding {
            severity: AuditSeverity::High,
            code: "DEFAULT_AUTH_NONE",
            message: "`DefaultAuthType None` disables authentication for all `AuthType Default` locations.".into(),
            remediation: "Set `DefaultAuthType Basic` (or `Auto`).".into(),
        });
    }

    // 11. ServerAlias * / *. (DNS rebinding; BUG-56)
    if cfg
        .cupsd
        .server_aliases
        .iter()
        .any(|a| a.trim().trim_end_matches('.') == "*")
    {
        findings.push(SecurityFinding {
            severity: AuditSeverity::High,
            code: "WILDCARD_SERVER_ALIAS",
            message:
                "`ServerAlias *` disables Host header validation and permits DNS rebinding attacks."
                    .into(),
            remediation: "List explicit hostnames in `ServerAlias` instead of `*`.".into(),
        });
    }

    // 12. Invalid or weak TLS options (`CRYPTO-27`)
    if cfg.cupsd.tls_options.min_version > cfg.cupsd.tls_options.max_version
        || cfg.cupsd.tls_options.max_version < TlsVersion::V1_2
    {
        findings.push(SecurityFinding {
            severity: AuditSeverity::High,
            code: "INVALID_TLS_OPTIONS",
            message: format!(
                "TLS options specify invalid or unsupported version bounds (min_version={:?}, max_version={:?}).",
                cfg.cupsd.tls_options.min_version, cfg.cupsd.tls_options.max_version
            ),
            remediation: "Set `SSLOptions MinTLS1.2 DenyCBC` with a valid maximum TLS version (>= TLS 1.2) in cupsd.conf.".into(),
        });
    }
    if cfg.cupsd.tls_options.allow_rc4
        || cfg.cupsd.tls_options.allow_dh
        || cfg.cupsd.tls_options.min_version < TlsVersion::V1_2
    {
        findings.push(SecurityFinding {
            severity: AuditSeverity::Warning,
            code: "WEAK_TLS_OPTIONS",
            message: format!(
                "TLS options permit legacy protocol/ciphers (min_version={:?}, allow_rc4={}, allow_dh={}).",
                cfg.cupsd.tls_options.min_version,
                cfg.cupsd.tls_options.allow_rc4,
                cfg.cupsd.tls_options.allow_dh
            ),
            remediation: "Set `SSLOptions MinTLS1.2 DenyCBC` in cupsd.conf.".into(),
        });
    }

    // 13. Unlimited request size / MaxClients
    if cfg.cupsd.max_request_size == 0 {
        findings.push(SecurityFinding {
            severity: AuditSeverity::Info,
            code: "UNLIMITED_REQUEST_SIZE",
            message: "`MaxRequestSize 0` imposes no explicit configuration cap on request bodies.".into(),
            remediation: "Consider setting an explicit `MaxRequestSize` (e.g. `100m`) for multi-tenant deployments.".into(),
        });
    }
    if cfg.cupsd.max_clients == 0 {
        findings.push(SecurityFinding {
            severity: AuditSeverity::Warning,
            code: "UNLIMITED_CLIENTS",
            message: "`MaxClients 0` allows unbounded concurrent connections.".into(),
            remediation: "Set a bounded `MaxClients` (e.g. `100`) in cupsd.conf.".into(),
        });
    }

    // 14. AZ-01: Uncovered mutating IPP operations in `<Policy>` blocks
    for pol in &cfg.cupsd.policies {
        let missing = uncovered_mutating_ops(pol);
        if !missing.is_empty() {
            let names: Vec<&str> = missing
                .iter()
                .map(|&op| ipp_codec::ops::op::name(op))
                .collect();
            let anon_fallback = pol
                .ops
                .iter()
                .find(|o| o.op == ipp_codec::ops::op::ANY_OPERATION)
                .is_some_and(|o| o.loc.auth_level == AuthLevel::Anon);
            findings.push(SecurityFinding {
                severity: if anon_fallback {
                    AuditSeverity::High
                } else {
                    AuditSeverity::Warning
                },
                code: "POLICY_UNCOVERED_MUTATING_OPS",
                message: format!(
                    "<Policy {}> omits explicit <Limit> coverage for {} mutating IPP operation(s): {}{}.",
                    pol.name,
                    missing.len(),
                    names.join(", "),
                    if anon_fallback {
                        " (falling through to anonymous <Limit All>)"
                    } else {
                        ""
                    }
                ),
                remediation: "Add every mutating IPP operation to an explicit authenticated `<Limit>` block inside `<Policy>`.".into(),
            });
        }
    }

    // 15. SCHED-02: World-accessible ConfigFilePerm / LogFilePerm
    if (cfg.files.config_file_perm & 0o007) != 0 || (cfg.files.log_file_perm & 0o007) != 0 {
        findings.push(SecurityFinding {
            severity: AuditSeverity::High,
            code: "WORLD_ACCESSIBLE_FILE_PERM",
            message: format!(
                "ConfigFilePerm (0{:03o}) or LogFilePerm (0{:03o}) grants world-accessible permissions.",
                cfg.files.config_file_perm, cfg.files.log_file_perm
            ),
            remediation: "Set `ConfigFilePerm 0640` and `LogFilePerm 0640` (or `0600`) in cups-files.conf.".into(),
        });
    }

    // 16. CFG-02: Inert hostname/domain masks remaining in ACLs
    let has_inert_host_mask = |loc: &Location| {
        loc.allow
            .iter()
            .chain(loc.deny.iter())
            .any(|m| matches!(m, HostMask::Name(s) if !s.starts_with('@')))
    };
    if cfg.cupsd.locations.iter().any(has_inert_host_mask)
        || cfg
            .cupsd
            .policies
            .iter()
            .any(|p| p.ops.iter().any(|o| has_inert_host_mask(&o.loc)))
    {
        findings.push(SecurityFinding {
            severity: AuditSeverity::Warning,
            code: "INERT_HOSTNAME_ACL",
            message: "One or more `Allow`/`Deny` rules contain unresolved hostname or domain masks that cannot match remote peers.".into(),
            remediation: "Replace hostname/domain ACLs with explicit IP/CIDR masks, `@LOCAL`, or `@IF(name)`.".into(),
        });
    }

    ConfigAuditReport {
        directives: Vec::new(),
        findings,
        diagnostics: Vec::new(),
        ok: true,
    }
}

/// Parse and audit `cupsd.conf` (and optional `cups-files.conf`) from readers,
/// classifying every directive and collecting all diagnostics and security findings.
#[must_use]
pub fn audit_readers<R1: BufRead, R2: BufRead>(
    cupsd_reader: R1,
    cupsd_name: &str,
    files_reader: Option<(R2, &str)>,
    server_root: &str,
) -> (Config, ConfigAuditReport) {
    let resolve_group_id = |name: &str| {
        #[cfg(unix)]
        {
            sys::gid_of(name)
        }
        #[cfg(not(unix))]
        {
            let _ = name;
            None
        }
    };
    let resolve_user_id = |name: &str| {
        #[cfg(unix)]
        {
            sys::uid_of(name)
        }
        #[cfg(not(unix))]
        {
            let _ = name;
            None
        }
    };
    audit_readers_with_resolvers(
        cupsd_reader,
        cupsd_name,
        files_reader,
        server_root,
        &system_resolve_host,
        &resolve_group_id,
        &resolve_user_id,
    )
}

/// Offline/no-DNS variant of [`audit_readers`] that never invokes live DNS or
/// NSS lookups (`BUG-62`, intended for fuzzing and deterministic tests).
#[must_use]
pub fn audit_readers_no_dns<R1: BufRead, R2: BufRead>(
    cupsd_reader: R1,
    cupsd_name: &str,
    files_reader: Option<(R2, &str)>,
    server_root: &str,
) -> (Config, ConfigAuditReport) {
    audit_readers_with_resolvers(
        cupsd_reader,
        cupsd_name,
        files_reader,
        server_root,
        &no_dns_resolver,
        &|_| None,
        &|_| None,
    )
}

/// Parse and audit `cupsd.conf` (and optional `cups-files.conf`) using caller-
/// supplied hostname, group, and user resolvers (`BUG-62`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn audit_readers_with_resolvers<R1: BufRead, R2: BufRead>(
    mut cupsd_reader: R1,
    cupsd_name: &str,
    files_reader: Option<(R2, &str)>,
    server_root: &str,
    resolve_host: &dyn Fn(&str) -> Result<Vec<std::net::IpAddr>, String>,
    resolve_group: &dyn Fn(&str) -> Option<u32>,
    resolve_user: &dyn Fn(&str) -> Option<u32>,
) -> (Config, ConfigAuditReport) {
    let mut files_cfg = CupsFilesConfig::defaults();
    let mut cupsd_cfg = CupsdConfig::defaults();
    let mut diags = Diagnostics::default();
    let mut directives = Vec::new();
    let mut ok = true;

    if let Some((mut fr, fname)) = files_reader {
        let mut raw_files = Vec::new();
        if fr.read_to_end(&mut raw_files).is_ok() {
            directives.extend(classify_files_directives(&raw_files, fname));
            let mut fatal = cupsd_cfg.fatal_errors;
            if !read_cups_files_conf(
                &raw_files[..],
                fname,
                &mut files_cfg,
                server_root,
                &mut fatal,
                &mut diags,
                resolve_group,
                resolve_user,
            ) {
                ok = false;
            }
            cupsd_cfg.fatal_errors = fatal;
            diags.fatal = fatal;
        } else {
            ok = false;
        }
    }

    let mut raw_cupsd = Vec::new();
    if cupsd_reader.read_to_end(&mut raw_cupsd).is_ok() {
        directives.extend(classify_cupsd_directives(&raw_cupsd, cupsd_name));
        if !read_cupsd_conf_with_resolver(
            &raw_cupsd[..],
            cupsd_name,
            &mut cupsd_cfg,
            &mut diags,
            resolve_host,
        ) {
            ok = false;
        }
    } else {
        ok = false;
    }

    finalize_default_policy(&mut cupsd_cfg, cupsd_name, &mut diags);
    default_listeners(&mut cupsd_cfg);

    let cfg = Config {
        cupsd: cupsd_cfg,
        files: files_cfg,
    };
    let mut report = audit_config(&cfg);
    report.directives = directives;
    report.diagnostics = diags.entries;
    report.ok = ok
        && !report
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error);
    (cfg, report)
}

/// Load and audit `cups-files.conf` + `cupsd.conf` from filesystem `paths`
/// (intended directly for `cupsd --check-config`).
#[must_use]
pub fn audit_paths(paths: &Paths) -> (Config, ConfigAuditReport) {
    let server_root = paths.server_root.to_string_lossy().to_string();
    let files_name = paths.cups_files_conf.to_string_lossy().to_string();
    let cupsd_name = paths.cupsd_conf.to_string_lossy().to_string();

    let mut pre_diags = Diagnostics::default();
    let mut pre_ok = true;
    let mut fatal = FatalErrors::default();

    let files_bytes: Option<Vec<u8>> =
        match open_config_file(&paths.cups_files_conf, true, fatal, &mut pre_diags) {
            Ok(Some((mut f, files_meta))) => {
                let mut buf = Vec::new();
                if f.read_to_end(&mut buf).is_ok() {
                    // Inspect `FatalErrors` from cups-files.conf so permission checks on
                    // both files honor `FatalErrors permissions`.
                    let mut tmp_files = CupsFilesConfig::defaults();
                    let mut tmp_diags = Diagnostics::default();
                    let _ = read_cups_files_conf(
                        &buf[..],
                        &files_name,
                        &mut tmp_files,
                        &server_root,
                        &mut fatal,
                        &mut tmp_diags,
                        &|_| None,
                        &|_| None,
                    );
                    #[cfg(unix)]
                    if fatal.has(FatalErrors::PERMISSIONS) {
                        if let Some((uid, mode)) = files_meta {
                            if !crate::check_config_file_permissions(
                                &files_name,
                                uid,
                                mode,
                                crate::current_effective_uid(),
                                fatal,
                                &mut pre_diags,
                            ) {
                                pre_ok = false;
                            }
                        }
                    }
                    #[cfg(not(unix))]
                    let _ = files_meta;
                    Some(buf)
                } else {
                    pre_ok = false;
                    None
                }
            }
            Ok(None) => None,
            Err(()) => {
                pre_ok = false;
                None
            }
        };

    let mut cupsd_bytes = Vec::new();
    let cupsd_read_ok = if let Ok(Some((mut f, _))) =
        open_config_file(&paths.cupsd_conf, false, fatal, &mut pre_diags)
    {
        f.read_to_end(&mut cupsd_bytes).is_ok()
    } else {
        false
    };
    if !cupsd_read_ok {
        let cfg = Config {
            cupsd: CupsdConfig::defaults(),
            files: CupsFilesConfig::defaults(),
        };
        let mut report = audit_config(&cfg);
        report.ok = false;
        report.diagnostics = pre_diags.entries;
        return (cfg, report);
    }

    let files_arg = files_bytes
        .as_deref()
        .map(|b| (std::io::Cursor::new(b), files_name.as_str()));
    let (cfg, mut report) = audit_readers(
        std::io::Cursor::new(cupsd_bytes.as_slice()),
        &cupsd_name,
        files_arg,
        &server_root,
    );
    if !pre_diags.entries.is_empty() {
        let mut combined = pre_diags.entries;
        combined.extend(report.diagnostics);
        report.diagnostics = combined;
    }
    report.ok = pre_ok
        && report.ok
        && !report
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error);
    (cfg, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_clean_hardened_config_has_no_high_findings() {
        let cupsd = br"
LogLevel warn
Listen localhost:631
DefaultAuthType Basic
SSLOptions MinTLS1.2 DenyCBC
MaxRequestSize 64m
MaxClients 100
WebInterface Yes
<Location />
  Order allow,deny
</Location>
<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Encryption Required
  Order allow,deny
</Location>
";
        let sys_grp = if cfg!(target_os = "linux") {
            "root"
        } else {
            "wheel"
        };
        let files = format!("SystemGroup {sys_grp}\nFileDevice No\nSandboxing Strict\n");
        let (_cfg, report) = audit_readers(
            &cupsd[..],
            "cupsd.conf",
            Some((files.as_bytes(), "cups-files.conf")),
            "/etc/cups",
        );
        assert!(report.ok);
        assert!(!report.has_errors());
        assert!(!report.has_high_findings());
        assert!(!report.has_warnings());
        assert_eq!(report.directive_count(DirectiveStatus::Unknown), 0);
        assert_eq!(report.directive_count(DirectiveStatus::Deprecated), 0);
        assert_eq!(report.directive_count(DirectiveStatus::Moved), 0);
        assert!(report.directive_count(DirectiveStatus::Supported) > 10);
        let text = report.summary();
        assert!(text.contains("Config check: OK"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn audit_detects_all_security_findings_and_directive_classifications() {
        let cupsd = br"
Port 631
SSLListen *:8631
DefaultAuthType None
ServerAlias *
MaxClients 0
MaxRequestSize 0
WebInterface Yes
SSLOptions AllowRC4 AllowDH
FaxRetryInterval 60
FileDevice No
UnknownFancyDirective yes
<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Satisfy Any
  Order allow,deny
</Location>
<Policy default>
  <Limit CUPS-Add-Modify-Printer>
    AuthType Default
    Require user @SYSTEM
    Satisfy Any
    Order deny,allow
  </Limit>
</Policy>
";
        let files = br"
FileDevice Yes
Sandboxing Off
ServerCertificate /etc/cups/ssl/server.crt
BogusFilesDirective 1
";
        let (mut cfg, mut report) = audit_readers(
            &cupsd[..],
            "cupsd.conf",
            Some((&files[..], "cups-files.conf")),
            "/etc/cups",
        );
        assert!(report.has_errors());
        assert!(report.has_warnings());
        assert!(report.has_high_findings());
        assert!(report.directive_count(DirectiveStatus::Deprecated) >= 2);
        assert!(report.directive_count(DirectiveStatus::Moved) >= 1);
        assert!(report.directive_count(DirectiveStatus::Unknown) >= 2);

        let codes: Vec<&str> = report.findings.iter().map(|f| f.code).collect();
        for expected in [
            "FILE_DEVICE_ENABLED",
            "SANDBOXING_OFF",
            "WILDCARD_LISTEN",
            "REMOTE_WEB_INTERFACE",
            "LOCATION_SATISFY_ANY",
            "POLICY_SATISFY_ANY",
            "ADMIN_PLAINTEXT_REMOTE",
            "DEFAULT_AUTH_NONE",
            "WILDCARD_SERVER_ALIAS",
            "WEAK_TLS_OPTIONS",
            "UNLIMITED_REQUEST_SIZE",
            "UNLIMITED_CLIENTS",
        ] {
            assert!(
                codes.contains(&expected),
                "expected finding {expected}, got {codes:?}"
            );
        }

        let summary = report.summary();
        assert!(summary.contains("Config check: FAILED"));
        assert!(summary.contains("FILE_DEVICE_ENABLED"));
        assert!(summary.contains("[Deprecated]"));
        assert!(summary.contains("[Moved]"));
        assert!(summary.contains("[Unknown]"));

        // Also trigger EMPTY_SYSTEM_GROUP, ROOT_WORKER_USER, MISSING_ADMIN_LOCATION_AUTH, non-loopback non-wildcard IP.
        cfg.files.system_group_names.clear();
        cfg.files.user = 0;
        cfg.cupsd.locations.clear();
        cfg.cupsd.listeners = vec![crate::types::Listener {
            addr: ListenAddr::Tcp("192.0.2.5:631".parse().unwrap()),
            ssl: false,
        }];
        report = audit_config(&cfg);
        let codes2: Vec<&str> = report.findings.iter().map(|f| f.code).collect();
        assert!(codes2.contains(&"EMPTY_SYSTEM_GROUP"));
        assert!(codes2.contains(&"ROOT_WORKER_USER"));
        assert!(codes2.contains(&"MISSING_ADMIN_LOCATION_AUTH"));
        assert!(codes2.contains(&"REMOTE_WEB_INTERFACE"));

        // Also cover remaining audit_config findings in unit crate:
        // LOCATION_SATISFY_ANY_NO_REQUIRE, POLICY_SATISFY_ANY_NO_REQUIRE + break,
        // custom @SYSTEM remote plaintext, INVALID_TLS_OPTIONS, POLICY_UNCOVERED_MUTATING_OPS
        // with anon_fallback, WORLD_ACCESSIBLE_FILE_PERM, INERT_HOSTNAME_ACL, and has_warnings diag branch.
        let mut loc_no_req = Location::new("/open");
        loc_no_req.satisfy = Satisfy::Any;
        let mut loc_sys = Location::new("/printers/ops");
        loc_sys.auth_type = AuthType::Default;
        loc_sys.auth_level = AuthLevel::User;
        loc_sys.names.push("@SYSTEM".into());
        loc_sys.encryption = Encryption::IfRequested;
        loc_sys
            .deny
            .push(HostMask::parse_one("evil.example.com").unwrap());
        cfg.cupsd.locations = vec![loc_no_req, loc_sys];
        cfg.cupsd.tls_options.min_version = TlsVersion::V1_3;
        cfg.cupsd.tls_options.max_version = TlsVersion::V1_1;
        cfg.files.config_file_perm = 0o644;
        if let Some(pol) = cfg.cupsd.policies.first_mut() {
            let mut anon_any = Location::new("default");
            anon_any.satisfy = Satisfy::Any;
            pol.ops.push(crate::config::PolicyOp {
                op: u32::from(ipp_codec::ops::op::VALIDATE_JOB),
                loc: anon_any.clone(),
            });
            pol.ops.push(crate::config::PolicyOp {
                op: ipp_codec::ops::op::ANY_OPERATION,
                loc: anon_any,
            });
        }
        let rep3 = audit_config(&cfg);
        let codes3: Vec<&str> = rep3.findings.iter().map(|f| f.code).collect();
        for expected in [
            "LOCATION_SATISFY_ANY_NO_REQUIRE",
            "POLICY_SATISFY_ANY_NO_REQUIRE",
            "ADMIN_PLAINTEXT_REMOTE",
            "INVALID_TLS_OPTIONS",
            "POLICY_UNCOVERED_MUTATING_OPS",
            "WORLD_ACCESSIBLE_FILE_PERM",
            "INERT_HOSTNAME_ACL",
        ] {
            assert!(
                codes3.contains(&expected),
                "expected finding {expected}, got {codes3:?}"
            );
        }
        let warn_only = ConfigAuditReport {
            directives: Vec::new(),
            findings: Vec::new(),
            diagnostics: vec![Diagnostic {
                severity: Severity::Warn,
                file: "f".into(),
                line: 1,
                message: "warn".into(),
            }],
            ok: true,
        };
        assert!(warn_only.has_warnings());
    }

    #[test]
    fn audit_paths_existing_and_missing() {
        let dir = std::env::temp_dir().join(format!("pw-cfg-audit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let paths = Paths::resolve(Some(&dir));
        let (_cfg, missing) = audit_paths(&paths);
        assert!(!missing.ok);
        assert!(missing.has_errors());

        std::fs::write(
            &paths.cupsd_conf,
            b"LogLevel info\nListen localhost:631\n<Location /admin>\nAuthType Default\nRequire user @SYSTEM\n</Location>\n",
        )
        .unwrap();
        std::fs::write(&paths.cups_files_conf, b"FileDevice No\n").unwrap();

        let (_cfg, ok_rep) = audit_paths(&paths);
        assert!(ok_rep.ok);
        assert!(!ok_rep.has_errors());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
