//! `CupsdConfig`/`CupsFilesConfig` — the parsed configuration model with
//! defaults matching `cupsdReadConfiguration`, plus the top-level file
//! parsers ported from `read_cupsd_conf`/`read_cups_files_conf`/
//! `read_location`/`read_policy`.

use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use crate::acl::{parse_aaa_with_resolver, AaaResult, Diag, Location, Severity};
use crate::lexer::{ConfLine, ConfLines};
use crate::types::{
    limit, AccessLogLevel, AuthLevel, AuthType, BrowseProtocols, Encryption, FatalErrors, HostMask,
    ListenAddr, Listener, LogLevel, LogTimeFormat, OrderType, PeerCred, PrintcapFormat, Sandboxing,
    TlsOptions, TlsVersion,
};
use crate::vars::{coerce, parse_variable_cupsd, parse_variable_files, Typed, VarType};

/// One configuration diagnostic (what cupsd logs during parse).
#[derive(Debug, Clone)]
pub struct Diagnostic {
    /// Severity.
    pub severity: Severity,
    /// Source file.
    pub file: String,
    /// 1-based line number (0 for non-file issues).
    pub line: usize,
    /// Message text (matches upstream wording where practical).
    pub message: String,
}

/// Collects diagnostics during a parse.
#[derive(Default)]
pub struct Diagnostics {
    /// All diagnostics emitted.
    pub entries: Vec<Diagnostic>,
    /// `FatalErrors` bitmask in force (updated when the directive is read).
    pub fatal: FatalErrors,
    /// True once a fatal-class error aborted the parse.
    pub aborted: bool,
}

impl Diagnostics {
    /// Emit through the `Diag` interface for one file.
    pub fn sink<'a>(&'a mut self, file: &'a str) -> DiagSink<'a> {
        DiagSink { diags: self, file }
    }

    /// Did any Error-severity diagnostic occur?
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.entries.iter().any(|e| e.severity == Severity::Error)
    }
}

/// Per-file adapter implementing `Diag`.
pub struct DiagSink<'a> {
    diags: &'a mut Diagnostics,
    file: &'a str,
}

impl Diag for DiagSink<'_> {
    fn log(&mut self, severity: Severity, linenum: usize, msg: String) {
        self.diags.entries.push(Diagnostic {
            severity,
            file: self.file.to_string(),
            line: linenum,
            message: msg,
        });
    }
}

/// Everything parsed from `cupsd.conf` (upstream globals in conf.c).
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // flat config surface mirrors upstream cupsd
pub struct CupsdConfig {
    // Listeners
    /// `Listen`/`Port`/`SSLListen`/`SSLPort` accumulated addresses.
    pub listeners: Vec<Listener>,
    /// First non-localhost listen port (used for remote URI generation).
    pub remote_port: u16,

    // Browsing / DNS-SD
    /// `Browsing`.
    pub browsing: bool,
    /// `BrowseLocalProtocols`/`BrowseProtocols`.
    pub browse_local_protocols: BrowseProtocols,
    /// `BrowseWebIF`.
    pub browse_web_if: bool,
    /// `BrowseIPPSOnly`.
    pub browse_ipps_only: bool,
    /// `BrowseDNSSDSubTypes`.
    pub dnssd_subtypes: Option<String>,
    /// `DNSSDComputerName`.
    pub dnssd_computer_name: Option<String>,
    /// `DNSSDHostName`.
    pub dnssd_host_name: Option<String>,

    // Sharing
    /// `DefaultShared`.
    pub default_shared: bool,
    /// `DefaultPolicy` name.
    pub default_policy: Option<String>,
    /// `DefaultLanguage`.
    pub default_language: Option<String>,
    /// `DefaultPaperSize`.
    pub default_paper_size: Option<String>,
    /// `ReadyPaperSizes` list.
    pub ready_paper_sizes: Vec<String>,

    // Classification banners
    /// `Classification`.
    pub classification: Option<String>,
    /// `ClassifyOverride`.
    pub classify_override: bool,

    // Server identity
    /// `ServerName`.
    pub server_name: Option<String>,
    /// `ServerAdmin`.
    pub server_admin: Option<String>,
    /// `Server:` header built from `ServerTokens`.
    pub server_header: String,
    /// `ServerAlias` names.
    pub server_aliases: Vec<String>,
    /// `HostNameLookups`: 0=off, 1=on, 2=double.
    pub host_name_lookups: u8,

    // Logging
    /// `LogLevel`.
    pub log_level: LogLevel,
    /// `LogTimeFormat`.
    pub log_time_format: LogTimeFormat,
    /// `AccessLogLevel`.
    pub access_log_level: AccessLogLevel,
    /// `LogDebugHistory`.
    pub log_debug_history: i32,
    /// `MaxLogSize`.
    pub max_log_size: u64,
    /// `PageLogFormat`.
    pub page_log_format: Option<String>,

    // Error policy
    /// `FatalErrors` bitmask.
    pub fatal_errors: FatalErrors,
    /// `ErrorPolicy` default.
    pub error_policy: Option<String>,

    // Client limits
    /// `MaxClients`.
    pub max_clients: i32,
    /// `MaxClientsPerHost`.
    pub max_clients_per_host: i32,
    /// `MaxRequestSize`/`LimitRequestBody`.
    pub max_request_size: u64,
    /// `Timeout`.
    pub timeout: i32,
    /// `KeepAlive`.
    pub keep_alive: bool,
    /// `KeepAliveTimeout` — not a directive; cupsd derives from Timeout.
    pub keep_alive_timeout: i32,
    /// `MultipleOperationTimeout`.
    pub multiple_operation_timeout: i32,
    /// `ReloadTimeout`.
    pub reload_timeout: i32,
    /// `DirtyCleanInterval`.
    pub dirty_clean_interval: i32,

    // Jobs
    /// `AutoPurgeJobs`.
    pub job_auto_purge: bool,
    /// `MaxHoldTime`.
    pub max_hold_time: i32,
    /// `MaxJobs`.
    pub max_jobs: i32,
    /// `MaxActiveJobs`.
    pub max_active_jobs: i32,
    /// `MaxJobsPerUser`.
    pub max_jobs_per_user: i32,
    /// `MaxJobsPerPrinter`.
    pub max_jobs_per_printer: i32,
    /// `MaxCopies`.
    pub max_copies: i32,
    /// `MaxJobTime`.
    pub max_job_time: i32,
    /// `PreserveJobHistory` (seconds; `i32::MAX` = forever).
    pub preserve_job_history: i32,
    /// `PreserveJobFiles` (seconds).
    pub preserve_job_files: i32,
    /// `JobKillDelay`.
    pub job_kill_delay: i32,
    /// `JobRetryLimit` (also deprecated `FaxRetryLimit`).
    pub job_retry_limit: i32,
    /// `JobRetryInterval` (also deprecated `FaxRetryInterval`).
    pub job_retry_interval: i32,

    // Subscriptions / events
    /// `MaxSubscriptions`.
    pub max_subscriptions: i32,
    /// `MaxSubscriptionsPerJob`.
    pub max_subscriptions_per_job: i32,
    /// `MaxSubscriptionsPerPrinter`.
    pub max_subscriptions_per_printer: i32,
    /// `MaxSubscriptionsPerUser`.
    pub max_subscriptions_per_user: i32,
    /// `DefaultLeaseDuration`.
    pub default_lease_duration: i32,
    /// `MaxLeaseDuration`.
    pub max_lease_duration: i32,
    /// `MaxEvents`.
    pub max_events: i32,

    // Filters
    /// `FilterLimit`.
    pub filter_limit: i32,
    /// `FilterNice` 0-19.
    pub filter_nice: i32,

    // Misc behavior
    /// `WebInterface`.
    pub web_interface: bool,
    /// `StrictConformance`.
    pub strict_conformance: bool,
    /// `IdleExitTimeout` (on-demand mode).
    pub idle_exit_timeout: i32,
    /// `RootCertDuration`.
    pub root_cert_duration: i32,

    // Auth defaults
    /// `DefaultAuthType`.
    pub default_auth_type: AuthType,
    /// `DefaultEncryption`.
    pub default_encryption: Encryption,
    /// `GSSServiceName`.
    pub gss_service_name: Option<String>,

    // TLS
    /// `SSLOptions`.
    pub tls_options: TlsOptions,

    // Blocks
    /// `<Location>` objects incl. `<Limit>` expansions, in file order.
    pub locations: Vec<Location>,
    /// `<Policy>` objects.
    pub policies: Vec<Policy>,
}

/// A `<Policy name>` block: per-op ACLs + private attribute lists.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Policy name.
    pub name: String,
    /// Per-operation limits (op code → Location acl). `0xffffffff` =
    /// `IPP_ANY_OPERATION` (the `<Limit All>` fallback).
    pub ops: Vec<PolicyOp>,
    /// `JobPrivateAccess` list.
    pub job_access: Vec<String>,
    /// `JobPrivateValues` list.
    pub job_values: Vec<String>,
    /// `SubscriptionPrivateAccess` list.
    pub sub_access: Vec<String>,
    /// `SubscriptionPrivateValues` list.
    pub sub_values: Vec<String>,
}

/// One `<Limit op…>` inside a `<Policy>`.
#[derive(Debug, Clone)]
pub struct PolicyOp {
    /// IPP operation code (`IPP_OP_*`), or `u32::MAX` for `All`.
    pub op: u32,
    /// The ACL built by the directives inside this `<Limit>`.
    pub loc: Location,
}

/// Everything parsed from `cups-files.conf`.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // flat config surface mirrors upstream cups-files.conf
pub struct CupsFilesConfig {
    /// `AccessLog` path.
    pub access_log: Option<String>,
    /// `ErrorLog` path (None → syslog/default).
    pub error_log: Option<String>,
    /// `PageLog` path.
    pub page_log: Option<String>,
    /// `ConfigFilePerm`.
    pub config_file_perm: u32,
    /// `LogFilePerm`.
    pub log_file_perm: u32,
    /// `LogFileGroup` (resolved gid).
    pub log_file_group: Option<u32>,
    /// `ServerRoot`.
    pub server_root: Option<String>,
    /// `true` when `ServerRoot` was explicitly set in `cups-files.conf` (`BUG-115`).
    pub server_root_explicit: bool,
    /// `ServerBin`.
    pub server_bin: Option<String>,
    /// `ServerKeychain`.
    pub server_keychain: Option<String>,
    /// `true` when `ServerKeychain` was explicitly set in `cups-files.conf`
    /// (allowing callers to distinguish explicit `ServerKeychain /etc/cups/ssl`
    /// from the compiled default when `ServerRoot` differs).
    pub server_keychain_explicit: bool,
    /// `RequestRoot` (spool dir).
    pub request_root: Option<String>,
    /// `CacheDir`.
    pub cache_dir: Option<String>,
    /// `true` when `CacheDir` was explicitly set in `cups-files.conf` (`BUG-115`).
    pub cache_dir_explicit: bool,
    /// `DataDir`.
    pub data_dir: Option<String>,
    /// `DocumentRoot`.
    pub document_root: Option<String>,
    /// `StateDir`.
    pub state_dir: Option<String>,
    /// `true` when `StateDir` was explicitly set in `cups-files.conf` (`BUG-115`).
    pub state_dir_explicit: bool,
    /// `TempDir`.
    pub temp_dir: Option<String>,
    /// `Printcap` path.
    pub printcap: Option<String>,
    /// `PrintcapFormat`.
    pub printcap_format: PrintcapFormat,
    /// `RemoteRoot` username for remote auth.
    pub remote_root: Option<String>,
    /// `User` uid (resolved).
    pub user: u32,
    /// `Group` gid (resolved).
    pub group: u32,
    /// `SystemGroup` gids (resolved).
    pub system_groups: Vec<u32>,
    /// `SystemGroup` names as written (kept for diagnostics).
    pub system_group_names: Vec<String>,
    /// `SystemGroupAuthKey` (macOS).
    pub system_group_auth_key: Option<String>,
    /// `FileDevice` — `None` = off; Some(regex string) = compiled pattern.
    pub file_device: Option<String>,
    /// `PassEnv` variable names.
    pub pass_env: Vec<String>,
    /// `SetEnv` pairs.
    pub set_env: Vec<(String, String)>,
    /// `PeerCred`.
    pub peer_cred: PeerCred,
    /// `Sandboxing`.
    pub sandboxing: Sandboxing,
    /// `StripUserDomain`.
    pub strip_user_domain: bool,
    /// `SyncOnClose`.
    pub sync_on_close: bool,
    /// `CreateSelfSignedCerts`.
    pub create_self_signed_certs: bool,
    /// `OAuthServer`.
    pub oauth_server: Option<String>,
    /// `OAuthScopes`.
    pub oauth_scopes: Option<String>,
    /// `OAuthGroup` name→file map.
    pub oauth_groups: Vec<(String, String)>,
}

impl CupsdConfig {
    /// Defaults exactly as `cupsdReadConfiguration` sets them pre-parse.
    #[must_use]
    pub fn defaults() -> Self {
        Self {
            listeners: Vec::new(),
            remote_port: 0,

            browsing: true, // CUPS_DEFAULT_BROWSING=1
            browse_local_protocols: BrowseProtocols::default(),
            browse_web_if: false,
            browse_ipps_only: false,
            dnssd_subtypes: Some("_cups,_print,_universal".to_string()),
            dnssd_computer_name: None,
            dnssd_host_name: None,

            default_shared: true, // CUPS_DEFAULT_DEFAULT_SHARED=1
            default_policy: None,
            default_language: Some("en".to_string()),
            default_paper_size: None,
            ready_paper_sizes: Vec::new(),

            classification: None,
            classify_override: false,

            server_name: None,
            server_admin: None,
            server_header: format!(
                "CUPS/{}.{} IPP/2.1",
                cups_version_major(),
                cups_version_minor()
            ),
            server_aliases: Vec::new(),
            host_name_lookups: 0,

            log_level: LogLevel::Warn,
            log_time_format: LogTimeFormat::Standard,
            access_log_level: AccessLogLevel::Actions,
            log_debug_history: 200,
            max_log_size: 1024 * 1024,
            page_log_format: Some(
                concat!(
                    "%p %u %j %T %P %C %{job-billing} ",
                    "%{job-originating-host-name} %{job-name} %{media} %{sides}"
                )
                .to_string(),
            ),

            fatal_errors: FatalErrors::default(),
            error_policy: Some("stop-printer".to_string()),

            max_clients: 100,
            max_clients_per_host: 32,
            max_request_size: 0,
            timeout: 900,
            keep_alive: true,
            keep_alive_timeout: 30, // DEFAULT_KEEPALIVE
            multiple_operation_timeout: 900,
            reload_timeout: 30,
            dirty_clean_interval: 30,

            job_auto_purge: false,
            max_hold_time: 0,
            max_jobs: 500,
            max_active_jobs: 0,
            max_jobs_per_user: 0,
            max_jobs_per_printer: 0,
            max_copies: 9999,
            max_job_time: 10800,            // 3 hours default
            preserve_job_history: i32::MAX, // DEFAULT_HISTORY
            preserve_job_files: 86400,      // DEFAULT_FILES
            job_kill_delay: 300,            // DEFAULT_TIMEOUT
            job_retry_limit: 5,
            job_retry_interval: 300,

            max_subscriptions: 100,
            max_subscriptions_per_job: 0,
            max_subscriptions_per_printer: 0,
            max_subscriptions_per_user: 0,
            default_lease_duration: 86400,
            max_lease_duration: 0,
            max_events: 100,

            filter_limit: 0,
            filter_nice: 0,

            web_interface: true, // CUPS_DEFAULT_WEBIF=1 typical
            strict_conformance: false,
            idle_exit_timeout: 60,
            root_cert_duration: 300,

            default_auth_type: AuthType::Auto,
            default_encryption: Encryption::IfRequested,
            gss_service_name: Some(String::new()),

            tls_options: TlsOptions::default(),

            locations: Vec::new(),
            policies: Vec::new(),
        }
    }
}

impl CupsFilesConfig {
    /// Defaults exactly as `cupsdReadConfiguration` sets them pre-parse.
    #[must_use]
    pub fn defaults() -> Self {
        Self {
            access_log: Some("/var/log/cups/access_log".to_string()),
            error_log: Some("/var/log/cups/error_log".to_string()),
            page_log: Some("/var/log/cups/page_log".to_string()),
            config_file_perm: 0o640,
            log_file_perm: 0o640,
            log_file_group: None,
            server_root: Some("/etc/cups".to_string()),
            server_root_explicit: false,
            server_bin: Some("/usr/lib/cups".to_string()),
            server_keychain: Some("/etc/cups/ssl".to_string()),
            server_keychain_explicit: false,
            request_root: Some("/var/spool/cups".to_string()),
            cache_dir: Some("/var/cache/cups".to_string()),
            cache_dir_explicit: false,
            data_dir: Some("/usr/share/cups".to_string()),
            document_root: Some("/usr/share/cups/doc-root".to_string()),
            state_dir: Some("/run/cups".to_string()),
            state_dir_explicit: false,
            temp_dir: None,
            printcap: Some("/etc/printcap".to_string()),
            printcap_format: PrintcapFormat::Bsd,
            remote_root: Some("remroot".to_string()),
            user: 65534,
            group: 65534,
            system_groups: Vec::new(),
            system_group_names: vec![
                "sys".to_string(),
                "root".to_string(),
                "wheel".to_string(),
                "lpadmin".to_string(),
            ],
            system_group_auth_key: Some("system.print.admin".to_string()),
            file_device: None,
            pass_env: Vec::new(),
            set_env: Vec::new(),
            peer_cred: PeerCred::On,
            sandboxing: Sandboxing::Strict,
            strip_user_domain: false,
            sync_on_close: false,
            create_self_signed_certs: true,
            oauth_server: None,
            oauth_scopes: None,
            oauth_groups: Vec::new(),
        }
    }

    /// Resolve the effective TLS keychain directory for `server_root`.
    ///
    /// Honors an explicit `ServerKeychain` directive (including explicit
    /// `ServerKeychain /etc/cups/ssl` when `server_root` differs from `/etc/cups`)
    /// as well as programmatic overrides of `server_keychain`; otherwise defaults
    /// to `{server_root}/ssl`.
    #[must_use]
    pub fn effective_server_keychain(&self, server_root: &std::path::Path) -> std::path::PathBuf {
        match self.server_keychain.as_deref() {
            Some(kc)
                if !kc.is_empty()
                    && (self.server_keychain_explicit
                        || kc != "/etc/cups/ssl"
                        || server_root == std::path::Path::new("/etc/cups")) =>
            {
                std::path::PathBuf::from(kc)
            }
            _ => server_root.join("ssl"),
        }
    }
}

fn cups_version_major() -> u32 {
    2
}
fn cups_version_minor() -> u32 {
    5
}

/// Environment variables that may not be passed/set (`prohibited_env[]` plus
/// dynamic-linker, glibc, shell, interpreter, Ghostscript/OpenSSL, TLS trust/
/// downgrade, credential, and proxy injection variables; `CRYPTO-12`).
pub static PROHIBITED_ENV: &[&str] = &[
    "ALL_PROXY",
    "APPLE_LANGUAGE",
    "AUTH_DOMAIN",
    "AUTH_INFO_REQUIRED",
    "AUTH_NEGOTIATE",
    "AUTH_PASSWORD",
    "AUTH_UID",
    "AUTH_USERNAME",
    "BASH_ENV",
    "CDPATH",
    "CHARSET",
    "CLASS",
    "CLASSIFICATION",
    "CONTENT_TYPE",
    "CUPS_CA_BUNDLE",
    "CUPS_CACHEDIR",
    "CUPS_DATADIR",
    "CUPS_DOCROOT",
    "CUPS_ENCRYPTION",
    "CUPS_FILETYPE",
    "CUPS_FONTPATH",
    "CUPS_IPP_ALLOW_CLEARTEXT_AUTH",
    "CUPS_MAX_MESSAGE",
    "CUPS_REQUESTROOT",
    "CUPS_SERVER",
    "CUPS_SERVERBIN",
    "CUPS_SERVERROOT",
    "CUPS_STATEDIR",
    "CURL_HOME",
    "DEVICE_URI",
    "DYLD_FORCE_FLAT_NAMESPACE",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "ENV",
    "FINAL_CONTENT_TYPE",
    "FPATH",
    "GCONV_PATH",
    "GETCONF_DIR",
    "GLIBC_TUNABLES",
    "GS_LIB",
    "GS_OPTIONS",
    "HOME",
    "HOSTALIASES",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "IFS",
    "KRB5CCNAME",
    "KRB5_KTNAME",
    "LANG",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LOCPATH",
    "MALLOC_TRACE",
    "NLSPATH",
    "NODE_OPTIONS",
    "NO_PROXY",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "OPENSSL_MODULES",
    "PATH",
    "PERL5LIB",
    "PERL5OPT",
    "PERLLIB",
    "PPD",
    "PRESSWORK_MTLS_CA",
    "PRESSWORK_MTLS_REQUIRE",
    "PRINTER",
    "PRINTER_INFO",
    "PRINTER_LOCATION",
    "PRINTER_STATE_REASONS",
    "PROMPT_COMMAND",
    "PS4",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "RIP_CACHE",
    "RUBYLIB",
    "RUBYOPT",
    "SERVER_ADMIN",
    "SHELLOPTS",
    "SOFTWARE",
    "SSH_AUTH_SOCK",
    "SSLKEYLOGFILE",
    "SSL_CERT_DIR",
    "SSL_CERT_FILE",
    "TMPDIR",
    "USER",
    "YINDLE_MTLS_CA",
    "YINDLE_MTLS_REQUIRE",
    "ZDOTDIR",
];

/// Case-insensitive prefixes blocked by [`is_prohibited_env`] (`CRYPTO-12`).
const PROHIBITED_ENV_PREFIXES: &[&[u8]] = &[
    b"LD_",
    b"DYLD_",
    b"BASH_FUNC_",
    b"OPENSSL_",
    b"YINDLE_MTLS_",
    b"PRESSWORK_MTLS_",
    b"YINDLE_REQUIRE_",
];

/// Returns `true` if `name` is a prohibited environment variable that must
/// never be passed through `PassEnv` or set via `SetEnv` (case-insensitive,
/// also rejecting any `LD_*`, `DYLD_*`, `BASH_FUNC_*`, `OPENSSL_*`,
/// `YINDLE_MTLS_*`, `PRESSWORK_MTLS_*`, and `YINDLE_REQUIRE_*` variables).
#[must_use]
pub fn is_prohibited_env(name: &str) -> bool {
    let bytes = name.as_bytes();
    for prefix in PROHIBITED_ENV_PREFIXES {
        if bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return true;
        }
    }
    PROHIBITED_ENV.iter().any(|p| p.eq_ignore_ascii_case(name))
}

/// Returns `true` if `name` is a strict POSIX environment variable identifier
/// (`[A-Za-z_][A-Za-z0-9_]*`), rejecting `=`, `\0`, whitespace, control bytes,
/// leading digits, and non-ASCII characters (`CRYPTO-12`).
#[must_use]
pub fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Parse `cups-files.conf` — port of `read_cups_files_conf`.
///
/// `resolve_user`/`resolve_group` resolve names→ids; tests inject fakes.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn read_cups_files_conf<R: BufRead>(
    r: R,
    filename: &str,
    cfg: &mut CupsFilesConfig,
    server_root: &str,
    fatal: &mut FatalErrors,
    diags: &mut Diagnostics,
    resolve_group: &dyn Fn(&str) -> Option<u32>,
    resolve_user: &dyn Fn(&str) -> Option<u32>,
) -> bool {
    let sink_file = filename.to_string();
    let mut lines = ConfLines::new(r);
    let mut ok = true;
    let mut saw_system_group = false;

    macro_rules! err {
        ($line:expr, $($f:tt)*) => {{
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: sink_file.clone(),
                line: $line,
                message: format!($($f)*),
            });
        }};
    }
    macro_rules! info {
        ($line:expr, $($f:tt)*) => {{
            diags.entries.push(Diagnostic {
                severity: Severity::Info,
                file: sink_file.clone(),
                line: $line,
                message: format!($($f)*),
            });
        }};
    }
    macro_rules! warn {
        ($line:expr, $($f:tt)*) => {{
            diags.entries.push(Diagnostic {
                severity: Severity::Warn,
                file: sink_file.clone(),
                line: $line,
                message: format!($($f)*),
            });
        }};
    }
    macro_rules! fatal_if {
        ($mask:expr) => {
            if fatal.has($mask) {
                return false;
            }
        };
    }
    let _ = &sink_file;

    for line in lines.by_ref() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                err!(0, "I/O error reading {}: {}", filename, e);
                return false;
            }
        };
        let name = line.name.as_str();
        let value = line.value.as_deref();
        let ln = line.linenum;

        if name.eq_ignore_ascii_case("FatalErrors") {
            let (f, bad) = FatalErrors::parse(value);
            for b in bad {
                err!(ln, "Unknown FatalErrors kind \"{}\" ignored.", b);
            }
            *fatal = f;
        } else if name.eq_ignore_ascii_case("FileDevice") {
            let Some(v) = value else {
                err!(
                    ln,
                    "Missing value for FileDevice on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            if matches!(v.to_ascii_lowercase().as_str(), "false" | "no" | "off") {
                cfg.file_device = None;
            } else {
                let pat = if matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "yes") {
                    "^/dev/tty[A-Za-z0-9._]+$".to_string()
                } else if v.starts_with('^') {
                    v.to_string()
                } else {
                    err!(
                        ln,
                        "Unsupported FileDevice \"{}\" on line {} of {}.",
                        v,
                        ln,
                        filename
                    );
                    fatal_if!(FatalErrors::CONFIG);
                    cfg.file_device = None;
                    continue;
                };
                cfg.file_device = Some(pat);
            }
        } else if name.eq_ignore_ascii_case("Group") {
            let Some(v) = value else {
                err!(
                    ln,
                    "Missing value for Group on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                match v.parse::<u32>() {
                    Ok(gid) if gid != u32::MAX => cfg.group = gid,
                    _ => {
                        err!(
                            ln,
                            "Invalid numeric Group \"{}\" on line {} of {}.",
                            v,
                            ln,
                            filename
                        );
                        fatal_if!(FatalErrors::CONFIG);
                    }
                }
            } else if let Some(gid) = resolve_group(v) {
                if gid == u32::MAX {
                    err!(
                        ln,
                        "Invalid Group \"{}\" (GID=u32::MAX) on line {} of {}.",
                        v,
                        ln,
                        filename
                    );
                    fatal_if!(FatalErrors::CONFIG);
                } else {
                    cfg.group = gid;
                }
            } else {
                err!(
                    ln,
                    "Unknown Group \"{}\" on line {} of {}.",
                    v,
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
            }
        } else if name.eq_ignore_ascii_case("LogFileGroup") {
            let Some(v) = value else {
                err!(
                    ln,
                    "Missing value for LogFileGroup on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                match v.parse::<u32>() {
                    Ok(gid) if gid != u32::MAX => cfg.log_file_group = Some(gid),
                    _ => {
                        err!(
                            ln,
                            "Invalid numeric LogFileGroup \"{}\" on line {} of {}.",
                            v,
                            ln,
                            filename
                        );
                        fatal_if!(FatalErrors::CONFIG);
                    }
                }
            } else if let Some(gid) = resolve_group(v) {
                if gid == u32::MAX {
                    err!(
                        ln,
                        "Invalid LogFileGroup \"{}\" (GID=u32::MAX) on line {} of {}.",
                        v,
                        ln,
                        filename
                    );
                    fatal_if!(FatalErrors::CONFIG);
                } else {
                    cfg.log_file_group = Some(gid);
                }
            } else {
                err!(
                    ln,
                    "Unknown LogFileGroup \"{}\" on line {} of {}.",
                    v,
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
            }
        } else if name.eq_ignore_ascii_case("OAuthGroup") {
            let Some(v) = value else {
                err!(
                    ln,
                    "Missing value for OAuthGroup on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            let mut parts = v.splitn(2, char::is_whitespace);
            let gname = parts.next().unwrap_or("");
            let file = parts.next().unwrap_or("").trim_start();
            let joined = if file.starts_with('/') {
                file.to_string()
            } else {
                format!("{server_root}/{file}")
            };
            if !file.is_empty() && std::path::Path::new(&joined).exists() {
                cfg.oauth_groups.push((gname.to_string(), joined));
            } else {
                err!(
                    ln,
                    "Unable to read OAuthGroup file \"{}\" on line {} of {}.",
                    joined,
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
            }
        } else if name.eq_ignore_ascii_case("PassEnv") {
            let Some(v) = value else {
                err!(
                    ln,
                    "Missing value for PassEnv on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            let mut saw_var = false;
            for var in v.split(|c: char| c.is_whitespace() || c == ',') {
                if var.is_empty() {
                    continue;
                }
                saw_var = true;
                if is_prohibited_env(var) {
                    err!(
                        ln,
                        "Environment variable \"{}\" cannot be passed through on line {} of {}.",
                        var,
                        ln,
                        filename
                    );
                    fatal_if!(FatalErrors::CONFIG);
                } else if !is_valid_env_name(var) {
                    err!(
                        ln,
                        "Invalid environment variable name \"{}\" for PassEnv on line {} of {}.",
                        var,
                        ln,
                        filename
                    );
                    fatal_if!(FatalErrors::CONFIG);
                } else {
                    cfg.pass_env.push(var.to_string());
                }
            }
            if !saw_var {
                err!(
                    ln,
                    "Missing value for PassEnv on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
            }
        } else if name.eq_ignore_ascii_case("PeerCred") {
            let Some(v) = value else {
                err!(
                    ln,
                    "Missing value for PeerCred on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            match v.to_ascii_lowercase().as_str() {
                "off" => cfg.peer_cred = PeerCred::Off,
                "on" => cfg.peer_cred = PeerCred::On,
                "root-only" => cfg.peer_cred = PeerCred::RootOnly,
                v => {
                    err!(
                        ln,
                        "Unknown PeerCred \"{}\" on line {} of {}.",
                        v,
                        ln,
                        filename
                    );
                    fatal_if!(FatalErrors::CONFIG);
                }
            }
        } else if name.eq_ignore_ascii_case("PrintcapFormat") {
            let Some(v) = value else {
                err!(
                    ln,
                    "Missing value for PrintcapFormat on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            match v.to_ascii_lowercase().as_str() {
                "bsd" => cfg.printcap_format = PrintcapFormat::Bsd,
                "plist" => cfg.printcap_format = PrintcapFormat::Plist,
                "solaris" => cfg.printcap_format = PrintcapFormat::Solaris,
                v => {
                    err!(
                        ln,
                        "Unknown PrintcapFormat \"{}\" on line {} of {}.",
                        v,
                        ln,
                        filename
                    );
                    fatal_if!(FatalErrors::CONFIG);
                }
            }
        } else if name.eq_ignore_ascii_case("Sandboxing") {
            let Some(v) = value else {
                err!(
                    ln,
                    "Missing value for Sandboxing on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            match v.to_ascii_lowercase().as_str() {
                "off" => cfg.sandboxing = Sandboxing::Off,
                "relaxed" => cfg.sandboxing = Sandboxing::Relaxed,
                "strict" => cfg.sandboxing = Sandboxing::Strict,
                v => {
                    err!(
                        ln,
                        "Unknown Sandboxing \"{}\" on line {} of {}.",
                        v,
                        ln,
                        filename
                    );
                    fatal_if!(FatalErrors::CONFIG);
                }
            }
        } else if name.eq_ignore_ascii_case("SetEnv") {
            let Some(v) = value else {
                err!(
                    ln,
                    "Missing value for SetEnv directive on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            let mut parts = v.splitn(2, char::is_whitespace);
            let env_name = parts.next().unwrap_or("");
            let env_val = parts.next().map_or("", str::trim_start);
            if env_val.is_empty() {
                err!(
                    ln,
                    "Missing value for SetEnv directive on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
            } else if is_prohibited_env(env_name) {
                err!(
                    ln,
                    "Environment variable \"{}\" cannot be set on line {} of {}.",
                    env_name,
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
            } else if !is_valid_env_name(env_name) {
                err!(
                    ln,
                    "Invalid environment variable name \"{}\" for SetEnv on line {} of {}.",
                    env_name,
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
            } else if env_val.contains('\0') {
                err!(
                    ln,
                    "Environment variable \"{}\" value contains NUL on line {} of {}.",
                    env_name,
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
            } else {
                cfg.set_env
                    .push((env_name.to_string(), env_val.to_string()));
            }
        } else if name.eq_ignore_ascii_case("SystemGroup") {
            let Some(v) = value else {
                err!(
                    ln,
                    "Missing value for SystemGroup on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            let groups = split_groups(v);
            if groups.is_empty() {
                err!(
                    ln,
                    "Missing value for SystemGroup on line {} of {}.",
                    ln,
                    filename
                );
                fatal_if!(FatalErrors::CONFIG);
                continue;
            }
            if !saw_system_group {
                cfg.system_groups.clear();
                cfg.system_group_names.clear();
                saw_system_group = true;
            }
            for gname in groups {
                if let Some(gid) = resolve_group(&gname) {
                    cfg.system_groups.push(gid);
                    cfg.system_group_names.push(gname);
                } else {
                    // Warn and keep the name: the group may exist on the
                    // deployment host but not on the host validating this
                    // config (fresh install, container, CI), and runtime
                    // `@SYSTEM` checks match by group *name* against live
                    // membership, so the name is still the correct datum.
                    // Failing here made the shipped default config
                    // (`SystemGroup lpadmin`) unvalidatable anywhere the
                    // group does not exist yet, and the dropped name then
                    // misreported as EMPTY_SYSTEM_GROUP in the audit.
                    // An unresolvable name still matches nobody, so this
                    // stays fail-closed.
                    warn!(
                        ln,
                        "Unknown SystemGroup \"{}\" on line {} of {}; keeping the name for @SYSTEM checks.",
                        gname,
                        ln,
                        filename
                    );
                    cfg.system_group_names.push(gname);
                }
            }
        } else if name.eq_ignore_ascii_case("User") {
            let Some(v) = value else {
                err!(ln, "Missing value for User on line {} of {}.", ln, filename);
                fatal_if!(FatalErrors::CONFIG);
                continue;
            };
            if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                match v.parse::<u32>() {
                    Ok(0) => {
                        err!(ln, "Will not use User 0 as specified on line {} of {} for security reasons.  You must use a non-privileged account instead.", ln, filename);
                        fatal_if!(FatalErrors::CONFIG);
                    }
                    Ok(uid) if uid != u32::MAX => {
                        cfg.user = uid;
                    }
                    _ => {
                        err!(
                            ln,
                            "Invalid numeric User \"{}\" on line {} of {}.",
                            v,
                            ln,
                            filename
                        );
                        fatal_if!(FatalErrors::CONFIG);
                    }
                }
            } else if let Some(uid) = resolve_user(v) {
                if uid == 0 {
                    err!(ln, "Will not use User {} (UID=0) as specified on line {} of {} for security reasons.  You must use a non-privileged account instead.", v, ln, filename);
                    fatal_if!(FatalErrors::CONFIG);
                } else if uid == u32::MAX {
                    err!(
                        ln,
                        "Invalid User \"{}\" (UID=u32::MAX) on line {} of {}.",
                        v,
                        ln,
                        filename
                    );
                    fatal_if!(FatalErrors::CONFIG);
                } else {
                    cfg.user = uid;
                }
            } else {
                err!(ln, "Unknown User \"{}\" on line {} of {}.", v, ln, filename);
                fatal_if!(FatalErrors::CONFIG);
            }
        } else if name.eq_ignore_ascii_case("ServerCertificate")
            || name.eq_ignore_ascii_case("ServerKey")
        {
            info!(ln, "The \"{}\" directive on line {} of {} is deprecated and ignored (use ServerKeychain instead); this will become an error in a future release.", name, ln, filename);
        } else {
            let mut sink = diags.sink(filename);
            match parse_variable_files(cfg, server_root, name, value, ln, filename, &mut sink) {
                Ok(true) => {}
                Ok(false) => {
                    if fatal.has(FatalErrors::UNKNOWN) {
                        return false;
                    }
                }
                Err(()) => {
                    if fatal.has(FatalErrors::CONFIG) {
                        return false;
                    }
                }
            }
        }
    }
    let _ = ok;
    ok = true;
    ok
}

/// Split `SystemGroup` list honoring quotes (port of `parse_groups`).
fn split_groups(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != q {
                j += 1;
            }
            out.push(value[start..j].to_string());
            i = j + usize::from(j < bytes.len());
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push(value[start..i].to_string());
        }
    }
    out
}

/// System DNS hostname resolver used by [`read_cupsd_conf`].
pub(crate) fn system_resolve_host(host: &str) -> Result<Vec<IpAddr>, String> {
    let iter = (host, 0u16)
        .to_socket_addrs()
        .map_err(|_| format!("Hostname lookup for \"{host}\" failed"))?;
    let mut out = Vec::new();
    for sa in iter {
        let ip = sa.ip();
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        return Err(format!(
            "Hostname lookup for \"{host}\" returned no addresses"
        ));
    }
    Ok(out)
}

/// Offline/no-DNS hostname resolver for fuzzing and deterministic tests (`BUG-62`).
///
/// Resolves `"localhost"` (case-insensitive) to loopback addresses without
/// touching system DNS/NSS, and rejects all other hostnames immediately.
/// Literal IP addresses are parsed directly without invoking the resolver.
pub fn no_dns_resolver(host: &str) -> Result<Vec<IpAddr>, String> {
    if host.eq_ignore_ascii_case("localhost") {
        Ok(vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ])
    } else {
        Err(format!(
            "Hostname lookup disabled (no-DNS mode) for \"{host}\""
        ))
    }
}

/// Parse `cupsd.conf` — port of `read_cupsd_conf`.
pub fn read_cupsd_conf<R: BufRead>(
    r: R,
    filename: &str,
    cfg: &mut CupsdConfig,
    diags: &mut Diagnostics,
) -> bool {
    read_cupsd_conf_with_resolver(r, filename, cfg, diags, &system_resolve_host)
}

/// Parse `cupsd.conf` without performing any live DNS queries (`BUG-62`).
///
/// Intended for fuzzing and offline validation; resolves literal IPs and
/// `localhost` offline and rejects arbitrary hostnames immediately.
pub fn read_cupsd_conf_no_dns<R: BufRead>(
    r: R,
    filename: &str,
    cfg: &mut CupsdConfig,
    diags: &mut Diagnostics,
) -> bool {
    read_cupsd_conf_with_resolver(r, filename, cfg, diags, &no_dns_resolver)
}

/// Parse `cupsd.conf` using a caller-supplied hostname resolver (`BUG-62`).
#[allow(clippy::too_many_lines)]
pub fn read_cupsd_conf_with_resolver<R: BufRead>(
    r: R,
    filename: &str,
    cfg: &mut CupsdConfig,
    diags: &mut Diagnostics,
    resolve_host: &dyn Fn(&str) -> Result<Vec<IpAddr>, String>,
) -> bool {
    /// Directives that belong in cups-files.conf — warn when found here.
    const MOVED: &[&str] = &[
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
    let mut lines = ConfLines::new(r);
    let fatal = cfg.fatal_errors;

    macro_rules! err {
        ($ln:expr, $($f:tt)*) => {{
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: filename.to_string(),
                line: $ln,
                message: format!($($f)*),
            });
        }};
    }
    macro_rules! warn {
        ($ln:expr, $($f:tt)*) => {{
            diags.entries.push(Diagnostic {
                severity: Severity::Warn,
                file: filename.to_string(),
                line: $ln,
                message: format!($($f)*),
            });
        }};
    }
    macro_rules! info {
        ($ln:expr, $($f:tt)*) => {{
            diags.entries.push(Diagnostic {
                severity: Severity::Info,
                file: filename.to_string(),
                line: $ln,
                message: format!($($f)*),
            });
        }};
    }
    macro_rules! fatal_cfg {
        () => {
            if fatal.has(FatalErrors::CONFIG) {
                return false;
            }
        };
    }

    while let Some(line) = lines.next() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                err!(0, "I/O error reading {}: {}", filename, e);
                return false;
            }
        };
        let name = line.name.as_str();
        let ln = line.linenum;

        if name.eq_ignore_ascii_case("<Location") || name.eq_ignore_ascii_case("<Location>") {
            let Some(path) = line.value.clone() else {
                err!(
                    ln,
                    "Missing or malformed <Location> directive on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            if !read_location(&mut lines, cfg, &path, ln, filename, diags, resolve_host) {
                return false;
            }
        } else if name.eq_ignore_ascii_case("<Policy") || name.eq_ignore_ascii_case("<Policy>") {
            let Some(pname) = line.value.clone() else {
                err!(
                    ln,
                    "Missing or malformed <Policy> directive on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            if !read_policy(&mut lines, cfg, &pname, ln, filename, diags, resolve_host) {
                return false;
            }
        } else if name.eq_ignore_ascii_case("FaxRetryInterval") {
            warn!(
                ln,
                "FaxRetryInterval is deprecated; use JobRetryInterval on line {} of {}.",
                ln,
                filename
            );
            let mut sink = diags.sink(filename);
            match coerce(
                name,
                VarType::Time,
                line.value.as_deref(),
                ln,
                filename,
                &mut sink,
            ) {
                Ok(Typed::Time(n)) => {
                    cfg.job_retry_interval = i32::try_from(n).unwrap_or(i32::MAX);
                }
                _ => {
                    fatal_cfg!();
                }
            }
        } else if name.eq_ignore_ascii_case("FaxRetryLimit") {
            warn!(
                ln,
                "FaxRetryLimit is deprecated; use JobRetryLimit on line {} of {}.", ln, filename
            );
            let mut sink = diags.sink(filename);
            match coerce(
                name,
                VarType::Integer,
                line.value.as_deref(),
                ln,
                filename,
                &mut sink,
            ) {
                Ok(Typed::Int(n)) => {
                    cfg.job_retry_limit = i32::try_from(n).unwrap_or(i32::MAX);
                }
                _ => {
                    fatal_cfg!();
                }
            }
        } else if name.eq_ignore_ascii_case("SSLOptions") {
            if !parse_ssl_options(&line, &mut cfg.tls_options, fatal, filename, diags) {
                return false;
            }
        } else if name.eq_ignore_ascii_case("Port")
            || name.eq_ignore_ascii_case("Listen")
            || name.eq_ignore_ascii_case("SSLPort")
            || name.eq_ignore_ascii_case("SSLListen")
        {
            let Some(v) = line.value.as_deref() else {
                err!(
                    ln,
                    "Missing value for {} on line {} of {}.",
                    name,
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            let ssl =
                name.eq_ignore_ascii_case("SSLPort") || name.eq_ignore_ascii_case("SSLListen");
            if !add_listeners(cfg, v, ssl, ln, filename, diags, resolve_host) {
                return false;
            }
        } else if name.eq_ignore_ascii_case("BrowseProtocols")
            || name.eq_ignore_ascii_case("BrowseLocalProtocols")
        {
            match line.value.as_deref() {
                Some(v) => match BrowseProtocols::parse(v) {
                    Ok(p) => cfg.browse_local_protocols = p,
                    Err(bad) => {
                        err!(
                            ln,
                            "Unknown browse protocol \"{}\" on line {} of {}.",
                            bad,
                            ln,
                            filename
                        );
                        fatal_cfg!();
                    }
                },
                None => {
                    cfg.browse_local_protocols = BrowseProtocols(0);
                }
            }
        } else if name.eq_ignore_ascii_case("DefaultAuthType") {
            let Some(v) = line.value.as_deref() else {
                err!(
                    ln,
                    "Missing value for DefaultAuthType directive on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            let t = if v.eq_ignore_ascii_case("none") {
                Some(AuthType::None)
            } else if v.eq_ignore_ascii_case("basic") {
                Some(AuthType::Basic)
            } else if v.eq_ignore_ascii_case("bearer") {
                Some(AuthType::Bearer)
            } else if v.eq_ignore_ascii_case("negotiate") {
                Some(AuthType::Negotiate)
            } else if v.eq_ignore_ascii_case("auto") {
                Some(AuthType::Auto)
            } else {
                None
            };
            if let Some(t) = t {
                cfg.default_auth_type = t;
            } else {
                err!(
                    ln,
                    "Unknown default authorization type {} on line {} of {}.",
                    v,
                    ln,
                    filename
                );
                fatal_cfg!();
            }
        } else if name.eq_ignore_ascii_case("DefaultEncryption") {
            let v = line.value.as_deref();
            match v {
                None => {
                    err!(
                        ln,
                        "Missing value for DefaultEncryption directive on line {} of {}.",
                        ln,
                        filename
                    );
                    fatal_cfg!();
                }
                Some(v) if v.eq_ignore_ascii_case("never") => {
                    cfg.default_encryption = Encryption::Never;
                }
                Some(v) if v.eq_ignore_ascii_case("required") => {
                    cfg.default_encryption = Encryption::Required;
                }
                Some(v) if v.eq_ignore_ascii_case("ifrequested") => {
                    cfg.default_encryption = Encryption::IfRequested;
                }
                Some(v) => {
                    err!(
                        ln,
                        "Unknown default encryption {} on line {} of {}.",
                        v,
                        ln,
                        filename
                    );
                    fatal_cfg!();
                }
            }
        } else if name.eq_ignore_ascii_case("HostNameLookups") {
            let Some(v) = line.value.as_deref() else {
                err!(
                    ln,
                    "Missing value for HostNameLookups on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            if matches!(v.to_ascii_lowercase().as_str(), "off" | "no" | "false") {
                cfg.host_name_lookups = 0;
            } else if matches!(v.to_ascii_lowercase().as_str(), "on" | "yes" | "true") {
                cfg.host_name_lookups = 1;
            } else if v.eq_ignore_ascii_case("double") {
                cfg.host_name_lookups = 2;
            } else {
                warn!(
                    ln,
                    "Unknown HostNameLookups {} on line {} of {}.", v, ln, filename
                );
            }
        } else if name.eq_ignore_ascii_case("AccessLogLevel") {
            let Some(v) = line.value.as_deref() else {
                err!(
                    ln,
                    "Missing value for AccessLogLevel on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            match v.to_ascii_lowercase().as_str() {
                "all" => cfg.access_log_level = AccessLogLevel::All,
                "actions" => cfg.access_log_level = AccessLogLevel::Actions,
                "config" => cfg.access_log_level = AccessLogLevel::Config,
                "none" => cfg.access_log_level = AccessLogLevel::None,
                v => warn!(
                    ln,
                    "Unknown AccessLogLevel {} on line {} of {}.", v, ln, filename
                ),
            }
        } else if name.eq_ignore_ascii_case("LogLevel") {
            let Some(v) = line.value.as_deref() else {
                err!(
                    ln,
                    "Missing value for LogLevel on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            match LogLevel::parse(v) {
                Some(l) => cfg.log_level = l,
                None => warn!(ln, "Unknown LogLevel {} on line {} of {}.", v, ln, filename),
            }
        } else if name.eq_ignore_ascii_case("LogTimeFormat") {
            let Some(v) = line.value.as_deref() else {
                err!(
                    ln,
                    "Missing value for LogTimeFormat on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            match v.to_ascii_lowercase().as_str() {
                "standard" => cfg.log_time_format = LogTimeFormat::Standard,
                "usecs" => cfg.log_time_format = LogTimeFormat::Usecs,
                v => warn!(
                    ln,
                    "Unknown LogTimeFormat {} on line {} of {}.", v, ln, filename
                ),
            }
        } else if name.eq_ignore_ascii_case("ReadyPaperSizes") {
            let Some(v) = line.value.as_deref() else {
                err!(
                    ln,
                    "Missing value for ReadyPaperSizes on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            cfg.ready_paper_sizes.extend(
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            );
        } else if name.eq_ignore_ascii_case("ServerTokens") {
            let Some(v) = line.value.as_deref() else {
                err!(
                    ln,
                    "Missing value for ServerTokens on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            if v.eq_ignore_ascii_case("ProductOnly") {
                cfg.server_header = "CUPS IPP".to_string();
            } else if v.eq_ignore_ascii_case("Major") {
                cfg.server_header = format!("CUPS/{} IPP/2", cups_version_major());
            } else if v.eq_ignore_ascii_case("Minor") {
                cfg.server_header = format!(
                    "CUPS/{}.{} IPP/2.1",
                    cups_version_major(),
                    cups_version_minor()
                );
            } else if v.eq_ignore_ascii_case("Minimal") {
                cfg.server_header = format!(
                    "CUPS/{}.{}-rust IPP/2.1",
                    cups_version_major(),
                    cups_version_minor()
                );
            } else if v.eq_ignore_ascii_case("OS") {
                cfg.server_header = format!(
                    "CUPS/{}.{}-rust ({} {}) IPP/2.1",
                    cups_version_major(),
                    cups_version_minor(),
                    std::env::consts::OS,
                    "kernel"
                );
            } else if v.eq_ignore_ascii_case("Full") {
                cfg.server_header = format!(
                    "CUPS/{}.{}-rust ({} {}; {}) IPP/2.1",
                    cups_version_major(),
                    cups_version_minor(),
                    std::env::consts::OS,
                    "kernel",
                    std::env::consts::ARCH
                );
            } else if v.eq_ignore_ascii_case("None") {
                cfg.server_header = String::new();
            } else {
                warn!(
                    ln,
                    "Unknown ServerTokens {} on line {} of {}.", v, ln, filename
                );
            }
        } else if name.eq_ignore_ascii_case("ServerAlias") {
            let Some(v) = line.value.as_deref() else {
                err!(
                    ln,
                    "Missing value for ServerAlias on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            for a in v.split(|c: char| c.is_whitespace() || c == ',') {
                if !a.is_empty() {
                    add_alias(&mut cfg.server_aliases, a);
                }
            }
        } else if name.eq_ignore_ascii_case("FilterNice") {
            let Some(v) = line.value.as_deref() else {
                err!(
                    ln,
                    "Missing value for FilterNice on line {} of {}.",
                    ln,
                    filename
                );
                fatal_cfg!();
                continue;
            };
            match v.parse::<i64>() {
                Ok(n) if (0..=19).contains(&n) => {
                    cfg.filter_nice = i32::try_from(n).unwrap_or(19);
                }
                _ => {
                    err!(ln, "The directive FilterNice accepts values 0 to 19.");
                    fatal_cfg!();
                }
            }
        } else if MOVED.iter().any(|d| d.eq_ignore_ascii_case(name)) {
            info!(
                ln,
                "Please move \"{}\" on line {} of {} to the {} file; this will become an error in a future release.",
                name,
                ln,
                filename,
                "cups-files.conf"
            );
        } else {
            let value = line.value.as_deref();
            let mut sink = diags.sink(filename);
            match parse_variable_cupsd(cfg, name, value, ln, filename, &mut sink) {
                Ok(false) => {
                    // Unknown directive — fatal only if UNKNOWN bit set.
                    if fatal.has(FatalErrors::UNKNOWN) {
                        return false;
                    }
                }
                Ok(true) => {}
                Err(()) => {
                    fatal_cfg!();
                }
            }
        }
    }
    // Apply the final `DefaultEncryption` uniformly to all `<Location>` and
    // `<Policy><Limit>` blocks that did not specify an explicit `Encryption`
    // directive, regardless of file order.
    for loc in &mut cfg.locations {
        if !loc.explicit_encryption {
            loc.encryption = cfg.default_encryption;
        }
    }
    for pol in &mut cfg.policies {
        apply_default_encryption_to_policy(pol, cfg.default_encryption);
    }
    true
}

/// Apply `default_enc` to every `<Policy><Limit>` location without an explicit
/// `Encryption` directive.
pub(crate) fn apply_default_encryption_to_policy(pol: &mut Policy, default_enc: Encryption) {
    for op in &mut pol.ops {
        if !op.loc.explicit_encryption {
            op.loc.encryption = default_enc;
        }
    }
}

/// Validate `DefaultPolicy` existence and synthesize the built-in `"default"`
/// policy when absent (shared between [`crate::load`] and [`crate::audit_readers`];
/// `BUG-56`).
pub(crate) fn finalize_default_policy(
    cupsd: &mut CupsdConfig,
    cupsd_filename: &str,
    diags: &mut Diagnostics,
) {
    let dp_ok = cupsd
        .default_policy
        .as_deref()
        .is_some_and(|name| cupsd.policies.iter().any(|p| p.name == name));
    if !dp_ok {
        if let Some(name) = &cupsd.default_policy {
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: cupsd_filename.to_string(),
                line: 0,
                message: format!("Default policy \"{name}\" not found."),
            });
        }
        if !cupsd.policies.iter().any(|p| p.name == "default") {
            let mut pol = default_policy();
            apply_default_encryption_to_policy(&mut pol, cupsd.default_encryption);
            cupsd.policies.push(pol);
        }
        cupsd.default_policy = Some("default".to_string());
    }
}

/// Canonicalize a `<Location>` path for duplicate detection and audit matching,
/// resolving `.` and `..` dot-segments lexically (`BUG-56`).
pub(crate) fn canonicalize_location_path(path: &str) -> String {
    let without_query = path.split_once(['?', '#']).map_or(path, |(p, _)| p);
    if !without_query.starts_with('/') {
        return without_query.to_string();
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in without_query.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Add a `ServerAlias` honoring `*`/case folding like `cupsdAddAlias`.
fn add_alias(aliases: &mut Vec<String>, name: &str) {
    // cupsd stores aliases lowercase, "*" allowed.
    let n = name.to_ascii_lowercase();
    if !aliases.contains(&n) {
        aliases.push(n);
    }
}

/// Parse `SSLOptions` values (port of the inline block in conf.c) and validate
/// protocol version bounds (`CRYPTO-27`).
///
/// Returns `false` if an invalid version range triggers `FatalErrors::CONFIG`.
fn parse_ssl_options(
    line: &ConfLine,
    opts: &mut TlsOptions,
    fatal: FatalErrors,
    filename: &str,
    diags: &mut Diagnostics,
) -> bool {
    let Some(v) = line.value.as_deref() else {
        return true;
    };
    let deny_floor = |deny_tls10: bool| {
        if deny_tls10 {
            TlsVersion::V1_1
        } else {
            TlsVersion::Ssl3
        }
    };
    for w in v.split_whitespace() {
        match w.to_ascii_lowercase().as_str() {
            "allowrc4" => opts.allow_rc4 = true,
            "allowssl3" => opts.min_version = TlsVersion::Ssl3.max(deny_floor(opts.deny_tls10)),
            "allowdh" => opts.allow_dh = true,
            "denycbc" => opts.deny_cbc = true,
            "denytls1.0" => {
                opts.deny_tls10 = true;
                opts.min_version = opts.min_version.max(TlsVersion::V1_1);
            }
            "maxtls1.0" => opts.max_version = TlsVersion::V1_0,
            "maxtls1.1" => opts.max_version = TlsVersion::V1_1,
            "maxtls1.2" => opts.max_version = TlsVersion::V1_2,
            "maxtls1.3" => opts.max_version = TlsVersion::V1_3,
            "mintls1.0" => opts.min_version = TlsVersion::V1_0.max(deny_floor(opts.deny_tls10)),
            "mintls1.1" => opts.min_version = TlsVersion::V1_1.max(deny_floor(opts.deny_tls10)),
            "mintls1.2" => opts.min_version = TlsVersion::V1_2.max(deny_floor(opts.deny_tls10)),
            "mintls1.3" => opts.min_version = TlsVersion::V1_3.max(deny_floor(opts.deny_tls10)),
            "none" => *opts = TlsOptions::default(),
            "nosystem" => opts.no_system = true,
            "noemptyfragments" => {}
            _ => diags.entries.push(Diagnostic {
                severity: Severity::Warn,
                file: filename.to_string(),
                line: line.linenum,
                message: format!("Unknown SSL option {w} at line {}.", line.linenum),
            }),
        }
    }
    let mut bad_bounds = false;
    if opts.max_version < TlsVersion::V1_2 {
        diags.entries.push(Diagnostic {
            severity: Severity::Error,
            file: filename.to_string(),
            line: line.linenum,
            message: format!(
                "Invalid SSLOptions on line {} of {filename}: maximum TLS version ({:?}) cannot be below TLS 1.2.",
                line.linenum, opts.max_version
            ),
        });
        bad_bounds = true;
    }
    if opts.min_version > opts.max_version {
        diags.entries.push(Diagnostic {
            severity: Severity::Error,
            file: filename.to_string(),
            line: line.linenum,
            message: format!(
                "Invalid SSLOptions on line {} of {filename}: minimum TLS version ({:?}) exceeds maximum TLS version ({:?}).",
                line.linenum, opts.min_version, opts.max_version
            ),
        });
        bad_bounds = true;
    }
    !(bad_bounds && fatal.has(FatalErrors::CONFIG))
}

/// True if two TCP listener addresses cover any overlapping interface on the same
/// port (exact match, same-family wildcard vs specific, or dual-stack `[::]` vs IPv4;
/// `CRYPTO-06`).
fn tcp_addrs_overlap(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    if a.ip() == b.ip() {
        return true;
    }
    match (a.ip(), b.ip()) {
        (IpAddr::V4(ip_a), IpAddr::V4(ip_b)) => ip_a.is_unspecified() || ip_b.is_unspecified(),
        (IpAddr::V6(ip_a), IpAddr::V6(ip_b)) => ip_a.is_unspecified() || ip_b.is_unspecified(),
        (IpAddr::V6(ip6), IpAddr::V4(_)) | (IpAddr::V4(_), IpAddr::V6(ip6)) => ip6.is_unspecified(),
    }
}

/// `get_address()` + listener dedup/append — port of the Listen/Port block.
/// Returns `false` when a fatal listener configuration error occurs.
#[allow(clippy::too_many_lines)]
fn add_listeners(
    cfg: &mut CupsdConfig,
    value: &str,
    ssl: bool,
    ln: usize,
    filename: &str,
    diags: &mut Diagnostics,
    resolve_host: &dyn Fn(&str) -> Result<Vec<IpAddr>, String>,
) -> bool {
    let fatal = cfg.fatal_errors;

    // Domain socket.
    if value.starts_with('/') {
        if ssl {
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: filename.to_string(),
                line: ln,
                message: format!(
                    "TLS is not supported on Unix domain socket listener \"{value}\" on line {ln} of {filename}; use Listen instead."
                ),
            });
            return !fatal.has(FatalErrors::CONFIG);
        }
        let path = value;
        if path.len() > 100 {
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: filename.to_string(),
                line: ln,
                message: format!(
                    "Listen address \"{value}\" on line {ln} of {filename} is too long (exceeds 100 bytes)."
                ),
            });
            return !fatal.has(FatalErrors::CONFIG);
        }
        let addr = ListenAddr::Unix(std::path::PathBuf::from(path));
        if cfg.listeners.iter().any(|l| l.addr == addr) {
            diags.entries.push(Diagnostic {
                severity: Severity::Warn,
                file: filename.to_string(),
                line: ln,
                message: format!("Duplicate listen address \"{value}\" ignored."),
            });
            return true;
        }
        cfg.listeners.push(Listener { addr, ssl: false });
        return true;
    }

    // host:port / [v6]:port / host / port / *
    let (host, port) = match split_host_port(value, 631) {
        Ok(hp) => hp,
        Err(msg) => {
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: filename.to_string(),
                line: ln,
                message: format!("{msg} on line {ln} of {filename}."),
            });
            return !fatal.has(FatalErrors::CONFIG);
        }
    };
    let host = host.as_deref();
    let addrs: Vec<SocketAddr> = match host {
        None | Some("*") => vec![
            SocketAddr::from(([0, 0, 0, 0], port)),
            SocketAddr::from(([0u16; 8], port)),
        ],
        Some(h) => {
            if let Ok(ip) = h.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, port)]
            } else if let Ok(ips) = resolve_host(h) {
                if ips.is_empty() {
                    diags.entries.push(Diagnostic {
                        severity: Severity::Error,
                        file: filename.to_string(),
                        line: ln,
                        message: format!("Hostname lookup for \"{h}\" returned no addresses."),
                    });
                    return !fatal.has(FatalErrors::LISTEN);
                }
                ips.into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect()
            } else {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!("Hostname lookup for \"{h}\" failed."),
                });
                return !fatal.has(FatalErrors::LISTEN);
            }
        }
    };

    for a in addrs {
        let addr = ListenAddr::Tcp(a);
        // Check exact or wildcard-vs-specific TLS conflicts first (`CRYPTO-06`).
        let mut had_ssl_conflict = false;
        for existing in &mut cfg.listeners {
            if let ListenAddr::Tcp(existing_sa) = existing.addr {
                if tcp_addrs_overlap(existing_sa, a) && existing.ssl != ssl {
                    // Fail closed even when FatalErrors::CONFIG is disabled: never
                    // silently serve cleartext on an address covered by SSLListen.
                    existing.ssl = true;
                    had_ssl_conflict = true;
                }
            }
        }
        if had_ssl_conflict {
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: filename.to_string(),
                line: ln,
                message: format!(
                    "Conflicting TLS and plaintext listener configuration for \"{value}\" on line {ln} of {filename}."
                ),
            });
            if fatal.has(FatalErrors::CONFIG) {
                return false;
            }
            continue;
        }
        if cfg.listeners.iter().any(|l| l.addr == addr) {
            diags.entries.push(Diagnostic {
                severity: Severity::Warn,
                file: filename.to_string(),
                line: ln,
                message: format!("Duplicate listen address \"{value}\" ignored."),
            });
            continue;
        }
        cfg.listeners.push(Listener {
            addr: addr.clone(),
            ssl,
        });
        if let ListenAddr::Tcp(sa) = &addr {
            if !sa.ip().is_loopback() {
                cfg.remote_port = sa.port();
            }
        }
    }
    true
}

fn parse_listen_port(port_str: &str, raw: &str) -> Result<u16, String> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "Invalid port \"{port_str}\" in listen address \"{raw}\""
        ));
    }
    port_str
        .parse::<u16>()
        .map_err(|_| format!("Port \"{port_str}\" out of range in listen address \"{raw}\""))
}

/// Split `host:port`/`[v6]:port`/bare forms (port of `get_address`), rejecting
/// overflowing or non-numeric ports and trailing garbage (`BUG-54`).
fn split_host_port(value: &str, defport: u16) -> Result<(Option<String>, u16), String> {
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(format!("Invalid listen address \"{value}\""));
    }
    if value.starts_with('[') || value.contains(']') {
        if !value.starts_with('[') {
            return Err(format!("Malformed bracketed listen address \"{value}\""));
        }
        let Some(rb) = value.find(']') else {
            return Err(format!("Unclosed bracket in listen address \"{value}\""));
        };
        let inner = &value[1..rb];
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err(format!("Invalid IPv6 listen address \"{value}\""));
        }
        let rest = &value[rb + 1..];
        if rest.is_empty() {
            return Ok((Some(inner.to_string()), defport));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err(format!(
                "Invalid trailing characters in listen address \"{value}\""
            ));
        };
        let port = parse_listen_port(port_str, value)?;
        return Ok((Some(inner.to_string()), port));
    }
    if let Some(i) = value.rfind(':') {
        let after = &value[i + 1..];
        if value[..i].contains(':') {
            // Bare IPv6 address without port.
            if value.parse::<Ipv6Addr>().is_err() {
                return Err(format!("Invalid IPv6 listen address \"{value}\""));
            }
            return Ok((Some(value.to_string()), defport));
        }
        let port = parse_listen_port(after, value)?;
        let host_part = &value[..i];
        if host_part.is_empty() {
            return Ok((None, port));
        }
        return Ok((Some(host_part.to_string()), port));
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        let port = parse_listen_port(value, value)?;
        return Ok((None, port));
    }
    Ok((Some(value.to_string()), defport))
}

/// Active target state inside [`read_location`] (`BUG-53`).
enum LocationLimitState {
    Parent,
    Child(usize),
    Discarded(Location),
}

/// `read_location()` — parse `<Location path>…</Location>` incl.
/// `<Limit>`/`<LimitExcept>` child copies. Returns false on fatal error.
#[allow(clippy::too_many_lines)]
fn read_location<R: BufRead>(
    lines: &mut ConfLines<R>,
    cfg: &mut CupsdConfig,
    path: &str,
    start_ln: usize,
    filename: &str,
    diags: &mut Diagnostics,
    resolve_host: &dyn Fn(&str) -> Result<Vec<IpAddr>, String>,
) -> bool {
    let fatal = cfg.fatal_errors;

    let canonical_path = canonicalize_location_path(path);
    if cfg
        .locations
        .iter()
        .any(|l| canonicalize_location_path(&l.path) == canonical_path)
    {
        diags.entries.push(Diagnostic {
            severity: Severity::Error,
            file: filename.to_string(),
            line: start_ln,
            message: format!("Duplicate <Location {path}> on line {start_ln} of {filename}."),
        });
        if fatal.has(FatalErrors::CONFIG) {
            return false;
        }
    }

    let parent_idx = cfg.locations.len();
    let mut parent = Location::new(path);
    parent.encryption = cfg.default_encryption;
    cfg.locations.push(parent.clone());

    let mut limit_state = LocationLimitState::Parent;
    let mut nested_depth: usize = 0;

    for line in lines.by_ref() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: 0,
                    message: format!("I/O error: {e}"),
                });
                return false;
            }
        };
        let name = line.name.as_str();
        let ln = line.linenum;

        if name.eq_ignore_ascii_case("</Location>") {
            if !matches!(limit_state, LocationLimitState::Parent) {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!(
                        "Missing </Limit> before </Location> on line {ln} of {filename}."
                    ),
                });
                return !fatal.has(FatalErrors::CONFIG);
            }
            return true;
        } else if name.eq_ignore_ascii_case("<Limit")
            || name.eq_ignore_ascii_case("<Limit>")
            || name.eq_ignore_ascii_case("<LimitExcept")
            || name.eq_ignore_ascii_case("<LimitExcept>")
        {
            if !matches!(limit_state, LocationLimitState::Parent) {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!("Nested {name} is not allowed on line {ln} of {filename}."),
                });
                if fatal.has(FatalErrors::CONFIG) {
                    return false;
                }
                nested_depth += 1;
                continue;
            }

            let Some(v) = line.value.as_deref() else {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!("Syntax error on line {ln} of {filename}."),
                });
                if fatal.has(FatalErrors::CONFIG) {
                    return false;
                }
                // Enter discarded state under FatalErrors::NONE so inner directives
                // never corrupt the parent `<Location>` ACL (`BUG-53`).
                limit_state = LocationLimitState::Discarded(cfg.locations[parent_idx].clone());
                continue;
            };

            // Child copy of parent with a method bitmask.
            let mut child = cfg.locations[parent_idx].clone();
            child.limit = 0;
            let mut had_invalid = false;
            let mut saw_token = false;
            for m in v.split_whitespace() {
                saw_token = true;
                let bits = if m.eq_ignore_ascii_case("ALL") {
                    limit::ALL
                } else if m.eq_ignore_ascii_case("GET") {
                    limit::GET
                } else if m.eq_ignore_ascii_case("HEAD") {
                    limit::HEAD
                } else if m.eq_ignore_ascii_case("OPTIONS") {
                    limit::OPTIONS
                } else if m.eq_ignore_ascii_case("POST") {
                    limit::POST
                } else if m.eq_ignore_ascii_case("PUT") {
                    limit::PUT
                } else if m.eq_ignore_ascii_case("TRACE") {
                    limit::TRACE
                } else if m.eq_ignore_ascii_case("DELETE") {
                    limit::DELETE
                } else {
                    diags.entries.push(Diagnostic {
                        severity: Severity::Error,
                        file: filename.to_string(),
                        line: ln,
                        message: format!(
                            "Unknown request type \"{m}\" on line {ln} of {filename}."
                        ),
                    });
                    had_invalid = true;
                    0
                };
                child.limit |= bits;
            }
            if !saw_token {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!("Syntax error on line {ln} of {filename}."),
                });
                had_invalid = true;
            }
            if had_invalid && fatal.has(FatalErrors::CONFIG) {
                return false;
            }
            if child.limit == 0 {
                // No valid method tokens (e.g. `<LimitExcept BOGUS>`): discard
                // without inverting into ALL or mutating parent.
                limit_state = LocationLimitState::Discarded(child);
                continue;
            }
            if name.eq_ignore_ascii_case("<LimitExcept") {
                child.limit ^= limit::ALL;
            }
            if child.limit == 0 {
                // `<LimitExcept ALL>` excludes every method; do not push a dead
                // `limit == 0` entry (`BUG-53`).
                limit_state = LocationLimitState::Discarded(child);
                continue;
            }
            cfg.locations[parent_idx].limit &= !child.limit;
            cfg.locations.push(child);
            limit_state = LocationLimitState::Child(cfg.locations.len() - 1);
        } else if name.eq_ignore_ascii_case("</Limit>")
            || name.eq_ignore_ascii_case("</LimitExcept>")
        {
            if matches!(limit_state, LocationLimitState::Parent) {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!(
                        "Unexpected {name} outside <Limit> on line {ln} of {filename}."
                    ),
                });
                if fatal.has(FatalErrors::CONFIG) {
                    return false;
                }
            } else if nested_depth > 0 {
                nested_depth -= 1;
            } else {
                limit_state = LocationLimitState::Parent;
            }
        } else if line.value.is_none() {
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: filename.to_string(),
                line: ln,
                message: format!("Missing value on line {ln} of {filename}."),
            });
            if fatal.has(FatalErrors::CONFIG) {
                return false;
            }
        } else {
            let mut sink = diags.sink(filename);
            let target = match &mut limit_state {
                LocationLimitState::Parent => &mut cfg.locations[parent_idx],
                LocationLimitState::Child(idx) => &mut cfg.locations[*idx],
                LocationLimitState::Discarded(loc) => loc,
            };
            match parse_aaa_with_resolver(target, &line, &mut sink, filename, resolve_host) {
                AaaResult::Ok => {}
                AaaResult::Unknown => {
                    sink.log(
                        Severity::Error,
                        ln,
                        format!("Unknown Location directive {name} on line {ln} of {filename}."),
                    );
                    if fatal.has(FatalErrors::CONFIG) {
                        return false;
                    }
                }
                AaaResult::Error => {
                    if fatal.has(FatalErrors::CONFIG) {
                        return false;
                    }
                }
            }
        }
    }

    diags.entries.push(Diagnostic {
        severity: Severity::Error,
        file: filename.to_string(),
        line: lines.linenum(),
        message: format!(
            "Unexpected end-of-file at line {} while reading location.",
            lines.linenum()
        ),
    });
    !fatal.has(FatalErrors::CONFIG)
}

/// `read_policy()` — parse `<Policy name>…</Policy>`.
#[allow(clippy::too_many_lines)]
fn read_policy<R: BufRead>(
    lines: &mut ConfLines<R>,
    cfg: &mut CupsdConfig,
    name: &str,
    start_ln: usize,
    filename: &str,
    diags: &mut Diagnostics,
    resolve_host: &dyn Fn(&str) -> Result<Vec<IpAddr>, String>,
) -> bool {
    let fatal = cfg.fatal_errors;

    if cfg.policies.iter().any(|p| p.name == name) {
        diags.entries.push(Diagnostic {
            severity: Severity::Warn,
            file: filename.to_string(),
            line: start_ln,
            message: format!("Duplicate <Policy {name}> on line {start_ln} of {filename}."),
        });
    }

    let pidx = cfg.policies.len();
    cfg.policies.push(Policy {
        name: name.to_string(),
        ops: Vec::new(),
        job_access: Vec::new(),
        job_values: Vec::new(),
        sub_access: Vec::new(),
        sub_values: Vec::new(),
    });

    // Current `<Limit>` op codes + accumulated ACL (built on a Location).
    let mut cur_ops: Vec<u32> = Vec::new();
    let mut cur_loc: Option<Location> = None;

    for line in lines.by_ref() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: 0,
                    message: format!("I/O error: {e}"),
                });
                return false;
            }
        };
        let lname = line.name.as_str();
        let ln = line.linenum;

        if lname.eq_ignore_ascii_case("</Policy>") {
            if cur_loc.is_some() {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!(
                        "Missing </Limit> before </Policy> on line {ln} of {filename}."
                    ),
                });
                return !fatal.has(FatalErrors::CONFIG);
            }
            return true;
        } else if lname.eq_ignore_ascii_case("<Limit") || lname.eq_ignore_ascii_case("<Limit>") {
            if cur_loc.is_some() {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!("Nested <Limit is not allowed on line {ln} of {filename}."),
                });
                if fatal.has(FatalErrors::CONFIG) {
                    return false;
                }
                continue;
            }
            let Some(v) = line.value.as_deref() else {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!("Syntax error on line {ln} of {filename}."),
                });
                if fatal.has(FatalErrors::CONFIG) {
                    return false;
                }
                continue;
            };

            cur_ops.clear();
            let mut had_invalid_op = false;
            let mut saw_token = false;
            for opname in v.split_whitespace() {
                saw_token = true;
                if cur_ops.len() >= 100 {
                    diags.entries.push(Diagnostic {
                        severity: Severity::Error,
                        file: filename.to_string(),
                        line: ln,
                        message: format!("Too many operations listed on line {ln} of {filename}."),
                    });
                    if fatal.has(FatalErrors::CONFIG) {
                        return false;
                    }
                    break;
                }
                if opname.eq_ignore_ascii_case("All") {
                    cur_ops.push(ipp_codec::ops::op::ANY_OPERATION);
                } else if let Some(op) = ipp_codec::ops::op::value(opname) {
                    cur_ops.push(u32::from(op));
                } else {
                    diags.entries.push(Diagnostic {
                        severity: Severity::Error,
                        file: filename.to_string(),
                        line: ln,
                        message: format!(
                            "Bad IPP operation name \"{opname}\" on line {ln} of {filename}."
                        ),
                    });
                    had_invalid_op = true;
                }
            }
            if !saw_token {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!("Syntax error on line {ln} of {filename}."),
                });
                had_invalid_op = true;
            }
            if had_invalid_op && fatal.has(FatalErrors::CONFIG) {
                return false;
            }
            let mut pol_loc = Location::new(name);
            pol_loc.encryption = cfg.default_encryption;
            cur_loc = Some(pol_loc);
        } else if lname.eq_ignore_ascii_case("</Limit>") && cur_loc.is_some() {
            let loc = cur_loc.take().unwrap();
            for &op in &cur_ops {
                cfg.policies[pidx].ops.push(PolicyOp {
                    op,
                    loc: loc.clone(),
                });
            }
            cur_ops.clear();
        } else if line.value.is_none() {
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: filename.to_string(),
                line: ln,
                message: format!("Missing value on line {ln} of {filename}."),
            });
            if fatal.has(FatalErrors::CONFIG) {
                return false;
            }
        } else if lname.eq_ignore_ascii_case("JobPrivateAccess")
            || lname.eq_ignore_ascii_case("JobPrivateValues")
            || lname.eq_ignore_ascii_case("SubscriptionPrivateAccess")
            || lname.eq_ignore_ascii_case("SubscriptionPrivateValues")
        {
            if cur_loc.is_some() {
                diags.entries.push(Diagnostic {
                    severity: Severity::Error,
                    file: filename.to_string(),
                    line: ln,
                    message: format!(
                        "{lname} directive must appear outside <Limit>...</Limit> on line {ln} of {filename}."
                    ),
                });
                if fatal.has(FatalErrors::CONFIG) {
                    return false;
                }
            } else {
                let v = line.value.as_deref().unwrap();
                for tok in v.split_whitespace() {
                    if lname.eq_ignore_ascii_case("JobPrivateAccess") {
                        if tok.eq_ignore_ascii_case("default") {
                            cfg.policies[pidx].job_access.push("@OWNER".into());
                            cfg.policies[pidx].job_access.push("@SYSTEM".into());
                        } else {
                            cfg.policies[pidx].job_access.push(tok.to_string());
                        }
                    } else if lname.eq_ignore_ascii_case("JobPrivateValues") {
                        if tok.eq_ignore_ascii_case("default") {
                            for a in [
                                "job-name",
                                "job-originating-host-name",
                                "job-originating-user-name",
                                "phone",
                            ] {
                                cfg.policies[pidx].job_values.push(a.to_string());
                            }
                        } else {
                            cfg.policies[pidx].job_values.push(tok.to_string());
                        }
                    } else if lname.eq_ignore_ascii_case("SubscriptionPrivateAccess") {
                        if tok.eq_ignore_ascii_case("default") {
                            cfg.policies[pidx].sub_access.push("@OWNER".into());
                            cfg.policies[pidx].sub_access.push("@SYSTEM".into());
                        } else {
                            cfg.policies[pidx].sub_access.push(tok.to_string());
                        }
                    } else if tok.eq_ignore_ascii_case("default") {
                        for a in [
                            "notify-events",
                            "notify-pull-method",
                            "notify-recipient-uri",
                            "notify-subscriber-user-name",
                            "notify-user-data",
                        ] {
                            cfg.policies[pidx].sub_values.push(a.to_string());
                        }
                    } else {
                        cfg.policies[pidx].sub_values.push(tok.to_string());
                    }
                }
            }
        } else if let Some(loc) = cur_loc.as_mut() {
            let mut sink = diags.sink(filename);
            match parse_aaa_with_resolver(loc, &line, &mut sink, filename, resolve_host) {
                AaaResult::Ok => {}
                AaaResult::Unknown => {
                    sink.log(
                        Severity::Error,
                        ln,
                        format!("Unknown Policy directive {lname} on line {ln} of {filename}."),
                    );
                    if fatal.has(FatalErrors::CONFIG) {
                        return false;
                    }
                }
                AaaResult::Error => {
                    if fatal.has(FatalErrors::CONFIG) {
                        return false;
                    }
                }
            }
        } else {
            diags.entries.push(Diagnostic {
                severity: Severity::Error,
                file: filename.to_string(),
                line: ln,
                message: format!(
                    "Policy directive {lname} outside <Limit> on line {ln} of {filename}."
                ),
            });
            if fatal.has(FatalErrors::CONFIG) {
                return false;
            }
        }
    }

    diags.entries.push(Diagnostic {
        severity: Severity::Error,
        file: filename.to_string(),
        line: lines.linenum(),
        message: format!(
            "Unexpected end-of-file at line {} while reading policy.",
            lines.linenum()
        ),
    });
    !fatal.has(FatalErrors::CONFIG)
}

/// Build the synthesized "default" policy cupsd creates when the config
/// defines none (port of the block at conf.c ~1441-1615).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn default_policy() -> Policy {
    use ipp_codec::ops::op as ops;

    let mut p = Policy {
        name: "default".to_string(),
        ops: Vec::new(),
        job_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        job_values: vec![
            "job-name".into(),
            "job-originating-host-name".into(),
            "job-originating-user-name".into(),
            "phone".into(),
        ],
        sub_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        sub_values: vec![
            "notify-events".into(),
            "notify-pull-method".into(),
            "notify-recipient-uri".into(),
            "notify-subscriber-user-name".into(),
            "notify-user-data".into(),
        ],
    };

    let anon_loc = |order| {
        let mut l = Location::new("<policy>");
        l.order = order;
        l
    };
    let user_loc = |names: &[&str]| {
        let mut l = Location::new("<policy>");
        l.order = OrderType::Allow;
        l.auth_level = AuthLevel::User;
        l.names = names.iter().map(|s| (*s).to_string()).collect();
        l
    };
    let auth_loc = |names: &[&str]| {
        let mut l = user_loc(names);
        l.auth_type = AuthType::Default;
        l
    };
    let mut add = |ops_list: &[u16], loc: Location| {
        for &op in ops_list {
            p.ops.push(PolicyOp {
                op: u32::from(op),
                loc: loc.clone(),
            });
        }
    };

    // Create-Job Print-Job Print-URI Validate-Job — anonymous.
    add(
        &[
            ops::CREATE_JOB,
            ops::PRINT_JOB,
            ops::PRINT_URI,
            ops::VALIDATE_JOB,
        ],
        anon_loc(OrderType::Allow),
    );

    // Job-owner ops — Require user @OWNER @SYSTEM.
    add(
        &[
            ops::SEND_DOCUMENT,
            ops::SEND_URI,
            ops::HOLD_JOB,
            ops::RELEASE_JOB,
            ops::RESTART_JOB,
            ops::PURGE_JOBS,
            ops::SET_JOB_ATTRIBUTES,
            ops::CREATE_JOB_SUBSCRIPTIONS,
            ops::RENEW_SUBSCRIPTION,
            ops::CANCEL_SUBSCRIPTION,
            ops::GET_NOTIFICATIONS,
            ops::REPROCESS_JOB,
            ops::CANCEL_CURRENT_JOB,
            ops::SUSPEND_CURRENT_JOB,
            ops::RESUME_JOB,
            ops::CANCEL_MY_JOBS,
            ops::CLOSE_JOB,
            ops::CUPS_MOVE_JOB,
        ],
        user_loc(&["@OWNER", "@SYSTEM"]),
    );

    // CUPS-Get-Document — AuthType Default + @OWNER @SYSTEM.
    add(&[ops::CUPS_GET_DOCUMENT], auth_loc(&["@OWNER", "@SYSTEM"]));

    // Admin ops — AuthType Default + @SYSTEM.
    add(
        &[
            ops::PAUSE_PRINTER,
            ops::RESUME_PRINTER,
            ops::SET_PRINTER_ATTRIBUTES,
            ops::ENABLE_PRINTER,
            ops::DISABLE_PRINTER,
            ops::PAUSE_PRINTER_AFTER_CURRENT_JOB,
            ops::HOLD_NEW_JOBS,
            ops::RELEASE_HELD_NEW_JOBS,
            ops::DEACTIVATE_PRINTER,
            ops::ACTIVATE_PRINTER,
            ops::RESTART_PRINTER,
            ops::SHUTDOWN_PRINTER,
            ops::STARTUP_PRINTER,
            ops::PROMOTE_JOB,
            ops::SCHEDULE_JOB_AFTER,
            ops::CANCEL_JOBS,
            ops::CUPS_ADD_MODIFY_PRINTER,
            ops::CUPS_DELETE_PRINTER,
            ops::CUPS_ADD_MODIFY_CLASS,
            ops::CUPS_DELETE_CLASS,
            ops::CUPS_ACCEPT_JOBS,
            ops::CUPS_REJECT_JOBS,
            ops::CUPS_SET_DEFAULT,
            ops::CUPS_GET_DEVICES,
        ],
        auth_loc(&["@SYSTEM"]),
    );

    // Cancel-Job — @OWNER + print-operator auth (@SYSTEM on Linux).
    add(&[ops::CANCEL_JOB], user_loc(&["@OWNER", "@SYSTEM"]));

    // CUPS-Authenticate-Job — AuthType Default + @OWNER @SYSTEM.
    add(
        &[ops::CUPS_AUTHENTICATE_JOB],
        auth_loc(&["@OWNER", "@SYSTEM"]),
    );

    // CUPS-Get-PPD — restrict to @LOCAL rather than falling through to <Limit All>.
    let mut ppd_loc = Location::new("<policy>");
    ppd_loc.order = OrderType::Deny;
    ppd_loc.allow.push(HostMask::Name("@LOCAL".into()));
    add(&[ops::CUPS_GET_PPD], ppd_loc);

    // <Limit All> fallback — anonymous.
    p.ops.push(PolicyOp {
        op: ops::ANY_OPERATION,
        loc: anon_loc(OrderType::Allow),
    });
    p
}

/// Apply a listener config default when no Listen lines were given:
/// cupsd binds the default domain socket + localhost:631.
pub fn default_listeners(cfg: &mut CupsdConfig) {
    if cfg.listeners.is_empty() {
        cfg.listeners.push(Listener {
            addr: ListenAddr::Tcp("127.0.0.1:631".parse().unwrap()),
            ssl: false,
        });
        cfg.listeners.push(Listener {
            addr: ListenAddr::Tcp("[::1]:631".parse().unwrap()),
            ssl: false,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_prohibited_env_multibyte_utf8_no_panic() {
        // Fuzz reproducer b"\x00\n\xd4\x91" (2-byte UTF-8 U+0511 straddling byte index 3)
        // plus realistic multi-byte names in PassEnv / SetEnv directives.
        assert!(!is_prohibited_env("\0\n\u{0511}"));
        assert!(!is_prohibited_env("ab\u{00e9}"));
        assert!(is_prohibited_env("LD_PRELOAD"));
        assert!(is_prohibited_env("ld_custom"));
        assert!(is_prohibited_env("DYLD_INSERT_LIBRARIES"));
        assert!(is_prohibited_env("BASH_FUNC_evil%%"));
        assert!(!is_valid_env_name("ab\u{00e9}"));
        assert!(!is_valid_env_name("PATH=foo"));
        assert!(is_valid_env_name("SAFE_VAR_1"));

        let conf = "PassEnv ab\u{00e9}\nSetEnv ab\u{00e9} 1\n";
        let (files, _, diags) = crate::parse_cups_files_conf(conf.as_bytes(), "fuzz", "/tmp");
        assert!(diags.has_errors());
        assert_eq!(files.pass_env, Vec::<String>::new());
        assert_eq!(files.set_env, Vec::<(String, String)>::new());
    }

    #[test]
    fn crypto_12_prohibited_env_parity() {
        for var in [
            "OPENSSL_CONF",
            "OPENSSL_ENGINES",
            "OPENSSL_MODULES",
            "OPENSSL_CUSTOM_OPT",
            "openssl_ia32cap",
            "YINDLE_REQUIRE_LANDLOCK",
            "YINDLE_REQUIRE_SECCOMP",
            "yindle_require_strict",
            "FPATH",
            "fpath",
            "PROMPT_COMMAND",
            "prompt_command",
            "CURL_HOME",
            "curl_home",
        ] {
            assert!(is_prohibited_env(var), "{var} must be prohibited");
            let conf = format!("PassEnv {var}\nSetEnv {var} bad\n");
            let (files, _, diags) = crate::parse_cups_files_conf(conf.as_bytes(), "test", "/tmp");
            assert!(diags.has_errors(), "{var} must produce config error");
            assert!(files.pass_env.is_empty(), "{var} must not be in PassEnv");
            assert!(files.set_env.is_empty(), "{var} must not be in SetEnv");
        }
        assert!(!is_prohibited_env("MY_SAFE_APP_VAR"));
    }

    #[test]
    fn split_groups_trailing_whitespace_and_empty_env_name() {
        assert_eq!(split_groups("lpadmin wheel   "), vec!["lpadmin", "wheel"]);
        assert_eq!(split_groups("   "), Vec::<String>::new());
        assert!(!is_valid_env_name(""));
    }
}
