//! Hardened HTTP/TLS/AuthN/AuthZ/IPP connection server and listener management.
//!
//! Integrates all hardened Wave-1 and Wave-2a crates:
//! - `httpd::ServerConfig` (`max_body`, timeouts, `keep_alive`, temp spool dir,
//!   `HostValidator` blocking DNS rebinding, `PrefixedStream` RFC 2817 handoff)
//! - `cups_tls::ReloadableTls` (`TlsConfig::from_ssl_options_str`, `ServerKeychain`,
//!   `CreateSelfSignedCerts`, optional mTLS, fail-closed `SSLListen`/`SSLPort`,
//!   bounded TLS handshake timeout)
//! - `authn::Authenticator` offloaded via `tokio::task::spawn_blocking` (strict
//!   `401` on invalid `Authorization` header — NEVER falls back to `SO_PEERCRED`)
//! - `authz::check_location` enforced on EVERY request (`426`/`401`/`403`)
//! - `ops::dispatch_async` with verified `peer_host`, `on_cancel_job`, `on_audit`,
//!   and `on_event` -> `cups_dbus::Notifier` + DNS-SD refresh + scheduler wakeup
//! - `MaxClients` and `MaxClientsPerHost` concurrency limits
//! - Atomic `0666` `bind_unix` + systemd `sd_listen_fds` alongside config listeners

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use authn::{AuthBackend, AuthSchemePolicy, Authenticator};
use authz::{AccessDecision, AuthScheme, Subject};
use cups_config::{
    AuthLevel, AuthType, Config, Encryption, ListenAddr, Location, OrderType, PeerCred, Satisfy,
    TlsOptions, TlsVersion as CfgTlsVersion,
};
use cups_dbus::Notifier;
use cups_log::{AccessCategory, AuditEvent, AuditOutcome, Level};
use cups_tls::{ClientAuth, ReloadableTls, TlsConfig};
use dnssd::Advertiser;
use events::Subscriptions;
use httpd::{
    ConnectionOutcome, HostValidator, HttpVersion, Method, PrefixedStream, Request, Response,
    ServerConfig, StatusCode,
};
use ipp_codec::{ops::op, ops::status, DecodeLimits};
use job::Jobs;
use mime_db::MimeDb;
use printer::Registry;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{watch, Notify, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::pem::PemObject;

use crate::cgi::{self, CgiContext, DEFAULT_CGI_TIMEOUT};
use crate::logging::{classify_ipp_op, emit_dbus_event, LogManager};
use crate::metrics::Metrics;
use crate::scheduler::Scheduler;
use crate::web;

/// Timeout applied to every TLS handshake (`SSLListen` and RFC 2817 upgrade).
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const AUTH_LOCKOUT_THRESHOLD: u32 = 5;
const AUTH_LOCKOUT_DURATION: Duration = Duration::from_secs(30);
const AUTH_THROTTLE_MAX_SOURCES: usize = 4096;

static UNIX_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
struct SourceAuthState {
    failures: u32,
    last_failure: Instant,
    blocked_until: Option<Instant>,
}

struct StateAuthThrottle {
    metrics_ref: Weak<Metrics>,
    sources: HashMap<IpAddr, SourceAuthState>,
}

static AUTH_THROTTLES: OnceLock<Mutex<HashMap<usize, StateAuthThrottle>>> = OnceLock::new();

fn with_state_throttle<R>(
    state: &DaemonState,
    f: impl FnOnce(&mut HashMap<IpAddr, SourceAuthState>) -> R,
) -> R {
    let lock = AUTH_THROTTLES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut all = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    all.retain(|_, entry| entry.metrics_ref.strong_count() > 0);
    let key = Arc::as_ptr(&state.metrics) as usize;
    let entry = all.entry(key).or_insert_with(|| StateAuthThrottle {
        metrics_ref: Arc::downgrade(&state.metrics),
        sources: HashMap::new(),
    });
    f(&mut entry.sources)
}

fn check_auth_throttle(state: &DaemonState, addr: IpAddr, now: Instant) -> Result<(), u64> {
    with_state_throttle(state, |sources| {
        let Some(rec) = sources.get_mut(&addr) else {
            return Ok(());
        };
        if let Some(until) = rec.blocked_until {
            if now < until {
                return Err(until.duration_since(now).as_secs().max(1));
            }
            rec.blocked_until = None;
            rec.failures = 0;
        }
        if now.saturating_duration_since(rec.last_failure) > AUTH_FAILURE_WINDOW {
            sources.remove(&addr);
        }
        Ok(())
    })
}

fn record_auth_failure(state: &DaemonState, addr: IpAddr, now: Instant) -> Duration {
    with_state_throttle(state, |sources| {
        if sources.len() >= AUTH_THROTTLE_MAX_SOURCES && !sources.contains_key(&addr) {
            sources.retain(|_, v| {
                now.saturating_duration_since(v.last_failure) <= AUTH_FAILURE_WINDOW
                    || v.blocked_until.is_some_and(|u| u > now)
            });
            if sources.len() >= AUTH_THROTTLE_MAX_SOURCES {
                if let Some(oldest) = sources
                    .iter()
                    .min_by_key(|(_, v)| v.last_failure)
                    .map(|(&ip, _)| ip)
                {
                    sources.remove(&oldest);
                }
            }
        }

        let rec = sources.entry(addr).or_insert(SourceAuthState {
            failures: 0,
            last_failure: now,
            blocked_until: None,
        });
        if now.saturating_duration_since(rec.last_failure) > AUTH_FAILURE_WINDOW {
            rec.failures = 0;
            rec.blocked_until = None;
        }
        rec.failures = rec.failures.saturating_add(1);
        rec.last_failure = now;

        match rec.failures {
            0 | 1 => Duration::ZERO,
            2 => Duration::from_millis(25),
            3 => Duration::from_millis(50),
            4 => Duration::from_millis(100),
            _ => {
                if rec.failures >= AUTH_LOCKOUT_THRESHOLD {
                    rec.blocked_until = Some(now + AUTH_LOCKOUT_DURATION);
                }
                Duration::from_millis(200)
            }
        }
    })
}

fn record_auth_success(state: &DaemonState, addr: IpAddr) {
    with_state_throttle(state, |sources| {
        sources.remove(&addr);
    });
}

/// All shared runtime state held by the daemon and passed to listeners & handlers.
pub struct DaemonState {
    pub cfg: Arc<RwLock<Arc<Config>>>,
    pub httpd_cfg: Arc<RwLock<Arc<ServerConfig>>>,
    pub registry: Arc<RwLock<Registry>>,
    pub jobs: Arc<RwLock<Jobs>>,
    pub mime: Arc<RwLock<Arc<MimeDb>>>,
    pub subs: Arc<RwLock<Subscriptions>>,
    pub dnssd: Arc<RwLock<Option<Advertiser>>>,
    pub tls: Arc<RwLock<Option<ReloadableTls>>>,
    pub authenticator: Arc<Authenticator>,
    pub log: Arc<LogManager>,
    pub metrics: Arc<Metrics>,
    pub dbus: Arc<Notifier>,
    pub scheduler: Arc<Scheduler>,
    pub server_root: Arc<RwLock<PathBuf>>,
    pub clients_sem: Arc<RwLock<Option<Arc<Semaphore>>>>,
    pub host_clients: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pub clients_drained: Arc<Notify>,
}

impl DaemonState {
    /// Snapshot the current [`Config`].
    #[must_use]
    pub fn current_cfg(&self) -> Arc<Config> {
        Arc::clone(
            &self
                .cfg
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Snapshot the current [`httpd::ServerConfig`].
    #[must_use]
    pub fn current_httpd_cfg(&self) -> Arc<ServerConfig> {
        Arc::clone(
            &self
                .httpd_cfg
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Snapshot the current [`MimeDb`].
    #[must_use]
    pub fn current_mime(&self) -> Arc<MimeDb> {
        Arc::clone(
            &self
                .mime
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Snapshot the current [`ReloadableTls`], if enabled.
    #[must_use]
    pub fn current_tls(&self) -> Option<ReloadableTls> {
        self.tls
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Snapshot effective `ServerRoot`.
    #[must_use]
    pub fn current_server_root(&self) -> PathBuf {
        self.server_root
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Snapshot the current `MaxClients` semaphore (if bounded).
    #[must_use]
    pub fn current_clients_sem(&self) -> Option<Arc<Semaphore>> {
        self.clients_sem
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Real local hostname via `yindle_sys::gethostname()` (falling back to
/// `$HOSTNAME`, then `"localhost"`).
#[must_use]
pub fn local_hostname() -> String {
    if let Some(h) = sys::gethostname() {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(|| "localhost".into())
}

/// Build a [`HostValidator`] from `ServerName`, `ServerAlias`, local hostname,
/// and local interface IPs to block DNS rebinding attacks.
#[must_use]
pub fn build_host_validator(cfg: &Config) -> HostValidator {
    let server_name = cfg
        .cupsd
        .server_name
        .clone()
        .or_else(|| Some(local_hostname()));
    let mut aliases = cfg.cupsd.server_aliases.clone();
    // Allow connections addressing the host by any of its own local interface IPs
    // (e.g. Kubernetes kubelet/Prometheus pod IP probes) while still blocking
    // arbitrary external DNS names used in DNS rebinding attacks.
    for iface in sys::local_interfaces() {
        let ip_s = iface.addr.to_string();
        if !aliases.iter().any(|a| a.eq_ignore_ascii_case(&ip_s)) {
            aliases.push(ip_s);
        }
    }
    HostValidator::new(server_name, aliases)
}

/// Build a hardened [`httpd::ServerConfig`] from `cfg`.
#[must_use]
pub fn build_server_config(cfg: &Config) -> ServerConfig {
    let max_body = if cfg.cupsd.max_request_size == 0 {
        Some(httpd::DEFAULT_MAX_BODY)
    } else {
        usize::try_from(cfg.cupsd.max_request_size).ok()
    };
    let request_root = PathBuf::from(
        cfg.files
            .request_root
            .as_deref()
            .unwrap_or("/var/spool/cups"),
    );
    let temp_dir = cfg
        .files
        .temp_dir
        .as_deref()
        .map_or_else(|| request_root.join("tmp"), PathBuf::from);
    let _ = std::fs::create_dir_all(&temp_dir);

    let idle_secs = u64::try_from(cfg.cupsd.timeout.clamp(5, 3600)).unwrap_or(300);
    let idle_timeout = Duration::from_secs(idle_secs);
    let ka_secs = u64::try_from(cfg.cupsd.keep_alive_timeout.clamp(1, 300)).unwrap_or(30);
    let keep_alive_timeout = Duration::from_secs(ka_secs);
    let header_timeout = Duration::from_secs(30).min(idle_timeout);

    ServerConfig {
        server_tokens: cfg.cupsd.server_header.clone(),
        max_body,
        spool_threshold: Some(httpd::DEFAULT_SPOOL_THRESHOLD),
        spool_dir: Some(temp_dir),
        idle_timeout,
        keep_alive: cfg.cupsd.keep_alive,
        keep_alive_timeout,
        header_timeout,
        body_timeout: idle_timeout,
        write_timeout: Duration::from_secs(30),
        host_validator: Some(build_host_validator(cfg)),
    }
}

fn read_env_pair(primary: &str, fallback: &str) -> io::Result<Option<String>> {
    match std::env::var(primary) {
        Ok(v) => Ok(Some(v)),
        Err(std::env::VarError::NotPresent) => match std::env::var(fallback) {
            Ok(v) => Ok(Some(v)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{fallback} is not valid UTF-8"),
            )),
        },
        Err(std::env::VarError::NotUnicode(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{primary} is not valid UTF-8"),
        )),
    }
}

fn parse_mtls_env(
    ca: Option<&str>,
    require_raw: Option<&str>,
) -> io::Result<Option<(PathBuf, bool)>> {
    let require = match require_raw {
        None => false,
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => true,
            "false" | "0" | "no" | "off" => false,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "invalid YINDLE_MTLS_REQUIRE/PRESSWORK_MTLS_REQUIRE value {other:?}: expected true/false/1/0/yes/no/on/off"
                    ),
                ));
            }
        },
    };
    let ca_trimmed = ca.map(str::trim).filter(|s| !s.is_empty());
    match (ca_trimmed, require) {
        (Some(path), req) => Ok(Some((PathBuf::from(path), req))),
        (None, true) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "YINDLE_MTLS_REQUIRE/PRESSWORK_MTLS_REQUIRE is enabled without YINDLE_MTLS_CA/PRESSWORK_MTLS_CA",
        )),
        (None, false) => Ok(None),
    }
}

fn resolve_mtls_env() -> io::Result<Option<(PathBuf, bool)>> {
    let ca = read_env_pair("YINDLE_MTLS_CA", "PRESSWORK_MTLS_CA")?;
    let req = read_env_pair("YINDLE_MTLS_REQUIRE", "PRESSWORK_MTLS_REQUIRE")?;
    parse_mtls_env(ca.as_deref(), req.as_deref())
}

fn validate_optional_client_ca(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(format!(
                    "ignoring optional client CA {}: must be a regular non-symlink file",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(format!(
                "unable to inspect optional client CA {}: {e}",
                path.display()
            ));
        }
    }

    let file = sys::open_readonly_nofollow(path).map_err(|e| {
        format!(
            "unable to safely open optional client CA {}: {e}",
            path.display()
        )
    })?;
    let mut pem = Vec::new();
    let max_bytes = 1024 * 1024usize;
    if let Err(e) = file.take((max_bytes + 1) as u64).read_to_end(&mut pem) {
        return Err(format!(
            "unable to read optional client CA {}: {e}",
            path.display()
        ));
    }
    if pem.len() > max_bytes {
        return Err(format!(
            "ignoring optional client CA {}: exceeds 1 MiB limit",
            path.display()
        ));
    }

    let certs = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid optional client CA PEM {}: {e}", path.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(format!(
            "optional client CA {} contains no valid certificates",
            path.display()
        ));
    }
    let provider = rustls::crypto::CryptoProvider::get_default().map_or_else(
        || Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        Arc::clone,
    );
    rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .allow_unauthenticated()
        .build()
        .map_err(|e| format!("invalid optional client CA {}: {e}", path.display()))?;
    Ok(true)
}

/// Convert `cups_config::TlsOptions` + optional mTLS CA path into [`cups_tls::TlsConfig`],
/// validating through [`TlsConfig::from_ssl_options_str`].
pub fn build_tls_config(opts: &TlsOptions, ssl_dir: &Path) -> io::Result<TlsConfig> {
    build_tls_config_with_mtls(opts, ssl_dir, resolve_mtls_env()?)
}

fn build_tls_config_with_mtls(
    opts: &TlsOptions,
    ssl_dir: &Path,
    mtls_env: Option<(PathBuf, bool)>,
) -> io::Result<TlsConfig> {
    let mut tokens: Vec<&'static str> = Vec::new();
    match opts.min_version {
        CfgTlsVersion::V1_3 | CfgTlsVersion::Max => tokens.push("MinTLS1.3"),
        _ => tokens.push("MinTLS1.2"),
    }
    match opts.max_version {
        CfgTlsVersion::V1_2 => tokens.push("MaxTLS1.2"),
        CfgTlsVersion::V1_3 => tokens.push("MaxTLS1.3"),
        CfgTlsVersion::V1_0 => tokens.push("MaxTLS1.0"),
        CfgTlsVersion::V1_1 => tokens.push("MaxTLS1.1"),
        CfgTlsVersion::Ssl3 | CfgTlsVersion::Max => {}
    }
    if opts.deny_cbc {
        tokens.push("DenyCBC");
    }
    let mut tls_cfg = TlsConfig::from_ssl_options_str(&tokens.join(" "))?;

    // Explicit mTLS env configuration (strictly parsed — invalid values or REQUIRE without CA fail).
    if let Some((ca_path, require)) = mtls_env {
        tls_cfg.client_auth = if require {
            ClientAuth::RequiredCaFile(ca_path)
        } else {
            ClientAuth::OptionalCaFile(ca_path)
        };
    } else {
        // Optional auto-discovered `{ssl_dir}/client-ca.pem`: must be a valid non-symlink CA file;
        // malformed/symlinked files log an error and NEVER disable server TLS.
        let default_ca = ssl_dir.join("client-ca.pem");
        match validate_optional_client_ca(&default_ca) {
            Ok(true) => {
                tls_cfg.client_auth = ClientAuth::OptionalCaFile(default_ca);
            }
            Ok(false) => {}
            Err(msg) => {
                tracing::error!("{msg}");
            }
        }
    }
    Ok(tls_cfg)
}

/// Resolve the effective TLS keychain directory: uses explicit `ServerKeychain`
/// when overridden (or when `ServerRoot` is `/etc/cups`), otherwise `{ServerRoot}/ssl`.
#[must_use]
pub fn effective_ssl_dir(cfg: &Config, server_root: &Path) -> PathBuf {
    match cfg.files.server_keychain.as_deref() {
        Some(kc)
            if !kc.is_empty()
                && (kc != "/etc/cups/ssl" || server_root == Path::new("/etc/cups")) =>
        {
            PathBuf::from(kc)
        }
        _ => cups_tls::ssl_dir(server_root),
    }
}

/// Initialize [`ReloadableTls`] from `cfg` and `server_root`.
///
/// **Fail-closed invariant**: returns `Err` whenever an explicit `SSLListen` or
/// `SSLPort` listener is configured and TLS initialization fails.
pub fn init_tls(
    cfg: &Config,
    server_root: &Path,
    log: &LogManager,
) -> io::Result<Option<ReloadableTls>> {
    init_tls_with_mtls(cfg, server_root, log, resolve_mtls_env())
}

fn init_tls_with_mtls(
    cfg: &Config,
    server_root: &Path,
    log: &LogManager,
    mtls_env_res: io::Result<Option<(PathBuf, bool)>>,
) -> io::Result<Option<ReloadableTls>> {
    let ssl_dir = effective_ssl_dir(cfg, server_root);
    let cn = cfg.cupsd.server_name.clone().unwrap_or_else(local_hostname);
    let has_ssl_listener = cfg.cupsd.listeners.iter().any(|l| l.ssl);

    let mtls_env = mtls_env_res.inspect_err(|e| {
        log.err(Level::Error, format!("Invalid mTLS configuration: {e}"));
    })?;
    if mtls_env.is_none() {
        if let Err(msg) = validate_optional_client_ca(&ssl_dir.join("client-ca.pem")) {
            log.err(Level::Error, msg);
        }
    }

    let tls_cfg =
        match build_tls_config_with_mtls(&cfg.cupsd.tls_options, &ssl_dir, mtls_env.clone()) {
            Ok(c) => c,
            Err(e) => {
                if has_ssl_listener {
                    return Err(e);
                }
                log.err(
                    Level::Warn,
                    format!("Invalid TLS options ({e}); encryption disabled"),
                );
                return Ok(None);
            }
        };

    match ReloadableTls::load_or_create(&ssl_dir, &cn, cfg.files.create_self_signed_certs, tls_cfg)
    {
        Ok(handle) => {
            log.err(
                Level::Info,
                format!("TLS initialized from {}", ssl_dir.display()),
            );
            Ok(Some(handle))
        }
        Err(e) => {
            if has_ssl_listener || mtls_env.is_some_and(|(_, require)| require) {
                log.err(
                    Level::Error,
                    format!("TLS required by configuration but failed to initialize: {e}"),
                );
                return Err(e);
            }
            log.err(
                Level::Warn,
                format!("Unable to set up TLS ({e}); encryption disabled"),
            );
            Ok(None)
        }
    }
}

/// Build the global `MaxClients` semaphore (`None` when `max_clients <= 0`).
#[must_use]
pub fn build_clients_semaphore(cfg: &Config) -> Option<Arc<Semaphore>> {
    usize::try_from(cfg.cupsd.max_clients)
        .ok()
        .filter(|&n| n > 0)
        .map(|n| Arc::new(Semaphore::new(n)))
}

/// Safely bind a Unix domain socket with mode `0666` (NEVER `0777`!) without
/// unlinking arbitrary non-socket files or exposing a chmod race window.
pub fn bind_unix(path: &Path) -> io::Result<UnixListener> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to replace non-socket path {}", path.display()),
            ));
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid unix socket path"))?;
    let seq = UNIX_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp_path);

    let listener = UnixListener::bind(&tmp_path)?;
    if let Err(e) = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o666)) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(listener)
}

/// Bound listener handle ready to spawn accept tasks.
pub enum BoundListener {
    /// TCP listener with its bound address and `SSLListen` flag.
    Tcp {
        listener: TcpListener,
        addr: SocketAddr,
        ssl: bool,
    },
    /// Unix domain socket listener with optional filesystem path.
    Unix {
        listener: UnixListener,
        path: Option<PathBuf>,
    },
}

/// Adopt the given systemd socket-activated file descriptors (from
/// `sys::sd_listen_fds()`), then bind every configured listener not already
/// covered by one of them.
pub async fn bind_listeners_with_activated(
    cfg: &Config,
    has_tls: bool,
    log: &LogManager,
    activated: Vec<OwnedFd>,
) -> io::Result<Vec<BoundListener>> {
    let mut out = Vec::new();
    let mut covered_tcp: HashSet<SocketAddr> = HashSet::new();
    let mut covered_unix: HashSet<PathBuf> = HashSet::new();

    for fd in activated {
        if let Some(bl) = adopt_activated_fd(fd, cfg, has_tls, log)? {
            match &bl {
                BoundListener::Tcp { addr, .. } => {
                    covered_tcp.insert(*addr);
                }
                BoundListener::Unix { path: Some(p), .. } => {
                    covered_unix.insert(std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()));
                }
                BoundListener::Unix { path: None, .. } => {}
            }
            out.push(bl);
        }
    }

    // 2. Bind any configured listener not already covered by an activated fd.
    for ln in &cfg.cupsd.listeners {
        match &ln.addr {
            ListenAddr::Tcp(addr) => {
                if tcp_already_covered(*addr, &covered_tcp) {
                    continue;
                }
                if ln.ssl && !has_tls {
                    return Err(io::Error::other(format!(
                        "SSLListen {addr} requires TLS but TLS is unavailable"
                    )));
                }
                match TcpListener::bind(addr).await {
                    Ok(listener) => {
                        let bound_addr = listener.local_addr().unwrap_or(*addr);
                        covered_tcp.insert(bound_addr);
                        log.err(
                            Level::Info,
                            format!(
                                "Listening for client connections on {bound_addr}{}",
                                if ln.ssl { " (TLS)" } else { "" }
                            ),
                        );
                        out.push(BoundListener::Tcp {
                            listener,
                            addr: bound_addr,
                            ssl: ln.ssl,
                        });
                    }
                    Err(e) => log.err(
                        Level::Error,
                        format!("Unable to open listen socket for address {addr} - {e}"),
                    ),
                }
            }
            ListenAddr::Unix(path) => {
                let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                if covered_unix.contains(&canon) {
                    continue;
                }
                match bind_unix(path) {
                    Ok(listener) => {
                        let bound_canon =
                            std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                        covered_unix.insert(bound_canon);
                        log.err(
                            Level::Info,
                            format!("Listening for client connections on {}.", path.display()),
                        );
                        out.push(BoundListener::Unix {
                            listener,
                            path: Some(path.clone()),
                        });
                    }
                    Err(e) => log.err(
                        Level::Error,
                        format!(
                            "Unable to open listen socket for address {} - {e}",
                            path.display()
                        ),
                    ),
                }
            }
        }
    }

    if out.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no listeners could be bound",
        ));
    }
    Ok(out)
}

/// Adopt one systemd socket-activated file descriptor as a [`BoundListener`].
///
/// Returns `Ok(None)` for unsupported socket families (the fd is closed), and
/// `Err` (fail-closed) when an activated listener is configured as `SSLListen`
/// but TLS is unavailable.
pub fn adopt_activated_fd(
    fd: OwnedFd,
    cfg: &Config,
    has_tls: bool,
    log: &LogManager,
) -> io::Result<Option<BoundListener>> {
    let family = sys::socket_family(fd.as_raw_fd());
    if family == libc::AF_UNIX {
        let std_l = std::os::unix::net::UnixListener::from(fd);
        let path = std_l
            .local_addr()
            .ok()
            .and_then(|a| a.as_pathname().map(Path::to_path_buf));
        std_l.set_nonblocking(true)?;
        let listener = UnixListener::from_std(std_l)?;
        log.err(Level::Info, "Listening on activated unix socket.");
        return Ok(Some(BoundListener::Unix { listener, path }));
    }
    if family == libc::AF_INET || family == libc::AF_INET6 {
        let std_l = std::net::TcpListener::from(fd);
        std_l.set_nonblocking(true)?;
        let addr = std_l.local_addr()?;
        let listener = TcpListener::from_std(std_l)?;
        // Determine if configured as SSLListen/SSLPort for this addr/port.
        let ssl = cfg.cupsd.listeners.iter().any(|l| {
            l.ssl && matches!(l.addr, ListenAddr::Tcp(ca) if ca == addr || ca.port() == addr.port())
        });
        if ssl && !has_tls {
            return Err(io::Error::other(format!(
                "activated SSL listener {addr} requires TLS but TLS is disabled"
            )));
        }
        let tls_note = if ssl { " (TLS)" } else { "" };
        log.err(
            Level::Info,
            format!("Listening on activated TCP socket {addr}{tls_note}."),
        );
        return Ok(Some(BoundListener::Tcp {
            listener,
            addr,
            ssl,
        }));
    }
    log.err(
        Level::Warn,
        format!("Ignoring activated fd with unsupported socket family {family}."),
    );
    Ok(None)
}

fn tcp_already_covered(want: SocketAddr, covered: &HashSet<SocketAddr>) -> bool {
    if covered.contains(&want) {
        return true;
    }
    covered.iter().any(|c| {
        c.port() == want.port()
            && ((c.ip().is_unspecified() && c.is_ipv4() == want.is_ipv4())
                || (c.ip().is_unspecified() && c.is_ipv6()))
    })
}

/// RAII concurrency guard enforcing `MaxClients`, `MaxClientsPerHost`, and
/// live `yindle_active_clients` / graceful-drain wakeup.
pub struct ClientGuard {
    state: Arc<DaemonState>,
    addr: IpAddr,
    _permit: Option<OwnedSemaphorePermit>,
}

impl ClientGuard {
    /// Attempt to admit a new client connection from `addr`.
    /// Returns `None` when `MaxClients` or `MaxClientsPerHost` is saturated.
    #[must_use]
    pub fn try_acquire(state: Arc<DaemonState>, addr: IpAddr) -> Option<Self> {
        let permit = match state.current_clients_sem() {
            Some(sem) => Some(sem.try_acquire_owned().ok()?),
            None => None,
        };
        let cfg = state.current_cfg();
        let per_host_limit = usize::try_from(cfg.cupsd.max_clients_per_host.max(0)).unwrap_or(0);
        {
            let mut map = state
                .host_clients
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = map.entry(addr).or_insert(0);
            if per_host_limit > 0 && *entry >= per_host_limit {
                return None;
            }
            *entry += 1;
        }
        state.metrics.inc_active_clients();
        state.scheduler.touch_activity();
        Some(Self {
            state,
            addr,
            _permit: permit,
        })
    }
}

impl Drop for ClientGuard {
    fn drop(&mut self) {
        {
            let mut map = self
                .state
                .host_clients
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cnt) = map.get_mut(&self.addr) {
                if *cnt <= 1 {
                    map.remove(&self.addr);
                } else {
                    *cnt -= 1;
                }
            }
        }
        if self.state.metrics.dec_active_clients() == 0 {
            self.state.clients_drained.notify_waiters();
        }
    }
}

/// Connection-level peer context (never attacker-controlled).
#[derive(Debug, Clone)]
pub struct ConnContext {
    pub local: bool,
    pub port: u16,
    pub client_addr: IpAddr,
    /// Verified peer host (NEVER HTTP `Host:` header!).
    pub peer_host: Option<String>,
    /// Peer UID from `SO_PEERCRED` on Unix domain sockets only.
    pub peer_uid: Option<u32>,
    /// Whether this connection is currently TLS-encrypted.
    pub encrypted: bool,
}

/// Accept loop for a TCP listener; exits cleanly when `shutdown_rx` becomes `true`.
pub async fn accept_tcp_loop(
    listener: TcpListener,
    ssl_first_byte: bool,
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((mut stream, peer)) => {
                        let Some(guard) = ClientGuard::try_acquire(Arc::clone(&state), peer.ip()) else {
                            let _ = reject_overloaded(&mut stream).await;
                            continue;
                        };
                        let port = stream.local_addr().map_or(631, |a| a.port());
                        let local = is_loopback_ip(peer.ip());
                        let conn = ConnContext {
                            local,
                            port,
                            client_addr: peer.ip(),
                            peer_host: local.then(|| "localhost".to_string()),
                            peer_uid: None,
                            encrypted: ssl_first_byte,
                        };
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _guard = guard;
                            serve_stream(stream, st, conn, ssl_first_byte).await;
                        });
                    }
                    Err(e) => {
                        state.log.err(Level::Warn, format!("TCP accept error: {e}"));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

/// Accept loop for a Unix domain socket listener; exits cleanly on `shutdown_rx`.
pub async fn accept_unix_loop(
    listener: UnixListener,
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((mut stream, _)) => {
                        let Some(guard) = ClientGuard::try_acquire(Arc::clone(&state), lo) else {
                            let _ = reject_overloaded(&mut stream).await;
                            continue;
                        };
                        let peer_uid = sys::peer_cred(stream.as_raw_fd()).map(|(_, uid, _)| uid);
                        let conn = ConnContext {
                            local: true,
                            port: 631,
                            client_addr: lo,
                            peer_host: Some("localhost".to_string()),
                            peer_uid,
                            encrypted: false,
                        };
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _guard = guard;
                            serve_stream(stream, st, conn, false).await;
                        });
                    }
                    Err(e) => {
                        state.log.err(Level::Warn, format!("Unix accept error: {e}"));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

async fn reject_overloaded<S: AsyncWrite + Unpin>(stream: &mut S) -> io::Result<()> {
    let body = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.write_all(body)).await;
    let _ = stream.shutdown().await;
    Ok(())
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Serve one client stream, handling first-byte TLS (`SSLListen`), bounded
/// TLS handshake timeout, and RFC 2817 `Upgrade: TLS/1.2` with [`PrefixedStream`].
pub async fn serve_stream<S>(
    mut stream: S,
    state: Arc<DaemonState>,
    mut conn: ConnContext,
    ssl_first_byte: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let httpd_cfg = state.current_httpd_cfg();

    if ssl_first_byte {
        let Some(tls) = state.current_tls() else {
            return;
        };
        let acc = tls.acceptor();
        let Ok(Ok(mut tls_stream)) =
            tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(stream)).await
        else {
            return;
        };
        conn.encrypted = true;
        let _ = serve_http_loop(&mut tls_stream, &httpd_cfg, &state, &conn).await;
        return;
    }

    match serve_http_loop(&mut stream, &httpd_cfg, &state, &conn).await {
        Ok(ConnectionOutcome::UpgradeTls { leftover }) => {
            let Some(tls) = state.current_tls() else {
                return;
            };
            let prefixed = PrefixedStream::new(leftover, stream);
            let acc = tls.acceptor();
            let Ok(Ok(mut tls_stream)) =
                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(prefixed)).await
            else {
                return;
            };
            conn.encrypted = true;
            let upgraded_cfg = state.current_httpd_cfg();
            let _ = serve_http_loop(&mut tls_stream, &upgraded_cfg, &state, &conn).await;
        }
        Ok(ConnectionOutcome::Closed) | Err(_) => {}
    }
}

async fn serve_http_loop<S>(
    stream: &mut S,
    httpd_cfg: &ServerConfig,
    state: &Arc<DaemonState>,
    conn: &ConnContext,
) -> Result<ConnectionOutcome, httpd::ServeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let handle = tokio::runtime::Handle::current();
    httpd::serve_connection_with_config(stream, httpd_cfg, |req| {
        tokio::task::block_in_place(|| {
            handle.block_on(dispatch_http_request(Arc::clone(state), conn.clone(), req))
        })
    })
    .await
}

/// Result of per-request authentication.
enum AuthResult {
    /// No credentials supplied (anonymous).
    Anonymous,
    /// Successfully authenticated.
    Authenticated {
        user: String,
        groups: Vec<String>,
        method: &'static str,
    },
    /// Invalid or rejected `Authorization` header — MUST return `401` immediately
    /// without falling back to `SO_PEERCRED`!
    InvalidAuthHeader {
        reason: &'static str,
        detail: &'static str,
    },
}

/// Authenticate a request using `Authorization` header (offloaded via
/// `spawn_blocking` and constrained by `scheme_policy`) OR `SO_PEERCRED`
/// (only when NO `Authorization` header was sent and `allow_peercred` is true).
async fn authenticate_request(
    req: &Request,
    conn: &ConnContext,
    cfg: &Config,
    authenticator: &Arc<Authenticator>,
    scheme_policy: AuthSchemePolicy,
    allow_peercred: bool,
) -> AuthResult {
    if let Some(raw_header) = req.headers.get("authorization") {
        let Some(creds) = authn::parse(raw_header) else {
            return AuthResult::InvalidAuthHeader {
                reason: "invalid_header",
                detail: "Malformed Authorization header",
            };
        };
        let method = if creds.scheme.eq_ignore_ascii_case("bearer") {
            "bearer"
        } else if creds.scheme.eq_ignore_ascii_case("basic") {
            "basic"
        } else {
            "negotiate"
        };
        let auth = Arc::clone(authenticator);
        let verified =
            tokio::task::spawn_blocking(move || auth.authenticate_for(&creds, scheme_policy))
                .await
                .ok()
                .flatten();
        return match verified {
            Some((user, groups)) => AuthResult::Authenticated {
                user,
                groups,
                method,
            },
            None => AuthResult::InvalidAuthHeader {
                reason: "invalid_credentials",
                detail: "Invalid or disallowed credentials supplied in Authorization header",
            },
        };
    }

    // `SO_PEERCRED` applies ONLY on Unix domain sockets when no Authorization header was sent
    // and the effective AuthType permits local peer credentials.
    if allow_peercred {
        if let Some(uid) = conn.peer_uid {
            let allowed = match cfg.files.peer_cred {
                PeerCred::Off => false,
                PeerCred::RootOnly => uid == 0,
                PeerCred::On => true,
            };
            if allowed {
                let resolved = tokio::task::spawn_blocking(move || {
                    sys::name_of_uid(uid).map(|u| {
                        let groups = sys::groups_of(&u);
                        (u, groups)
                    })
                })
                .await
                .ok()
                .flatten();
                if let Some((user, groups)) = resolved {
                    return AuthResult::Authenticated {
                        user,
                        groups,
                        method: "peercred",
                    };
                }
            }
        }
    }

    AuthResult::Anonymous
}

/// Resolve `AuthType` and build a `WWW-Authenticate` header value if a supported
/// scheme applies; returns `None` for unimplemented `Negotiate` and `None`.
#[must_use]
pub fn try_www_authenticate_header(required: AuthType, default_auth: AuthType) -> Option<String> {
    match authz::resolve_auth_type(required, default_auth) {
        AuthType::Bearer => Some(authn::bearer_challenge("CUPS", None)),
        AuthType::Basic | AuthType::Auto => Some(authn::basic_challenge("CUPS")),
        AuthType::Negotiate | AuthType::None | AuthType::Default => None,
    }
}

/// Build the `WWW-Authenticate` header value honoring `AuthType` and `DefaultAuthType`.
///
/// Returns an empty string for unimplemented [`AuthType::Negotiate`] and
/// unauthenticated [`AuthType::None`]; callers handling HTTP responses should use
/// [`try_www_authenticate_header`] and fail closed (`501`/`403`) on `None`.
#[must_use]
pub fn www_authenticate_header(required: AuthType, default_auth: AuthType) -> String {
    try_www_authenticate_header(required, default_auth).unwrap_or_default()
}

fn policy_accepts_scheme(cfg: &Config, scheme: AuthScheme) -> bool {
    cfg.cupsd.policies.iter().any(|pol| {
        pol.ops.iter().any(|p| {
            let req_auth = p.loc.auth_level != AuthLevel::Anon || !p.loc.names.is_empty();
            if !req_auth {
                return false;
            }
            let eff = authz::resolve_auth_type(p.loc.auth_type, cfg.cupsd.default_auth_type);
            authz::scheme_matches_auth_type(eff, scheme)
        })
    })
}

const fn scheme_policy_for_auth_type(effective: AuthType) -> AuthSchemePolicy {
    match effective {
        AuthType::Basic => AuthSchemePolicy::BasicOnly,
        AuthType::Bearer => AuthSchemePolicy::BearerOnly,
        AuthType::Auto => AuthSchemePolicy::Auto,
        AuthType::Negotiate | AuthType::None | AuthType::Default => AuthSchemePolicy::RejectAll,
    }
}

fn resolve_request_auth_policy(
    loc: &Location,
    cfg: &Config,
    is_ipp: bool,
) -> (AuthSchemePolicy, bool, AuthType) {
    let loc_requires_auth = loc.auth_level != AuthLevel::Anon || !loc.names.is_empty();
    let loc_effective = authz::resolve_auth_type(loc.auth_type, cfg.cupsd.default_auth_type);

    if loc_requires_auth {
        let policy = scheme_policy_for_auth_type(loc_effective);
        let allow_peercred = authz::scheme_matches_auth_type(loc_effective, AuthScheme::PeerCred);
        return (policy, allow_peercred, loc_effective);
    }

    if is_ipp {
        let allow_basic = policy_accepts_scheme(cfg, AuthScheme::Basic)
            || authz::scheme_matches_auth_type(loc_effective, AuthScheme::Basic);
        let allow_bearer = policy_accepts_scheme(cfg, AuthScheme::Bearer)
            || authz::scheme_matches_auth_type(loc_effective, AuthScheme::Bearer);
        let policy = match (allow_basic, allow_bearer) {
            (true, true) => AuthSchemePolicy::Auto,
            (true, false) => AuthSchemePolicy::BasicOnly,
            (false, true) => AuthSchemePolicy::BearerOnly,
            (false, false) => AuthSchemePolicy::RejectAll,
        };
        let challenge = if !allow_basic && allow_bearer {
            AuthType::Bearer
        } else if !allow_basic && !allow_bearer {
            loc_effective
        } else {
            AuthType::Basic
        };
        return (policy, true, challenge);
    }

    if loc.auth_type == AuthType::None {
        return (AuthSchemePolicy::RejectAll, true, AuthType::None);
    }

    (
        scheme_policy_for_auth_type(loc_effective),
        true,
        loc_effective,
    )
}

#[allow(clippy::too_many_arguments)]
fn deny_response_with_log(
    state: &DaemonState,
    conn: &ConnContext,
    req: &Request,
    http_ver: (u8, u8),
    actor: Option<&str>,
    auth_method: &str,
    status: StatusCode,
    metric_reason: &str,
    detail: &str,
) -> Response {
    let host_log = conn.client_addr.to_string();
    state.metrics.record_auth_failure(metric_reason);
    state
        .metrics
        .record_http_request(req.method.as_str(), status.0);
    state.log.audit(&AuditEvent {
        timestamp: None,
        actor: actor.unwrap_or("anonymous"),
        peer_ip: &host_log,
        auth_method,
        operation: req.method.as_str(),
        target: &req.uri,
        outcome: AuditOutcome::Denied,
        detail,
    });
    state.log.access(
        AccessCategory::Action,
        &host_log,
        actor,
        req.method.as_str(),
        &req.uri,
        http_ver,
        status.0,
        0,
        "-",
        "-",
    );
    Response::status(status).with_security_headers()
}

#[allow(clippy::too_many_arguments)]
fn auth_challenge_or_fail_closed(
    state: &DaemonState,
    conn: &ConnContext,
    req: &Request,
    http_ver: (u8, u8),
    auth_method: &str,
    required: AuthType,
    default_auth: AuthType,
    detail: &str,
) -> Response {
    if let Some(chal) = try_www_authenticate_header(required, default_auth) {
        let mut resp = deny_response_with_log(
            state,
            conn,
            req,
            http_ver,
            None,
            auth_method,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            detail,
        );
        resp.headers.set("WWW-Authenticate", chal);
        return resp;
    }
    let effective = authz::resolve_auth_type(required, default_auth);
    if effective == AuthType::Negotiate {
        deny_response_with_log(
            state,
            conn,
            req,
            http_ver,
            None,
            auth_method,
            StatusCode::NOT_IMPLEMENTED,
            "unsupported_auth",
            "AuthType Negotiate is not implemented",
        )
    } else {
        deny_response_with_log(
            state,
            conn,
            req,
            http_ver,
            None,
            auth_method,
            StatusCode::FORBIDDEN,
            "forbidden",
            "Authentication required but no supported scheme is enabled",
        )
    }
}

/// Return effective `<Location>` list (synthesizing a loopback-only `<Location />`
/// ONLY when `cupsd.conf` declared zero `<Location>` blocks).
fn effective_locations(cfg: &Config) -> Cow<'_, [Location]> {
    if !cfg.cupsd.locations.is_empty() {
        return Cow::Borrowed(&cfg.cupsd.locations);
    }
    let mut loc = Location::new("/");
    loc.order = OrderType::Deny; // `Order allow,deny` with empty masks -> loopback only!
    loc.encryption = cfg.cupsd.default_encryption;
    loc.satisfy = Satisfy::All;
    Cow::Owned(vec![loc])
}

/// Full async HTTP/IPP request dispatcher (testable directly without sockets!).
#[allow(clippy::too_many_lines)]
pub async fn dispatch_http_request(
    state: Arc<DaemonState>,
    conn: ConnContext,
    req: Request,
) -> Response {
    state.scheduler.touch_activity();
    let cfg = state.current_cfg();
    let host_log = conn.client_addr.to_string();
    let http_ver = match req.version {
        HttpVersion::V09 => (0, 9),
        HttpVersion::V10 => (1, 0),
        _ => (1, 1),
    };
    let locs = effective_locations(&cfg);
    let peer_host = conn.peer_host.as_deref().unwrap_or("");

    // 1. RFC 2817 `OPTIONS *` + `Upgrade: TLS/1.x` pre-TLS handshake seam.
    //    Evaluates host ACL first (`403`) without verifying any Authorization header,
    //    and returns `101` even if `<Location />` specifies `Encryption Required`.
    if req.method == Method::Options && req.wants_tls_upgrade && !conn.encrypted {
        let upgrade_subj = Subject {
            user: None,
            groups: &[],
            system_groups: &cfg.files.system_group_names,
            addr: conn.client_addr,
            host: peer_host,
            encrypted: true, // evaluate host ACL without blocking on pre-upgrade encryption
        };
        let dec = authz::check_location(&locs, "/", "OPTIONS", &upgrade_subj, None);
        if dec == AccessDecision::Forbidden {
            state.metrics.record_auth_failure("forbidden");
            state.metrics.record_http_request("OPTIONS", 403);
            return Response::status(StatusCode::FORBIDDEN).with_security_headers();
        }
        if state.current_tls().is_some() {
            let mut resp = Response::status(StatusCode::SWITCHING_PROTOCOLS);
            resp.headers.set("Connection", "Upgrade");
            resp.headers.set("Upgrade", "TLS/1.2");
            state.metrics.record_http_request("OPTIONS", 101);
            return resp;
        }
        state.metrics.record_http_request("OPTIONS", 501);
        return Response::status(StatusCode::NOT_IMPLEMENTED).with_security_headers();
    }

    // 2. Resolve matching `<Location>` BEFORE parsing/verifying `Authorization` (M-1).
    let loc_path = if req.method == Method::Options && req.uri == "*" {
        "/"
    } else {
        req.uri.as_str()
    };
    let method_bit = authz::http_method_bit(req.method.as_str());
    let Some(loc) = authz::find_best_location(&locs, loc_path, method_bit) else {
        return deny_response_with_log(
            &state,
            &conn,
            &req,
            http_ver,
            None,
            "none",
            StatusCode::FORBIDDEN,
            "forbidden",
            "Denied by <Location> ACL",
        );
    };

    // Evaluate host ACL first under `Satisfy All` so disallowed hosts never leak 401/426 oracles.
    let host_ok = authz::host_allowed(loc, conn.client_addr, peer_host);
    if !host_ok && loc.satisfy == Satisfy::All {
        return deny_response_with_log(
            &state,
            &conn,
            &req,
            http_ver,
            None,
            "none",
            StatusCode::FORBIDDEN,
            "forbidden",
            "Denied by <Location> ACL",
        );
    }

    // Enforce `<Location>` TLS requirement BEFORE parsing/verifying `Authorization`.
    if matches!(loc.encryption, Encryption::Required | Encryption::Always) && !conn.encrypted {
        let mut resp = deny_response_with_log(
            &state,
            &conn,
            &req,
            http_ver,
            None,
            "none",
            StatusCode::UPGRADE_REQUIRED,
            "upgrade_required",
            "TLS encryption required by <Location>",
        );
        resp.headers.set("Connection", "Upgrade");
        resp.headers.set("Upgrade", "TLS/1.2");
        return resp;
    }

    let loc_requires_auth = loc.auth_level != AuthLevel::Anon || !loc.names.is_empty();
    let loc_effective_auth = authz::resolve_auth_type(loc.auth_type, cfg.cupsd.default_auth_type);
    if loc.satisfy == Satisfy::All || !host_ok {
        if loc.auth_type == AuthType::Negotiate
            || (loc_requires_auth && loc_effective_auth == AuthType::Negotiate)
        {
            return deny_response_with_log(
                &state,
                &conn,
                &req,
                http_ver,
                None,
                "none",
                StatusCode::NOT_IMPLEMENTED,
                "unsupported_auth",
                "AuthType Negotiate is not implemented",
            );
        }
        if loc_requires_auth && loc_effective_auth == AuthType::None {
            return deny_response_with_log(
                &state,
                &conn,
                &req,
                http_ver,
                None,
                "none",
                StatusCode::FORBIDDEN,
                "forbidden",
                "AuthType None cannot satisfy authentication requirement",
            );
        }
    }

    let clean_path = req.uri.split(['?', '#']).next().unwrap_or(&req.uri);
    let is_probe = matches!(req.method, Method::Get | Method::Head)
        && matches!(clean_path, "/healthz" | "/readyz" | "/metrics");
    let is_ipp = req.method == Method::Post && is_ipp_content_type(req.content_type());

    // 3. Authenticate (skip PAM/shadow on unauthenticated probe endpoints; enforce throttling
    //    and strict AuthType scheme matching; NEVER fall back to SO_PEERCRED on invalid header!).
    let (auth_user, auth_groups, auth_method) = if (is_probe && !loc_requires_auth)
        || (!is_ipp && !loc_requires_auth && loc.auth_type == AuthType::None)
    {
        (None, Vec::new(), "none")
    } else {
        if req.headers.contains("authorization") {
            if let Err(retry_after) = check_auth_throttle(&state, conn.client_addr, Instant::now())
            {
                let mut resp = deny_response_with_log(
                    &state,
                    &conn,
                    &req,
                    http_ver,
                    None,
                    "throttled",
                    StatusCode::TOO_MANY_REQUESTS,
                    "throttled",
                    "Authentication attempts temporarily throttled",
                );
                resp.headers.set("Retry-After", retry_after.to_string());
                return resp;
            }
        }

        let (scheme_policy, allow_peercred, challenge_type) =
            resolve_request_auth_policy(loc, &cfg, is_ipp);
        match authenticate_request(
            &req,
            &conn,
            &cfg,
            &state.authenticator,
            scheme_policy,
            allow_peercred,
        )
        .await
        {
            AuthResult::Anonymous => (None, Vec::new(), "none"),
            AuthResult::Authenticated {
                user,
                groups,
                method,
            } => {
                if req.headers.contains("authorization") {
                    record_auth_success(&state, conn.client_addr);
                }
                (Some(user), groups, method)
            }
            AuthResult::InvalidAuthHeader { reason, detail } => {
                let delay = record_auth_failure(&state, conn.client_addr, Instant::now());
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                state.metrics.record_auth_failure(reason);
                return auth_challenge_or_fail_closed(
                    &state,
                    &conn,
                    &req,
                    http_ver,
                    "invalid",
                    challenge_type,
                    cfg.cupsd.default_auth_type,
                    detail,
                );
            }
        }
    };

    // 4. Enforce `<Location>` ACLs via `authz::check_location_for_auth` on EVERY request!
    let subject = Subject {
        user: auth_user.as_deref(),
        groups: &auth_groups,
        system_groups: &cfg.files.system_group_names,
        addr: conn.client_addr,
        host: peer_host,
        encrypted: conn.encrypted,
    };
    let auth_scheme = AuthScheme::parse(auth_method);
    match authz::check_location_for_auth(
        &locs,
        loc_path,
        req.method.as_str(),
        &subject,
        None,
        auth_scheme,
        cfg.cupsd.default_auth_type,
    ) {
        AccessDecision::Allowed => {}
        AccessDecision::UpgradeRequired => {
            let mut resp = deny_response_with_log(
                &state,
                &conn,
                &req,
                http_ver,
                auth_user.as_deref(),
                auth_method,
                StatusCode::UPGRADE_REQUIRED,
                "upgrade_required",
                "TLS encryption required by <Location>",
            );
            resp.headers.set("Connection", "Upgrade");
            resp.headers.set("Upgrade", "TLS/1.2");
            return resp;
        }
        AccessDecision::AuthRequired(required_auth) => {
            return auth_challenge_or_fail_closed(
                &state,
                &conn,
                &req,
                http_ver,
                auth_method,
                required_auth,
                cfg.cupsd.default_auth_type,
                "Authentication required by <Location>",
            );
        }
        AccessDecision::Forbidden => {
            return deny_response_with_log(
                &state,
                &conn,
                &req,
                http_ver,
                auth_user.as_deref(),
                auth_method,
                StatusCode::FORBIDDEN,
                "forbidden",
                "Denied by <Location> ACL",
            );
        }
    }

    // 5. Built-in observability probes (`/healthz`, `/readyz`, `/metrics`).
    if matches!(req.method, Method::Get | Method::Head) {
        let probe_resp = match clean_path {
            "/healthz" => Some(state.metrics.healthz_response()),
            "/readyz" => {
                let req_root = PathBuf::from(
                    cfg.files
                        .request_root
                        .as_deref()
                        .unwrap_or("/var/spool/cups"),
                );
                Some(
                    state
                        .metrics
                        .readyz_response(&state.registry, &state.jobs, &req_root),
                )
            }
            "/metrics" => Some(state.metrics.metrics_response(&state.registry, &state.jobs)),
            _ => None,
        };
        if let Some(resp) = probe_resp {
            let code = resp.status.0;
            let len = resp.body.len() as u64;
            state.metrics.record_http_request(req.method.as_str(), code);
            state.log.access(
                AccessCategory::Query,
                &host_log,
                auth_user.as_deref(),
                req.method.as_str(),
                &req.uri,
                http_ver,
                code,
                len,
                "-",
                "-",
            );
            return resp;
        }
    }

    // 5. IPP POST dispatch (`Content-Type: application/ipp`).
    if req.method == Method::Post && is_ipp_content_type(req.content_type()) {
        return dispatch_ipp_async(
            &state,
            &cfg,
            &conn,
            &req,
            auth_user,
            auth_groups,
            auth_method,
            &host_log,
            http_ver,
        )
        .await;
    }

    // 6. Plain OPTIONS.
    if req.method == Method::Options {
        state.metrics.record_http_request("OPTIONS", 200);
        state.log.access(
            AccessCategory::Query,
            &host_log,
            auth_user.as_deref(),
            "OPTIONS",
            &req.uri,
            http_ver,
            200,
            0,
            "-",
            "-",
        );
        return Response::status(StatusCode::OK).with_security_headers();
    }

    // 7. Web UI / CGI / Static routes (enforce `WebInterface No`!).
    if matches!(req.method, Method::Get | Method::Head | Method::Post) {
        if !cfg.cupsd.web_interface {
            state.metrics.record_http_request(req.method.as_str(), 403);
            state.log.access(
                AccessCategory::Query,
                &host_log,
                auth_user.as_deref(),
                req.method.as_str(),
                &req.uri,
                http_ver,
                403,
                0,
                "-",
                "-",
            );
            return Response::with_body(
                StatusCode::FORBIDDEN,
                "text/plain; charset=utf-8",
                b"Web interface is disabled.\n".to_vec(),
            )
            .with_security_headers();
        }

        let server_bin = PathBuf::from(cfg.files.server_bin.as_deref().unwrap_or("/usr/lib/cups"));
        let server_root = state.current_server_root();
        let doc_root = PathBuf::from(
            cfg.files
                .document_root
                .as_deref()
                .unwrap_or("/usr/share/cups/doc-root"),
        );
        let server_name = cfg.cupsd.server_name.clone().unwrap_or_else(local_hostname);

        let body_bytes = read_request_body_async(&req).await.unwrap_or_default();
        let cgi_ctx = CgiContext {
            server_bin: &server_bin,
            server_root: &server_root,
            cfg: &cfg,
            client_addr: conn.client_addr,
            server_name: &server_name,
            port: conn.port,
            encrypted: conn.encrypted,
            remote_user: auth_user.as_deref(),
            auth_type: (auth_method != "none").then_some(auth_method),
            timeout: DEFAULT_CGI_TIMEOUT,
        };

        let resp = if let Some(cgi_resp) = cgi::dispatch_async(&req, &body_bytes, &cgi_ctx).await {
            cgi_resp
        } else if matches!(req.method, Method::Get | Method::Head) {
            let static_resp = web::static_get_async(&req.uri, &doc_root).await;
            if static_resp.status == StatusCode::NOT_FOUND {
                web::render_builtin_ui(
                    &req.uri,
                    &cfg,
                    &state.registry,
                    &state.jobs,
                    &state.metrics,
                    &server_name,
                    auth_user.as_deref(),
                    &auth_groups,
                )
                .unwrap_or(static_resp)
            } else {
                static_resp
            }
        } else {
            Response::status(StatusCode::NOT_IMPLEMENTED).with_security_headers()
        };

        let code = resp.status.0;
        let len = resp.body.len() as u64;
        state.metrics.record_http_request(req.method.as_str(), code);
        state.log.access(
            AccessCategory::Query,
            &host_log,
            auth_user.as_deref(),
            req.method.as_str(),
            &req.uri,
            http_ver,
            code,
            len,
            "-",
            "-",
        );
        return resp;
    }

    state.metrics.record_http_request(req.method.as_str(), 501);
    state.log.access(
        AccessCategory::Query,
        &host_log,
        auth_user.as_deref(),
        req.method.as_str(),
        &req.uri,
        http_ver,
        501,
        0,
        "-",
        "-",
    );
    Response::status(StatusCode::NOT_IMPLEMENTED).with_security_headers()
}

fn is_ipp_content_type(ct: Option<&str>) -> bool {
    ct.is_some_and(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/ipp")
    })
}

async fn read_request_body_async(req: &Request) -> io::Result<Cow<'_, [u8]>> {
    if let Some(path) = req.body.spooled_path() {
        let bytes = tokio::fs::read(path).await?;
        Ok(Cow::Owned(bytes))
    } else {
        Ok(Cow::Borrowed(req.body.as_bytes()))
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn dispatch_ipp_async(
    state: &Arc<DaemonState>,
    cfg: &Config,
    conn: &ConnContext,
    req: &Request,
    auth_user: Option<String>,
    auth_groups: Vec<String>,
    auth_method: &'static str,
    host_log: &str,
    http_ver: (u8, u8),
) -> Response {
    let Ok(raw_body) = read_request_body_async(req).await else {
        state.metrics.record_http_request("POST", 500);
        return Response::status(StatusCode::INTERNAL);
    };

    let Ok((msg, consumed)) = ipp_codec::decode_with_limits(&raw_body, &DecodeLimits::default())
    else {
        state.metrics.record_http_request("POST", 400);
        state.log.access(
            AccessCategory::Action,
            host_log,
            auth_user.as_deref(),
            "POST",
            &req.uri,
            http_ver,
            400,
            0,
            "-",
            "-",
        );
        return Response::status(StatusCode::BAD_REQUEST);
    };

    let document = &raw_body[consumed..];
    let mime = state.current_mime();
    let server_root = state.current_server_root();

    let mut ctx = ops::Ctx::new(
        state.registry.as_ref(),
        cfg,
        conn.port,
        state.jobs.as_ref(),
        mime.as_ref(),
        state.subs.as_ref(),
        state.dnssd.as_ref(),
    );
    ctx.is_local = conn.local;
    ctx.is_encrypted = conn.encrypted;
    // Validated HTTP `Host:` is used ONLY for response URIs, NEVER for authz ACLs!
    ctx.hostname = req
        .headers
        .get("host")
        .map_or_else(local_hostname, extract_host_only);
    // Verified peer host for authz host masks (NEVER HTTP `Host:`).
    ctx.peer_host.clone_from(&conn.peer_host);
    ctx.document = document;
    ctx.server_root = server_root;
    ctx.client_addr = conn.client_addr;
    ctx.username.clone_from(&auth_user);
    ctx.user_groups = auth_groups;
    ctx.auth_method = Some(auth_method.to_string());

    // Wire Wave-2b daemon hooks: cancel_job, audit, event (D-Bus + DNS-SD + scheduler wakeup).
    ctx.on_cancel_job = Some(state.scheduler.cancel_hook());

    let log_for_audit = Arc::clone(&state.log);
    ctx.on_audit = Some(Arc::new(move |rec| {
        log_for_audit.audit_from_ops(rec, auth_method);
    }));

    let dbus_for_event = Arc::clone(&state.dbus);
    let sched_for_event = Arc::clone(&state.scheduler);
    ctx.on_event = Some(Arc::new(move |sig| {
        emit_dbus_event(&dbus_for_event, sig);
        sched_for_event.mark_dirty();
        sched_for_event.notify();
    }));

    let outcome = ops::dispatch_async(&msg, &ctx).await;

    let op_name = op::name(msg.code);
    let status_name = status::name(outcome.response.code);
    state.metrics.record_ipp_request(op_name, status_name);

    if is_scheduler_waking_op(msg.code) {
        state.scheduler.mark_dirty();
        state.scheduler.notify();
    }

    let Ok(encoded) = ipp_codec::encode(&outcome.response) else {
        state.metrics.record_http_request("POST", 500);
        return Response::status(StatusCode::INTERNAL);
    };

    let (http_code, mut resp) = if outcome.upgrade_required {
        state.metrics.record_auth_failure("upgrade_required");
        let mut r = Response::ipp(StatusCode::UPGRADE_REQUIRED, encoded);
        r.headers.set("Connection", "Upgrade");
        r.headers.set("Upgrade", "TLS/1.2");
        (426u16, r)
    } else if outcome.need_auth {
        let req_auth = outcome.auth_type.unwrap_or(AuthType::Default);
        if let Some(chal) = try_www_authenticate_header(req_auth, cfg.cupsd.default_auth_type) {
            state.metrics.record_auth_failure("unauthorized");
            let mut r = Response::ipp(StatusCode::UNAUTHORIZED, encoded);
            r.headers.set("WWW-Authenticate", chal);
            (401u16, r)
        } else if authz::resolve_auth_type(req_auth, cfg.cupsd.default_auth_type)
            == AuthType::Negotiate
        {
            state.metrics.record_auth_failure("unsupported_auth");
            (501u16, Response::ipp(StatusCode::NOT_IMPLEMENTED, encoded))
        } else {
            state.metrics.record_auth_failure("forbidden");
            (403u16, Response::ipp(StatusCode::FORBIDDEN, encoded))
        }
    } else {
        if matches!(
            outcome.response.code,
            status::ERROR_FORBIDDEN | status::ERROR_NOT_AUTHORIZED
        ) {
            state.metrics.record_auth_failure("forbidden");
        }
        (200u16, Response::ipp(StatusCode::OK, encoded))
    };

    resp.headers.set("X-Content-Type-Options", "nosniff");
    state.metrics.record_http_request("POST", http_code);
    state.log.access(
        classify_ipp_op(msg.code),
        host_log,
        auth_user.as_deref(),
        "POST",
        &req.uri,
        http_ver,
        http_code,
        resp.body.len() as u64,
        op_name,
        status_name,
    );
    resp
}

fn extract_host_only(raw_host: &str) -> String {
    let trimmed = raw_host.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((v6, _)) = rest.split_once(']') {
            return format!("[{v6}]");
        }
    }
    trimmed
        .rsplit_once(':')
        .map_or(trimmed, |(h, _)| h)
        .to_string()
}

const fn is_scheduler_waking_op(code: u16) -> bool {
    matches!(
        code,
        op::PRINT_JOB
            | op::PRINT_URI
            | op::SEND_DOCUMENT
            | op::SEND_URI
            | op::CLOSE_JOB
            | op::RELEASE_JOB
            | op::RESTART_JOB
            | op::REPROCESS_JOB
            | op::RESUBMIT_JOB
            | op::RESUME_JOB
            | op::PROMOTE_JOB
            | op::SCHEDULE_JOB_AFTER
            | op::CUPS_MOVE_JOB
            | op::CUPS_AUTHENTICATE_JOB
            | op::RESUME_PRINTER
            | op::ENABLE_PRINTER
            | op::CUPS_ACCEPT_JOBS
            | op::CUPS_ADD_MODIFY_PRINTER
            | op::CUPS_ADD_MODIFY_CLASS
            | op::RELEASE_HELD_NEW_JOBS
            | op::CANCEL_JOB
            | op::CANCEL_CURRENT_JOB
            | op::CANCEL_JOBS
            | op::CANCEL_MY_JOBS
            | op::PURGE_JOBS
    )
}

/// Build the default PAM-first [`Authenticator`] (with shadow fallback when PAM absent).
#[must_use]
pub fn default_authenticator() -> Arc<Authenticator> {
    Arc::new(Authenticator::new(AuthBackend::default()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use httpd::{Body, Headers};
    use ipp_codec::{tags, Attribute, IppMessage, Text, Value};
    use std::sync::atomic::AtomicU64;

    fn tmp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "yindle-cupsd-srv-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    struct StaticBearer;
    impl authn::TokenVerifier for StaticBearer {
        fn verify_bearer(&self, token: &str) -> Option<authn::VerifiedIdentity> {
            if token == "good-token" {
                Some(authn::VerifiedIdentity {
                    user: "admin-user".into(),
                    groups: vec!["lpadmin".into()],
                })
            } else {
                None
            }
        }
    }

    fn test_state(dir: &Path, cupsd_conf: &str) -> Arc<DaemonState> {
        let spool = dir.join("spool");
        let cache = dir.join("cache");
        let logs = dir.join("logs");
        let doc_root = dir.join("doc-root");
        for d in [&spool, &cache, &logs, &doc_root] {
            std::fs::create_dir_all(d).unwrap();
        }
        let (mut cupsd, diags) = cups_config::parse_cupsd_conf(cupsd_conf.as_bytes(), "cupsd.conf");
        assert!(!diags.has_errors(), "diags: {:?}", diags.entries);
        if !cupsd.policies.iter().any(|p| p.name == "default") {
            cupsd.policies.push(cups_config::default_policy());
        }
        let mut files = cups_config::CupsFilesConfig::defaults();
        files.server_root = Some(dir.to_string_lossy().into_owned());
        files.request_root = Some(spool.to_string_lossy().into_owned());
        files.cache_dir = Some(cache.to_string_lossy().into_owned());
        files.document_root = Some(doc_root.to_string_lossy().into_owned());
        files.error_log = Some(logs.join("error_log").to_string_lossy().into_owned());
        files.access_log = Some(logs.join("access_log").to_string_lossy().into_owned());
        files.page_log = Some(logs.join("page_log").to_string_lossy().into_owned());
        files.system_group_names = vec!["lpadmin".into()];

        let cfg = Config { cupsd, files };
        let httpd_cfg = Arc::new(build_server_config(&cfg));
        let log = Arc::new(LogManager::new(&cfg, cups_log::LogFormat::Text, false));
        let metrics = Arc::new(Metrics::new(0));
        let registry = Arc::new(RwLock::new(Registry::default()));
        let jobs = Arc::new(RwLock::new(Jobs::default()));
        let mime = Arc::new(RwLock::new(Arc::new(MimeDb::default())));
        let subs = Arc::new(RwLock::new(Subscriptions::new()));
        let dnssd = Arc::new(RwLock::new(None));
        let dbus = Arc::new(Notifier::noop());
        let cfg_lock = Arc::new(RwLock::new(Arc::new(cfg.clone())));
        let root_lock = Arc::new(RwLock::new(dir.to_path_buf()));
        let tls = init_tls(&cfg, dir, &log).unwrap();
        let clients_sem = build_clients_semaphore(&cfg);
        let scheduler = Scheduler::new(
            Arc::clone(&cfg_lock),
            Arc::clone(&registry),
            Arc::clone(&jobs),
            Arc::clone(&mime),
            Arc::clone(&subs),
            Arc::clone(&log),
            Arc::clone(&metrics),
            Arc::clone(&dbus),
            Arc::clone(&root_lock),
            crate::scheduler::SchedulerOptions::default(),
        );
        let authenticator = Arc::new(
            Authenticator::new(AuthBackend::ShadowOnly).with_token_verifier(Arc::new(StaticBearer)),
        );

        Arc::new(DaemonState {
            cfg: cfg_lock,
            httpd_cfg: Arc::new(RwLock::new(httpd_cfg)),
            registry,
            jobs,
            mime,
            subs,
            dnssd,
            tls: Arc::new(RwLock::new(tls)),
            authenticator,
            log,
            metrics,
            dbus,
            scheduler,
            server_root: root_lock,
            clients_sem: Arc::new(RwLock::new(clients_sem)),
            host_clients: Arc::new(Mutex::new(HashMap::new())),
            clients_drained: Arc::new(Notify::new()),
        })
    }

    fn make_req(method: Method, uri: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Request {
        let mut h = Headers::new();
        h.set("Host", "localhost:631");
        for (k, v) in headers {
            h.set(k, *v);
        }
        Request {
            method,
            method_token: method.as_str().into(),
            uri: uri.into(),
            version: HttpVersion::V11,
            headers: h,
            body: if body.is_empty() {
                Body::Empty
            } else {
                Body::Bytes(body)
            },
            keep_alive: true,
            wants_tls_upgrade: false,
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn location_acl_invalid_auth_no_peercred_fallback_and_web_interface() {
        let dir = tmp_dir("acl");
        let conf = "\
LogLevel info
AccessLogLevel all
WebInterface Yes
DefaultAuthType Basic
<Location />
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /admin-gate>
  AuthType Bearer
  Require user @SYSTEM
  Encryption Required
  Order allow,deny
  Allow from 127.0.0.1
</Location>
";
        let state = test_state(&dir, conf);
        let local_conn = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: Some(0), // Simulate Unix socket peercred for root!
            encrypted: false,
        };

        // 1. Invalid Authorization header MUST return 401 and MUST NOT fall back to SO_PEERCRED!
        let bad_hdr = make_req(
            Method::Get,
            "/",
            &[("Authorization", "BadSchemeOnly")],
            vec![],
        );
        let r1 = dispatch_http_request(Arc::clone(&state), local_conn.clone(), bad_hdr).await;
        assert_eq!(r1.status, StatusCode::UNAUTHORIZED);
        assert!(r1.headers.get("www-authenticate").is_some());

        let bad_creds = make_req(
            Method::Get,
            "/",
            &[("Authorization", "Bearer wrong-token")],
            vec![],
        );
        let r2 = dispatch_http_request(Arc::clone(&state), local_conn.clone(), bad_creds).await;
        assert_eq!(r2.status, StatusCode::UNAUTHORIZED);

        // 2. `/admin-gate` requires TLS -> 426 Upgrade Required on plaintext
        let admin_plain = make_req(Method::Get, "/admin-gate", &[], vec![]);
        let r3 = dispatch_http_request(Arc::clone(&state), local_conn.clone(), admin_plain).await;
        assert_eq!(r3.status, StatusCode::UPGRADE_REQUIRED);
        assert_eq!(r3.headers.get("upgrade"), Some("TLS/1.2"));

        // 3. `/admin-gate` over TLS without auth (and no peercred) -> 401 with Bearer challenge
        let tls_anon = ConnContext {
            encrypted: true,
            peer_uid: None,
            ..local_conn.clone()
        };
        let r4 = dispatch_http_request(
            Arc::clone(&state),
            tls_anon.clone(),
            make_req(Method::Get, "/admin-gate", &[], vec![]),
        )
        .await;
        assert_eq!(r4.status, StatusCode::UNAUTHORIZED);
        assert!(r4
            .headers
            .get("www-authenticate")
            .unwrap()
            .starts_with("Bearer "));

        // 4. Remote IP denied by `<Location />` -> 403 Forbidden
        let remote_conn = ConnContext {
            local: false,
            client_addr: "203.0.113.5".parse().unwrap(),
            peer_host: None,
            peer_uid: None,
            ..local_conn.clone()
        };
        let r5 = dispatch_http_request(
            Arc::clone(&state),
            remote_conn,
            make_req(Method::Get, "/healthz", &[], vec![]),
        )
        .await;
        assert_eq!(r5.status, StatusCode::FORBIDDEN);

        // 5. Local `/healthz`, `/readyz`, `/metrics`, and built-in Web UI `/`
        let hz = dispatch_http_request(
            Arc::clone(&state),
            tls_anon.clone(),
            make_req(Method::Get, "/healthz", &[], vec![]),
        )
        .await;
        assert_eq!(hz.status, StatusCode::OK);
        let rz = dispatch_http_request(
            Arc::clone(&state),
            tls_anon.clone(),
            make_req(Method::Get, "/readyz", &[], vec![]),
        )
        .await;
        assert_eq!(rz.status, StatusCode::OK);
        let met = dispatch_http_request(
            Arc::clone(&state),
            tls_anon.clone(),
            make_req(Method::Get, "/metrics", &[], vec![]),
        )
        .await;
        assert_eq!(met.status, StatusCode::OK);
        let ui = dispatch_http_request(
            Arc::clone(&state),
            tls_anon.clone(),
            make_req(Method::Get, "/", &[], vec![]),
        )
        .await;
        assert_eq!(ui.status, StatusCode::OK);
        assert!(String::from_utf8(ui.body)
            .unwrap()
            .contains("Yindle Print Scheduler"));

        // 6. Authenticated IPP request logs real username (`admin-user`) in access_log!
        let mut ipp = IppMessage::new(op::CUPS_GET_PRINTERS);
        ipp.request_id = 1;
        let g = ipp.group_mut(tags::OPERATION);
        g.attributes.push(Attribute::new(
            "attributes-charset",
            tags::CHARSET,
            vec![Value::Charset(Text::from("utf-8"))],
        ));
        g.attributes.push(Attribute::new(
            "attributes-natural-language",
            tags::LANGUAGE,
            vec![Value::NaturalLanguage(Text::from("en"))],
        ));
        let ipp_bytes = ipp_codec::encode(&ipp).unwrap();
        let ipp_req = make_req(
            Method::Post,
            "/admin-gate",
            &[
                ("Content-Type", "application/ipp"),
                ("Authorization", "Bearer good-token"),
            ],
            ipp_bytes,
        );
        let r_ipp = dispatch_http_request(Arc::clone(&state), tls_anon.clone(), ipp_req).await;
        assert_eq!(r_ipp.status, StatusCode::OK);
        let access_log = std::fs::read_to_string(dir.join("logs").join("access_log")).unwrap();
        assert!(access_log.contains("admin-user"));

        // 7. `OPTIONS *` + `Upgrade: TLS/1.2` returns 101 Switching Protocols
        let mut opt_up = make_req(Method::Options, "*", &[], vec![]);
        opt_up.wants_tls_upgrade = true;
        let r_up = dispatch_http_request(Arc::clone(&state), local_conn.clone(), opt_up).await;
        assert_eq!(r_up.status, StatusCode::SWITCHING_PROTOCOLS);

        // Plain OPTIONS returns 200
        let r_opt = dispatch_http_request(
            Arc::clone(&state),
            local_conn.clone(),
            make_req(Method::Options, "*", &[], vec![]),
        )
        .await;
        assert_eq!(r_opt.status, StatusCode::OK);

        // 8. `WebInterface No` blocks UI/static/CGI with 403
        {
            let mut next = (*state.current_cfg()).clone();
            next.cupsd.web_interface = false;
            *state.cfg.write().unwrap() = Arc::new(next);
        }
        let r_noweb = dispatch_http_request(
            Arc::clone(&state),
            tls_anon,
            make_req(Method::Get, "/printers", &[], vec![]),
        )
        .await;
        assert_eq!(r_noweb.status, StatusCode::FORBIDDEN);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fail_closed_tls_and_safe_unix_socket_and_client_limits() {
        let dir = tmp_dir("tls_unix");
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.create_self_signed_certs = false;
        cfg.files.server_keychain = Some(dir.join("empty_ssl").to_string_lossy().into_owned());
        cfg.cupsd.listeners.push(cups_config::Listener {
            addr: ListenAddr::Tcp("127.0.0.1:0".parse().unwrap()),
            ssl: true,
        });
        let log = LogManager::new(&cfg, cups_log::LogFormat::Text, false);
        // Explicit SSLListen MUST fail closed when cert is missing and CreateSelfSignedCerts=No!
        assert!(init_tls(&cfg, &dir, &log).is_err());

        // Safe bind_unix refuses to overwrite regular file and sets 0666 mode (never 0777!)
        let regular = dir.join("not_a_socket");
        std::fs::write(&regular, b"keep").unwrap();
        assert!(bind_unix(&regular).is_err());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let sock = dir.join("cups.sock");
            let l1 = bind_unix(&sock).unwrap();
            let mode = std::fs::symlink_metadata(&sock)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o666);
            drop(l1);
            // Atomic replacement of existing socket succeeds
            let _l2 = bind_unix(&sock).unwrap();
        });

        // Client limits (MaxClients & MaxClientsPerHost)
        let state = test_state(
            &dir,
            "MaxClients 2\nMaxClientsPerHost 1\n<Location />\n  Order allow,deny\n</Location>\n",
        );
        let ip1: IpAddr = "127.0.0.1".parse().unwrap();
        let ip2: IpAddr = "127.0.0.2".parse().unwrap();
        let ip3: IpAddr = "127.0.0.3".parse().unwrap();
        let g1 = ClientGuard::try_acquire(Arc::clone(&state), ip1).unwrap();
        // Per-host cap blocks second from ip1
        assert!(ClientGuard::try_acquire(Arc::clone(&state), ip1).is_none());
        let g2 = ClientGuard::try_acquire(Arc::clone(&state), ip2).unwrap();
        // Global MaxClients=2 blocks ip3
        assert!(ClientGuard::try_acquire(Arc::clone(&state), ip3).is_none());
        drop(g1);
        drop(g2);
        assert_eq!(state.metrics.active_clients(), 0);

        assert_eq!(extract_host_only("[::1]:631"), "[::1]");
        assert_eq!(extract_host_only("print.local:8631"), "print.local");
        assert_ne!(local_hostname(), "");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------------------------------------------------------------
    // Live loopback TLS / RFC 2817 / overload / IPP outcome tests
    // ---------------------------------------------------------------------

    use tokio::io::AsyncReadExt;
    use tokio_rustls::rustls;

    /// Test-only verifier accepting the daemon's freshly generated self-signed cert.
    #[derive(Debug)]
    struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    pub(crate) fn tls_connector(tls12_only: bool) -> tokio_rustls::TlsConnector {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
            &[&rustls::version::TLS12]
        } else {
            rustls::DEFAULT_VERSIONS
        };
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
    }

    async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> String {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut byte).await.unwrap();
            if n == 0 {
                break;
            }
            buf.push(byte[0]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn http_roundtrip<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, raw: &[u8]) -> String {
        s.write_all(raw).await.unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    fn ipp_request(code: u16, printer: Option<&str>) -> IppMessage {
        let mut ipp = IppMessage::new(code);
        ipp.request_id = 7;
        let g = ipp.group_mut(tags::OPERATION);
        g.attributes.push(Attribute::new(
            "attributes-charset",
            tags::CHARSET,
            vec![Value::Charset(Text::from("utf-8"))],
        ));
        g.attributes.push(Attribute::new(
            "attributes-natural-language",
            tags::LANGUAGE,
            vec![Value::NaturalLanguage(Text::from("en"))],
        ));
        if let Some(p) = printer {
            g.attributes.push(Attribute::new(
                "printer-uri",
                tags::URI,
                vec![Value::Uri(Text::from(format!(
                    "ipp://localhost/printers/{p}"
                )))],
            ));
        }
        ipp
    }

    const LIVE_CONF: &str = "\
LogLevel debug
ServerName localhost
WebInterface Yes
DefaultAuthType Basic
<Location />
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Policy default>
  <Limit CUPS-Add-Modify-Printer>
    AuthType Bearer
    Require user @SYSTEM
    Order deny,allow
  </Limit>
  <Limit CUPS-Add-Modify-Class>
    Encryption Required
    Order deny,allow
  </Limit>
  <Limit CUPS-Delete-Class>
    Order allow,deny
    Deny from all
  </Limit>
  <Limit All>
    Order deny,allow
  </Limit>
</Policy>
";

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn live_tls_first_byte_rfc2817_upgrade_unix_and_overload() {
        let dir = tmp_dir("live_tls");
        let state = test_state(&dir, LIVE_CONF);
        assert!(state.current_tls().is_some());
        let (tx, rx) = watch::channel(false);

        let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain.local_addr().unwrap();
        let ssl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssl_addr = ssl.local_addr().unwrap();
        let sock = dir.join("live.sock");
        let unix = bind_unix(&sock).unwrap();
        let t1 = tokio::spawn(accept_tcp_loop(
            plain,
            false,
            Arc::clone(&state),
            rx.clone(),
        ));
        let t2 = tokio::spawn(accept_tcp_loop(ssl, true, Arc::clone(&state), rx.clone()));
        let t3 = tokio::spawn(accept_unix_loop(unix, Arc::clone(&state), rx.clone()));

        let connector = tls_connector(false);
        let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();

        // 1. First-byte TLS (`SSLListen`) GET /healthz (TLS 1.2 client).
        let tcp = tokio::net::TcpStream::connect(ssl_addr).await.unwrap();
        let mut tls = tls_connector(true).connect(sni.clone(), tcp).await.unwrap();
        let resp = http_roundtrip(
            &mut tls,
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

        // 2. Plaintext on the SSL listener fails the handshake and is dropped.
        let mut bogus = tokio::net::TcpStream::connect(ssl_addr).await.unwrap();
        let junk = http_roundtrip(&mut bogus, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(!junk.starts_with("HTTP/1.1 200"));

        // 3. RFC 2817 `OPTIONS *` + `Upgrade: TLS/1.2` -> 101 -> TLS on same socket.
        let mut up = tokio::net::TcpStream::connect(plain_addr).await.unwrap();
        up.write_all(
            b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\n\r\n",
        )
        .await
        .unwrap();
        let head = read_head(&mut up).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert!(head.to_ascii_lowercase().contains("upgrade: tls/1.2"));
        let mut up_tls = connector.connect(sni.clone(), up).await.unwrap();
        let resp = http_roundtrip(
            &mut up_tls,
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("yindle_active_clients"));

        // 4. Unix domain socket with SO_PEERCRED.
        let mut us = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let resp = http_roundtrip(
            &mut us,
            b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

        // 5. Large (> spool threshold) IPP body is spooled to disk and still decoded.
        let mut big = ipp_codec::encode(&ipp_request(op::CUPS_GET_PRINTERS, None)).unwrap();
        big.extend(std::iter::repeat_n(
            b'x',
            httpd::DEFAULT_SPOOL_THRESHOLD + 4096,
        ));
        let mut raw = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            big.len()
        )
        .into_bytes();
        raw.extend_from_slice(&big);
        let mut bs = tokio::net::TcpStream::connect(plain_addr).await.unwrap();
        let resp = http_roundtrip(&mut bs, &raw).await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "{}",
            &resp[..resp.len().min(200)]
        );

        // 6. MaxClients saturation -> 503 Service Unavailable (TCP and Unix).
        *state.clients_sem.write().unwrap() = Some(Arc::new(Semaphore::new(0)));
        let mut over = tokio::net::TcpStream::connect(plain_addr).await.unwrap();
        let resp = http_roundtrip(&mut over, b"").await;
        assert!(resp.starts_with("HTTP/1.1 503"), "{resp}");
        let mut over_u = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let resp = http_roundtrip(&mut over_u, b"").await;
        assert!(resp.starts_with("HTTP/1.1 503"), "{resp}");
        *state.clients_sem.write().unwrap() = None;

        // 7. TLS disabled at runtime: SSL listener drops, upgrade answers 501.
        *state.tls.write().unwrap() = None;
        let mut no_tls = tokio::net::TcpStream::connect(ssl_addr).await.unwrap();
        assert_eq!(http_roundtrip(&mut no_tls, b"x").await, "");
        let mut up2 = tokio::net::TcpStream::connect(plain_addr).await.unwrap();
        up2.write_all(
            b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\n\r\n",
        )
        .await
        .unwrap();
        let resp = read_head(&mut up2).await;
        assert!(resp.starts_with("HTTP/1.1 501"), "{resp}");

        tx.send(true).unwrap();
        for t in [t1, t2, t3] {
            tokio::time::timeout(Duration::from_secs(5), t)
                .await
                .unwrap()
                .unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ipp_policy_outcomes_events_bad_bodies_and_methods() {
        let dir = tmp_dir("ipp_outcomes");
        let state = test_state(&dir, LIVE_CONF);
        let conn = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: None,
            encrypted: false,
        };
        let post = |body: Vec<u8>, auth: Option<&str>| {
            let mut hdrs = vec![("Content-Type", "application/ipp")];
            if let Some(a) = auth {
                hdrs.push(("Authorization", a));
            }
            make_req(Method::Post, "/admin/", &hdrs, body)
        };

        // Malformed IPP -> 400.
        let r = dispatch_http_request(Arc::clone(&state), conn.clone(), post(vec![1, 2, 3], None))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);

        // Anonymous CUPS-Add-Modify-Printer -> IPP need_auth -> HTTP 401 + Bearer challenge.
        let mut add = ipp_request(op::CUPS_ADD_MODIFY_PRINTER, Some("q1"));
        add.group_mut(tags::PRINTER).attributes.push(Attribute::new(
            "device-uri",
            tags::URI,
            vec![Value::Uri(Text::from("socket://192.0.2.10:9100"))],
        ));
        let add_bytes = ipp_codec::encode(&add).unwrap();
        let r = dispatch_http_request(
            Arc::clone(&state),
            conn.clone(),
            post(add_bytes.clone(), None),
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert!(r
            .headers
            .get("www-authenticate")
            .unwrap()
            .starts_with("Bearer"));

        // Authenticated (Bearer -> admin-user in @SYSTEM) succeeds and fires events.
        let r = dispatch_http_request(
            Arc::clone(&state),
            conn.clone(),
            post(add_bytes, Some("Bearer good-token")),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);
        let (decoded, _) = ipp_codec::decode(&r.body).unwrap();
        assert!(
            state.registry.read().unwrap().find("q1").is_some(),
            "status=0x{:04x} {:?}",
            decoded.code,
            decoded.find(tags::OPERATION, "status-message")
        );

        // CUPS-Add-Modify-Class over plaintext -> 426 Upgrade Required.
        let mut cls = ipp_request(op::CUPS_ADD_MODIFY_CLASS, None);
        cls.group_mut(tags::OPERATION)
            .attributes
            .push(Attribute::new(
                "printer-uri",
                tags::URI,
                vec![Value::Uri(Text::from("ipp://localhost/classes/c1"))],
            ));
        let r = dispatch_http_request(
            Arc::clone(&state),
            conn.clone(),
            post(ipp_codec::encode(&cls).unwrap(), Some("Bearer good-token")),
        )
        .await;
        assert_eq!(r.status, StatusCode::UPGRADE_REQUIRED);
        assert_eq!(r.headers.get("upgrade"), Some("TLS/1.2"));

        // CUPS-Delete-Class denied by policy -> HTTP 200 carrying IPP forbidden status.
        let mut del = ipp_request(op::CUPS_DELETE_CLASS, None);
        del.group_mut(tags::OPERATION)
            .attributes
            .push(Attribute::new(
                "printer-uri",
                tags::URI,
                vec![Value::Uri(Text::from("ipp://localhost/classes/c1"))],
            ));
        let before = state
            .metrics
            .render_prometheus(&state.registry, &state.jobs);
        let r = dispatch_http_request(
            Arc::clone(&state),
            conn.clone(),
            post(ipp_codec::encode(&del).unwrap(), Some("Bearer good-token")),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);
        let after = state
            .metrics
            .render_prometheus(&state.registry, &state.jobs);
        assert_ne!(before, after);

        // Non-IPP POST with no CGI program -> 501; unsupported method -> 501.
        let r = dispatch_http_request(
            Arc::clone(&state),
            conn.clone(),
            make_req(
                Method::Post,
                "/nothing-here",
                &[("Content-Type", "text/plain")],
                b"x".to_vec(),
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED);
        let r = dispatch_http_request(
            Arc::clone(&state),
            conn.clone(),
            make_req(Method::Delete, "/whatever", &[], vec![]),
        )
        .await;
        assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED);

        // Static file present in DocumentRoot is served instead of the built-in UI.
        std::fs::write(dir.join("doc-root").join("index.html"), b"<p>static</p>").unwrap();
        let r = dispatch_http_request(
            Arc::clone(&state),
            conn.clone(),
            make_req(Method::Get, "/index.html", &[], vec![]),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, b"<p>static</p>");

        // HTTP/1.0 + remote OPTIONS upgrade attempt denied by <Location /> -> 403.
        let mut opt = make_req(Method::Options, "*", &[], vec![]);
        opt.wants_tls_upgrade = true;
        opt.version = HttpVersion::V10;
        let remote = ConnContext {
            local: false,
            client_addr: "198.51.100.7".parse().unwrap(),
            peer_host: None,
            ..conn.clone()
        };
        let r = dispatch_http_request(Arc::clone(&state), remote, opt).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);

        // Basic credentials that fail shadow auth -> 401 (never peercred fallback).
        let r = dispatch_http_request(
            Arc::clone(&state),
            ConnContext {
                peer_uid: Some(0),
                ..conn.clone()
            },
            make_req(
                Method::Get,
                "/",
                &[("Authorization", "Basic bm9ib2R5LXB3Ondyb25n")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);

        // Peercred (no Authorization header) maps uid -> user for local socket.
        let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&dir).unwrap());
        let r = dispatch_http_request(
            Arc::clone(&state),
            ConnContext {
                peer_uid: Some(me),
                ..conn.clone()
            },
            make_req(Method::Get, "/healthz", &[], vec![]),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);

        assert_eq!(
            www_authenticate_header(AuthType::Default, AuthType::Bearer)
                .split(' ')
                .next(),
            Some("Bearer")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn activated_fds_are_adopted_and_ssl_fails_closed_without_tls() {
        let dir = tmp_dir("activated");
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        let log = LogManager::new(&cfg, cups_log::LogFormat::Text, false);

        let std_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = std_tcp.local_addr().unwrap();
        let unix_path = dir.join("act.sock");
        let std_unix = std::os::unix::net::UnixListener::bind(&unix_path).unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();

        // Configured listeners: the activated TCP addr (covered) + the activated unix path (covered)
        // + a fresh ephemeral TCP listener (bound in addition).
        cfg.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp(tcp_addr),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Unix(unix_path.clone()),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Tcp("127.0.0.1:0".parse().unwrap()),
                ssl: false,
            },
        ];
        let fds: Vec<OwnedFd> = vec![
            OwnedFd::from(std_tcp),
            OwnedFd::from(std_unix),
            OwnedFd::from(udp),
            OwnedFd::from(file),
        ];
        let bound = bind_listeners_with_activated(&cfg, false, &log, fds)
            .await
            .unwrap();
        // 1 activated TCP + 1 activated unix + 1 freshly-bound TCP (UDP is a socket of
        // family AF_INET and is adopted as TCP only if listen works; /dev/null ignored).
        let tcp_count = bound
            .iter()
            .filter(|b| matches!(b, BoundListener::Tcp { .. }))
            .count();
        let unix_count = bound
            .iter()
            .filter(|b| matches!(b, BoundListener::Unix { .. }))
            .count();
        assert!(tcp_count >= 2, "tcp_count={tcp_count}");
        assert_eq!(unix_count, 1);
        drop(bound);

        // Activated listener configured as SSLListen without TLS -> fail closed.
        let std_tcp2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = std_tcp2.local_addr().unwrap();
        cfg.cupsd.listeners = vec![cups_config::Listener {
            addr: ListenAddr::Tcp(addr2),
            ssl: true,
        }];
        assert!(adopt_activated_fd(OwnedFd::from(std_tcp2), &cfg, false, &log).is_err());
        // Configured SSLListen (not activated) without TLS also fails closed.
        assert!(bind_listeners_with_activated(&cfg, false, &log, Vec::new())
            .await
            .is_err());

        // Unbindable listeners only -> AddrNotAvailable.
        cfg.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp("192.0.2.1:9".parse().unwrap()),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Unix(dir.join("missing-parent-file").join("x.sock")),
                ssl: false,
            },
        ];
        std::fs::write(dir.join("missing-parent-file"), b"file").unwrap();
        let err = bind_listeners_with_activated(&cfg, false, &log, Vec::new())
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);

        // tcp_already_covered wildcard semantics.
        let mut covered = HashSet::new();
        covered.insert("0.0.0.0:631".parse::<SocketAddr>().unwrap());
        assert!(tcp_already_covered(
            "127.0.0.1:631".parse().unwrap(),
            &covered
        ));
        assert!(!tcp_already_covered(
            "127.0.0.1:632".parse().unwrap(),
            &covered
        ));

        // TLS option variants and valid mTLS CA discovery.
        let ca_seed_dir = dir.join("ca_seed");
        let _ = cups_tls::load_or_create(&ca_seed_dir, "test-client-ca").unwrap();
        let valid_ca_pem = std::fs::read(ca_seed_dir.join("server.crt")).unwrap();
        let ssl_dir = dir.join("ssl");
        std::fs::create_dir_all(&ssl_dir).unwrap();
        std::fs::write(ssl_dir.join("client-ca.pem"), &valid_ca_pem).unwrap();
        let mut opts = cfg.cupsd.tls_options.clone();
        opts.min_version = CfgTlsVersion::V1_3;
        opts.max_version = CfgTlsVersion::V1_3;
        opts.deny_cbc = true;
        let tc = build_tls_config(&opts, &ssl_dir).unwrap();
        assert!(matches!(tc.client_auth, ClientAuth::OptionalCaFile(_)));
        opts.min_version = CfgTlsVersion::V1_2;
        opts.max_version = CfgTlsVersion::V1_2;
        assert!(build_tls_config(&opts, &ssl_dir).is_ok());
        opts.max_version = CfgTlsVersion::V1_1;
        assert!(build_tls_config(&opts, &ssl_dir).is_err());
        opts.max_version = CfgTlsVersion::V1_0;
        assert!(build_tls_config(&opts, &ssl_dir).is_err());

        // Invalid TLS options: warn & disable when no SSL listener; fail when SSLListen.
        let mut bad = cfg.clone();
        bad.cupsd.tls_options.max_version = CfgTlsVersion::V1_0;
        bad.cupsd.listeners.clear();
        assert!(init_tls(&bad, &dir, &log).unwrap().is_none());
        bad.cupsd.listeners.push(cups_config::Listener {
            addr: ListenAddr::Tcp("127.0.0.1:0".parse().unwrap()),
            ssl: true,
        });
        assert!(init_tls(&bad, &dir, &log).is_err());
        // Missing cert without self-signed creation and no SSL listener -> disabled.
        let mut nocert = cfg.clone();
        nocert.cupsd.listeners.clear();
        nocert.files.create_self_signed_certs = false;
        nocert.files.server_keychain = Some(dir.join("nocert").to_string_lossy().into_owned());
        assert!(init_tls(&nocert, &dir, &log).unwrap().is_none());

        // MaxRequestSize explicit value is honored.
        let mut sized = cfg.clone();
        sized.cupsd.max_request_size = 4096;
        assert_eq!(build_server_config(&sized).max_body, Some(4096));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn m1_encryption_and_host_acl_precede_auth_and_throttling() {
        let dir = tmp_dir("m1_order_throttle");
        let conf = "\
DefaultAuthType Basic
<Location />
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /admin-gate>
  AuthType Bearer
  Require user @SYSTEM
  Encryption Required
  Order allow,deny
  Allow from 127.0.0.1
</Location>
";
        let state = test_state(&dir, conf);
        let local_plain = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: None,
            encrypted: false,
        };
        let remote_plain = ConnContext {
            local: false,
            port: 631,
            client_addr: "203.0.113.5".parse().unwrap(),
            peer_host: None,
            peer_uid: None,
            encrypted: false,
        };

        // 1. M-1: Plaintext `/admin-gate` returns 426 BEFORE parsing/verifying credentials
        //    (valid Bearer, invalid Basic, and malformed header all return identical 426!).
        for auth in [
            "Bearer good-token",
            "Basic bm9ib2R5Ondyb25n",
            "MalformedNoParam",
        ] {
            let r = dispatch_http_request(
                Arc::clone(&state),
                local_plain.clone(),
                make_req(
                    Method::Get,
                    "/admin-gate",
                    &[("Authorization", auth)],
                    vec![],
                ),
            )
            .await;
            assert_eq!(r.status, StatusCode::UPGRADE_REQUIRED, "auth={auth}");
            assert_eq!(r.headers.get("upgrade"), Some("TLS/1.2"));
        }

        // 2. M-1: Disallowed remote host gets 403 (never 426 on /admin-gate or 401 oracle on /healthz).
        let r_rem_admin = dispatch_http_request(
            Arc::clone(&state),
            remote_plain.clone(),
            make_req(
                Method::Get,
                "/admin-gate",
                &[("Authorization", "Basic bm9ib2R5Ondyb25n")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_rem_admin.status, StatusCode::FORBIDDEN);

        let r_rem_hz = dispatch_http_request(
            Arc::clone(&state),
            remote_plain,
            make_req(
                Method::Get,
                "/healthz",
                &[("Authorization", "Basic bm9ib2R5Ondyb25n")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_rem_hz.status, StatusCode::FORBIDDEN);

        // 3. M-1: Allowed host hitting `/healthz` with bad Authorization never invokes auth or leaks 401.
        let r_local_hz = dispatch_http_request(
            Arc::clone(&state),
            local_plain.clone(),
            make_req(
                Method::Get,
                "/healthz",
                &[("Authorization", "Basic bm9ib2R5Ondyb25n")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_local_hz.status, StatusCode::OK);

        // 4. M-1: Bounded per-source auth-failure throttling locks out repeated failures -> 429.
        let tls_local = ConnContext {
            encrypted: true,
            ..local_plain
        };
        for attempt in 0..AUTH_LOCKOUT_THRESHOLD {
            let r = dispatch_http_request(
                Arc::clone(&state),
                tls_local.clone(),
                make_req(
                    Method::Get,
                    "/admin-gate",
                    &[("Authorization", "Bearer wrong-token")],
                    vec![],
                ),
            )
            .await;
            assert_eq!(
                r.status,
                StatusCode::UNAUTHORIZED,
                "attempt {attempt} should still return 401 before lockout"
            );
        }
        // Even a valid token from the throttled source IP is blocked with 429 during cooldown!
        let r_locked = dispatch_http_request(
            Arc::clone(&state),
            tls_local,
            make_req(
                Method::Get,
                "/admin-gate",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_locked.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(r_locked.headers.get("retry-after").is_some());

        // Different source IP / fresh state is unaffected, and successful auth resets failures
        // before lockout.
        let dir2 = tmp_dir("m1_reset");
        let state2 = test_state(&dir2, conf);
        std::fs::create_dir_all(dir2.join("doc-root").join("admin-gate")).unwrap();
        std::fs::write(dir2.join("doc-root").join("admin-gate").join("ok"), b"ok").unwrap();
        let tls_local2 = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: None,
            encrypted: true,
        };
        for _ in 0..(AUTH_LOCKOUT_THRESHOLD - 1) {
            let r = dispatch_http_request(
                Arc::clone(&state2),
                tls_local2.clone(),
                make_req(
                    Method::Get,
                    "/admin-gate/ok",
                    &[("Authorization", "Bearer wrong-token")],
                    vec![],
                ),
            )
            .await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        }
        let r_ok = dispatch_http_request(
            Arc::clone(&state2),
            tls_local2,
            make_req(
                Method::Get,
                "/admin-gate/ok",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_ok.status, StatusCode::OK);
        assert_eq!(r_ok.body, b"ok");

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn m2_i17_auth_type_scheme_enforcement_and_negotiate_fail_closed() {
        let dir = tmp_dir("m2_schemes");
        let conf = "\
DefaultAuthType Negotiate
<Location />
  Encryption Required
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /bearer>
  AuthType Bearer
  Require user @SYSTEM
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /basic>
  AuthType Basic
  Require valid-user
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /neg>
  AuthType Negotiate
  Require valid-user
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /def>
  AuthType Default
  Require valid-user
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /any.html>
  AuthType Bearer
  Require user @SYSTEM
  Order deny,allow
  Deny from all
  Allow from 127.0.0.1
  Satisfy Any
</Location>
";
        let state = test_state(&dir, conf);
        let plain_conn = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: Some(0),
            encrypted: false,
        };
        let tls_conn = ConnContext {
            encrypted: true,
            ..plain_conn.clone()
        };

        // 1. RFC 2817 OPTIONS * upgrade still yields 101 even when `<Location />` has Encryption Required,
        //    and ignores any attached Authorization header without running PAM/shadow!
        let mut opt_up = make_req(
            Method::Options,
            "*",
            &[
                ("Connection", "Upgrade"),
                ("Upgrade", "TLS/1.2"),
                ("Authorization", "Basic bm9ib2R5Ondyb25n"),
            ],
            vec![],
        );
        opt_up.wants_tls_upgrade = true;
        let r_up = dispatch_http_request(Arc::clone(&state), plain_conn, opt_up).await;
        assert_eq!(r_up.status, StatusCode::SWITCHING_PROTOCOLS);

        // 2. `/bearer` (`AuthType Bearer`) rejects Basic and Unix peercred -> 401 + Bearer challenge!
        let r_basic_on_bearer = dispatch_http_request(
            Arc::clone(&state),
            tls_conn.clone(),
            make_req(
                Method::Get,
                "/bearer",
                &[("Authorization", "Basic cm9vdDpzZWNyZXQ=")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_basic_on_bearer.status, StatusCode::UNAUTHORIZED);
        assert!(r_basic_on_bearer
            .headers
            .get("www-authenticate")
            .unwrap()
            .starts_with("Bearer "));

        let r_peer_on_bearer = dispatch_http_request(
            Arc::clone(&state),
            tls_conn.clone(),
            make_req(Method::Get, "/bearer", &[], vec![]),
        )
        .await;
        assert_eq!(r_peer_on_bearer.status, StatusCode::UNAUTHORIZED);
        assert!(r_peer_on_bearer
            .headers
            .get("www-authenticate")
            .unwrap()
            .starts_with("Bearer "));

        // 3. `/basic` (`AuthType Basic`) rejects even a valid Bearer token -> 401 + Basic challenge!
        let r_bearer_on_basic = dispatch_http_request(
            Arc::clone(&state),
            tls_conn.clone(),
            make_req(
                Method::Get,
                "/basic",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_bearer_on_basic.status, StatusCode::UNAUTHORIZED);
        assert!(r_bearer_on_basic
            .headers
            .get("www-authenticate")
            .unwrap()
            .starts_with("Basic "));

        // 4. `/neg` (`AuthType Negotiate`) and `/def` (`DefaultAuthType Negotiate`) fail closed (501, NO Basic challenge!).
        for path in ["/neg", "/def"] {
            for auth in [None, Some("Bearer good-token"), Some("Negotiate YIIF")] {
                let mut hdrs = Vec::new();
                if let Some(a) = auth {
                    hdrs.push(("Authorization", a));
                }
                let r = dispatch_http_request(
                    Arc::clone(&state),
                    tls_conn.clone(),
                    make_req(Method::Get, path, &hdrs, vec![]),
                )
                .await;
                assert_eq!(
                    r.status,
                    StatusCode::NOT_IMPLEMENTED,
                    "path={path} auth={auth:?}"
                );
                assert!(r.headers.get("www-authenticate").is_none());
            }
        }

        // 5. `Satisfy Any` over TLS allows remote client (`!host_ok`) when valid Bearer token is presented!
        std::fs::write(dir.join("doc-root").join("any.html"), b"any-ok").unwrap();
        let remote_tls = ConnContext {
            local: false,
            client_addr: "203.0.113.9".parse().unwrap(),
            peer_host: None,
            peer_uid: None,
            encrypted: true,
            port: 631,
        };
        let r_any_ok = dispatch_http_request(
            Arc::clone(&state),
            remote_tls,
            make_req(
                Method::Get,
                "/any.html",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_any_ok.status, StatusCode::OK);
        assert_eq!(r_any_ok.body, b"any-ok");

        // 5b. `DefaultAuthType Negotiate` MUST NOT break anonymous `<Location />` (`AuthLevel::Anon`).
        let r_anon_health = dispatch_http_request(
            Arc::clone(&state),
            tls_conn,
            make_req(Method::Get, "/healthz", &[], vec![]),
        )
        .await;
        assert_eq!(r_anon_health.status, StatusCode::OK);

        // 6. I-17: `try_www_authenticate_header` never falls back to Basic for Negotiate or None.
        assert_eq!(
            try_www_authenticate_header(AuthType::Negotiate, AuthType::Basic),
            None
        );
        assert_eq!(
            try_www_authenticate_header(AuthType::Default, AuthType::Negotiate),
            None
        );
        assert_eq!(
            try_www_authenticate_header(AuthType::None, AuthType::Basic),
            None
        );
        assert!(
            try_www_authenticate_header(AuthType::Default, AuthType::Auto)
                .unwrap()
                .starts_with("Basic ")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn m3_mtls_client_cert_remains_anonymous_without_http_auth() {
        let dir = tmp_dir("m3_mtls_gate");
        let conf = "\
LogLevel info
DefaultAuthType Bearer
<Location /admin-gate>
  AuthType Bearer
  Require user @SYSTEM
  Encryption Required
  Order allow,deny
  Allow from 127.0.0.1
</Location>
";
        let state = test_state(&dir, conf);

        // Install an optional client CA in `dir/ssl/client-ca.pem` and issue a
        // proper `ClientAuth` client certificate signed by that CA (`load_or_create`
        // issues `ServerAuth`-only certs per I-1).
        let mut ca_params = rcgen::CertificateParams::new(vec!["Test Client CA".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_kp);

        let mut cli_params = rcgen::CertificateParams::new(vec!["client.local".into()]).unwrap();
        cli_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        cli_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cli_kp = rcgen::KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_kp, &ca_issuer).unwrap();

        let ca_crt_pem = ca_cert.pem();
        let cli_crt_pem = cli_cert.pem();
        let cli_key_pem = cli_kp.serialize_pem();
        let ssl_dir = dir.join("ssl");
        std::fs::write(ssl_dir.join("client-ca.pem"), ca_crt_pem.as_bytes()).unwrap();

        let cfg = state.current_cfg();
        let tls_cfg = build_tls_config(&cfg.cupsd.tls_options, &ssl_dir).unwrap();
        assert!(matches!(tls_cfg.client_auth, ClientAuth::OptionalCaFile(_)));
        let reloadable =
            ReloadableTls::load_or_create(&ssl_dir, "localhost", true, tls_cfg).unwrap();
        *state.tls.write().unwrap() = Some(reloadable);

        let (tx, rx) = watch::channel(false);
        let ssl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssl_addr = ssl_listener.local_addr().unwrap();
        let srv_task = tokio::spawn(accept_tcp_loop(ssl_listener, true, Arc::clone(&state), rx));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cli_certs: Vec<_> =
            rustls::pki_types::CertificateDer::pem_slice_iter(cli_crt_pem.as_bytes())
                .map(Result::unwrap)
                .collect();
        let cli_key =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(cli_key_pem.as_bytes()).unwrap();
        let cli_cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
            .with_client_auth_cert(cli_certs, cli_key)
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cli_cfg));
        let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();

        let tcp = tokio::net::TcpStream::connect(ssl_addr).await.unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        // Handshake succeeded with client certificate, yet without Authorization header
        // the request remains anonymous and MUST fail closed with 401 Unauthorized!
        let resp = http_roundtrip(
            &mut tls,
            b"GET /admin-gate HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
            "expected 401 for mTLS-only client without Authorization header, got: {resp}"
        );

        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), srv_task)
            .await
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn l5_l6_mtls_env_validation_and_malformed_or_symlinked_client_ca() {
        let dir = tmp_dir("l5_l6");
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.server_root = Some(dir.to_string_lossy().into_owned());
        let log = LogManager::new(&cfg, cups_log::LogFormat::Text, false);

        // L-5a: malformed `{ssl_dir}/client-ca.pem` logs error and leaves TLS enabled (ClientAuth::None).
        let ssl_dir = dir.join("ssl");
        std::fs::create_dir_all(&ssl_dir).unwrap();
        let ca_file = ssl_dir.join("client-ca.pem");
        std::fs::write(&ca_file, b"not-a-pem-cert").unwrap();
        let tc_bad = build_tls_config(&cfg.cupsd.tls_options, &ssl_dir).unwrap();
        assert_eq!(tc_bad.client_auth, ClientAuth::None);
        assert!(init_tls(&cfg, &dir, &log).unwrap().is_some());

        // L-5b: symlinked `client-ca.pem` is ignored (ClientAuth::None) and does NOT disable TLS.
        let target_dir = dir.join("seed");
        let _ = cups_tls::load_or_create(&target_dir, "seed-ca").unwrap();
        let _ = std::fs::remove_file(&ca_file);
        std::os::unix::fs::symlink(target_dir.join("server.crt"), &ca_file).unwrap();
        let tc_sym = build_tls_config(&cfg.cupsd.tls_options, &ssl_dir).unwrap();
        assert_eq!(tc_sym.client_auth, ClientAuth::None);
        assert!(init_tls(&cfg, &dir, &log).unwrap().is_some());

        // L-6: strict parsing of YINDLE_MTLS_REQUIRE (whitespace trimming, boolean set, errors).
        assert_eq!(parse_mtls_env(None, None).unwrap(), None);
        assert_eq!(parse_mtls_env(None, Some("  false \n")).unwrap(), None);
        assert_eq!(parse_mtls_env(None, Some("0")).unwrap(), None);
        assert_eq!(parse_mtls_env(None, Some("NO")).unwrap(), None);
        assert_eq!(parse_mtls_env(None, Some("off")).unwrap(), None);
        assert_eq!(
            parse_mtls_env(Some("/etc/ca.pem"), Some(" true ")).unwrap(),
            Some((PathBuf::from("/etc/ca.pem"), true))
        );
        assert_eq!(
            parse_mtls_env(Some("/etc/ca.pem"), Some("1")).unwrap(),
            Some((PathBuf::from("/etc/ca.pem"), true))
        );
        assert_eq!(
            parse_mtls_env(Some("/etc/ca.pem"), Some("YES")).unwrap(),
            Some((PathBuf::from("/etc/ca.pem"), true))
        );
        assert_eq!(
            parse_mtls_env(Some("/etc/ca.pem"), Some("on")).unwrap(),
            Some((PathBuf::from("/etc/ca.pem"), true))
        );
        // Invalid values and REQUIRE without CA fail strictly.
        for bad in ["", "   ", "maybe", "required", "2", "yep"] {
            assert!(
                parse_mtls_env(Some("/etc/ca.pem"), Some(bad)).is_err(),
                "expected invalid value error for {bad:?}"
            );
        }
        assert!(parse_mtls_env(None, Some("true")).is_err());
        assert!(parse_mtls_env(Some("   "), Some("yes")).is_err());

        // Verify init_tls fails startup (even without SSLListen) when YINDLE_MTLS_REQUIRE is invalid
        // or set to true without YINDLE_MTLS_CA (tested without process-global env mutation).
        assert!(init_tls_with_mtls(&cfg, &dir, &log, parse_mtls_env(None, Some("bogus"))).is_err());
        assert!(init_tls_with_mtls(&cfg, &dir, &log, parse_mtls_env(None, Some("true"))).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn build_ipp_body(op_code: u16, printer_uri: Option<&str>) -> Vec<u8> {
        let mut ipp = IppMessage::new(op_code);
        ipp.version = (2, 0);
        ipp.request_id = 42;
        let g = ipp.group_mut(tags::OPERATION);
        g.attributes.push(Attribute::new(
            "attributes-charset",
            tags::CHARSET,
            vec![Value::Charset(Text::from("utf-8"))],
        ));
        g.attributes.push(Attribute::new(
            "attributes-natural-language",
            tags::LANGUAGE,
            vec![Value::NaturalLanguage(Text::from("en"))],
        ));
        if let Some(uri) = printer_uri {
            g.attributes.push(Attribute::new(
                "printer-uri",
                tags::URI,
                vec![Value::Uri(uri.into())],
            ));
        }
        ipp_codec::encode(&ipp).unwrap()
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn end_to_end_ipp_policy_auth_type_via_ctx_auth_method() {
        let dir = tmp_dir("e2e_policy_auth_method");
        let conf = "\
DefaultAuthType Basic
<Location />
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Policy default>
  <Limit Validate-Job>
    AuthType Basic
    Require valid-user
    Order deny,allow
  </Limit>
  <Limit Pause-Printer>
    AuthType Bearer
    Require valid-user
    Order deny,allow
  </Limit>
  <Limit Resume-Printer>
    AuthType Negotiate
    Require valid-user
    Order deny,allow
  </Limit>
  <Limit All>
    Order deny,allow
  </Limit>
</Policy>
";
        let state = test_state(&dir, conf);
        state
            .registry
            .write()
            .unwrap()
            .add(printer::Printer::new("p1", "ipp://printer.local/ipp/print"));

        let tls_peer_conn = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: Some(0),
            encrypted: true,
        };
        let tls_no_peer_conn = ConnContext {
            peer_uid: None,
            ..tls_peer_conn.clone()
        };

        let validate_body =
            build_ipp_body(op::VALIDATE_JOB, Some("ipp://localhost:631/printers/p1"));
        let pause_body = build_ipp_body(op::PAUSE_PRINTER, Some("ipp://localhost:631/printers/p1"));
        let resume_body =
            build_ipp_body(op::RESUME_PRINTER, Some("ipp://localhost:631/printers/p1"));
        let gpa_body = build_ipp_body(
            op::GET_PRINTER_ATTRIBUTES,
            Some("ipp://localhost:631/printers/p1"),
        );

        // 1. Bearer credentials sent to anonymous `<Location />` for IPP op whose
        //    `<Policy>` `<Limit>` requires `AuthType Basic` (`Validate-Job`) ->
        //    `401 Unauthorized` + `WWW-Authenticate: Basic`, while `AuthType Bearer`
        //    (`Pause-Printer`) succeeds (`200` + IPP `OK`).
        let r_bearer_on_basic_op = dispatch_http_request(
            Arc::clone(&state),
            tls_no_peer_conn.clone(),
            make_req(
                Method::Post,
                "/printers/p1",
                &[
                    ("Content-Type", "application/ipp"),
                    ("Authorization", "Bearer good-token"),
                ],
                validate_body.clone(),
            ),
        )
        .await;
        assert_eq!(r_bearer_on_basic_op.status, StatusCode::UNAUTHORIZED);
        assert!(r_bearer_on_basic_op
            .headers
            .get("www-authenticate")
            .unwrap()
            .starts_with("Basic "));
        let (ipp_resp, _) = ipp_codec::decode(&r_bearer_on_basic_op.body).unwrap();
        assert_eq!(
            ipp_resp.code,
            ipp_codec::ops::status::ERROR_NOT_AUTHENTICATED
        );

        let r_bearer_on_bearer_op = dispatch_http_request(
            Arc::clone(&state),
            tls_no_peer_conn.clone(),
            make_req(
                Method::Post,
                "/printers/p1",
                &[
                    ("Content-Type", "application/ipp"),
                    ("Authorization", "Bearer good-token"),
                ],
                pause_body.clone(),
            ),
        )
        .await;
        assert_eq!(r_bearer_on_bearer_op.status, StatusCode::OK);
        let (ipp_resp, _) = ipp_codec::decode(&r_bearer_on_bearer_op.body).unwrap();
        assert_eq!(ipp_resp.code, ipp_codec::ops::status::OK);

        // 2. `SO_PEERCRED` (`peercred`) sent to anonymous `<Location />` for `AuthType Bearer`
        //    (`Pause-Printer`) -> `401 Unauthorized` + `WWW-Authenticate: Bearer`, while
        //    `AuthType Basic` (`Validate-Job`) succeeds (`200` + IPP `OK`).
        let r_peer_on_bearer_op = dispatch_http_request(
            Arc::clone(&state),
            tls_peer_conn.clone(),
            make_req(
                Method::Post,
                "/printers/p1",
                &[("Content-Type", "application/ipp")],
                pause_body.clone(),
            ),
        )
        .await;
        assert_eq!(r_peer_on_bearer_op.status, StatusCode::UNAUTHORIZED);
        assert!(r_peer_on_bearer_op
            .headers
            .get("www-authenticate")
            .unwrap()
            .starts_with("Bearer "));
        let (ipp_resp, _) = ipp_codec::decode(&r_peer_on_bearer_op.body).unwrap();
        assert_eq!(
            ipp_resp.code,
            ipp_codec::ops::status::ERROR_NOT_AUTHENTICATED
        );

        let r_peer_on_basic_op = dispatch_http_request(
            Arc::clone(&state),
            tls_peer_conn.clone(),
            make_req(
                Method::Post,
                "/printers/p1",
                &[("Content-Type", "application/ipp")],
                validate_body.clone(),
            ),
        )
        .await;
        assert_eq!(r_peer_on_basic_op.status, StatusCode::OK);
        let (ipp_resp, _) = ipp_codec::decode(&r_peer_on_basic_op.body).unwrap();
        assert_eq!(ipp_resp.code, ipp_codec::ops::status::OK);

        // 3. `dispatch_ipp_async` with `auth_method = "basic"` enforces `ctx.auth_method`:
        //    `AuthType Bearer` (`Pause-Printer`) -> `401` + `WWW-Authenticate: Bearer`;
        //    `AuthType Basic` (`Validate-Job`) -> `200` + IPP `OK`.
        let cfg = state.current_cfg();
        let r_basic_on_bearer_op = dispatch_ipp_async(
            &state,
            &cfg,
            &tls_no_peer_conn,
            &make_req(
                Method::Post,
                "/printers/p1",
                &[("Content-Type", "application/ipp")],
                pause_body,
            ),
            Some("alice".into()),
            vec!["users".into()],
            "basic",
            "127.0.0.1",
            (1, 1),
        )
        .await;
        assert_eq!(r_basic_on_bearer_op.status, StatusCode::UNAUTHORIZED);
        assert!(r_basic_on_bearer_op
            .headers
            .get("www-authenticate")
            .unwrap()
            .starts_with("Bearer "));
        let (ipp_resp, _) = ipp_codec::decode(&r_basic_on_bearer_op.body).unwrap();
        assert_eq!(
            ipp_resp.code,
            ipp_codec::ops::status::ERROR_NOT_AUTHENTICATED
        );

        let r_basic_on_basic_op = dispatch_ipp_async(
            &state,
            &cfg,
            &tls_no_peer_conn,
            &make_req(
                Method::Post,
                "/printers/p1",
                &[("Content-Type", "application/ipp")],
                validate_body,
            ),
            Some("alice".into()),
            vec!["users".into()],
            "basic",
            "127.0.0.1",
            (1, 1),
        )
        .await;
        assert_eq!(r_basic_on_basic_op.status, StatusCode::OK);
        let (ipp_resp, _) = ipp_codec::decode(&r_basic_on_basic_op.body).unwrap();
        assert_eq!(ipp_resp.code, ipp_codec::ops::status::OK);

        // 4. `AuthType Negotiate` (`Resume-Printer`) fails closed without a Basic challenge.
        for (conn, hdrs) in [
            (
                tls_no_peer_conn.clone(),
                vec![("Content-Type", "application/ipp")],
            ),
            (
                tls_peer_conn.clone(),
                vec![("Content-Type", "application/ipp")],
            ),
            (
                tls_no_peer_conn.clone(),
                vec![
                    ("Content-Type", "application/ipp"),
                    ("Authorization", "Bearer good-token"),
                ],
            ),
        ] {
            let r_neg = dispatch_http_request(
                Arc::clone(&state),
                conn,
                make_req(Method::Post, "/printers/p1", &hdrs, resume_body.clone()),
            )
            .await;
            assert!(r_neg.headers.get("www-authenticate").is_none());
            let (ipp_resp, _) = ipp_codec::decode(&r_neg.body).unwrap();
            assert_eq!(ipp_resp.code, ipp_codec::ops::status::ERROR_FORBIDDEN);
        }

        // 5. `DefaultAuthType Negotiate` preserves anonymous `<Limit All>` (`Get-Printer-Attributes`)
        //    while failing closed on auth-requiring `<Limit Cancel-Job>` (`AuthType Default`).
        let dir_neg = tmp_dir("e2e_default_neg");
        let conf_neg = "\
DefaultAuthType Negotiate
<Location />
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Policy default>
  <Limit Cancel-Job>
    Require user @OWNER @SYSTEM
    Order deny,allow
  </Limit>
  <Limit All>
    Order deny,allow
  </Limit>
</Policy>
";
        let state_neg = test_state(&dir_neg, conf_neg);
        state_neg
            .registry
            .write()
            .unwrap()
            .add(printer::Printer::new("p1", "ipp://printer.local/ipp/print"));

        let r_anon_gpa = dispatch_http_request(
            Arc::clone(&state_neg),
            tls_no_peer_conn.clone(),
            make_req(
                Method::Post,
                "/printers/p1",
                &[("Content-Type", "application/ipp")],
                gpa_body,
            ),
        )
        .await;
        assert_eq!(r_anon_gpa.status, StatusCode::OK);
        let (ipp_gpa, _) = ipp_codec::decode(&r_anon_gpa.body).unwrap();
        assert_eq!(ipp_gpa.code, ipp_codec::ops::status::OK);

        let mut cancel_ipp = IppMessage::new(op::CANCEL_JOB);
        cancel_ipp.version = (2, 0);
        cancel_ipp.request_id = 43;
        let cg = cancel_ipp.group_mut(tags::OPERATION);
        cg.attributes.push(Attribute::new(
            "attributes-charset",
            tags::CHARSET,
            vec![Value::Charset(Text::from("utf-8"))],
        ));
        cg.attributes.push(Attribute::new(
            "attributes-natural-language",
            tags::LANGUAGE,
            vec![Value::NaturalLanguage(Text::from("en"))],
        ));
        cg.attributes.push(Attribute::new(
            "job-uri",
            tags::URI,
            vec![Value::Uri("ipp://localhost:631/jobs/1".into())],
        ));
        let cancel_body = ipp_codec::encode(&cancel_ipp).unwrap();
        let r_neg_cancel = dispatch_http_request(
            Arc::clone(&state_neg),
            tls_peer_conn,
            make_req(
                Method::Post,
                "/jobs/1",
                &[("Content-Type", "application/ipp")],
                cancel_body,
            ),
        )
        .await;
        assert!(r_neg_cancel.headers.get("www-authenticate").is_none());
        let (ipp_cancel, _) = ipp_codec::decode(&r_neg_cancel.body).unwrap();
        assert_eq!(ipp_cancel.code, ipp_codec::ops::status::ERROR_FORBIDDEN);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir_neg);
    }
}
