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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use authn::{AuthBackend, AuthSchemePolicy, Authenticator};
use authz::{AccessDecision, AuthScheme, Subject};
use cups_config::{
    AuthLevel, AuthType, Config, Encryption, ListenAddr, Location, OrderType, PeerCred, Satisfy,
    TlsOptions, TlsVersion as CfgTlsVersion,
};
use cups_dbus::Notifier;
use cups_log::{AccessCategory, AuditEvent, AuditOutcome, Level};
use cups_tls::{ClientAuth, ClientCertIdentity, ReloadableTls, TlsConfig};
use dnssd::Advertiser;
use events::Subscriptions;
use httpd::{
    BodyPolicy, ConnectionOutcome, HostValidator, HttpVersion, Method, PrecheckDecision,
    PrefixedStream, Request, Response, ServerConfig, StatusCode,
};
use ipp_codec::{ops::op, ops::status, tags, DecodeLimits, Value};
use job::Jobs;
use mime_db::MimeDb;
use printer::Registry;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{watch, Notify, OwnedSemaphorePermit, Semaphore};

use crate::cgi::{self, CgiContext, DEFAULT_CGI_TIMEOUT};
use crate::logging::{classify_ipp_op, emit_dbus_event_for_config, LogManager};
use crate::metrics::Metrics;
use crate::scheduler::Scheduler;
use crate::web::{self, WebRequestContext};

/// Maximum IPP attribute-header prefix buffered when streaming a disk-spooled
/// IPP request (`BUG-22`).
const MAX_IPP_HEADER_BYTES: usize = 4 * 1024 * 1024;

/// Maximum request body size read into memory for CGI `POST` scripts (`BUG-22`).
const MAX_CGI_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// Timeout applied to every TLS handshake (`SSLListen` and RFC 2817 upgrade).
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const AUTH_LOCKOUT_THRESHOLD: u32 = 5;
const AUTH_ACCOUNT_LOCKOUT_THRESHOLD: u32 = 10;
const AUTH_PREFIX_SPRAY_THRESHOLD: u32 = 15;
const AUTH_LOCKOUT_DURATION: Duration = Duration::from_secs(30);
const AUTH_THROTTLE_MAX_SOURCES: usize = 4096;
const AUTH_IDENTITY_MAX_LEN: usize = 256;

const AUTH_MAX_CONCURRENT: usize = 8;
const AUTH_MAX_CONCURRENT_PER_SOURCE_REMOTE: usize = 2;
const AUTH_MAX_CONCURRENT_PER_SOURCE_LOCAL: usize = 4;
const AUTH_CONCURRENCY_WAIT: Duration = Duration::from_millis(250);

/// Canonicalize a source IP into a prefix key: IPv4 `/32`, IPv4-mapped IPv6
/// normalized to IPv4 `/32`, IPv6 loopback `::1` preserved, remote IPv6 masked
/// to `/64` to resist IID rotation.
fn canonical_source_prefix(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else if v6.is_loopback() {
                IpAddr::V6(v6)
            } else {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
    }
}

/// Source identity for auth throttling, per-host client limits, and
/// concurrency limiting (`AUTH-04`, `BUG-72`).
///
/// Unix-socket connections key by kernel `SO_PEERCRED` UID so one local user
/// cannot lock out root or another local user; TCP connections key by
/// canonical source prefix (IPv4 `/32` or IPv6 `/64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThrottleSource {
    PeerUid(u32),
    Ip(IpAddr),
}

impl ThrottleSource {
    fn from_conn(conn: &ConnContext) -> Self {
        if let Some(uid) = conn.peer_uid {
            Self::PeerUid(uid)
        } else {
            Self::Ip(canonical_source_prefix(conn.client_addr))
        }
    }

    fn is_local(self) -> bool {
        match self {
            Self::PeerUid(_) => true,
            Self::Ip(ip) => is_loopback_ip(ip),
        }
    }

    fn remote_prefix(self) -> Option<IpAddr> {
        match self {
            Self::PeerUid(_) => None,
            Self::Ip(ip) if is_loopback_ip(ip) => None,
            Self::Ip(ip) => Some(ip),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ThrottleIdentity {
    BasicUser(String),
    Bearer,
    Other,
}

fn extract_throttle_identity(raw_header: &str) -> ThrottleIdentity {
    match authn::parse(raw_header) {
        Some(creds) if creds.scheme.eq_ignore_ascii_case("basic") && !creds.user.is_empty() => {
            let user: String = creds.user.chars().take(AUTH_IDENTITY_MAX_LEN).collect();
            ThrottleIdentity::BasicUser(user)
        }
        Some(creds) if creds.scheme.eq_ignore_ascii_case("bearer") => ThrottleIdentity::Bearer,
        _ => ThrottleIdentity::Other,
    }
}

#[derive(Debug, Clone)]
struct AuthBucket {
    failures: u32,
    last_failure: Instant,
    blocked_until: Option<Instant>,
}

/// Bounded, identity-scoped authentication throttle (AUTH-01 & AUTH-04).
///
/// - Tracks failures by `(source_prefix_or_peer_uid, identity)`.
/// - Tracks per-account failures across IPs (`by_account`) to stop distributed
///   password spraying.
/// - Tracks per-remote-prefix total failures (`by_prefix`, exempting loopback
///   and Unix sockets) to stop single-host username-rotation spraying.
/// - Never resets a different identity's failure record or the shared Bearer/
///   prefix buckets on a valid login.
/// - Never evicts actively-blocked entries when at capacity (4096 entries).
#[derive(Debug, Default)]
pub struct AuthThrottle {
    source_identity: HashMap<(ThrottleSource, ThrottleIdentity), AuthBucket>,
    accounts: HashMap<String, AuthBucket>,
    prefixes: HashMap<IpAddr, AuthBucket>,
}

impl AuthThrottle {
    /// Create an empty authentication throttle table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn check(
        &mut self,
        source: ThrottleSource,
        identity: &ThrottleIdentity,
        now: Instant,
    ) -> Result<(), u64> {
        let mut max_retry: Option<u64> = None;
        if let Err(r) = check_bucket(&mut self.source_identity, &(source, identity.clone()), now) {
            max_retry = Some(max_retry.map_or(r, |cur| cur.max(r)));
        }
        if let ThrottleIdentity::BasicUser(ref user) = identity {
            if let Err(r) = check_bucket(&mut self.accounts, user, now) {
                max_retry = Some(max_retry.map_or(r, |cur| cur.max(r)));
            }
        }
        if let Some(prefix) = source.remote_prefix() {
            if let Err(r) = check_bucket(&mut self.prefixes, &prefix, now) {
                max_retry = Some(max_retry.map_or(r, |cur| cur.max(r)));
            }
        }
        match max_retry {
            Some(secs) => Err(secs),
            None => Ok(()),
        }
    }

    fn record_failure(
        &mut self,
        source: ThrottleSource,
        identity: &ThrottleIdentity,
        now: Instant,
        max_entries: usize,
    ) -> Duration {
        let d_pair = record_bucket_failure(
            &mut self.source_identity,
            (source, identity.clone()),
            AUTH_LOCKOUT_THRESHOLD,
            max_entries,
            now,
        );
        let d_acct = if let ThrottleIdentity::BasicUser(ref user) = identity {
            record_bucket_failure(
                &mut self.accounts,
                user.clone(),
                AUTH_ACCOUNT_LOCKOUT_THRESHOLD,
                max_entries,
                now,
            )
        } else {
            Duration::ZERO
        };
        let d_prefix = if let Some(prefix) = source.remote_prefix() {
            record_bucket_failure(
                &mut self.prefixes,
                prefix,
                AUTH_PREFIX_SPRAY_THRESHOLD,
                max_entries,
                now,
            )
        } else {
            Duration::ZERO
        };
        d_pair.max(d_acct).max(d_prefix)
    }

    /// Clear ONLY the exact `(source, BasicUser(user))` bucket on a verified
    /// Basic login when that bucket is not actively blocked. Never clears any
    /// other user's bucket, any cross-IP account bucket, any remote spray
    /// prefix bucket, or the shared Bearer bucket (AUTH-01).
    fn record_success(
        &mut self,
        source: ThrottleSource,
        identity: &ThrottleIdentity,
        authenticated_user: &str,
        now: Instant,
    ) {
        if let ThrottleIdentity::BasicUser(ref attempted) = identity {
            if attempted == authenticated_user {
                let key = (source, identity.clone());
                let is_blocked = self
                    .source_identity
                    .get(&key)
                    .is_some_and(|b| b.blocked_until.is_some_and(|u| u > now));
                if !is_blocked {
                    self.source_identity.remove(&key);
                }
            }
        }
    }
}

fn check_bucket<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, AuthBucket>,
    key: &K,
    now: Instant,
) -> Result<(), u64> {
    let Some(rec) = map.get_mut(key) else {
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
        map.remove(key);
    }
    Ok(())
}

fn record_bucket_failure<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, AuthBucket>,
    key: K,
    threshold: u32,
    max_entries: usize,
    now: Instant,
) -> Duration {
    if !map.contains_key(&key) && map.len() >= max_entries {
        map.retain(|_, v| {
            now.saturating_duration_since(v.last_failure) <= AUTH_FAILURE_WINDOW
                || v.blocked_until.is_some_and(|u| u > now)
        });
        if map.len() >= max_entries {
            let oldest_unblocked = map
                .iter()
                .filter(|(_, v)| v.blocked_until.is_none_or(|u| u <= now))
                .min_by_key(|(_, v)| v.last_failure)
                .map(|(k, _)| k.clone());
            if let Some(evict) = oldest_unblocked {
                map.remove(&evict);
            } else {
                return Duration::from_millis(200);
            }
        }
    }

    let rec = map.entry(key).or_insert(AuthBucket {
        failures: 0,
        last_failure: now,
        blocked_until: None,
    });
    if now.saturating_duration_since(rec.last_failure) > AUTH_FAILURE_WINDOW
        && rec.blocked_until.is_none_or(|u| u <= now)
    {
        rec.failures = 0;
        rec.blocked_until = None;
    }
    rec.failures = rec.failures.saturating_add(1);
    rec.last_failure = now;

    if rec.failures >= threshold {
        rec.blocked_until = Some(now + AUTH_LOCKOUT_DURATION);
        return Duration::from_millis(200);
    }
    match rec.failures {
        0 | 1 => Duration::ZERO,
        2 => Duration::from_millis(25),
        3 => Duration::from_millis(50),
        _ => Duration::from_millis(100),
    }
}

/// Bounded authentication concurrency limiter preventing pre-auth CPU/blocking-pool
/// amplification from concurrent PAM/shadow verifications (AUTH-05).
pub struct AuthConcurrencyLimiter {
    global: Arc<Semaphore>,
    per_source: Arc<Mutex<HashMap<ThrottleSource, usize>>>,
    max_per_remote: usize,
    max_per_local: usize,
    wait_timeout: Duration,
}

impl AuthConcurrencyLimiter {
    /// Default production limiter (8 global, 2 per remote prefix, 4 per local source).
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            AUTH_MAX_CONCURRENT,
            AUTH_MAX_CONCURRENT_PER_SOURCE_REMOTE,
            AUTH_MAX_CONCURRENT_PER_SOURCE_LOCAL,
            AUTH_CONCURRENCY_WAIT,
        )
    }

    /// Construct a limiter with explicit concurrency caps (for testing).
    #[must_use]
    pub fn with_limits(
        global_max: usize,
        max_per_remote: usize,
        max_per_local: usize,
        wait_timeout: Duration,
    ) -> Self {
        Self {
            global: Arc::new(Semaphore::new(global_max.max(1))),
            per_source: Arc::new(Mutex::new(HashMap::new())),
            max_per_remote: max_per_remote.max(1),
            max_per_local: max_per_local.max(1),
            wait_timeout,
        }
    }

    async fn acquire(&self, source: ThrottleSource) -> Option<AuthConcurrencyPermit> {
        let limit = if source.is_local() {
            self.max_per_local
        } else {
            self.max_per_remote
        };
        {
            let mut map = self
                .per_source
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let cnt = map.entry(source).or_insert(0);
            if *cnt >= limit {
                return None;
            }
            *cnt += 1;
        }
        let source_guard = SourceAuthInFlightGuard {
            per_source: Arc::clone(&self.per_source),
            source,
        };
        let global_permit =
            tokio::time::timeout(self.wait_timeout, Arc::clone(&self.global).acquire_owned())
                .await
                .ok()?
                .ok()?;
        Some(AuthConcurrencyPermit {
            _global: global_permit,
            _source: source_guard,
        })
    }
}

impl Default for AuthConcurrencyLimiter {
    fn default() -> Self {
        Self::new()
    }
}

struct SourceAuthInFlightGuard {
    per_source: Arc<Mutex<HashMap<ThrottleSource, usize>>>,
    source: ThrottleSource,
}

impl Drop for SourceAuthInFlightGuard {
    fn drop(&mut self) {
        let mut map = self
            .per_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cnt) = map.get_mut(&self.source) {
            if *cnt <= 1 {
                map.remove(&self.source);
            } else {
                *cnt -= 1;
            }
        }
    }
}

struct AuthConcurrencyPermit {
    _global: OwnedSemaphorePermit,
    _source: SourceAuthInFlightGuard,
}

/// All shared runtime state held by the daemon and passed to listeners & handlers.
pub struct DaemonState {
    pub cfg: Arc<RwLock<Arc<Config>>>,
    pub httpd_cfg: Arc<RwLock<Arc<ServerConfig>>>,
    pub config_gen: Arc<AtomicU64>,
    pub registry: Arc<RwLock<Registry>>,
    pub jobs: Arc<RwLock<Jobs>>,
    pub mime: Arc<RwLock<Arc<MimeDb>>>,
    pub subs: Arc<RwLock<Subscriptions>>,
    pub dnssd: Arc<RwLock<Option<Advertiser>>>,
    pub tls: Arc<RwLock<Option<ReloadableTls>>>,
    pub client_ca_active: Arc<AtomicBool>,
    pub authenticator: Arc<Authenticator>,
    pub auth_throttle: Arc<Mutex<AuthThrottle>>,
    pub auth_limiter: Arc<AuthConcurrencyLimiter>,
    pub log: Arc<LogManager>,
    pub metrics: Arc<Metrics>,
    pub dbus: Arc<Notifier>,
    pub scheduler: Arc<Scheduler>,
    pub server_root: Arc<RwLock<PathBuf>>,
    pub clients_sem: Arc<RwLock<Option<Arc<Semaphore>>>>,
    pub host_clients: Arc<Mutex<HashMap<ThrottleSource, usize>>>,
    pub clients_drained: Arc<Notify>,
    pub shutdown_tx: watch::Sender<bool>,
    pub client_tasks: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl DaemonState {
    /// Track a newly spawned client connection task and prune finished handles
    /// so graceful shutdown can abort any hung keep-alive/client tasks before
    /// final `flush_state()` (`BUG-81`).
    pub fn register_client_task(&self, handle: tokio::task::AbortHandle) {
        let mut tasks = self
            .client_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tasks.retain(|h| !h.is_finished());
        tasks.push(handle);
    }

    /// Abort every still-running client connection task during final shutdown
    /// (`BUG-81`).
    pub fn abort_all_client_tasks(&self) {
        let mut tasks = self
            .client_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for handle in tasks.drain(..) {
            handle.abort();
        }
    }
    /// Current configuration generation counter (incremented on every SIGHUP reload).
    #[must_use]
    pub fn config_generation(&self) -> u64 {
        self.config_gen.load(Ordering::Acquire)
    }

    /// Increment configuration generation counter after a successful reload.
    #[must_use]
    pub fn bump_config_generation(&self) -> u64 {
        self.config_gen.fetch_add(1, Ordering::AcqRel) + 1
    }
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
    // BUG-73: Saturate to `usize::MAX` on 32-bit overflow rather than turning
    // `.ok()` into `None` (unlimited).
    let max_body = if cfg.cupsd.max_request_size == 0 {
        Some(httpd::DEFAULT_MAX_BODY)
    } else {
        Some(usize::try_from(cfg.cupsd.max_request_size).unwrap_or(usize::MAX))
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
    // CRYPTO-34: Create temp spool directory with restrictive 0700 mode.
    let _ = sys::create_dir_all_secure(&temp_dir, 0o700);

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

    cups_tls::validate_client_ca_pem(&pem)
        .map_err(|e| format!("invalid optional client CA {}: {e}", path.display()))?;
    Ok(true)
}

/// Return whether `YINDLE_MTLS_REQUIRE` / `PRESSWORK_MTLS_REQUIRE` is enabled.
pub fn mtls_required_from_env() -> io::Result<bool> {
    Ok(resolve_mtls_env()?.is_some_and(|(_, req)| req))
}

/// Enforce CT-02: when `YINDLE_MTLS_REQUIRE` is enabled, fail closed if any
/// non-SSL TCP listener is configured so mandatory client-certificate
/// verification cannot be bypassed over a plaintext TCP port.
pub fn validate_mtls_listeners(cfg: &Config, mtls_required: bool) -> io::Result<()> {
    if !mtls_required {
        return Ok(());
    }
    if let Some(plain) = cfg
        .cupsd
        .listeners
        .iter()
        .find(|l| !l.ssl && matches!(l.addr, ListenAddr::Tcp(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "YINDLE_MTLS_REQUIRE is enabled but non-SSL TCP listener {:?} is configured; use SSLListen/SSLPort for all TCP listeners",
                plain.addr
            ),
        ));
    }
    Ok(())
}

fn resolve_mtls_crl_env() -> io::Result<Option<PathBuf>> {
    let raw = read_env_pair("YINDLE_MTLS_CRL", "PRESSWORK_MTLS_CRL")?;
    Ok(raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from))
}

fn validate_optional_client_crl(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(format!(
                    "invalid client CRL {}: must be a regular non-symlink file",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(format!(
                "unable to inspect client CRL {}: {e}",
                path.display()
            ));
        }
    }

    let file = sys::open_readonly_nofollow(path)
        .map_err(|e| format!("unable to safely open client CRL {}: {e}", path.display()))?;
    let mut pem = Vec::new();
    let max_bytes = 4 * 1024 * 1024usize;
    if let Err(e) = file.take((max_bytes + 1) as u64).read_to_end(&mut pem) {
        return Err(format!("unable to read client CRL {}: {e}", path.display()));
    }
    if pem.len() > max_bytes {
        return Err(format!(
            "invalid client CRL {}: exceeds 4 MiB limit",
            path.display()
        ));
    }

    cups_tls::validate_client_crl_pem(&pem)
        .map_err(|e| format!("invalid client CRL {}: {e}", path.display()))?;
    Ok(true)
}

/// Return `true` when `cfg` requires TLS to operate safely (`CRYPTO-27`):
/// any `SSLListen`/`SSLPort`, `DefaultEncryption Required|Always`, or any
/// `<Location>` / `<Policy>` `<Limit>` with `Encryption Required|Always`.
#[must_use]
pub fn config_requires_tls(cfg: &Config) -> bool {
    if cfg.cupsd.listeners.iter().any(|l| l.ssl) {
        return true;
    }
    if matches!(
        cfg.cupsd.default_encryption,
        Encryption::Required | Encryption::Always
    ) {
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
            .any(|op| matches!(op.loc.encryption, Encryption::Required | Encryption::Always))
    })
}

/// Build the deduplicated SAN list for self-signed TLS certificate generation
/// (`CRYPTO-38`), including `cn`, loopback entries, and explicit `ServerAlias`es.
#[must_use]
pub(crate) fn self_signed_sans_for_cfg(cfg: &Config, cn: &str) -> Vec<String> {
    cups_tls::build_self_signed_sans(cn, &cfg.cupsd.server_aliases, true)
}

/// Return the RFC 2817 `Upgrade:` header token matching `SSLOptions` (`CRYPTO-45`).
#[must_use]
fn tls_upgrade_token_for_cfg(cfg: &Config) -> &'static str {
    httpd::tls_upgrade_token(matches!(
        cfg.cupsd.tls_options.min_version,
        CfgTlsVersion::V1_3 | CfgTlsVersion::Max
    ))
}

/// Convert `cups_config::TlsOptions` + optional mTLS CA/CRL paths into
/// [`cups_tls::TlsConfig`], validating through [`TlsConfig::from_ssl_options_str`].
pub fn build_tls_config(opts: &TlsOptions, ssl_dir: &Path) -> io::Result<TlsConfig> {
    build_tls_config_with_mtls(opts, ssl_dir, resolve_mtls_env()?, false, false)
}

/// Like [`build_tls_config`], for `SIGHUP` hot-reload (CT-03): never silently
/// downgrades previously active optional client auth to `ClientAuth::None`
/// when `client-ca.pem` becomes invalid, unreadable, or missing during rotation.
pub fn build_tls_config_for_reload(
    opts: &TlsOptions,
    ssl_dir: &Path,
    prev_client_ca_active: bool,
) -> io::Result<TlsConfig> {
    build_tls_config_with_mtls(
        opts,
        ssl_dir,
        resolve_mtls_env()?,
        true,
        prev_client_ca_active,
    )
}

fn build_tls_config_with_mtls(
    opts: &TlsOptions,
    ssl_dir: &Path,
    mtls_env: Option<(PathBuf, bool)>,
    is_reload: bool,
    prev_client_ca_active: bool,
) -> io::Result<TlsConfig> {
    build_tls_config_with_mtls_and_crl(
        opts,
        ssl_dir,
        mtls_env,
        resolve_mtls_crl_env()?,
        is_reload,
        prev_client_ca_active,
    )
}

fn build_tls_config_with_mtls_and_crl(
    opts: &TlsOptions,
    ssl_dir: &Path,
    mtls_env: Option<(PathBuf, bool)>,
    mtls_crl_env: Option<PathBuf>,
    is_reload: bool,
    prev_client_ca_active: bool,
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
        // CRYPTO-27: Reject programmatic `Ssl3` explicitly rather than silently
        // leaving max version unconstrained (TLS 1.3).
        CfgTlsVersion::Ssl3 => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SSLv3 is unsupported; minimum allowed TLS version is TLS 1.2",
            ));
        }
        CfgTlsVersion::Max => {}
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
        // Optional auto-discovered `{ssl_dir}/client-ca.pem`: must be a valid non-symlink CA file.
        // At startup (L-5), a malformed/symlinked optional CA logs an error without disabling TLS.
        // On SIGHUP reload (CT-03), invalid/unreadable CA files or removing a previously active CA
        // fail the reload so the previous verifier is retained rather than silently downgraded!
        let default_ca = ssl_dir.join("client-ca.pem");
        match validate_optional_client_ca(&default_ca) {
            Ok(true) => {
                tls_cfg.client_auth = ClientAuth::OptionalCaFile(default_ca);
            }
            Ok(false) => {
                if is_reload && prev_client_ca_active {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "client CA {} disappeared during reload while client auth was active; refusing to downgrade to ClientAuth::None",
                            default_ca.display()
                        ),
                    ));
                }
            }
            Err(msg) => {
                if is_reload {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                }
                tracing::error!("{msg}");
            }
        }
    }

    // CRYPTO-23: Wire explicit (`YINDLE_MTLS_CRL` / `PRESSWORK_MTLS_CRL`) or
    // auto-discovered `{ssl_dir}/client-crl.pem` revocation lists into mTLS.
    if let Some(crl_path) = mtls_crl_env {
        if tls_cfg.client_auth == ClientAuth::None {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "YINDLE_MTLS_CRL/PRESSWORK_MTLS_CRL requires client certificate verification (YINDLE_MTLS_CA or client-ca.pem)",
            ));
        }
        match validate_optional_client_crl(&crl_path) {
            Ok(true) => {
                tls_cfg = tls_cfg.with_client_crl_file(crl_path);
            }
            Ok(false) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("configured client CRL {} not found", crl_path.display()),
                ));
            }
            Err(msg) => {
                return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
            }
        }
    } else if tls_cfg.client_auth != ClientAuth::None {
        let default_crl = ssl_dir.join("client-crl.pem");
        match validate_optional_client_crl(&default_crl) {
            Ok(true) => {
                tls_cfg = tls_cfg.with_client_crl_file(default_crl);
            }
            Ok(false) => {}
            Err(msg) => {
                if is_reload || matches!(tls_cfg.client_auth, ClientAuth::RequiredCaFile(_)) {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                }
                tracing::error!("{msg}");
            }
        }
    }

    Ok(tls_cfg)
}

/// Resolve the effective TLS keychain directory: uses explicit `ServerKeychain`
/// when configured (including explicit `/etc/cups/ssl` under a custom `ServerRoot`),
/// otherwise `{ServerRoot}/ssl` (CT-05).
#[must_use]
pub fn effective_ssl_dir(cfg: &Config, server_root: &Path) -> PathBuf {
    cfg.files.effective_server_keychain(server_root)
}

/// Initialize [`ReloadableTls`] from `cfg` and `server_root`.
///
/// **Fail-closed invariants**:
/// - Returns `Err` whenever an explicit `SSLListen`/`SSLPort` listener is
///   configured and TLS initialization fails.
/// - Returns `Err` when `YINDLE_MTLS_REQUIRE` is enabled and any non-SSL TCP
///   listener is configured (CT-02).
pub fn init_tls(
    cfg: &Config,
    server_root: &Path,
    log: &LogManager,
) -> io::Result<Option<ReloadableTls>> {
    Ok(init_tls_with_info(cfg, server_root, log)?.0)
}

/// Like [`init_tls`], also returning whether client-certificate authentication
/// (`client-ca.pem` or `YINDLE_MTLS_CA`) is active so `SIGHUP` reloads can
/// enforce CT-03 without silently downgrading.
pub fn init_tls_with_info(
    cfg: &Config,
    server_root: &Path,
    log: &LogManager,
) -> io::Result<(Option<ReloadableTls>, bool)> {
    init_tls_with_mtls(cfg, server_root, log, resolve_mtls_env())
}

fn init_tls_with_mtls(
    cfg: &Config,
    server_root: &Path,
    log: &LogManager,
    mtls_env_res: io::Result<Option<(PathBuf, bool)>>,
) -> io::Result<(Option<ReloadableTls>, bool)> {
    let ssl_dir = effective_ssl_dir(cfg, server_root);
    let cn = cfg.cupsd.server_name.clone().unwrap_or_else(local_hostname);
    let sans = self_signed_sans_for_cfg(cfg, &cn);

    let mtls_env = mtls_env_res.inspect_err(|e| {
        log.err(Level::Error, format!("Invalid mTLS configuration: {e}"));
    })?;
    let mtls_configured = mtls_env.is_some();
    let mtls_required = mtls_env.as_ref().is_some_and(|(_, require)| *require);
    // CRYPTO-27: Fail closed whenever TLS is required by SSLListen,
    // DefaultEncryption / <Location> / <Policy> Encryption Required|Always,
    // or an explicitly configured YINDLE_MTLS_CA.
    let tls_required = config_requires_tls(cfg) || mtls_configured;
    validate_mtls_listeners(cfg, mtls_required).inspect_err(|e| {
        log.err(Level::Error, format!("{e}"));
    })?;

    if mtls_env.is_none() {
        if let Err(msg) = validate_optional_client_ca(&ssl_dir.join("client-ca.pem")) {
            log.err(Level::Error, msg);
        }
    }

    let tls_cfg = match build_tls_config_with_mtls(
        &cfg.cupsd.tls_options,
        &ssl_dir,
        mtls_env,
        false,
        false,
    ) {
        Ok(c) => c,
        Err(e) => {
            if tls_required {
                return Err(e);
            }
            log.err(
                Level::Warn,
                format!("Invalid TLS options ({e}); encryption disabled"),
            );
            return Ok((None, false));
        }
    };
    let client_ca_active = tls_cfg.client_auth != ClientAuth::None;

    // CRYPTO-38: Generate/load server identity with loopback + ServerAlias SANs.
    match ReloadableTls::load_or_create_with_sans(
        &ssl_dir,
        &cn,
        &sans,
        cfg.files.create_self_signed_certs,
        tls_cfg,
    ) {
        Ok(handle) => {
            log.err(
                Level::Info,
                format!("TLS initialized from {}", ssl_dir.display()),
            );
            Ok((Some(handle), client_ca_active))
        }
        Err(e) => {
            if tls_required {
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
            Ok((None, false))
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

fn fill_csprng_bytes(buf: &mut [u8]) -> io::Result<()> {
    // CRYPTO-34: Use OS CSPRNG syscall wrapper (`getrandom`/`getentropy`) rather
    // than opening `/dev/urandom` per call.
    sys::fill_random(buf)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn validate_unix_socket_parent(parent: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to bind Unix socket under non-directory or symlink parent {}",
                parent.display()
            ),
        ));
    }
    let mode = meta.permissions().mode();
    if (mode & 0o002) != 0 && (mode & 0o1000) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to bind Unix socket under world-writable unsticky directory {} (mode {:04o})",
                parent.display(),
                mode & 0o7777
            ),
        ));
    }
    // CRYPTO-01: Use direct libc `geteuid` wrapper instead of `/proc/self/status`.
    let (euid, _) = sys::current_euid_egid();
    if euid == 0 && meta.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to bind Unix socket under non-root-owned directory {} (owner uid {})",
                parent.display(),
                meta.uid()
            ),
        ));
    }
    Ok(())
}

/// Safely bind a Unix domain socket with mode `0666` (NEVER `0777`!) without
/// unlinking arbitrary non-socket files, without trusting symlinked or
/// world-writable unsticky parent directories, and using an unpredictable
/// CSPRNG temporary filename with zero unlink/bind race (RNG-01, BUG-112).
pub fn bind_unix(path: &Path) -> io::Result<UnixListener> {
    // BUG-112: Derive `sun_path` max byte length from OS `sockaddr_un` (107 on
    // Linux, 103 on macOS/BSD).
    let max_sun_path = sys::max_sun_path();
    if path.as_os_str().len() > max_sun_path {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unix socket path {} exceeds OS sun_path limit of {max_sun_path} bytes",
                path.display()
            ),
        ));
    }

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to replace non-socket path {}", path.display()),
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if matches!(
        std::fs::symlink_metadata(parent),
        Err(ref e) if e.kind() == io::ErrorKind::NotFound
    ) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent)?;
    }
    validate_unix_socket_parent(parent)?;

    let _file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid unix socket path"))?;

    // Bind on an unpredictable CSPRNG temp path without any pre-bind unlink race.
    for _ in 0..8 {
        let mut rnd = [0u8; 16];
        fill_csprng_bytes(&mut rnd)?;
        let long_tmp = parent.join(format!(".cs.{}", encode_hex(&rnd)));
        let tmp_path = if long_tmp.as_os_str().len() <= max_sun_path {
            long_tmp
        } else {
            let short_tmp = parent.join(format!(".s.{}", encode_hex(&rnd[..8])));
            if short_tmp.as_os_str().len() <= max_sun_path {
                short_tmp
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unix socket parent {} too long to create temporary bind path within {max_sun_path} bytes",
                        parent.display()
                    ),
                ));
            }
        };
        match UnixListener::bind(&tmp_path) {
            Ok(listener) => {
                if let Err(e) =
                    std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o666))
                {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e);
                }
                if let Err(e) = std::fs::rename(&tmp_path, path) {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e);
                }
                return Ok(listener);
            }
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "unable to allocate unique temporary Unix socket path",
    ))
}

/// Systemd socket-activated file descriptor paired with its optional
/// `LISTEN_FDNAMES` entry.
pub struct ActivatedFd {
    pub fd: OwnedFd,
    pub name: Option<String>,
}

/// Bound listener handle ready to spawn accept tasks.
pub enum BoundListener {
    /// TCP listener with its bound address, optional configured address, and `SSLListen` flag.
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
    let named = activated
        .into_iter()
        .map(|fd| ActivatedFd { fd, name: None })
        .collect();
    bind_listeners_with_named_activated(cfg, has_tls, false, log, named).await
}

/// Like [`bind_listeners_with_activated`], additionally carrying per-fd
/// `LISTEN_FDNAMES` provenance (CT-06) and `YINDLE_MTLS_REQUIRE` enforcement (CT-02).
pub async fn bind_listeners_with_named_activated(
    cfg: &Config,
    has_tls: bool,
    mtls_required: bool,
    log: &LogManager,
    activated: Vec<ActivatedFd>,
) -> io::Result<Vec<BoundListener>> {
    Ok(
        bind_listeners_with_named_activated_counted(cfg, has_tls, mtls_required, log, activated)
            .await?
            .0,
    )
}

/// Tracked bound TCP listener with its TLS mode and `IPV6_V6ONLY` socket option
/// (`CRYPTO-06`, `BUG-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CoveredTcp {
    pub(crate) addr: SocketAddr,
    pub(crate) ssl: bool,
    pub(crate) v6_only: bool,
}

/// Query `IPV6_V6ONLY` on a bound TCP socket fd (`false` for IPv4 sockets).
#[must_use]
pub(crate) fn query_v6_only(fd: RawFd, addr: SocketAddr) -> bool {
    if addr.is_ipv4() {
        return false;
    }
    sys::socket_ipv6_v6only(fd).unwrap_or(cfg!(not(target_os = "linux")))
}

/// Return `true` if a listener bound at `(cover, cover_v6_only)` already
/// accepts TCP connections destined for `want` (`CRYPTO-06`, `BUG-24`).
///
/// Crucially, an IPv6 wildcard (`[::]:port`) covers IPv4 ONLY when
/// `cover_v6_only == false` (dual-stack socket).
#[must_use]
pub(crate) fn tcp_addr_covered_by(
    want: SocketAddr,
    cover: SocketAddr,
    cover_v6_only: bool,
) -> bool {
    let want = canonical_socket_addr(want);
    let cover = canonical_socket_addr(cover);
    if want == cover {
        return true;
    }
    if cover.port() != want.port() || !cover.ip().is_unspecified() {
        return false;
    }
    match (cover, want) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) | (SocketAddr::V6(_), SocketAddr::V6(_)) => true,
        (SocketAddr::V6(_), SocketAddr::V4(_)) => !cover_v6_only,
        (SocketAddr::V4(_), SocketAddr::V6(_)) => false,
    }
}

/// Unlink a non-activated Unix socket path safely only if it is still a socket
/// (`BUG-81`).
pub(crate) fn unlink_unix_socket_if_socket(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Like [`bind_listeners_with_named_activated`], also returning the exact count
/// of adopted systemd-activated listeners (excluding any skipped unsupported fds)
/// so callers know which prefix of the returned `Vec` came from socket activation.
#[allow(clippy::too_many_lines)]
pub async fn bind_listeners_with_named_activated_counted(
    cfg: &Config,
    has_tls: bool,
    mtls_required: bool,
    log: &LogManager,
    activated: Vec<ActivatedFd>,
) -> io::Result<(Vec<BoundListener>, usize)> {
    validate_mtls_listeners(cfg, mtls_required)?;
    let mut out = Vec::new();
    let mut adopted_count = 0usize;
    let mut covered_tcp: Vec<CoveredTcp> = Vec::new();
    let mut covered_unix: HashSet<PathBuf> = HashSet::new();

    for item in activated {
        if let Some(bl) = adopt_activated_fd_named(
            item.fd,
            item.name.as_deref(),
            cfg,
            has_tls,
            mtls_required,
            log,
        )? {
            match &bl {
                BoundListener::Tcp {
                    listener,
                    addr,
                    ssl,
                } => {
                    let v6_only = query_v6_only(listener.as_raw_fd(), *addr);
                    covered_tcp.push(CoveredTcp {
                        addr: *addr,
                        ssl: *ssl,
                        v6_only,
                    });
                }
                BoundListener::Unix { path: Some(p), .. } => {
                    covered_unix.insert(std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()));
                }
                BoundListener::Unix { path: None, .. } => {}
            }
            out.push(bl);
            adopted_count += 1;
        }
    }

    let rollback_new_unix = |bound: &[BoundListener], skip: usize| {
        for bl in bound.iter().skip(skip) {
            if let BoundListener::Unix { path: Some(p), .. } = bl {
                unlink_unix_socket_if_socket(p);
            }
        }
    };

    // 2. Bind any configured listener not already covered by an activated fd.
    for ln in &cfg.cupsd.listeners {
        match &ln.addr {
            ListenAddr::Tcp(addr) => {
                // CRYPTO-06: Enforce TLS availability BEFORE checking wildcard coverage
                // so a plaintext wildcard NEVER silently hides a broken `SSLListen`!
                if ln.ssl && !has_tls {
                    rollback_new_unix(&out, adopted_count);
                    return Err(io::Error::other(format!(
                        "SSLListen {addr} requires TLS but TLS is unavailable"
                    )));
                }
                match tcp_already_covered_checked(*addr, ln.ssl, &covered_tcp) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(e) => {
                        rollback_new_unix(&out, adopted_count);
                        return Err(e);
                    }
                }
                match TcpListener::bind(addr).await {
                    Ok(listener) => {
                        let bound_addr = listener.local_addr().unwrap_or(*addr);
                        let v6_only = query_v6_only(listener.as_raw_fd(), bound_addr);
                        // Verify the newly bound socket (with its real kernel `v6_only`)
                        // does not overlap an existing listener of opposite TLS mode.
                        if let Some(conflict) = covered_tcp.iter().find(|c| {
                            c.ssl != ln.ssl
                                && (tcp_addr_covered_by(c.addr, bound_addr, v6_only)
                                    || tcp_addr_covered_by(bound_addr, c.addr, c.v6_only))
                        }) {
                            rollback_new_unix(&out, adopted_count);
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "TCP listener {bound_addr} (ssl={}) conflicts with already-bound listener {} (ssl={})",
                                    ln.ssl, conflict.addr, conflict.ssl
                                ),
                            ));
                        }
                        covered_tcp.push(CoveredTcp {
                            addr: bound_addr,
                            ssl: ln.ssl,
                            v6_only,
                        });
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
    Ok((out, adopted_count))
}

fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                SocketAddr::V6(v6)
            }
        }
        SocketAddr::V4(_) => addr,
    }
}

fn fd_name_tls_hint(fd_name: Option<&str>) -> Option<bool> {
    let raw = fd_name?.trim();
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if matches!(lower.as_str(), "tls" | "ssl" | "https" | "ipps")
        || lower.ends_with("-tls")
        || lower.ends_with("_tls")
        || lower.ends_with("-ssl")
        || lower.ends_with("_ssl")
        || lower.ends_with("-https")
        || lower.ends_with("-ipps")
        || lower.starts_with("tls-")
        || lower.starts_with("ssl-")
    {
        return Some(true);
    }
    if matches!(lower.as_str(), "plain" | "http" | "ipp")
        || lower.ends_with("-plain")
        || lower.ends_with("_plain")
        || lower.ends_with("-http")
        || lower.ends_with("-ipp")
    {
        return Some(false);
    }
    None
}

/// Resolve whether an activated TCP fd at `(addr, v6_only)` (with optional
/// `LISTEN_FDNAMES` tag) is direct-TLS by matching exact `(ip, port)`,
/// configured wildcards, and ALL configured listeners covered by an activated
/// wildcard socket (`CT-06`, `CRYPTO-06`).
#[allow(clippy::too_many_lines)]
fn resolve_activated_tcp_ssl(
    addr: SocketAddr,
    v6_only: bool,
    fd_name: Option<&str>,
    cfg: &Config,
) -> io::Result<bool> {
    let norm = canonical_socket_addr(addr);
    let cfg_match = if norm.ip().is_unspecified() {
        // CRYPTO-06: An activated wildcard socket (`[::]:port` or `0.0.0.0:port`)
        // covers every matching configured TCP listener on the same port and family;
        // if covered listeners disagree on `ssl`, fail closed!
        let mut has_ssl = false;
        let mut has_plain = false;
        for l in &cfg.cupsd.listeners {
            if let ListenAddr::Tcp(ca) = l.addr {
                if tcp_addr_covered_by(ca, norm, v6_only) {
                    if l.ssl {
                        has_ssl = true;
                    } else {
                        has_plain = true;
                    }
                }
            }
        }
        if has_ssl && has_plain {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "activated wildcard socket {addr} covers conflicting plaintext and SSL listeners on port {}",
                    norm.port()
                ),
            ));
        }
        if has_ssl {
            Some(true)
        } else if has_plain {
            Some(false)
        } else {
            None
        }
    } else {
        let mut exact_ssl = false;
        let mut exact_plain = false;
        for l in &cfg.cupsd.listeners {
            if let ListenAddr::Tcp(ca) = l.addr {
                if canonical_socket_addr(ca) == norm {
                    if l.ssl {
                        exact_ssl = true;
                    } else {
                        exact_plain = true;
                    }
                }
            }
        }
        if exact_ssl && exact_plain {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("conflicting plaintext and SSL listeners configured for {addr}"),
            ));
        }
        if exact_ssl {
            Some(true)
        } else if exact_plain {
            Some(false)
        } else {
            let mut wc_ssl = false;
            let mut wc_plain = false;
            for l in &cfg.cupsd.listeners {
                if let ListenAddr::Tcp(ca) = l.addr {
                    if ca.port() == norm.port()
                        && ca.ip().is_unspecified()
                        && (ca.is_ipv4() == norm.is_ipv4() || ca.is_ipv6())
                    {
                        if l.ssl {
                            wc_ssl = true;
                        } else {
                            wc_plain = true;
                        }
                    }
                }
            }
            if wc_ssl && wc_plain {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "activated socket {addr} matches conflicting wildcard plaintext and SSL listeners on port {}",
                        norm.port()
                    ),
                ));
            }
            if wc_ssl {
                Some(true)
            } else if wc_plain {
                Some(false)
            } else {
                None
            }
        }
    };

    let hint = fd_name_tls_hint(fd_name);
    match (hint, cfg_match) {
        (Some(h), Some(c)) if h != c => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "activated fd {addr} LISTEN_FDNAMES={fd_name:?} (tls={h}) conflicts with configured listener (tls={c})"
            ),
        )),
        (Some(h), _) => Ok(h),
        (None, Some(c)) => Ok(c),
        (None, None) => Ok(false),
    }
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
    adopt_activated_fd_named(fd, None, cfg, has_tls, false, log)
}

/// Like [`adopt_activated_fd`], matching by exact `(ip, port)` and optional
/// `LISTEN_FDNAMES` tag (CT-06) and enforcing `YINDLE_MTLS_REQUIRE` (CT-02).
pub fn adopt_activated_fd_named(
    fd: OwnedFd,
    fd_name: Option<&str>,
    cfg: &Config,
    has_tls: bool,
    mtls_required: bool,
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
        let v6_only = query_v6_only(std_l.as_raw_fd(), addr);
        let listener = TcpListener::from_std(std_l)?;
        let ssl = resolve_activated_tcp_ssl(addr, v6_only, fd_name, cfg)?;
        if mtls_required && !ssl {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "YINDLE_MTLS_REQUIRE is enabled but activated TCP socket {addr} is not TLS"
                ),
            ));
        }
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

/// Check whether `want` (with TLS mode `want_ssl`) is already covered by an
/// existing listener in `covered`, failing closed (`Err(InvalidInput)`) if any
/// overlapping listener has a conflicting `ssl` mode (`CRYPTO-06`).
fn tcp_already_covered_checked(
    want: SocketAddr,
    want_ssl: bool,
    covered: &[CoveredTcp],
) -> io::Result<bool> {
    let mut matched_same_ssl = false;
    let assumed_v6_only = want.is_ipv6() && cfg!(not(target_os = "linux"));
    for c in covered {
        if tcp_addr_covered_by(want, c.addr, c.v6_only) {
            if c.ssl != want_ssl {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "TCP listener {want} (ssl={want_ssl}) conflicts with covering listener {} (ssl={})",
                        c.addr, c.ssl
                    ),
                ));
            }
            matched_same_ssl = true;
        } else if want.ip().is_unspecified()
            && tcp_addr_covered_by(c.addr, want, assumed_v6_only)
            && c.ssl != want_ssl
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "wildcard TCP listener {want} (ssl={want_ssl}) conflicts with already-bound listener {} (ssl={})",
                    c.addr, c.ssl
                ),
            ));
        }
    }
    Ok(matched_same_ssl)
}

/// RAII concurrency guard enforcing `MaxClients` (via shared atomic CAS across
/// `SIGHUP` reloads, `BUG-80`), `MaxClientsPerHost` (keyed by [`ThrottleSource`]
/// with root `PeerUid(0)` exempt, `BUG-72`), and live `yindle_active_clients` /
/// graceful-drain wakeup.
pub struct ClientGuard {
    state: Arc<DaemonState>,
    source: ThrottleSource,
    _permit: Option<OwnedSemaphorePermit>,
}

fn effective_per_host_limit(cfg: &Config, source: ThrottleSource) -> usize {
    // BUG-72: Root (`uid == 0`) over Unix domain socket is always exempt from
    // `MaxClientsPerHost` so local unprivileged users can never starve admin tools.
    if source == ThrottleSource::PeerUid(0) {
        return 0;
    }
    let explicit = usize::try_from(cfg.cupsd.max_clients_per_host.max(0)).unwrap_or(0);
    if explicit > 0 {
        return explicit;
    }
    // AUTH-05: when `MaxClientsPerHost 0` (unset), still bound remote peers so
    // one host cannot exhaust all `MaxClients` slots while leaving local/loopback
    // clients unrestricted unless an explicit limit is configured.
    if source.is_local() {
        return 0;
    }
    let max_clients = usize::try_from(cfg.cupsd.max_clients.max(0)).unwrap_or(0);
    if max_clients > 0 {
        (max_clients / 3).clamp(1, 32)
    } else {
        32
    }
}

impl ClientGuard {
    /// Attempt to admit a new TCP client connection from `addr`.
    /// Returns `None` when `MaxClients` or `MaxClientsPerHost` is saturated.
    #[must_use]
    pub fn try_acquire(state: Arc<DaemonState>, addr: IpAddr) -> Option<Self> {
        Self::try_acquire_source(state, ThrottleSource::Ip(canonical_source_prefix(addr)))
    }

    /// Attempt to admit a new client connection identified by [`ThrottleSource`]
    /// (`PeerUid(uid)` for Unix sockets, `Ip(prefix)` for TCP; `BUG-72`, `BUG-80`).
    #[must_use]
    pub fn try_acquire_source(state: Arc<DaemonState>, source: ThrottleSource) -> Option<Self> {
        // Optional explicit semaphore override (retained for tests / callers).
        let permit = match state.current_clients_sem() {
            Some(sem) => Some(sem.try_acquire_owned().ok()?),
            None => None,
        };
        let cfg = state.current_cfg();
        let max_clients = usize::try_from(cfg.cupsd.max_clients.max(0)).unwrap_or(0);
        let per_host_limit = effective_per_host_limit(&cfg, source);

        // BUG-80: Enforce `MaxClients` atomically against the single shared
        // `active_clients` counter so `SIGHUP` reloads never reset or multiply
        // the live connection budget!
        state.metrics.try_inc_active_clients(max_clients)?;

        let host_ok = {
            let mut map = state
                .host_clients
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = map.entry(source).or_insert(0);
            if per_host_limit > 0 && *entry >= per_host_limit {
                false
            } else {
                *entry += 1;
                true
            }
        };
        if !host_ok {
            if state.metrics.dec_active_clients() == 0 {
                state.clients_drained.notify_waiters();
            }
            return None;
        }
        state.scheduler.touch_activity();
        Some(Self {
            state,
            source,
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
            if let Some(cnt) = map.get_mut(&self.source) {
                if *cnt <= 1 {
                    map.remove(&self.source);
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
    /// Verified mTLS leaf client certificate identity, when presented (`CRYPTO-23`).
    pub peer_cert: Option<ClientCertIdentity>,
}

/// Accept loop for a TCP listener; exits cleanly when `shutdown_rx` becomes `true`.
pub async fn accept_tcp_loop(
    listener: TcpListener,
    ssl_first_byte: bool,
    state: Arc<DaemonState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    accept_tcp_loop_dynamic(
        listener,
        Arc::new(AtomicBool::new(ssl_first_byte)),
        state,
        shutdown_rx,
    )
    .await;
}

/// Accept loop for a TCP listener whose direct-TLS flag (`Listen` vs `SSLListen`)
/// can be toggled atomically across `SIGHUP` reloads (SCHED-01).
pub async fn accept_tcp_loop_dynamic(
    listener: TcpListener,
    ssl_flag: Arc<AtomicBool>,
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
                        let ssl_first_byte = ssl_flag.load(Ordering::Acquire);
                        let port = stream.local_addr().map_or(631, |a| a.port());
                        let local = is_loopback_ip(peer.ip());
                        let conn = ConnContext {
                            local,
                            port,
                            client_addr: peer.ip(),
                            peer_host: local.then(|| "localhost".to_string()),
                            peer_uid: None,
                            encrypted: ssl_first_byte,
                            peer_cert: None,
                        };
                        let st = Arc::clone(&state);
                        let handle = tokio::spawn(async move {
                            let _guard = guard;
                            serve_stream(stream, st, conn, ssl_first_byte).await;
                        });
                        state.register_client_task(handle.abort_handle());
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
                        // BUG-72: Read `SO_PEERCRED` BEFORE acquiring `ClientGuard` so
                        // each local UID gets its own bucket and root (`uid == 0`) is exempt!
                        let peer_uid = sys::peer_cred(stream.as_raw_fd()).map(|(_, uid, _)| uid);
                        let source = peer_uid.map_or(ThrottleSource::Ip(lo), ThrottleSource::PeerUid);
                        let Some(guard) = ClientGuard::try_acquire_source(Arc::clone(&state), source) else {
                            let _ = reject_overloaded(&mut stream).await;
                            continue;
                        };
                        let conn = ConnContext {
                            local: true,
                            port: 631,
                            client_addr: lo,
                            peer_host: Some("localhost".to_string()),
                            peer_uid,
                            encrypted: false,
                            peer_cert: None,
                        };
                        let st = Arc::clone(&state);
                        let handle = tokio::spawn(async move {
                            let _guard = guard;
                            serve_stream(stream, st, conn, false).await;
                        });
                        state.register_client_task(handle.abort_handle());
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
/// TLS handshake timeout, mTLS peer-cert inspection (`CRYPTO-23`), shutdown
/// wakeup (`BUG-81`), and RFC 2817 `Upgrade: TLS/1.x` with [`PrefixedStream`].
pub async fn serve_stream<S>(
    mut stream: S,
    state: Arc<DaemonState>,
    mut conn: ConnContext,
    ssl_first_byte: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut shutdown_rx = state.shutdown_tx.subscribe();
    if *shutdown_rx.borrow() {
        return;
    }

    if ssl_first_byte {
        let Some(tls) = state.current_tls() else {
            return;
        };
        let acc = tls.acceptor();
        let tls_res = tokio::select! {
            res = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(stream)) => res,
            () = wait_for_shutdown(&mut shutdown_rx) => return,
        };
        let Ok(Ok(mut tls_stream)) = tls_res else {
            return;
        };
        conn.encrypted = true;
        conn.peer_cert = extract_peer_cert(&tls_stream, &state.log);
        let _ = serve_http_loop_cancellable(&mut tls_stream, &state, &conn).await;
        return;
    }

    match serve_http_loop_cancellable(&mut stream, &state, &conn).await {
        Ok(ConnectionOutcome::UpgradeTls { leftover }) => {
            if *shutdown_rx.borrow() {
                return;
            }
            let Some(tls) = state.current_tls() else {
                return;
            };
            let prefixed = PrefixedStream::new(leftover, stream);
            let acc = tls.acceptor();
            let tls_res = tokio::select! {
                res = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(prefixed)) => res,
                () = wait_for_shutdown(&mut shutdown_rx) => return,
            };
            let Ok(Ok(mut tls_stream)) = tls_res else {
                return;
            };
            conn.encrypted = true;
            conn.peer_cert = extract_peer_cert(&tls_stream, &state.log);
            let _ = serve_http_loop_cancellable(&mut tls_stream, &state, &conn).await;
        }
        Ok(ConnectionOutcome::Closed) | Err(_) => {}
    }
}

fn extract_peer_cert<S>(
    tls_stream: &tokio_rustls::server::TlsStream<S>,
    log: &LogManager,
) -> Option<ClientCertIdentity> {
    match cups_tls::inspect_peer_certificates(tls_stream.get_ref().1.peer_certificates()) {
        Ok(id) => id,
        Err(e) => {
            log.err(
                Level::Warn,
                format!("Unable to inspect verified client certificate: {e}"),
            );
            None
        }
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    while !*shutdown_rx.borrow() {
        if shutdown_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Authorized per-request context carried from headers-first precheck (HTTP-01)
/// into the post-body dispatcher.
struct AuthorizedRequest {
    cfg: Arc<Config>,
    auth_user: Option<String>,
    auth_groups: Vec<String>,
    auth_method: &'static str,
    http_ver: (u8, u8),
    force_close: bool,
    /// When `Some`, plaintext IPP `Authorization` verification was deferred
    /// until after IPP op decoding and `<Policy>` `Encryption Required` checks
    /// (`CRYPTO-39`).
    deferred_ipp_auth: Option<(AuthSchemePolicy, bool, AuthType)>,
}

fn mark_force_close(resp: &mut Response) {
    if resp.status == StatusCode::SWITCHING_PROTOCOLS {
        return;
    }
    if resp.headers.contains("connection") {
        if !resp.headers.connection_has("close") {
            let existing = resp.headers.get("connection").unwrap_or("").to_string();
            resp.headers.set("Connection", format!("{existing}, close"));
        }
    } else {
        resp.headers.set("Connection", "close");
    }
}

async fn serve_http_loop_cancellable<S>(
    stream: &mut S,
    state: &Arc<DaemonState>,
    conn: &ConnContext,
) -> Result<ConnectionOutcome, httpd::ServeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let in_flight = Arc::new(AtomicBool::new(false));
    let mut shutdown_rx = state.shutdown_tx.subscribe();
    let mut http_fut =
        std::pin::pin!(serve_http_loop(stream, state, conn, Arc::clone(&in_flight),));

    let shutdown_idle = async {
        wait_for_shutdown(&mut shutdown_rx).await;
        if in_flight.load(Ordering::Acquire) {
            // Let the in-flight handler finish sending its response with
            // `Connection: close` so `http_fut` exits naturally; hard cutoff is
            // enforced by `DaemonState::abort_all_client_tasks()` after drain.
            std::future::pending::<()>().await;
        }
        // Brief grace so any response just returned from `finish_with_live_config`
        // finishes flushing to the socket before closing an idle keep-alive loop.
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    tokio::select! {
        res = &mut http_fut => res,
        () = shutdown_idle => Ok(ConnectionOutcome::Closed),
    }
}

async fn serve_http_loop<S>(
    stream: &mut S,
    state: &Arc<DaemonState>,
    conn: &ConnContext,
    in_flight: Arc<AtomicBool>,
) -> Result<ConnectionOutcome, httpd::ServeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let conn_config_gen = state.config_generation();
    let httpd_cfg = state.current_httpd_cfg();
    let pre_flight = Arc::clone(&in_flight);
    let fin_flight = in_flight;
    httpd::serve_connection_with_precheck(
        stream,
        &httpd_cfg,
        |req| {
            let state = Arc::clone(state);
            let conn = conn.clone();
            let flag = Arc::clone(&pre_flight);
            async move {
                flag.store(true, Ordering::Release);
                let dec = precheck_with_live_config(&state, &conn, req, conn_config_gen).await;
                if matches!(dec, PrecheckDecision::Respond(_)) {
                    flag.store(false, Ordering::Release);
                }
                dec
            }
        },
        |req, auth| {
            let state = Arc::clone(state);
            let conn = conn.clone();
            let flag = Arc::clone(&fin_flight);
            async move {
                let resp = finish_with_live_config(state, conn, req, auth).await;
                flag.store(false, Ordering::Release);
                resp
            }
        },
    )
    .await
}

/// Headers-first pre-body check combining live `SIGHUP` [`ServerConfig`]
/// refresh (SCHED-03) with host-ACL, TLS-upgrade, `AuthType`, throttle,
/// authentication, and `<Location>` checks (HTTP-01) BEFORE any request body is
/// read or spooled to disk.
async fn precheck_with_live_config(
    state: &Arc<DaemonState>,
    conn: &ConnContext,
    req: Request,
    conn_config_gen: u64,
) -> PrecheckDecision<AuthorizedRequest> {
    let cur_gen = state.config_generation();
    let reloaded = cur_gen != conn_config_gen;
    let cur_httpd = state.current_httpd_cfg();

    if reloaded {
        if let (Some(host_val), Some(validator)) =
            (req.headers.get("host"), cur_httpd.host_validator.as_ref())
        {
            if !validator.is_allowed(host_val) {
                let mut resp = Response::status(StatusCode::BAD_REQUEST).with_security_headers();
                resp.headers.set("Connection", "close");
                return PrecheckDecision::Respond(resp);
            }
        }
        if let Some(limit) = cur_httpd.max_body {
            if req.body.byte_len() > limit as u64 {
                let mut resp = Response::status(StatusCode::TOO_LARGE).with_security_headers();
                resp.headers.set("Connection", "close");
                return PrecheckDecision::Respond(resp);
            }
        }
    }

    // BUG-81: Force `Connection: close` whenever the daemon is shutting down!
    let force_close = reloaded || !cur_httpd.keep_alive || state.metrics.is_shutting_down();
    let policy = if reloaded {
        BodyPolicy {
            max_body: cur_httpd.max_body,
            body_timeout: Some(cur_httpd.body_timeout),
            body_idle_timeout: None,
        }
    } else {
        BodyPolicy::inherit()
    };

    match precheck_http_request(state, conn, req, force_close, policy).await {
        PrecheckDecision::Respond(mut resp) => {
            if force_close {
                mark_force_close(&mut resp);
            }
            PrecheckDecision::Respond(resp)
        }
        decision @ PrecheckDecision::Continue { .. } => decision,
    }
}

async fn finish_with_live_config(
    state: Arc<DaemonState>,
    conn: ConnContext,
    req: Request,
    auth: AuthorizedRequest,
) -> Response {
    let force_close = auth.force_close || state.metrics.is_shutting_down();
    let mut resp = dispatch_authorized_request(state, conn, req, auth).await;
    if force_close {
        mark_force_close(&mut resp);
    }
    resp
}

/// Per-request wrapper refreshing [`ServerConfig`] inside keep-alive loops (SCHED-03)
/// for direct in-process testing without sockets.
#[cfg(test)]
async fn dispatch_with_live_config(
    state: Arc<DaemonState>,
    conn: ConnContext,
    req: Request,
    conn_config_gen: u64,
) -> Response {
    match precheck_with_live_config(&state, &conn, req, conn_config_gen).await {
        PrecheckDecision::Continue {
            req, state: auth, ..
        } => finish_with_live_config(state, conn, req, auth).await,
        PrecheckDecision::Respond(resp) => resp,
    }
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
    /// Authentication concurrency limiter saturated (AUTH-05) — return `429`.
    ConcurrencyLimited,
}

/// Authenticate a request using `Authorization` header (bounded by
/// [`AuthConcurrencyLimiter`], offloaded via `spawn_blocking`, and constrained
/// by `scheme_policy`) OR `SO_PEERCRED` (only when NO `Authorization` header
/// was sent and `allow_peercred` is true).
async fn authenticate_request(
    req: &Request,
    conn: &ConnContext,
    cfg: &Config,
    authenticator: &Arc<Authenticator>,
    auth_limiter: &AuthConcurrencyLimiter,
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
        let source = ThrottleSource::from_conn(conn);
        let Some(_permit) = auth_limiter.acquire(source).await else {
            return AuthResult::ConcurrencyLimited;
        };
        let auth = Arc::clone(authenticator);
        // CRYPTO-44: Forward client remote host (`PAM_RHOST`) into PAM authentication.
        let rhost = conn.client_addr.to_string();
        let verified = tokio::task::spawn_blocking(move || {
            auth.authenticate_for_with_rhost(&creds, scheme_policy, Some(&rhost))
        })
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
                let resolved = tokio::task::spawn_blocking(move || sys::resolve_user_by_uid(uid))
                    .await
                    .ok()
                    .flatten();
                if let Some(resolved) = resolved {
                    return AuthResult::Authenticated {
                        user: resolved.name,
                        groups: resolved.groups,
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

/// Format verified mTLS leaf certificate metadata for structured audit logs
/// (`CRYPTO-23`).
fn format_peer_cert_detail(cert: &ClientCertIdentity) -> String {
    let mut parts = vec![format!("mtls_subject={}", cert.subject_dn)];
    if !cert.subject_alt_names.is_empty() {
        parts.push(format!("mtls_san={}", cert.subject_alt_names.join(",")));
    }
    parts.push(format!("mtls_sha256={}", cert.sha256_fingerprint));
    parts.join(" ")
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
    let audit_actor: Cow<'_, str> = match actor {
        Some(a) => Cow::Borrowed(a),
        None => match conn.peer_cert {
            Some(ref cert) => Cow::Owned(format!(
                "mtls:{}",
                cert.subject_cn.as_deref().unwrap_or(&cert.subject_dn)
            )),
            None => Cow::Borrowed("anonymous"),
        },
    };
    let effective_method = if auth_method == "none" && conn.peer_cert.is_some() {
        "mtls"
    } else {
        auth_method
    };
    let audit_detail: Cow<'_, str> = match conn.peer_cert {
        Some(ref cert) => Cow::Owned(format!("{detail}; {}", format_peer_cert_detail(cert))),
        None => Cow::Borrowed(detail),
    };
    state.metrics.record_auth_failure(metric_reason);
    state
        .metrics
        .record_http_request(req.method.as_str(), status.0);
    state.log.audit(&AuditEvent {
        timestamp: None,
        actor: &audit_actor,
        peer_ip: &host_log,
        auth_method: effective_method,
        operation: req.method.as_str(),
        target: &req.uri,
        outcome: AuditOutcome::Denied,
        detail: &audit_detail,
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
pub async fn dispatch_http_request(
    state: Arc<DaemonState>,
    conn: ConnContext,
    req: Request,
) -> Response {
    match precheck_http_request(&state, &conn, req, false, BodyPolicy::inherit()).await {
        PrecheckDecision::Continue {
            req, state: auth, ..
        } => dispatch_authorized_request(state, conn, req, auth).await,
        PrecheckDecision::Respond(resp) => resp,
    }
}

/// Headers-first pre-body authorization stage (HTTP-01).
///
/// Runs host ACL, RFC 2817 TLS upgrade (`101`/`426`), `AuthType` scheme check,
/// identity-scoped throttling (`429`), authentication (`401`/`429`), and
/// `<Location>` ACL enforcement (`401`/`403`/`426`) BEFORE `httpd` reads or
/// spools any request body bytes.
#[allow(clippy::too_many_lines)]
async fn precheck_http_request(
    state: &Arc<DaemonState>,
    conn: &ConnContext,
    req: Request,
    force_close: bool,
    policy: BodyPolicy,
) -> PrecheckDecision<AuthorizedRequest> {
    state.scheduler.touch_activity();
    let cfg = state.current_cfg();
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
            return PrecheckDecision::Respond(
                Response::status(StatusCode::FORBIDDEN).with_security_headers(),
            );
        }
        if state.current_tls().is_some() {
            // CRYPTO-45: Emit config-aware TLS/1.2 or TLS/1.3 Upgrade token.
            let resp = Response::switching_protocols_tls(tls_upgrade_token_for_cfg(&cfg));
            state.metrics.record_http_request("OPTIONS", 101);
            return PrecheckDecision::Respond(resp);
        }
        state.metrics.record_http_request("OPTIONS", 501);
        return PrecheckDecision::Respond(
            Response::status(StatusCode::NOT_IMPLEMENTED).with_security_headers(),
        );
    }

    // 2. Resolve matching `<Location>` BEFORE parsing/verifying `Authorization` (M-1, AUTH-06).
    //    Pre-auth ordering invariant (AUTH-06, CRYPTO-04):
    //      (a) Host ACL under `Satisfy All` or `Satisfy Any` without `Require` -> `403 Forbidden` (denied hosts never see 426/501/401)
    //      (b) `Encryption Required|Always` -> `426 Upgrade Required` (zero credential parsing/PAM before TLS)
    //      (c) Unimplemented/incompatible `AuthType` -> `501 Not Implemented` / `403 Forbidden`
    //      (d) Credential check -> `429 Too Many Requests` / `401 Unauthorized`
    //    Distinct 426/401/501 responses for host-allowed peers are required by RFC 2817 and
    //    CUPS clients (`lp`/`lpadmin`/browsers) to negotiate TLS upgrades and auth challenges.
    let loc_path = if req.method == Method::Options && req.uri == "*" {
        "/"
    } else {
        req.uri.as_str()
    };
    let method_bit = authz::http_method_bit(req.method.as_str());
    let Some(loc) = authz::find_best_location(&locs, loc_path, method_bit) else {
        return PrecheckDecision::Respond(deny_response_with_log(
            state,
            conn,
            &req,
            http_ver,
            None,
            "none",
            StatusCode::FORBIDDEN,
            "forbidden",
            "Denied by <Location> ACL",
        ));
    };

    // Evaluate host ACL first under `Satisfy All` or when no `Require` rule is configured
    // (`CRYPTO-04`: `Satisfy Any` without `Require` cannot satisfy access via auth) so
    // disallowed hosts never leak 401/426/501 oracles or trigger credential verification.
    let loc_requires_auth = loc.auth_level != AuthLevel::Anon || !loc.names.is_empty();
    let host_ok = authz::host_allowed(loc, conn.client_addr, peer_host);
    if !host_ok && (loc.satisfy == Satisfy::All || !loc_requires_auth) {
        return PrecheckDecision::Respond(deny_response_with_log(
            state,
            conn,
            &req,
            http_ver,
            None,
            "none",
            StatusCode::FORBIDDEN,
            "forbidden",
            "Denied by <Location> ACL",
        ));
    }

    // Enforce `<Location>` TLS requirement BEFORE parsing/verifying `Authorization`.
    if matches!(loc.encryption, Encryption::Required | Encryption::Always) && !conn.encrypted {
        let mut resp = deny_response_with_log(
            state,
            conn,
            &req,
            http_ver,
            None,
            "none",
            StatusCode::UPGRADE_REQUIRED,
            "upgrade_required",
            "TLS encryption required by <Location>",
        );
        resp.headers.set("Connection", "Upgrade");
        resp.headers.set("Upgrade", tls_upgrade_token_for_cfg(&cfg));
        return PrecheckDecision::Respond(resp);
    }

    let loc_effective_auth = authz::resolve_auth_type(loc.auth_type, cfg.cupsd.default_auth_type);
    if loc.satisfy == Satisfy::All || !host_ok {
        if loc.auth_type == AuthType::Negotiate
            || (loc_requires_auth && loc_effective_auth == AuthType::Negotiate)
        {
            return PrecheckDecision::Respond(deny_response_with_log(
                state,
                conn,
                &req,
                http_ver,
                None,
                "none",
                StatusCode::NOT_IMPLEMENTED,
                "unsupported_auth",
                "AuthType Negotiate is not implemented",
            ));
        }
        if loc_requires_auth && loc_effective_auth == AuthType::None {
            return PrecheckDecision::Respond(deny_response_with_log(
                state,
                conn,
                &req,
                http_ver,
                None,
                "none",
                StatusCode::FORBIDDEN,
                "forbidden",
                "AuthType None cannot satisfy authentication requirement",
            ));
        }
    }

    let clean_path = req.uri.split(['?', '#']).next().unwrap_or(&req.uri);
    let is_probe = matches!(req.method, Method::Get | Method::Head)
        && matches!(clean_path, "/healthz" | "/readyz" | "/metrics");
    let is_ipp = req.method == Method::Post && is_ipp_content_type(req.content_type());

    // CRYPTO-39: On plaintext IPP requests where `<Location>` itself does not
    // require auth (and host ACL already passed), defer verifying any
    // `Authorization` header until `dispatch_ipp_async` decodes the IPP op and
    // checks `<Policy>` `Encryption Required` so we return `426 Upgrade Required`
    // BEFORE invoking PAM/shadow/Bearer verifiers or throttle buckets!
    let defer_ipp_auth = !conn.encrypted
        && is_ipp
        && !loc_requires_auth
        && host_ok
        && req.headers.contains("authorization");
    let deferred_ipp_auth = if defer_ipp_auth {
        Some(resolve_request_auth_policy(loc, &cfg, is_ipp))
    } else {
        None
    };

    // 3. Authenticate (skip PAM/shadow on unauthenticated probe endpoints and
    //    deferred plaintext IPP requests; enforce identity-scoped throttling,
    //    concurrency limits, and strict AuthType scheme matching; NEVER fall
    //    back to SO_PEERCRED on an invalid Authorization header!).
    let (auth_user, auth_groups, auth_method) = if defer_ipp_auth
        || (is_probe && !loc_requires_auth)
        || (!is_ipp && !loc_requires_auth && loc.auth_type == AuthType::None)
    {
        (None, Vec::new(), "none")
    } else {
        match verify_request_credentials(
            state,
            conn,
            &req,
            &cfg,
            http_ver,
            resolve_request_auth_policy(loc, &cfg, is_ipp),
        )
        .await
        {
            Ok(creds) => creds,
            Err(resp) => return PrecheckDecision::Respond(resp),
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
                state,
                conn,
                &req,
                http_ver,
                auth_user.as_deref(),
                auth_method,
                StatusCode::UPGRADE_REQUIRED,
                "upgrade_required",
                "TLS encryption required by <Location>",
            );
            resp.headers.set("Connection", "Upgrade");
            resp.headers.set("Upgrade", tls_upgrade_token_for_cfg(&cfg));
            return PrecheckDecision::Respond(resp);
        }
        AccessDecision::AuthRequired(required_auth) => {
            return PrecheckDecision::Respond(auth_challenge_or_fail_closed(
                state,
                conn,
                &req,
                http_ver,
                auth_method,
                required_auth,
                cfg.cupsd.default_auth_type,
                "Authentication required by <Location>",
            ));
        }
        AccessDecision::Forbidden => {
            return PrecheckDecision::Respond(deny_response_with_log(
                state,
                conn,
                &req,
                http_ver,
                auth_user.as_deref(),
                auth_method,
                StatusCode::FORBIDDEN,
                "forbidden",
                "Denied by <Location> ACL",
            ));
        }
    }

    PrecheckDecision::allow(
        req,
        AuthorizedRequest {
            cfg,
            auth_user,
            auth_groups,
            auth_method,
            http_ver,
            force_close,
            deferred_ipp_auth,
        },
        policy,
    )
}

#[allow(clippy::too_many_lines)]
async fn verify_request_credentials(
    state: &Arc<DaemonState>,
    conn: &ConnContext,
    req: &Request,
    cfg: &Config,
    http_ver: (u8, u8),
    (scheme_policy, allow_peercred, challenge_type): (AuthSchemePolicy, bool, AuthType),
) -> Result<(Option<String>, Vec<String>, &'static str), Response> {
    let auth_hdr_identity = req
        .headers
        .get("authorization")
        .map(extract_throttle_identity);
    let throttle_source = ThrottleSource::from_conn(conn);
    if let Some(ref identity) = auth_hdr_identity {
        let check_res = {
            let mut throttle = state
                .auth_throttle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            throttle.check(throttle_source, identity, Instant::now())
        };
        if let Err(retry_after) = check_res {
            let mut resp = deny_response_with_log(
                state,
                conn,
                req,
                http_ver,
                None,
                "throttled",
                StatusCode::TOO_MANY_REQUESTS,
                "throttled",
                "Authentication attempts temporarily throttled",
            );
            resp.headers.set("Retry-After", retry_after.to_string());
            return Err(resp);
        }
    }

    match authenticate_request(
        req,
        conn,
        cfg,
        &state.authenticator,
        &state.auth_limiter,
        scheme_policy,
        allow_peercred,
    )
    .await
    {
        AuthResult::Anonymous => Ok((None, Vec::new(), "none")),
        AuthResult::Authenticated {
            user,
            groups,
            method,
        } => {
            if let Some(ref identity) = auth_hdr_identity {
                let mut throttle = state
                    .auth_throttle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                throttle.record_success(throttle_source, identity, &user, Instant::now());
            }
            Ok((Some(user), groups, method))
        }
        AuthResult::ConcurrencyLimited => {
            let mut resp = deny_response_with_log(
                state,
                conn,
                req,
                http_ver,
                None,
                "throttled",
                StatusCode::TOO_MANY_REQUESTS,
                "auth_concurrency_limited",
                "Too many concurrent authentication attempts",
            );
            resp.headers.set("Retry-After", "1");
            Err(resp)
        }
        AuthResult::InvalidAuthHeader { reason, detail } => {
            let delay = if let Some(ref identity) = auth_hdr_identity {
                let mut throttle = state
                    .auth_throttle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                throttle.record_failure(
                    throttle_source,
                    identity,
                    Instant::now(),
                    AUTH_THROTTLE_MAX_SOURCES,
                )
            } else {
                Duration::ZERO
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            state.metrics.record_auth_failure(reason);
            Err(auth_challenge_or_fail_closed(
                state,
                conn,
                req,
                http_ver,
                "invalid",
                challenge_type,
                cfg.cupsd.default_auth_type,
                detail,
            ))
        }
    }
}

/// Post-body request dispatcher invoked only after [`precheck_http_request`]
/// authorizes the request and `httpd` finishes reading/spooling the body.
#[allow(clippy::too_many_lines)]
async fn dispatch_authorized_request(
    state: Arc<DaemonState>,
    conn: ConnContext,
    req: Request,
    auth: AuthorizedRequest,
) -> Response {
    let AuthorizedRequest {
        cfg,
        auth_user,
        auth_groups,
        auth_method,
        http_ver,
        deferred_ipp_auth,
        ..
    } = auth;
    let host_log = conn.client_addr.to_string();
    let clean_path = req.uri.split(['?', '#']).next().unwrap_or(&req.uri);

    // 5. Built-in observability probes (`/healthz`, `/readyz`, `/metrics`).
    //    Intentional (WEB-04): probe endpoints remain reachable when `WebInterface No`
    //    disables HTML/CGI routes so Kubernetes/systemd health probes keep working;
    //    they remain fully subject to `<Location>` host ACLs, `Encryption Required`,
    //    and any `<Location /metrics>` authentication requirements evaluated above.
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
        return dispatch_ipp_async_inner(
            &state,
            &cfg,
            &conn,
            &req,
            auth_user,
            auth_groups,
            auth_method,
            deferred_ipp_auth,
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
        let access_cat = if req.method == Method::Post {
            AccessCategory::Action
        } else {
            AccessCategory::Query
        };
        if !cfg.cupsd.web_interface {
            state.metrics.record_http_request(req.method.as_str(), 403);
            state.log.access(
                access_cat,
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

        // BUG-22: Only read request body into memory for CGI `POST` routes,
        // cap at `MAX_CGI_BODY_BYTES` (`413`), and propagate read errors as
        // `500 Internal Server Error` (NEVER `.unwrap_or_default()`!).
        let has_cgi_route = cgi::map_uri(&req.uri).is_some();
        let body_bytes: Cow<'_, [u8]> = if req.method == Method::Post && has_cgi_route {
            if req.body.byte_len() > MAX_CGI_BODY_BYTES {
                state.metrics.record_http_request("POST", 413);
                state.log.access(
                    access_cat,
                    &host_log,
                    auth_user.as_deref(),
                    "POST",
                    &req.uri,
                    http_ver,
                    413,
                    0,
                    "-",
                    "-",
                );
                return Response::status(StatusCode::TOO_LARGE).with_security_headers();
            }
            match read_cgi_body_async(&req).await {
                Ok(b) => b,
                Err(e) => {
                    state.log.err(
                        Level::Error,
                        format!("Unable to read CGI POST body for {}: {e}", req.uri),
                    );
                    state.metrics.record_http_request("POST", 500);
                    state.log.access(
                        access_cat,
                        &host_log,
                        auth_user.as_deref(),
                        "POST",
                        &req.uri,
                        http_ver,
                        500,
                        0,
                        "-",
                        "-",
                    );
                    return Response::status(StatusCode::INTERNAL).with_security_headers();
                }
            }
        } else {
            Cow::Borrowed(&[])
        };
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
                let web_subject = Subject {
                    user: auth_user.as_deref(),
                    groups: &auth_groups,
                    system_groups: &cfg.files.system_group_names,
                    addr: conn.client_addr,
                    host: conn.peer_host.as_deref().unwrap_or(""),
                    encrypted: conn.encrypted,
                };
                let web_ctx = WebRequestContext {
                    is_local: conn.local,
                    subject: &web_subject,
                    auth_scheme: AuthScheme::parse(auth_method),
                };
                web::render_builtin_ui(
                    &req.uri,
                    &cfg,
                    &state.registry,
                    &state.jobs,
                    &state.metrics,
                    &server_name,
                    web_ctx,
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
            access_cat,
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
        AccessCategory::Action,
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

/// Read a bounded CGI POST body without ever loading unbounded spooled files
/// into RAM (`BUG-22`).
async fn read_cgi_body_async(req: &Request) -> io::Result<Cow<'_, [u8]>> {
    if let Some(path) = req.body.spooled_path() {
        let path = path.to_path_buf();
        let bytes = tokio::task::spawn_blocking(move || {
            sys::read_file_nofollow_bounded(&path, MAX_CGI_BODY_BYTES)
        })
        .await
        .map_err(|e| io::Error::other(format!("cgi body read task failed: {e}")))??;
        Ok(Cow::Owned(bytes))
    } else {
        Ok(Cow::Borrowed(req.body.as_bytes()))
    }
}

enum DecodedIppPayload<'a> {
    InMemory {
        msg: ipp_codec::IppMessage,
        document: &'a [u8],
    },
    Spooled {
        msg: ipp_codec::IppMessage,
        file: std::fs::File,
        offset: u64,
        len: u64,
    },
}

enum DecodeIppError {
    Io(io::Error),
    Malformed,
}

/// Decode the IPP attribute prefix of `req`, streaming disk-spooled payloads
/// directly via [`ops::DocumentInput::File`] without reloading the document
/// bytes into heap RAM (`BUG-22`).
async fn decode_ipp_from_request(req: &Request) -> Result<DecodedIppPayload<'_>, DecodeIppError> {
    if let Some(path) = req.body.spooled_path() {
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let mut file = sys::open_readonly_nofollow(&path).map_err(DecodeIppError::Io)?;
            let total_len = file.metadata().map_err(DecodeIppError::Io)?.len();
            let mut buf = Vec::new();
            let mut target: usize = (64 * 1024).min(MAX_IPP_HEADER_BYTES);
            let mut eof = false;
            loop {
                while buf.len() < target {
                    let prev_len = buf.len();
                    let chunk_size = (target - prev_len).min(64 * 1024);
                    buf.resize(prev_len + chunk_size, 0);
                    match file.read(&mut buf[prev_len..]) {
                        Ok(0) => {
                            buf.truncate(prev_len);
                            eof = true;
                            break;
                        }
                        Ok(n) => {
                            buf.truncate(prev_len + n);
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                            buf.truncate(prev_len);
                        }
                        Err(e) => return Err(DecodeIppError::Io(e)),
                    }
                }
                match ipp_codec::decode_with_limits(&buf, &DecodeLimits::default()) {
                    Ok((msg, consumed)) => {
                        let offset = consumed as u64;
                        let len = total_len.saturating_sub(offset);
                        return Ok(DecodedIppPayload::Spooled {
                            msg,
                            file,
                            offset,
                            len,
                        });
                    }
                    Err(ipp_codec::CodecError::Truncated { .. })
                        if !eof && buf.len() < MAX_IPP_HEADER_BYTES =>
                    {
                        target = (target.saturating_mul(2)).min(MAX_IPP_HEADER_BYTES);
                    }
                    Err(_) => return Err(DecodeIppError::Malformed),
                }
            }
        })
        .await
        .map_err(|e| DecodeIppError::Io(io::Error::other(format!("ipp decode task failed: {e}"))))?
    } else {
        let raw = req.body.as_bytes();
        let (msg, consumed) = ipp_codec::decode_with_limits(raw, &DecodeLimits::default())
            .map_err(|_| DecodeIppError::Malformed)?;
        Ok(DecodedIppPayload::InMemory {
            msg,
            document: &raw[consumed..],
        })
    }
}

/// Extract the destination printer/class name from an IPP request's `printer-uri`
/// or `job-uri`/`job-id` for pre-auth `<Policy>` TLS checks (`CRYPTO-39`).
fn resolve_ipp_policy_name(
    cfg: &Config,
    registry: &RwLock<Registry>,
    jobs: &RwLock<Jobs>,
    msg: &ipp_codec::IppMessage,
) -> String {
    let default_pol = cfg
        .cupsd
        .default_policy
        .as_deref()
        .unwrap_or("default")
        .to_string();
    let Some(op_group) = msg.group(tags::OPERATION) else {
        return default_pol;
    };

    let mut dest_name: Option<String> = None;
    if let Some(attr) = op_group.attributes.iter().find(|a| a.name == "printer-uri") {
        if let Some(Value::Uri(uri)) = attr.values.first() {
            let s = uri.as_str();
            let path = s
                .find("://")
                .and_then(|i| s[i + 3..].find('/').map(|j| &s[i + 3 + j..]))
                .unwrap_or(s.as_ref());
            let clean = path.split(['?', '#']).next().unwrap_or(path);
            if let Some(rest) = clean
                .strip_prefix("/printers/")
                .or_else(|| clean.strip_prefix("/classes/"))
            {
                let name = rest.trim_matches('/');
                if !name.is_empty() && !name.contains('/') {
                    dest_name = Some(name.to_string());
                }
            }
        }
    }

    if dest_name.is_none() {
        let job_id_opt = op_group
            .attributes
            .iter()
            .find(|a| a.name == "job-id")
            .and_then(|a| a.values.first())
            .and_then(|v| match v {
                Value::Integer(id) => Some(*id),
                _ => None,
            })
            .or_else(|| {
                op_group
                    .attributes
                    .iter()
                    .find(|a| a.name == "job-uri")
                    .and_then(|a| a.values.first())
                    .and_then(|v| match v {
                        Value::Uri(uri) => {
                            let s = uri.as_str();
                            let tail = s.rsplit('/').next()?;
                            tail.parse::<i32>().ok()
                        }
                        _ => None,
                    })
            });
        if let Some(jid) = job_id_opt {
            let jg = jobs
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(j) = jg.get(jid) {
                dest_name = Some(j.dest.clone());
            }
        }
    }

    if let Some(dest) = dest_name {
        let reg = registry
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = reg.find(&dest) {
            if let Some(ref pol) = p.op_policy {
                if !pol.is_empty() {
                    return pol.clone();
                }
            }
        }
    }
    default_pol
}

/// Return `true` if the target `<Policy>` `<Limit>` for `msg` requires TLS
/// (`Encryption Required|Always`) for `conn` before evaluating plaintext
/// `Authorization` credentials (`CRYPTO-39`).
fn ipp_policy_requires_tls(
    cfg: &Config,
    registry: &RwLock<Registry>,
    jobs: &RwLock<Jobs>,
    conn: &ConnContext,
    msg: &ipp_codec::IppMessage,
) -> bool {
    if conn.encrypted {
        return false;
    }
    let policy_name = resolve_ipp_policy_name(cfg, registry, jobs, msg);
    let subj = Subject {
        user: None,
        groups: &[],
        system_groups: &cfg.files.system_group_names,
        addr: conn.client_addr,
        host: conn.peer_host.as_deref().unwrap_or(""),
        encrypted: false,
    };
    authz::check_op(
        &cfg.cupsd.policies,
        Some(&policy_name),
        u32::from(msg.code),
        &subj,
        None,
    ) == AccessDecision::UpgradeRequired
}

fn build_ipp_error_response(req_msg: &ipp_codec::IppMessage, code: u16, message: &str) -> Vec<u8> {
    let mut resp = ipp_codec::IppMessage::new(code);
    resp.version = req_msg.version;
    resp.request_id = req_msg.request_id;
    resp.push(
        tags::OPERATION,
        ipp_codec::Attribute::new(
            "attributes-charset",
            tags::CHARSET,
            vec![Value::Charset(ipp_codec::Text::from("utf-8"))],
        ),
    );
    resp.push(
        tags::OPERATION,
        ipp_codec::Attribute::new(
            "attributes-natural-language",
            tags::LANGUAGE,
            vec![Value::NaturalLanguage(ipp_codec::Text::from("en"))],
        ),
    );
    resp.push(
        tags::OPERATION,
        ipp_codec::Attribute::new(
            "status-message",
            tags::TEXT,
            vec![Value::Text(ipp_codec::Text::from(message))],
        ),
    );
    ipp_codec::encode(&resp).unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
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
    dispatch_ipp_async_inner(
        state,
        cfg,
        conn,
        req,
        auth_user,
        auth_groups,
        auth_method,
        None,
        host_log,
        http_ver,
    )
    .await
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn dispatch_ipp_async_inner(
    state: &Arc<DaemonState>,
    cfg: &Config,
    conn: &ConnContext,
    req: &Request,
    mut auth_user: Option<String>,
    mut auth_groups: Vec<String>,
    mut auth_method: &'static str,
    deferred_ipp_auth: Option<(AuthSchemePolicy, bool, AuthType)>,
    host_log: &str,
    http_ver: (u8, u8),
) -> Response {
    let decoded = match decode_ipp_from_request(req).await {
        Ok(d) => d,
        Err(DecodeIppError::Io(e)) => {
            state.log.err(
                Level::Error,
                format!("Unable to read IPP request body: {e}"),
            );
            state.metrics.record_http_request("POST", 500);
            return Response::status(StatusCode::INTERNAL);
        }
        Err(DecodeIppError::Malformed) => {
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
        }
    };

    let (msg, doc_input) = match decoded {
        DecodedIppPayload::InMemory { msg, document } => (msg, ops::DocumentInput::Bytes(document)),
        DecodedIppPayload::Spooled {
            msg,
            file,
            offset,
            len,
        } => (msg, ops::DocumentInput::File { file, offset, len }),
    };

    let op_name = op::name(msg.code);

    // CRYPTO-03: Reject administrative IPP operations sent to non-`/admin` HTTP
    // paths (e.g., `POST /` or `POST /printers/<name>`) BEFORE running deferred
    // auth or invoking `ops`, preventing `<Location /admin>` ACL/TLS/AuthType bypass.
    if ops::is_admin_operation(msg.code) && !ops::is_admin_request_path(&req.uri) {
        let encoded = build_ipp_error_response(
            &msg,
            status::ERROR_FORBIDDEN,
            "Administrative IPP operations must target /admin or /admin/.",
        );
        let status_name = status::name(status::ERROR_FORBIDDEN);
        state.metrics.record_ipp_request(op_name, status_name);
        let mut resp = deny_response_with_log(
            state,
            conn,
            req,
            http_ver,
            auth_user.as_deref(),
            auth_method,
            StatusCode::FORBIDDEN,
            "forbidden",
            "Administrative IPP operation rejected on non-/admin HTTP path",
        );
        resp.headers.set("Content-Type", "application/ipp");
        resp.body = encoded;
        return resp;
    }

    // CRYPTO-39: Enforce `<Policy>` `Encryption Required|Always` BEFORE
    // verifying deferred plaintext `Authorization` credentials!
    if let Some(auth_policy) = deferred_ipp_auth {
        if ipp_policy_requires_tls(cfg, &state.registry, &state.jobs, conn, &msg) {
            let encoded = build_ipp_error_response(
                &msg,
                status::ERROR_CUPS_UPGRADE_REQUIRED,
                "TLS encryption required by policy.",
            );
            let status_name = status::name(status::ERROR_CUPS_UPGRADE_REQUIRED);
            state.metrics.record_ipp_request(op_name, status_name);
            state.metrics.record_auth_failure("upgrade_required");
            state.metrics.record_http_request("POST", 426);
            let mut r = Response::ipp(StatusCode::UPGRADE_REQUIRED, encoded);
            r.headers.set("Connection", "Upgrade");
            r.headers.set("Upgrade", tls_upgrade_token_for_cfg(cfg));
            r.headers.set("X-Content-Type-Options", "nosniff");
            state.log.access(
                classify_ipp_op(msg.code),
                host_log,
                None,
                "POST",
                &req.uri,
                http_ver,
                426,
                r.body.len() as u64,
                op_name,
                status_name,
            );
            return r;
        }
        match verify_request_credentials(state, conn, req, cfg, http_ver, auth_policy).await {
            Ok((u, g, m)) => {
                auth_user = u;
                auth_groups = g;
                auth_method = m;
            }
            Err(resp) => return resp,
        }
    }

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
    )
    .with_request_path(req.uri.clone());
    ctx.is_local = conn.local;
    ctx.is_encrypted = conn.encrypted;
    // Validated HTTP `Host:` is used ONLY for response URIs, NEVER for authz ACLs!
    ctx.hostname = req
        .headers
        .get("host")
        .map_or_else(local_hostname, extract_host_only);
    // Verified peer host for authz host masks (NEVER HTTP `Host:`).
    ctx.peer_host.clone_from(&conn.peer_host);
    ctx.document = match &doc_input {
        ops::DocumentInput::Bytes(b) => b,
        ops::DocumentInput::File { .. } => &[],
    };
    // BUG-73: Bind IPP gzip decompression ceiling to `MaxRequestSize`.
    if cfg.cupsd.max_request_size > 0 {
        ctx.max_decompressed_size =
            usize::try_from(cfg.cupsd.max_request_size).unwrap_or(usize::MAX);
    }
    ctx.server_root = server_root;
    ctx.client_addr = conn.client_addr;
    ctx.username.clone_from(&auth_user);
    ctx.user_groups = auth_groups;
    ctx.auth_method = Some(auth_method.to_string());

    // Wire daemon hooks: cancel_job, persist_error, audit (with mTLS cert identity),
    // and event (D-Bus with JobPrivateValues redaction + DNS-SD + scheduler wakeup).
    ctx.on_cancel_job = Some(state.scheduler.cancel_hook());

    let log_for_persist = Arc::clone(&state.log);
    let sched_for_persist = Arc::clone(&state.scheduler);
    ctx.on_persist_error = Some(Arc::new(move |target, err| {
        log_for_persist.err(Level::Error, format!("Unable to persist {target}: {err}"));
        sched_for_persist.mark_dirty();
    }));

    let log_for_audit = Arc::clone(&state.log);
    let peer_cert_detail = conn.peer_cert.as_ref().map(format_peer_cert_detail);
    let mtls_actor = conn
        .peer_cert
        .as_ref()
        .map(|c| format!("mtls:{}", c.subject_cn.as_deref().unwrap_or(&c.subject_dn)));
    let audit_auth_method = if auth_method == "none" && conn.peer_cert.is_some() {
        "mtls"
    } else {
        auth_method
    };
    ctx.on_audit = Some(Arc::new(move |rec| {
        if let Some(ref cert_meta) = peer_cert_detail {
            let enriched = ops::AuditRecord {
                actor: rec.actor.clone().or_else(|| mtls_actor.clone()),
                client: rec.client.clone(),
                operation: rec.operation.clone(),
                target: rec.target.clone(),
                outcome: rec.outcome.clone(),
                detail: if rec.detail.is_empty() {
                    cert_meta.clone()
                } else {
                    format!("{}; {cert_meta}", rec.detail)
                },
            };
            log_for_audit.audit_from_ops(&enriched, audit_auth_method);
        } else {
            log_for_audit.audit_from_ops(rec, audit_auth_method);
        }
    }));

    let dbus_for_event = Arc::clone(&state.dbus);
    let sched_for_event = Arc::clone(&state.scheduler);
    let cfg_for_event = Arc::clone(&state.cfg);
    let reg_for_event = Arc::clone(&state.registry);
    ctx.on_event = Some(Arc::new(move |sig| {
        let cur_cfg = Arc::clone(
            &cfg_for_event
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        emit_dbus_event_for_config(&dbus_for_event, sig, &cur_cfg, &reg_for_event);
        sched_for_event.mark_dirty();
        sched_for_event.notify();
    }));

    let outcome = ops::dispatch_async_with_document(&msg, &ctx, doc_input).await;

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
        r.headers.set("Upgrade", tls_upgrade_token_for_cfg(cfg));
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

fn log_shadow_fallback(log: &LogManager, service: &str, user: &str) {
    let clean_svc: String = service
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let msg = format!(
        "PAM library absent for service '{clean_svc}'; falling back to /etc/shadow for user '{user}'"
    );
    log.err(Level::Warn, &msg);
    eprintln!("WARN authn: {msg}");
}

/// Build the default PAM-first [`Authenticator`] (with shadow fallback when PAM absent).
#[must_use]
pub fn default_authenticator() -> Arc<Authenticator> {
    Arc::new(Authenticator::new(AuthBackend::default()))
}

/// Build the default PAM-first [`Authenticator`] wired to log PAM->`/etc/shadow`
/// fallbacks to `cups-log` in addition to stderr (AUTH-02).
#[must_use]
pub fn default_authenticator_with_log(log: Arc<LogManager>) -> Arc<Authenticator> {
    Arc::new(
        Authenticator::new(AuthBackend::default()).with_shadow_fallback_logger(Arc::new(
            move |service, user| log_shadow_fallback(&log, service, user),
        )),
    )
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
        let base = std::env::temp_dir();
        let root = if base.as_os_str().len() > 40 && Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            base
        };
        let short_tag: String = tag.chars().take(12).collect();
        let p = root.join(format!("ys-{}-{short_tag}-{id}", std::process::id()));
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
        let (tls, client_ca_active) = init_tls_with_info(&cfg, dir, &log).unwrap();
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

        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        Arc::new(DaemonState {
            cfg: cfg_lock,
            httpd_cfg: Arc::new(RwLock::new(httpd_cfg)),
            config_gen: Arc::new(AtomicU64::new(0)),
            registry,
            jobs,
            mime,
            subs,
            dnssd,
            tls: Arc::new(RwLock::new(tls)),
            client_ca_active: Arc::new(AtomicBool::new(client_ca_active)),
            authenticator,
            auth_throttle: Arc::new(Mutex::new(AuthThrottle::new())),
            auth_limiter: Arc::new(AuthConcurrencyLimiter::new()),
            log,
            metrics,
            dbus,
            scheduler,
            server_root: root_lock,
            clients_sem: Arc::new(RwLock::new(None)),
            host_clients: Arc::new(Mutex::new(HashMap::new())),
            clients_drained: Arc::new(Notify::new()),
            shutdown_tx,
            client_tasks: Arc::new(Mutex::new(Vec::new())),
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
            peer_cert: None,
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
    use tokio_rustls::rustls::pki_types::pem::PemObject;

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
            peer_cert: None,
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

        // tcp_already_covered_checked wildcard & TLS-conflict semantics (`CRYPTO-06`).
        let covered = vec![CoveredTcp {
            addr: "0.0.0.0:631".parse().unwrap(),
            ssl: false,
            v6_only: false,
        }];
        assert!(
            tcp_already_covered_checked("127.0.0.1:631".parse().unwrap(), false, &covered).unwrap()
        );
        assert!(
            !tcp_already_covered_checked("127.0.0.1:632".parse().unwrap(), false, &covered)
                .unwrap()
        );
        assert!(
            tcp_already_covered_checked("127.0.0.1:631".parse().unwrap(), true, &covered).is_err()
        );

        // TLS option variants and valid mTLS CA discovery (`CA:TRUE` for TLS-03 compatibility).
        let mut ca_params = rcgen::CertificateParams::new(vec!["test-client-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let valid_ca_pem = ca_params.self_signed(&ca_kp).unwrap().pem().into_bytes();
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
            peer_cert: None,
        };
        let remote_plain = ConnContext {
            local: false,
            port: 631,
            client_addr: "203.0.113.5".parse().unwrap(),
            peer_host: None,
            peer_uid: None,
            encrypted: false,
            peer_cert: None,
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
            peer_cert: None,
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
            peer_cert: None,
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
            peer_cert: None,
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
            peer_cert: None,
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
                "/admin/",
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
                "/admin/",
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
                "/admin/",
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
                make_req(Method::Post, "/admin/", &hdrs, resume_body.clone()),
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

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn auth01_auth04_throttle_keying_no_cross_reset_no_evict_blocked_and_local_isolation() {
        let dir = tmp_dir("auth01_04");
        let conf = "\
DefaultAuthType Auto
<Location />
  Order allow,deny
  Allow from all
</Location>
<Location /admin-gate>
  AuthType Auto
  Require valid-user
  Encryption Required
  Order allow,deny
  Allow from all
</Location>
";
        let state = test_state(&dir, conf);
        std::fs::create_dir_all(dir.join("doc-root").join("admin-gate")).unwrap();
        std::fs::write(dir.join("doc-root").join("admin-gate").join("ok"), b"ok").unwrap();

        let remote_tls = ConnContext {
            local: false,
            port: 631,
            client_addr: "203.0.113.42".parse().unwrap(),
            peer_host: None,
            peer_uid: None,
            encrypted: true,
            peer_cert: None,
        };

        // 1. AUTH-01 (Bearer interleaving): 4 bad Bearer + 1 valid Bearer + 1 bad Bearer
        //    MUST still reach lockout (5) and block subsequent Bearer attempts with 429!
        for _ in 0..(AUTH_LOCKOUT_THRESHOLD - 1) {
            let r = dispatch_http_request(
                Arc::clone(&state),
                remote_tls.clone(),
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
        let r_interleaved_ok = dispatch_http_request(
            Arc::clone(&state),
            remote_tls.clone(),
            make_req(
                Method::Get,
                "/admin-gate/ok",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_interleaved_ok.status, StatusCode::OK);
        let r_fifth_bad = dispatch_http_request(
            Arc::clone(&state),
            remote_tls.clone(),
            make_req(
                Method::Get,
                "/admin-gate/ok",
                &[("Authorization", "Bearer wrong-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_fifth_bad.status, StatusCode::UNAUTHORIZED);
        let r_locked = dispatch_http_request(
            Arc::clone(&state),
            remote_tls.clone(),
            make_req(
                Method::Get,
                "/admin-gate/ok",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_locked.status, StatusCode::TOO_MANY_REQUESTS);

        // 2. AUTH-01 unit throttle invariants:
        //    - Cross-identity Basic login NEVER clears another user's failure record.
        //    - Cross-IP per-account failure tracking locks out distributed spraying.
        //    - IPv6 /64 prefix canonicalization + IPv4-mapped IPv6 normalization.
        //    - Actively-blocked entries are NEVER evicted when the table is full!
        let mut tbl = AuthThrottle::new();
        let now = Instant::now();
        let ip_v4 = ThrottleSource::Ip(canonical_source_prefix("198.51.100.9".parse().unwrap()));
        let ip_mapped = ThrottleSource::Ip(canonical_source_prefix(
            "::ffff:198.51.100.9".parse().unwrap(),
        ));
        assert_eq!(ip_v4, ip_mapped);

        let v6_a = canonical_source_prefix("2001:db8:1:2::1".parse().unwrap());
        let v6_b = canonical_source_prefix("2001:db8:1:2::dead:beef".parse().unwrap());
        assert_eq!(v6_a, v6_b);
        assert_eq!(
            canonical_source_prefix("::1".parse().unwrap()),
            "::1".parse::<IpAddr>().unwrap()
        );

        let root_id = ThrottleIdentity::BasicUser("root".into());
        let low_id = ThrottleIdentity::BasicUser("lowpriv".into());
        for _ in 0..(AUTH_LOCKOUT_THRESHOLD - 1) {
            let _ = tbl.record_failure(ip_v4, &root_id, now, 4096);
        }
        // Valid login on `lowpriv` does NOT clear `root`!
        tbl.record_success(ip_v4, &low_id, "lowpriv", now);
        let _ = tbl.record_failure(ip_v4, &root_id, now, 4096);
        assert!(tbl.check(ip_v4, &root_id, now).is_err());

        // Own-account Basic success before lockout clears ONLY that (source, user).
        let alice_id = ThrottleIdentity::BasicUser("alice".into());
        let _ = tbl.record_failure(ip_v4, &alice_id, now, 4096);
        tbl.record_success(ip_v4, &alice_id, "alice", now);
        assert!(tbl.check(ip_v4, &alice_id, now).is_ok());
        assert!(tbl.check(ip_v4, &root_id, now).is_err());

        // Distributed per-account tracking across distinct IPs locks `victim`.
        let mut dist = AuthThrottle::new();
        let victim = ThrottleIdentity::BasicUser("victim".into());
        for i in 1..=AUTH_ACCOUNT_LOCKOUT_THRESHOLD {
            let src = ThrottleSource::Ip(IpAddr::V4(Ipv4Addr::new(
                198,
                51,
                100,
                u8::try_from(i).unwrap(),
            )));
            let _ = dist.record_failure(src, &victim, now, 4096);
        }
        let fresh_ip = ThrottleSource::Ip("203.0.113.200".parse().unwrap());
        assert!(dist.check(fresh_ip, &victim, now).is_err());

        // Remote prefix spray across distinct usernames on one /64 locks the prefix.
        let mut spray = AuthThrottle::new();
        let v6_src = ThrottleSource::Ip(v6_a);
        for i in 0..AUTH_PREFIX_SPRAY_THRESHOLD {
            let u = ThrottleIdentity::BasicUser(format!("user{i}"));
            let _ = spray.record_failure(v6_src, &u, now, 4096);
        }
        assert!(spray
            .check(v6_src, &ThrottleIdentity::BasicUser("other".into()), now)
            .is_err());

        // Map-full preservation: NEVER evict actively-blocked entries!
        let mut bounded = AuthThrottle::new();
        let blocked_keys: Vec<(ThrottleSource, ThrottleIdentity)> = (1..=4u8)
            .map(|i| {
                (
                    ThrottleSource::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i))),
                    ThrottleIdentity::Bearer,
                )
            })
            .collect();
        for (src, id) in &blocked_keys {
            for _ in 0..AUTH_LOCKOUT_THRESHOLD {
                let _ = bounded.record_failure(*src, id, now, 4);
            }
            assert!(bounded.check(*src, id, now).is_err());
        }
        // Flood with a 5th source when all 4 slots are blocked -> none of the 4 is evicted!
        let flood_src = ThrottleSource::Ip("192.0.2.99".parse().unwrap());
        let d = bounded.record_failure(flood_src, &ThrottleIdentity::Bearer, now, 4);
        assert_eq!(d, Duration::from_millis(200));
        for (src, id) in &blocked_keys {
            assert!(
                bounded.check(*src, id, now).is_err(),
                "blocked entry {src:?} must not be evicted"
            );
        }

        // Unblocked oldest entry IS evicted when capacity is reached.
        let mut mixed = AuthThrottle::new();
        let unblocked_src = ThrottleSource::Ip("192.0.2.10".parse().unwrap());
        let _ = mixed.record_failure(unblocked_src, &ThrottleIdentity::Bearer, now, 2);
        let blk_src = ThrottleSource::Ip("192.0.2.11".parse().unwrap());
        for _ in 0..AUTH_LOCKOUT_THRESHOLD {
            let _ = mixed.record_failure(blk_src, &ThrottleIdentity::Bearer, now, 2);
        }
        let newer_src = ThrottleSource::Ip("192.0.2.12".parse().unwrap());
        let _ = mixed.record_failure(newer_src, &ThrottleIdentity::Bearer, now, 2);
        assert!(mixed
            .check(blk_src, &ThrottleIdentity::Bearer, now)
            .is_err());

        // 3. AUTH-04: Local Unix-socket PeerUid & loopback isolation:
        //    User uid 1001 locking out on Unix socket MUST NOT lock out uid 1002 or 127.0.0.1!
        let unix_u1 = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: Some(1001),
            encrypted: true,
            peer_cert: None,
        };
        let unix_u2 = ConnContext {
            peer_uid: Some(1002),
            ..unix_u1.clone()
        };
        let lo_tcp = ConnContext {
            peer_uid: None,
            ..unix_u1.clone()
        };
        for _ in 0..AUTH_LOCKOUT_THRESHOLD {
            let r = dispatch_http_request(
                Arc::clone(&state),
                unix_u1.clone(),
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
        // uid 1001 is locked out (429), while uid 1002 and loopback TCP are NOT!
        let r_u1 = dispatch_http_request(
            Arc::clone(&state),
            unix_u1,
            make_req(
                Method::Get,
                "/admin-gate/ok",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_u1.status, StatusCode::TOO_MANY_REQUESTS);

        let r_u2 = dispatch_http_request(
            Arc::clone(&state),
            unix_u2,
            make_req(
                Method::Get,
                "/admin-gate/ok",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_u2.status, StatusCode::OK);

        let r_lo = dispatch_http_request(
            Arc::clone(&state),
            lo_tcp.clone(),
            make_req(
                Method::Get,
                "/admin-gate/ok",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_lo.status, StatusCode::OK);

        // On loopback TCP, locking `Basic usera` does NOT lock `Basic userb`.
        let mut lo_tbl = AuthThrottle::new();
        let lo_src = ThrottleSource::Ip("127.0.0.1".parse().unwrap());
        let ua = ThrottleIdentity::BasicUser("usera".into());
        let ub = ThrottleIdentity::BasicUser("userb".into());
        for _ in 0..AUTH_LOCKOUT_THRESHOLD {
            let _ = lo_tbl.record_failure(lo_src, &ua, now, 4096);
        }
        assert!(lo_tbl.check(lo_src, &ua, now).is_err());
        assert!(lo_tbl.check(lo_src, &ub, now).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn auth05_concurrency_semaphore_and_default_remote_per_host_limit() {
        let dir = tmp_dir("auth05");
        let limiter = AuthConcurrencyLimiter::with_limits(2, 1, 2, Duration::from_millis(25));
        let rem1 = ThrottleSource::Ip("203.0.113.1".parse().unwrap());
        let rem2 = ThrottleSource::Ip("203.0.113.2".parse().unwrap());
        let rem3 = ThrottleSource::Ip("203.0.113.3".parse().unwrap());

        let p1 = limiter.acquire(rem1).await.unwrap();
        // Same remote host exceeds per-source cap (1) -> immediate None.
        assert!(limiter.acquire(rem1).await.is_none());
        // Second remote host takes second global slot (2/2).
        let p2 = limiter.acquire(rem2).await.unwrap();
        // Third remote host hits global cap timeout -> None.
        assert!(limiter.acquire(rem3).await.is_none());
        drop(p1);
        drop(p2);
        // Slots released cleanly.
        assert!(limiter.acquire(rem1).await.is_some());

        // End-to-end 429 when auth concurrency limiter is saturated.
        let state = test_state(
            &dir,
            "MaxClients 6\nMaxClientsPerHost 0\n<Location />\n  AuthType Bearer\n  Require valid-user\n  Order allow,deny\n  Allow from all\n</Location>\n",
        );
        // Saturate global auth permits on `state.auth_limiter`.
        let mut held = Vec::new();
        for i in 1..=AUTH_MAX_CONCURRENT {
            let src = ThrottleSource::Ip(IpAddr::V4(Ipv4Addr::new(
                198,
                51,
                100,
                u8::try_from(i).unwrap(),
            )));
            held.push(state.auth_limiter.acquire(src).await.unwrap());
        }
        let conn = ConnContext {
            local: false,
            port: 631,
            client_addr: "203.0.113.77".parse().unwrap(),
            peer_host: None,
            peer_uid: None,
            encrypted: true,
            peer_cert: None,
        };
        let resp = dispatch_http_request(
            Arc::clone(&state),
            conn,
            make_req(
                Method::Get,
                "/",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(resp.headers.get("retry-after"), Some("1"));
        drop(held);

        // AUTH-05: When MaxClientsPerHost == 0 and MaxClients == 6, remote IP is
        // capped at (6/3) = 2 concurrent connections while loopback is unrestricted up to MaxClients.
        let rem_ip: IpAddr = "203.0.113.55".parse().unwrap();
        let g1 = ClientGuard::try_acquire(Arc::clone(&state), rem_ip).unwrap();
        let g2 = ClientGuard::try_acquire(Arc::clone(&state), rem_ip).unwrap();
        assert!(ClientGuard::try_acquire(Arc::clone(&state), rem_ip).is_none());
        let lo_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let l1 = ClientGuard::try_acquire(Arc::clone(&state), lo_ip).unwrap();
        let l2 = ClientGuard::try_acquire(Arc::clone(&state), lo_ip).unwrap();
        let l3 = ClientGuard::try_acquire(Arc::clone(&state), lo_ip).unwrap();
        drop((g1, g2, l1, l2, l3));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn auth06_pre_auth_426_never_verifies_or_throttles_credentials() {
        let dir = tmp_dir("auth06");
        let state = test_state(
            &dir,
            "<Location /secure>\n  AuthType Bearer\n  Require valid-user\n  Encryption Required\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n",
        );
        let plain = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: None,
            encrypted: false,
            peer_cert: None,
        };
        for _ in 0..(AUTH_LOCKOUT_THRESHOLD + 2) {
            let r = dispatch_http_request(
                Arc::clone(&state),
                plain.clone(),
                make_req(
                    Method::Get,
                    "/secure",
                    &[("Authorization", "Bearer wrong-token")],
                    vec![],
                ),
            )
            .await;
            assert_eq!(r.status, StatusCode::UPGRADE_REQUIRED);
        }
        // Throttle must remain completely empty: zero credential checks occurred before 426.
        let throttle = state.auth_throttle.lock().unwrap();
        assert!(throttle.source_identity.is_empty());
        assert!(throttle.accounts.is_empty());
        assert!(throttle.prefixes.is_empty());
        drop(throttle);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn ct02_ct03_ct06_rng01_tls_activated_fd_and_unix_socket_hardening() {
        let dir = tmp_dir("ct_rng");
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.server_root = Some(dir.to_string_lossy().into_owned());
        let log = LogManager::new(&cfg, cups_log::LogFormat::Text, false);

        // CT-02: YINDLE_MTLS_REQUIRE rejects plaintext TCP listeners, allows SSLListen + Unix.
        cfg.cupsd.listeners = vec![cups_config::Listener {
            addr: ListenAddr::Tcp("127.0.0.1:8631".parse().unwrap()),
            ssl: false,
        }];
        assert!(validate_mtls_listeners(&cfg, true).is_err());
        assert!(validate_mtls_listeners(&cfg, false).is_ok());

        let mut ca_params = rcgen::CertificateParams::new(vec!["mtls-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let valid_pem = ca_params.self_signed(&ca_kp).unwrap().pem().into_bytes();
        let ca_path = dir.join("mtls-ca.pem");
        std::fs::write(&ca_path, &valid_pem).unwrap();
        assert!(init_tls_with_mtls(&cfg, &dir, &log, Ok(Some((ca_path, true)))).is_err());

        cfg.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp("127.0.0.1:8443".parse().unwrap()),
                ssl: true,
            },
            cups_config::Listener {
                addr: ListenAddr::Unix(dir.join("ok.sock")),
                ssl: false,
            },
        ];
        assert!(validate_mtls_listeners(&cfg, true).is_ok());

        // CT-02 on activated plaintext TCP fd -> rejected when mtls_required = true.
        let std_plain = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(
            adopt_activated_fd_named(OwnedFd::from(std_plain), None, &cfg, true, true, &log)
                .is_err()
        );

        // CT-03: reload refuses to downgrade active client-ca.pem when corrupt, symlinked,
        // partial, or deleted mid-rotation.
        let ssl_dir = dir.join("ssl_ct03");
        std::fs::create_dir_all(&ssl_dir).unwrap();
        let ca_file = ssl_dir.join("client-ca.pem");
        std::fs::write(&ca_file, &valid_pem).unwrap();
        let tc_ok =
            build_tls_config_with_mtls(&cfg.cupsd.tls_options, &ssl_dir, None, true, true).unwrap();
        assert!(matches!(tc_ok.client_auth, ClientAuth::OptionalCaFile(_)));

        // Corrupt PEM on reload -> Err!
        std::fs::write(&ca_file, b"corrupt-pem").unwrap();
        assert!(
            build_tls_config_with_mtls(&cfg.cupsd.tls_options, &ssl_dir, None, true, true).is_err()
        );
        // Deleted client-ca.pem when previously active -> Err (no silent downgrade)!
        std::fs::remove_file(&ca_file).unwrap();
        assert!(
            build_tls_config_with_mtls(&cfg.cupsd.tls_options, &ssl_dir, None, true, true).is_err()
        );
        // Missing when NOT previously active -> Ok(ClientAuth::None).
        let tc_none =
            build_tls_config_with_mtls(&cfg.cupsd.tls_options, &ssl_dir, None, true, false)
                .unwrap();
        assert_eq!(tc_none.client_auth, ClientAuth::None);

        // CT-06: activated fd matches exact (ip, port) and LISTEN_FDNAMES rather than port alone.
        let tcp_lo = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let lo_addr = tcp_lo.local_addr().unwrap();
        let other_ip_same_port = SocketAddr::new("10.0.0.1".parse().unwrap(), lo_addr.port());
        let mut ct06_cfg = cfg.clone();
        ct06_cfg.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp(lo_addr),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Tcp(other_ip_same_port),
                ssl: true,
            },
        ];
        // Exact match is plaintext 127.0.0.1:P, NOT forced TLS by 10.0.0.1:P!
        let bl =
            adopt_activated_fd_named(OwnedFd::from(tcp_lo), None, &ct06_cfg, true, false, &log)
                .unwrap()
                .unwrap();
        assert!(matches!(bl, BoundListener::Tcp { ssl: false, .. }));
        drop(bl);

        // LISTEN_FDNAMES="ipps" forces TLS even when no SSLListen is in config!
        let tcp_fdname = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let empty_cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        let bl_tls = adopt_activated_fd_named(
            OwnedFd::from(tcp_fdname),
            Some("ipps"),
            &empty_cfg,
            true,
            false,
            &log,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(bl_tls, BoundListener::Tcp { ssl: true, .. }));
        drop(bl_tls);

        // Contradiction between LISTEN_FDNAMES="plain" and explicit SSLListen -> Err!
        let tcp_conflict = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let conflict_addr = tcp_conflict.local_addr().unwrap();
        let mut ssl_only = empty_cfg.clone();
        ssl_only.cupsd.listeners = vec![cups_config::Listener {
            addr: ListenAddr::Tcp(conflict_addr),
            ssl: true,
        }];
        assert!(adopt_activated_fd_named(
            OwnedFd::from(tcp_conflict),
            Some("plain"),
            &ssl_only,
            true,
            false,
            &log
        )
        .is_err());

        // Wildcard SSLListen 0.0.0.0:P matches activated 127.0.0.1:P.
        let tcp_wild = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let wild_port = tcp_wild.local_addr().unwrap().port();
        let mut wild_cfg = empty_cfg;
        wild_cfg.cupsd.listeners = vec![cups_config::Listener {
            addr: ListenAddr::Tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                wild_port,
            )),
            ssl: true,
        }];
        let bl_wild = adopt_activated_fd_named(
            OwnedFd::from(tcp_wild),
            Some("cups.socket"),
            &wild_cfg,
            true,
            false,
            &log,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(bl_wild, BoundListener::Tcp { ssl: true, .. }));
        drop(bl_wild);

        // RNG-01: bind_unix rejects world-writable unsticky parent dir and symlink parent dir!
        let ww_dir = dir.join("world_writable");
        std::fs::create_dir_all(&ww_dir).unwrap();
        std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err_ww = bind_unix(&ww_dir.join("cups.sock")).unwrap_err();
        assert_eq!(err_ww.kind(), io::ErrorKind::PermissionDenied);

        let sym_dir = dir.join("sym_parent");
        let real_dir = dir.join("real_parent");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        let err_sym = bind_unix(&sym_dir.join("cups.sock")).unwrap_err();
        assert_eq!(err_sym.kind(), io::ErrorKind::PermissionDenied);

        // Sticky world-writable dir (0o1777) IS allowed (like /tmp).
        std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let _ok_sticky = bind_unix(&ww_dir.join("sticky.sock")).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sched03_keep_alive_refreshes_server_config_on_reload() {
        let dir = tmp_dir("sched03_ka");
        let conf = "\
ServerName localhost
ServerAlias old-alias.local
KeepAlive On
MaxRequestSize 4096
<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n";
        let state = test_state(&dir, conf);
        let (tx, rx) = watch::channel(false);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(accept_tcp_loop(listener, false, Arc::clone(&state), rx));

        // 1. Persistent keep-alive connection sends Request #1 with `Host: old-alias.local` -> 200 OK.
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /healthz HTTP/1.1\r\nHost: old-alias.local\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        let h1 = read_head(&mut s).await;
        assert!(h1.starts_with("HTTP/1.1 200 OK"), "{h1}");
        // Drain body of response #1 using Content-Length.
        let cl: usize = h1
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())
                    .flatten()
            })
            .unwrap();
        let mut body1 = vec![0u8; cl];
        s.read_exact(&mut body1).await.unwrap();

        // 2. Simulate SIGHUP removing `ServerAlias old-alias.local` and bumping config_gen!
        {
            let mut next_cfg = (*state.current_cfg()).clone();
            next_cfg.cupsd.server_aliases.clear();
            let new_httpd = Arc::new(build_server_config(&next_cfg));
            *state.cfg.write().unwrap() = Arc::new(next_cfg);
            *state.httpd_cfg.write().unwrap() = new_httpd;
            let _ = state.bump_config_generation();
        }

        // 3. Request #2 on the SAME keep-alive connection with revoked `Host: old-alias.local`
        //    MUST be rejected immediately with 400 Bad Request + Connection: close!
        s.write_all(
            b"GET /healthz HTTP/1.1\r\nHost: old-alias.local\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp2 = String::new();
        s.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 400 Bad Request"), "{resp2}");
        assert!(resp2.to_ascii_lowercase().contains("connection: close"));

        // 4. Direct test for newly tightened `max_body` and `Connection: close` after reload.
        {
            let mut next_cfg = (*state.current_cfg()).clone();
            next_cfg.cupsd.max_request_size = 8;
            let new_httpd = Arc::new(build_server_config(&next_cfg));
            *state.cfg.write().unwrap() = Arc::new(next_cfg);
            *state.httpd_cfg.write().unwrap() = new_httpd;
            let _ = state.bump_config_generation();
        }
        let peer_ctx = ConnContext {
            local: true,
            port: addr.port(),
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: None,
            encrypted: false,
            peer_cert: None,
        };
        let r_big = dispatch_with_live_config(
            Arc::clone(&state),
            peer_ctx.clone(),
            make_req(Method::Post, "/admin", &[], vec![b'A'; 32]),
            0,
        )
        .await;
        assert_eq!(r_big.status, StatusCode::TOO_LARGE);
        assert_eq!(r_big.headers.get("connection"), Some("close"));

        let r_ok_close = dispatch_with_live_config(
            Arc::clone(&state),
            peer_ctx,
            make_req(Method::Get, "/healthz", &[], vec![]),
            0,
        )
        .await;
        assert_eq!(r_ok_close.status, StatusCode::OK);
        assert_eq!(r_ok_close.headers.get("connection"), Some("close"));

        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn web04_post_logged_under_actions_and_probes_honor_location_auth() {
        let dir = tmp_dir("web04");
        let conf = "\
AccessLogLevel actions
WebInterface No
<Location />
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /metrics>
  AuthType Bearer
  Require user @SYSTEM
  Order allow,deny
  Allow from 127.0.0.1
</Location>
";
        let state = test_state(&dir, conf);
        let peer_ctx = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: None,
            encrypted: false,
            peer_cert: None,
        };

        // 1. Under `WebInterface No`: `/healthz` still succeeds, while `/metrics` enforces `<Location /metrics>` auth!
        let hz = dispatch_http_request(
            Arc::clone(&state),
            peer_ctx.clone(),
            make_req(Method::Get, "/healthz", &[], vec![]),
        )
        .await;
        assert_eq!(hz.status, StatusCode::OK);

        let met_unauth = dispatch_http_request(
            Arc::clone(&state),
            peer_ctx.clone(),
            make_req(Method::Get, "/metrics", &[], vec![]),
        )
        .await;
        assert_eq!(met_unauth.status, StatusCode::UNAUTHORIZED);

        let met_auth = dispatch_http_request(
            Arc::clone(&state),
            peer_ctx.clone(),
            make_req(
                Method::Get,
                "/metrics",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(met_auth.status, StatusCode::OK);

        // 2. Under `AccessLogLevel actions`, web/CGI POST requests ARE logged as Actions
        //    (both when WebInterface No rejects them and when WebInterface Yes handles them).
        let r_post_off = dispatch_http_request(
            Arc::clone(&state),
            peer_ctx.clone(),
            make_req(Method::Post, "/admin/web-off-post", &[], b"a=1".to_vec()),
        )
        .await;
        assert_eq!(r_post_off.status, StatusCode::FORBIDDEN);

        {
            let cgi_bin = dir.join("server-bin").join("cgi-bin");
            std::fs::create_dir_all(&cgi_bin).unwrap();
            let admin_cgi = cgi_bin.join("admin.cgi");
            std::fs::write(
                &admin_cgi,
                "#!/bin/sh\nprintf 'Content-Type: text/plain\\r\\n\\r\\nposted'\n",
            )
            .unwrap();
            std::fs::set_permissions(&admin_cgi, std::fs::Permissions::from_mode(0o755)).unwrap();

            let mut next = (*state.current_cfg()).clone();
            next.cupsd.web_interface = true;
            next.files.server_bin = Some(dir.join("server-bin").to_string_lossy().into_owned());
            *state.cfg.write().unwrap() = Arc::new(next);
        }
        let r_post_on = dispatch_http_request(
            Arc::clone(&state),
            peer_ctx,
            make_req(
                Method::Post,
                "/admin/web-on-post",
                &[("Origin", "http://localhost:631")],
                b"a=1".to_vec(),
            ),
        )
        .await;
        assert_eq!(r_post_on.status, StatusCode::OK);
        assert_eq!(r_post_on.body, b"posted");

        let access_log = std::fs::read_to_string(dir.join("logs").join("access_log")).unwrap();
        assert!(access_log.contains("/admin/web-off-post"), "{access_log}");
        assert!(access_log.contains("/admin/web-on-post"), "{access_log}");
        assert!(!access_log.contains("/healthz"), "{access_log}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn http01_precheck_rejects_large_body_without_spooling() {
        let dir = tmp_dir("http01_precheck");
        let spool_tmp = dir.join("spool").join("tmp");
        std::fs::create_dir_all(&spool_tmp).unwrap();
        let conf = "\
<Location />
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /admin>
  AuthType Bearer
  Require user @SYSTEM
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /tls-only>
  Encryption Required
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /denied>
  Order deny,allow
  Deny from all
</Location>
";
        let state = test_state(&dir, conf);
        // Use a tiny spool threshold (1 KiB) so any read of a large body would immediately spool to disk!
        {
            let mut hcfg = (*state.current_httpd_cfg()).clone();
            hcfg.spool_threshold = Some(1024);
            hcfg.spool_dir = Some(spool_tmp.clone());
            *state.httpd_cfg.write().unwrap() = Arc::new(hcfg);
        }

        let (tx, rx) = watch::channel(false);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(accept_tcp_loop(listener, false, Arc::clone(&state), rx));

        let send_headers_only = |raw_headers: &'static [u8]| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(raw_headers).await.unwrap();
            // Do NOT send the declared 10 MiB body: precheck must respond and close immediately!
            let mut resp = String::new();
            tokio::time::timeout(Duration::from_secs(3), s.read_to_string(&mut resp))
                .await
                .expect("precheck must respond without waiting for request body")
                .unwrap();
            resp
        };

        // 1. Unauthenticated POST with 10 MiB Content-Length + Expect: 100-continue -> 401 + close, NO 100 Continue, NO spool!
        let r401 = send_headers_only(
            b"POST /admin HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10485760\r\nExpect: 100-continue\r\nConnection: keep-alive\r\n\r\n",
        )
        .await;
        assert!(r401.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{r401}");
        assert!(!r401.contains("100 Continue"), "{r401}");
        assert!(
            r401.to_ascii_lowercase().contains("connection: close"),
            "{r401}"
        );

        // 2. Plaintext POST to Encryption Required with 10 MiB Content-Length -> 426 + Connection: Upgrade, close, NO spool!
        let r426 = send_headers_only(
            b"POST /tls-only HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10485760\r\nConnection: keep-alive\r\n\r\n",
        )
        .await;
        assert!(
            r426.starts_with("HTTP/1.1 426 Upgrade Required\r\n"),
            "{r426}"
        );
        assert!(r426.to_ascii_lowercase().contains("close"), "{r426}");

        // 3. Disallowed <Location /denied> POST with 10 MiB Content-Length -> 403 + close, NO spool!
        let r403 = send_headers_only(
            b"POST /denied HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10485760\r\nConnection: keep-alive\r\n\r\n",
        )
        .await;
        assert!(r403.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r403}");
        assert!(
            r403.to_ascii_lowercase().contains("connection: close"),
            "{r403}"
        );

        // Verify zero temp spool files were created during any rejected request.
        let spooled: Vec<_> = std::fs::read_dir(&spool_tmp).unwrap().collect();
        assert!(spooled.is_empty(), "unexpected spool files: {spooled:?}");

        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase2_ct05_tls03_auth02_cross_crate_wiring() {
        let dir = tmp_dir("phase2_wiring");
        let custom_root = dir.join("custom-etc");
        std::fs::create_dir_all(&custom_root).unwrap();

        // CT-05: explicit `ServerKeychain /etc/cups/ssl` with custom `ServerRoot` is honored,
        // while omitted `ServerKeychain` resolves to `{ServerRoot}/ssl`.
        let root_str = custom_root.to_string_lossy();
        let (files_explicit, _, diags_e) = cups_config::parse_cups_files_conf(
            format!(
                "ServerRoot {}\nServerKeychain /etc/cups/ssl\n",
                custom_root.display()
            )
            .as_bytes(),
            "cups-files.conf",
            &root_str,
        );
        assert!(!diags_e.has_errors(), "{:?}", diags_e.entries);
        let cfg_explicit = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: files_explicit,
        };
        assert_eq!(
            effective_ssl_dir(&cfg_explicit, &custom_root),
            PathBuf::from("/etc/cups/ssl")
        );

        let (files_default, _, diags_d) = cups_config::parse_cups_files_conf(
            format!("ServerRoot {}\n", custom_root.display()).as_bytes(),
            "cups-files.conf",
            &root_str,
        );
        assert!(!diags_d.has_errors(), "{:?}", diags_d.entries);
        let cfg_default = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: files_default,
        };
        assert_eq!(
            effective_ssl_dir(&cfg_default, &custom_root),
            custom_root.join("ssl")
        );

        // TLS-03: `validate_optional_client_ca` enforces CA:TRUE via `cups_tls::validate_client_ca_pem`.
        let leaf_params = rcgen::CertificateParams::new(vec!["not-a-ca.local".into()]).unwrap();
        let leaf_kp = rcgen::KeyPair::generate().unwrap();
        let leaf_pem = leaf_params.self_signed(&leaf_kp).unwrap().pem();
        let leaf_path = dir.join("leaf-not-ca.pem");
        std::fs::write(&leaf_path, &leaf_pem).unwrap();
        let leaf_err = validate_optional_client_ca(&leaf_path).unwrap_err();
        assert!(leaf_err.contains("CA:TRUE"), "{leaf_err}");

        let mut ca_params = rcgen::CertificateParams::new(vec!["valid-ca.local".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let ca_pem = ca_params.self_signed(&ca_kp).unwrap().pem();
        let ca_path = dir.join("valid-ca.pem");
        std::fs::write(&ca_path, &ca_pem).unwrap();
        assert_eq!(validate_optional_client_ca(&ca_path), Ok(true));

        // AUTH-02: shadow fallback logger writes sanitized warning to `cups-log`.
        let err_log = dir.join("error_log");
        let mut log_cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        log_cfg.cupsd.log_level = cups_config::LogLevel::Warn;
        log_cfg.files.error_log = Some(err_log.to_string_lossy().into_owned());
        let log = Arc::new(LogManager::new(&log_cfg, cups_log::LogFormat::Text, false));
        let auth = default_authenticator_with_log(Arc::clone(&log));
        assert!(format!("{auth:?}").contains("has_fallback_logger: true"));
        log_shadow_fallback(&log, "cups\r\n", "alice");
        let logged = std::fs::read_to_string(&err_log).unwrap();
        assert!(
            logged.contains("PAM library absent for service 'cups'")
                && logged.contains("falling back to /etc/shadow for user 'alice'"),
            "{logged}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bucket9_server_security_and_bug_regression_suite() {
        let dir = tmp_dir("b9_srv");
        let conf = "\
ServerName print.example.local
ServerAlias alias1.local
ServerAlias *.wildcard.ignored
DefaultAuthType Basic
SSLOptions MinTLS1.3
MaxClients 2
MaxClientsPerHost 1
MaxRequestSize 2048
WebInterface Yes
<Location />
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /admin>
  AuthType Bearer
  Require user @SYSTEM
  Encryption Required
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Policy default>
  <Limit Print-Job>
    Encryption Required
    AuthType Basic
    Require valid-user
    Order deny,allow
  </Limit>
  <Limit Pause-Printer>
    AuthType Bearer
    Require user @SYSTEM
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
            .add(printer::Printer::new("p1", "ipp://127.0.0.1/ipp/print"));

        let plain_conn = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: None,
            encrypted: false,
            peer_cert: None,
        };
        let tls_conn = ConnContext {
            encrypted: true,
            ..plain_conn.clone()
        };

        // 1. CRYPTO-03: Administrative IPP op sent to `POST /` or `POST /printers/p1`
        //    is rejected with HTTP 403 + IPP `ERROR_FORBIDDEN`, while `POST /admin/` works!
        let pause_body = build_ipp_body(op::PAUSE_PRINTER, Some("ipp://localhost:631/printers/p1"));
        for (bad_path, expect_ipp_body) in [
            ("/", true),
            ("/printers/p1", true),
            ("/%61dmin", false),
            ("/admin/../printers/p1", false),
        ] {
            let r = dispatch_http_request(
                Arc::clone(&state),
                tls_conn.clone(),
                make_req(
                    Method::Post,
                    bad_path,
                    &[
                        ("Content-Type", "application/ipp"),
                        ("Authorization", "Bearer good-token"),
                    ],
                    pause_body.clone(),
                ),
            )
            .await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "path={bad_path}");
            if expect_ipp_body || !r.body.is_empty() {
                let (ipp_r, _) = ipp_codec::decode(&r.body).unwrap();
                assert_eq!(ipp_r.code, status::ERROR_FORBIDDEN, "path={bad_path}");
            }
        }
        let r_admin = dispatch_http_request(
            Arc::clone(&state),
            tls_conn.clone(),
            make_req(
                Method::Post,
                "/admin/",
                &[
                    ("Content-Type", "application/ipp"),
                    ("Authorization", "Bearer good-token"),
                ],
                pause_body,
            ),
        )
        .await;
        assert_eq!(r_admin.status, StatusCode::OK);
        let (ipp_ok, _) = ipp_codec::decode(&r_admin.body).unwrap();
        assert_eq!(ipp_ok.code, status::OK);

        // 2. CRYPTO-39 + CRYPTO-45: Plaintext IPP `POST /` with invalid Basic creds
        //    targeting `<Policy>` `Encryption Required` (`Print-Job`) returns `426`
        //    with `Upgrade: TLS/1.3` (matching `MinTLS1.3`) BEFORE checking/throttling auth!
        let print_body = build_ipp_body(op::PRINT_JOB, Some("ipp://localhost:631/printers/p1"));
        for _ in 0..(AUTH_LOCKOUT_THRESHOLD + 2) {
            let r426 = dispatch_http_request(
                Arc::clone(&state),
                plain_conn.clone(),
                make_req(
                    Method::Post,
                    "/printers/p1",
                    &[
                        ("Content-Type", "application/ipp"),
                        ("Authorization", "Basic bm9ib2R5Ondyb25n"),
                    ],
                    print_body.clone(),
                ),
            )
            .await;
            assert_eq!(r426.status, StatusCode::UPGRADE_REQUIRED);
            assert_eq!(r426.headers.get("upgrade"), Some("TLS/1.3"));
        }
        // Throttle table MUST remain empty because creds were never verified over plaintext!
        assert!(state
            .auth_throttle
            .lock()
            .unwrap()
            .source_identity
            .is_empty());

        // OPTIONS * under `SSLOptions MinTLS1.3` also emits `Upgrade: TLS/1.3`.
        let mut opt_up = make_req(
            Method::Options,
            "*",
            &[("Connection", "Upgrade"), ("Upgrade", "TLS/1.3")],
            vec![],
        );
        opt_up.wants_tls_upgrade = true;
        let r101 = dispatch_http_request(Arc::clone(&state), plain_conn.clone(), opt_up).await;
        assert_eq!(r101.status, StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(r101.headers.get("upgrade"), Some("TLS/1.3"));

        // 3. CRYPTO-38: Self-signed SANs include CN, loopback, and explicit non-wildcard ServerAlias.
        let sans = self_signed_sans_for_cfg(&state.current_cfg(), "print.example.local");
        assert!(
            sans.contains(&"print.example.local".to_string()),
            "{sans:?}"
        );
        assert!(sans.contains(&"localhost".to_string()), "{sans:?}");
        assert!(sans.contains(&"127.0.0.1".to_string()), "{sans:?}");
        assert!(sans.contains(&"::1".to_string()), "{sans:?}");
        assert!(sans.contains(&"alias1.local".to_string()), "{sans:?}");
        assert!(!sans.iter().any(|s| s.contains('*')), "{sans:?}");

        // 4. CRYPTO-06: Wildcard vs SSLListen conflict fails closed & IPV6_V6ONLY respected.
        let v6_only_any: SocketAddr = "[::]:631".parse().unwrap();
        let v4_lo: SocketAddr = "127.0.0.1:631".parse().unwrap();
        let v6_lo: SocketAddr = "[::1]:631".parse().unwrap();
        assert!(!tcp_addr_covered_by(v4_lo, v6_only_any, true));
        assert!(tcp_addr_covered_by(v4_lo, v6_only_any, false));
        assert!(tcp_addr_covered_by(v6_lo, v6_only_any, true));

        let mut conflict_cfg = (*state.current_cfg()).clone();
        conflict_cfg.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp("0.0.0.0:0".parse().unwrap()),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Tcp("127.0.0.1:631".parse().unwrap()),
                ssl: true,
            },
        ];
        // Activated wildcard `0.0.0.0:631` covering specific `SSLListen 127.0.0.1:631` resolves to TLS!
        assert!(resolve_activated_tcp_ssl(
            "0.0.0.0:631".parse().unwrap(),
            false,
            None,
            &conflict_cfg
        )
        .unwrap());
        // Adding plaintext `127.0.0.2:631` on same port creates conflict -> Err!
        conflict_cfg.cupsd.listeners.push(cups_config::Listener {
            addr: ListenAddr::Tcp("127.0.0.2:631".parse().unwrap()),
            ssl: false,
        });
        assert!(resolve_activated_tcp_ssl(
            "0.0.0.0:631".parse().unwrap(),
            false,
            None,
            &conflict_cfg
        )
        .is_err());

        // Live bind conflict: plaintext wildcard followed by SSLListen on same bound port -> Err!
        let probe_l = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port_c = probe_l.local_addr().unwrap().port();
        drop(probe_l);
        let mut live_conflict = (*state.current_cfg()).clone();
        live_conflict.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port_c)),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_c)),
                ssl: true,
            },
        ];
        let bind_err = bind_listeners_with_named_activated_counted(
            &live_conflict,
            true,
            false,
            &state.log,
            Vec::new(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(bind_err.kind(), io::ErrorKind::InvalidInput);

        // 5. CRYPTO-27: `CfgTlsVersion::Ssl3` rejected; `Encryption Required` fails closed without certs!
        let ssl_empty = dir.join("ssl_empty");
        std::fs::create_dir_all(&ssl_empty).unwrap();
        let bad_ssl3 = TlsOptions {
            max_version: CfgTlsVersion::Ssl3,
            ..TlsOptions::default()
        };
        assert!(build_tls_config(&bad_ssl3, &ssl_empty).is_err());

        let mut req_tls_cfg = (*state.current_cfg()).clone();
        req_tls_cfg.cupsd.listeners.clear(); // No SSLListen, only `<Location /admin> Encryption Required`!
        req_tls_cfg.files.create_self_signed_certs = false;
        req_tls_cfg.files.server_keychain = Some(ssl_empty.to_string_lossy().into_owned());
        assert!(config_requires_tls(&req_tls_cfg));
        assert!(init_tls_with_mtls(&req_tls_cfg, &dir, &state.log, Ok(None)).is_err());

        // 6. CRYPTO-23: CRL without CA fails closed; peer cert identity recorded in audit log!
        let bad_crl = dir.join("bad.crl");
        std::fs::write(&bad_crl, b"not-crl").unwrap();
        assert!(build_tls_config_with_mtls_and_crl(
            &TlsOptions::default(),
            &ssl_empty,
            None,
            Some(bad_crl.clone()),
            false,
            false,
        )
        .is_err());

        let mtls_conn = ConnContext {
            peer_cert: Some(ClientCertIdentity {
                subject_cn: Some("svc-printer".into()),
                subject_dn: "CN=svc-printer".into(),
                subject_alt_names: vec!["DNS:svc.local".into()],
                sha256_fingerprint: "deadbeef".into(),
                serial_hex: "01".into(),
                validity: cups_tls::CertValidity {
                    not_before: std::time::SystemTime::UNIX_EPOCH,
                    not_after: std::time::SystemTime::now() + Duration::from_secs(86_400),
                },
            }),
            ..tls_conn.clone()
        };
        let _ = deny_response_with_log(
            &state,
            &mtls_conn,
            &make_req(Method::Get, "/secret", &[], vec![]),
            (1, 1),
            None,
            "none",
            StatusCode::FORBIDDEN,
            "forbidden",
            "denied",
        );
        let audit_log = std::fs::read_to_string(dir.join("logs").join("audit_log")).unwrap();
        assert!(audit_log.contains("actor=mtls:svc-printer"), "{audit_log}");
        assert!(audit_log.contains("auth_method=mtls"), "{audit_log}");
        assert!(
            audit_log.contains("mtls_subject%3DCN%3Dsvc-printer"),
            "{audit_log}"
        );
        assert!(audit_log.contains("mtls_sha256%3Ddeadbeef"), "{audit_log}");

        // 7. BUG-72: Unix peer-UID isolation & root (`uid == 0`) exemption from `MaxClientsPerHost=1`!
        //    (Increase MaxClients temporarily to 10 while keeping MaxClientsPerHost = 1.)
        {
            let mut c = (*state.current_cfg()).clone();
            c.cupsd.max_clients = 10;
            c.cupsd.max_clients_per_host = 1;
            *state.cfg.write().unwrap() = Arc::new(c);
        }
        let g_u1 =
            ClientGuard::try_acquire_source(Arc::clone(&state), ThrottleSource::PeerUid(1001))
                .expect("uid 1001 slot 1");
        assert!(
            ClientGuard::try_acquire_source(Arc::clone(&state), ThrottleSource::PeerUid(1001))
                .is_none(),
            "uid 1001 second slot blocked by MaxClientsPerHost=1"
        );
        // Different local UID and root (multiple!) MUST STILL SUCCEED!
        let g_u2 =
            ClientGuard::try_acquire_source(Arc::clone(&state), ThrottleSource::PeerUid(1002))
                .expect("uid 1002 independent bucket");
        let g_root1 =
            ClientGuard::try_acquire_source(Arc::clone(&state), ThrottleSource::PeerUid(0))
                .expect("root slot 1");
        let g_root2 =
            ClientGuard::try_acquire_source(Arc::clone(&state), ThrottleSource::PeerUid(0))
                .expect("root slot 2 exempt from MaxClientsPerHost");
        drop((g_u1, g_u2, g_root1, g_root2));

        // 8. BUG-73: `max_body` saturates instead of becoming `None`, and `BUG-112` `bind_unix`
        //    enforces OS `max_sun_path()`.
        let mut huge_cfg = (*state.current_cfg()).clone();
        huge_cfg.cupsd.max_request_size = u64::MAX;
        assert!(build_server_config(&huge_cfg).max_body.is_some());

        let too_long = PathBuf::from(format!("/tmp/{}.sock", "a".repeat(sys::max_sun_path() + 5)));
        let sun_err = bind_unix(&too_long).err().unwrap();
        assert_eq!(sun_err.kind(), io::ErrorKind::InvalidInput);

        // 9. BUG-22: Disk-spooled IPP `Print-Job` streams directly via `DocumentInput::File`!
        {
            let mut c = (*state.current_cfg()).clone();
            c.cupsd.max_request_size = 64 * 1024;
            c.cupsd.policies = vec![cups_config::default_policy()];
            *state.cfg.write().unwrap() = Arc::new(c.clone());
            let mut hcfg = build_server_config(&c);
            hcfg.spool_threshold = Some(256); // force spooling to disk!
            *state.httpd_cfg.write().unwrap() = Arc::new(hcfg);
            let _ = state.bump_config_generation();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(accept_tcp_loop(listener, false, Arc::clone(&state), rx));

        let mut pj = ipp_request(op::PRINT_JOB, Some("p1"));
        pj.group_mut(tags::OPERATION)
            .attributes
            .push(Attribute::new(
                "document-format",
                tags::MIMETYPE,
                vec![Value::MimeMediaType(Text::from("application/octet-stream"))],
            ));
        let mut pj_wire = ipp_codec::encode(&pj).unwrap();
        let doc_payload = vec![b'Z'; 4096];
        pj_wire.extend_from_slice(&doc_payload);

        let mut req_raw = format!(
            "POST /printers/p1 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            pj_wire.len()
        )
        .into_bytes();
        req_raw.extend_from_slice(&pj_wire);

        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let resp_str = http_roundtrip(&mut s, &req_raw).await;
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK"),
            "{}",
            &resp_str[..resp_str.len().min(200)]
        );
        // Verify spooled document bytes arrived intact in the job data file!
        let job_id = *state.jobs.read().unwrap().by_id.keys().next().unwrap();
        let saved_doc = std::fs::read(job::Job::data_path(&dir.join("spool"), job_id, 1)).unwrap();
        assert_eq!(saved_doc, doc_payload);

        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn crypto04_satisfy_any_without_require_denies_host_before_tls_and_auth() {
        let dir = tmp_dir("crypto04_satisfy_any_no_req");
        let conf = "\
ServerName localhost
DefaultAuthType Basic
<Location />
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /any-no-req.html>
  Encryption Required
  Order deny,allow
  Deny from all
  Allow from 127.0.0.1
  Satisfy Any
</Location>
<Location /any-no-req-none.html>
  Encryption Required
  AuthType None
  Order deny,allow
  Deny from all
  Allow from 127.0.0.1
  Satisfy Any
</Location>
";
        let state = test_state(&dir, conf);
        std::fs::write(dir.join("doc-root").join("any-no-req.html"), b"local-ok").unwrap();
        std::fs::write(
            dir.join("doc-root").join("any-no-req-none.html"),
            b"local-none-ok",
        )
        .unwrap();

        let remote_plain = ConnContext {
            local: false,
            port: 631,
            client_addr: "203.0.113.9".parse().unwrap(),
            peer_host: None,
            peer_uid: None,
            encrypted: false,
            peer_cert: None,
        };
        let remote_tls = ConnContext {
            encrypted: true,
            ..remote_plain.clone()
        };

        // 1. Plaintext host-denied peer on `Satisfy Any` without `Require` + `Encryption Required`
        //    must get `403 Forbidden` immediately (NOT `426 Upgrade Required`!).
        for path in ["/any-no-req.html", "/any-no-req-none.html"] {
            let r_plain = dispatch_http_request(
                Arc::clone(&state),
                remote_plain.clone(),
                make_req(Method::Get, path, &[], vec![]),
            )
            .await;
            assert_eq!(r_plain.status, StatusCode::FORBIDDEN, "path={path}");
            assert!(r_plain.headers.get("upgrade").is_none());
        }

        // 2. TLS host-denied peer presenting invalid Basic credentials must get `403 Forbidden`
        //    repeatedly without entering `verify_request_credentials` (never `401` or `429`).
        for _ in 0..12 {
            let r_tls = dispatch_http_request(
                Arc::clone(&state),
                remote_tls.clone(),
                make_req(
                    Method::Get,
                    "/any-no-req.html",
                    &[("Authorization", "Basic bm9ib2R5Ondyb25n")],
                    vec![],
                ),
            )
            .await;
            assert_eq!(r_tls.status, StatusCode::FORBIDDEN);
            assert!(r_tls.headers.get("www-authenticate").is_none());
        }

        // 3. Allowed local peer still receives `426 Upgrade Required` over plaintext and `200 OK` over TLS.
        let local_plain = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: None,
            encrypted: false,
            peer_cert: None,
        };
        let local_tls = ConnContext {
            encrypted: true,
            ..local_plain.clone()
        };
        let r_local_plain = dispatch_http_request(
            Arc::clone(&state),
            local_plain,
            make_req(Method::Get, "/any-no-req.html", &[], vec![]),
        )
        .await;
        assert_eq!(r_local_plain.status, StatusCode::UPGRADE_REQUIRED);

        let r_local_tls = dispatch_http_request(
            Arc::clone(&state),
            local_tls,
            make_req(Method::Get, "/any-no-req.html", &[], vec![]),
        )
        .await;
        assert_eq!(r_local_tls.status, StatusCode::OK);
        assert_eq!(r_local_tls.body, b"local-ok");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn throttle_limiter_and_helper_unit_branches() {
        let dir = tmp_dir("srv_helpers");
        let now = Instant::now();

        // 1. `check_bucket`: lockout expiry clears bucket; failure window expiry removes key.
        let mut map: HashMap<u32, AuthBucket> = HashMap::new();
        map.insert(
            1,
            AuthBucket {
                failures: 5,
                last_failure: now,
                blocked_until: Some(now + Duration::from_secs(10)),
            },
        );
        assert!(check_bucket(&mut map, &1, now + Duration::from_secs(1)).is_err());
        assert!(check_bucket(&mut map, &1, now + Duration::from_secs(15)).is_ok());
        assert_eq!(map.get(&1).unwrap().failures, 0);
        assert!(map.get(&1).unwrap().blocked_until.is_none());

        // Stale entry older than AUTH_FAILURE_WINDOW is removed on check.
        assert!(check_bucket(
            &mut map,
            &1,
            now + AUTH_FAILURE_WINDOW + Duration::from_secs(5)
        )
        .is_ok());
        assert!(!map.contains_key(&1));

        // 2. `record_bucket_failure`: stale existing bucket resets failures; full map retains/evicts/blocks.
        let mut map2: HashMap<u32, AuthBucket> = HashMap::new();
        let _ = record_bucket_failure(&mut map2, 10, 5, 2, now);
        let _ = record_bucket_failure(
            &mut map2,
            10,
            5,
            2,
            now + AUTH_FAILURE_WINDOW + Duration::from_secs(5),
        );
        assert_eq!(map2.get(&10).unwrap().failures, 1);

        // Fill `max_entries = 2` with blocked entries so inserting a 3rd hits all-blocked path.
        let mut map3: HashMap<u32, AuthBucket> = HashMap::new();
        let _ = record_bucket_failure(&mut map3, 1, 1, 2, now);
        let _ = record_bucket_failure(&mut map3, 2, 1, 2, now);
        assert_eq!(
            record_bucket_failure(&mut map3, 3, 1, 2, now),
            Duration::from_millis(200)
        );
        // With an unblocked entry and max_entries=2, eviction removes oldest unblocked.
        let mut map4: HashMap<u32, AuthBucket> = HashMap::new();
        let _ = record_bucket_failure(&mut map4, 1, 5, 2, now);
        let _ = record_bucket_failure(&mut map4, 2, 5, 2, now + Duration::from_millis(1));
        let _ = record_bucket_failure(&mut map4, 3, 5, 2, now + Duration::from_millis(2));
        assert!(!map4.contains_key(&1));
        assert!(map4.contains_key(&3));

        // 3. `AuthConcurrencyLimiter::default()` + decrement on 2nd permit drop (`*cnt -= 1`).
        let limiter = AuthConcurrencyLimiter::default();
        let src = ThrottleSource::Ip("127.0.0.1".parse().unwrap());
        let p1 = limiter.acquire(src).await.unwrap();
        let p2 = limiter.acquire(src).await.unwrap();
        drop(p2);
        drop(p1);

        // 4. `build_clients_semaphore`, `tcp_addr_covered_by`, `unlink_unix_socket_if_socket`,
        //    `mark_force_close`, `extract_host_only`, `default_authenticator`, `config_requires_tls`.
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.cupsd.max_clients = 4;
        assert!(build_clients_semaphore(&cfg).is_some());
        cfg.cupsd.max_clients = 0;
        assert!(build_clients_semaphore(&cfg).is_none());

        assert!(!tcp_addr_covered_by(
            "[::1]:631".parse().unwrap(),
            "0.0.0.0:631".parse().unwrap(),
            false
        ));

        let regular = dir.join("keep_regular.txt");
        std::fs::write(&regular, b"keep").unwrap();
        unlink_unix_socket_if_socket(&regular);
        assert!(regular.exists());

        let mut sw = Response::switching_protocols_tls("TLS/1.2");
        mark_force_close(&mut sw);
        assert!(!sw.headers.connection_has("close"));

        let mut upg = Response::status(StatusCode::UPGRADE_REQUIRED);
        upg.headers.set("Connection", "Upgrade");
        mark_force_close(&mut upg);
        assert!(upg.headers.connection_has("close"));

        assert_eq!(extract_host_only("[::1]:631"), "[::1]");
        assert_eq!(extract_host_only("example.com:631"), "example.com");
        let _auth = default_authenticator();

        cfg.cupsd.listeners.clear();
        cfg.cupsd.locations.clear();
        cfg.cupsd.policies.clear();
        cfg.cupsd.default_encryption = Encryption::Required;
        assert!(config_requires_tls(&cfg));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn mtls_ca_crl_validation_and_listener_adoption_coverage_branches() {
        let dir = tmp_dir("srv_mtls_ln");
        let ssl_dir = dir.join("ssl");
        std::fs::create_dir_all(&ssl_dir).unwrap();

        let file_blocker = dir.join("not_a_dir");
        std::fs::write(&file_blocker, b"x").unwrap();

        // 1. `validate_optional_client_ca`: ENOTDIR + >1 MiB.
        assert!(validate_optional_client_ca(&file_blocker.join("ca.pem")).is_err());
        let big_ca = dir.join("big_ca.pem");
        std::fs::write(&big_ca, vec![b'A'; 1024 * 1024 + 16]).unwrap();
        assert!(validate_optional_client_ca(&big_ca)
            .unwrap_err()
            .contains("1 MiB"));

        // 2. `validate_optional_client_crl`: symlink, ENOTDIR, >4 MiB, and valid CRL.
        let sym_crl = dir.join("sym_crl.pem");
        std::os::unix::fs::symlink(&file_blocker, &sym_crl).unwrap();
        assert!(validate_optional_client_crl(&sym_crl).is_err());
        assert!(validate_optional_client_crl(&file_blocker.join("crl.pem")).is_err());
        let big_crl = dir.join("big_crl.pem");
        std::fs::write(&big_crl, vec![b'B'; 4 * 1024 * 1024 + 16]).unwrap();
        assert!(validate_optional_client_crl(&big_crl)
            .unwrap_err()
            .contains("4 MiB"));

        let mut ca_params = rcgen::CertificateParams::new(vec!["srv-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_path = ssl_dir.join("client-ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();

        let crl_params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2024, 1, 1),
            next_update: rcgen::date_time_ymd(2099, 1, 1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        let issuer = rcgen::Issuer::new(ca_params, ca_kp);
        let crl = crl_params.signed_by(&issuer).unwrap();
        let crl_path = ssl_dir.join("client-crl.pem");
        std::fs::write(&crl_path, crl.pem().unwrap()).unwrap();
        assert_eq!(validate_optional_client_crl(&crl_path), Ok(true));

        // 3. `build_tls_config_with_mtls_and_crl` branches.
        let opts = cups_config::TlsOptions::default();
        let tc_req = build_tls_config_with_mtls_and_crl(
            &opts,
            &ssl_dir,
            Some((ca_path.clone(), true)),
            Some(crl_path.clone()),
            false,
            false,
        )
        .unwrap();
        assert!(matches!(tc_req.client_auth, ClientAuth::RequiredCaFile(_)));
        assert_eq!(tc_req.client_crls.len(), 1);

        let tc_opt = build_tls_config_with_mtls_and_crl(
            &opts,
            &ssl_dir,
            Some((ca_path.clone(), false)),
            None,
            false,
            false,
        )
        .unwrap();
        assert!(matches!(tc_opt.client_auth, ClientAuth::OptionalCaFile(_)));
        assert_eq!(tc_opt.client_crls.len(), 1);

        // Missing explicit CRL -> NotFound; corrupt explicit CRL -> InvalidData.
        assert_eq!(
            build_tls_config_with_mtls_and_crl(
                &opts,
                &ssl_dir,
                Some((ca_path.clone(), false)),
                Some(dir.join("missing.crl")),
                false,
                false,
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::NotFound
        );
        let bad_crl = dir.join("bad.crl");
        std::fs::write(&bad_crl, b"corrupt-crl").unwrap();
        assert_eq!(
            build_tls_config_with_mtls_and_crl(
                &opts,
                &ssl_dir,
                Some((ca_path.clone(), false)),
                Some(bad_crl),
                false,
                false,
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );

        // Corrupt default `client-crl.pem` under reload -> fails closed with InvalidData.
        std::fs::write(&crl_path, b"corrupt-default-crl").unwrap();
        assert_eq!(
            build_tls_config_with_mtls_and_crl(&opts, &ssl_dir, None, None, true, true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        // 4. `bind_unix`: missing nested parent creation, `.s.<16hex>` short temp path, and parent-too-long error.
        let nested_sock = dir.join("nested").join("sub").join("c.sock");
        if nested_sock.as_os_str().len() <= sys::max_sun_path() {
            let l = bind_unix(&nested_sock).unwrap();
            drop(l);
            unlink_unix_socket_if_socket(&nested_sock);
        }

        let max_sun = sys::max_sun_path();
        // Build a parent dir whose length forces `.cs.<32>` to exceed `max_sun` while `.s.<16>` fits.
        let short_target_len = max_sun.saturating_sub(24);
        let pad_len = short_target_len.saturating_sub(dir.as_os_str().len() + 1);
        if pad_len > 2 {
            let short_parent = dir.join("p".repeat(pad_len));
            std::fs::create_dir_all(&short_parent).unwrap();
            let short_sock = short_parent.join("a.s");
            if short_sock.as_os_str().len() <= max_sun {
                let l = bind_unix(&short_sock).unwrap();
                drop(l);
                unlink_unix_socket_if_socket(&short_sock);
            }
        }
        // Build a parent dir where even `.s.<16>` exceeds `max_sun` while `parent/a` itself <= `max_sun`.
        let tight_len = max_sun.saturating_sub(4);
        let tight_pad = tight_len.saturating_sub(dir.as_os_str().len() + 1);
        if tight_pad > 2 {
            let tight_parent = dir.join("q".repeat(tight_pad));
            std::fs::create_dir_all(&tight_parent).unwrap();
            let tight_sock = tight_parent.join("a");
            assert_eq!(
                bind_unix(&tight_sock).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }

        // 5. `resolve_activated_tcp_ssl` & `tcp_already_covered_checked` branches.
        let mut lcfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        lcfg.cupsd.listeners = vec![cups_config::Listener {
            addr: ListenAddr::Tcp("127.0.0.1:9631".parse().unwrap()),
            ssl: false,
        }];
        assert!(
            !resolve_activated_tcp_ssl("0.0.0.0:9631".parse().unwrap(), false, None, &lcfg)
                .unwrap()
        );
        lcfg.cupsd.listeners.clear();
        assert!(
            !resolve_activated_tcp_ssl("0.0.0.0:9631".parse().unwrap(), false, None, &lcfg)
                .unwrap()
        );

        // Specific activated socket with conflicting exact listeners -> InvalidInput.
        lcfg.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp("127.0.0.1:9632".parse().unwrap()),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Tcp("127.0.0.1:9632".parse().unwrap()),
                ssl: true,
            },
        ];
        assert_eq!(
            resolve_activated_tcp_ssl("127.0.0.1:9632".parse().unwrap(), false, None, &lcfg)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // Specific activated socket matching wildcard plaintext listener, then conflicting wildcard listeners.
        lcfg.cupsd.listeners = vec![cups_config::Listener {
            addr: ListenAddr::Tcp("0.0.0.0:9633".parse().unwrap()),
            ssl: false,
        }];
        assert!(
            !resolve_activated_tcp_ssl("127.0.0.1:9633".parse().unwrap(), false, None, &lcfg)
                .unwrap()
        );
        lcfg.cupsd.listeners.push(cups_config::Listener {
            addr: ListenAddr::Tcp("0.0.0.0:9633".parse().unwrap()),
            ssl: true,
        });
        assert_eq!(
            resolve_activated_tcp_ssl("127.0.0.1:9633".parse().unwrap(), false, None, &lcfg)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // `tcp_already_covered_checked`: wildcard SSL conflicts with already-bound specific plain.
        let covered = vec![CoveredTcp {
            addr: "127.0.0.1:9634".parse().unwrap(),
            ssl: false,
            v6_only: false,
        }];
        assert_eq!(
            tcp_already_covered_checked("0.0.0.0:9634".parse().unwrap(), true, &covered)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // 6. `bind_listeners_with_named_activated_counted` rolls back newly bound Unix socket on later error.
        let rb_sock = dir.join("rb.sock");
        lcfg.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Unix(rb_sock.clone()),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Tcp("127.0.0.1:0".parse().unwrap()),
                ssl: true,
            },
        ];
        let log = LogManager::new(&lcfg, cups_log::LogFormat::Text, false);
        assert!(
            bind_listeners_with_named_activated_counted(&lcfg, false, false, &log, Vec::new())
                .await
                .is_err()
        );
        assert!(
            !rb_sock.exists(),
            "newly bound Unix socket must be unlinked when a later listener fails"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn http_precheck_auth_challenges_cgi_spooled_and_ipp_policy_branches() {
        let dir = tmp_dir("srv_dispatch");
        let conf = "\
ServerName localhost
DefaultAuthType Basic
WebInterface Yes
<Location />
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /locked>
  AuthType Basic
  Require valid-user
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Location /only-bob>
  AuthType Bearer
  Require user bob
  Order allow,deny
  Allow from 127.0.0.1
</Location>
<Policy strict>
  <Limit Send-Document>
    Encryption Required
    Order deny,allow
  </Limit>
  <Limit Cancel-Job>
    AuthType Negotiate
    Require valid-user
    Order deny,allow
  </Limit>
  <Limit Hold-Job>
    AuthType Basic
    Require valid-user
    Order deny,allow
  </Limit>
  <Limit All>
    Order deny,allow
  </Limit>
</Policy>
";
        let state = test_state(&dir, conf);
        // Programmatically set `AuthType::None` on `/locked` and `Hold-Job` to exercise
        // `server.rs`'s defense-in-depth runtime fail-closed guards even if a caller
        // constructs a `Config` bypassing `cupsd.conf` parser checks.
        {
            let mut cfg_mut = (*state.current_cfg()).clone();
            for loc in &mut cfg_mut.cupsd.locations {
                if loc.path == "/locked" {
                    loc.auth_type = AuthType::None;
                }
            }
            for pol in &mut cfg_mut.cupsd.policies {
                if pol.name == "strict" {
                    for limit in &mut pol.ops {
                        if limit.op == u32::from(op::HOLD_JOB) {
                            limit.loc.auth_type = AuthType::None;
                        }
                    }
                }
            }
            *state.cfg.write().unwrap() = Arc::new(cfg_mut);
        }
        let local_plain = ConnContext {
            local: true,
            port: 631,
            client_addr: "127.0.0.1".parse().unwrap(),
            peer_host: Some("localhost".into()),
            peer_uid: None,
            encrypted: false,
            peer_cert: None,
        };
        let local_tls = ConnContext {
            encrypted: true,
            ..local_plain.clone()
        };

        // 1. `effective_locations` fallback when `cfg.cupsd.locations` is empty.
        let mut empty_loc_cfg = (*state.current_cfg()).clone();
        empty_loc_cfg.cupsd.locations.clear();
        let synth = effective_locations(&empty_loc_cfg);
        assert_eq!(synth.len(), 1);
        assert_eq!(synth[0].path, "/");

        // 2. `HttpVersion::V09` request + `<Location /locked>` (`AuthType None` + `Require valid-user`) -> 403.
        let mut v09 = make_req(Method::Get, "/locked", &[], vec![]);
        v09.version = HttpVersion::V09;
        let r_locked = dispatch_http_request(Arc::clone(&state), local_plain.clone(), v09).await;
        assert_eq!(r_locked.status, StatusCode::FORBIDDEN);

        // 3. Authenticated user `admin-user` (via StaticBearer) denied by `Require user bob` -> 403 post-auth.
        let r_bob = dispatch_http_request(
            Arc::clone(&state),
            local_tls.clone(),
            make_req(
                Method::Get,
                "/only-bob",
                &[("Authorization", "Bearer good-token")],
                vec![],
            ),
        )
        .await;
        assert_eq!(r_bob.status, StatusCode::FORBIDDEN);

        // 4. Direct `auth_challenge_or_fail_closed`: Negotiate -> 501; None -> 403.
        let probe_req = make_req(Method::Get, "/", &[], vec![]);
        let r_neg = auth_challenge_or_fail_closed(
            &state,
            &local_plain,
            &probe_req,
            (1, 1),
            "none",
            AuthType::Negotiate,
            AuthType::Basic,
            "negotiate test",
        );
        assert_eq!(r_neg.status, StatusCode::NOT_IMPLEMENTED);
        let r_none = auth_challenge_or_fail_closed(
            &state,
            &local_plain,
            &probe_req,
            (1, 1),
            "none",
            AuthType::None,
            AuthType::None,
            "none test",
        );
        assert_eq!(r_none.status, StatusCode::FORBIDDEN);

        // 5. CGI POST exceeding `MAX_CGI_BODY_BYTES` -> 413 Payload Too Large.
        let oversized = make_req(
            Method::Post,
            "/admin/",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            vec![b'a'; usize::try_from(MAX_CGI_BODY_BYTES).unwrap() + 1],
        );
        let r_413 = dispatch_http_request(Arc::clone(&state), local_plain.clone(), oversized).await;
        assert_eq!(r_413.status, StatusCode::TOO_LARGE);

        // 6. Spooled CGI POST and spooled IPP POST (>64 KiB header doubling + malformed) via `serve_stream`.
        {
            let mut hcfg = (*state.current_httpd_cfg()).clone();
            hcfg.spool_threshold = Some(32);
            *state.httpd_cfg.write().unwrap() = Arc::new(hcfg);
        }
        // Spooled CGI POST (no admin.cgi binary installed -> reads spooled body cleanly then falls back to 501).
        {
            let (mut client, server_side) = tokio::io::duplex(64 * 1024);
            let st = Arc::clone(&state);
            let peer = local_plain.clone();
            let srv = tokio::spawn(async move { serve_stream(server_side, st, peer, false).await });
            let body = "k=".to_string() + &"v".repeat(64);
            let req_bytes = format!(
                "POST /admin/ HTTP/1.1\r\nHost: localhost:631\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            client.write_all(req_bytes.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let _ = srv.await;
            assert!(
                String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 "),
                "{}",
                String::from_utf8_lossy(&resp)
            );
        }

        // Spooled IPP POST with >64 KiB attributes (forces buffer doubling in `decode_ipp_from_request`)
        // followed by a malformed spooled IPP POST.
        {
            let mut big_msg = IppMessage::new(op::CUPS_GET_PRINTERS);
            big_msg.request_id = 1;
            big_msg.push(
                tags::OPERATION,
                Attribute::new(
                    "attributes-charset",
                    tags::CHARSET,
                    vec![Value::Charset(Text::from("utf-8"))],
                ),
            );
            big_msg.push(
                tags::OPERATION,
                Attribute::new(
                    "attributes-natural-language",
                    tags::LANGUAGE,
                    vec![Value::NaturalLanguage(Text::from("en"))],
                ),
            );
            // Push enough attributes (>70 KiB) so the initial 64 KiB read hits Truncated and doubles!
            let pad = "a".repeat(900);
            for i in 0..80 {
                big_msg.push(
                    tags::OPERATION,
                    Attribute::new(
                        format!("x-pad-{i}"),
                        tags::NAME,
                        vec![Value::Name(Text::from(pad.clone()))],
                    ),
                );
            }
            let raw_ipp = ipp_codec::encode(&big_msg).unwrap();
            assert!(raw_ipp.len() > 64 * 1024);

            let (mut client, server_side) = tokio::io::duplex(256 * 1024);
            let st = Arc::clone(&state);
            let peer = local_plain.clone();
            let srv = tokio::spawn(async move { serve_stream(server_side, st, peer, false).await });
            let head = format!(
                "POST / HTTP/1.1\r\nHost: localhost:631\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                raw_ipp.len()
            );
            client.write_all(head.as_bytes()).await.unwrap();
            client.write_all(&raw_ipp).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let _ = srv.await;
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
        }
        {
            let bad_ipp = vec![0x02u8, 0x00, 0x00, 0x0b, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff];
            let mut bad_payload = bad_ipp;
            bad_payload.resize(128, 0xff);
            let (mut client, server_side) = tokio::io::duplex(16 * 1024);
            let st = Arc::clone(&state);
            let peer = local_plain.clone();
            let srv = tokio::spawn(async move { serve_stream(server_side, st, peer, false).await });
            let head = format!(
                "POST / HTTP/1.1\r\nHost: localhost:631\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bad_payload.len()
            );
            client.write_all(head.as_bytes()).await.unwrap();
            client.write_all(&bad_payload).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let _ = srv.await;
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400"));
        }

        // 7. `resolve_ipp_policy_name` & `ipp_policy_requires_tls` (no op group, job-id, job-uri, encrypted).
        let mut p_strict = printer::Printer::new("pstrict", "file:///dev/null");
        p_strict.op_policy = Some("strict".into());
        state.registry.write().unwrap().add(p_strict);
        let jid = {
            let mut jg = state.jobs.write().unwrap();
            let id = jg.alloc_id();
            let j = job::Job::new(id, "pstrict", "alice");
            jg.add(&dir.join("spool"), j).unwrap();
            id
        };
        let cfg_snap = state.current_cfg();
        let bare = IppMessage::new(op::CUPS_GET_PRINTERS);
        assert_eq!(
            resolve_ipp_policy_name(&cfg_snap, &state.registry, &state.jobs, &bare),
            "default"
        );
        let mut by_jid = IppMessage::new(op::SEND_DOCUMENT);
        by_jid.request_id = 2;
        by_jid.push(
            tags::OPERATION,
            Attribute::new("job-id", tags::INTEGER, vec![Value::Integer(jid)]),
        );
        assert_eq!(
            resolve_ipp_policy_name(&cfg_snap, &state.registry, &state.jobs, &by_jid),
            "strict"
        );
        let mut by_juri = IppMessage::new(op::SEND_DOCUMENT);
        by_juri.request_id = 3;
        by_juri.push(
            tags::OPERATION,
            Attribute::new(
                "job-uri",
                tags::URI,
                vec![Value::Uri(Text::from(format!(
                    "ipp://localhost/jobs/{jid}"
                )))],
            ),
        );
        assert_eq!(
            resolve_ipp_policy_name(&cfg_snap, &state.registry, &state.jobs, &by_juri),
            "strict"
        );
        assert!(!ipp_policy_requires_tls(
            &cfg_snap,
            &state.registry,
            &state.jobs,
            &local_tls,
            &by_jid
        ));

        // 8. `dispatch_ipp_async`: mTLS audit enrichment (`peer_cert`), policy 426, policy 501 (Negotiate), policy 403 (None).
        let make_ipp_req = |op_code: u16, extra_attrs: Vec<Attribute>| -> Request {
            let mut m = IppMessage::new(op_code);
            m.request_id = 10;
            m.push(
                tags::OPERATION,
                Attribute::new(
                    "attributes-charset",
                    tags::CHARSET,
                    vec![Value::Charset(Text::from("utf-8"))],
                ),
            );
            m.push(
                tags::OPERATION,
                Attribute::new(
                    "attributes-natural-language",
                    tags::LANGUAGE,
                    vec![Value::NaturalLanguage(Text::from("en"))],
                ),
            );
            for a in extra_attrs {
                m.push(tags::OPERATION, a);
            }
            make_req(
                Method::Post,
                "/printers/pstrict",
                &[("Content-Type", "application/ipp")],
                ipp_codec::encode(&m).unwrap(),
            )
        };
        let p_uri = Attribute::new(
            "printer-uri",
            tags::URI,
            vec![Value::Uri(Text::from("ipp://localhost/printers/pstrict"))],
        );

        // Plaintext Send-Document (no Authorization header) hits policy `Encryption Required` -> 426.
        let r_426 = dispatch_http_request(
            Arc::clone(&state),
            local_plain.clone(),
            make_ipp_req(
                op::SEND_DOCUMENT,
                vec![
                    p_uri.clone(),
                    Attribute::new("job-id", tags::INTEGER, vec![Value::Integer(jid)]),
                ],
            ),
        )
        .await;
        assert_eq!(r_426.status, StatusCode::UPGRADE_REQUIRED);

        // Cancel-Job under `strict` policy (`AuthType Negotiate` + `Require valid-user`) fails closed without WWW-Authenticate.
        let r_neg_ipp = dispatch_http_request(
            Arc::clone(&state),
            local_tls.clone(),
            make_ipp_req(
                op::CANCEL_JOB,
                vec![
                    p_uri.clone(),
                    Attribute::new("job-id", tags::INTEGER, vec![Value::Integer(jid)]),
                ],
            ),
        )
        .await;
        assert!(r_neg_ipp.headers.get("www-authenticate").is_none());
        let (neg_ipp_resp, _) = ipp_codec::decode(&r_neg_ipp.body).unwrap();
        assert_eq!(neg_ipp_resp.code, status::ERROR_FORBIDDEN);

        // Hold-Job under `strict` policy (`AuthType None` + `Require valid-user`) fails closed without WWW-Authenticate.
        let r_none_ipp = dispatch_http_request(
            Arc::clone(&state),
            local_tls.clone(),
            make_ipp_req(
                op::HOLD_JOB,
                vec![
                    p_uri.clone(),
                    Attribute::new("job-id", tags::INTEGER, vec![Value::Integer(jid)]),
                ],
            ),
        )
        .await;
        assert!(r_none_ipp.headers.get("www-authenticate").is_none());
        let (none_ipp_resp, _) = ipp_codec::decode(&r_none_ipp.body).unwrap();
        assert_eq!(none_ipp_resp.code, status::ERROR_FORBIDDEN);

        // mTLS `peer_cert` with `auth_method == "none"` enriches audit records cleanly.
        let now_sys = std::time::SystemTime::now();
        let mtls_conn = ConnContext {
            peer_cert: Some(ClientCertIdentity {
                subject_cn: Some("client-cert-cn".into()),
                subject_dn: "CN=client-cert-cn".into(),
                subject_alt_names: vec!["DNS:client.local".into()],
                sha256_fingerprint: "deadbeef".into(),
                serial_hex: "01".into(),
                validity: cups_tls::CertValidity {
                    not_before: now_sys - Duration::from_secs(60),
                    not_after: now_sys + Duration::from_secs(3600),
                },
            }),
            ..local_tls.clone()
        };
        let r_mtls = dispatch_http_request(
            Arc::clone(&state),
            mtls_conn.clone(),
            make_ipp_req(op::CREATE_JOB, vec![p_uri.clone()]),
        )
        .await;
        assert_eq!(r_mtls.status, StatusCode::OK);
        let r_mtls_deny = dispatch_http_request(
            Arc::clone(&state),
            mtls_conn,
            make_ipp_req(
                op::HOLD_JOB,
                vec![
                    p_uri,
                    Attribute::new("job-id", tags::INTEGER, vec![Value::Integer(jid)]),
                ],
            ),
        )
        .await;
        assert_eq!(r_mtls_deny.status, StatusCode::OK);

        // 9. `serve_stream` returns immediately when `shutdown_tx` is already true.
        let _keep_rx = state.shutdown_tx.subscribe();
        state.shutdown_tx.send(true).unwrap();
        let (_c, s_end) = tokio::io::duplex(1024);
        serve_stream(s_end, Arc::clone(&state), local_plain, false).await;

        let _ = std::fs::remove_dir_all(&dir);
    }
}
