//! Enterprise daemon lifecycle: startup bootstrap, crash recovery, DNS-SD
//! management, `sd_notify` + `WATCHDOG_USEC` heartbeat, `SIGHUP` zero-downtime
//! hot-reload, and graceful `SIGTERM`/`SIGINT`/`IdleExitTimeout` draining & flush.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use cups_config::{BrowseProtocols, Config, ListenAddr, Paths};
use cups_dbus::{Notifier, ServerEventKind};
use cups_log::Level;
use dnssd::{Advertiser, AdvertiserConfig, AdvertiserPorts, SharedPrinter};
use events::Subscriptions;
use job::{CrashRecoveryPolicy, Jobs};
use mime_db::MimeDb;
use printer::{ptype, Printer, Registry};
use tokio::sync::{watch, Notify};
use tokio::task::JoinSet;

use crate::cli::{effective_server_root, CliArgs, VERSION};
use crate::logging::{init_tracing, LogManager};
use crate::metrics::Metrics;
use crate::scheduler::{Scheduler, SchedulerOptions};
use crate::server::{
    accept_tcp_loop_dynamic, accept_unix_loop, bind_listeners_with_named_activated_counted,
    bind_unix, build_server_config, build_tls_config_for_reload, default_authenticator_with_log,
    init_tls_with_info, local_hostname, mtls_required_from_env, query_v6_only,
    self_signed_sans_for_cfg, tcp_addr_covered_by, unlink_unix_socket_if_socket,
    validate_mtls_listeners, ActivatedFd, AuthConcurrencyLimiter, AuthThrottle, BoundListener,
    CoveredTcp, DaemonState,
};

/// Options customizing daemon startup (allows tests to use fast housekeeping/drain intervals).
#[derive(Debug, Clone)]
pub struct DaemonRuntimeOptions {
    /// Housekeeping interval for the event-driven scheduler.
    pub housekeeping_interval: Duration,
    /// Maximum wait to drain in-flight HTTP/IPP clients during shutdown.
    pub drain_timeout: Duration,
    /// Echo error logs to stderr (foreground mode).
    pub echo_stderr: bool,
    /// Enable on-demand `IdleExitTimeout` mode (`-l`).
    pub on_demand: bool,
    /// Optional `WATCHDOG_USEC` override (reads `std::env::var("WATCHDOG_USEC")` when `None`).
    pub watchdog_usec: Option<u64>,
}

impl Default for DaemonRuntimeOptions {
    fn default() -> Self {
        Self {
            housekeeping_interval: Duration::from_secs(1),
            drain_timeout: Duration::from_secs(10),
            echo_stderr: true,
            on_demand: false,
            watchdog_usec: None,
        }
    }
}

/// Exclusive daemon instance lockfile (`SCHED-06`, `BUG-23`) preventing two
/// `cupsd` processes from concurrently mutating shared `printers.conf`,
/// `subscriptions.conf`, `job.cache`, and spool state under the same root.
///
/// Treats kernel `flock(LOCK_EX | LOCK_NB)` (via `sys::try_lock_exclusive`) as
/// authoritative so containers (PID 1), recycled PIDs, and 0-byte or corrupt
/// lockfiles left by crashes are ALWAYS reclaimed cleanly while any live
/// flock-holding instance ALWAYS blocks duplicate startup with `AddrInUse`.
pub struct DaemonLock {
    path: PathBuf,
    dev: u64,
    ino: u64,
    _file: File,
}

fn resolve_lock_dir(cfg: &Config, server_root: &Path) -> PathBuf {
    let default_root = Path::new("/etc/cups");
    // BUG-115: Honor explicit `StateDir` / `CacheDir` even when they match
    // FHS default paths under a custom `ServerRoot`.
    if let Some(ref sd) = cfg.files.state_dir {
        if !sd.is_empty()
            && (cfg.files.state_dir_explicit || sd != "/run/cups" || server_root == default_root)
        {
            let p = PathBuf::from(sd);
            if std::fs::create_dir_all(&p).is_ok() {
                return p;
            }
        }
    }
    if let Some(ref cd) = cfg.files.cache_dir {
        if !cd.is_empty()
            && (cfg.files.cache_dir_explicit
                || cd != "/var/cache/cups"
                || server_root == default_root)
        {
            let p = PathBuf::from(cd);
            if std::fs::create_dir_all(&p).is_ok() {
                return p;
            }
        }
    }
    let _ = std::fs::create_dir_all(server_root);
    server_root.to_path_buf()
}

impl DaemonLock {
    /// Acquire an exclusive `cupsd.lock` inside `dir` using authoritative
    /// kernel `flock` + inode `(dev, ino)` verification (`BUG-23`).
    pub fn acquire(dir: &Path) -> io::Result<Self> {
        let lock_path = dir.join("cupsd.lock");
        let my_pid = std::process::id();

        for _ in 0..4 {
            match std::fs::symlink_metadata(&lock_path) {
                Ok(meta) if !meta.file_type().is_file() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "refusing to use non-regular lockfile {}",
                            lock_path.display()
                        ),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }

            let mut file = match OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&lock_path)
            {
                Ok(f) => f,
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing to use symlink lockfile {}", lock_path.display()),
                    ));
                }
                Err(e) => return Err(e),
            };

            let fmeta = file.metadata()?;
            if !fmeta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to use non-regular lockfile {}",
                        lock_path.display()
                    ),
                ));
            }
            sys::clear_nonblock(&file)?;

            if !sys::try_lock_exclusive(&file)? {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "another cupsd instance already holds exclusive flock on {}",
                        lock_path.display()
                    ),
                ));
            }

            // Confirm `lock_path` still resolves to the exact inode we locked
            // (guarding against an exiting predecessor unlinking right before
            // our `flock` succeeded).
            let same_inode = std::fs::symlink_metadata(&lock_path).is_ok_and(|pmeta| {
                pmeta.file_type().is_file()
                    && pmeta.dev() == fmeta.dev()
                    && pmeta.ino() == fmeta.ino()
            });
            if !same_inode {
                continue;
            }

            // Kernel flock is held on the live inode: rewrite diagnostic PID cleanly.
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            writeln!(file, "{my_pid}")?;
            let _ = file.sync_all();
            return Ok(Self {
                path: lock_path,
                dev: fmeta.dev(),
                ino: fmeta.ino(),
                _file: file,
            });
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("unable to acquire daemon lock {}", lock_path.display()),
        ))
    }

    /// Path to the active lockfile.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DaemonLock {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if meta.file_type().is_file() && meta.dev() == self.dev && meta.ino() == self.ino {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

struct ActiveTcpListener {
    config_addr: SocketAddr,
    bound_addr: SocketAddr,
    v6_only: bool,
    ssl: Arc<AtomicBool>,
    activated: bool,
    stop_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

struct ActiveUnixListener {
    config_path: PathBuf,
    canon_path: PathBuf,
    activated: bool,
    stop_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

struct ListenerPool {
    tcp: Vec<ActiveTcpListener>,
    unix: Vec<ActiveUnixListener>,
}

impl ListenerPool {
    fn active_tcp(&self) -> Vec<(SocketAddr, bool)> {
        self.tcp
            .iter()
            .map(|l| (l.bound_addr, l.ssl.load(Ordering::Acquire)))
            .collect()
    }

    fn active_unix(&self) -> Vec<PathBuf> {
        self.unix.iter().map(|l| l.config_path.clone()).collect()
    }

    /// Stop all listeners and return `(accept_task_handles, non_activated_unix_paths)`
    /// so graceful shutdown can unlink owned Unix sockets cleanly (`BUG-81`).
    fn stop_all(&mut self) -> (Vec<tokio::task::JoinHandle<()>>, Vec<PathBuf>) {
        let mut handles = Vec::with_capacity(self.tcp.len() + self.unix.len());
        let mut owned_unix = Vec::new();
        for l in self.tcp.drain(..) {
            let _ = l.stop_tx.send(true);
            handles.push(l.handle);
        }
        for l in self.unix.drain(..) {
            let _ = l.stop_tx.send(true);
            if !l.activated && !l.config_path.as_os_str().is_empty() {
                owned_unix.push(l.config_path);
            }
            handles.push(l.handle);
        }
        (handles, owned_unix)
    }
}

/// Live handle to a running `cupsd` instance (used both by the CLI entrypoint
/// and by live loopback integration tests).
pub struct RunningDaemon {
    pub state: Arc<DaemonState>,
    paths: Paths,
    bound_tcp: Vec<SocketAddr>,
    bound_unix: Vec<PathBuf>,
    listeners: Mutex<ListenerPool>,
    reload_lock: Mutex<()>,
    runtime_handle: tokio::runtime::Handle,
    shutdown_tx: watch::Sender<bool>,
    idle_exit_rx: watch::Receiver<bool>,
    tasks: Mutex<JoinSet<()>>,
    drain_timeout: Duration,
    lock: DaemonLock,
}

impl RunningDaemon {
    /// Bound TCP listener addresses at startup (useful when binding ephemeral port `0`).
    #[must_use]
    pub fn bound_tcp_addrs(&self) -> &[SocketAddr] {
        &self.bound_tcp
    }

    /// Bound Unix domain socket paths at startup.
    #[must_use]
    pub fn bound_unix_paths(&self) -> &[PathBuf] {
        &self.bound_unix
    }

    /// Current live TCP listeners `(bound_addr, ssl)` reflecting any `SIGHUP` listener reloads.
    #[must_use]
    pub fn active_tcp_listeners(&self) -> Vec<(SocketAddr, bool)> {
        self.listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active_tcp()
    }

    /// Current live Unix domain socket listener paths reflecting any `SIGHUP` listener reloads.
    #[must_use]
    pub fn active_unix_paths(&self) -> Vec<PathBuf> {
        self.listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active_unix()
    }

    /// Path to this daemon's exclusive lockfile.
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        self.lock.path()
    }

    /// Subscribe to on-demand `IdleExitTimeout` exit signal.
    #[must_use]
    pub fn idle_exit_receiver(&self) -> watch::Receiver<bool> {
        self.idle_exit_rx.clone()
    }

    /// Reconcile bound TCP and Unix listeners against `new_cfg` (SCHED-01):
    /// binds newly added listeners before stopping removed ones (atomic rollback
    /// on bind error), preserves unchanged listeners with zero downtime, and
    /// toggles `Listen` <-> `SSLListen` atomically on matching addresses.
    #[allow(clippy::too_many_lines)]
    fn reconcile_listeners(
        &self,
        new_cfg: &Config,
        has_tls: bool,
        mtls_required: bool,
    ) -> io::Result<()> {
        validate_mtls_listeners(new_cfg, mtls_required)?;
        for ln in &new_cfg.cupsd.listeners {
            if ln.ssl && !has_tls {
                return Err(io::Error::other(format!(
                    "SSLListen {:?} requires TLS but TLS is unavailable",
                    ln.addr
                )));
            }
        }

        let mut desired_tcp: Vec<(SocketAddr, bool)> = Vec::new();
        let mut desired_unix: Vec<(PathBuf, PathBuf)> = Vec::new();
        for ln in &new_cfg.cupsd.listeners {
            match &ln.addr {
                ListenAddr::Tcp(addr) => desired_tcp.push((*addr, ln.ssl)),
                ListenAddr::Unix(path) => {
                    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                    desired_unix.push((path.clone(), canon));
                }
            }
        }

        let mut pool = self
            .listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut keep_tcp = vec![false; pool.tcp.len()];
        let mut kept_ssl: Vec<Option<bool>> = vec![None; pool.tcp.len()];
        let mut to_bind_tcp: Vec<(SocketAddr, bool)> = Vec::new();
        // Track which `(port, ssl)` dual-family groups are already satisfied by
        // a kept listener (including activated wildcards covering both IPv4 & IPv6).
        let mut satisfied_dual_groups: HashSet<(u16, bool)> = HashSet::new();

        for &(want_addr, want_ssl) in &desired_tcp {
            // BUG-24 + CRYPTO-06: Match exact `(config_addr | bound_addr)` first,
            // then ANY wildcard socket in `pool.tcp` covering `want_addr` (respecting
            // `v6_only`!) — allowing one activated/kept wildcard to cover BOTH families
            // of `Listen localhost:631` / `Port 631`, while failing closed on TLS conflicts!
            let exact_idx = pool
                .tcp
                .iter()
                .enumerate()
                .find(|(_, cur)| cur.config_addr == want_addr || cur.bound_addr == want_addr)
                .map(|(i, _)| i);
            let cover_idx = exact_idx.or_else(|| {
                pool.tcp
                    .iter()
                    .enumerate()
                    .find(|(_, cur)| tcp_addr_covered_by(want_addr, cur.bound_addr, cur.v6_only))
                    .map(|(i, _)| i)
            });

            if let Some(idx) = cover_idx {
                if let Some(prev_ssl) = kept_ssl[idx] {
                    if prev_ssl != want_ssl {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "listener {} (ssl={want_ssl}) conflicts with covering listener {} (ssl={prev_ssl})",
                                want_addr, pool.tcp[idx].bound_addr
                            ),
                        ));
                    }
                } else {
                    kept_ssl[idx] = Some(want_ssl);
                }
                keep_tcp[idx] = true;
                satisfied_dual_groups.insert((want_addr.port(), want_ssl));
            } else {
                to_bind_tcp.push((want_addr, want_ssl));
            }
        }
        // Keep systemd-activated TCP sockets when no explicit config listeners replaced them.
        if desired_tcp.is_empty() && desired_unix.is_empty() {
            for (i, cur) in pool.tcp.iter().enumerate() {
                if cur.activated {
                    keep_tcp[i] = true;
                }
            }
        }

        let mut ssl_updates: Vec<(usize, bool)> = Vec::new();
        for (idx, desired_ssl_opt) in kept_ssl.iter().enumerate() {
            if let Some(want_ssl) = *desired_ssl_opt {
                if pool.tcp[idx].ssl.load(Ordering::Acquire) != want_ssl {
                    ssl_updates.push((idx, want_ssl));
                }
            }
        }

        let mut keep_unix = vec![false; pool.unix.len()];
        let mut to_bind_unix: Vec<PathBuf> = Vec::new();
        for (want_path, want_canon) in &desired_unix {
            if let Some((idx, _)) = pool.unix.iter().enumerate().find(|(i, cur)| {
                !keep_unix[*i] && (&cur.config_path == want_path || &cur.canon_path == want_canon)
            }) {
                keep_unix[idx] = true;
            } else {
                to_bind_unix.push(want_path.clone());
            }
        }
        if desired_tcp.is_empty() && desired_unix.is_empty() {
            for (i, cur) in pool.unix.iter().enumerate() {
                if cur.activated {
                    keep_unix[i] = true;
                }
            }
        }

        let kept_count =
            keep_tcp.iter().filter(|&&k| k).count() + keep_unix.iter().filter(|&&k| k).count();
        if kept_count + to_bind_tcp.len() + to_bind_unix.len() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "reloaded configuration leaves zero active listeners",
            ));
        }

        // Identify dual-family `(port, ssl)` groups (e.g. `Listen localhost:P`
        // or `Port P` expanding to both IPv4 + IPv6) so a sibling family bind
        // error (`EADDRINUSE` under dual-stack or `EAFNOSUPPORT` on IPv4-only)
        // does not abort reload when the other family succeeds (`BUG-24`).
        let mut group_families: HashMap<(u16, bool), (bool, bool)> = HashMap::new();
        for &(addr, ssl) in &desired_tcp {
            let entry = group_families
                .entry((addr.port(), ssl))
                .or_insert((false, false));
            if addr.is_ipv4() {
                entry.0 = true;
            } else {
                entry.1 = true;
            }
        }
        let is_dual_family_group = |addr: SocketAddr, ssl: bool| -> bool {
            group_families
                .get(&(addr.port(), ssl))
                .is_some_and(|&(has_v4, has_v6)| has_v4 && has_v6)
        };

        // Seed covered TCP listeners with kept sockets (using their post-reload SSL mode).
        let mut covered_tcp: Vec<CoveredTcp> = Vec::new();
        for (idx, cur) in pool.tcp.iter().enumerate() {
            if keep_tcp[idx] {
                covered_tcp.push(CoveredTcp {
                    addr: cur.bound_addr,
                    ssl: kept_ssl[idx].unwrap_or_else(|| cur.ssl.load(Ordering::Acquire)),
                    v6_only: cur.v6_only,
                });
            }
        }

        // Phase A: bind all newly added listeners BEFORE mutating or stopping existing ones.
        let _rt_guard = self.runtime_handle.enter();
        let mut newly_bound_tcp: Vec<(
            SocketAddr,
            SocketAddr,
            bool,
            bool,
            tokio::net::TcpListener,
        )> = Vec::new();
        let mut dual_group_errors: HashMap<(u16, bool), io::Error> = HashMap::new();

        for (cfg_addr, ssl) in to_bind_tcp {
            // Check whether an already-kept or earlier-bound socket covers `cfg_addr`.
            let mut already_covered = false;
            for c in &covered_tcp {
                if tcp_addr_covered_by(cfg_addr, c.addr, c.v6_only) {
                    if c.ssl != ssl {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "TCP listener {cfg_addr} (ssl={ssl}) conflicts with covering listener {} (ssl={})",
                                c.addr, c.ssl
                            ),
                        ));
                    }
                    already_covered = true;
                }
            }
            if already_covered {
                satisfied_dual_groups.insert((cfg_addr.port(), ssl));
                continue;
            }

            match std::net::TcpListener::bind(cfg_addr) {
                Ok(std_l) => {
                    std_l.set_nonblocking(true)?;
                    let bound_addr = std_l.local_addr().unwrap_or(cfg_addr);
                    let v6_only = query_v6_only(std_l.as_raw_fd(), bound_addr);
                    if let Some(conflict) = covered_tcp.iter().find(|c| {
                        c.ssl != ssl
                            && (tcp_addr_covered_by(c.addr, bound_addr, v6_only)
                                || tcp_addr_covered_by(bound_addr, c.addr, c.v6_only))
                    }) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "TCP listener {bound_addr} (ssl={ssl}) conflicts with listener {} (ssl={})",
                                conflict.addr, conflict.ssl
                            ),
                        ));
                    }
                    let listener = tokio::net::TcpListener::from_std(std_l)?;
                    covered_tcp.push(CoveredTcp {
                        addr: bound_addr,
                        ssl,
                        v6_only,
                    });
                    satisfied_dual_groups.insert((cfg_addr.port(), ssl));
                    newly_bound_tcp.push((cfg_addr, bound_addr, v6_only, ssl, listener));
                }
                Err(e) => {
                    if is_dual_family_group(cfg_addr, ssl) {
                        self.state.log.err(
                            Level::Warn,
                            format!(
                                "Dual-family TCP listener {cfg_addr} bind warning ({e}); relying on sibling address family if available"
                            ),
                        );
                        dual_group_errors.entry((cfg_addr.port(), ssl)).or_insert(e);
                    } else {
                        return Err(e);
                    }
                }
            }
        }
        // Fail closed if any dual-family group bound ZERO addresses across both IPv4 & IPv6!
        for (group_key, err) in dual_group_errors {
            if !satisfied_dual_groups.contains(&group_key) {
                return Err(err);
            }
        }

        let mut newly_bound_unix: Vec<(PathBuf, tokio::net::UnixListener)> = Vec::new();
        for path in to_bind_unix {
            match bind_unix(&path) {
                Ok(listener) => newly_bound_unix.push((path, listener)),
                Err(e) => {
                    // BUG-81: Roll back and unlink any Unix sockets newly created in
                    // Phase A before returning the bind error!
                    for (created_path, _) in &newly_bound_unix {
                        unlink_unix_socket_if_socket(created_path);
                    }
                    return Err(e);
                }
            }
        }

        // Phase B: commit — flip SSL flags on kept listeners, stop removed ones, spawn new ones.
        for (idx, new_ssl) in ssl_updates {
            pool.tcp[idx].ssl.store(new_ssl, Ordering::Release);
            self.state.log.err(
                Level::Info,
                format!(
                    "Updated listener {} TLS mode to {}",
                    pool.tcp[idx].bound_addr, new_ssl
                ),
            );
        }

        let old_tcp = std::mem::take(&mut pool.tcp);
        for (idx, ln) in old_tcp.into_iter().enumerate() {
            if keep_tcp[idx] {
                pool.tcp.push(ln);
            } else {
                self.state.log.err(
                    Level::Info,
                    format!("Closing removed TCP listener {}.", ln.bound_addr),
                );
                let _ = ln.stop_tx.send(true);
            }
        }

        let old_unix = std::mem::take(&mut pool.unix);
        for (idx, ln) in old_unix.into_iter().enumerate() {
            if keep_unix[idx] {
                pool.unix.push(ln);
            } else {
                self.state.log.err(
                    Level::Info,
                    format!(
                        "Closing removed Unix listener {}.",
                        ln.config_path.display()
                    ),
                );
                let _ = ln.stop_tx.send(true);
                if !ln.activated {
                    unlink_unix_socket_if_socket(&ln.config_path);
                }
            }
        }

        for (config_addr, bound_addr, v6_only, ssl, listener) in newly_bound_tcp {
            let ssl_flag = Arc::new(AtomicBool::new(ssl));
            let (stop_tx, stop_rx) = watch::channel(false);
            let handle = self.runtime_handle.spawn(accept_tcp_loop_dynamic(
                listener,
                Arc::clone(&ssl_flag),
                Arc::clone(&self.state),
                stop_rx,
            ));
            self.state.log.err(
                Level::Info,
                format!(
                    "Listening for client connections on {bound_addr}{}",
                    if ssl { " (TLS)" } else { "" }
                ),
            );
            pool.tcp.push(ActiveTcpListener {
                config_addr,
                bound_addr,
                v6_only,
                ssl: ssl_flag,
                activated: false,
                stop_tx,
                handle,
            });
        }

        for (config_path, listener) in newly_bound_unix {
            let canon_path =
                std::fs::canonicalize(&config_path).unwrap_or_else(|_| config_path.clone());
            let (stop_tx, stop_rx) = watch::channel(false);
            let handle = self.runtime_handle.spawn(accept_unix_loop(
                listener,
                Arc::clone(&self.state),
                stop_rx,
            ));
            self.state.log.err(
                Level::Info,
                format!(
                    "Listening for client connections on {}.",
                    config_path.display()
                ),
            );
            pool.unix.push(ActiveUnixListener {
                config_path,
                canon_path,
                activated: false,
                stop_tx,
                handle,
            });
        }

        Ok(())
    }

    /// Perform transactional zero-downtime `SIGHUP` hot-reload:
    /// - Emits `sd_notify("RELOADING=1")`
    /// - Reloads `cupsd.conf` / `cups-files.conf` (keeping old config on parse error!)
    /// - Validates mTLS listener constraints (CT-02)
    /// - Reloads or initializes TLS/mTLS atomically and propagates ANY error
    ///   without logging "Configuration reload complete" or emitting `ServerRestarted`
    ///   (CT-03, CT-07, SCHED-04)
    /// - Reconciles added/removed/modified listeners atomically (SCHED-01)
    /// - Reloads `MimeDb::load_standard` and reopens log sinks
    /// - Swaps `Config`, `httpd::ServerConfig` (bumping `config_gen` for SCHED-03),
    ///   `FilterLimit`, `MaxClients`, and refreshes DNS-SD per-listener endpoints (DN-03)
    /// - Emits `ServerRestarted` on D-Bus and `sd_notify("READY=1")`
    #[allow(clippy::too_many_lines)]
    pub fn reload(&self) -> io::Result<()> {
        // BUG-114: Serialize concurrent SIGHUP reloads cleanly.
        let _reload_guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = sys::sd_notify("RELOADING=1");
        self.state
            .log
            .err(Level::Info, "Reloading configuration (SIGHUP).");

        let outcome = cups_config::load(&self.paths);
        if !outcome.ok {
            self.state.log.err(
                Level::Error,
                "Configuration reload failed; keeping previous active configuration.",
            );
            let _ = sys::sd_notify("READY=1");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid configuration on SIGHUP reload",
            ));
        }
        let new_cfg = Arc::new(outcome.config);
        let new_server_root = effective_server_root(&new_cfg, &self.paths);

        let mtls_required = match mtls_required_from_env() {
            Ok(req) => req,
            Err(e) => {
                self.state
                    .log
                    .err(Level::Error, format!("mTLS reload validation failed: {e}"));
                let _ = sys::sd_notify("READY=1");
                return Err(e);
            }
        };
        if let Err(e) = validate_mtls_listeners(&new_cfg, mtls_required) {
            self.state
                .log
                .err(Level::Error, format!("mTLS listener reload failed: {e}"));
            let _ = sys::sd_notify("READY=1");
            return Err(e);
        }

        // Phase 1 (`CRYPTO-09`, `CRYPTO-38`, `CT-03`, `CT-07`, `SCHED-04`):
        // Prepare TLS/mTLS state WITHOUT mutating the live acceptor or
        // `client_ca_active` yet! Commit occurs ONLY after `reconcile_listeners`
        // succeeds, guaranteeing full atomic rollback on listener bind errors.
        let ssl_dir = crate::server::effective_ssl_dir(&new_cfg, &new_server_root);
        let cn = new_cfg
            .cupsd
            .server_name
            .clone()
            .unwrap_or_else(local_hostname);
        let sans = self_signed_sans_for_cfg(&new_cfg, &cn);
        let prev_client_ca = self.state.client_ca_active.load(Ordering::Acquire);
        let mut staged_prepared_tls: Option<(cups_tls::ReloadableTls, cups_tls::PreparedTls)> =
            None;
        let mut staged_new_tls: Option<cups_tls::ReloadableTls> = None;
        let next_client_ca_active: bool;

        if let Some(tls_handle) = self.state.current_tls() {
            let prep_res =
                build_tls_config_for_reload(&new_cfg.cupsd.tls_options, &ssl_dir, prev_client_ca)
                    .and_then(|tc| {
                        let ca_active = tc.client_auth != cups_tls::ClientAuth::None;
                        tls_handle
                            .prepare_reload_from_with_sans(
                                &ssl_dir,
                                &cn,
                                &sans,
                                new_cfg.files.create_self_signed_certs,
                                tc,
                            )
                            .map(|prepared| (prepared, ca_active))
                    });
            match prep_res {
                Ok((prepared, ca_active)) => {
                    staged_prepared_tls = Some((tls_handle, prepared));
                    next_client_ca_active = ca_active;
                }
                Err(e) => {
                    self.state.log.err(
                        Level::Error,
                        format!(
                            "TLS reload failed ({e}); keeping previous active certificates and configuration"
                        ),
                    );
                    let _ = sys::sd_notify("READY=1");
                    return Err(e);
                }
            }
        } else {
            match init_tls_with_info(&new_cfg, &new_server_root, &self.state.log) {
                Ok((Some(handle), ca_active)) => {
                    staged_new_tls = Some(handle);
                    next_client_ca_active = ca_active;
                }
                Ok((None, _)) => {
                    next_client_ca_active = false;
                }
                Err(e) => {
                    self.state.log.err(
                        Level::Error,
                        format!("TLS initialization on reload failed ({e}); keeping previous active configuration"),
                    );
                    let _ = sys::sd_notify("READY=1");
                    return Err(e);
                }
            }
        }

        let has_tls = self.state.current_tls().is_some() || staged_new_tls.is_some();

        // Phase 2: Reconcile TCP and Unix listeners (SCHED-01, BUG-24).
        // If this fails, `staged_prepared_tls` / `staged_new_tls` are dropped
        // without mutating the live TLS acceptor or `client_ca_active` (`CRYPTO-09`)!
        if let Err(e) = self.reconcile_listeners(&new_cfg, has_tls, mtls_required) {
            self.state.log.err(
                Level::Error,
                format!("Listener reload failed ({e}); keeping previous active listeners, TLS state, and configuration"),
            );
            let _ = sys::sd_notify("READY=1");
            return Err(e);
        }

        // Phase 3: Commit prepared TLS state and `client_ca_active` atomically.
        if let Some((tls_handle, prepared)) = staged_prepared_tls {
            tls_handle.commit(prepared);
            self.state
                .log
                .err(Level::Info, "TLS certificates reloaded cleanly.");
        }
        if let Some(handle) = staged_new_tls {
            *self
                .state
                .tls
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle);
        }
        self.state
            .client_ca_active
            .store(next_client_ca_active, Ordering::Release);

        // Reload MIME DB (non-fatal warning retains previous MIME table).
        let data_dir = PathBuf::from(
            new_cfg
                .files
                .data_dir
                .as_deref()
                .unwrap_or("/usr/share/cups"),
        );
        match MimeDb::load_standard(&data_dir, &new_server_root) {
            Ok(db) => {
                *self
                    .state
                    .mime
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(db);
            }
            Err(e) => {
                self.state.log.err(
                    Level::Warn,
                    format!("MIME DB reload warning ({e}); retaining previous MIME table"),
                );
            }
        }

        // Reopen log files & update Logger thresholds.
        if let Err(e) = self.state.log.reload(&new_cfg) {
            self.state
                .log
                .err(Level::Warn, format!("Log reopen warning: {e}"));
        }

        // Swap runtime config, httpd ServerConfig, FilterLimit, ServerRoot,
        // and bump `config_gen` so keep-alive connections refresh immediately (SCHED-03).
        // BUG-80: Never replace `clients_sem` on reload; `ClientGuard` enforces
        // `cfg.cupsd.max_clients` atomically against `metrics.active_clients`.
        let new_httpd = Arc::new(build_server_config(&new_cfg));
        let new_filter_limit = u64::try_from(new_cfg.cupsd.filter_limit.max(0)).unwrap_or(0);
        self.state
            .cfg
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone_from(&new_cfg);
        self.state
            .server_root
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone_from(&new_server_root);
        *self
            .state
            .httpd_cfg
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = new_httpd;
        self.state.metrics.set_filter_limit(new_filter_limit);
        let _ = self.state.bump_config_generation();

        // Refresh DNS-SD advertiser with actual active per-listener endpoints (DN-03).
        let active_tcp = self.active_tcp_listeners();
        refresh_dnssd_for_listeners(
            &new_cfg,
            &new_server_root,
            &active_tcp,
            has_tls,
            &self.state.registry,
            &self.state.dnssd,
            &self.state.log,
        );

        let _ = self.state.dbus.emit_server(
            ServerEventKind::Restarted,
            "Scheduler reloaded configuration.",
        );
        self.state.scheduler.notify();
        let _ = sys::sd_notify("READY=1");
        self.state
            .log
            .err(Level::Info, "Configuration reload complete.");
        Ok(())
    }

    /// Perform graceful zero-data-loss shutdown:
    /// - Marks `/readyz` unhealthy (`503 Service Unavailable`)
    /// - Emits `sd_notify("STOPPING=1")`
    /// - Signals idle keep-alive sockets and stops accepting new connections
    /// - Deregisters DNS-SD
    /// - Drains in-flight client connections (up to `drain_timeout`), then aborts
    ///   any remaining client tasks BEFORE flushing state (`BUG-81`)
    /// - Requeues active running jobs (`BUG-18`)
    /// - Aborts any timed-out accept tasks and unlinks owned Unix sockets (`BUG-81`)
    /// - Atomically flushes `printers.conf`, `classes.conf`, `subscriptions.conf`, `job.cache`, `printcap`
    /// - Emits `ServerStopped` on D-Bus
    pub async fn shutdown(self) {
        self.shutdown_inner().await;
    }

    async fn shutdown_inner(&self) {
        self.state.metrics.set_shutting_down(true);
        let _ = sys::sd_notify("STOPPING=1");
        self.state
            .log
            .err(Level::Info, "Scheduler initiating graceful shutdown.");

        // 1. Signal idle keep-alive client connections, listener accept loops,
        //    scheduler loop, and watchdog (`BUG-81`).
        let _ = self.state.shutdown_tx.send(true);
        let _ = self.shutdown_tx.send(true);
        let (listener_handles, owned_unix_sockets) = self
            .listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stop_all();

        // 2. Deregister DNS-SD immediately so clients stop discovering this instance.
        if let Some(adv) = self
            .state
            .dnssd
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            adv.shutdown();
        }

        // 3. Gracefully drain in-flight HTTP/IPP connections within bounded drain timeout.
        let drain_deadline = Instant::now() + self.drain_timeout;
        while self.state.metrics.active_clients() > 0 {
            let Some(rem) = drain_deadline.checked_duration_since(Instant::now()) else {
                self.state.log.err(
                    Level::Warn,
                    format!(
                        "Drain timeout reached with {} active client(s) remaining.",
                        self.state.metrics.active_clients()
                    ),
                );
                break;
            };
            let notified = self.state.clients_drained.notified();
            if self.state.metrics.active_clients() == 0 {
                break;
            }
            let _ = tokio::time::timeout(rem.min(Duration::from_millis(100)), notified).await;
        }
        // BUG-81: Abort any still-hung client tasks BEFORE stopping jobs / flushing state
        // so detached client tasks cannot mutate registry/jobs after `flush_state()`.
        self.state.abort_all_client_tasks();

        // 4. Gracefully stop and requeue active running jobs (`BUG-18`).
        self.state
            .scheduler
            .shutdown_active_jobs(self.drain_timeout.min(Duration::from_secs(5)))
            .await;

        // 5. Await accept/scheduler/watchdog task termination cleanly; on timeout
        //    abort the timed-out handle AND every remaining handle (`BUG-81`).
        let join_deadline = Instant::now() + Duration::from_secs(2);
        let mut timed_out = false;
        for mut h in listener_handles {
            if timed_out {
                h.abort();
                continue;
            }
            if let Some(rem) = join_deadline.checked_duration_since(Instant::now()) {
                if tokio::time::timeout(rem, &mut h).await.is_err() {
                    h.abort();
                    timed_out = true;
                }
            } else {
                h.abort();
                timed_out = true;
            }
        }
        // BUG-81: Unlink non-activated Unix sockets owned by this daemon instance.
        for sock_path in owned_unix_sockets {
            unlink_unix_socket_if_socket(&sock_path);
        }

        let mut tasks = std::mem::take(
            &mut *self
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        while !tasks.is_empty() {
            let Some(rem) = join_deadline.checked_duration_since(Instant::now()) else {
                tasks.abort_all();
                break;
            };
            if tokio::time::timeout(rem, tasks.join_next()).await.is_err() {
                tasks.abort_all();
                break;
            }
        }

        // 6. Flush all persistent state atomically.
        self.state.scheduler.flush_state();
        let _ = self
            .state
            .dbus
            .emit_server(ServerEventKind::Stopped, "Scheduler stopped.");
        self.state
            .log
            .err(Level::Info, "Scheduler shut down cleanly.");
    }
}

/// Start all `cupsd` subsystems and return a [`RunningDaemon`] handle.
pub async fn start_daemon(
    cfg: Config,
    args: &CliArgs,
    paths: Paths,
    rt_opts: DaemonRuntimeOptions,
) -> io::Result<RunningDaemon> {
    start_daemon_with_named_activated(cfg, args, paths, rt_opts, Vec::new()).await
}

/// Like [`start_daemon`], additionally adopting systemd socket-activated
/// listener fds (obtained via `sys::sd_listen_fds()` before the runtime started).
pub async fn start_daemon_with_activated(
    cfg: Config,
    args: &CliArgs,
    paths: Paths,
    rt_opts: DaemonRuntimeOptions,
    activated: Vec<OwnedFd>,
) -> io::Result<RunningDaemon> {
    let named = activated
        .into_iter()
        .map(|fd| ActivatedFd { fd, name: None })
        .collect();
    start_daemon_with_named_activated(cfg, args, paths, rt_opts, named).await
}

/// Like [`start_daemon_with_activated`], additionally carrying per-fd
/// `LISTEN_FDNAMES` provenance (CT-06).
#[allow(clippy::too_many_lines)]
pub async fn start_daemon_with_named_activated(
    cfg: Config,
    args: &CliArgs,
    paths: Paths,
    rt_opts: DaemonRuntimeOptions,
    activated: Vec<ActivatedFd>,
) -> io::Result<RunningDaemon> {
    let log_format = args.log_format.to_cups_log_format();
    init_tracing(cfg.cupsd.log_level, log_format);

    let server_root = effective_server_root(&cfg, &paths);
    let request_root = PathBuf::from(
        cfg.files
            .request_root
            .as_deref()
            .unwrap_or("/var/spool/cups"),
    );
    let cache_dir = PathBuf::from(cfg.files.cache_dir.as_deref().unwrap_or("/var/cache/cups"));
    let data_dir = PathBuf::from(cfg.files.data_dir.as_deref().unwrap_or("/usr/share/cups"));

    // BUG-113: Create `RequestRoot` with restrictive mode `0710` (never world-
    // readable `0755` via default `umask`), and `CacheDir` with `0770`.
    let _ = sys::create_dir_all_secure(&request_root, 0o710);
    let _ = sys::create_dir_all_secure(&cache_dir, 0o770);

    // Acquire exclusive daemon instance lockfile before touching shared state (SCHED-06).
    let lock_dir = resolve_lock_dir(&cfg, &server_root);
    let daemon_lock = DaemonLock::acquire(&lock_dir)?;

    let log = Arc::new(LogManager::new(&cfg, log_format, rt_opts.echo_stderr));
    let filter_limit = u64::try_from(cfg.cupsd.filter_limit.max(0)).unwrap_or(0);
    let metrics = Arc::new(Metrics::new(filter_limit));

    // Load destination registry (`printers.conf` + `classes.conf`).
    let mut reg = Registry {
        next_printer_id: 1,
        next_job_id: 1,
        ..Registry::default()
    };
    for (fname, is_classes) in [("printers.conf", false), ("classes.conf", true)] {
        let p = server_root.join(fname);
        let load_res = if is_classes {
            reg.load_classes_file(&p)
        } else {
            reg.load_printers_file(&p)
        };
        match load_res {
            Ok(errs) => {
                for e in errs {
                    log.err(Level::Warn, format!("{fname}: {e}"));
                }
            }
            Err(e) => log.err(Level::Warn, format!("Unable to read {}: {e}", p.display())),
        }
    }
    let registry = Arc::new(RwLock::new(reg));

    // Load subscriptions (`subscriptions.conf`).
    let mut subs_tbl = Subscriptions::new();
    match subs_tbl.load_file(&server_root.join("subscriptions.conf")) {
        Ok(errs) => {
            for e in errs {
                log.err(Level::Warn, format!("subscriptions.conf: {e}"));
            }
        }
        Err(e) => log.err(
            Level::Warn,
            format!("Unable to load subscriptions.conf: {e}"),
        ),
    }
    let subs = Arc::new(RwLock::new(subs_tbl));

    // Load jobs with startup crash recovery (`CrashRecoveryPolicy::Requeue`).
    let loaded_jobs = Jobs::load_with_cache(
        &request_root,
        &cache_dir.join("job.cache"),
        CrashRecoveryPolicy::Requeue,
    );
    let jobs = Arc::new(RwLock::new(loaded_jobs));

    // Load MIME database using standard CUPS FHS precedence (`DataDir/mime`, `DataDir`, `ServerRoot`).
    let mime_db = match MimeDb::load_standard(&data_dir, &server_root) {
        Ok(db) => {
            log.err(
                Level::Info,
                format!(
                    "Loaded MIME database: {} type(s), {} conversion(s).",
                    db.types.len(),
                    db.convs.len()
                ),
            );
            db
        }
        Err(e) => {
            log.err(
                Level::Warn,
                format!("Unable to load MIME database ({e}); continuing with empty MIME DB"),
            );
            MimeDb::default()
        }
    };
    let mime = Arc::new(RwLock::new(Arc::new(mime_db)));

    // Initialize TLS (fail-closed when explicit SSLListen/SSLPort or YINDLE_MTLS_REQUIRE cannot start!).
    let mtls_required = mtls_required_from_env()?;
    let (tls_handle, client_ca_active) = init_tls_with_info(&cfg, &server_root, &log)?;
    let has_tls = tls_handle.is_some();
    let tls = Arc::new(RwLock::new(tls_handle));

    // Connect system D-Bus notifier (degrades gracefully to no-op when bus absent).
    let dbus = Arc::new(Notifier::connect_system());

    // Bind systemd activated fds + configured listeners FIRST so DNS-SD receives
    // actual bound ports and per-listener TLS state (DN-03).
    let (bound, adopted_count) =
        bind_listeners_with_named_activated_counted(&cfg, has_tls, mtls_required, &log, activated)
            .await?;

    let active_tcp_snapshot: Vec<(SocketAddr, bool)> = bound
        .iter()
        .filter_map(|ln| match ln {
            BoundListener::Tcp { addr, ssl, .. } => Some((*addr, *ssl)),
            BoundListener::Unix { .. } => None,
        })
        .collect();

    // Start DNS-SD advertiser when Browsing + BrowseLocalProtocols dnssd enabled.
    let dnssd = Arc::new(RwLock::new(None));
    refresh_dnssd_for_listeners(
        &cfg,
        &server_root,
        &active_tcp_snapshot,
        has_tls,
        &registry,
        &dnssd,
        &log,
    );

    let httpd_cfg = Arc::new(RwLock::new(Arc::new(build_server_config(&cfg))));
    // BUG-80: `MaxClients` is enforced via atomic CAS on `metrics.active_clients`
    // against `cfg.cupsd.max_clients`; leave `clients_sem` as `None` in production.
    let clients_sem = Arc::new(RwLock::new(None));
    let configured_listeners = cfg.cupsd.listeners.clone();
    let cfg_lock = Arc::new(RwLock::new(Arc::new(cfg)));
    let root_lock = Arc::new(RwLock::new(server_root));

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
        SchedulerOptions {
            housekeeping_interval: rt_opts.housekeeping_interval,
            on_demand: rt_opts.on_demand || args.on_demand,
        },
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let state = Arc::new(DaemonState {
        cfg: cfg_lock,
        httpd_cfg,
        config_gen: Arc::new(AtomicU64::new(0)),
        registry,
        jobs,
        mime,
        subs,
        dnssd,
        tls,
        client_ca_active: Arc::new(AtomicBool::new(client_ca_active)),
        authenticator: default_authenticator_with_log(Arc::clone(&log)),
        auth_throttle: Arc::new(Mutex::new(AuthThrottle::new())),
        auth_limiter: Arc::new(AuthConcurrencyLimiter::new()),
        log: Arc::clone(&log),
        metrics,
        dbus: Arc::clone(&dbus),
        scheduler: Arc::clone(&scheduler),
        server_root: root_lock,
        clients_sem,
        host_clients: Arc::new(Mutex::new(HashMap::new())),
        clients_drained: Arc::new(Notify::new()),
        shutdown_tx: shutdown_tx.clone(),
        client_tasks: Arc::new(Mutex::new(Vec::new())),
    });

    let runtime_handle = tokio::runtime::Handle::current();
    let (idle_exit_tx, idle_exit_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    let mut bound_tcp = Vec::new();
    let mut bound_unix = Vec::new();
    let mut pool = ListenerPool {
        tcp: Vec::new(),
        unix: Vec::new(),
    };

    // Match non-activated bound TCP listeners back to their configured address
    // (preserving ephemeral port `0` specs so SIGHUP keeps unchanged listeners!).
    let mut unmatched_cfg_tcp: Vec<(SocketAddr, bool)> = configured_listeners
        .iter()
        .filter_map(|l| match l.addr {
            ListenAddr::Tcp(a) => Some((a, l.ssl)),
            ListenAddr::Unix(_) => None,
        })
        .collect();

    for (idx, ln) in bound.into_iter().enumerate() {
        let is_activated = idx < adopted_count;
        match ln {
            BoundListener::Tcp {
                listener,
                addr,
                ssl,
            } => {
                bound_tcp.push(addr);
                let config_addr = if is_activated {
                    addr
                } else if let Some(pos) = unmatched_cfg_tcp
                    .iter()
                    .position(|&(ca, c_ssl)| ca == addr && c_ssl == ssl)
                    .or_else(|| {
                        unmatched_cfg_tcp.iter().position(|&(ca, c_ssl)| {
                            ca.port() == 0 && ca.ip() == addr.ip() && c_ssl == ssl
                        })
                    })
                {
                    unmatched_cfg_tcp.remove(pos).0
                } else {
                    addr
                };
                let v6_only = query_v6_only(listener.as_raw_fd(), addr);
                let ssl_flag = Arc::new(AtomicBool::new(ssl));
                let (stop_tx, stop_rx) = watch::channel(false);
                let handle = runtime_handle.spawn(accept_tcp_loop_dynamic(
                    listener,
                    Arc::clone(&ssl_flag),
                    Arc::clone(&state),
                    stop_rx,
                ));
                pool.tcp.push(ActiveTcpListener {
                    config_addr,
                    bound_addr: addr,
                    v6_only,
                    ssl: ssl_flag,
                    activated: is_activated,
                    stop_tx,
                    handle,
                });
            }
            BoundListener::Unix { listener, path } => {
                let cfg_path = path.clone().unwrap_or_default();
                if let Some(p) = path {
                    bound_unix.push(p);
                }
                let canon_path =
                    std::fs::canonicalize(&cfg_path).unwrap_or_else(|_| cfg_path.clone());
                let (stop_tx, stop_rx) = watch::channel(false);
                let handle =
                    runtime_handle.spawn(accept_unix_loop(listener, Arc::clone(&state), stop_rx));
                pool.unix.push(ActiveUnixListener {
                    config_path: cfg_path,
                    canon_path,
                    activated: is_activated,
                    stop_tx,
                    handle,
                });
            }
        }
    }

    // Spawn event-driven async job scheduler loop.
    tasks.spawn(Arc::clone(&scheduler).run(shutdown_rx.clone(), Some(idle_exit_tx)));

    // Spawn systemd watchdog heartbeat task if `WATCHDOG_USEC` is set.
    let watchdog_usec = rt_opts.watchdog_usec.or_else(parse_watchdog_usec_env);
    if let Some(usec) = watchdog_usec.filter(|&u| u > 0) {
        let interval = Duration::from_micros((usec / 2).max(1_000));
        tasks.spawn(watchdog_loop(interval, shutdown_rx));
    }

    let listener_count = bound_tcp.len() + bound_unix.len();
    log.err(
        Level::Info,
        format!("cupsd {VERSION} ready on {listener_count} listener(s)"),
    );
    let _ = dbus.emit_server(ServerEventKind::Started, format!("cupsd {VERSION} started"));
    let _ = sys::sd_notify("READY=1");

    Ok(RunningDaemon {
        state,
        paths,
        bound_tcp,
        bound_unix,
        listeners: Mutex::new(pool),
        reload_lock: Mutex::new(()),
        runtime_handle,
        shutdown_tx,
        idle_exit_rx,
        tasks: Mutex::new(tasks),
        drain_timeout: rt_opts.drain_timeout,
        lock: daemon_lock,
    })
}

/// Run the full daemon with OS signal handlers (`SIGHUP`, `SIGTERM`, `SIGINT`)
/// plus on-demand `IdleExitTimeout` exit.
pub async fn run_daemon_with_signals(
    cfg: Config,
    args: CliArgs,
    paths: Paths,
    activated: Vec<OwnedFd>,
) -> std::process::ExitCode {
    let named = activated
        .into_iter()
        .map(|fd| ActivatedFd { fd, name: None })
        .collect();
    run_daemon_with_named_signals(cfg, args, paths, named).await
}

/// Like [`run_daemon_with_signals`], additionally carrying per-fd
/// `LISTEN_FDNAMES` provenance (CT-06).
pub async fn run_daemon_with_named_signals(
    cfg: Config,
    args: CliArgs,
    paths: Paths,
    activated: Vec<ActivatedFd>,
) -> std::process::ExitCode {
    let drain_secs = u64::try_from(cfg.cupsd.reload_timeout.clamp(1, 30)).unwrap_or(10);
    // BUG-82 + BUG-115: Only echo error logs to stderr in explicit foreground
    // mode (`-f` / `-F`); `LogManager::err` also suppresses duplicate echoes
    // when `ErrorLog stderr` or `syslog` already writes directly to stderr.
    let echo_stderr = args.foreground || args.foreground_no_detach;
    let rt_opts = DaemonRuntimeOptions {
        housekeeping_interval: Duration::from_secs(1),
        drain_timeout: Duration::from_secs(drain_secs),
        echo_stderr,
        on_demand: args.on_demand,
        watchdog_usec: None,
    };

    let daemon =
        match start_daemon_with_named_activated(cfg, &args, paths, rt_opts, activated).await {
            Ok(d) => Arc::new(d),
            Err(e) => {
                eprintln!("cupsd: startup failed: {e}");
                return std::process::ExitCode::from(1);
            }
        };

    let Ok(mut sigint) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
    else {
        eprintln!("cupsd: unable to register SIGINT handler");
        daemon.shutdown_inner().await;
        return std::process::ExitCode::from(1);
    };
    let Ok(mut sigterm) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    else {
        eprintln!("cupsd: unable to register SIGTERM handler");
        daemon.shutdown_inner().await;
        return std::process::ExitCode::from(1);
    };
    let Ok(mut sighup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
    else {
        eprintln!("cupsd: unable to register SIGHUP handler");
        daemon.shutdown_inner().await;
        return std::process::ExitCode::from(1);
    };

    let mut idle_rx = daemon.idle_exit_receiver();
    let mut reload_tasks: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
            _ = sighup.recv() => {
                // BUG-114: Offload synchronous SIGHUP reload I/O to Tokio's
                // blocking pool so the async signal/HTTP loop never stalls!
                let d = Arc::clone(&daemon);
                reload_tasks.spawn_blocking(move || {
                    let _ = d.reload();
                });
            }
            Some(_) = reload_tasks.join_next(), if !reload_tasks.is_empty() => {}
            res = idle_rx.changed() => {
                if res.is_ok() && *idle_rx.borrow() {
                    break;
                }
            }
        }
    }

    // Wait briefly for any in-flight SIGHUP reload before shutting down cleanly.
    while !reload_tasks.is_empty() {
        if tokio::time::timeout(Duration::from_secs(2), reload_tasks.join_next())
            .await
            .is_err()
        {
            break;
        }
    }

    daemon.shutdown_inner().await;
    std::process::ExitCode::SUCCESS
}

/// Resolved per-listener TCP endpoints for DNS-SD advertisement (DN-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnssdEndpoints {
    /// Bound plaintext HTTP/IPP port (if any).
    pub http_port: Option<u16>,
    /// Bound direct-TLS HTTPS/IPPS port (if any and TLS is initialized).
    pub tls_port: Option<u16>,
}

/// Compute actual per-listener HTTP and direct-TLS ports from bound TCP
/// listeners (preferring non-loopback addresses over loopback).
#[must_use]
pub fn resolve_dnssd_endpoints(
    active_tcp: &[(SocketAddr, bool)],
    tls_available: bool,
) -> DnssdEndpoints {
    let pick = |want_ssl: bool| -> Option<u16> {
        active_tcp
            .iter()
            .find(|(a, ssl)| *ssl == want_ssl && !a.ip().is_loopback())
            .or_else(|| active_tcp.iter().find(|(_, ssl)| *ssl == want_ssl))
            .map(|(a, _)| a.port())
    };
    DnssdEndpoints {
        http_port: pick(false),
        tls_port: if tls_available { pick(true) } else { None },
    }
}

/// Build both the [`AdvertiserConfig`] and explicit [`AdvertiserPorts`] honoring
/// actual per-listener HTTP and direct-TLS ports (DN-03): never advertises
/// `_ipps._tcp` / `https://` on a plaintext listener, nor `_ipp._tcp` on a
/// direct-TLS-only listener.
#[must_use]
pub fn build_dnssd_advertiser_plan(
    cfg: &Config,
    active_tcp: &[(SocketAddr, bool)],
    tls_available: bool,
) -> Option<(AdvertiserConfig, AdvertiserPorts)> {
    let enabled =
        cfg.cupsd.browsing && (cfg.cupsd.browse_local_protocols.0 & BrowseProtocols::DNSSD.0) != 0;
    if !enabled {
        return None;
    }
    let endpoints = resolve_dnssd_endpoints(active_tcp, tls_available);
    let norm = |p: u16| if p == 0 { 631 } else { p };
    let http_port = if cfg.cupsd.browse_ipps_only {
        None
    } else {
        endpoints.http_port.map(norm)
    };
    let tls_port = endpoints.tls_port.map(norm);
    if http_port.is_none() && tls_port.is_none() {
        return None;
    }
    let primary_port = tls_port.or(http_port).unwrap_or(631);
    let advertise_tls = tls_port.is_some();
    let ipps_only = cfg.cupsd.browse_ipps_only || http_port.is_none();

    let host = cfg
        .cupsd
        .dnssd_host_name
        .clone()
        .unwrap_or_else(local_hostname);
    let computer = cfg
        .cupsd
        .dnssd_computer_name
        .clone()
        .unwrap_or_else(local_hostname);
    let subtypes = dnssd::parse_subtypes(cfg.cupsd.dnssd_subtypes.as_deref());

    Some((
        AdvertiserConfig {
            host,
            computer,
            port: primary_port,
            tls: advertise_tls,
            browse_web_if: cfg.cupsd.browse_web_if,
            browse_ipps_only: ipps_only,
            subtypes,
        },
        AdvertiserPorts {
            http_port,
            tls_port,
        },
    ))
}

/// Build an [`AdvertiserConfig`] honoring actual per-listener ports and TLS
/// flags (DN-03).
#[must_use]
pub fn build_dnssd_advertiser_config(
    cfg: &Config,
    active_tcp: &[(SocketAddr, bool)],
    tls_available: bool,
) -> Option<AdvertiserConfig> {
    build_dnssd_advertiser_plan(cfg, active_tcp, tls_available).map(|(c, _)| c)
}

/// Start, reload, or stop the DNS-SD [`Advertiser`] using the configured TCP
/// listeners (backward-compatible wrapper around [`refresh_dnssd_for_listeners`]).
pub fn refresh_dnssd(
    cfg: &Config,
    server_root: &Path,
    has_tls: bool,
    registry: &RwLock<Registry>,
    dnssd_slot: &RwLock<Option<Advertiser>>,
    log: &LogManager,
) {
    let cfg_tcp: Vec<(SocketAddr, bool)> = cfg
        .cupsd
        .listeners
        .iter()
        .filter_map(|l| match l.addr {
            ListenAddr::Tcp(a) => Some((a, l.ssl)),
            ListenAddr::Unix(_) => None,
        })
        .collect();
    refresh_dnssd_for_listeners(
        cfg,
        server_root,
        &cfg_tcp,
        has_tls,
        registry,
        dnssd_slot,
        log,
    );
}

/// Start, reload, or stop the DNS-SD [`Advertiser`] honoring `Browsing`,
/// `BrowseLocalProtocols`, `BrowseWebIF`, `BrowseIPPSOnly`, `BrowseDNSSDSubTypes`,
/// real PPD PDL formats, and actual per-listener TCP/TLS endpoints (DN-03).
pub fn refresh_dnssd_for_listeners(
    cfg: &Config,
    server_root: &Path,
    active_tcp: &[(SocketAddr, bool)],
    tls_available: bool,
    registry: &RwLock<Registry>,
    dnssd_slot: &RwLock<Option<Advertiser>>,
    log: &LogManager,
) {
    // Shut down any prior advertiser before applying updated config.
    if let Some(old) = dnssd_slot
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
    {
        old.shutdown();
    }

    let Some((adv_cfg, adv_ports)) = build_dnssd_advertiser_plan(cfg, active_tcp, tls_available)
    else {
        return;
    };
    let host = adv_cfg.host.clone();

    match Advertiser::start_with_ports(adv_cfg, adv_ports) {
        Ok(mut adv) => {
            let shared_printers: Vec<SharedPrinter> = {
                let reg = registry
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                reg.printers
                    .values()
                    .filter(|p| p.shared)
                    .map(|p| build_shared_printer(p, server_root))
                    .collect()
            };
            let count = shared_printers.len();
            for sp in &shared_printers {
                let _ = adv.publish(sp);
            }
            log.err(
                Level::Info,
                format!("DNS-SD advertising {count} shared printer(s) on {host}"),
            );
            *dnssd_slot
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(adv);
        }
        Err(e) => {
            log.err(
                Level::Warn,
                format!("DNS-SD unavailable ({e}); sharing disabled"),
            );
        }
    }
}

/// Build a [`SharedPrinter`] descriptor resolving real PPD PDL formats when present.
#[must_use]
pub fn build_shared_printer(p: &Printer, server_root: &Path) -> SharedPrinter {
    let ppd_path = server_root.join("ppd").join(format!("{}.ppd", p.name));
    let pdl = std::fs::read_to_string(&ppd_path)
        .ok()
        .map(|text| ops::parse_ppd_capabilities(&text))
        .filter(|caps| !caps.filter_formats.is_empty())
        .map_or_else(
            || dnssd::DEFAULT_PDL.to_string(),
            |caps| caps.filter_formats.join(","),
        );
    #[allow(clippy::cast_sign_loss)]
    SharedPrinter {
        name: p.name.clone(),
        info: p.info.clone().unwrap_or_default(),
        make_model: p.make_model.clone().unwrap_or_default(),
        location: p.location.clone().unwrap_or_default(),
        pdl,
        printer_type: p.ptype as u32,
        printer_state: p.state,
        uuid: p.uuid.clone(),
        is_class: p.ptype & ptype::CLASS != 0,
        is_fax: p.ptype & ptype::FAX != 0,
    }
}

fn parse_watchdog_usec_env() -> Option<u64> {
    std::env::var("WATCHDOG_USEC")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&u| u > 0)
}

async fn watchdog_loop(interval: Duration, mut shutdown_rx: watch::Receiver<bool>) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let _ = sys::sd_notify("WATCHDOG=1");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
        let p = root.join(format!("yl-{}-{short_tag}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn write_test_tree(base: &Path, extra_cupsd: &str) -> Paths {
        let etc = base.join("etc");
        let spool = base.join("spool");
        let cache = base.join("cache");
        let logs = base.join("logs");
        let run = base.join("run");
        let data = base.join("data");
        let doc = base.join("doc-root");
        for d in [&etc, &spool, &cache, &logs, &run, &data.join("mime"), &doc] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            data.join("mime").join("mime.types"),
            "text/plain txt\napplication/octet-stream\n",
        )
        .unwrap();
        std::fs::write(
            data.join("mime").join("mime.convs"),
            "application/octet-stream application/vnd.cups-raw 0 -\n",
        )
        .unwrap();
        std::fs::write(
            etc.join("cups-files.conf"),
            format!(
                "ServerRoot {}\nRequestRoot {}\nCacheDir {}\nStateDir {}\nDataDir {}\nDocumentRoot {}\nErrorLog {}\nAccessLog {}\nPageLog {}\nFileDevice Yes\nPrintcap {}\n",
                etc.display(),
                spool.display(),
                cache.display(),
                run.display(),
                data.display(),
                doc.display(),
                logs.join("error_log").display(),
                logs.join("access_log").display(),
                logs.join("page_log").display(),
                run.join("printcap").display(),
            ),
        )
        .unwrap();
        std::fs::write(
            etc.join("cupsd.conf"),
            format!(
                "LogLevel info\nListen 127.0.0.1:0\nListen {}\nBrowsing No\nWebInterface Yes\n{extra_cupsd}\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n  Allow from ::1\n</Location>\n",
                run.join("cups.sock").display(),
            ),
        )
        .unwrap();
        Paths {
            server_root: etc.clone(),
            cupsd_conf: etc.join("cupsd.conf"),
            cups_files_conf: etc.join("cups-files.conf"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_daemon_startup_reload_dns_rebinding_block_and_graceful_shutdown() {
        let base = tmp_dir("live");
        let paths = write_test_tree(&base, "FilterLimit 100");
        let loaded = cups_config::load(&paths);
        assert!(loaded.ok);

        // Seed a crashed Processing job so startup crash recovery requeues it!
        let mut crashed = job::Job::new(1, "q1", "alice");
        crashed.state = job::JobState::Processing;
        crashed.save(&base.join("spool")).unwrap();

        let daemon = start_daemon(
            loaded.config,
            &CliArgs::default(),
            paths.clone(),
            DaemonRuntimeOptions {
                housekeeping_interval: Duration::from_millis(50),
                drain_timeout: Duration::from_millis(500),
                echo_stderr: false,
                on_demand: false,
                watchdog_usec: Some(40_000),
            },
        )
        .await
        .unwrap();

        assert_eq!(daemon.bound_tcp_addrs().len(), 1);
        assert_eq!(daemon.bound_unix_paths().len(), 1);
        let addr = daemon.bound_tcp_addrs()[0];

        // Verify crash recovery requeued job #1 to Pending!
        assert_eq!(
            daemon.state.jobs.read().unwrap().get(1).unwrap().state,
            job::JobState::Pending
        );

        // 1. Live HTTP GET /healthz & /metrics
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            format!(
                "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                addr.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("\"status\":\"ok\""));

        // 2. DNS rebinding blocked (`Host: evil.attacker.example` -> 400 Bad Request!)
        let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s2.write_all(
            b"GET /healthz HTTP/1.1\r\nHost: evil.attacker.example\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 400 Bad Request"));

        // 3. Live Unix socket GET /readyz
        let mut us = tokio::net::UnixStream::connect(&daemon.bound_unix_paths()[0])
            .await
            .unwrap();
        us.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut uresp = String::new();
        us.read_to_string(&mut uresp).await.unwrap();
        assert!(uresp.starts_with("HTTP/1.1 200 OK"));
        assert!(uresp.contains("\"status\":\"ready\""));

        // 4. Hot-reload (`SIGHUP`) updates FilterLimit live without dropping listener!
        std::fs::write(
            &paths.cupsd_conf,
            "LogLevel info\nListen 127.0.0.1:0\nBrowsing No\nFilterLimit 420\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n",
        )
        .unwrap();
        daemon.reload().unwrap();
        assert_eq!(daemon.state.metrics.filter_limit(), 420);

        // Invalid config on SIGHUP fails cleanly while keeping old config intact!
        let _ = std::fs::remove_file(&paths.cupsd_conf);
        assert!(daemon.reload().is_err());
        assert_eq!(daemon.state.metrics.filter_limit(), 420);

        // 5. Graceful shutdown flushes state cleanly
        daemon.shutdown().await;
        assert!(base.join("etc").join("printers.conf").is_file());
        assert!(base.join("etc").join("classes.conf").is_file());
        assert!(base.join("etc").join("subscriptions.conf").is_file());
        assert!(base.join("cache").join("job.cache").is_file());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn on_demand_idle_exit_timeout_triggers_clean_exit() {
        let base = tmp_dir("idle");
        let paths = write_test_tree(&base, "IdleExitTimeout 1");
        let loaded = cups_config::load(&paths);
        assert!(loaded.ok);

        let daemon = start_daemon(
            loaded.config,
            &CliArgs {
                on_demand: true,
                ..CliArgs::default()
            },
            paths,
            DaemonRuntimeOptions {
                housekeeping_interval: Duration::from_millis(100),
                drain_timeout: Duration::from_millis(300),
                echo_stderr: false,
                on_demand: true,
                watchdog_usec: None,
            },
        )
        .await
        .unwrap();

        let mut idle_rx = daemon.idle_exit_receiver();
        let fired = tokio::time::timeout(Duration::from_secs(3), idle_rx.changed()).await;
        assert!(fired.is_ok());
        assert!(*idle_rx.borrow());

        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_degraded_paths_drain_timeout_and_corrupt_state_files() {
        let base = tmp_dir("degraded");
        let paths = write_test_tree(&base, "");
        // Corrupt persisted state: startup must log & continue.
        std::fs::write(
            base.join("etc").join("printers.conf"),
            "<Printer good>\nDeviceURI socket://192.0.2.1\nBogusDirective 1\n</Printer>\nGarbage line\n",
        )
        .unwrap();
        std::fs::create_dir_all(base.join("etc").join("classes.conf")).unwrap();
        std::fs::write(
            base.join("etc").join("subscriptions.conf"),
            "<Subscription 1>\nNotAThing x\n</Subscription>\njunk\n",
        )
        .unwrap();
        // Remove all MIME sources: startup continues with an empty MIME DB.
        let _ = std::fs::remove_dir_all(base.join("data"));

        let loaded = cups_config::load(&paths);
        assert!(loaded.ok);
        let daemon = start_daemon(
            loaded.config,
            &CliArgs::default(),
            paths.clone(),
            DaemonRuntimeOptions {
                housekeeping_interval: Duration::from_millis(50),
                drain_timeout: Duration::from_millis(200),
                echo_stderr: false,
                on_demand: false,
                watchdog_usec: Some(0),
            },
        )
        .await
        .unwrap();
        let tls = daemon.state.current_tls();
        assert!(tls.is_some());

        // Corrupt the TLS identity: SCHED-04 requires reload() to return Err,
        // retain the previous active TLS certificates, and NOT claim success!
        let ssl_dir = base.join("etc").join("ssl");
        let orig_crt = std::fs::read(ssl_dir.join("server.crt")).unwrap();
        let orig_key = std::fs::read(ssl_dir.join("server.key")).unwrap();
        for f in ["server.crt", "server.key"] {
            std::fs::write(ssl_dir.join(f), b"not a pem").unwrap();
        }
        let files_conf = std::fs::read_to_string(&paths.cups_files_conf).unwrap();
        let blocker = base.join("blocker");
        std::fs::write(&blocker, b"file").unwrap();
        std::fs::write(
            &paths.cups_files_conf,
            files_conf.replace(
                &format!("ErrorLog {}", base.join("logs").join("error_log").display()),
                &format!("ErrorLog {}", blocker.join("error_log").display()),
            ) + "CreateSelfSignedCerts No\n",
        )
        .unwrap();
        let conf = std::fs::read_to_string(&paths.cupsd_conf).unwrap();
        std::fs::write(
            &paths.cupsd_conf,
            conf.replace("LogLevel info", "LogLevel debug\nFilterLimit 77"),
        )
        .unwrap();
        assert!(daemon.reload().is_err());
        assert_eq!(daemon.state.metrics.filter_limit(), 0);
        assert!(daemon.state.current_tls().is_some());

        // Restore valid TLS identity (still keeping broken ErrorLog path): non-fatal
        // log reopen warning still applies the new config cleanly!
        std::fs::write(ssl_dir.join("server.crt"), &orig_crt).unwrap();
        std::fs::write(ssl_dir.join("server.key"), &orig_key).unwrap();
        daemon.reload().unwrap();
        assert_eq!(daemon.state.metrics.filter_limit(), 77);
        assert!(daemon.state.current_tls().is_some());

        // Hold an idle client open so shutdown hits the bounded drain timeout.
        let addr = daemon.bound_tcp_addrs()[0];
        let idle = tokio::net::TcpStream::connect(addr).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while daemon.state.metrics.active_clients() == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(daemon.state.metrics.active_clients() > 0);
        let started = Instant::now();
        daemon.shutdown().await;
        assert!(started.elapsed() < Duration::from_secs(10));
        drop(idle);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dnssd_refresh_shared_printer_pdl_and_shutdown() {
        let base = tmp_dir("dnssd");
        let paths = write_test_tree(&base, "");
        let mut cfg = cups_config::load(&paths).config;
        let log = LogManager::new(&cfg, cups_log::LogFormat::Text, false);
        let server_root = base.join("etc");

        let mut reg = Registry::default();
        let mut p = Printer::new("shared1", "socket://192.0.2.1:9100");
        p.shared = true;
        p.info = Some("Front desk".into());
        reg.printers.insert("shared1".into(), p.clone());
        let registry = RwLock::new(reg);
        let slot: RwLock<Option<Advertiser>> = RwLock::new(None);

        // Disabled browsing never starts an advertiser.
        cfg.cupsd.browsing = false;
        refresh_dnssd(&cfg, &server_root, false, &registry, &slot, &log);
        assert!(slot.read().unwrap().is_none());

        // Enabled browsing (dnssd protocol) starts (or degrades cleanly if mDNS unavailable).
        cfg.cupsd.browsing = true;
        cfg.cupsd.browse_local_protocols = BrowseProtocols::DNSSD;
        cfg.cupsd.dnssd_host_name = Some("pw-test".into());
        refresh_dnssd(&cfg, &server_root, true, &registry, &slot, &log);
        // Refresh again replaces (shuts down) any previous advertiser.
        refresh_dnssd(&cfg, &server_root, true, &registry, &slot, &log);
        if let Some(adv) = slot.write().unwrap().take() {
            adv.shutdown();
        }

        // Real PPD PDLs are advertised when a queue PPD exists.
        let generic = build_shared_printer(&p, &server_root);
        assert_eq!(generic.pdl, dnssd::DEFAULT_PDL);
        std::fs::create_dir_all(server_root.join("ppd")).unwrap();
        std::fs::write(
            server_root.join("ppd").join("shared1.ppd"),
            "*PPD-Adobe: \"4.3\"\n*cupsFilter2: \"application/pdf application/vnd.cups-pdf 0 -\"\n*cupsFilter2: \"image/urf application/vnd.cups-raster 0 -\"\n",
        )
        .unwrap();
        let rich = build_shared_printer(&p, &server_root);
        assert_eq!(rich.name, "shared1");
        assert_eq!(rich.info, "Front desk");
        assert!(!rich.is_class);

        // A live daemon with browsing enabled deregisters DNS-SD on shutdown.
        let conf = std::fs::read_to_string(&paths.cupsd_conf).unwrap();
        std::fs::write(
            &paths.cupsd_conf,
            conf.replace("Browsing No", "Browsing Yes\nBrowseLocalProtocols dnssd"),
        )
        .unwrap();
        let loaded = cups_config::load(&paths);
        let daemon = start_daemon(
            loaded.config,
            &CliArgs::default(),
            paths,
            DaemonRuntimeOptions {
                echo_stderr: false,
                drain_timeout: Duration::from_millis(200),
                ..DaemonRuntimeOptions::default()
            },
        )
        .await
        .unwrap();
        daemon.shutdown().await;
        assert!(parse_watchdog_usec_env().is_none() || std::env::var("WATCHDOG_USEC").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    async fn try_tls_handshake_leaf(
        addr: SocketAddr,
        trusted_cert_pem: &[u8],
        server_name: &str,
    ) -> io::Result<Vec<u8>> {
        use tokio_rustls::rustls::pki_types::pem::PemObject;
        use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
        use tokio_rustls::rustls::{ClientConfig, RootCertStore};

        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(trusted_cert_pem) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        let sn = ServerName::try_from(server_name.to_string()).unwrap();
        let tls = connector.connect(sn, tcp).await?;
        Ok(tls.get_ref().1.peer_certificates().unwrap()[0]
            .as_ref()
            .to_vec())
    }

    fn write_keychain_files_conf(base: &Path, keychain: &Path, create_self_signed: &str) {
        let etc = base.join("etc");
        let logs = base.join("logs");
        let run = base.join("run");
        std::fs::write(
            etc.join("cups-files.conf"),
            format!(
                "ServerRoot {}\nServerKeychain {}\nCreateSelfSignedCerts {create_self_signed}\nRequestRoot {}\nCacheDir {}\nStateDir {}\nDataDir {}\nDocumentRoot {}\nErrorLog {}\nAccessLog {}\nPageLog {}\nFileDevice No\nPrintcap {}\n",
                etc.display(),
                keychain.display(),
                base.join("spool").display(),
                base.join("cache").display(),
                run.display(),
                base.join("data").display(),
                base.join("doc-root").display(),
                logs.join("error_log").display(),
                logs.join("access_log").display(),
                logs.join("page_log").display(),
                run.join("printcap").display(),
            ),
        )
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sighup_reload_changing_server_keychain_updates_served_certificate() {
        let base = tmp_dir("keychain-reload");
        let ssl1 = base.join("ssl1");
        let ssl2 = base.join("ssl2");
        let ssl_bad = base.join("ssl_bad");
        std::fs::create_dir_all(&ssl_bad).unwrap();

        let id1 = cups_tls::load_or_create(&ssl1, "localhost").unwrap();
        let id2 = cups_tls::load_or_create(&ssl2, "localhost").unwrap();
        let pem1 = std::fs::read(ssl1.join("server.crt")).unwrap();
        let pem2 = std::fs::read(ssl2.join("server.crt")).unwrap();
        let expected_der1 = id1.certs()[0].as_ref().to_vec();
        let expected_der2 = id2.certs()[0].as_ref().to_vec();
        assert_ne!(expected_der1, expected_der2);

        let paths = write_test_tree(&base, "");
        write_keychain_files_conf(&base, &ssl1, "No");
        std::fs::write(
            &paths.cupsd_conf,
            "LogLevel info\nSSLListen 127.0.0.1:0\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n",
        )
        .unwrap();

        let loaded = cups_config::load(&paths);
        assert!(loaded.ok);

        let daemon = start_daemon(
            loaded.config,
            &CliArgs::default(),
            paths,
            DaemonRuntimeOptions {
                housekeeping_interval: Duration::from_millis(50),
                drain_timeout: Duration::from_millis(300),
                echo_stderr: false,
                on_demand: false,
                watchdog_usec: None,
            },
        )
        .await
        .unwrap();

        let addr = daemon.bound_tcp_addrs()[0];
        let served1 = try_tls_handshake_leaf(addr, &pem1, "localhost")
            .await
            .unwrap();
        assert_eq!(served1, expected_der1);
        assert!(try_tls_handshake_leaf(addr, &pem2, "localhost")
            .await
            .is_err());

        // Point ServerKeychain at ssl2 and SIGHUP reload -> served cert must switch to ssl2.
        write_keychain_files_conf(&base, &ssl2, "No");
        daemon.reload().unwrap();
        let served2 = try_tls_handshake_leaf(addr, &pem2, "localhost")
            .await
            .unwrap();
        assert_ne!(served2, served1);
        assert_eq!(served2, expected_der2);
        assert!(try_tls_handshake_leaf(addr, &pem1, "localhost")
            .await
            .is_err());

        // Point ServerKeychain at empty ssl_bad with CreateSelfSignedCerts No ->
        // SCHED-04: reload MUST return Err while keeping previous cert active!
        write_keychain_files_conf(&base, &ssl_bad, "No");
        assert!(daemon.reload().is_err());
        let served_after_err = try_tls_handshake_leaf(addr, &pem2, "localhost")
            .await
            .unwrap();
        assert_eq!(served_after_err, expected_der2);

        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }

    fn free_tcp_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sched01_sighup_reconciles_added_removed_and_ssl_toggled_listeners() {
        let base = tmp_dir("sched01_rebind");
        let paths = write_test_tree(&base, "");
        let p1 = free_tcp_port();
        let p2 = free_tcp_port();
        let sock2 = base.join("run").join("cups2.sock");
        std::fs::write(
            &paths.cupsd_conf,
            format!(
                "LogLevel info\nServerName localhost\nListen 127.0.0.1:{p1}\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n"
            ),
        )
        .unwrap();

        let loaded = cups_config::load(&paths);
        assert!(loaded.ok);
        let daemon = start_daemon(
            loaded.config,
            &CliArgs::default(),
            paths.clone(),
            DaemonRuntimeOptions {
                housekeeping_interval: Duration::from_millis(50),
                drain_timeout: Duration::from_millis(300),
                echo_stderr: false,
                on_demand: false,
                watchdog_usec: None,
            },
        )
        .await
        .unwrap();
        let pem = std::fs::read(base.join("etc").join("ssl").join("server.crt")).unwrap();
        let addr1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
        let addr2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();

        // 1. Initially p1 is plaintext; p2 is not listening.
        let mut s = tokio::net::TcpStream::connect(addr1).await.unwrap();
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

        // 2. SIGHUP adds `SSLListen 127.0.0.1:p2` + Unix socket `sock2` while keeping `p1`!
        std::fs::write(
            &paths.cupsd_conf,
            format!(
                "LogLevel info\nServerName localhost\nListen 127.0.0.1:{p1}\nSSLListen 127.0.0.1:{p2}\nListen {}\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n",
                sock2.display()
            ),
        )
        .unwrap();
        daemon.reload().unwrap();
        assert_eq!(daemon.active_tcp_listeners().len(), 2);
        assert_eq!(daemon.active_unix_paths(), vec![sock2.clone()]);
        assert!(try_tls_handshake_leaf(addr2, &pem, "localhost")
            .await
            .is_ok());

        // 3. SIGHUP toggles `p1` from plaintext to `SSLListen`, removes `p2` and `sock2`!
        std::fs::write(
            &paths.cupsd_conf,
            format!(
                "LogLevel info\nServerName localhost\nSSLListen 127.0.0.1:{p1}\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n"
            ),
        )
        .unwrap();
        daemon.reload().unwrap();
        assert_eq!(daemon.active_tcp_listeners(), vec![(addr1, true)]);
        assert_eq!(daemon.active_unix_paths(), Vec::<PathBuf>::new());
        assert!(try_tls_handshake_leaf(addr1, &pem, "localhost")
            .await
            .is_ok());
        // Removed listener p2 stops accepting new connections.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(tokio::net::TcpStream::connect(addr2).await.is_err());

        // 4. SIGHUP with an unbindable listener fails cleanly and preserves active `p1`!
        std::fs::write(
            &paths.cupsd_conf,
            "LogLevel info\nServerName localhost\nListen 192.0.2.1:9\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n",
        )
        .unwrap();
        assert!(daemon.reload().is_err());
        assert_eq!(daemon.active_tcp_listeners(), vec![(addr1, true)]);
        assert!(try_tls_handshake_leaf(addr1, &pem, "localhost")
            .await
            .is_ok());

        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ct07_ct03_sched04_reload_propagates_init_tls_and_client_ca_failures() {
        // Part A (CT-07 + SCHED-04): daemon starts with no TLS (`CreateSelfSignedCerts No`),
        // then SIGHUP adds `SSLListen` -> reload MUST return Err and NOT log "reload complete"!
        let base_a = tmp_dir("ct07_reload");
        let paths_a = write_test_tree(&base_a, "");
        let fc = std::fs::read_to_string(&paths_a.cups_files_conf).unwrap();
        std::fs::write(
            &paths_a.cups_files_conf,
            format!("{fc}CreateSelfSignedCerts No\n"),
        )
        .unwrap();
        let loaded_a = cups_config::load(&paths_a);
        assert!(loaded_a.ok);
        let daemon_a = start_daemon(
            loaded_a.config,
            &CliArgs::default(),
            paths_a.clone(),
            DaemonRuntimeOptions {
                echo_stderr: false,
                drain_timeout: Duration::from_millis(200),
                ..DaemonRuntimeOptions::default()
            },
        )
        .await
        .unwrap();
        assert!(daemon_a.state.current_tls().is_none());

        std::fs::write(
            &paths_a.cupsd_conf,
            "LogLevel info\nSSLListen 127.0.0.1:0\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n",
        )
        .unwrap();
        assert!(daemon_a.reload().is_err());
        let err_log_a = std::fs::read_to_string(base_a.join("logs").join("error_log")).unwrap();
        assert!(
            !err_log_a.contains("Configuration reload complete."),
            "failed TLS reload must not log reload complete: {err_log_a}"
        );
        daemon_a.shutdown().await;
        let _ = std::fs::remove_dir_all(&base_a);

        // Part B (CT-03 + SCHED-04): daemon starts with valid `client-ca.pem` active;
        // corrupting or deleting `client-ca.pem` on SIGHUP MUST fail reload and retain
        // active client-CA state rather than silently downgrading to ClientAuth::None!
        let base_b = tmp_dir("ct03_reload");
        let paths_b = write_test_tree(&base_b, "");
        let ssl_dir = base_b.join("etc").join("ssl");
        let _ = cups_tls::load_or_create(&ssl_dir, "localhost").unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec!["test-client-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let ca_pem = ca_params.self_signed(&ca_kp).unwrap().pem().into_bytes();
        std::fs::write(ssl_dir.join("client-ca.pem"), &ca_pem).unwrap();

        let loaded_b = cups_config::load(&paths_b);
        assert!(loaded_b.ok);
        let daemon_b = start_daemon(
            loaded_b.config,
            &CliArgs::default(),
            paths_b,
            DaemonRuntimeOptions {
                echo_stderr: false,
                drain_timeout: Duration::from_millis(200),
                ..DaemonRuntimeOptions::default()
            },
        )
        .await
        .unwrap();
        assert!(daemon_b.state.client_ca_active.load(Ordering::Acquire));

        // Corrupt client-ca.pem -> reload fails and keeps client_ca_active == true!
        std::fs::write(ssl_dir.join("client-ca.pem"), b"corrupt").unwrap();
        assert!(daemon_b.reload().is_err());
        assert!(daemon_b.state.client_ca_active.load(Ordering::Acquire));

        // Delete client-ca.pem mid-rotation -> reload fails and keeps client_ca_active == true!
        std::fs::remove_file(ssl_dir.join("client-ca.pem")).unwrap();
        assert!(daemon_b.reload().is_err());
        assert!(daemon_b.state.client_ca_active.load(Ordering::Acquire));

        // Restore valid client-ca.pem -> reload succeeds!
        std::fs::write(ssl_dir.join("client-ca.pem"), &ca_pem).unwrap();
        daemon_b.reload().unwrap();
        assert!(daemon_b.state.client_ca_active.load(Ordering::Acquire));

        daemon_b.shutdown().await;
        let _ = std::fs::remove_dir_all(&base_b);
    }

    #[test]
    fn dn03_dnssd_endpoints_track_per_listener_tls_and_ports() {
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.cupsd.browsing = true;
        cfg.cupsd.browse_local_protocols = BrowseProtocols::DNSSD;
        cfg.cupsd.dnssd_host_name = Some("print.local".into());

        // 1. Plaintext-only listener with global TLS handle (RFC 2817): MUST NOT advertise tls=true!
        let plain_only = vec![("127.0.0.1:8631".parse().unwrap(), false)];
        let ep1 = resolve_dnssd_endpoints(&plain_only, true);
        assert_eq!(ep1.http_port, Some(8631));
        assert_eq!(ep1.tls_port, None);
        let adv1 = build_dnssd_advertiser_config(&cfg, &plain_only, true).unwrap();
        assert_eq!(adv1.port, 8631);
        assert!(!adv1.tls);
        assert!(!adv1.browse_ipps_only);

        // 2. Plaintext port 8631 + SSLListen port 8443: AdvertiserPorts carries BOTH real
        //    per-listener ports (http_port=8631, tls_port=8443) so `_ipp._tcp` uses 8631 and
        //    `_ipps._tcp` / `https://` uses 8443!
        let mixed = vec![
            ("127.0.0.1:8631".parse().unwrap(), false),
            ("0.0.0.0:8443".parse().unwrap(), true),
        ];
        let ep2 = resolve_dnssd_endpoints(&mixed, true);
        assert_eq!(ep2.http_port, Some(8631));
        assert_eq!(ep2.tls_port, Some(8443));
        let (adv2, ports2) = build_dnssd_advertiser_plan(&cfg, &mixed, true).unwrap();
        assert_eq!(ports2.http_port, Some(8631));
        assert_eq!(ports2.tls_port, Some(8443));
        assert_eq!(adv2.port, 8443);
        assert!(adv2.tls);
        assert!(!adv2.browse_ipps_only);
        if let Ok(adv_live) = Advertiser::start_with_ports(adv2, ports2) {
            assert_eq!(adv_live.http_port(), Some(8631));
            assert_eq!(adv_live.tls_port(), Some(8443));
            let sp = SharedPrinter {
                name: "laser".into(),
                info: "Laser".into(),
                location: "Desk".into(),
                make_model: "PCL".into(),
                ..SharedPrinter::default()
            };
            let txt_http = adv_live.build_txt_record(&sp, false, None);
            let txt_https = adv_live.build_txt_record(&sp, true, None);
            assert!(
                txt_http["adminurl"].contains(":8631/"),
                "{}",
                txt_http["adminurl"]
            );
            assert!(
                txt_https["adminurl"].starts_with("https://")
                    && txt_https["adminurl"].contains(":8443/"),
                "{}",
                txt_https["adminurl"]
            );
            adv_live.shutdown();
        }

        // 3. BrowseIPPSOnly with plaintext-only listener -> None (never advertises _ipps on plain port).
        cfg.cupsd.browse_ipps_only = true;
        assert!(build_dnssd_advertiser_config(&cfg, &plain_only, true).is_none());
        let (adv_ipps, ports_ipps) = build_dnssd_advertiser_plan(&cfg, &mixed, true).unwrap();
        assert_eq!(ports_ipps.http_port, None);
        assert_eq!(ports_ipps.tls_port, Some(8443));
        assert_eq!(adv_ipps.port, 8443);
        assert!(adv_ipps.tls);
        assert!(adv_ipps.browse_ipps_only);

        // 4. Unix-socket-only (no TCP listeners) -> None.
        cfg.cupsd.browse_ipps_only = false;
        assert!(build_dnssd_advertiser_config(&cfg, &[], true).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sched06_daemon_lock_blocks_duplicate_instance_and_reclaims_stale_pid() {
        let base = tmp_dir("sched06_lock");
        let paths = write_test_tree(&base, "");
        let loaded = cups_config::load(&paths);
        assert!(loaded.ok);

        // 1. Stale lockfile with dead PID is reclaimed cleanly at startup.
        let lock_file = base.join("run").join("cupsd.lock");
        std::fs::write(&lock_file, "99999999\n").unwrap();

        let daemon1 = start_daemon(
            loaded.config.clone(),
            &CliArgs::default(),
            paths.clone(),
            DaemonRuntimeOptions {
                echo_stderr: false,
                drain_timeout: Duration::from_millis(200),
                ..DaemonRuntimeOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(daemon1.lock_path(), lock_file);
        assert!(lock_file.is_file());

        // 2. Second concurrent daemon on the same StateDir/ServerRoot MUST fail with AddrInUse!
        let dup_err = start_daemon(
            loaded.config,
            &CliArgs::default(),
            paths,
            DaemonRuntimeOptions {
                echo_stderr: false,
                drain_timeout: Duration::from_millis(200),
                ..DaemonRuntimeOptions::default()
            },
        )
        .await
        .err()
        .unwrap();
        assert_eq!(dup_err.kind(), io::ErrorKind::AddrInUse);

        // 3. Shutdown releases and removes the lockfile cleanly.
        daemon1.shutdown().await;
        assert!(!lock_file.exists());

        // 4. Symlink lockfile is rejected without unlinking target; unreadable PID fails closed.
        let target = base.join("keep.txt");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, &lock_file).unwrap();
        let sym_err = DaemonLock::acquire(&base.join("run")).err().unwrap();
        assert_eq!(sym_err.kind(), io::ErrorKind::InvalidInput);
        assert!(target.exists());
        std::fs::remove_file(&lock_file).unwrap();

        // BUG-23: Corrupt, 0-byte, or container PID-1 lockfiles WITHOUT an active
        // kernel flock MUST be reclaimed cleanly instead of bricking startup!
        std::fs::write(&lock_file, "not-a-pid\n").unwrap();
        let reclaimed_corrupt = DaemonLock::acquire(&base.join("run")).unwrap();
        drop(reclaimed_corrupt);

        std::fs::write(&lock_file, "").unwrap();
        let reclaimed_empty = DaemonLock::acquire(&base.join("run")).unwrap();
        drop(reclaimed_empty);

        std::fs::write(&lock_file, "1\n").unwrap();
        let reclaimed_pid1 = DaemonLock::acquire(&base.join("run")).unwrap();
        drop(reclaimed_pid1);

        // 4b. Active kernel flock blocks acquisition EVEN if the lockfile contains a dead PID!
        std::fs::write(&lock_file, "99999999\n").unwrap();
        let held = std::fs::File::open(&lock_file).unwrap();
        assert!(sys::try_lock_exclusive(&held).unwrap());
        let flock_err = DaemonLock::acquire(&base.join("run")).err().unwrap();
        assert_eq!(flock_err.kind(), io::ErrorKind::AddrInUse);
        assert!(lock_file.exists());
        drop(held);
        // Once the flock is released, stale dead PID is reclaimed cleanly.
        let reclaimed = DaemonLock::acquire(&base.join("run")).unwrap();
        drop(reclaimed);

        // 5. Skipped unsupported activated fd (`/dev/null`) must NOT mislabel a
        //    subsequent config-bound listener as activated (SIGHUP keeps ephemeral
        //    TCP listener and removes/unlinks removed config Unix socket).
        let _ = std::fs::remove_file(&lock_file);
        let base2 = tmp_dir("skipped_act_fd");
        let paths2 = write_test_tree(&base2, "");
        let loaded2 = cups_config::load(&paths2);
        assert!(loaded2.ok);
        let devnull = std::fs::File::open("/dev/null").unwrap();
        let daemon2 = start_daemon_with_activated(
            loaded2.config,
            &CliArgs::default(),
            paths2.clone(),
            DaemonRuntimeOptions {
                echo_stderr: false,
                drain_timeout: Duration::from_millis(200),
                ..DaemonRuntimeOptions::default()
            },
            vec![OwnedFd::from(devnull)],
        )
        .await
        .unwrap();
        let orig_tcp = daemon2.active_tcp_listeners();
        let orig_sock = daemon2.bound_unix_paths()[0].clone();
        assert!(orig_sock.exists());
        // Reload keeping `Listen 127.0.0.1:0` and dropping the Unix socket.
        std::fs::write(
            &paths2.cupsd_conf,
            "LogLevel info\nListen 127.0.0.1:0\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n",
        )
        .unwrap();
        daemon2.reload().unwrap();
        assert_eq!(daemon2.active_tcp_listeners(), orig_tcp);
        assert!(!orig_sock.exists());
        daemon2.shutdown().await;
        let _ = std::fs::remove_dir_all(&base2);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn crypto09_bug24_bug80_bug81_bug113_bug114_bug115_lifecycle_regression_suite() {
        use std::os::unix::fs::PermissionsExt;

        let base = tmp_dir("b9_life");
        let paths = write_test_tree(&base, "MaxClients 2\nMaxClientsPerHost 10");
        // Remove pre-created spool dir so `start_daemon` creates `RequestRoot` fresh (`BUG-113`)!
        let spool = base.join("spool");
        std::fs::remove_dir_all(&spool).unwrap();

        let p_ssl = free_tcp_port();
        let ssl1 = base.join("ssl1");
        let ssl2 = base.join("ssl2");
        let sock = base.join("run").join("b9.sock");
        let _ = cups_tls::load_or_create(&ssl1, "localhost").unwrap();
        let _ = cups_tls::load_or_create(&ssl2, "localhost").unwrap();
        let pem1 = std::fs::read(ssl1.join("server.crt")).unwrap();
        let pem2 = std::fs::read(ssl2.join("server.crt")).unwrap();
        std::fs::write(
            &paths.cups_files_conf,
            format!(
                "ServerRoot {}\nRequestRoot {}\nCacheDir {}\nStateDir {}\nDataDir {}\nDocumentRoot {}\nErrorLog {}\nAccessLog {}\nPageLog {}\nServerKeychain {}\nCreateSelfSignedCerts No\n",
                base.join("etc").display(),
                spool.display(),
                base.join("cache").display(),
                base.join("run").display(),
                base.join("data").display(),
                base.join("doc-root").display(),
                base.join("logs").join("error_log").display(),
                base.join("logs").join("access_log").display(),
                base.join("logs").join("page_log").display(),
                ssl1.display(),
            ),
        )
        .unwrap();
        std::fs::write(
            &paths.cupsd_conf,
            format!(
                "LogLevel info\nServerName localhost\nMaxClients 2\nMaxClientsPerHost 10\nSSLListen 127.0.0.1:{p_ssl}\nListen {}\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n  Allow from ::1\n</Location>\n",
                sock.display()
            ),
        )
        .unwrap();

        let loaded = cups_config::load(&paths);
        assert!(loaded.ok, "{:?}", loaded.diagnostics);

        // BUG-115: `resolve_lock_dir` honors `state_dir_explicit = true`.
        assert_eq!(
            resolve_lock_dir(&loaded.config, &base.join("etc")),
            base.join("run")
        );

        let daemon = start_daemon(
            loaded.config,
            &CliArgs::default(),
            paths.clone(),
            DaemonRuntimeOptions {
                housekeeping_interval: Duration::from_millis(50),
                drain_timeout: Duration::from_secs(5),
                echo_stderr: false,
                on_demand: false,
                watchdog_usec: None,
            },
        )
        .await
        .unwrap();

        // BUG-113: Newly created `RequestRoot` has restrictive mode `0710` (no world bits!).
        let spool_mode = std::fs::symlink_metadata(&spool)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(spool_mode & 0o007, 0, "spool mode={spool_mode:04o}");
        assert!(sock.exists());

        let ssl_addr: SocketAddr = format!("127.0.0.1:{p_ssl}").parse().unwrap();
        assert!(try_tls_handshake_leaf(ssl_addr, &pem1, "localhost")
            .await
            .is_ok());

        // CRYPTO-09: SIGHUP switching to `ssl2` + unbindable listener MUST roll back TLS
        // cleanly so live acceptor STILL serves `pem1` (NOT `pem2`)!
        let files_txt = std::fs::read_to_string(&paths.cups_files_conf).unwrap();
        std::fs::write(
            &paths.cups_files_conf,
            files_txt.replace(&ssl1.display().to_string(), &ssl2.display().to_string()),
        )
        .unwrap();
        std::fs::write(
            &paths.cupsd_conf,
            "LogLevel info\nServerName localhost\nMaxClients 2\nMaxClientsPerHost 10\nSSLListen 192.0.2.1:9\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n",
        )
        .unwrap();
        assert!(daemon.reload().is_err());
        assert!(
            try_tls_handshake_leaf(ssl_addr, &pem1, "localhost")
                .await
                .is_ok(),
            "CRYPTO-09: failed reload must NOT commit staged TLS certs!"
        );
        assert!(try_tls_handshake_leaf(ssl_addr, &pem2, "localhost")
            .await
            .is_err());

        // Restore valid `ssl1` + add dual-address `Listen localhost:<p_dual>` (`BUG-24`)!
        let p_dual = free_tcp_port();
        std::fs::write(&paths.cups_files_conf, files_txt).unwrap();
        std::fs::write(
            &paths.cupsd_conf,
            format!(
                "LogLevel info\nServerName localhost\nMaxClients 2\nMaxClientsPerHost 10\nSSLListen 127.0.0.1:{p_ssl}\nListen localhost:{p_dual}\nListen {}\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n  Allow from ::1\n</Location>\n",
                sock.display()
            ),
        )
        .unwrap();
        daemon.reload().unwrap();

        // BUG-80: Holding `MaxClients = 2` active clients across SIGHUP MUST still block a 3rd!
        let g1 = crate::server::ClientGuard::try_acquire(
            Arc::clone(&daemon.state),
            "127.0.0.1".parse().unwrap(),
        )
        .unwrap();
        let g2 = crate::server::ClientGuard::try_acquire(
            Arc::clone(&daemon.state),
            "127.0.0.1".parse().unwrap(),
        )
        .unwrap();
        assert!(crate::server::ClientGuard::try_acquire(
            Arc::clone(&daemon.state),
            "127.0.0.1".parse().unwrap(),
        )
        .is_none());
        // Reload while holding 2 clients (`BUG-80` + `BUG-114` concurrent reload test).
        daemon.reload().unwrap();
        assert!(
            crate::server::ClientGuard::try_acquire(
                Arc::clone(&daemon.state),
                "127.0.0.1".parse().unwrap(),
            )
            .is_none(),
            "BUG-80: SIGHUP must not bypass MaxClients!"
        );
        drop((g1, g2));

        // BUG-81: Idle keep-alive client is interrupted rapidly on shutdown (far faster than
        // 5s `drain_timeout`) AND owned non-activated Unix socket `sock` is unlinked!
        let dual_v4: SocketAddr = format!("127.0.0.1:{p_dual}").parse().unwrap();
        let mut ka = tokio::net::TcpStream::connect(dual_v4).await.unwrap();
        ka.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let mut head = [0u8; 256];
        let n = ka.read(&mut head).await.unwrap();
        assert!(std::str::from_utf8(&head[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200 OK"));
        // Keep `ka` open and idle across `daemon.shutdown()`!
        let shutdown_start = Instant::now();
        daemon.shutdown().await;
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(3),
            "BUG-81: idle keep-alive client stalled graceful shutdown for {:?}",
            shutdown_start.elapsed()
        );
        drop(ka);
        assert!(
            !sock.exists(),
            "BUG-81: owned non-activated Unix socket must be unlinked on shutdown!"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_lock_dir_fallbacks_and_daemon_lock_error_paths() {
        let base = tmp_dir("lockdir_fb");
        let file_blocker = base.join("blocker_file");
        std::fs::write(&file_blocker, b"x").unwrap();
        let cache = base.join("cache");
        let server_root = base.join("etc");

        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        // Uncreatable StateDir (under regular file) falls back to CacheDir.
        cfg.files.state_dir = Some(file_blocker.join("state").to_string_lossy().into_owned());
        cfg.files.state_dir_explicit = true;
        cfg.files.cache_dir = Some(cache.to_string_lossy().into_owned());
        cfg.files.cache_dir_explicit = true;
        assert_eq!(resolve_lock_dir(&cfg, &server_root), cache);

        // Uncreatable StateDir AND CacheDir falls back to server_root.
        cfg.files.cache_dir = Some(file_blocker.join("cache").to_string_lossy().into_owned());
        assert_eq!(resolve_lock_dir(&cfg, &server_root), server_root);

        // DaemonLock::acquire returns error when parent is a file (ENOTDIR) or missing dir.
        assert!(DaemonLock::acquire(&file_blocker).is_err());
        assert!(DaemonLock::acquire(&base.join("does-not-exist")).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifecycle_reconcile_edge_cases_tls_reload_warnings_and_drain_timeout() {
        use std::os::unix::net::UnixListener as StdUnixListener;

        let base = tmp_dir("lc_edges");
        let paths = write_test_tree(&base, "");

        // 1. Seed malformed printers.conf, malformed subscriptions.conf, and dir-as-mime.types
        // to cover startup warning paths, plus `CreateSelfSignedCerts No` and empty `Listen`
        // with systemd-activated TCP + Unix listeners.
        std::fs::write(base.join("etc").join("printers.conf"), "<Printer bad\n").unwrap();
        std::fs::write(
            base.join("etc").join("subscriptions.conf"),
            "<Subscription bad\n",
        )
        .unwrap();
        std::fs::remove_file(base.join("data").join("mime").join("mime.types")).unwrap();
        std::fs::create_dir_all(base.join("data").join("mime").join("mime.types")).unwrap();

        let files_txt = std::fs::read_to_string(&paths.cups_files_conf).unwrap();
        let files_no_self = format!("{files_txt}\nCreateSelfSignedCerts No\n");
        std::fs::write(&paths.cups_files_conf, &files_no_self).unwrap();
        let act_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let act_port = act_tcp.local_addr().unwrap().port();
        let act_unix_path = base.join("run").join("act.sock");
        let act_unix = StdUnixListener::bind(&act_unix_path).unwrap();
        std::fs::write(
            &paths.cupsd_conf,
            format!(
                "LogLevel info\nListen 127.0.0.1:{act_port}\nListen {}\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n",
                act_unix_path.display()
            ),
        )
        .unwrap();
        let loaded = cups_config::load(&paths);
        assert!(loaded.ok);

        let daemon = start_daemon_with_activated(
            loaded.config,
            &CliArgs::default(),
            paths.clone(),
            DaemonRuntimeOptions {
                housekeeping_interval: Duration::from_millis(50),
                drain_timeout: Duration::from_millis(80),
                echo_stderr: false,
                on_demand: false,
                watchdog_usec: None,
            },
            vec![OwnedFd::from(act_tcp), OwnedFd::from(act_unix)],
        )
        .await
        .unwrap();
        assert_eq!(daemon.active_tcp_listeners().len(), 1);
        assert_eq!(daemon.active_unix_paths().len(), 1);
        assert!(daemon.state.current_tls().is_none());

        // Reconciling an empty listener list keeps systemd-activated TCP + Unix sockets.
        let mut empty_act_cfg = (*daemon.state.current_cfg()).clone();
        empty_act_cfg.cupsd.listeners.clear();
        daemon
            .reconcile_listeners(&empty_act_cfg, false, false)
            .unwrap();
        assert_eq!(daemon.active_tcp_listeners().len(), 1);
        assert_eq!(daemon.active_unix_paths().len(), 1);

        // Reload logs MIME warning and runs `init_tls_with_info` -> Ok((None, false)).
        daemon.reload().unwrap();
        assert_eq!(daemon.active_tcp_listeners().len(), 1);
        assert_eq!(daemon.active_unix_paths().len(), 1);

        // Reload with CreateSelfSignedCerts Yes initializes TLS for the first time on reload
        // and commits `staged_new_tls`.
        std::fs::write(
            &paths.cups_files_conf,
            format!("{files_txt}\nCreateSelfSignedCerts Yes\n"),
        )
        .unwrap();
        daemon.reload().unwrap();
        assert!(daemon.state.current_tls().is_some());

        // Hold a ClientGuard across shutdown so `shutdown_inner` hits drain timeout cleanly.
        let guard = crate::server::ClientGuard::try_acquire(
            Arc::clone(&daemon.state),
            "127.0.0.1".parse().unwrap(),
        )
        .unwrap();
        daemon.shutdown().await;
        drop(guard);

        // 2. Test `reconcile_listeners` edge cases on a fresh non-activated daemon.
        let base2 = tmp_dir("lc_reconcile");
        let paths2 = write_test_tree(&base2, "");
        // Make `subscriptions.conf` a directory so `load_file` returns `Err` on startup.
        std::fs::create_dir_all(base2.join("etc").join("subscriptions.conf")).unwrap();
        let p1 = free_tcp_port();
        std::fs::write(
            &paths2.cupsd_conf,
            format!(
                "LogLevel info\nListen 127.0.0.1:{p1}\nBrowsing No\n<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n"
            ),
        )
        .unwrap();
        let loaded2 = cups_config::load(&paths2);
        let d2 = start_daemon(
            loaded2.config,
            &CliArgs::default(),
            paths2.clone(),
            DaemonRuntimeOptions {
                housekeeping_interval: Duration::from_millis(50),
                drain_timeout: Duration::from_millis(100),
                echo_stderr: false,
                on_demand: false,
                watchdog_usec: None,
            },
        )
        .await
        .unwrap();

        // 2a. `SSLListen` when `has_tls == false` fails closed.
        let mut ssl_cfg = (*d2.state.current_cfg()).clone();
        ssl_cfg.cupsd.listeners = vec![cups_config::Listener {
            addr: ListenAddr::Tcp(format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap()),
            ssl: true,
        }];
        assert!(d2.reconcile_listeners(&ssl_cfg, false, false).is_err());

        // 2b. Zero listeners -> AddrNotAvailable.
        let mut empty_cfg = (*d2.state.current_cfg()).clone();
        empty_cfg.cupsd.listeners.clear();
        let err = d2.reconcile_listeners(&empty_cfg, true, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);

        // 2c. Conflicting SSL mode on the same kept TCP listener -> InvalidInput.
        let mut conflict_kept = (*d2.state.current_cfg()).clone();
        conflict_kept.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp(format!("127.0.0.1:{p1}").parse().unwrap()),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Tcp(format!("127.0.0.1:{p1}").parse().unwrap()),
                ssl: true,
            },
        ];
        assert_eq!(
            d2.reconcile_listeners(&conflict_kept, true, false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // 2d. Phase A covered TCP: wildcard + specific with same SSL succeeds; opposite SSL fails.
        let p2 = free_tcp_port();
        let mut cov_ok = (*d2.state.current_cfg()).clone();
        cov_ok.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp(format!("0.0.0.0:{p2}").parse().unwrap()),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Tcp(format!("127.0.0.1:{p2}").parse().unwrap()),
                ssl: false,
            },
        ];
        d2.reconcile_listeners(&cov_ok, true, false).unwrap();

        let p3 = free_tcp_port();
        let mut cov_conflict = (*d2.state.current_cfg()).clone();
        cov_conflict.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp(format!("0.0.0.0:{p3}").parse().unwrap()),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Tcp(format!("127.0.0.1:{p3}").parse().unwrap()),
                ssl: true,
            },
        ];
        assert_eq!(
            d2.reconcile_listeners(&cov_conflict, true, false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // 2e. Dual-family group bind failure when BOTH IPv4 and IPv6 fail to bind.
        let blocker_v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = blocker_v4.local_addr().unwrap().port();
        let _blocker_v6 = std::net::TcpListener::bind(format!("[::1]:{busy_port}")).ok();
        let mut dual_fail = (*d2.state.current_cfg()).clone();
        dual_fail.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Tcp(format!("127.0.0.1:{busy_port}").parse().unwrap()),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Tcp(format!("[::1]:{busy_port}").parse().unwrap()),
                ssl: false,
            },
        ];
        assert!(d2.reconcile_listeners(&dual_fail, true, false).is_err());

        // 2f. Phase A Unix bind error rolls back earlier newly bound Unix socket.
        let rollback_sock = base2.join("run").join("rollback.sock");
        let bad_unix = base2.join("etc").join("cupsd.conf"); // existing regular file -> bind fails
        let mut unix_rb = (*d2.state.current_cfg()).clone();
        unix_rb.cupsd.listeners = vec![
            cups_config::Listener {
                addr: ListenAddr::Unix(rollback_sock.clone()),
                ssl: false,
            },
            cups_config::Listener {
                addr: ListenAddr::Unix(bad_unix),
                ssl: false,
            },
        ];
        assert!(d2.reconcile_listeners(&unix_rb, true, false).is_err());
        assert!(
            !rollback_sock.exists(),
            "failed Unix bind must roll back earlier newly created Unix socket"
        );

        d2.shutdown().await;

        // 3. `run_daemon_with_signals` startup error path (also exercises `ActivatedFd` mapping).
        let mut fail_cfg = cups_config::load(&paths2).config;
        fail_cfg.files.create_self_signed_certs = false;
        fail_cfg.files.server_keychain =
            Some(base2.join("empty_ssl").to_string_lossy().into_owned());
        fail_cfg.files.server_keychain_explicit = true;
        fail_cfg.cupsd.listeners = vec![cups_config::Listener {
            addr: ListenAddr::Tcp(format!("127.0.0.1:{}", free_tcp_port()).parse().unwrap()),
            ssl: true,
        }];
        let dummy_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let code = run_daemon_with_signals(
            fail_cfg,
            CliArgs::default(),
            paths2,
            vec![OwnedFd::from(dummy_tcp)],
        )
        .await;
        assert_eq!(code, std::process::ExitCode::from(1));

        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&base2);
    }
}
