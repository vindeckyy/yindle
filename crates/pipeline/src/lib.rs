//! Hardened CUPS filter+backend pipeline — a port of `scheduler/job.c`'s
//! `start_job` / `cupsdStartProcess` machinery.
//!
//! For each job file, CUPS resolves a MIME filter chain (`mime_db::MimeDb::filter_chain`)
//! from the document type to the printer's accept type, then spawns:
//!   `[filter0] -> [filter1] -> ... -> [backend]`
//!
//! Security and protocol invariants enforced by this crate:
//! - **Multi-filter argv contract**: `data_file` (`argv[6]`) is passed ONLY to the
//!   first stage when reading from a file; filters 2..N and any backend preceded by
//!   filters receive 5 arguments and read piped stdin from the preceding stage.
//! - **Executable containment & safety**: strict RFC 3986 URI scheme validation,
//!   `..` / symlink / relative-path rejection, trusted directory canonicalization,
//!   regular executable non-group/world-writable non-setuid/setgid & UID ownership checks.
//! - **Environment sanitization & credential stripping**: `env_clear()`, explicit
//!   safe allowlist, `cups_config::is_prohibited_env` filtering, and `DEVICE_URI`
//!   passed ONLY to the backend (never to untrusted filters).
//! - **Status parsing (`statbuf`) & channels**: every filter and backend stderr is
//!   piped into bounded `StatBuf` threads emitting structured [`StatusEvent`]s;
//!   CUPS backchannel (fd 3) and sidechannel (fd 4) primitives are provided.
//! - **Sandboxing & cancellation**: `SandboxConfig` (`Sandboxing::{Strict,Relaxed,Off}`,
//!   `User`/`Group` privilege drop, `umask 077`, `FilterNice`, `Rlimits`, `PR_SET_NO_NEW_PRIVS`,
//!   Linux Landlock, `cups-exec` launcher integration) plus process-group `SIGTERM` ->
//!   `SIGKILL` cancellation via [`Pipeline::kill_job`].

pub mod channels;
pub mod exit;
pub mod sandbox;
pub mod security;
pub mod status;

use std::collections::HashMap;
use std::io::{self, PipeReader, Write as _};
use std::os::fd::{OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::Duration;

pub use channels::{
    BackChannel, SideChannel, SideChannelCommand, SideChannelEnd, SideChannelMessage,
    SideChannelStatus, CUPS_BC_FD, CUPS_SC_FD, CUPS_SC_MAX_DATA,
};
pub use exit::{
    kill_pid, kill_process_group, BackendExit, FilterExit, KillSignal, OsSignalSender,
    PipelineExit, SignalSender,
};
pub use sandbox::{
    apply_current_process_sandbox, apply_sandbox_with_ops, build_cups_exec_args,
    build_landlock_rules, has_custom_cups_exec_profile_overrides, is_allowed_backend_device_path,
    is_clean_abs_rule_path, is_network_backend_scheme, render_cups_exec_profile,
    resolve_backend_device_paths, sandbox_profile_name, sandbox_profile_name_for_stage,
    LandlockContext, OsSandboxOps, SandboxConfig, SandboxOps, SandboxReport, DEFAULT_FILTER_UMASK,
};
pub use security::{
    current_euid_egid, exec_verified_executable, is_prohibited_pipeline_env, is_valid_env_name,
    open_trusted_executable, open_trusted_executable_with_upg, parse_proc_status_ids,
    resolve_trusted_executable, resolve_trusted_executable_with_upg, sanitize_env_value,
    sanitize_extra_env, try_backend_for_uri, validate_program_name, validate_uri_scheme,
    verify_directory_chain, verify_executable_metadata, verify_executable_metadata_with_upg,
    verify_executable_path, verify_executable_path_with_upg, SecurityPolicy,
};
pub use status::{
    parse_kv_pairs, parse_page_event, parse_state_changes, parse_status_line, spawn_stderr_reader,
    spawn_stderr_reader_bounded, LogSeverity, PageEvent, StatBuf, StateChange, StatusEvent,
    StatusMessage, DEFAULT_STATUS_CHANNEL_CAPACITY, MAX_STATBUF_LINE,
};

/// Safe default `PATH` injected into filter and backend subprocesses.
const SAFE_STAGE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/bin:/bin";

/// One resolved pipeline stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    /// Filter program resolved under `filter_dir`.
    pub program: PathBuf,
    /// `CONTENT_TYPE` for this stage's input.
    pub src_type: String,
    /// `FINAL_CONTENT_TYPE` target.
    pub dst_type: String,
}

/// One parsed PPD `*cupsFilter` or `*cupsFilter2` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpdFilter {
    /// Source MIME type accepted by the driver filter.
    pub src: String,
    /// Destination MIME type produced (`application/vnd.cups-raw` for `*cupsFilter`).
    pub dst: String,
    /// Relative conversion cost.
    pub cost: u32,
    /// Filter program name (or `"-"` for passthrough).
    pub program: String,
}

/// Parse `*cupsFilter` and `*cupsFilter2` lines from PPD text safely.
///
/// Rejects entries with path traversal (`..`), control chars, or invalid names
/// (other than the `"-"` passthrough sentinel).
#[must_use]
pub fn parse_ppd_filters(ppd: &str) -> Vec<PpdFilter> {
    let mut out = Vec::new();
    for raw_line in ppd.lines() {
        let line = raw_line.trim();
        let (is_v2, rest) = if let Some(r) = line.strip_prefix("*cupsFilter2") {
            (true, r)
        } else if let Some(r) = line.strip_prefix("*cupsFilter") {
            (false, r)
        } else {
            continue;
        };
        // BUG-118: Require ':' or ASCII whitespace immediately after the keyword
        // (and nothing other than whitespace before ':') so unrelated PPD keywords
        // like `*cupsFilterPath:` never match.
        if !rest.starts_with(':') && !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            continue;
        }
        let Some((before_colon, val)) = rest.split_once(':') else {
            continue;
        };
        if !before_colon.trim().is_empty() {
            continue;
        }
        let val = val.trim().trim_matches('"');
        let parts: Vec<&str> = val.split_whitespace().collect();
        let (src, dst, cost_str, prog) = if is_v2 {
            if parts.len() < 4 {
                continue;
            }
            (parts[0], parts[1], parts[2], parts[3])
        } else {
            if parts.len() < 3 {
                continue;
            }
            (parts[0], "application/vnd.cups-raw", parts[1], parts[2])
        };
        let Ok(cost) = cost_str.parse::<u32>() else {
            continue;
        };
        if !src.contains('/') || !dst.contains('/') {
            continue;
        }
        if prog != "-" && validate_program_name(prog).is_err() {
            continue;
        }
        out.push(PpdFilter {
            src: src.to_ascii_lowercase(),
            dst: dst.to_ascii_lowercase(),
            cost,
            program: prog.to_string(),
        });
    }
    out
}

/// Format CUPS job options `(key, value)` pairs into a properly quoted `argv[5]`
/// option string (`cupsParseOptions`-compatible).
#[must_use]
pub fn format_job_options(options: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in options {
        let key: String = k
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace() && *c != '=')
            .collect();
        if key.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&key);
        if !v.is_empty() {
            out.push('=');
            let clean_val: String = v.chars().filter(|c| !c.is_control()).collect();
            if clean_val.contains([' ', '\t', '"', '\'', '\\']) {
                out.push('"');
                for ch in clean_val.chars() {
                    if ch == '"' || ch == '\\' {
                        out.push('\\');
                    }
                    out.push(ch);
                }
                out.push('"');
            } else {
                out.push_str(&clean_val);
            }
        }
    }
    out
}

/// Optional security, sandbox, status, channel, and environment overrides for
/// spawning a pipeline ([`JobSpec::spawn_with_options`]).
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct SpawnOptions {
    /// Executable path, ownership, and permission verification policy.
    pub security: SecurityPolicy,
    /// Sandboxing, privilege-drop, rlimit, nice, and `cups-exec` settings.
    pub sandbox: SandboxConfig,
    /// Optional backend-only [`cups_config::Sandboxing`] override (e.g.
    /// `Some(Sandboxing::Off)` for `FileDevice Yes` `file://` queues) so untrusted
    /// filters retain `sandbox.mode` (`CRYPTO-14`).
    pub backend_sandbox_mode: Option<cups_config::Sandboxing>,
    /// Optional per-file User Private Group `(uid, gid)` group-write allowance
    /// (`0775`, never world-writable, ignored when `security.require_root_owner`
    /// is `true`) for unprivileged developer builds (`CRYPTO-14`).
    pub allow_upg_group_writable_for: Option<(u32, u32)>,
    /// Optional external unbounded channel to receive structured filter/backend
    /// stderr [`StatusMessage`] events (retained for backward compatibility; prefer
    /// `status_sync_tx` for bounded backpressure per `BUG-15`).
    pub status_tx: Option<mpsc::Sender<StatusMessage>>,
    /// Optional external bounded channel (`mpsc::sync_channel`) to receive
    /// structured filter/backend stderr [`StatusMessage`] events (`BUG-15`).
    /// When both `status_sync_tx` and `status_tx` are `None`, `Pipeline` creates an
    /// internal bounded `sync_channel(DEFAULT_STATUS_CHANNEL_CAPACITY)`.
    pub status_sync_tx: Option<mpsc::SyncSender<StatusMessage>>,
    /// Allocate a [`BackChannel`] OS pipe (`CUPS_BC_FD = 3`).
    pub enable_backchannel: bool,
    /// Allocate a [`SideChannel`] `AF_UNIX` `SOCK_DGRAM` socketpair (`CUPS_SC_FD = 4`).
    pub enable_sidechannel: bool,
    /// Place all filter+backend stages in a dedicated process group so
    /// [`Pipeline::kill_job`] signals the entire job tree cleanly.
    pub process_group: bool,
    /// `PPD` file path exposed to filters and backend.
    pub ppd: Option<PathBuf>,
    /// `PRINTER_INFO` environment value (defaults to `printer`).
    pub printer_info: Option<String>,
    /// `PRINTER_LOCATION` environment value (defaults to `""`).
    pub printer_location: Option<String>,
    /// `CUPS_SERVERROOT` directory.
    pub server_root: Option<PathBuf>,
    /// `CUPS_SERVERBIN` directory.
    pub server_bin: Option<PathBuf>,
    /// `CUPS_DATADIR` directory.
    pub data_dir: Option<PathBuf>,
    /// `CUPS_CACHEDIR` directory.
    pub cache_dir: Option<PathBuf>,
    /// `CUPS_REQUESTROOT` directory.
    pub request_root: Option<PathBuf>,
    /// `CUPS_STATEDIR` directory.
    pub state_dir: Option<PathBuf>,
    /// `TMPDIR` directory.
    pub temp_dir: Option<PathBuf>,
    /// `RIP_MAX_CACHE` value (defaults to `"128m"`).
    pub rip_max_cache: Option<String>,
    /// 1-based document number in a multi-document job.
    pub document_number: Option<u32>,
    /// Optional document name for multi-document jobs.
    pub document_name: Option<String>,
    /// Whether the first stage receives `data_file` as `argv[6]` (`true` for
    /// file-backed jobs, `false` when streaming solely via stdin).
    pub input_is_file: bool,
    /// Whether to pipe and capture the backend's stdout on [`Pipeline`].
    /// Defaults to `false` (`Stdio::null()`, matching CUPS print-mode backend ABI)
    /// so backends emitting verbose stdout cannot deadlock on an unread pipe.
    pub capture_backend_stdout: bool,
}

impl Default for SpawnOptions {
    fn default() -> Self {
        Self {
            security: SecurityPolicy::for_current_process(),
            sandbox: SandboxConfig::default(),
            backend_sandbox_mode: None,
            allow_upg_group_writable_for: None,
            status_tx: None,
            status_sync_tx: None,
            enable_backchannel: true,
            enable_sidechannel: false,
            process_group: true,
            ppd: None,
            printer_info: None,
            printer_location: None,
            server_root: None,
            server_bin: None,
            data_dir: None,
            cache_dir: None,
            request_root: None,
            state_dir: None,
            temp_dir: None,
            rip_max_cache: None,
            document_number: None,
            document_name: None,
            input_is_file: true,
            capture_backend_stdout: false,
        }
    }
}

impl SpawnOptions {
    /// Construct [`SpawnOptions`] wired from a loaded [`cups_config::Config`].
    #[must_use]
    pub fn from_cups_config(cfg: &cups_config::Config) -> Self {
        Self {
            sandbox: SandboxConfig::from_cups_config(cfg),
            server_root: cfg.files.server_root.as_deref().map(PathBuf::from),
            server_bin: cfg.files.server_bin.as_deref().map(PathBuf::from),
            data_dir: cfg.files.data_dir.as_deref().map(PathBuf::from),
            cache_dir: cfg.files.cache_dir.as_deref().map(PathBuf::from),
            request_root: cfg.files.request_root.as_deref().map(PathBuf::from),
            state_dir: cfg.files.state_dir.as_deref().map(PathBuf::from),
            temp_dir: cfg.files.temp_dir.as_deref().map(PathBuf::from),
            ..Self::default()
        }
    }
    /// Effective [`cups_config::Sandboxing`] mode for a stage (`backend_sandbox_mode`
    /// overrides `sandbox.mode` only for backend stages, keeping filters confined per `CRYPTO-14`).
    #[must_use]
    pub const fn stage_sandbox_mode(&self, is_backend: bool) -> cups_config::Sandboxing {
        if is_backend {
            match self.backend_sandbox_mode {
                Some(m) => m,
                None => self.sandbox.mode,
            }
        } else {
            self.sandbox.mode
        }
    }
}

/// Temporary `0o600` `cups-exec` profile file automatically unlinked on drop.
struct TempProfileFile {
    path: PathBuf,
}

impl TempProfileFile {
    fn create(dir: Option<&Path>, contents: &str) -> io::Result<Self> {
        let base_dir = dir
            .filter(|d| is_clean_abs_rule_path(d) && d.is_dir())
            .map_or_else(std::env::temp_dir, Path::to_path_buf);
        let mut rand_bytes = [0u8; 16];
        sys::fill_random(&mut rand_bytes)?;
        let mut hex = String::with_capacity(32);
        for b in rand_bytes {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        let path = base_dir.join(format!("yindle-profile-{}-{hex}.conf", std::process::id()));
        let mut file = sys::open_write_nofollow(&path, true, 0o600)?;
        if let Err(e) = file.write_all(contents.as_bytes()) {
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempProfileFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A running filter+backend pipeline — child handles in spawn order plus
/// process-group metadata, stderr status event stream, and back/side channels.
pub struct Pipeline {
    /// Filter stages (everything before the backend).
    pub filters: Vec<Child>,
    /// The backend child (writes to `device_uri`).
    pub backend: Child,
    pgid: Option<i32>,
    status_rx: Option<mpsc::Receiver<StatusMessage>>,
    status_dropped: Arc<AtomicU64>,
    status_threads: Vec<JoinHandle<()>>,
    backchannel: Option<BackChannel>,
    sidechannel: Option<SideChannel>,
    backend_stdout: Option<ChildStdout>,
    final_exit: Option<PipelineExit>,
    _temp_profiles: Vec<TempProfileFile>,
}

impl Pipeline {
    /// Process group ID shared by all stages, if `process_group` was enabled.
    #[must_use]
    pub const fn pgid(&self) -> Option<i32> {
        self.pgid
    }

    /// Return PIDs of all stages (filters first, backend last).
    #[must_use]
    pub fn pids(&self) -> Vec<u32> {
        let mut out: Vec<u32> = self.filters.iter().map(Child::id).collect();
        out.push(self.backend.id());
        out
    }

    /// Take ownership of the structured stderr [`StatusMessage`] receiver (if an
    /// external `status_tx` / `status_sync_tx` was not supplied in [`SpawnOptions`]).
    pub fn take_status_receiver(&mut self) -> Option<mpsc::Receiver<StatusMessage>> {
        self.status_rx.take()
    }

    /// Number of stderr status messages dropped due to bounded channel backpressure (`BUG-15`).
    #[must_use]
    pub fn dropped_status_count(&self) -> u64 {
        self.status_dropped.load(Ordering::Relaxed)
    }

    /// Drain all currently buffered status messages from the internal receiver.
    #[must_use]
    pub fn drain_status_events(&self) -> Vec<StatusMessage> {
        let Some(ref rx) = self.status_rx else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            out.push(msg);
        }
        out
    }

    /// Borrow the parent-side [`BackChannel`] pipe, if retained (returns `None`
    /// once wired into child fd 3 and closed in the parent per `BUG-14`).
    #[must_use]
    pub const fn backchannel(&self) -> Option<&BackChannel> {
        self.backchannel.as_ref()
    }

    /// Take ownership of the parent-side [`BackChannel`] pipe, if retained.
    pub fn take_backchannel(&mut self) -> Option<BackChannel> {
        self.backchannel.take()
    }

    /// Borrow the parent-side [`SideChannel`] socketpair, if retained (returns `None`
    /// once wired into child fd 4 and closed in the parent per `BUG-14`).
    #[must_use]
    pub const fn sidechannel(&self) -> Option<&SideChannel> {
        self.sidechannel.as_ref()
    }

    /// Take ownership of the parent-side [`SideChannel`] socketpair, if retained.
    pub fn take_sidechannel(&mut self) -> Option<SideChannel> {
        self.sidechannel.take()
    }

    /// Take ownership of the backend's piped stdout, if captured.
    pub fn take_backend_stdout(&mut self) -> Option<ChildStdout> {
        self.backend_stdout.take()
    }

    /// Wait for the backend and all filter stages to finish, join all stderr
    /// status reader threads, and return the classified [`PipelineExit`].
    ///
    /// Always reaps every child and joins all status threads even if an individual
    /// `wait()` returns an error (`BUG-16`).
    pub fn wait_all(mut self) -> io::Result<PipelineExit> {
        if let Some(exit) = self.final_exit.take() {
            self.pgid = None;
            self.join_status_threads();
            return Ok(exit);
        }
        // Drop any unread backend stdout pipe before waiting so a backend
        // writing >64 KiB to stdout cannot deadlock waiting for a reader.
        drop(self.backend_stdout.take());

        let mut first_err: Option<io::Error> = None;
        let bstatus = match self.backend.wait() {
            Ok(st) => Some(st),
            Err(e) => {
                first_err = Some(e);
                None
            }
        };
        let mut filter_exits = Vec::with_capacity(self.filters.len());
        for (i, f) in self.filters.iter_mut().enumerate() {
            match f.wait() {
                Ok(st) => filter_exits.push(FilterExit::from_status(i, f.id(), st)),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        self.pgid = None;
        self.join_status_threads();

        if let Some(err) = first_err {
            return Err(err);
        }
        let exit = PipelineExit {
            backend: bstatus.map_or(BackendExit::Failed, BackendExit::from_exit_status),
            filters: filter_exits,
        };
        self.final_exit = Some(exit.clone());
        Ok(exit)
    }

    /// Gracefully cancel the entire filter+backend job process group (`SIGTERM`,
    /// waiting up to `kill_delay` / `JobKillDelay`, then escalating to `SIGKILL`),
    /// reap all children, and join stderr status threads.
    pub fn kill_job(&mut self, kill_delay: Duration) -> io::Result<PipelineExit> {
        let mut sender = OsSignalSender;
        self.kill_job_with_sender(kill_delay, &mut sender)
    }

    /// Testable variant of [`Self::kill_job`] accepting a custom [`SignalSender`].
    ///
    /// Repeat calls after the pipeline has been reaped return the cached
    /// [`PipelineExit`] without firing signals against potentially recycled PIDs (`BUG-91`).
    pub fn kill_job_with_sender<S: SignalSender>(
        &mut self,
        kill_delay: Duration,
        sender: &mut S,
    ) -> io::Result<PipelineExit> {
        if let Some(ref exit) = self.final_exit {
            return Ok(exit.clone());
        }
        drop(self.backend_stdout.take());
        let pgid = self.pgid.take();
        let res = exit::kill_children_gracefully(
            pgid,
            &mut self.filters,
            &mut self.backend,
            kill_delay,
            sender,
        );
        self.join_status_threads();
        let exit = res?;
        self.final_exit = Some(exit.clone());
        Ok(exit)
    }

    fn join_status_threads(&mut self) {
        for handle in self.status_threads.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for Pipeline {
    fn drop(&mut self) {
        drop(self.backend_stdout.take());
        drop(self.status_rx.take());
        drop(self.backchannel.take());
        drop(self.sidechannel.take());

        // Check whether any stage is still running before signaling the process
        // group so already-waited pipelines never signal a recycled PGID (`BUG-16`, `BUG-91`).
        let mut live_filters = vec![false; self.filters.len()];
        let mut any_live = false;
        for (i, f) in self.filters.iter_mut().enumerate() {
            if matches!(f.try_wait(), Ok(None)) {
                live_filters[i] = true;
                any_live = true;
            }
        }
        let backend_live = matches!(self.backend.try_wait(), Ok(None));
        if backend_live {
            any_live = true;
        }

        if any_live {
            if let Some(g) = self.pgid.take() {
                let _ = kill_process_group(g, KillSignal::Kill);
            }
            for (i, f) in self.filters.iter_mut().enumerate() {
                if live_filters[i] {
                    let _ = f.kill();
                }
            }
            if backend_live {
                let _ = self.backend.kill();
            }
            for (i, f) in self.filters.iter_mut().enumerate() {
                if live_filters[i] {
                    let _ = f.wait();
                }
            }
            if backend_live {
                let _ = self.backend.wait();
            }
        } else {
            self.pgid = None;
        }
        self.join_status_threads();
    }
}

/// Running filter-only chain (used by `cupsfilter` and filter-only tests).
pub struct FilterRun {
    /// Running filter children in chain order.
    pub filters: Vec<Child>,
    /// Piped stdout of the last filter (when `Stdio::piped()` was requested).
    pub stdout: Option<ChildStdout>,
    pgid: Option<i32>,
    status_rx: Option<mpsc::Receiver<StatusMessage>>,
    status_dropped: Arc<AtomicU64>,
    status_threads: Vec<JoinHandle<()>>,
    _temp_profiles: Vec<TempProfileFile>,
}

impl FilterRun {
    /// Process group ID of the filter chain, if `process_group` was enabled.
    #[must_use]
    pub const fn pgid(&self) -> Option<i32> {
        self.pgid
    }

    /// Take the internal status event receiver.
    pub fn take_status_receiver(&mut self) -> Option<mpsc::Receiver<StatusMessage>> {
        self.status_rx.take()
    }

    /// Number of stderr status messages dropped due to bounded channel backpressure (`BUG-15`).
    #[must_use]
    pub fn dropped_status_count(&self) -> u64 {
        self.status_dropped.load(Ordering::Relaxed)
    }

    /// Wait for every filter in the chain to finish and join status threads.
    ///
    /// Drops any unread `stdout` pipe first (`BUG-16`) so chains producing >64 KiB
    /// never deadlock, and reaps every filter + joins all status threads before
    /// returning any error.
    pub fn wait_all(mut self) -> io::Result<Vec<FilterExit>> {
        drop(self.stdout.take());
        let mut first_err: Option<io::Error> = None;
        let mut exits = Vec::with_capacity(self.filters.len());
        for (i, f) in self.filters.iter_mut().enumerate() {
            match f.wait() {
                Ok(st) => exits.push(FilterExit::from_status(i, f.id(), st)),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        self.pgid = None;
        for handle in self.status_threads.drain(..) {
            let _ = handle.join();
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(exits)
    }
}

impl Drop for FilterRun {
    fn drop(&mut self) {
        drop(self.stdout.take());
        drop(self.status_rx.take());

        let mut live_filters = vec![false; self.filters.len()];
        let mut any_live = false;
        for (i, f) in self.filters.iter_mut().enumerate() {
            if matches!(f.try_wait(), Ok(None)) {
                live_filters[i] = true;
                any_live = true;
            }
        }
        if any_live {
            if let Some(g) = self.pgid.take() {
                let _ = kill_process_group(g, KillSignal::Kill);
            }
            for (i, f) in self.filters.iter_mut().enumerate() {
                if live_filters[i] {
                    let _ = f.kill();
                }
            }
            for (i, f) in self.filters.iter_mut().enumerate() {
                if live_filters[i] {
                    let _ = f.wait();
                }
            }
        } else {
            self.pgid = None;
        }
        for handle in self.status_threads.drain(..) {
            let _ = handle.join();
        }
    }
}

/// One document inside a multi-document print job (Wave-2b helper for `cupsd`).
#[derive(Debug, Clone)]
pub struct JobDocument {
    /// 1-based document number.
    pub number: u32,
    /// Optional document name.
    pub name: Option<String>,
    /// Spool data file path.
    pub data_file: PathBuf,
    /// Document MIME type (`document-format`).
    pub src_type: String,
    /// Resolved conversion chain for this document.
    pub chain: Vec<mime_db::Conv>,
}

/// Spawn spec for a print job.
#[derive(Debug, Clone)]
pub struct JobSpec {
    /// Queue name.
    pub printer: String,
    /// Job ID (`argv[1]`).
    pub job_id: i32,
    /// Submitting username (`argv[2]`).
    pub username: String,
    /// Job title (`argv[3]`).
    pub title: String,
    /// Requested copies (`argv[4]`).
    pub copies: i32,
    /// `argv[5]` — the `name=value name2=value2 ...` option string.
    pub options: String,
    /// Spool data file fed to the first filter (`argv[6]`/stdin).
    pub data_file: PathBuf,
    /// `document-format` of the spool file.
    pub src_type: String,
    /// Printer's `document-format-supported` target (the backend's input).
    pub dst_type: String,
    /// `DEVICE_URI` — resolved printer device (passed ONLY to the backend!).
    pub device_uri: String,
    /// `CUPS_SERVERBIN/filter` dir.
    pub filter_dir: PathBuf,
    /// `CUPS_SERVERBIN/backend` dir.
    pub backend_dir: PathBuf,
    /// Backend program name derived from device-uri scheme (`ipp`, `socket`...).
    pub backend: String,
    /// Extra env merged into every stage (`PassEnv`/`SetEnv` results; filtered
    /// against `cups_config::is_prohibited_env`).
    pub env: HashMap<String, String>,
}

impl JobSpec {
    /// Build the sanitized environment for a stage (`cupsdStartProcess` envp).
    ///
    /// Security invariants:
    /// - Starts from an empty environment (`Command::env_clear()`).
    /// - Filters `self.env` through `cups_config::is_prohibited_env` so dynamic
    ///   linker (`LD_*`), shell/interpreter, proxy, and scheduler vars cannot be injected.
    /// - **NEVER** passes `DEVICE_URI` (which may contain credentials) to filters
    ///   (`is_backend == false`); passes `DEVICE_URI` **ONLY** to the backend.
    #[must_use]
    pub fn build_stage_env(
        &self,
        stage_src_type: &str,
        final_dst_type: &str,
        is_backend: bool,
        opts: &SpawnOptions,
    ) -> HashMap<String, String> {
        let mut e = sanitize_extra_env(&self.env);

        // Scheduler-authoritative CUPS baseline variables (always overwrite extra env).
        e.insert("CHARSET".into(), "utf-8".into());
        e.insert("CONTENT_TYPE".into(), sanitize_env_value(stage_src_type));
        e.insert("CUPS_FILETYPE".into(), "document".into());
        e.insert(
            "FINAL_CONTENT_TYPE".into(),
            sanitize_env_value(final_dst_type),
        );
        e.insert("LANG".into(), "en_US.UTF-8".into());
        e.insert("PATH".into(), SAFE_STAGE_PATH.into());
        e.insert("PRINTER".into(), sanitize_env_value(&self.printer));
        e.insert(
            "PRINTER_INFO".into(),
            sanitize_env_value(opts.printer_info.as_deref().unwrap_or(&self.printer)),
        );
        e.insert(
            "PRINTER_LOCATION".into(),
            sanitize_env_value(opts.printer_location.as_deref().unwrap_or("")),
        );
        e.insert(
            "RIP_MAX_CACHE".into(),
            sanitize_env_value(opts.rip_max_cache.as_deref().unwrap_or("128m")),
        );
        e.insert("USER".into(), sanitize_env_value(&self.username));

        if let Some(ref p) = opts.ppd {
            e.insert("PPD".into(), sanitize_env_value(&p.to_string_lossy()));
        }
        if let Some(ref p) = opts.server_root {
            e.insert(
                "CUPS_SERVERROOT".into(),
                sanitize_env_value(&p.to_string_lossy()),
            );
        }
        if let Some(ref p) = opts.server_bin {
            e.insert(
                "CUPS_SERVERBIN".into(),
                sanitize_env_value(&p.to_string_lossy()),
            );
        }
        if let Some(ref p) = opts.data_dir {
            e.insert(
                "CUPS_DATADIR".into(),
                sanitize_env_value(&p.to_string_lossy()),
            );
        }
        if let Some(ref p) = opts.cache_dir {
            e.insert(
                "CUPS_CACHEDIR".into(),
                sanitize_env_value(&p.to_string_lossy()),
            );
        }
        if let Some(ref p) = opts.request_root {
            e.insert(
                "CUPS_REQUESTROOT".into(),
                sanitize_env_value(&p.to_string_lossy()),
            );
        }
        if let Some(ref p) = opts.state_dir {
            e.insert(
                "CUPS_STATEDIR".into(),
                sanitize_env_value(&p.to_string_lossy()),
            );
        }
        if let Some(ref p) = opts.temp_dir {
            e.insert("TMPDIR".into(), sanitize_env_value(&p.to_string_lossy()));
        }
        if let Some(num) = opts.document_number {
            e.insert("CUPS_DOCUMENT_NUMBER".into(), num.to_string());
        }
        if let Some(ref name) = opts.document_name {
            e.insert("CUPS_DOCUMENT_NAME".into(), sanitize_env_value(name));
        }

        // Security invariant: DEVICE_URI (potentially carrying credentials) goes
        // ONLY to the backend process and NEVER to untrusted filter stages.
        if is_backend {
            e.insert("DEVICE_URI".into(), sanitize_env_value(&self.device_uri));
        } else {
            e.remove("DEVICE_URI");
        }
        e
    }

    /// Build the CUPS filter/backend argument vector:
    /// `[job-id, user, title, copies, options]` plus optional `[data_file]`
    /// ONLY when `with_file == true`.
    #[must_use]
    pub fn argv(&self, with_file: bool) -> Vec<String> {
        let mut a = vec![
            self.job_id.to_string(),
            self.username.clone(),
            self.title.clone(),
            self.copies.to_string(),
            self.options.clone(),
        ];
        if with_file {
            a.push(self.data_file.to_string_lossy().into_owned());
        }
        a
    }

    /// Create a clone of this [`JobSpec`] targeting one document in a
    /// multi-document print job (with matching [`SpawnOptions`] metadata).
    #[must_use]
    pub fn for_document(
        &self,
        doc: &JobDocument,
        base_opts: &SpawnOptions,
    ) -> (Self, SpawnOptions) {
        let mut spec = self.clone();
        spec.data_file.clone_from(&doc.data_file);
        spec.src_type.clone_from(&doc.src_type);
        let mut opts = base_opts.clone();
        opts.document_number = Some(doc.number);
        opts.document_name.clone_from(&doc.name);
        (spec, opts)
    }

    /// Resolve the filter chain + spawn all stages (`start_job`) using default
    /// hardened [`SpawnOptions`].
    ///
    /// Preserves full backward compatibility with Wave-1 callers while enforcing
    /// all P0 security fixes (multi-filter `argv[6]`, executable containment &
    /// safety, `DEVICE_URI` stripping from filters, `statbuf` stderr parsing,
    /// and process-group isolation).
    pub fn spawn(&self, chain: &[mime_db::Conv]) -> io::Result<Pipeline> {
        self.spawn_with_options(chain, &SpawnOptions::default())
    }

    /// Resolve and spawn the full filter+backend pipeline with explicit [`SpawnOptions`].
    #[allow(clippy::too_many_lines)]
    pub fn spawn_with_options(
        &self,
        chain: &[mime_db::Conv],
        opts: &SpawnOptions,
    ) -> io::Result<Pipeline> {
        // Validate backend URI scheme & executable BEFORE spawning any filters so
        // invalid URIs/backends fail fast without side effects.
        // CRYPTO-36: `self.backend`, when non-empty, MUST match `expected_backend`
        // derived from `self.device_uri` so network sandbox policy cannot diverge.
        let expected_backend = try_backend_for_uri(&self.device_uri)?;
        let backend_name = if self.backend.is_empty() {
            expected_backend.as_str()
        } else {
            validate_program_name(&self.backend)?;
            if self.backend != expected_backend {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "backend '{}' does not match device URI backend '{}'",
                        self.backend, expected_backend
                    ),
                ));
            }
            expected_backend.as_str()
        };
        let bprog = resolve_trusted_executable_with_upg(
            &self.backend_dir,
            backend_name,
            &opts.security,
            opts.allow_upg_group_writable_for,
        )?;
        let active_filters = self.resolve_active_filters_with_upg(
            chain,
            &opts.security,
            opts.allow_upg_group_writable_for,
        )?;

        let filter_mode = opts.stage_sandbox_mode(false);
        let backend_mode = opts.stage_sandbox_mode(true);
        let filter_cups_exec = if active_filters.is_empty() {
            None
        } else {
            resolve_cups_exec_for_mode(opts, filter_mode, &self.filter_dir, &self.backend_dir)?
        };
        let backend_cups_exec =
            resolve_cups_exec_for_mode(opts, backend_mode, &self.filter_dir, &self.backend_dir)?;

        let (eff_user, _) = current_euid_egid();
        if !active_filters.is_empty() {
            let mut f_sb = opts.sandbox.clone();
            f_sb.mode = filter_mode;
            validate_stage_privilege_drop(eff_user, false, &f_sb, filter_cups_exec.is_some())?;
        }
        {
            let mut b_sb = opts.sandbox.clone();
            b_sb.mode = backend_mode;
            validate_stage_privilege_drop(eff_user, true, &b_sb, backend_cups_exec.is_some())?;
        }

        let (status_sink, internal_rx, status_dropped) = make_status_channel(opts);

        // BUG-14: Allocate BackChannel (fd 3) and SideChannel (fd 4) ONLY when
        // filters are present to communicate with the backend, wire the ends into
        // children with FD_CLOEXEC cleared via `sys::wire_child_fds`, and drop all
        // parent copies immediately after spawn so zero FDs leak.
        let (bc_reader, bc_writer) = if opts.enable_backchannel && !active_filters.is_empty() {
            let (r, w) = BackChannel::new()?.split();
            (Some(r), Some(w))
        } else {
            (None, None)
        };
        let (sc_filter, sc_backend) = if opts.enable_sidechannel && !active_filters.is_empty() {
            let (f, b) = SideChannel::new()?.split();
            (Some(f), Some(b))
        } else {
            (None, None)
        };

        let data = sys::open_readonly_nofollow(&self.data_file)?;
        let mut guard = self.spawn_filter_stages(
            &active_filters,
            data.into(),
            opts,
            filter_cups_exec.as_deref(),
            &status_sink,
            None,
            bc_reader.as_ref(),
            sc_filter.as_ref(),
        )?;
        // Close parent copies of filter-side backchannel/sidechannel FDs immediately.
        drop(bc_reader);
        drop(sc_filter);

        // Backend: receives `argv(true)` ONLY when no filters ran (`input_is_file == true`).
        let backend_args = self.argv(guard.input_is_file);
        let backend_env = self.build_stage_env(&self.src_type, &self.dst_type, true, opts);
        let allow_backend_net =
            opts.sandbox.allow_network || is_network_backend_scheme(backend_name);
        let mut bc = build_stage_command(
            &bprog,
            &self.printer,
            &backend_args,
            &backend_env,
            true,
            allow_backend_net,
            opts,
            backend_cups_exec.as_deref(),
            &mut guard.temp_profiles,
        )?;
        apply_process_group(&mut bc, opts.process_group, guard.pgid);

        // Wire backend-side fd 3 (backchannel write end) and fd 4 (sidechannel backend end).
        let mut backend_fds: Vec<(OwnedFd, RawFd)> = Vec::new();
        if let Some(w) = bc_writer {
            backend_fds.push((w.into(), CUPS_BC_FD));
        }
        if let Some(sc_b) = sc_backend {
            backend_fds.push((sc_b.into_owned_fd(), CUPS_SC_FD));
        }
        if !backend_fds.is_empty() {
            sys::wire_child_fds(&mut bc, backend_fds)?;
        }

        let backend_stdout_cfg = if opts.capture_backend_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        };
        let next_stdin = guard.next_stdin.take().unwrap_or_else(Stdio::null);
        bc.stdin(next_stdin)
            .stdout(backend_stdout_cfg)
            .stderr(Stdio::piped());

        let mut backend = match bc.spawn() {
            Ok(c) => c,
            Err(e) => {
                // `guard` drops automatically here, killing/reaping all spawned
                // filters, joining status threads, and cleaning temp profiles (`BUG-16`).
                return Err(io::Error::new(
                    e.kind(),
                    format!("{}: {e}", bprog.display()),
                ));
            }
        };
        // Drop `bc` immediately so parent closes backend-side fd 3/4 OwnedFds (`BUG-14`).
        drop(bc);

        if opts.process_group && guard.pgid.is_none() {
            guard.pgid = i32::try_from(backend.id()).ok();
        }
        let backend_stdout = backend.stdout.take();
        if let Some(stderr) = backend.stderr.take() {
            guard.status_threads.push(status_sink.spawn_reader(
                stderr,
                format!("backend:{backend_name}"),
                true,
            ));
        }

        let (filters, pgid, status_threads, temp_profiles) = guard.disarm();
        Ok(Pipeline {
            filters,
            backend,
            pgid,
            status_rx: internal_rx,
            status_dropped,
            status_threads,
            backchannel: None,
            sidechannel: None,
            backend_stdout,
            final_exit: None,
            _temp_profiles: temp_profiles,
        })
    }

    /// Spawn ONLY the filter stages (no backend), directing the last filter's
    /// stdout to `final_stdout`. Used by `cupsfilter` and filter chain testing.
    pub fn spawn_filters_only(
        &self,
        chain: &[mime_db::Conv],
        opts: &SpawnOptions,
        final_stdout: Stdio,
    ) -> io::Result<FilterRun> {
        let active_filters = self.resolve_active_filters_with_upg(
            chain,
            &opts.security,
            opts.allow_upg_group_writable_for,
        )?;
        if active_filters.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "filter chain contains no executable filters",
            ));
        }

        let filter_mode = opts.stage_sandbox_mode(false);
        let cups_exec =
            resolve_cups_exec_for_mode(opts, filter_mode, &self.filter_dir, &self.backend_dir)?;
        let (eff_user, _) = current_euid_egid();
        let mut f_sb = opts.sandbox.clone();
        f_sb.mode = filter_mode;
        validate_stage_privilege_drop(eff_user, false, &f_sb, cups_exec.is_some())?;
        let data = sys::open_readonly_nofollow(&self.data_file)?;
        let (status_sink, internal_rx, status_dropped) = make_status_channel(opts);
        let guard = self.spawn_filter_stages(
            &active_filters,
            data.into(),
            opts,
            cups_exec.as_deref(),
            &status_sink,
            Some(final_stdout),
            None,
            None,
        )?;

        let (mut filters, pgid, status_threads, temp_profiles) = guard.disarm();
        let stdout = filters.last_mut().and_then(|c| c.stdout.take());
        Ok(FilterRun {
            filters,
            stdout,
            pgid,
            status_rx: internal_rx,
            status_dropped,
            status_threads,
            _temp_profiles: temp_profiles,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_filter_stages(
        &self,
        active_filters: &[Stage],
        initial_stdin: Stdio,
        opts: &SpawnOptions,
        cups_exec: Option<&Path>,
        status_sink: &StatusSink,
        mut final_stdout: Option<Stdio>,
        bc_reader: Option<&PipeReader>,
        sc_filter: Option<&SideChannelEnd>,
    ) -> io::Result<PartialSpawnGuard> {
        let mut guard = PartialSpawnGuard {
            filters: Vec::with_capacity(active_filters.len()),
            next_stdin: Some(initial_stdin),
            input_is_file: opts.input_is_file,
            pgid: None,
            status_threads: Vec::with_capacity(active_filters.len()),
            temp_profiles: Vec::new(),
            armed: true,
        };
        let last_idx = active_filters.len().saturating_sub(1);
        let pipe_last_to_backend = final_stdout.is_none();

        for (idx, stage) in active_filters.iter().enumerate() {
            // P0 FIX: pass `data_file` as `argv[6]` ONLY to the first stage when
            // reading from a file; subsequent stages receive 5 args and read stdin!
            let stage_args = self.argv(guard.input_is_file);
            let env = self.build_stage_env(&stage.src_type, &self.dst_type, false, opts);
            let mut cmd = build_stage_command(
                &stage.program,
                &self.printer,
                &stage_args,
                &env,
                false,
                false,
                opts,
                cups_exec,
                &mut guard.temp_profiles,
            )?;
            apply_process_group(&mut cmd, opts.process_group, guard.pgid);

            // Wire filter-side fd 3 (backchannel read end) and fd 4 (sidechannel filter end).
            let mut filter_fds: Vec<(OwnedFd, RawFd)> = Vec::new();
            if let Some(r) = bc_reader {
                filter_fds.push((r.try_clone()?.into(), CUPS_BC_FD));
            }
            if let Some(sc_f) = sc_filter {
                filter_fds.push((sc_f.try_clone_fd()?, CUPS_SC_FD));
            }
            if !filter_fds.is_empty() {
                sys::wire_child_fds(&mut cmd, filter_fds)?;
            }

            let stage_stdout = if idx == last_idx && !pipe_last_to_backend {
                final_stdout.take().unwrap_or_else(Stdio::inherit)
            } else {
                Stdio::piped()
            };
            let stage_stdin = guard.next_stdin.take().unwrap_or_else(Stdio::null);
            cmd.stdin(stage_stdin)
                .stdout(stage_stdout)
                .stderr(Stdio::piped());

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("{}: {e}", stage.program.display()),
                    ));
                }
            };
            // Drop `cmd` immediately so cloned fd 3/4 OwnedFds close in parent.
            drop(cmd);

            if opts.process_group && guard.pgid.is_none() {
                guard.pgid = i32::try_from(child.id()).ok();
            }
            if let Some(stderr) = child.stderr.take() {
                let name = stage
                    .program
                    .file_name()
                    .map_or_else(|| "filter".into(), |n| n.to_string_lossy().into_owned());
                guard.status_threads.push(status_sink.spawn_reader(
                    stderr,
                    format!("filter[{idx}]:{name}"),
                    false,
                ));
            }
            guard.next_stdin = Some(if idx < last_idx || pipe_last_to_backend {
                child.stdout.take().map_or_else(Stdio::null, Into::into)
            } else {
                Stdio::null()
            });
            guard.input_is_file = false;
            guard.filters.push(child);
        }

        Ok(guard)
    }

    /// Resolve and security-verify every non-passthrough (`!= "-"`) filter in `chain`.
    pub fn resolve_active_filters(
        &self,
        chain: &[mime_db::Conv],
        policy: &SecurityPolicy,
    ) -> io::Result<Vec<Stage>> {
        self.resolve_active_filters_with_upg(chain, policy, None)
    }

    fn resolve_active_filters_with_upg(
        &self,
        chain: &[mime_db::Conv],
        policy: &SecurityPolicy,
        allow_upg_for: Option<(u32, u32)>,
    ) -> io::Result<Vec<Stage>> {
        let mut stages = Vec::new();
        let mut current_type = self.src_type.clone();
        for conv in chain {
            if conv.program == "-" {
                if !conv.dst.contains('*') {
                    current_type.clone_from(&conv.dst);
                }
                continue;
            }
            let prog = resolve_trusted_executable_with_upg(
                &self.filter_dir,
                &conv.program,
                policy,
                allow_upg_for,
            )?;
            let src_type = if conv.src.contains('*') {
                current_type.clone()
            } else {
                conv.src.clone()
            };
            let dst_type = if conv.dst.contains('*') {
                self.dst_type.clone()
            } else {
                conv.dst.clone()
            };
            stages.push(Stage {
                program: prog,
                src_type,
                dst_type: dst_type.clone(),
            });
            current_type = dst_type;
        }
        Ok(stages)
    }
}

/// RAII cleanup guard ensuring any partial pipeline spawn failure (whether from
/// `build_stage_command`, `wire_child_fds`, or `Command::spawn`) kills and reaps
/// all already-spawned children, joins all `status_threads`, and deletes temp
/// profile files (`BUG-16`).
struct PartialSpawnGuard {
    filters: Vec<Child>,
    next_stdin: Option<Stdio>,
    input_is_file: bool,
    pgid: Option<i32>,
    status_threads: Vec<JoinHandle<()>>,
    temp_profiles: Vec<TempProfileFile>,
    armed: bool,
}

impl PartialSpawnGuard {
    fn disarm(
        mut self,
    ) -> (
        Vec<Child>,
        Option<i32>,
        Vec<JoinHandle<()>>,
        Vec<TempProfileFile>,
    ) {
        self.armed = false;
        (
            std::mem::take(&mut self.filters),
            self.pgid.take(),
            std::mem::take(&mut self.status_threads),
            std::mem::take(&mut self.temp_profiles),
        )
    }
}

impl Drop for PartialSpawnGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        drop(self.next_stdin.take());
        if let Some(g) = self.pgid.take() {
            let _ = kill_process_group(g, KillSignal::Kill);
        }
        for c in &mut self.filters {
            let _ = c.kill();
        }
        for c in &mut self.filters {
            let _ = c.wait();
        }
        self.filters.clear();
        for handle in self.status_threads.drain(..) {
            let _ = handle.join();
        }
    }
}

#[derive(Clone)]
enum StatusSink {
    Bounded {
        tx: mpsc::SyncSender<StatusMessage>,
        dropped: Arc<AtomicU64>,
    },
    Unbounded(mpsc::Sender<StatusMessage>),
}

impl StatusSink {
    fn spawn_reader<R>(&self, reader: R, stage: String, is_backend: bool) -> JoinHandle<()>
    where
        R: io::Read + Send + 'static,
    {
        match self {
            Self::Bounded { tx, dropped } => spawn_stderr_reader_bounded(
                reader,
                stage,
                is_backend,
                tx.clone(),
                Arc::clone(dropped),
            ),
            Self::Unbounded(tx) => spawn_stderr_reader(reader, stage, is_backend, tx.clone()),
        }
    }
}

fn make_status_channel(
    opts: &SpawnOptions,
) -> (
    StatusSink,
    Option<mpsc::Receiver<StatusMessage>>,
    Arc<AtomicU64>,
) {
    let dropped = Arc::new(AtomicU64::new(0));
    if let Some(ext) = &opts.status_sync_tx {
        (
            StatusSink::Bounded {
                tx: ext.clone(),
                dropped: Arc::clone(&dropped),
            },
            None,
            dropped,
        )
    } else if let Some(ext) = &opts.status_tx {
        (StatusSink::Unbounded(ext.clone()), None, dropped)
    } else {
        let (tx, rx) = mpsc::sync_channel(DEFAULT_STATUS_CHANNEL_CAPACITY);
        (
            StatusSink::Bounded {
                tx,
                dropped: Arc::clone(&dropped),
            },
            Some(rx),
            dropped,
        )
    }
}

/// Validate privilege-drop and sandboxing invariants before spawning a stage.
///
/// Security invariants when running as root (`eff_user == 0`):
/// - Refuses to execute an untrusted filter stage (`!is_backend`) as `uid 0`
///   when sandboxing is active (`mode != Sandboxing::Off`).
/// - Refuses to drop privileges or enforce sandboxing without `cups-exec`:
///   stable Rust's `CommandExt::{uid, gid}` cannot clear supplementary root
///   groups (`CommandExt::groups` is unstable `#![feature(setgroups)]`), whereas
///   `cups-exec` calls `yindle_sys::drop_privileges` (`initgroups`/`setgroups(0, NULL)`
///   + `setgid` + `setuid` + `PR_SET_NO_NEW_PRIVS` + Landlock).
pub fn validate_stage_privilege_drop(
    eff_user: u32,
    is_backend: bool,
    sandbox: &SandboxConfig,
    has_cups_exec: bool,
) -> io::Result<()> {
    if eff_user != 0 {
        return Ok(());
    }
    if !is_backend && sandbox.mode != cups_config::Sandboxing::Off && sandbox.uid.unwrap_or(0) == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to execute sandboxed filter as uid 0 (root)",
        ));
    }
    // SBX-03: Never run a non-root UID with root GID 0 (or missing GID that
    // would inherit cupsd's egid 0).
    if sandbox.uid.is_some_and(|u| u != 0) && sandbox.gid.unwrap_or(0) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to execute non-root stage with gid 0 (root group)",
        ));
    }
    let wants_drop = sandbox.uid.is_some_and(|u| u != 0) || sandbox.gid.is_some_and(|g| g != 0);
    if !has_cups_exec && (sandbox.mode != cups_config::Sandboxing::Off || wants_drop) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "root sandboxing/privilege drop requires cups-exec to clear supplementary root groups",
        ));
    }
    Ok(())
}

/// Resolve and security-verify `cups-exec` for a stage with `stage_mode` (`CRYPTO-13`).
///
/// Discovers `<server_bin>/daemon/cups-exec` for both root and non-root callers
/// whenever `stage_mode != Sandboxing::Off` (or root privilege drop is requested),
/// and fails closed under `Sandboxing::Strict` if `cups-exec` is absent.
fn resolve_cups_exec_for_mode(
    opts: &SpawnOptions,
    stage_mode: cups_config::Sandboxing,
    filter_dir: &Path,
    backend_dir: &Path,
) -> io::Result<Option<PathBuf>> {
    let (eff_user, _) = current_euid_egid();
    let wants_root_drop = eff_user == 0
        && (opts.sandbox.uid.is_some_and(|u| u != 0) || opts.sandbox.gid.is_some_and(|g| g != 0));
    if stage_mode == cups_config::Sandboxing::Off && !wants_root_drop {
        return Ok(None);
    }

    let candidate = if let Some(ref exec_path) = opts.sandbox.cups_exec_path {
        Some(exec_path.clone())
    } else {
        let base = opts
            .server_bin
            .clone()
            .or_else(|| filter_dir.parent().map(Path::to_path_buf))
            .or_else(|| backend_dir.parent().map(Path::to_path_buf));
        base.map(|b| b.join("daemon").join("cups-exec"))
            .filter(|p| p.is_file())
    };

    let Some(exec_path) = candidate else {
        if stage_mode == cups_config::Sandboxing::Strict {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Sandboxing::Strict requires cups-exec binary under ServerBin/daemon/cups-exec",
            ));
        }
        return Ok(None);
    };
    let parent = exec_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "cups-exec path has no parent directory",
        )
    })?;
    let name = exec_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid cups-exec filename"))?;
    let verified = resolve_trusted_executable_with_upg(
        parent,
        name,
        &opts.security,
        opts.allow_upg_group_writable_for,
    )?;
    Ok(Some(verified))
}

#[allow(clippy::too_many_arguments)]
fn build_stage_command(
    program: &Path,
    argv0: &str,
    stage_args: &[String],
    env: &HashMap<String, String>,
    is_backend: bool,
    allow_network: bool,
    opts: &SpawnOptions,
    cups_exec: Option<&Path>,
    temp_profiles: &mut Vec<TempProfileFile>,
) -> io::Result<Command> {
    let (eff_user, eff_group) = current_euid_egid();
    build_stage_command_for_ids(
        program,
        argv0,
        stage_args,
        env,
        is_backend,
        allow_network,
        opts,
        cups_exec,
        eff_user,
        eff_group,
        temp_profiles,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_stage_command_for_ids(
    program: &Path,
    argv0: &str,
    stage_args: &[String],
    env: &HashMap<String, String>,
    is_backend: bool,
    allow_network: bool,
    opts: &SpawnOptions,
    cups_exec: Option<&Path>,
    eff_user: u32,
    eff_group: u32,
    temp_profiles: &mut Vec<TempProfileFile>,
) -> io::Result<Command> {
    let stage_mode = opts.stage_sandbox_mode(is_backend);
    let mut stage_sb = opts.sandbox.clone();
    stage_sb.mode = stage_mode;
    validate_stage_privilege_drop(eff_user, is_backend, &stage_sb, cups_exec.is_some())?;

    let (run_user, run_group) = if eff_user == 0 {
        let u = opts.sandbox.uid.unwrap_or(eff_user);
        let g = if u != 0 {
            // SBX-03: non-root uid MUST use a validated non-zero gid (already
            // enforced by `validate_stage_privilege_drop`).
            opts.sandbox.gid.unwrap_or(0)
        } else {
            opts.sandbox.gid.unwrap_or(eff_group)
        };
        (u, g)
    } else {
        (eff_user, eff_group)
    };

    if let Some(exec_bin) = cups_exec {
        let profile_arg: String = if has_custom_cups_exec_profile_overrides(&opts.sandbox) {
            let text =
                render_cups_exec_profile(stage_mode, is_backend, allow_network, &opts.sandbox)?;
            let tf = TempProfileFile::create(opts.temp_dir.as_deref(), &text)?;
            let p = tf.path().to_string_lossy().into_owned();
            temp_profiles.push(tf);
            p
        } else {
            sandbox_profile_name_for_stage(stage_mode, is_backend, allow_network).to_string()
        };
        let exec_args = build_cups_exec_args(
            &profile_arg,
            run_user,
            run_group,
            opts.sandbox.nice,
            program,
            argv0,
            stage_args,
        );
        let mut cmd = Command::new(exec_bin);
        cmd.args(exec_args).env_clear().envs(env);
        if opts.sandbox.require_landlock {
            cmd.env("YINDLE_REQUIRE_LANDLOCK", "1");
        }
        return Ok(cmd);
    }

    let mut cmd = Command::new(program);
    cmd.arg0(argv0).args(stage_args).env_clear().envs(env);
    Ok(cmd)
}

fn apply_process_group(cmd: &mut Command, enabled: bool, existing_pgid: Option<i32>) {
    if enabled {
        cmd.process_group(existing_pgid.unwrap_or(0));
    }
}

/// The backend name for a device URI: strictly validated RFC 3986 scheme part,
/// with CUPS's historical aliases (`http`/`https`/`ipps` -> `ipp`).
///
/// Returns an empty string for malformed or malicious URIs (which fails closed
/// during executable resolution). Use [`try_backend_for_uri`] for detailed errors.
#[must_use]
pub fn backend_for_uri(device_uri: &str) -> String {
    try_backend_for_uri(device_uri).unwrap_or_default()
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn build_stage_command_for_root_ids_covers_uid_gid_selection() {
        let mut opts = SpawnOptions::default();
        opts.sandbox.mode = cups_config::Sandboxing::Strict;
        opts.sandbox.uid = Some(7);
        opts.sandbox.gid = Some(7);
        let env = HashMap::new();
        let mut temps = Vec::new();
        let cmd = build_stage_command_for_ids(
            Path::new("/usr/lib/cups/filter/f"),
            "lp0",
            &["1".into()],
            &env,
            false,
            false,
            &opts,
            Some(Path::new("/usr/lib/cups/daemon/cups-exec")),
            0,
            0,
            &mut temps,
        )
        .expect("root filter with cups-exec and uid/gid");
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args[1], "7");
        assert_eq!(args[2], "7");

        // Root backend with uid=None keeps eff_user/eff_group (0, 0).
        let mut b_opts = SpawnOptions::default();
        b_opts.sandbox.mode = cups_config::Sandboxing::Strict;
        b_opts.sandbox.uid = None;
        b_opts.sandbox.gid = None;
        let bcmd = build_stage_command_for_ids(
            Path::new("/usr/lib/cups/backend/ipp"),
            "lp0",
            &["1".into()],
            &env,
            true,
            true,
            &b_opts,
            Some(Path::new("/usr/lib/cups/daemon/cups-exec")),
            0,
            0,
            &mut temps,
        )
        .expect("root backend with cups-exec and no drop");
        let bargs: Vec<_> = bcmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(bargs[0], "strict-net-backend");
        assert_eq!(bargs[1], "0");
        assert_eq!(bargs[2], "0");
    }
}
