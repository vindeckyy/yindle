//! Real event-driven async job scheduler (`scheduler/job.c`).
//!
//! Features:
//! - Event-driven wakeup (`tokio::sync::Notify`) triggered on job submission,
//!   completion, cancellation, printer resume/modify, and job release/move.
//! - Periodic housekeeping timer: `hold-until` release, `MaxHoldTime`,
//!   delayed retries (`JobRetryInterval`), `MaxJobTime`, `PreserveJobFiles`,
//!   `PreserveJobHistory`, `AutoPurgeJobs`, `MaxJobs`, `DirtyCleanInterval`,
//!   and on-demand `IdleExitTimeout`.
//! - Concurrent multi-printer dispatch per tick with `FilterLimit` budget
//!   enforcement and `MaxActiveJobs` cap.
//! - Strict paused/stopped check (`p.state == STOPPED || !p.accepting`).
//! - Class routing via `Registry::resolve_class_member` + round-robin selection.
//! - Atomic TOCTOU-free `Pending -> Processing` transition under write lock.
//! - Multi-document execution (`JobSpec::for_document`), real job options
//!   (`format_job_options`), sanitized `PassEnv`/`SetEnv` (`is_prohibited_env`),
//!   `SpawnOptions::from_cups_config`, and `DataDir`-based PPD/DRV resolution.
//! - Live cancellation via `ops::Ctx::on_cancel_job` -> `Pipeline::kill_job(JobKillDelay)`
//!   without ever overwriting a `Canceled` job back to `Completed`.
//! - Full `BackendExit` + `ErrorPolicy` (`retry-job`, `retry-current-job`,
//!   `abort-job`, `stop-printer`) and live `StatusEvent` consumption
//!   (`STATE:`, `INFO:`, `PAGE:`, `ATTR:`, `PPD:`).

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use cups_config::{Config, PrintcapFormat, Sandboxing};
use cups_dbus::Notifier;
use cups_log::Level;
use events::{Event, Subscriptions};
use ipp_codec::{tags, Attribute, Value};
use job::{Job, JobState, Jobs};
use mime_db::MimeDb;
use ops::{CancelJobHook, EventSignal};
use pipeline::{
    build_cups_exec_args, format_job_options, parse_ppd_filters, resolve_trusted_executable,
    resolve_trusted_executable_with_upg, sandbox_profile_name, try_backend_for_uri, BackendExit,
    JobDocument, JobSpec, LogSeverity, PageEvent, Pipeline, PipelineExit, SandboxConfig,
    SecurityPolicy, SpawnOptions, StateChange, StatusEvent, StatusMessage,
};
use printer::{pstate, Printer, Registry};
use tokio::sync::{watch, Notify};

use crate::logging::{emit_dbus_event_for_config, map_pipeline_severity, LogManager};
use crate::metrics::{FilterCostGuard, Metrics};

/// Default `PageLogFormat` when unspecified in `cupsd.conf`.
const DEFAULT_PAGE_LOG_FORMAT: &str =
    "%p %u %j %T %P %C %{job-billing} %{job-originating-host-name} %{job-name} %{media} %{sides}";

/// Maximum PPD size accepted when reading `{ServerRoot}/ppd/{name}.ppd` or
/// capturing `cups-driverd cat` output (`BUG-20`).
const MAX_PPD_BYTES: u64 = 2 * 1024 * 1024;

/// Hard wall-clock timeout for `cups-driverd cat` PPD fetches (`BUG-20`).
const DRIVERD_TIMEOUT: Duration = Duration::from_secs(15);

/// Safe baseline `PATH` for `cups-driverd` helper execution (`BUG-20`).
const SAFE_HELPER_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/bin:/bin";

/// Printer state reasons owned by the scheduler that untrusted filter stages
/// cannot clear or remove via `STATE:` messages (`BUG-75`).
const SCHEDULER_OWNED_REASONS: &[&str] = &[
    "paused",
    "hold-new-jobs",
    "moving-to-paused",
    "shutdown",
    "stopping",
];

/// Bounds on `STATE:` / `ATTR:` / `INFO:` updates from child stages (`BUG-75`).
const MAX_PRINTER_REASONS: usize = 64;
const MAX_REASON_LEN: usize = 128;
const MAX_ATTR_ITEMS: usize = 32;
const MAX_ATTR_VALUE_LEN: usize = 256;
const MAX_STATE_MESSAGE_LEN: usize = 1024;

/// Control handle for one currently executing job pipeline.
struct ActiveJobHandle {
    printer: String,
    started_at: Instant,
    cancel_flag: Arc<AtomicBool>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_kill_ms: Arc<AtomicU64>,
    timeout_flag: Arc<AtomicBool>,
}

/// Per-job retry bookkeeping for `JobRetryLimit` / `JobRetryInterval`.
#[derive(Debug, Clone, Copy, Default)]
struct RetryInfo {
    attempts: u32,
    next_retry_at: i64,
}

/// Runtime knobs for the scheduler loop (configurable for fast unit/integration tests).
#[derive(Debug, Clone, Copy)]
pub struct SchedulerOptions {
    /// Housekeeping poll interval (default 1s).
    pub housekeeping_interval: Duration,
    /// On-demand `-l` mode (enables `IdleExitTimeout`).
    pub on_demand: bool,
}

impl Default for SchedulerOptions {
    fn default() -> Self {
        Self {
            housekeeping_interval: Duration::from_secs(1),
            on_demand: false,
        }
    }
}

/// Shared event-driven job scheduler.
pub struct Scheduler {
    cfg: Arc<RwLock<Arc<Config>>>,
    registry: Arc<RwLock<Registry>>,
    jobs: Arc<RwLock<Jobs>>,
    mime: Arc<RwLock<Arc<MimeDb>>>,
    subs: Arc<RwLock<Subscriptions>>,
    log: Arc<LogManager>,
    metrics: Arc<Metrics>,
    dbus: Arc<Notifier>,
    server_root: Arc<RwLock<PathBuf>>,
    wakeup: Arc<Notify>,
    active_jobs: Arc<Mutex<HashMap<i32, ActiveJobHandle>>>,
    retries: Arc<Mutex<HashMap<i32, RetryInfo>>>,
    class_rr: Arc<Mutex<HashMap<String, usize>>>,
    dirty: Arc<AtomicBool>,
    last_activity: Arc<Mutex<Instant>>,
    options: SchedulerOptions,
}

impl Scheduler {
    /// Construct a new [`Scheduler`] attached to daemon state.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: Arc<RwLock<Arc<Config>>>,
        registry: Arc<RwLock<Registry>>,
        jobs: Arc<RwLock<Jobs>>,
        mime: Arc<RwLock<Arc<MimeDb>>>,
        subs: Arc<RwLock<Subscriptions>>,
        log: Arc<LogManager>,
        metrics: Arc<Metrics>,
        dbus: Arc<Notifier>,
        server_root: Arc<RwLock<PathBuf>>,
        options: SchedulerOptions,
    ) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            registry,
            jobs,
            mime,
            subs,
            log,
            metrics,
            dbus,
            server_root,
            wakeup: Arc::new(Notify::new()),
            active_jobs: Arc::new(Mutex::new(HashMap::new())),
            retries: Arc::new(Mutex::new(HashMap::new())),
            class_rr: Arc::new(Mutex::new(HashMap::new())),
            dirty: Arc::new(AtomicBool::new(false)),
            last_activity: Arc::new(Mutex::new(Instant::now())),
            options,
        })
    }

    /// Wake the scheduler loop immediately (job submitted/released/completed, printer resumed).
    pub fn notify(&self) {
        self.touch_activity();
        self.wakeup.notify_one();
    }

    /// Record daemon activity (resets `IdleExitTimeout` clock).
    pub fn touch_activity(&self) {
        *self
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }

    /// Mark persistent config/cache state dirty so `DirtyCleanInterval` flushes it.
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    /// Return an [`ops::CancelJobHook`] wired to [`Self::cancel_job`].
    #[must_use]
    pub fn cancel_hook(self: &Arc<Self>) -> CancelJobHook {
        let sched = Arc::clone(self);
        Arc::new(move |job_id: u32| {
            if let Ok(id) = i32::try_from(job_id) {
                sched.cancel_job(id);
            }
        })
    }

    /// Signal an active running job to cancel via `Pipeline::kill_job(JobKillDelay)`.
    pub fn cancel_job(&self, job_id: i32) {
        self.touch_activity();
        let active = self
            .active_jobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(handle) = active.get(&job_id) {
            handle.cancel_flag.store(true, Ordering::SeqCst);
            self.log.err(
                Level::Info,
                format!("[Job {job_id}] Cancellation requested for active pipeline."),
            );
        }
        drop(active);
        self.retries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&job_id);
        self.wakeup.notify_one();
    }

    /// Number of currently executing job pipelines.
    #[must_use]
    pub fn active_job_count(&self) -> usize {
        self.active_jobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Snapshot current config.
    fn current_cfg(&self) -> Arc<Config> {
        Arc::clone(
            &self
                .cfg
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Snapshot current MIME database.
    fn current_mime(&self) -> Arc<MimeDb> {
        Arc::clone(
            &self
                .mime
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Snapshot current `ServerRoot`.
    fn current_server_root(&self) -> PathBuf {
        self.server_root
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Run the event-driven scheduler loop until `shutdown_rx` signals `true`
    /// (or `IdleExitTimeout` fires in on-demand mode, sending `true` on `idle_exit_tx`).
    pub async fn run(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
        idle_exit_tx: Option<watch::Sender<bool>>,
    ) {
        let mut interval = tokio::time::interval(self.options.housekeeping_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_dirty_flush = Instant::now();

        // Immediate boot tick to dispatch recovered/pending jobs right away.
        self.dispatch_pending();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = self.wakeup.notified() => {
                    self.dispatch_pending();
                }
                _ = interval.tick() => {
                    self.run_housekeeping(&mut last_dirty_flush);
                    self.dispatch_pending();
                    if self.should_idle_exit() {
                        self.log.err(Level::Info, "IdleExitTimeout reached; initiating graceful exit.");
                        if let Some(ref tx) = idle_exit_tx {
                            let _ = tx.send(true);
                        }
                        break;
                    }
                }
            }
        }
    }

    /// Gracefully stop and requeue all active jobs during daemon shutdown (`BUG-18`).
    ///
    /// Uses a dedicated `shutdown_flag` (separate from `cancel_flag`) and caps
    /// the shutdown `kill_delay` to `<= max_wait / 2` so slow/ignoring pipelines
    /// receive `SIGKILL` well before `cupsd` exits and in-flight jobs are requeued
    /// to `Pending` with spool files preserved rather than permanently canceled.
    pub async fn shutdown_active_jobs(&self, max_wait: Duration) {
        let half_ms = u64::try_from((max_wait / 2).as_millis())
            .unwrap_or(1_000)
            .clamp(100, 10_000);
        {
            let active = self
                .active_jobs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (job_id, handle) in active.iter() {
                handle.shutdown_kill_ms.store(half_ms, Ordering::Release);
                handle.shutdown_flag.store(true, Ordering::SeqCst);
                self.log.err(
                    Level::Info,
                    format!("[Job {job_id}] Stopping active job for scheduler shutdown (requeue)."),
                );
            }
        }
        let deadline = Instant::now() + max_wait;
        while self.active_job_count() > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Flush `printers.conf`, `classes.conf`, `subscriptions.conf`, `job.cache`,
    /// and optional `Printcap` atomically to disk (`BUG-77`).
    ///
    /// Clears `dirty` via atomic `swap(false, AcqRel)` at entry so concurrent
    /// state mutations arriving during disk I/O are never lost, and re-marks
    /// `dirty` if any write fails so the next `DirtyCleanInterval` retries.
    pub fn flush_state(&self) {
        let _ = self.dirty.swap(false, Ordering::AcqRel);
        let cfg = self.current_cfg();
        let server_root = self.current_server_root();
        let perm = clamp_private_file_perm(cfg.files.config_file_perm);
        let mut all_ok = true;

        {
            let reg = self
                .registry
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(e) = reg.save_all(&server_root, perm) {
                all_ok = false;
                self.log.err(
                    Level::Warn,
                    format!("Unable to save printers/classes state: {e}"),
                );
            }
            if let Some(ref printcap) = cfg.files.printcap {
                if !printcap.is_empty() && !printcap.eq_ignore_ascii_case("none") {
                    if let Err(e) =
                        write_printcap_checked(Path::new(printcap), cfg.files.printcap_format, &reg)
                    {
                        all_ok = false;
                        self.log.err(
                            Level::Warn,
                            format!("Unable to write printcap {printcap}: {e}"),
                        );
                    }
                }
            }
        }

        {
            let subs = self
                .subs
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(e) = subs.save_file_with_mode(&server_root.join("subscriptions.conf"), perm)
            {
                all_ok = false;
                self.log.err(
                    Level::Warn,
                    format!("Unable to save subscriptions.conf: {e}"),
                );
            }
        }

        if let Some(ref cache_dir) = cfg.files.cache_dir {
            let cdir = PathBuf::from(cache_dir);
            match std::fs::create_dir_all(&cdir) {
                Ok(()) => {
                    let jobs = self
                        .jobs
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Err(e) = jobs.save_cache(&cdir.join("job.cache")) {
                        all_ok = false;
                        self.log
                            .err(Level::Warn, format!("Unable to save job.cache: {e}"));
                    }
                }
                Err(e) => {
                    all_ok = false;
                    self.log.err(
                        Level::Warn,
                        format!("Unable to create cache dir {}: {e}", cdir.display()),
                    );
                }
            }
        }

        if !all_ok {
            self.mark_dirty();
        }
    }

    /// Execute one housekeeping pass (subscription expiry, hold-until release,
    /// `MaxJobTime`, `PreserveJobFiles`/`PreserveJobHistory`/`AutoPurgeJobs`, `DirtyCleanInterval`).
    pub fn run_housekeeping(&self, last_dirty_flush: &mut Instant) {
        let cfg = self.current_cfg();
        let now_ts = job::now();
        let request_root = request_root_from(&cfg);

        // 1. Expire subscriptions.
        self.subs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .expire();

        // 2. Enforce `MaxJobTime` on running jobs.
        if cfg.cupsd.max_job_time > 0 {
            let max_dur = Duration::from_secs(u64::try_from(cfg.cupsd.max_job_time).unwrap_or(0));
            let active = self
                .active_jobs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (job_id, handle) in active.iter() {
                if handle.started_at.elapsed() >= max_dur
                    && !handle.timeout_flag.swap(true, Ordering::SeqCst)
                {
                    self.log.err(
                        Level::Error,
                        format!(
                            "[Job {job_id}] Exceeded MaxJobTime ({}s); aborting.",
                            cfg.cupsd.max_job_time
                        ),
                    );
                }
            }
        }

        // 3. Release due `hold-until` jobs & enforce `MaxHoldTime`.
        self.housekeep_held_jobs(&cfg, &request_root, now_ts);

        // 4. Enforce `PreserveJobFiles`, `PreserveJobHistory`, `AutoPurgeJobs`, `MaxJobs`.
        self.housekeep_job_retention(&cfg, &request_root, now_ts);

        // 5. Periodic `DirtyCleanInterval` state flush.
        let clean_interval =
            Duration::from_secs(u64::try_from(cfg.cupsd.dirty_clean_interval.max(1)).unwrap_or(30));
        if self.dirty.load(Ordering::Acquire) && last_dirty_flush.elapsed() >= clean_interval {
            self.flush_state();
            *last_dirty_flush = Instant::now();
        }
    }

    fn housekeep_held_jobs(&self, cfg: &Config, request_root: &Path, now_ts: i64) {
        let max_hold = i64::from(cfg.cupsd.max_hold_time);
        let mut mutated = false;
        let mut expired_held: Vec<(i32, String, String)> = Vec::new();
        let mut jg = self
            .jobs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for j in jg.values_mut() {
            if j.state != JobState::PendingHeld {
                continue;
            }
            // BUG-21: Keep open `Create-Job`/multi-document jobs awaiting data
            // in `PendingHeld` even when `hold_until` becomes due!
            let awaiting_data =
                j.files.is_empty() || j.reasons.iter().any(|r| r == "job-data-insufficient");
            if let Some(ref hold) = j.hold_until {
                if is_hold_until_due_from(hold, j.created_at, now_ts) {
                    j.hold_until = None;
                    j.reasons.retain(|r| r != "job-hold-until-specified");
                    if !awaiting_data {
                        j.state = JobState::Pending;
                        if j.reasons.is_empty() {
                            j.reasons.push("none".into());
                        }
                    }
                    let _ = j.save(request_root);
                    mutated = true;
                    continue;
                }
            }
            if max_hold > 0 && now_ts.saturating_sub(j.created_at) >= max_hold {
                j.state = JobState::Canceled;
                j.completed_at = Some(now_ts);
                j.reasons = vec!["job-canceled-by-system".into()];
                let _ = j.save(request_root);
                expired_held.push((j.id, j.dest.clone(), j.title.clone()));
                mutated = true;
            }
        }
        drop(jg);

        for (jid, dest, title) in expired_held {
            self.retries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&jid);
            self.metrics.record_job_terminal("canceled", None);
            self.emit_event(
                Event::JobCompleted,
                Some(&dest),
                Some(jid),
                Some(JobState::Canceled as i32),
                Some(title),
                format!("Job {jid} canceled after exceeding MaxHoldTime."),
            );
            self.subs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .expire_job_with_grace(jid);
        }
        if mutated {
            self.mark_dirty();
        }
    }

    fn housekeep_job_retention(&self, cfg: &Config, request_root: &Path, now_ts: i64) {
        let preserve_files = i64::from(cfg.cupsd.preserve_job_files);
        let preserve_history = i64::from(cfg.cupsd.preserve_job_history);
        let auto_purge = cfg.cupsd.job_auto_purge;
        let max_jobs = usize::try_from(cfg.cupsd.max_jobs.max(0)).unwrap_or(0);

        // Snapshot per-printer quota periods so `AutoPurgeJobs Yes` keeps completed
        // jobs only while needed for active quota windows (`BUG-110`).
        let quota_periods: HashMap<String, i64> = if auto_purge {
            let reg = self
                .registry
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            reg.printers
                .iter()
                .map(|(k, p)| (k.clone(), i64::from(p.quota_period.max(0))))
                .collect()
        } else {
            HashMap::new()
        };

        let mut purge_ids: Vec<i32> = Vec::new();
        let mut jg = self
            .jobs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        for j in jg.values_mut() {
            if !j.state.is_final() {
                continue;
            }
            let done_ts = j.completed_at.unwrap_or(j.created_at);
            let age = now_ts.saturating_sub(done_ts);

            // Clean spool data files (`PreserveJobFiles`).
            if cfg.cupsd.preserve_job_files < i32::MAX
                && age >= preserve_files
                && !j.files.is_empty()
            {
                for f in &j.files {
                    let _ = std::fs::remove_file(Job::data_path(request_root, j.id, f.num));
                }
                j.files.clear();
                let _ = j.save(request_root);
            }

            // Purge entire job history (`PreserveJobHistory` / `AutoPurgeJobs`, `BUG-110`).
            let history_expired = cfg.cupsd.preserve_job_history == 0
                || (cfg.cupsd.preserve_job_history < i32::MAX && age >= preserve_history);
            let quota_window = quota_periods.get(&j.dest).copied().unwrap_or(0);
            let outside_quota = quota_window <= 0 || age >= quota_window;
            if history_expired || (auto_purge && outside_quota) {
                purge_ids.push(j.id);
            }
        }

        for id in &purge_ids {
            let _ = jg.remove(request_root, *id);
        }

        // Enforce `MaxJobs` cap by purging oldest terminal jobs first.
        if max_jobs > 0 && jg.by_id.len() > max_jobs {
            let excess = jg.by_id.len() - max_jobs;
            let mut terminal: Vec<(i64, i32)> = jg
                .by_id
                .values()
                .filter(|j| j.state.is_final())
                .map(|j| (j.completed_at.unwrap_or(j.created_at), j.id))
                .collect();
            terminal.sort_unstable();
            for (_, id) in terminal.into_iter().take(excess) {
                let _ = jg.remove(request_root, id);
                purge_ids.push(id);
            }
        }
        drop(jg);

        if !purge_ids.is_empty() {
            self.mark_dirty();
        }
    }

    fn should_idle_exit(&self) -> bool {
        if !self.options.on_demand {
            return false;
        }
        let cfg = self.current_cfg();
        if cfg.cupsd.idle_exit_timeout <= 0 {
            return false;
        }
        if self.metrics.active_clients() > 0 || self.active_job_count() > 0 {
            return false;
        }
        let has_non_final = self
            .jobs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active()
            .next()
            .is_some();
        if has_non_final {
            return false;
        }
        let idle_for = self
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .elapsed();
        idle_for >= Duration::from_secs(u64::try_from(cfg.cupsd.idle_exit_timeout).unwrap_or(60))
    }

    /// Dispatch ALL eligible pending jobs across all idle/accepting printers concurrently!
    #[allow(clippy::too_many_lines)]
    pub fn dispatch_pending(self: &Arc<Self>) -> usize {
        let cfg = self.current_cfg();
        let mime = self.current_mime();
        let server_root = self.current_server_root();
        let request_root = request_root_from(&cfg);
        let server_bin = server_bin_from(&cfg);
        let data_dir = data_dir_from(&cfg);
        let now_ts = job::now();
        let max_active = usize::try_from(cfg.cupsd.max_active_jobs.max(0)).unwrap_or(0);

        // Step 1: Collect candidate pending jobs sorted by (priority DESC, id ASC).
        let candidates: Vec<(i32, i32, String)> = {
            let jg = self
                .jobs
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let retries = self
                .retries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut list: Vec<(i32, i32, String)> = jg
                .active()
                .filter(|j| {
                    j.state == JobState::Pending
                        && j.backend_pid.is_none()
                        && !j.files.is_empty()
                        && retries.get(&j.id).is_none_or(|r| r.next_retry_at <= now_ts)
                })
                .map(|j| (j.priority, j.id, j.dest.clone()))
                .collect();
            list.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            list
        };

        if candidates.is_empty() {
            return 0;
        }

        // Track concrete printers already busy with a Processing job (`BUG-19`:
        // `active_jobs` always holds the concrete member printer name, even for
        // class jobs; only add non-class `j.dest` for externally-marked Processing jobs).
        let mut busy_printers: HashSet<String> = {
            let active = self
                .active_jobs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.values().map(|h| h.printer.clone()).collect()
        };
        {
            let reg = self
                .registry
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let jg = self
                .jobs
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for j in jg.active() {
                if j.state == JobState::Processing
                    && !reg.find(&j.dest).is_some_and(Printer::is_class)
                {
                    busy_printers.insert(j.dest.clone());
                }
            }
        }

        let mut dispatched = 0usize;

        for (_prio, job_id, dest_name) in candidates {
            if max_active > 0 && self.active_job_count() >= max_active {
                break;
            }

            // Step 2: Resolve concrete printer (direct or class member via Registry::resolve_class_member).
            let Some(concrete_printer) = self.resolve_target_printer(&dest_name, &busy_printers)
            else {
                continue;
            };

            // Step 3: Resolve cached PPD & filter chains without ever running `cups-driverd`
            // synchronously on the async scheduler task (`BUG-20`).
            let job_snapshot = {
                let jg = self
                    .jobs
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                jg.get(job_id)
                    .filter(|j| j.state == JobState::Pending && !j.files.is_empty())
                    .cloned()
            };
            let Some(job_snap) = job_snapshot else {
                continue;
            };

            let ppd_path = server_root
                .join("ppd")
                .join(format!("{}.ppd", concrete_printer.name));
            let cached_ppd_text = read_queue_ppd_file(&ppd_path);
            let needs_driverd_ppd = cached_ppd_text.is_none()
                && concrete_printer
                    .options
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case("ppd-name"));
            let (dst_type, ppd_driver_filter) = resolve_ppd_target(cached_ppd_text.as_deref());
            let (docs, total_cost) = build_job_documents(
                &job_snap,
                &request_root,
                &mime,
                &dst_type,
                ppd_driver_filter.as_ref(),
            );

            // Step 4: Enforce `FilterLimit` budget BEFORE transitioning job state.
            let Some(cost_guard) =
                FilterCostGuard::try_acquire(Arc::clone(&self.metrics), total_cost)
            else {
                self.log.err(
                    Level::Debug,
                    format!(
                        "[Job {job_id}] Deferred: FilterLimit {} reached (current={}, needed={total_cost}).",
                        self.metrics.filter_limit(),
                        self.metrics.filter_cost_current()
                    ),
                );
                continue;
            };

            let cancel_flag = Arc::new(AtomicBool::new(false));
            let shutdown_flag = Arc::new(AtomicBool::new(false));
            let shutdown_kill_ms = Arc::new(AtomicU64::new(0));
            let timeout_flag = Arc::new(AtomicBool::new(false));

            // Step 5: Atomically claim job (`Pending -> Processing`) AND register
            // `ActiveJobHandle` while holding `jobs.write()` so no concurrent
            // `Cancel-Job`/`Purge-Jobs` can ever miss `cancel_flag` (`BUG-19`).
            let claimed = {
                let mut jg = self
                    .jobs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match jg.get_mut(job_id) {
                    Some(j)
                        if j.state == JobState::Pending
                            && j.backend_pid.is_none()
                            && !j.files.is_empty() =>
                    {
                        j.state = JobState::Processing;
                        j.processing_at = Some(now_ts);
                        j.reasons = vec!["job-printing".into()];
                        let _ = j.save(&request_root);
                        let mut active = self
                            .active_jobs
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        active.insert(
                            job_id,
                            ActiveJobHandle {
                                printer: concrete_printer.name.clone(),
                                started_at: Instant::now(),
                                cancel_flag: Arc::clone(&cancel_flag),
                                shutdown_flag: Arc::clone(&shutdown_flag),
                                shutdown_kill_ms: Arc::clone(&shutdown_kill_ms),
                                timeout_flag: Arc::clone(&timeout_flag),
                            },
                        );
                        true
                    }
                    _ => false,
                }
            };
            if !claimed {
                continue; // `cost_guard` is released on drop.
            }

            busy_printers.insert(concrete_printer.name.clone());

            // Mark concrete printer as Processing.
            {
                let mut reg = self
                    .registry
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(p) = reg.find_mut(&concrete_printer.name) {
                    if p.state != pstate::STOPPED {
                        p.state = pstate::PROCESSING;
                        p.state_time = now_ts;
                    }
                }
            }

            let base_spec = build_job_spec(
                &job_snap,
                &concrete_printer,
                &docs[0].data_file,
                &docs[0].src_type,
                &dst_type,
                &server_bin,
                &cfg,
            );
            let base_opts = build_spawn_options(
                &cfg,
                &concrete_printer,
                &server_root,
                ppd_path.is_file().then_some(ppd_path),
            );

            let sched = Arc::clone(self);
            let target_printer_name = concrete_printer.name.clone();
            let job_username = job_snap.username.clone();
            let job_title = job_snap.title.clone();
            let job_attrs = job_snap.attrs.clone();
            let kill_delay = Duration::from_secs(
                u64::try_from(cfg.cupsd.job_kill_delay.clamp(1, 300)).unwrap_or(30),
            );
            let page_log_fmt = cfg
                .cupsd
                .page_log_format
                .clone()
                .unwrap_or_else(|| DEFAULT_PAGE_LOG_FORMAT.to_string());
            let file_device_allowed = cfg.files.file_device.is_some();

            let job_request_root = request_root.clone();
            let job_server_root = server_root.clone();
            let job_server_bin = server_bin.clone();
            let job_data_dir = data_dir.clone();
            let job_mime = Arc::clone(&mime);
            let job_cfg = Arc::clone(&cfg);
            let deferred_ppd = needs_driverd_ppd.then_some(DeferredDriverdPpd {
                printer: concrete_printer,
                job: job_snap,
                cfg: job_cfg,
                mime: job_mime,
                server_root: job_server_root,
                server_bin: job_server_bin,
                data_dir: job_data_dir,
            });
            tokio::spawn(async move {
                sched
                    .execute_job_task(JobRunParams {
                        job_id,
                        printer_name: target_printer_name,
                        username: job_username,
                        title: job_title,
                        job_attrs,
                        base_spec,
                        base_opts,
                        docs,
                        request_root: job_request_root,
                        kill_delay,
                        page_log_fmt,
                        file_device_allowed,
                        cancel_flag,
                        shutdown_flag,
                        shutdown_kill_ms,
                        timeout_flag,
                        deferred_ppd,
                        _cost_guard: cost_guard,
                    })
                    .await;
            });

            dispatched += 1;
        }

        dispatched
    }

    /// Resolve a destination name to a concrete, accepting, non-stopped,
    /// non-busy [`Printer`], routing classes via `Registry::resolve_class_member`
    /// plus round-robin member selection.
    fn resolve_target_printer(
        &self,
        dest_name: &str,
        busy_printers: &HashSet<String>,
    ) -> Option<Printer> {
        let reg = self
            .registry
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dest = reg.find(dest_name)?;
        // NEVER print to paused/stopped or non-accepting queues!
        if dest.state == pstate::STOPPED || !dest.accepting {
            return None;
        }

        if !dest.is_class() {
            if busy_printers.contains(&dest.name) {
                return None;
            }
            return Some(dest.clone());
        }

        // Class routing: honor Registry::resolve_class_member and round-robin across idle members.
        if !dest.members.is_empty() {
            let mut rr = self
                .class_rr
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let start = rr.get(&dest.name).copied().unwrap_or(0) % dest.members.len();
            for offset in 0..dest.members.len() {
                let idx = (start + offset) % dest.members.len();
                let member_name = &dest.members[idx];
                if let Some(m) = reg.find(member_name) {
                    if !m.is_class()
                        && m.accepting
                        && m.state != pstate::STOPPED
                        && !busy_printers.contains(&m.name)
                    {
                        rr.insert(dest.name.clone(), (idx + 1) % dest.members.len());
                        return Some(m.clone());
                    }
                }
            }
        }

        // Fallback to Registry::resolve_class_member (handles nested classes with cycle protection).
        let resolved = reg.resolve_class_member(&dest.name)?;
        if resolved.state != pstate::STOPPED
            && resolved.accepting
            && !busy_printers.contains(&resolved.name)
        {
            Some(resolved.clone())
        } else {
            None
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_job_task(self: Arc<Self>, params: JobRunParams) {
        /// RAII guard keeping `job_id` registered in `active_jobs` until AFTER
        /// `finalize_job_outcome` completes (`BUG-19`).
        struct ActiveJobCleanup {
            active_jobs: Arc<Mutex<HashMap<i32, ActiveJobHandle>>>,
            job_id: i32,
        }
        impl Drop for ActiveJobCleanup {
            fn drop(&mut self) {
                self.active_jobs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&self.job_id);
            }
        }

        let active_cleanup = ActiveJobCleanup {
            active_jobs: Arc::clone(&self.active_jobs),
            job_id: params.job_id,
        };

        let started = Instant::now();
        let job_id = params.job_id;
        let printer_name = params.printer_name.clone();
        let username = params.username.clone();
        let title = params.title.clone();
        let request_root = params.request_root.clone();
        let cancel_flag = Arc::clone(&params.cancel_flag);
        let shutdown_flag = Arc::clone(&params.shutdown_flag);
        let timeout_flag = Arc::clone(&params.timeout_flag);

        let sched_for_blocking = Arc::clone(&self);
        let run_result = tokio::task::spawn_blocking(move || {
            let mut params = params;
            // BUG-20: Execute `cups-driverd cat` inside `spawn_blocking`, never on
            // the async scheduler task!
            if let Some(deferred) = params.deferred_ppd.take() {
                if let Some(ppd_text) = load_printer_ppd_with_cfg(
                    &deferred.printer,
                    Some(&deferred.cfg),
                    &deferred.server_root,
                    &deferred.server_bin,
                    &deferred.data_dir,
                ) {
                    let (dst_type, drv) = resolve_ppd_target(Some(&ppd_text));
                    let (docs, _cost) = build_job_documents(
                        &deferred.job,
                        &params.request_root,
                        &deferred.mime,
                        &dst_type,
                        drv.as_ref(),
                    );
                    if !docs.is_empty() {
                        params.base_spec.dst_type = dst_type;
                        params.docs = docs;
                    }
                }
            }
            sched_for_blocking.run_documents_blocking(&params)
        })
        .await;

        let outcome = match run_result {
            Ok(res) => res,
            Err(e) => JobExecResult::SpawnError(format!("job runner join error: {e}")),
        };

        let elapsed = started.elapsed().as_secs_f64();
        let was_canceled = cancel_flag.load(Ordering::Acquire);
        let was_shutdown = shutdown_flag.load(Ordering::Acquire);
        let was_timed_out = timeout_flag.load(Ordering::Acquire);

        // BUG-19: Retain `job_id` in `active_jobs` across `finalize_job_outcome`
        // so no new job can start on `printer_name` before finalization completes.
        self.finalize_job_outcome(
            job_id,
            &printer_name,
            &username,
            &title,
            &request_root,
            outcome,
            was_canceled,
            was_shutdown,
            was_timed_out,
            elapsed,
        );

        // Release `active_jobs` entry BEFORE waking scheduler so the next queued
        // job sees the printer free and `IDLE`.
        drop(active_cleanup);
        self.notify();
    }

    fn run_documents_blocking(&self, params: &JobRunParams) -> JobExecResult {
        // Defense in depth: verify FileDevice policy before spawning `file` backend.
        if params.base_spec.backend.eq_ignore_ascii_case("file") && !params.file_device_allowed {
            return JobExecResult::SpawnError(
                "file: device URIs are disabled by FileDevice No".into(),
            );
        }

        for doc in &params.docs {
            if params.cancel_flag.load(Ordering::Acquire) {
                return JobExecResult::Canceled;
            }
            if params.shutdown_flag.load(Ordering::Acquire) {
                return JobExecResult::Shutdown;
            }
            if params.timeout_flag.load(Ordering::Acquire) {
                return JobExecResult::TimedOut;
            }

            let (doc_spec, mut doc_opts) = params.base_spec.for_document(doc, &params.base_opts);
            let (tx, rx) = std::sync::mpsc::sync_channel::<StatusMessage>(
                pipeline::DEFAULT_STATUS_CHANNEL_CAPACITY,
            );
            doc_opts.status_sync_tx = Some(tx);

            apply_unprivileged_exec_adjustments(
                &doc_spec,
                &mut doc_opts,
                &doc.chain,
                params.file_device_allowed,
            );

            let mut pipe: Pipeline = match doc_spec.spawn_with_options(&doc.chain, &doc_opts) {
                Ok(p) => p,
                Err(e) => return JobExecResult::SpawnError(e.to_string()),
            };
            // Drop our local sender clone immediately so `rx` observes
            // `Disconnected` as soon as the pipeline's stderr reader threads finish.
            doc_opts.status_sync_tx = None;

            let backend_pid = i32::try_from(pipe.backend.id()).ok();
            {
                let mut jg = self
                    .jobs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(j) = jg.get_mut(params.job_id) {
                    j.backend_pid = backend_pid;
                }
            }
            self.log.err(
                Level::Info,
                format!(
                    "[Job {}] Started backend '{}' (PID {}, doc #{})",
                    params.job_id,
                    doc_spec.backend,
                    pipe.backend.id(),
                    doc.number
                ),
            );

            // Live loop: consume stderr StatusEvents, honor cancellation, shutdown & MaxJobTime, wait for backend.
            let exit = self.monitor_pipeline(
                &mut pipe,
                &rx,
                params.job_id,
                &params.printer_name,
                &params.username,
                &params.job_attrs,
                &params.page_log_fmt,
                &params.cancel_flag,
                &params.shutdown_flag,
                &params.shutdown_kill_ms,
                &params.timeout_flag,
                params.kill_delay,
            );

            match exit {
                MonitorOutcome::Canceled => return JobExecResult::Canceled,
                MonitorOutcome::Shutdown => return JobExecResult::Shutdown,
                MonitorOutcome::TimedOut => return JobExecResult::TimedOut,
                MonitorOutcome::Finished(pe) => {
                    if !pe.is_ok() {
                        return JobExecResult::Exited(pe);
                    }
                }
                MonitorOutcome::WaitError(e) => {
                    return JobExecResult::SpawnError(format!("pipeline wait failed: {e}"));
                }
            }
        }

        JobExecResult::Exited(PipelineExit {
            backend: BackendExit::Ok,
            filters: Vec::new(),
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn monitor_pipeline(
        &self,
        pipe: &mut Pipeline,
        rx: &std::sync::mpsc::Receiver<StatusMessage>,
        job_id: i32,
        printer_name: &str,
        username: &str,
        job_attrs: &[Attribute],
        page_log_fmt: &str,
        cancel_flag: &AtomicBool,
        shutdown_flag: &AtomicBool,
        shutdown_kill_ms: &AtomicU64,
        timeout_flag: &AtomicBool,
        kill_delay: Duration,
    ) -> MonitorOutcome {
        let effective_shutdown_kill = |fallback: Duration| -> Duration {
            let ms = shutdown_kill_ms.load(Ordering::Acquire);
            if ms > 0 {
                fallback.min(Duration::from_millis(ms))
            } else {
                fallback.min(Duration::from_secs(2))
            }
        };

        loop {
            self.drain_status(rx, job_id, printer_name, username, job_attrs, page_log_fmt);

            if cancel_flag.load(Ordering::Acquire) {
                let _ = pipe.kill_job(kill_delay);
                self.drain_status_until_closed(
                    rx,
                    job_id,
                    printer_name,
                    username,
                    job_attrs,
                    page_log_fmt,
                    Duration::from_millis(500),
                );
                return MonitorOutcome::Canceled;
            }

            if shutdown_flag.load(Ordering::Acquire) {
                let _ = pipe.kill_job(effective_shutdown_kill(kill_delay));
                self.drain_status_until_closed(
                    rx,
                    job_id,
                    printer_name,
                    username,
                    job_attrs,
                    page_log_fmt,
                    Duration::from_millis(250),
                );
                return MonitorOutcome::Shutdown;
            }

            if timeout_flag.load(Ordering::Acquire) {
                let _ = pipe.kill_job(kill_delay);
                self.drain_status_until_closed(
                    rx,
                    job_id,
                    printer_name,
                    username,
                    job_attrs,
                    page_log_fmt,
                    Duration::from_millis(500),
                );
                return MonitorOutcome::TimedOut;
            }

            match pipe.backend.try_wait() {
                Ok(Some(bstatus)) => {
                    let mut filter_exits: Vec<Option<pipeline::FilterExit>> =
                        vec![None; pipe.filters.len()];
                    let grace =
                        kill_delay.clamp(Duration::from_millis(100), Duration::from_secs(2));
                    let grace_deadline = Instant::now() + grace;
                    let mut filter_wait_err: Option<String> = None;

                    while filter_exits.iter().any(Option::is_none) {
                        self.drain_status(
                            rx,
                            job_id,
                            printer_name,
                            username,
                            job_attrs,
                            page_log_fmt,
                        );
                        if cancel_flag.load(Ordering::Acquire) {
                            let _ = pipe.kill_job(kill_delay);
                            self.drain_status_until_closed(
                                rx,
                                job_id,
                                printer_name,
                                username,
                                job_attrs,
                                page_log_fmt,
                                Duration::from_millis(500),
                            );
                            return MonitorOutcome::Canceled;
                        }
                        if shutdown_flag.load(Ordering::Acquire) {
                            let _ = pipe.kill_job(effective_shutdown_kill(kill_delay));
                            self.drain_status_until_closed(
                                rx,
                                job_id,
                                printer_name,
                                username,
                                job_attrs,
                                page_log_fmt,
                                Duration::from_millis(250),
                            );
                            return MonitorOutcome::Shutdown;
                        }
                        if timeout_flag.load(Ordering::Acquire) {
                            let _ = pipe.kill_job(kill_delay);
                            self.drain_status_until_closed(
                                rx,
                                job_id,
                                printer_name,
                                username,
                                job_attrs,
                                page_log_fmt,
                                Duration::from_millis(500),
                            );
                            return MonitorOutcome::TimedOut;
                        }
                        for (i, f) in pipe.filters.iter_mut().enumerate() {
                            if filter_exits[i].is_none() {
                                match f.try_wait() {
                                    Ok(Some(st)) => {
                                        filter_exits[i] =
                                            Some(pipeline::FilterExit::from_status(i, f.id(), st));
                                    }
                                    Ok(None) => {}
                                    Err(e) => {
                                        filter_wait_err =
                                            Some(format!("filter #{i} wait failed: {e}"));
                                        break;
                                    }
                                }
                            }
                        }
                        if filter_wait_err.is_some() {
                            let _ = pipe.kill_job(kill_delay);
                            break;
                        }
                        if filter_exits.iter().all(Option::is_some) {
                            break;
                        }
                        if Instant::now() >= grace_deadline {
                            self.log.err(
                                Level::Warn,
                                format!(
                                    "[Job {job_id}] Backend exited while filter(s) remained running; terminating filter group."
                                ),
                            );
                            match pipe.kill_job(kill_delay) {
                                Ok(killed) => {
                                    for fe in killed.filters {
                                        if let Some(slot) = filter_exits.get_mut(fe.index) {
                                            if slot.is_none() {
                                                *slot = Some(fe);
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    filter_wait_err =
                                        Some(format!("failed to kill hung filter(s): {e}"));
                                }
                            }
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }

                    // Drain all remaining stderr StatusMessages until the reader threads
                    // close the channel (bounded by a short safety deadline).
                    self.drain_status_until_closed(
                        rx,
                        job_id,
                        printer_name,
                        username,
                        job_attrs,
                        page_log_fmt,
                        Duration::from_millis(500),
                    );
                    // BUG-74: Never silently mark a job `Completed` if `kill_job` failed
                    // or any filter stage failed to report an exit status!
                    if let Some(err) = filter_wait_err {
                        return MonitorOutcome::WaitError(err);
                    }
                    if filter_exits.iter().any(Option::is_none) {
                        return MonitorOutcome::WaitError(
                            "filter stage(s) exited without a verified exit status".into(),
                        );
                    }
                    return MonitorOutcome::Finished(PipelineExit {
                        backend: BackendExit::from_exit_status(bstatus),
                        filters: filter_exits.into_iter().flatten().collect(),
                    });
                }
                Ok(None) => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    // BUG-74: Always kill the pipeline process group on `backend.try_wait()` error.
                    let _ = pipe.kill_job(kill_delay);
                    self.drain_status_until_closed(
                        rx,
                        job_id,
                        printer_name,
                        username,
                        job_attrs,
                        page_log_fmt,
                        Duration::from_millis(250),
                    );
                    return MonitorOutcome::WaitError(e.to_string());
                }
            }
        }
    }

    /// Apply every currently queued [`StatusMessage`] without blocking.
    fn drain_status(
        &self,
        rx: &std::sync::mpsc::Receiver<StatusMessage>,
        job_id: i32,
        printer_name: &str,
        username: &str,
        job_attrs: &[Attribute],
        page_log_fmt: &str,
    ) {
        while let Ok(msg) = rx.try_recv() {
            self.apply_status_message(job_id, printer_name, username, job_attrs, page_log_fmt, msg);
        }
    }

    /// Drain [`StatusMessage`]s until all stderr reader threads close the channel
    /// (or `max_wait` elapses).
    #[allow(clippy::too_many_arguments)]
    fn drain_status_until_closed(
        &self,
        rx: &std::sync::mpsc::Receiver<StatusMessage>,
        job_id: i32,
        printer_name: &str,
        username: &str,
        job_attrs: &[Attribute],
        page_log_fmt: &str,
        max_wait: Duration,
    ) {
        let deadline = Instant::now() + max_wait;
        while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
            match rx.recv_timeout(rem) {
                Ok(msg) => self.apply_status_message(
                    job_id,
                    printer_name,
                    username,
                    job_attrs,
                    page_log_fmt,
                    msg,
                ),
                Err(
                    std::sync::mpsc::RecvTimeoutError::Disconnected
                    | std::sync::mpsc::RecvTimeoutError::Timeout,
                ) => break,
            }
        }
    }

    /// Consume a live filter/backend `StatusMessage` (`STATE:`, `INFO:`, `PAGE:`, `ATTR:`, `PPD:`).
    #[allow(clippy::too_many_lines)]
    pub fn apply_status_message(
        &self,
        job_id: i32,
        printer_name: &str,
        username: &str,
        job_attrs: &[Attribute],
        page_log_fmt: &str,
        msg: StatusMessage,
    ) {
        match msg.event {
            StatusEvent::Log { severity, message } => {
                let lvl = map_pipeline_severity(severity);
                self.log
                    .err(lvl, format!("[Job {job_id}] ({}) {message}", msg.stage));
                if matches!(
                    severity,
                    LogSeverity::Info
                        | LogSeverity::Warning
                        | LogSeverity::Error
                        | LogSeverity::Crit
                        | LogSeverity::Alert
                        | LogSeverity::Emerg
                ) {
                    let bounded_msg = sanitize_bounded_str(&message, MAX_STATE_MESSAGE_LEN);
                    let mut reg = self
                        .registry
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(p) = reg.find_mut(printer_name) {
                        p.state_message = bounded_msg;
                        p.state_time = job::now();
                    }
                }
            }
            StatusEvent::State(changes) => {
                let mut reg = self
                    .registry
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(p) = reg.find_mut(printer_name) {
                    apply_state_changes_for_stage(&mut p.reasons, &changes, msg.is_backend);
                    p.state_time = job::now();
                }
                drop(reg);
                self.emit_event(
                    Event::PrinterStateChanged,
                    Some(printer_name),
                    Some(job_id),
                    None,
                    None,
                    format!("Printer {printer_name} state reasons updated."),
                );
            }
            StatusEvent::Page(page_ev) => match page_ev {
                PageEvent::Sheet {
                    page,
                    copies,
                    extra: _,
                } => {
                    let delta = i32::try_from(copies.max(1)).unwrap_or(1);
                    {
                        let mut jg = self
                            .jobs
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(j) = jg.get_mut(job_id) {
                            increment_job_impressions(&mut j.attrs, delta);
                        }
                    }
                    self.metrics
                        .record_pages_printed(printer_name, u64::from(copies.max(1)));
                    self.log.page(
                        page_log_fmt,
                        printer_name,
                        Some(username),
                        job_id,
                        &format!("{page} {copies}"),
                        job_attrs,
                    );
                    self.emit_event(
                        Event::JobProgress,
                        Some(printer_name),
                        Some(job_id),
                        Some(JobState::Processing as i32),
                        None,
                        format!("Printed page {page}, {copies} copy(ies)."),
                    );
                }
                PageEvent::Total(total) => {
                    let total_i32 = i32::try_from(total).unwrap_or(i32::MAX);
                    {
                        let mut jg = self
                            .jobs
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(j) = jg.get_mut(job_id) {
                            set_job_impressions_min(&mut j.attrs, total_i32);
                        }
                    }
                    self.log.page(
                        page_log_fmt,
                        printer_name,
                        Some(username),
                        job_id,
                        &format!("total {total}"),
                        job_attrs,
                    );
                }
            },
            StatusEvent::Attr(pairs) => {
                let mut reg = self
                    .registry
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(p) = reg.find_mut(printer_name) {
                    apply_printer_attrs_for_stage(p, &pairs, msg.is_backend);
                }
                drop(reg);
                self.mark_dirty();
            }
            StatusEvent::Ppd(pairs) => {
                self.log.err(
                    Level::Debug,
                    format!("[Job {job_id}] PPD update: {} pair(s)", pairs.len()),
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn finalize_job_outcome(
        &self,
        job_id: i32,
        printer_name: &str,
        _username: &str,
        job_title: &str,
        request_root: &Path,
        outcome: JobExecResult,
        was_canceled: bool,
        was_shutdown: bool,
        was_timed_out: bool,
        elapsed_secs: f64,
    ) {
        let cfg = self.current_cfg();
        let now_ts = job::now();
        let retry_limit = u32::try_from(cfg.cupsd.job_retry_limit.max(0)).unwrap_or(5);
        let retry_interval = i64::from(cfg.cupsd.job_retry_interval.max(1));

        // Resolve effective ErrorPolicy (per-printer -> cupsd.conf -> "stop-printer").
        let error_policy = {
            let reg = self
                .registry
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            reg.find(printer_name)
                .and_then(|p| p.error_policy.clone())
                .or_else(|| cfg.cupsd.error_policy.clone())
                .unwrap_or_else(|| "stop-printer".to_string())
                .to_ascii_lowercase()
        };

        // BUG-19: Inspect job status atomically under `jobs.write()` first so a
        // concurrently canceled, aborted, completed, or purged job NEVER gets
        // overwritten and NEVER triggers `ErrorPolicy` (`stop-printer`, retries).
        let pre_state = {
            let mut jg = self
                .jobs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match jg.get_mut(job_id) {
                None => None,
                Some(j) if j.state.is_final() => {
                    j.backend_pid = None;
                    j.completed_at.get_or_insert(now_ts);
                    if j.state == JobState::Canceled
                        && (j.reasons.is_empty() || j.reasons == ["job-printing"])
                    {
                        j.reasons = vec!["job-canceled-by-user".into()];
                    }
                    let _ = j.save(request_root);
                    Some(j.state)
                }
                Some(j) => Some(j.state),
            }
        };

        match pre_state {
            None => {
                // Job was purged while running (`BUG-19`): clean up retry map &
                // release printer without mutating queue state via `ErrorPolicy`.
                self.retries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&job_id);
                self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
                return;
            }
            Some(st) if st.is_final() => {
                self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
                self.retries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&job_id);
                if st == JobState::Canceled {
                    self.metrics
                        .record_job_terminal("canceled", Some(elapsed_secs));
                    self.emit_event(
                        Event::JobCompleted,
                        Some(printer_name),
                        Some(job_id),
                        Some(JobState::Canceled as i32),
                        Some(job_title.to_string()),
                        format!("Job {job_id} canceled."),
                    );
                }
                self.subs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .expire_job_with_grace(job_id);
                self.mark_dirty();
                return;
            }
            Some(_) => {}
        }

        if was_canceled || matches!(outcome, JobExecResult::Canceled) {
            let transitioned = {
                let mut jg = self
                    .jobs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match jg.get_mut(job_id) {
                    Some(j) if !j.state.is_final() => {
                        j.state = JobState::Canceled;
                        j.backend_pid = None;
                        j.completed_at.get_or_insert(now_ts);
                        if j.reasons.is_empty() || j.reasons == ["job-printing"] {
                            j.reasons = vec!["job-canceled-by-user".into()];
                        }
                        let _ = j.save(request_root);
                        true
                    }
                    Some(j) => {
                        j.backend_pid = None;
                        let _ = j.save(request_root);
                        false
                    }
                    None => false,
                }
            };
            self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
            self.retries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&job_id);
            if transitioned {
                self.metrics
                    .record_job_terminal("canceled", Some(elapsed_secs));
                self.emit_event(
                    Event::JobCompleted,
                    Some(printer_name),
                    Some(job_id),
                    Some(JobState::Canceled as i32),
                    Some(job_title.to_string()),
                    format!("Job {job_id} canceled."),
                );
                self.subs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .expire_job_with_grace(job_id);
                self.mark_dirty();
            }
            return;
        }

        // BUG-18: Graceful daemon shutdown requeues interrupted jobs back to
        // `Pending` with spool files preserved so they resume on next startup!
        if was_shutdown || matches!(outcome, JobExecResult::Shutdown) {
            let requeued = {
                let mut jg = self
                    .jobs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match jg.get_mut(job_id) {
                    Some(j) if !j.state.is_final() => {
                        j.state = JobState::Pending;
                        j.backend_pid = None;
                        j.completed_at = None;
                        j.reasons = vec!["none".into()];
                        let _ = j.save(request_root);
                        true
                    }
                    Some(j) => {
                        j.backend_pid = None;
                        let _ = j.save(request_root);
                        false
                    }
                    None => false,
                }
            };
            self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
            if requeued {
                self.log.err(
                    Level::Info,
                    format!("[Job {job_id}] Requeued for next startup due to daemon shutdown."),
                );
                self.emit_event(
                    Event::JobStateChanged,
                    Some(printer_name),
                    Some(job_id),
                    Some(JobState::Pending as i32),
                    Some(job_title.to_string()),
                    format!("Job {job_id} paused for daemon shutdown."),
                );
                self.mark_dirty();
            }
            return;
        }

        if was_timed_out || matches!(outcome, JobExecResult::TimedOut) {
            self.abort_job(
                job_id,
                printer_name,
                job_title,
                request_root,
                "job-aborted-by-system",
                "Job exceeded MaxJobTime and was aborted.",
                elapsed_secs,
                now_ts,
            );
            return;
        }

        match outcome {
            JobExecResult::Exited(pe) if pe.is_ok() => {
                let completed = {
                    let mut jg = self
                        .jobs
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match jg.get_mut(job_id) {
                        Some(j) if !j.state.is_final() => {
                            j.state = JobState::Completed;
                            j.backend_pid = None;
                            j.completed_at = Some(now_ts);
                            j.reasons = vec!["job-completed-successfully".into()];
                            let _ = j.save(request_root);
                            true
                        }
                        Some(j) => {
                            j.backend_pid = None;
                            let _ = j.save(request_root);
                            false
                        }
                        None => false,
                    }
                };
                self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
                self.retries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&job_id);
                if completed {
                    self.metrics
                        .record_job_terminal("completed", Some(elapsed_secs));
                    self.emit_event(
                        Event::JobCompleted,
                        Some(printer_name),
                        Some(job_id),
                        Some(JobState::Completed as i32),
                        Some(job_title.to_string()),
                        format!("Job {job_id} completed."),
                    );
                    self.subs
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .expire_job_with_grace(job_id);
                    self.log
                        .err(Level::Info, format!("[Job {job_id}] Job completed."));
                    self.mark_dirty();
                }
            }
            JobExecResult::Exited(pe) => {
                self.handle_backend_failure(
                    job_id,
                    printer_name,
                    job_title,
                    request_root,
                    pe.backend,
                    &error_policy,
                    retry_limit,
                    retry_interval,
                    elapsed_secs,
                    now_ts,
                );
            }
            JobExecResult::SpawnError(err_msg) => {
                self.log.err(
                    Level::Error,
                    format!("[Job {job_id}] Unable to start pipeline: {err_msg}"),
                );
                self.handle_backend_failure(
                    job_id,
                    printer_name,
                    job_title,
                    request_root,
                    BackendExit::Failed,
                    &error_policy,
                    retry_limit,
                    retry_interval,
                    elapsed_secs,
                    now_ts,
                );
            }
            JobExecResult::Canceled | JobExecResult::Shutdown | JobExecResult::TimedOut => {}
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_backend_failure(
        &self,
        job_id: i32,
        printer_name: &str,
        job_title: &str,
        request_root: &Path,
        backend_exit: BackendExit,
        error_policy: &str,
        retry_limit: u32,
        retry_interval: i64,
        elapsed_secs: f64,
        now_ts: i64,
    ) {
        match backend_exit {
            BackendExit::Cancel => {
                let transitioned = {
                    let mut jg = self
                        .jobs
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match jg.get_mut(job_id) {
                        Some(j) if !j.state.is_final() => {
                            j.state = JobState::Canceled;
                            j.backend_pid = None;
                            j.completed_at = Some(now_ts);
                            j.reasons = vec!["job-canceled-at-device".into()];
                            let _ = j.save(request_root);
                            true
                        }
                        Some(j) => {
                            j.backend_pid = None;
                            let _ = j.save(request_root);
                            false
                        }
                        None => false,
                    }
                };
                self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
                self.retries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&job_id);
                if transitioned {
                    self.metrics
                        .record_job_terminal("canceled-at-device", Some(elapsed_secs));
                    self.emit_event(
                        Event::JobCompleted,
                        Some(printer_name),
                        Some(job_id),
                        Some(JobState::Canceled as i32),
                        Some(job_title.to_string()),
                        format!("Job {job_id} canceled at device."),
                    );
                    self.subs
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .expire_job_with_grace(job_id);
                    self.mark_dirty();
                }
            }
            BackendExit::Hold | BackendExit::AuthRequired => {
                let reason = backend_exit.ipp_job_state_reason().to_string();
                let transitioned = {
                    let mut jg = self
                        .jobs
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match jg.get_mut(job_id) {
                        Some(j) if !j.state.is_final() => {
                            j.state = JobState::PendingHeld;
                            j.backend_pid = None;
                            j.reasons = vec![reason];
                            let _ = j.save(request_root);
                            true
                        }
                        Some(j) => {
                            j.backend_pid = None;
                            let _ = j.save(request_root);
                            false
                        }
                        None => false,
                    }
                };
                self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
                if transitioned {
                    self.emit_event(
                        Event::JobStateChanged,
                        Some(printer_name),
                        Some(job_id),
                        Some(JobState::PendingHeld as i32),
                        Some(job_title.to_string()),
                        format!("Job {job_id} held ({backend_exit:?})."),
                    );
                    self.mark_dirty();
                }
            }
            BackendExit::Stop => {
                self.stop_printer_and_requeue(job_id, printer_name, request_root, now_ts);
            }
            BackendExit::RetryCurrent => {
                self.requeue_or_abort(
                    job_id,
                    printer_name,
                    job_title,
                    request_root,
                    retry_limit,
                    0,
                    elapsed_secs,
                    now_ts,
                );
            }
            BackendExit::Retry => {
                self.requeue_or_abort(
                    job_id,
                    printer_name,
                    job_title,
                    request_root,
                    retry_limit,
                    retry_interval,
                    elapsed_secs,
                    now_ts,
                );
            }
            BackendExit::Failed
            | BackendExit::Unknown(_)
            | BackendExit::Signal(_)
            | BackendExit::Ok => {
                // Apply configured ErrorPolicy (retry-current-job | retry-job | abort-job | stop-printer).
                match error_policy {
                    "retry-current-job" => {
                        self.requeue_or_abort(
                            job_id,
                            printer_name,
                            job_title,
                            request_root,
                            retry_limit,
                            0,
                            elapsed_secs,
                            now_ts,
                        );
                    }
                    "retry-job" => {
                        self.requeue_or_abort(
                            job_id,
                            printer_name,
                            job_title,
                            request_root,
                            retry_limit,
                            retry_interval,
                            elapsed_secs,
                            now_ts,
                        );
                    }
                    "abort-job" => {
                        self.abort_job(
                            job_id,
                            printer_name,
                            job_title,
                            request_root,
                            "job-aborted-by-system",
                            "Backend failed; job aborted per ErrorPolicy.",
                            elapsed_secs,
                            now_ts,
                        );
                    }
                    _ => {
                        // Default CUPS ErrorPolicy: `stop-printer`.
                        self.stop_printer_and_requeue(job_id, printer_name, request_root, now_ts);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn requeue_or_abort(
        &self,
        job_id: i32,
        printer_name: &str,
        job_title: &str,
        request_root: &Path,
        retry_limit: u32,
        delay_secs: i64,
        elapsed_secs: f64,
        now_ts: i64,
    ) {
        // BUG-19: Verify the job still exists and is non-final before incrementing
        // retry counters or requeuing.
        let eligible = {
            let mut jg = self
                .jobs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match jg.get_mut(job_id) {
                Some(j) if !j.state.is_final() => true,
                Some(j) => {
                    j.backend_pid = None;
                    let _ = j.save(request_root);
                    false
                }
                None => false,
            }
        };
        if !eligible {
            self.retries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&job_id);
            self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
            return;
        }

        let attempts = {
            let mut r = self
                .retries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = r.entry(job_id).or_default();
            entry.attempts = entry.attempts.saturating_add(1);
            entry.next_retry_at = now_ts.saturating_add(delay_secs);
            entry.attempts
        };
        if retry_limit > 0 && attempts <= retry_limit {
            let requeued = {
                let mut jg = self
                    .jobs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match jg.get_mut(job_id) {
                    Some(j) if !j.state.is_final() => {
                        j.state = JobState::Pending;
                        j.backend_pid = None;
                        j.reasons = vec!["job-restartable".into()];
                        let _ = j.save(request_root);
                        true
                    }
                    Some(j) => {
                        j.backend_pid = None;
                        let _ = j.save(request_root);
                        false
                    }
                    None => false,
                }
            };
            self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
            if !requeued {
                self.retries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&job_id);
                return;
            }
            self.log.err(
                Level::Warn,
                format!(
                    "[Job {job_id}] Retry {attempts}/{retry_limit} scheduled in {delay_secs}s."
                ),
            );
            self.emit_event(
                Event::JobStateChanged,
                Some(printer_name),
                Some(job_id),
                Some(JobState::Pending as i32),
                Some(job_title.to_string()),
                format!("Job {job_id} scheduled for retry {attempts}/{retry_limit}."),
            );
            self.mark_dirty();
        } else {
            self.abort_job(
                job_id,
                printer_name,
                job_title,
                request_root,
                "job-aborted-by-system",
                "Job retry limit exceeded; aborting job.",
                elapsed_secs,
                now_ts,
            );
        }
    }

    fn stop_printer_and_requeue(
        &self,
        job_id: i32,
        printer_name: &str,
        request_root: &Path,
        now_ts: i64,
    ) {
        // BUG-19: Mutate job under `jobs.write()` FIRST so a concurrently canceled
        // or purged job NEVER stops the printer!
        let requeued = {
            let mut jg = self
                .jobs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match jg.get_mut(job_id) {
                Some(j) if !j.state.is_final() => {
                    j.state = JobState::Pending;
                    j.backend_pid = None;
                    j.reasons = vec!["printer-stopped".into()];
                    let _ = j.save(request_root);
                    true
                }
                Some(j) => {
                    j.backend_pid = None;
                    let _ = j.save(request_root);
                    false
                }
                None => false,
            }
        };
        if !requeued {
            self.retries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&job_id);
            self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
            return;
        }
        {
            let mut reg = self
                .registry
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(p) = reg.find_mut(printer_name) {
                p.state = pstate::STOPPED;
                p.state_time = now_ts;
                if !p.reasons.iter().any(|r| r == "paused") {
                    p.reasons.push("paused".into());
                }
            }
        }
        self.log.err(
            Level::Error,
            format!("[Job {job_id}] Stopping printer '{printer_name}' per ErrorPolicy."),
        );
        self.emit_event(
            Event::PrinterStopped,
            Some(printer_name),
            Some(job_id),
            Some(JobState::Pending as i32),
            None,
            format!("Printer {printer_name} stopped due to backend error."),
        );
        self.mark_dirty();
    }

    #[allow(clippy::too_many_arguments)]
    fn abort_job(
        &self,
        job_id: i32,
        printer_name: &str,
        job_title: &str,
        request_root: &Path,
        reason: &str,
        log_msg: &str,
        elapsed_secs: f64,
        now_ts: i64,
    ) {
        let aborted = {
            let mut jg = self
                .jobs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match jg.get_mut(job_id) {
                Some(j) if !j.state.is_final() => {
                    j.state = JobState::Aborted;
                    j.backend_pid = None;
                    j.completed_at = Some(now_ts);
                    j.reasons = vec![reason.to_string()];
                    let _ = j.save(request_root);
                    true
                }
                Some(j) => {
                    j.backend_pid = None;
                    let _ = j.save(request_root);
                    false
                }
                None => false,
            }
        };
        self.set_printer_idle_if_processing(printer_name, Some(job_id), now_ts);
        self.retries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&job_id);
        if !aborted {
            return;
        }
        self.metrics
            .record_job_terminal("aborted", Some(elapsed_secs));
        // P0 FIX: Aborted is IPP enum `8` (`JobState::Aborted as i32`), NEVER `7`!
        self.emit_event(
            Event::JobStopped,
            Some(printer_name),
            Some(job_id),
            Some(JobState::Aborted as i32),
            Some(job_title.to_string()),
            format!("Job {job_id} aborted."),
        );
        self.subs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .expire_job_with_grace(job_id);
        self.log
            .err(Level::Error, format!("[Job {job_id}] {log_msg}"));
        self.mark_dirty();
    }

    fn set_printer_idle_if_processing(
        &self,
        printer_name: &str,
        finished_job_id: Option<i32>,
        now_ts: i64,
    ) {
        let mut reg = self
            .registry
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // BUG-19: Verify no other active job owns `printer_name` before returning
        // it to `IDLE`.
        let another_active = {
            let active = self
                .active_jobs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.iter().any(|(&id, h)| {
                finished_job_id.is_none_or(|done_id| id != done_id) && h.printer == printer_name
            })
        };
        if another_active {
            return;
        }
        if let Some(p) = reg.find_mut(printer_name) {
            if p.state == pstate::PROCESSING {
                p.state = pstate::IDLE;
                p.state_time = now_ts;
            }
        }
    }

    fn emit_event(
        &self,
        ev: Event,
        printer: Option<&str>,
        job_id: Option<i32>,
        job_state: Option<i32>,
        job_name: Option<String>,
        text: String,
    ) {
        self.subs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(ev, printer, job_id, job_state, &text);
        let (printer_state, printer_reasons, printer_accepting) = if let Some(pname) = printer {
            let reg = self
                .registry
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(p) = reg.find(pname) {
                let reasons = if p.reasons.is_empty() {
                    "none".into()
                } else {
                    p.reasons.join(",")
                };
                (Some(p.state), Some(reasons), Some(p.accepting))
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };
        let cfg = self.current_cfg();
        emit_dbus_event_for_config(
            &self.dbus,
            &EventSignal {
                event: ev,
                printer: printer.map(str::to_string),
                printer_uri: printer.map(|p| format!("ipp://localhost/printers/{p}")),
                printer_state,
                printer_state_reasons: printer_reasons,
                printer_accepting,
                job_id,
                job_state,
                job_name,
                text,
            },
            &cfg,
            &self.registry,
        );
    }
}

/// Deferred `cups-driverd cat` PPD lookup executed inside `spawn_blocking` so
/// the async scheduler task never blocks on subprocess I/O (`BUG-20`).
struct DeferredDriverdPpd {
    printer: Printer,
    job: Job,
    cfg: Arc<Config>,
    mime: Arc<MimeDb>,
    server_root: PathBuf,
    server_bin: PathBuf,
    data_dir: PathBuf,
}

struct JobRunParams {
    job_id: i32,
    printer_name: String,
    username: String,
    title: String,
    job_attrs: Vec<Attribute>,
    base_spec: JobSpec,
    base_opts: SpawnOptions,
    docs: Vec<JobDocument>,
    request_root: PathBuf,
    kill_delay: Duration,
    page_log_fmt: String,
    file_device_allowed: bool,
    cancel_flag: Arc<AtomicBool>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_kill_ms: Arc<AtomicU64>,
    timeout_flag: Arc<AtomicBool>,
    deferred_ppd: Option<DeferredDriverdPpd>,
    _cost_guard: FilterCostGuard,
}

enum JobExecResult {
    Exited(PipelineExit),
    Canceled,
    Shutdown,
    TimedOut,
    SpawnError(String),
}

enum MonitorOutcome {
    Finished(PipelineExit),
    Canceled,
    Shutdown,
    TimedOut,
    WaitError(String),
}

/// Build per-document filter chains and aggregate filter cost for a job.
fn build_job_documents(
    job_snap: &Job,
    request_root: &Path,
    mime: &MimeDb,
    dst_type: &str,
    ppd_driver_filter: Option<&mime_db::Conv>,
) -> (Vec<JobDocument>, u64) {
    let mut docs = Vec::with_capacity(job_snap.files.len());
    let mut total_cost = 0u64;
    for jf in &job_snap.files {
        let src_type = if jf.filetype.is_empty() {
            "application/octet-stream"
        } else {
            jf.filetype.as_str()
        };
        let mut chain: Vec<mime_db::Conv> = mime
            .filter_chain(src_type, dst_type, u32::MAX)
            .map(|v| v.into_iter().cloned().collect())
            .unwrap_or_default();
        if let Some(drv) = ppd_driver_filter {
            chain.push(drv.clone());
        }
        let doc_cost: u64 = chain.iter().map(|c| u64::from(c.cost)).sum();
        total_cost = total_cost.saturating_add(doc_cost);
        docs.push(JobDocument {
            number: jf.num,
            name: (!jf.name.is_empty()).then(|| jf.name.clone()),
            data_file: Job::data_path(request_root, job_snap.id, jf.num),
            src_type: src_type.to_string(),
            chain,
        });
    }
    (docs, total_cost)
}

/// Build [`JobSpec`] with real job options (`format_job_options`) and sanitized
/// `PassEnv` / `SetEnv` (`!cups_config::is_prohibited_env`).
#[must_use]
pub fn build_job_spec(
    j: &Job,
    p: &Printer,
    data_file: &Path,
    src_type: &str,
    dst_type: &str,
    server_bin: &Path,
    cfg: &Config,
) -> JobSpec {
    let mut opt_pairs: Vec<(String, String)> = p.options.clone();
    for (k, v) in &j.options {
        opt_pairs.push((k.clone(), v.clone()));
    }
    for attr in &j.attrs {
        let name = attr.name.as_str();
        if matches!(
            name.as_ref(),
            "media"
                | "sides"
                | "number-up"
                | "orientation-requested"
                | "print-quality"
                | "print-color-mode"
                | "page-ranges"
                | "finishings"
                | "job-billing"
                | "job-sheets"
        ) {
            if let Some(val) = attr.values.first().and_then(ipp_value_to_option_str) {
                opt_pairs.push((name.into_owned(), val));
            }
        }
    }

    let mut env = collect_configured_env(cfg);
    let backend = try_backend_for_uri(&p.device_uri).unwrap_or_default();
    if let Some(ref pattern) = cfg.files.file_device {
        env.insert("CUPS_FILE_DEVICE".into(), "yes".into());
        if backend.eq_ignore_ascii_case("file") {
            env.insert("CUPS_FILE_DEVICE_PATTERN".into(), pattern.clone());
        }
    }

    JobSpec {
        printer: p.name.clone(),
        job_id: j.id,
        username: j.username.clone(),
        title: j.title.clone(),
        copies: j.copies.max(1),
        options: format_job_options(&opt_pairs),
        data_file: data_file.to_path_buf(),
        src_type: src_type.to_string(),
        dst_type: dst_type.to_string(),
        device_uri: p.device_uri.clone(),
        filter_dir: server_bin.join("filter"),
        backend_dir: server_bin.join("backend"),
        backend,
        env,
    }
}

/// Collect `PassEnv` and `SetEnv` from `cups-files.conf`, strictly filtering out
/// every variable blocked by `cups_config::is_prohibited_env`.
#[must_use]
pub fn collect_configured_env(cfg: &Config) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for key in &cfg.files.pass_env {
        if !key.is_empty() && !cups_config::is_prohibited_env(key) {
            if let Ok(val) = std::env::var(key) {
                out.insert(key.clone(), val);
            }
        }
    }
    for (k, v) in &cfg.files.set_env {
        if !k.is_empty() && !cups_config::is_prohibited_env(k) {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

/// Build [`SpawnOptions`] from [`Config`] and target [`Printer`].
#[must_use]
pub fn build_spawn_options(
    cfg: &Config,
    p: &Printer,
    server_root: &Path,
    ppd: Option<PathBuf>,
) -> SpawnOptions {
    let mut opts = SpawnOptions::from_cups_config(cfg);
    opts.server_root = Some(server_root.to_path_buf());
    opts.ppd = ppd;
    opts.printer_info = p.info.clone().or_else(|| Some(p.name.clone()));
    opts.printer_location.clone_from(&p.location);
    opts
}

/// Scoped adjustments for unprivileged execution (`euid != 0`) and `FileDevice`
/// targets (`CRYPTO-01`, `CRYPTO-14`):
/// - For `file://` with explicit `FileDevice Yes`, relaxes ONLY the backend
///   stage via `opts.backend_sandbox_mode = Some(Sandboxing::Off)` so untrusted
///   document filters remain under `Sandboxing::Strict` AND `cups_exec_path`
///   remains intact!
/// - For non-root (`euid != 0`), attaches a per-file User Private Group
///   allowance (`opts.allow_upg_group_writable_for = Some((user_id, group_id))`)
///   when an active binary is UPG `0775` owned by `(euid, egid)` without ever
///   disabling `opts.security.reject_group_or_world_writable` or `cups_exec_path`
///   — foreign-group-writable and world-writable binaries are ALWAYS rejected!
fn apply_unprivileged_exec_adjustments(
    spec: &JobSpec,
    opts: &mut SpawnOptions,
    chain: &[mime_db::Conv],
    file_device_allowed: bool,
) {
    let (user_id, group_id) = sys::current_euid_egid();

    // Admin explicitly enabled FileDevice Yes for `file://` output target:
    // relax ONLY the backend stage (keeping untrusted filters strictly sandboxed!).
    if file_device_allowed && spec.backend.eq_ignore_ascii_case("file") {
        opts.backend_sandbox_mode = Some(Sandboxing::Off);
    }

    if user_id == 0 {
        return;
    }

    // Check if backend or any active filter is a UPG-owned 0775 binary (never world-writable!).
    let mut needs_upg_relax =
        is_upg_group_writable(&spec.backend_dir.join(&spec.backend), user_id, group_id);
    for conv in chain {
        if conv.program != "-"
            && is_upg_group_writable(&spec.filter_dir.join(&conv.program), user_id, group_id)
        {
            needs_upg_relax = true;
        }
    }
    if needs_upg_relax {
        let world_writable = is_world_writable(&spec.backend_dir.join(&spec.backend))
            || chain
                .iter()
                .any(|c| c.program != "-" && is_world_writable(&spec.filter_dir.join(&c.program)));
        if !world_writable {
            // CRYPTO-14: Keep `reject_group_or_world_writable = true` and `cups_exec_path`
            // intact; grant ONLY per-file UPG `(uid, gid)` group-write tolerance!
            opts.allow_upg_group_writable_for = Some((user_id, group_id));
        }
    }
}

fn is_upg_group_writable(path: &Path, user_id: u32, group_id: u32) -> bool {
    let Ok(m) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let mode = m.mode();
    m.is_file()
        && m.uid() == user_id
        && m.gid() == group_id
        && (mode & 0o020) != 0
        && (mode & 0o002) == 0
}

fn is_world_writable(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| (m.mode() & 0o002) != 0)
}

/// Read an installed queue PPD file `{ServerRoot}/ppd/{name}.ppd` with symlink
/// rejection (`O_NOFOLLOW`) and a strict 2 MiB size cap (`BUG-20`).
fn read_queue_ppd_file(path: &Path) -> Option<String> {
    let bytes = sys::read_file_nofollow_bounded(path, MAX_PPD_BYTES).ok()?;
    (!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

/// Load a queue's PPD text: prefers installed `{ServerRoot}/ppd/{name}.ppd`,
/// falling back to a hardened, bounded, timed `cups-driverd cat <ppd-name>`
/// using `DataDir`-based `PPDDIR`/`DRVROOT` (`BUG-20`).
#[must_use]
pub fn load_printer_ppd(
    p: &Printer,
    server_root: &Path,
    server_bin: &Path,
    data_dir: &Path,
) -> Option<String> {
    load_printer_ppd_with_cfg(p, None, server_root, server_bin, data_dir)
}

/// Load a queue's PPD text with optional [`Config`] for privilege dropping via
/// `cups-exec` when running as root (`BUG-20`).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn load_printer_ppd_with_cfg(
    p: &Printer,
    cfg: Option<&Config>,
    server_root: &Path,
    server_bin: &Path,
    data_dir: &Path,
) -> Option<String> {
    let queue_ppd = server_root.join("ppd").join(format!("{}.ppd", p.name));
    if let Some(text) = read_queue_ppd_file(&queue_ppd) {
        return Some(text);
    }

    let ppd_name = p
        .options
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("ppd-name"))
        .map(|(_, v)| v.as_str())?;
    if ppd_name.is_empty() || ppd_name.bytes().any(|b| b == 0) {
        return None;
    }

    let daemon_dir = server_bin.join("daemon");
    let (eff_user, eff_group) = sys::current_euid_egid();
    let policy = SecurityPolicy::for_euid(eff_user);
    let allow_upg = (eff_user != 0).then_some((eff_user, eff_group));
    let driverd =
        resolve_trusted_executable_with_upg(&daemon_dir, "cups-driverd", &policy, allow_upg)
            .ok()?;

    let data_ppd = data_dir.join("ppd");
    let ppd_dir = if data_ppd.is_dir() {
        data_ppd
    } else {
        let sys_ppd = PathBuf::from("/usr/share/ppd");
        if sys_ppd.is_dir() {
            sys_ppd
        } else {
            data_ppd
        }
    };
    let drv_dir = data_dir.join("drv");

    let mut cmd = if eff_user == 0 {
        // BUG-20: Never execute `cups-driverd` directly as uid 0; require a
        // validated `cups-exec` dropping privileges to configured non-root User/Group.
        let sb = cfg.map(SandboxConfig::from_cups_config)?;
        let run_user = sb.uid.filter(|&u| u != 0)?;
        let run_group = sb.gid.filter(|&g| g != 0)?;
        let cups_exec = resolve_trusted_executable(&daemon_dir, "cups-exec", &policy).ok()?;
        let profile = sandbox_profile_name(sb.mode, false);
        let args = build_cups_exec_args(
            profile,
            run_user,
            run_group,
            sb.nice,
            &driverd,
            "cups-driverd",
            &["cat".to_string(), ppd_name.to_string()],
        );
        let mut c = std::process::Command::new(cups_exec);
        c.args(&args);
        c
    } else {
        let mut c = std::process::Command::new(&driverd);
        c.args(["cat", ppd_name]);
        c
    };

    cmd.env_clear()
        .env("PATH", SAFE_HELPER_PATH)
        .env("PPDDIR", &ppd_dir)
        .env("DRVROOT", &drv_dir)
        .env("CUPS_DATADIR", data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);

    let mut child = cmd.spawn().ok()?;
    let pgid = child.id();
    let stdout = child.stdout.take()?;

    let overflow = Arc::new(AtomicBool::new(false));
    let overflow_reader = Arc::clone(&overflow);
    let max_bytes = usize::try_from(MAX_PPD_BYTES).unwrap_or(2 * 1024 * 1024);
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = stdout.take(MAX_PPD_BYTES.saturating_add(1));
        if limited.read_to_end(&mut buf).is_err() {
            return None;
        }
        if buf.len() > max_bytes {
            overflow_reader.store(true, Ordering::Release);
            return None;
        }
        Some(buf)
    });

    let deadline = Instant::now() + DRIVERD_TIMEOUT;
    let status = loop {
        if overflow.load(Ordering::Acquire) {
            let _ = sys::kill_process_group(pgid, libc::SIGKILL);
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return None;
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = sys::kill_process_group(pgid, libc::SIGKILL);
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = sys::kill_process_group(pgid, libc::SIGKILL);
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    };

    let bytes = reader.join().ok().flatten()?;
    if !status.success() || overflow.load(Ordering::Acquire) || bytes.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Select the cheapest PPD target MIME type and optional final driver filter
/// using `pipeline::parse_ppd_filters`.
#[must_use]
pub fn resolve_ppd_target(ppd: Option<&str>) -> (String, Option<mime_db::Conv>) {
    let Some(text) = ppd else {
        return ("application/vnd.cups-raw".into(), None);
    };
    let mut filters = parse_ppd_filters(text);
    if filters.is_empty() {
        return ("application/vnd.cups-raw".into(), None);
    }
    filters.sort_by_key(|f| f.cost);
    let best = &filters[0];
    let driver_conv = (best.program != "-").then(|| mime_db::Conv {
        src: best.src.clone(),
        dst: best.dst.clone(),
        cost: best.cost,
        program: best.program.clone(),
    });
    (best.src.clone(), driver_conv)
}

fn is_scheduler_owned_reason(reason: &str) -> bool {
    SCHEDULER_OWNED_REASONS
        .iter()
        .any(|r| reason.eq_ignore_ascii_case(r))
}

fn sanitize_bounded_str(s: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        let clean = if ch.is_control() { ' ' } else { ch };
        if out.len() + clean.len_utf8() > max_len {
            break;
        }
        out.push(clean);
    }
    out.trim().to_string()
}

/// Apply `STATE:` reason mutations (`+reason`, `-reason`, `reason`, `none`)
/// assuming a trusted backend stage.
pub fn apply_state_changes(reasons: &mut Vec<String>, changes: &[StateChange]) {
    apply_state_changes_for_stage(reasons, changes, true);
}

/// Apply `STATE:` reason mutations with trust separation (`BUG-75`):
/// - Untrusted document filters (`is_backend == false`) CANNOT clear or remove
///   scheduler-owned reasons (`paused`, `hold-new-jobs`, `moving-to-paused`,
///   `shutdown`, `stopping`).
/// - Total reasons and individual reason lengths are bounded.
pub fn apply_state_changes_for_stage(
    reasons: &mut Vec<String>,
    changes: &[StateChange],
    is_backend: bool,
) {
    for ch in changes {
        match ch {
            StateChange::Clear => {
                if is_backend {
                    reasons.clear();
                } else {
                    reasons.retain(|r| is_scheduler_owned_reason(r));
                }
            }
            StateChange::Set(r) => {
                let bounded = sanitize_bounded_str(r, MAX_REASON_LEN);
                if is_backend {
                    reasons.clear();
                } else {
                    reasons.retain(|x| is_scheduler_owned_reason(x));
                }
                if !bounded.is_empty()
                    && !reasons.iter().any(|x| x == &bounded)
                    && reasons.len() < MAX_PRINTER_REASONS
                {
                    reasons.push(bounded);
                }
            }
            StateChange::Add(r) => {
                let bounded = sanitize_bounded_str(r, MAX_REASON_LEN);
                if !bounded.is_empty()
                    && (is_backend || !is_scheduler_owned_reason(&bounded))
                    && !reasons.iter().any(|x| x == &bounded)
                    && reasons.len() < MAX_PRINTER_REASONS
                {
                    reasons.push(bounded);
                }
            }
            StateChange::Remove(r) => {
                if is_backend || !is_scheduler_owned_reason(r) {
                    reasons.retain(|x| x != r);
                }
            }
        }
    }
}

/// Apply `ATTR:` supply/marker/alert updates onto a [`Printer`] assuming a
/// trusted backend stage.
pub fn apply_printer_attrs(p: &mut Printer, pairs: &[(String, String)]) {
    apply_printer_attrs_for_stage(p, pairs, true);
}

/// Apply `ATTR:` supply/marker/alert updates onto a [`Printer`] with stage
/// trust separation (`BUG-75`):
/// - Only trusted backend stages (`is_backend == true`) may mutate
///   `auth-info-required`.
/// - All CSV lists and string values are bounded to prevent memory exhaustion.
pub fn apply_printer_attrs_for_stage(
    p: &mut Printer,
    pairs: &[(String, String)],
    is_backend: bool,
) {
    let mut updated_markers = false;
    for (k, v) in pairs {
        match k.as_str() {
            "marker-colors" => {
                p.marker_colors = split_csv_bounded(v);
                updated_markers = true;
            }
            "marker-names" => {
                p.marker_names = split_csv_bounded(v);
                updated_markers = true;
            }
            "marker-types" => {
                p.marker_types = split_csv_bounded(v);
                updated_markers = true;
            }
            "marker-levels" => {
                p.marker_levels = split_csv_i32_bounded(v);
                updated_markers = true;
            }
            "marker-low-levels" => {
                p.marker_low_levels = split_csv_i32_bounded(v);
                updated_markers = true;
            }
            "marker-high-levels" => {
                p.marker_high_levels = split_csv_i32_bounded(v);
                updated_markers = true;
            }
            "marker-message" => {
                p.marker_message = sanitize_bounded_str(v, MAX_ATTR_VALUE_LEN);
                updated_markers = true;
            }
            "printer-alert" => p.alert = Some(sanitize_bounded_str(v, MAX_ATTR_VALUE_LEN)),
            "printer-alert-description" => {
                p.alert_description = Some(sanitize_bounded_str(v, MAX_ATTR_VALUE_LEN));
            }
            "auth-info-required" if is_backend => {
                p.auth_info_required = split_csv_bounded(v);
            }
            _ => {}
        }
    }
    if updated_markers {
        p.marker_time = job::now();
    }
}

fn split_csv_bounded(s: &str) -> Vec<String> {
    s.split(',')
        .map(|part| sanitize_bounded_str(part.trim().trim_matches('"'), MAX_ATTR_VALUE_LEN))
        .filter(|part| !part.is_empty())
        .take(MAX_ATTR_ITEMS)
        .collect()
}

fn split_csv_i32_bounded(s: &str) -> Vec<i32> {
    s.split(',')
        .filter_map(|part| part.trim().parse::<i32>().ok())
        .take(MAX_ATTR_ITEMS)
        .collect()
}

fn increment_job_impressions(attrs: &mut Vec<Attribute>, delta: i32) {
    if let Some(a) = attrs
        .iter_mut()
        .find(|a| a.name == "job-impressions-completed")
    {
        let cur = a
            .values
            .first()
            .and_then(|v| match v {
                Value::Integer(n) => Some(*n),
                _ => None,
            })
            .unwrap_or(0);
        a.values = vec![Value::Integer(cur.saturating_add(delta))];
    } else {
        attrs.push(Attribute {
            tag: tags::INTEGER,
            name: "job-impressions-completed".into(),
            values: vec![Value::Integer(delta)],
        });
    }
}

fn set_job_impressions_min(attrs: &mut Vec<Attribute>, total: i32) {
    if let Some(a) = attrs
        .iter_mut()
        .find(|a| a.name == "job-impressions-completed")
    {
        let cur = a
            .values
            .first()
            .and_then(|v| match v {
                Value::Integer(n) => Some(*n),
                _ => None,
            })
            .unwrap_or(0);
        a.values = vec![Value::Integer(cur.max(total))];
    } else {
        attrs.push(Attribute {
            tag: tags::INTEGER,
            name: "job-impressions-completed".into(),
            values: vec![Value::Integer(total)],
        });
    }
}

fn ipp_value_to_option_str(v: &Value) -> Option<String> {
    match v {
        Value::Integer(n) | Value::Enum(n) => Some(n.to_string()),
        Value::Boolean(b) => Some(if *b { "true" } else { "false" }.into()),
        Value::Keyword(t)
        | Value::Name(t)
        | Value::Text(t)
        | Value::MimeMediaType(t)
        | Value::Uri(t) => Some(t.as_str().into_owned()),
        Value::Range { low, high } => Some(format!("{low}-{high}")),
        _ => None,
    }
}

/// Evaluate whether a CUPS `job-hold-until` keyword/timestamp is due for release.
///
/// For `HH:MM[:SS]` values when no `created_at` is supplied, uses the UTC midnight
/// of `now_ts` (prefer [`is_hold_until_due_from`] for real jobs).
#[must_use]
pub fn is_hold_until_due(hold_until: &str, now_ts: i64) -> bool {
    let day_start = now_ts - now_ts.rem_euclid(86_400);
    is_hold_until_due_from(hold_until, day_start.saturating_sub(1), now_ts)
}

/// Evaluate whether a CUPS `job-hold-until` keyword/timestamp is due for release
/// relative to `created_at` (`BUG-76`).
///
/// Per CUPS `scheduler/job.c`, `HH:MM` / `HH:MM:SS` (UTC) schedules the NEXT
/// occurrence after `created_at` (adding 86,400 seconds when the time of day on
/// `created_at`'s UTC date is `<= created_at`). Malformed seconds or extra `:`
/// components are strictly rejected.
#[must_use]
pub fn is_hold_until_due_from(hold_until: &str, created_at: i64, now_ts: i64) -> bool {
    let trimmed = hold_until.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("no-hold") {
        return true;
    }
    if trimmed.eq_ignore_ascii_case("indefinite") {
        return false;
    }
    if let Ok(ts) = trimmed.parse::<i64>() {
        return now_ts >= ts;
    }
    let local = cups_log::local_now();
    let hour = local.hour();
    let weekday_num = local.weekday().number_from_monday();
    match trimmed.to_ascii_lowercase().as_str() {
        "day-time" => (6..18).contains(&hour),
        "evening" | "night" => !(6..18).contains(&hour),
        "second-shift" => (16..24).contains(&hour),
        "third-shift" => hour < 8,
        "weekend" => weekday_num >= 6,
        other => {
            // Strict `HH:MM` or `HH:MM:SS` (UTC per RFC 8011 / CUPS)
            let parts: Vec<&str> = other.split(':').collect();
            if parts.len() != 2 && parts.len() != 3 {
                return false;
            }
            if parts
                .iter()
                .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
            {
                return false;
            }
            let (Ok(h), Ok(m)) = (parts[0].parse::<u8>(), parts[1].parse::<u8>()) else {
                return false;
            };
            let s: u8 = if parts.len() == 3 {
                let Ok(sec) = parts[2].parse::<u8>() else {
                    return false;
                };
                sec
            } else {
                0
            };
            if h >= 24 || m >= 60 || s >= 60 {
                return false;
            }
            let target_of_day = i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s);
            let created_day_start = created_at - created_at.rem_euclid(86_400);
            let mut target_ts = created_day_start.saturating_add(target_of_day);
            if target_ts <= created_at {
                target_ts = target_ts.saturating_add(86_400);
            }
            now_ts >= target_ts
        }
    }
}

/// Defense-in-depth permission clamp for sensitive scheduler config, state, and
/// log files (`printers.conf`, `classes.conf`, `subscriptions.conf`, logs):
/// strips world-accessible (`0o007`), execute (`0o111`), and setuid/setgid/sticky
/// (`0o7000`) bits, preserving at least owner read/write (`0o600`).
#[must_use]
pub const fn clamp_private_file_perm(raw: u32) -> u32 {
    let clamped = raw & 0o660;
    if (clamped & 0o600) == 0 {
        clamped | 0o600
    } else {
        clamped
    }
}

fn sanitize_printcap_field(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            ':' | '|' | '\r' | '\n' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// Write `/etc/printcap` (BSD / Solaris / Plist formats) returning any I/O error
/// (`BUG-77`, `BUG-111`).
///
/// # Errors
/// Returns an [`std::io::Error`] if writing the printcap file atomically fails.
pub fn write_printcap_checked(
    path: &Path,
    fmt: PrintcapFormat,
    reg: &Registry,
) -> std::io::Result<()> {
    let mut out = String::new();
    match fmt {
        PrintcapFormat::Bsd => {
            out.push_str("# This file was automatically generated by cupsd (yindle)\n");
            for p in reg.printers.values() {
                let name = sanitize_printcap_field(&p.name);
                let info = sanitize_printcap_field(p.info.as_deref().unwrap_or(&p.name));
                let _ = std::fmt::Write::write_fmt(
                    &mut out,
                    format_args!("{name}|{info}:rm=localhost:rp={name}:\n"),
                );
            }
        }
        PrintcapFormat::Solaris => {
            out.push_str("# This file was automatically generated by cupsd (yindle)\n");
            for p in reg.printers.values() {
                let name = sanitize_printcap_field(&p.name);
                let _ = std::fmt::Write::write_fmt(
                    &mut out,
                    format_args!("{name}:bsdaddr=localhost,{name},Solaris:\n"),
                );
            }
        }
        PrintcapFormat::Plist => {
            out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
            out.push_str("<plist version=\"1.0\"><array>\n");
            for p in reg.printers.values() {
                let escaped = xml_escape(&p.name);
                let _ = std::fmt::Write::write_fmt(
                    &mut out,
                    format_args!("<string>{escaped}</string>\n"),
                );
            }
            out.push_str("</array></plist>\n");
        }
    }
    sys::atomic_write_secure(path, out.as_bytes(), 0o644, false)
}

/// Best-effort `/etc/printcap` writer (BSD / Solaris / Plist formats).
pub fn write_printcap(path: &Path, fmt: PrintcapFormat, reg: &Registry) {
    let _ = write_printcap_checked(path, fmt, reg);
}

fn request_root_from(cfg: &Config) -> PathBuf {
    PathBuf::from(
        cfg.files
            .request_root
            .as_deref()
            .unwrap_or("/var/spool/cups"),
    )
}

fn server_bin_from(cfg: &Config) -> PathBuf {
    PathBuf::from(cfg.files.server_bin.as_deref().unwrap_or("/usr/lib/cups"))
}

fn data_dir_from(cfg: &Config) -> PathBuf {
    PathBuf::from(cfg.files.data_dir.as_deref().unwrap_or("/usr/share/cups"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use job::JobFile;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicU64;

    fn tmp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "yindle-cupsd-sched-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn make_script(path: &Path, body: &str) {
        if let Some(par) = path.parent() {
            std::fs::create_dir_all(par).unwrap();
        }
        // Write via a `cp` child so this (multi-threaded, process-spawning) test
        // binary never holds a writable fd to the script: otherwise a concurrent
        // fork could inherit it and make the later exec fail with ETXTBSY.
        let staged = path.with_extension("staged");
        std::fs::write(&staged, body).unwrap();
        let _ = std::fs::remove_file(path);
        let st = std::process::Command::new("cp")
            .arg(&staged)
            .arg(path)
            .status()
            .unwrap();
        assert!(st.success());
        let _ = std::fs::remove_file(&staged);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    struct TestHarness {
        base: PathBuf,
        spool: PathBuf,
        etc: PathBuf,
        bin: PathBuf,
        sched: Arc<Scheduler>,
        registry: Arc<RwLock<Registry>>,
        jobs: Arc<RwLock<Jobs>>,
        metrics: Arc<Metrics>,
    }

    fn setup_harness(tag: &str, filter_limit: i32, error_policy: &str) -> TestHarness {
        setup_harness_opts(tag, filter_limit, error_policy, false)
    }

    fn setup_harness_opts(
        tag: &str,
        filter_limit: i32,
        error_policy: &str,
        on_demand: bool,
    ) -> TestHarness {
        let base = tmp_dir(tag);
        let etc = base.join("etc");
        let spool = base.join("spool");
        let cache = base.join("cache");
        let bin = base.join("bin");
        let data = base.join("data");
        let logs = base.join("logs");
        for d in [
            &etc,
            &spool,
            &cache,
            &bin.join("backend"),
            &bin.join("filter"),
            &bin.join("daemon"),
            &data.join("mime"),
            &logs,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            data.join("mime").join("mime.types"),
            "text/plain txt\napplication/octet-stream\n",
        )
        .unwrap();
        std::fs::write(
            data.join("mime").join("mime.convs"),
            "text/plain application/vnd.cups-raw 50 passthru\napplication/octet-stream application/vnd.cups-raw 0 -\n",
        )
        .unwrap();

        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.cupsd.filter_limit = filter_limit;
        cfg.cupsd.error_policy = Some(error_policy.into());
        cfg.cupsd.job_retry_limit = 1;
        cfg.cupsd.job_retry_interval = 1;
        cfg.cupsd.job_kill_delay = 1;
        cfg.cupsd.log_level = cups_config::LogLevel::Debug;
        cfg.files.server_root = Some(etc.to_string_lossy().into_owned());
        cfg.files.request_root = Some(spool.to_string_lossy().into_owned());
        cfg.files.cache_dir = Some(cache.to_string_lossy().into_owned());
        cfg.files.server_bin = Some(bin.to_string_lossy().into_owned());
        cfg.files.data_dir = Some(data.to_string_lossy().into_owned());
        cfg.files.error_log = Some(logs.join("error_log").to_string_lossy().into_owned());
        cfg.files.access_log = Some(logs.join("access_log").to_string_lossy().into_owned());
        cfg.files.page_log = Some(logs.join("page_log").to_string_lossy().into_owned());
        cfg.files.printcap = Some(base.join("printcap").to_string_lossy().into_owned());
        cfg.files.file_device = Some(".*".into());
        cfg.files.sandboxing = Sandboxing::Off;
        cfg.files.set_env = vec![
            ("CUSTOM_OK".into(), "yes".into()),
            ("LD_PRELOAD".into(), "/evil.so".into()),
        ];

        let mime = Arc::new(MimeDb::load_standard(&data, &etc).unwrap());
        let log = Arc::new(LogManager::new(&cfg, cups_log::LogFormat::Text, false));
        let metrics = Arc::new(Metrics::new(
            u64::try_from(filter_limit.max(0)).unwrap_or(0),
        ));
        let registry = Arc::new(RwLock::new(Registry::default()));
        let jobs = Arc::new(RwLock::new(Jobs::default()));
        let subs = Arc::new(RwLock::new(Subscriptions::new()));
        let dbus = Arc::new(Notifier::noop());

        let sched = Scheduler::new(
            Arc::new(RwLock::new(Arc::new(cfg))),
            Arc::clone(&registry),
            Arc::clone(&jobs),
            Arc::new(RwLock::new(mime)),
            subs,
            log,
            Arc::clone(&metrics),
            dbus,
            Arc::new(RwLock::new(etc.clone())),
            SchedulerOptions {
                housekeeping_interval: Duration::from_millis(40),
                on_demand,
            },
        );
        TestHarness {
            base,
            spool,
            etc,
            bin,
            sched,
            registry,
            jobs,
            metrics,
        }
    }

    fn add_job(h: &TestHarness, dest: &str, docs: &[(&str, &[u8])]) -> i32 {
        let mut jg = h.jobs.write().unwrap();
        let id = jg.alloc_id();
        let mut j = Job::new(id, dest, "alice");
        j.title = format!("job-{id}");
        j.options
            .insert("sides".into(), "two-sided-long-edge".into());
        j.attrs.push(Attribute {
            tag: tags::KEYWORD,
            name: "media".into(),
            values: vec![Value::Keyword(ipp_codec::Text::from("iso_a4_210x297mm"))],
        });
        for (idx, (mime, data)) in docs.iter().enumerate() {
            let num = u32::try_from(idx + 1).unwrap();
            Job::write_data_file(&h.spool, id, num, data).unwrap();
            j.files.push(JobFile {
                num,
                filetype: (*mime).into(),
                size: data.len() as u64,
                name: format!("doc-{num}"),
                format: (*mime).into(),
            });
        }
        jg.add(&h.spool, j).unwrap();
        id
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_multi_printer_multi_doc_status_events_and_paused_guard() {
        let h = setup_harness("multi", 0, "abort-job");
        let out_dir = h.base.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();

        // Mock backend that appends each doc, emits STATE/INFO/PAGE/ATTR events!
        make_script(
            &h.bin.join("backend").join("mock"),
                "#!/bin/sh\n\
                 echo 'STATE: +toner-low-warning' >&2\n\
                 echo 'INFO: Printing sheet' >&2\n\
                 echo 'PAGE: 1 2' >&2\n\
                 echo 'ATTR: marker-levels=75,40 marker-names=\"Black,Cyan\" marker-colors=\"#000000,#00ffff\"' >&2\n\
                 target=\"${DEVICE_URI#mock://}\"\n\
                 if [ -n \"$6\" ]; then cat \"$6\" >> \"$target\"; else cat >> \"$target\"; fi\n\
                 exit 0\n",
        );
        make_script(
            &h.bin.join("filter").join("passthru"),
            "#!/bin/sh\nif [ -n \"$6\" ]; then cat \"$6\"; else cat; fi\n",
        );

        let f1 = out_dir.join("p1.out");
        let f2 = out_dir.join("p2.out");
        let f3 = out_dir.join("paused.out");
        {
            let mut reg = h.registry.write().unwrap();
            reg.add(Printer::new("p1", format!("mock://{}", f1.display())));
            reg.add(Printer::new("p2", format!("mock://{}", f2.display())));
            let mut paused = Printer::new("paused", format!("mock://{}", f3.display()));
            paused.state = pstate::STOPPED;
            reg.add(paused);

            let mut cls = Printer::new_class("pool");
            cls.add_member("p1");
            cls.add_member("p2");
            reg.add(cls);
        }

        // Submit multi-doc job to p1, single job to p2, and job to paused printer!
        let j1 = add_job(
            &h,
            "p1",
            &[
                ("text/plain", b"doc1-"),
                ("application/octet-stream", b"doc2"),
            ],
        );
        let j2 = add_job(&h, "p2", &[("application/octet-stream", b"hello-p2")]);
        let j_paused = add_job(&h, "paused", &[("application/octet-stream", b"never")]);

        // Single tick MUST dispatch BOTH p1 and p2 concurrently (fixes break-after-1 bug!),
        // and MUST NOT dispatch `paused`!
        let started = h.sched.dispatch_pending();
        assert_eq!(started, 2);

        for _ in 0..80 {
            let done = {
                let jg = h.jobs.read().unwrap();
                jg.get(j1).unwrap().state == JobState::Completed
                    && jg.get(j2).unwrap().state == JobState::Completed
            };
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        assert_eq!(std::fs::read(&f1).unwrap(), b"doc1-doc2");
        assert_eq!(std::fs::read(&f2).unwrap(), b"hello-p2");
        assert!(!f3.exists());
        assert_eq!(
            h.jobs.read().unwrap().get(j_paused).unwrap().state,
            JobState::Pending
        );

        // Verify live StatusEvents updated printer reasons, message, markers, and page_log!
        {
            let reg = h.registry.read().unwrap();
            let p1 = reg.find("p1").unwrap();
            assert!(p1.reasons.contains(&"toner-low-warning".to_string()));
            assert_eq!(p1.state_message, "Printing sheet");
            assert_eq!(p1.marker_levels, vec![75, 40]);
            assert_eq!(p1.marker_names, vec!["Black", "Cyan"]);
        }
        let page_log = std::fs::read_to_string(h.base.join("logs").join("page_log")).unwrap();
        assert!(page_log.contains("p1 alice"));

        // Class routing dispatches job to an idle member (p1 or p2)
        let j_cls = add_job(&h, "pool", &[("application/octet-stream", b"-from-class")]);
        assert_eq!(h.sched.dispatch_pending(), 1);
        for _ in 0..80 {
            if h.jobs.read().unwrap().get(j_cls).unwrap().state == JobState::Completed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            h.jobs.read().unwrap().get(j_cls).unwrap().state,
            JobState::Completed
        );

        h.sched.flush_state();
        assert!(h.etc.join("printers.conf").is_file());
        assert!(h.etc.join("classes.conf").is_file());
        assert!(h.etc.join("subscriptions.conf").is_file());
        assert!(h.base.join("cache").join("job.cache").is_file());
        assert!(h.base.join("printcap").is_file());
        assert_eq!(h.metrics.filter_cost_current(), 0);

        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_kills_pipeline_and_never_overwrites_canceled() {
        let h = setup_harness("cancel", 0, "abort-job");
        make_script(
            &h.bin.join("backend").join("slow"),
            "#!/bin/sh\nsleep 10\nexit 0\n",
        );
        h.registry
            .write()
            .unwrap()
            .add(Printer::new("slowq", "slow://localhost"));

        let jid = add_job(&h, "slowq", &[("application/octet-stream", b"data")]);
        assert_eq!(h.sched.dispatch_pending(), 1);
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Simulate IPP Cancel-Job marking state Canceled + invoking cancel_hook
        {
            let mut jg = h.jobs.write().unwrap();
            let j = jg.get_mut(jid).unwrap();
            j.state = JobState::Canceled;
        }
        let hook = h.sched.cancel_hook();
        hook(u32::try_from(jid).unwrap());

        for _ in 0..80 {
            if h.sched.active_job_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(h.sched.active_job_count(), 0);
        // MUST stay Canceled (never overwritten to Completed or Aborted!)
        assert_eq!(
            h.jobs.read().unwrap().get(jid).unwrap().state,
            JobState::Canceled
        );

        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn backend_exit_codes_error_policies_and_housekeeping() {
        let h = setup_harness("exits", 0, "abort-job");
        // Backend exits with code specified after `exitcode://`
        make_script(
            &h.bin.join("backend").join("exitcode"),
            "#!/bin/sh\ncode=\"${DEVICE_URI#exitcode://}\"\nexit \"$code\"\n",
        );
        {
            let mut reg = h.registry.write().unwrap();
            let mut p_abort = Printer::new("p_abort", "exitcode://1");
            p_abort.error_policy = Some("abort-job".into());
            reg.add(p_abort);

            let mut p_cancel = Printer::new("p_cancel", "exitcode://5");
            p_cancel.error_policy = Some("abort-job".into());
            reg.add(p_cancel);

            let p_hold = Printer::new("p_hold", "exitcode://3");
            reg.add(p_hold);

            let p_auth = Printer::new("p_auth", "exitcode://2");
            reg.add(p_auth);

            let p_stop = Printer::new("p_stop", "exitcode://4");
            reg.add(p_stop);

            let mut p_retry = Printer::new("p_retry", "exitcode://7");
            p_retry.error_policy = Some("retry-current-job".into());
            reg.add(p_retry);
        }

        let ja = add_job(&h, "p_abort", &[("application/octet-stream", b"x")]);
        let jc = add_job(&h, "p_cancel", &[("application/octet-stream", b"x")]);
        let jh = add_job(&h, "p_hold", &[("application/octet-stream", b"x")]);
        let jauth = add_job(&h, "p_auth", &[("application/octet-stream", b"x")]);
        let jstop = add_job(&h, "p_stop", &[("application/octet-stream", b"x")]);
        let jretry = add_job(&h, "p_retry", &[("application/octet-stream", b"x")]);

        assert_eq!(h.sched.dispatch_pending(), 6);
        for _ in 0..80 {
            if h.sched.active_job_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        {
            let jg = h.jobs.read().unwrap();
            assert_eq!(jg.get(ja).unwrap().state, JobState::Aborted);
            assert_eq!(JobState::Aborted as i32, 8);
            assert_eq!(jg.get(jc).unwrap().state, JobState::Canceled);
            assert_eq!(jg.get(jh).unwrap().state, JobState::PendingHeld);
            assert_eq!(jg.get(jauth).unwrap().state, JobState::PendingHeld);
            assert_eq!(
                jg.get(jauth).unwrap().reasons,
                vec!["cups-held-for-authentication"]
            );
            assert_eq!(jg.get(jstop).unwrap().state, JobState::Pending);
            assert_eq!(jg.get(jretry).unwrap().state, JobState::Pending);
        }
        assert_eq!(
            h.registry.read().unwrap().find("p_stop").unwrap().state,
            pstate::STOPPED
        );

        // Second retry exceeds JobRetryLimit=1 -> Aborted
        assert_eq!(h.sched.dispatch_pending(), 1);
        for _ in 0..80 {
            if h.sched.active_job_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            h.jobs.read().unwrap().get(jretry).unwrap().state,
            JobState::Aborted
        );

        // Hold-until release & retention housekeeping
        let mut j_held = Job::new(999, "p_abort", "alice");
        j_held.state = JobState::PendingHeld;
        j_held.hold_until = Some("no-hold".into());
        j_held.files.push(JobFile {
            num: 1,
            filetype: "application/octet-stream".into(),
            size: 4,
            name: "doc-1".into(),
            format: "application/octet-stream".into(),
        });
        h.jobs.write().unwrap().add(&h.spool, j_held).unwrap();
        let mut last = backdate(Duration::from_secs(120));
        h.sched.mark_dirty();
        h.sched.run_housekeeping(&mut last);
        assert_eq!(
            h.jobs.read().unwrap().get(999).unwrap().state,
            JobState::Pending
        );

        // Helper unit tests
        assert!(is_hold_until_due("no-hold", 100));
        assert!(!is_hold_until_due("indefinite", 100));
        assert!(is_hold_until_due("50", 100));
        assert!(!is_hold_until_due("200", 100));
        assert!(is_hold_until_due("00:00:00", 100));
        assert!(!is_hold_until_due("bad-val", 100));
        let _ = is_hold_until_due("day-time", 100);
        let _ = is_hold_until_due("evening", 100);
        let _ = is_hold_until_due("second-shift", 100);
        let _ = is_hold_until_due("third-shift", 100);
        let _ = is_hold_until_due("weekend", 100);

        let mut rs = vec!["a".into()];
        apply_state_changes(
            &mut rs,
            &[
                StateChange::Add("b".into()),
                StateChange::Remove("a".into()),
                StateChange::Set("c".into()),
                StateChange::Clear,
            ],
        );
        assert_eq!(rs, Vec::<String>::new());

        let (dst, drv) = resolve_ppd_target(Some(
            "*cupsFilter: \"application/vnd.cups-raster 50 rastertofoo\"\n",
        ));
        assert_eq!(dst, "application/vnd.cups-raster");
        assert_eq!(drv.unwrap().program, "rastertofoo");

        write_printcap(
            &h.base.join("pc_solaris"),
            PrintcapFormat::Solaris,
            &h.registry.read().unwrap(),
        );
        write_printcap(
            &h.base.join("pc_plist"),
            PrintcapFormat::Plist,
            &h.registry.read().unwrap(),
        );

        let _ = std::fs::remove_dir_all(&h.base);
    }

    // ---------------------------------------------------------------------
    // Additional coverage: run loop, shutdown, housekeeping, policies, helpers.
    // ---------------------------------------------------------------------

    const OCTET: &str = "application/octet-stream";

    fn set_cfg(h: &TestHarness, f: impl FnOnce(&mut Config)) {
        let mut c = (*h.sched.current_cfg()).clone();
        f(&mut c);
        *h.sched.cfg.write().unwrap() = Arc::new(c);
    }

    fn state_of(h: &TestHarness, id: i32) -> JobState {
        h.jobs.read().unwrap().get(id).unwrap().state
    }

    async fn wait_for(mut cond: impl FnMut() -> bool) -> bool {
        for _ in 0..160 {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        cond()
    }

    fn status_msg(event: StatusEvent) -> StatusMessage {
        StatusMessage {
            stage: "backend:mock".into(),
            is_backend: true,
            event,
            raw: String::new(),
        }
    }

    fn insert_job(h: &TestHarness, dest: &str, state: JobState, f: impl FnOnce(&mut Job)) -> i32 {
        let mut jg = h.jobs.write().unwrap();
        let id = jg.alloc_id();
        let mut j = Job::new(id, dest, "bob");
        j.state = state;
        f(&mut j);
        jg.add(&h.spool, j).unwrap();
        id
    }

    fn add_slow_backend(h: &TestHarness) {
        make_script(
            &h.bin.join("backend").join("slow"),
            "#!/bin/sh\necho 'INFO: warming up' >&2\nsleep 10\nexit 0\n",
        );
    }

    fn backdate(i: Duration) -> Instant {
        Instant::now().checked_sub(i).unwrap()
    }

    fn run_params(h: &TestHarness, job_id: i32, printer: &str, file_ok: bool) -> JobRunParams {
        let cfg = h.sched.current_cfg();
        let p = h.registry.read().unwrap().find(printer).unwrap().clone();
        let j = h.jobs.read().unwrap().get(job_id).unwrap().clone();
        let data = Job::data_path(&h.spool, job_id, 1);
        let raw = "application/vnd.cups-raw";
        JobRunParams {
            job_id,
            printer_name: printer.into(),
            username: j.username.clone(),
            title: j.title.clone(),
            job_attrs: j.attrs.clone(),
            base_spec: build_job_spec(&j, &p, &data, OCTET, raw, &h.bin, &cfg),
            base_opts: build_spawn_options(&cfg, &p, &h.etc, None),
            docs: vec![JobDocument {
                number: 1,
                name: None,
                data_file: data,
                src_type: OCTET.into(),
                chain: Vec::new(),
            }],
            request_root: h.spool.clone(),
            kill_delay: Duration::from_secs(1),
            page_log_fmt: DEFAULT_PAGE_LOG_FORMAT.into(),
            file_device_allowed: file_ok,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            shutdown_kill_ms: Arc::new(AtomicU64::new(0)),
            timeout_flag: Arc::new(AtomicBool::new(false)),
            deferred_ppd: None,
            _cost_guard: FilterCostGuard::try_acquire(Arc::clone(&h.metrics), 0).unwrap(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_loop_shutdown_signals_and_idle_exit() {
        // Already-shut-down receiver: loop exits on the first check.
        let h = setup_harness("runloop", 0, "abort-job");
        let (_tx0, rx0) = watch::channel(true);
        tokio::time::timeout(Duration::from_secs(2), Arc::clone(&h.sched).run(rx0, None))
            .await
            .unwrap();

        // A `false` change keeps looping; a later `true` stops it.
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(Arc::clone(&h.sched).run(rx, None));
        tokio::time::sleep(Duration::from_millis(60)).await;
        h.sched.notify();
        tx.send(false).unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(!handle.is_finished());
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
        assert!(!h.sched.should_idle_exit());
        let _ = std::fs::remove_dir_all(&h.base);

        // On-demand mode: IdleExitTimeout guard conditions, then a real idle exit.
        let h = setup_harness_opts("idle", 0, "abort-job", true);
        set_cfg(&h, |c| c.cupsd.idle_exit_timeout = 0);
        assert!(!h.sched.should_idle_exit());
        set_cfg(&h, |c| c.cupsd.idle_exit_timeout = 1);
        *h.sched.last_activity.lock().unwrap() = backdate(Duration::from_secs(5));
        h.metrics.inc_active_clients();
        assert!(!h.sched.should_idle_exit());
        h.metrics.dec_active_clients();
        let held = insert_job(&h, "nowhere", JobState::PendingHeld, |j| {
            j.hold_until = Some("indefinite".into());
        });
        assert!(!h.sched.should_idle_exit());
        h.jobs.write().unwrap().get_mut(held).unwrap().state = JobState::Completed;
        assert!(h.sched.should_idle_exit());
        *h.sched.last_activity.lock().unwrap() = Instant::now();
        assert!(!h.sched.should_idle_exit());
        *h.sched.last_activity.lock().unwrap() = backdate(Duration::from_secs(5));

        let (_stx, srx) = watch::channel(false);
        let (itx, irx) = watch::channel(false);
        tokio::time::timeout(
            Duration::from_secs(3),
            Arc::clone(&h.sched).run(srx, Some(itx)),
        )
        .await
        .unwrap();
        assert!(*irx.borrow());
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_active_jobs_requeues_running_pipelines() {
        let h = setup_harness("shutdown", 0, "abort-job");
        add_slow_backend(&h);
        h.registry
            .write()
            .unwrap()
            .add(Printer::new("slowq", "slow://localhost"));
        let jid = add_job(&h, "slowq", &[(OCTET, b"data")]);
        assert_eq!(h.sched.dispatch_pending(), 1);
        assert!(
            wait_for(|| h
                .jobs
                .read()
                .unwrap()
                .get(jid)
                .unwrap()
                .backend_pid
                .is_some())
            .await
        );

        h.sched.shutdown_active_jobs(Duration::from_secs(5)).await;
        assert_eq!(h.sched.active_job_count(), 0);
        // BUG-18: Graceful shutdown requeues interrupted jobs back to `Pending`
        // with spool files preserved instead of permanently canceling them!
        assert!(wait_for(|| state_of(&h, jid) == JobState::Pending).await);
        {
            let jg = h.jobs.read().unwrap();
            let j = jg.get(jid).unwrap();
            assert_eq!(j.reasons, vec!["none"]);
            assert_eq!(j.files.len(), 1);
            assert!(Job::data_path(&h.spool, jid, 1).is_file());
        }
        // No active jobs: returns immediately.
        h.sched
            .shutdown_active_jobs(Duration::from_millis(10))
            .await;
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn max_job_time_times_out_and_aborts_running_job() {
        let h = setup_harness("maxjobtime", 0, "abort-job");
        add_slow_backend(&h);
        h.registry
            .write()
            .unwrap()
            .add(Printer::new("slowq", "slow://localhost"));
        set_cfg(&h, |c| c.cupsd.max_job_time = 1);
        let jid = add_job(&h, "slowq", &[(OCTET, b"data")]);
        assert_eq!(h.sched.dispatch_pending(), 1);
        assert!(
            wait_for(|| h
                .jobs
                .read()
                .unwrap()
                .get(jid)
                .unwrap()
                .backend_pid
                .is_some())
            .await
        );

        let mut last = Instant::now();
        // Not yet exceeded.
        h.sched.run_housekeeping(&mut last);
        assert_eq!(state_of(&h, jid), JobState::Processing);
        if let Some(handle) = h.sched.active_jobs.lock().unwrap().get_mut(&jid) {
            handle.started_at = backdate(Duration::from_secs(10));
        }
        h.sched.run_housekeeping(&mut last);
        h.sched.run_housekeeping(&mut last);
        assert!(wait_for(|| state_of(&h, jid) == JobState::Aborted).await);
        assert_eq!(
            h.jobs.read().unwrap().get(jid).unwrap().reasons,
            vec!["job-aborted-by-system"]
        );
        assert!(wait_for(|| h.sched.active_job_count() == 0).await);
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn filter_limit_defers_and_max_active_jobs_caps_dispatch() {
        let h = setup_harness("filterlimit", 60, "abort-job");
        add_slow_backend(&h);
        make_script(
            &h.bin.join("filter").join("passthru"),
            "#!/bin/sh\nif [ -n \"$6\" ]; then cat \"$6\"; else cat; fi\n",
        );
        {
            let mut reg = h.registry.write().unwrap();
            reg.add(Printer::new("q1", "slow://one"));
            reg.add(Printer::new("q2", "slow://two"));
            reg.add(Printer::new("q3", "slow://three"));
        }
        let j1 = add_job(&h, "q1", &[("text/plain", b"one")]);
        let j2 = add_job(&h, "q2", &[("text/plain", b"two")]);
        // Second text/plain job (cost 50 + 50 > FilterLimit 60) is deferred.
        assert_eq!(h.sched.dispatch_pending(), 1);
        assert_eq!(state_of(&h, j1), JobState::Processing);
        assert_eq!(state_of(&h, j2), JobState::Pending);

        // MaxActiveJobs=1 stops dispatch even for zero-cost jobs on idle queues.
        set_cfg(&h, |c| c.cupsd.max_active_jobs = 1);
        let j3 = add_job(&h, "q3", &[(OCTET, b"three")]);
        assert_eq!(h.sched.dispatch_pending(), 0);
        assert_eq!(state_of(&h, j3), JobState::Pending);

        // Lift the cap: a non-active Processing job still marks its queue busy.
        set_cfg(&h, |c| c.cupsd.max_active_jobs = 0);
        let stale = insert_job(&h, "q3", JobState::Processing, |_| {});
        assert_eq!(h.sched.dispatch_pending(), 0);
        h.jobs.write().unwrap().get_mut(stale).unwrap().state = JobState::Completed;

        h.sched.shutdown_active_jobs(Duration::from_secs(5)).await;
        assert_eq!(h.sched.active_job_count(), 0);
        assert!(wait_for(|| state_of(&h, j1) == JobState::Pending).await);
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ppd_driver_filter_spawn_error_and_retry_policies_via_dispatch() {
        let h = setup_harness("ppddrv", 0, "abort-job");
        let out = h.base.join("drv.out");
        make_script(
            &h.bin.join("backend").join("mock"),
            "#!/bin/sh\ntarget=\"${DEVICE_URI#mock://}\"\n\
             echo 'PAGE: total 3' >&2\n\
             if [ -n \"$6\" ]; then cat \"$6\" >> \"$target\"; else cat >> \"$target\"; fi\nexit 0\n",
        );
        make_script(
            &h.bin.join("filter").join("drvfilter"),
            "#!/bin/sh\nprintf 'DRV:'\nif [ -n \"$6\" ]; then cat \"$6\"; else cat; fi\n",
        );
        make_script(
            &h.bin.join("backend").join("exitcode"),
            "#!/bin/sh\ncode=\"${DEVICE_URI#exitcode://}\"\nexit \"$code\"\n",
        );
        std::fs::create_dir_all(h.etc.join("ppd")).unwrap();
        std::fs::write(
            h.etc.join("ppd").join("drvq.ppd"),
            "*PPD-Adobe: \"4.3\"\n*cupsFilter: \"application/vnd.cups-raw 10 drvfilter\"\n",
        )
        .unwrap();
        {
            let mut reg = h.registry.write().unwrap();
            reg.add(Printer::new("drvq", format!("mock://{}", out.display())));
            // Backend binary does not exist -> SpawnError -> ErrorPolicy abort-job.
            reg.add(Printer::new("nobackend", "nosuchbackend://x"));
            let mut p_retry = Printer::new("p_retry", "exitcode://6");
            p_retry.error_policy = Some("retry-job".into());
            reg.add(p_retry);
        }
        set_cfg(&h, |c| c.cupsd.job_retry_interval = 600);
        let jd = add_job(&h, "drvq", &[(OCTET, b"payload")]);
        let jn = add_job(&h, "nobackend", &[(OCTET, b"x")]);
        let jr = add_job(&h, "p_retry", &[(OCTET, b"x")]);
        assert_eq!(h.sched.dispatch_pending(), 3);
        assert!(wait_for(|| h.sched.active_job_count() == 0).await);
        assert_eq!(state_of(&h, jd), JobState::Completed);
        assert_eq!(std::fs::read(&out).unwrap(), b"DRV:payload");
        assert_eq!(state_of(&h, jn), JobState::Aborted);
        // BackendExit::Retry -> requeued with JobRetryInterval delay (not immediately redispatched).
        assert_eq!(state_of(&h, jr), JobState::Pending);
        assert_eq!(
            h.jobs.read().unwrap().get(jr).unwrap().reasons,
            vec!["job-restartable"]
        );
        assert!(
            h.sched
                .retries
                .lock()
                .unwrap()
                .get(&jr)
                .unwrap()
                .next_retry_at
                > 0
        );
        assert_eq!(h.sched.dispatch_pending(), 0);
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[test]
    fn run_documents_blocking_guard_paths() {
        let h = setup_harness("rundocs", 0, "abort-job");
        make_script(&h.bin.join("backend").join("ok"), "#!/bin/sh\nexit 0\n");
        {
            let mut reg = h.registry.write().unwrap();
            reg.add(Printer::new(
                "fileq",
                format!("file://{}", h.base.join("f.out").display()),
            ));
            reg.add(Printer::new("okq", "ok://x"));
            reg.add(Printer::new("missing", "missing://x"));
        }
        let jf = add_job(&h, "fileq", &[(OCTET, b"x")]);
        let jo = add_job(&h, "okq", &[(OCTET, b"x")]);
        let jm = add_job(&h, "missing", &[(OCTET, b"x")]);

        let r = h
            .sched
            .run_documents_blocking(&run_params(&h, jf, "fileq", false));
        assert!(matches!(r, JobExecResult::SpawnError(ref m) if m.contains("FileDevice")));

        let p = run_params(&h, jo, "okq", true);
        p.cancel_flag.store(true, Ordering::SeqCst);
        assert!(matches!(
            h.sched.run_documents_blocking(&p),
            JobExecResult::Canceled
        ));

        let p = run_params(&h, jo, "okq", true);
        p.timeout_flag.store(true, Ordering::SeqCst);
        assert!(matches!(
            h.sched.run_documents_blocking(&p),
            JobExecResult::TimedOut
        ));

        let r = h
            .sched
            .run_documents_blocking(&run_params(&h, jm, "missing", true));
        assert!(matches!(r, JobExecResult::SpawnError(_)));

        let r = h
            .sched
            .run_documents_blocking(&run_params(&h, jo, "okq", true));
        assert!(matches!(r, JobExecResult::Exited(ref pe) if pe.is_ok()));
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn finalize_outcomes_and_error_policies_direct() {
        let h = setup_harness("policies", 0, "stop-printer");
        {
            let mut reg = h.registry.write().unwrap();
            for name in ["pa", "pb", "pc", "pd", "pe"] {
                let mut p = Printer::new(name, "mock://x");
                p.state = pstate::PROCESSING;
                reg.add(p);
            }
        }
        let rr = h.spool.clone();
        let processing = |h: &TestHarness, dest: &str| {
            insert_job(h, dest, JobState::Processing, |j| {
                j.reasons = vec!["job-printing".into()];
            })
        };
        let now = job::now();

        // Canceled outcome for an unknown job id is harmless.
        h.sched.finalize_job_outcome(
            424_242,
            "pa",
            "u",
            "t",
            &rr,
            JobExecResult::Canceled,
            false,
            false,
            false,
            0.1,
        );

        // Outcome-reported timeout (flag unset) still aborts.
        let jt = processing(&h, "pa");
        h.sched.finalize_job_outcome(
            jt,
            "pa",
            "u",
            "t",
            &rr,
            JobExecResult::TimedOut,
            false,
            false,
            false,
            0.1,
        );
        assert_eq!(state_of(&h, jt), JobState::Aborted);

        // SpawnError with per-printer retry-current-job policy.
        h.registry
            .write()
            .unwrap()
            .find_mut("pb")
            .unwrap()
            .error_policy = Some("Retry-Current-Job".into());
        let js = processing(&h, "pb");
        h.sched.finalize_job_outcome(
            js,
            "pb",
            "u",
            "t",
            &rr,
            JobExecResult::SpawnError("boom".into()),
            false,
            false,
            false,
            0.1,
        );
        assert_eq!(state_of(&h, js), JobState::Pending);
        assert_eq!(
            h.sched.retries.lock().unwrap().get(&js).unwrap().attempts,
            1
        );

        // retry-job policy on an unknown exit code; then retry limit exhausted -> abort.
        let jr = processing(&h, "pc");
        h.sched.handle_backend_failure(
            jr,
            "pc",
            "t",
            &rr,
            BackendExit::Unknown(42),
            "retry-job",
            1,
            30,
            0.1,
            now,
        );
        assert_eq!(state_of(&h, jr), JobState::Pending);
        assert_eq!(
            h.sched
                .retries
                .lock()
                .unwrap()
                .get(&jr)
                .unwrap()
                .next_retry_at,
            now + 30
        );
        h.sched.handle_backend_failure(
            jr,
            "pc",
            "t",
            &rr,
            BackendExit::Failed,
            "retry-current-job",
            1,
            30,
            0.1,
            now,
        );
        assert_eq!(state_of(&h, jr), JobState::Aborted);
        assert!(h.sched.retries.lock().unwrap().get(&jr).is_none());

        // RetryLimit 0 disables retries entirely.
        let j0 = processing(&h, "pc");
        h.sched.requeue_or_abort(j0, "pc", "t", &rr, 0, 0, 0.1, now);
        assert_eq!(state_of(&h, j0), JobState::Aborted);

        // BackendExit::Retry / RetryCurrent honor the retry limit too.
        let jx = processing(&h, "pd");
        h.sched.handle_backend_failure(
            jx,
            "pd",
            "t",
            &rr,
            BackendExit::Retry,
            "abort-job",
            3,
            5,
            0.1,
            now,
        );
        assert_eq!(state_of(&h, jx), JobState::Pending);
        h.sched.handle_backend_failure(
            jx,
            "pd",
            "t",
            &rr,
            BackendExit::RetryCurrent,
            "abort-job",
            3,
            5,
            0.1,
            now,
        );
        assert_eq!(state_of(&h, jx), JobState::Pending);
        assert_eq!(
            h.sched.retries.lock().unwrap().get(&jx).unwrap().attempts,
            2
        );

        // Default stop-printer policy on a signal; second stop keeps a single "paused".
        let jp = processing(&h, "pe");
        h.sched.handle_backend_failure(
            jp,
            "pe",
            "t",
            &rr,
            BackendExit::Signal(9),
            "stop-printer",
            3,
            5,
            0.1,
            now,
        );
        h.sched.stop_printer_and_requeue(jp, "pe", &rr, now);
        {
            let reg = h.registry.read().unwrap();
            let pe = reg.find("pe").unwrap();
            assert_eq!(pe.state, pstate::STOPPED);
            assert_eq!(pe.reasons.iter().filter(|r| *r == "paused").count(), 1);
        }
        assert_eq!(state_of(&h, jp), JobState::Pending);
        // Stopped printer is not reset to idle.
        h.sched.set_printer_idle_if_processing("pe", None, now);
        assert_eq!(
            h.registry.read().unwrap().find("pe").unwrap().state,
            pstate::STOPPED
        );
        // Unknown printer / job ids are tolerated everywhere.
        h.sched.stop_printer_and_requeue(777_777, "ghost", &rr, now);
        h.sched.set_printer_idle_if_processing("ghost", None, now);
        h.sched.emit_event(
            Event::ServerRestarted,
            None,
            None,
            None,
            None,
            "no printer".into(),
        );
        h.sched.emit_event(
            Event::PrinterStateChanged,
            Some("ghost"),
            None,
            None,
            None,
            "unknown printer".into(),
        );
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn apply_status_message_all_event_kinds() {
        let h = setup_harness("status", 0, "abort-job");
        h.registry
            .write()
            .unwrap()
            .add(Printer::new("sp", "mock://x"));
        let jid = insert_job(&h, "sp", JobState::Processing, |j| {
            j.attrs.push(Attribute {
                tag: tags::KEYWORD,
                name: "job-impressions-completed".into(),
                values: vec![Value::Keyword(ipp_codec::Text::from("bogus"))],
            });
        });
        let fmt = DEFAULT_PAGE_LOG_FORMAT;
        let apply = |printer: &str, job: i32, ev: StatusEvent| {
            h.sched
                .apply_status_message(job, printer, "bob", &[], fmt, status_msg(ev));
        };
        let impressions = || {
            let jg = h.jobs.read().unwrap();
            let j = jg.get(jid).unwrap();
            let a = j
                .attrs
                .iter()
                .find(|a| a.name == "job-impressions-completed")
                .unwrap();
            match a.values[0] {
                Value::Integer(n) => n,
                _ => -1,
            }
        };

        apply(
            "sp",
            jid,
            StatusEvent::Log {
                severity: LogSeverity::Debug,
                message: "debug only".into(),
            },
        );
        apply(
            "ghost",
            jid,
            StatusEvent::Log {
                severity: LogSeverity::Warning,
                message: "no printer".into(),
            },
        );
        apply("ghost", jid, StatusEvent::State(vec![StateChange::Clear]));

        // Non-integer impressions value is treated as 0.
        apply(
            "sp",
            jid,
            StatusEvent::Page(PageEvent::Sheet {
                page: 1,
                copies: 0,
                extra: None,
            }),
        );
        assert_eq!(impressions(), 1);
        apply("sp", jid, StatusEvent::Page(PageEvent::Total(5)));
        assert_eq!(impressions(), 5);
        apply("sp", jid, StatusEvent::Page(PageEvent::Total(2)));
        assert_eq!(impressions(), 5);

        // Total on a job without the attribute creates it.
        let j2 = insert_job(&h, "sp", JobState::Processing, |_| {});
        apply("sp", j2, StatusEvent::Page(PageEvent::Total(7)));
        assert!(h
            .jobs
            .read()
            .unwrap()
            .get(j2)
            .unwrap()
            .attrs
            .iter()
            .any(|a| a.name == "job-impressions-completed" && a.values == [Value::Integer(7)]));
        let mut attrs = vec![Attribute {
            tag: tags::INTEGER,
            name: "job-impressions-completed".into(),
            values: vec![Value::NoValue],
        }];
        set_job_impressions_min(&mut attrs, 3);
        assert_eq!(attrs[0].values, vec![Value::Integer(3)]);

        apply(
            "sp",
            jid,
            StatusEvent::Attr(vec![
                ("marker-types".into(), "toner,ink".into()),
                ("marker-low-levels".into(), "5,x,10".into()),
                ("marker-high-levels".into(), "100".into()),
                ("marker-message".into(), "Low".into()),
                ("printer-alert".into(), "code=1".into()),
                ("printer-alert-description".into(), "jam".into()),
                ("auth-info-required".into(), "username,password".into()),
                ("unknown-key".into(), "ignored".into()),
            ]),
        );
        apply("ghost", jid, StatusEvent::Attr(vec![]));
        {
            let reg = h.registry.read().unwrap();
            let p = reg.find("sp").unwrap();
            assert_eq!(p.marker_types, vec!["toner", "ink"]);
            assert_eq!(p.marker_low_levels, vec![5, 10]);
            assert_eq!(p.marker_high_levels, vec![100]);
            assert_eq!(p.marker_message, "Low");
            assert_eq!(p.alert.as_deref(), Some("code=1"));
            assert_eq!(p.alert_description.as_deref(), Some("jam"));
            assert_eq!(p.auth_info_required, vec!["username", "password"]);
        }
        assert!(h.sched.dirty.load(Ordering::Acquire));
        apply(
            "sp",
            jid,
            StatusEvent::Ppd(vec![("PageSize".into(), "A4".into())]),
        );

        // Attr pairs with no marker keys leave marker_time untouched.
        let mut p = Printer::new("x", "mock://x");
        let before = p.marker_time;
        apply_printer_attrs(&mut p, &[("printer-alert".into(), "a".into())]);
        assert_eq!(p.marker_time, before);
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[test]
    fn housekeeping_hold_release_max_hold_and_retention() {
        let h = setup_harness("housekeep", 0, "abort-job");
        let now = job::now();
        set_cfg(&h, |c| c.cupsd.max_hold_time = 60);
        let expired = insert_job(&h, "q", JobState::PendingHeld, |j| {
            j.hold_until = Some("indefinite".into());
            j.created_at = now - 3600;
        });
        let released = insert_job(&h, "q", JobState::PendingHeld, |j| {
            j.hold_until = Some("no-hold".into());
            j.reasons = vec!["job-hold-until-specified".into()];
            j.files.push(JobFile {
                num: 1,
                filetype: OCTET.into(),
                size: 4,
                name: "doc-1".into(),
                format: OCTET.into(),
            });
        });
        let still_held = insert_job(&h, "q", JobState::PendingHeld, |j| {
            j.hold_until = Some("indefinite".into());
        });
        let no_hold_attr = insert_job(&h, "q", JobState::PendingHeld, |_| {});
        let mut last = Instant::now();
        h.sched.run_housekeeping(&mut last);
        assert_eq!(state_of(&h, expired), JobState::Canceled);
        assert_eq!(
            h.jobs.read().unwrap().get(expired).unwrap().reasons,
            vec!["job-canceled-by-system"]
        );
        assert_eq!(state_of(&h, released), JobState::Pending);
        assert_eq!(
            h.jobs.read().unwrap().get(released).unwrap().reasons,
            vec!["none"]
        );
        assert_eq!(state_of(&h, still_held), JobState::PendingHeld);
        assert_eq!(state_of(&h, no_hold_attr), JobState::PendingHeld);

        // PreserveJobFiles=0 removes spool data of finished jobs but keeps history.
        set_cfg(&h, |c| {
            c.cupsd.max_hold_time = 0;
            c.cupsd.preserve_job_files = 0;
        });
        let done = add_job(&h, "q", &[(OCTET, b"spooled")]);
        {
            let mut jg = h.jobs.write().unwrap();
            let j = jg.get_mut(done).unwrap();
            j.state = JobState::Completed;
            j.completed_at = Some(now - 10);
        }
        let data = Job::data_path(&h.spool, done, 1);
        assert!(data.is_file());
        h.sched.run_housekeeping(&mut last);
        assert!(!data.exists());
        assert_eq!(h.jobs.read().unwrap().get(done).unwrap().files.len(), 0);

        // PreserveJobHistory=0 purges finished jobs entirely.
        h.sched.dirty.store(false, Ordering::Release);
        set_cfg(&h, |c| c.cupsd.preserve_job_history = 0);
        h.sched.run_housekeeping(&mut last);
        assert!(h.jobs.read().unwrap().get(done).is_none());
        assert!(h.jobs.read().unwrap().get(expired).is_none());
        assert!(h.sched.dirty.load(Ordering::Acquire));

        // MaxJobs purges the oldest terminal jobs first.
        set_cfg(&h, |c| {
            c.cupsd.preserve_job_history = i32::MAX;
            c.cupsd.preserve_job_files = i32::MAX;
            c.cupsd.max_jobs = 4;
        });
        let mut olds = Vec::new();
        for age in [400, 300, 200, 100] {
            olds.push(insert_job(&h, "q", JobState::Completed, |j| {
                j.completed_at = Some(now - age);
            }));
        }
        let total_before = h.jobs.read().unwrap().by_id.len();
        assert!(total_before > 4);
        h.sched.run_housekeeping(&mut last);
        let jg = h.jobs.read().unwrap();
        assert_eq!(jg.by_id.len(), 4);
        assert!(jg.get(olds[0]).is_none());
        assert!(jg.get(released).is_some());
        drop(jg);
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[test]
    fn flush_state_reports_write_failures() {
        let h = setup_harness("flusherr", 0, "abort-job");
        let not_a_dir = h.base.join("not-a-dir");
        std::fs::write(&not_a_dir, b"file").unwrap();
        *h.sched.server_root.write().unwrap() = not_a_dir.clone();
        set_cfg(&h, |c| {
            c.files.printcap = Some("none".into());
            c.files.cache_dir = Some(not_a_dir.join("cache").to_string_lossy().into_owned());
        });
        h.sched.mark_dirty();
        h.sched.flush_state();
        // BUG-77: Failed writes MUST leave `dirty` set so next interval retries!
        assert!(h.sched.dirty.load(Ordering::Acquire));

        // job.cache path occupied by a directory -> save_cache error is logged.
        let cache = h.base.join("cache2");
        std::fs::create_dir_all(cache.join("job.cache")).unwrap();
        set_cfg(&h, |c| {
            c.files.printcap = Some(String::new());
            c.files.cache_dir = Some(cache.to_string_lossy().into_owned());
        });
        h.sched.flush_state();
        set_cfg(&h, |c| {
            c.files.printcap = None;
            c.files.cache_dir = None;
        });
        h.sched.flush_state();
        let log =
            std::fs::read_to_string(h.base.join("logs").join("error_log")).unwrap_or_default();
        assert!(log.is_empty() || log.contains("Unable to save"));
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[test]
    fn resolve_target_printer_class_routing_paths() {
        let h = setup_harness("classes", 0, "abort-job");
        {
            let mut reg = h.registry.write().unwrap();
            reg.add(Printer::new("m1", "mock://1"));
            reg.add(Printer::new("m2", "mock://2"));
            reg.add(Printer::new("m3", "mock://3"));
            let mut pool = Printer::new_class("pool");
            pool.add_member("m1");
            pool.add_member("ghost");
            pool.add_member("m2");
            reg.add(pool);
            let mut inner = Printer::new_class("inner");
            inner.add_member("m3");
            reg.add(inner);
            let mut outer = Printer::new_class("outer");
            outer.add_member("inner");
            reg.add(outer);
            reg.add(Printer::new_class("empty"));
            let mut rejecting = Printer::new("rej", "mock://r");
            rejecting.accepting = false;
            reg.add(rejecting);
        }
        let none: HashSet<String> = HashSet::new();
        let busy = |names: &[&str]| {
            names
                .iter()
                .map(|s| (*s).to_string())
                .collect::<HashSet<_>>()
        };

        assert!(h.sched.resolve_target_printer("nope", &none).is_none());
        assert!(h.sched.resolve_target_printer("rej", &none).is_none());
        assert!(h
            .sched
            .resolve_target_printer("m1", &busy(&["m1"]))
            .is_none());
        // Round-robin across idle members.
        let a = h
            .sched
            .resolve_target_printer("pool", &none)
            .unwrap()
            .name
            .clone();
        let b = h
            .sched
            .resolve_target_printer("pool", &none)
            .unwrap()
            .name
            .clone();
        assert_ne!(a, b);
        // Skips busy member.
        assert_eq!(
            h.sched
                .resolve_target_printer("pool", &busy(&["m1"]))
                .unwrap()
                .name,
            "m2"
        );
        // All members busy -> fallback resolver also busy -> None.
        assert!(h
            .sched
            .resolve_target_printer("pool", &busy(&["m1", "m2"]))
            .is_none());
        // Nested class: direct members are classes, fallback resolves m3.
        assert_eq!(
            h.sched.resolve_target_printer("outer", &none).unwrap().name,
            "m3"
        );
        // Empty class has nothing to resolve.
        assert!(h.sched.resolve_target_printer("empty", &none).is_none());
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn job_spec_env_ppd_and_value_helpers() {
        let h = setup_harness("helpers", 0, "abort-job");
        let cfg = h.sched.current_cfg();
        let p = Printer::new("hp", "mock://x");
        let mut j = Job::new(1, "hp", "carol");
        let kw = |s: &str| ipp_codec::Text::from(s);
        let attr = |name: &str, v: Value| Attribute {
            tag: tags::KEYWORD,
            name: name.into(),
            values: vec![v],
        };
        j.attrs = vec![
            attr("sides", Value::Keyword(kw("one-sided"))),
            attr("number-up", Value::Integer(2)),
            attr("orientation-requested", Value::Enum(4)),
            attr("print-quality", Value::Enum(5)),
            attr("print-color-mode", Value::Keyword(kw("monochrome"))),
            attr("page-ranges", Value::Range { low: 1, high: 3 }),
            attr("finishings", Value::Enum(3)),
            attr("job-billing", Value::Name(kw("acct"))),
            attr("job-sheets", Value::Collection(Vec::new())),
            attr("job-name", Value::Name(kw("ignored"))),
        ];
        let spec = build_job_spec(&j, &p, Path::new("/tmp/d"), OCTET, OCTET, &h.bin, &cfg);
        for needle in [
            "number-up=2",
            "page-ranges=1-3",
            "job-billing=acct",
            "print-color-mode=monochrome",
        ] {
            assert!(
                spec.options.contains(needle),
                "{needle} in {}",
                spec.options
            );
        }
        assert!(!spec.options.contains("job-sheets"));

        assert_eq!(
            ipp_value_to_option_str(&Value::Boolean(true)).as_deref(),
            Some("true")
        );
        assert_eq!(
            ipp_value_to_option_str(&Value::Boolean(false)).as_deref(),
            Some("false")
        );
        assert_eq!(
            ipp_value_to_option_str(&Value::Text(kw("a"))).as_deref(),
            Some("a")
        );
        assert_eq!(
            ipp_value_to_option_str(&Value::MimeMediaType(kw("b"))).as_deref(),
            Some("b")
        );
        assert_eq!(
            ipp_value_to_option_str(&Value::Uri(kw("c"))).as_deref(),
            Some("c")
        );
        assert!(ipp_value_to_option_str(&Value::NoValue).is_none());

        // PassEnv: only existing, non-prohibited variables are forwarded.
        let existing = std::env::vars()
            .map(|(k, _)| k)
            .find(|k| !k.is_empty() && !cups_config::is_prohibited_env(k));
        let mut c2 = (*cfg).clone();
        c2.files.pass_env = vec![
            String::new(),
            "LD_PRELOAD".into(),
            "YINDLE_SURELY_UNSET_VARIABLE_XYZ".into(),
        ];
        if let Some(ref k) = existing {
            c2.files.pass_env.push(k.clone());
        }
        c2.files.set_env.push((String::new(), "x".into()));
        let env = collect_configured_env(&c2);
        assert!(!env.contains_key("LD_PRELOAD"));
        assert!(!env.contains_key("YINDLE_SURELY_UNSET_VARIABLE_XYZ"));
        assert_eq!(env.get("CUSTOM_OK").map(String::as_str), Some("yes"));
        if let Some(k) = existing {
            assert!(env.contains_key(&k));
        }

        // PPD target selection without filters, and PPD loading via cups-driverd.
        assert_eq!(
            resolve_ppd_target(Some("*PPD-Adobe: \"4.3\"\n")).0,
            "application/vnd.cups-raw"
        );
        assert_eq!(resolve_ppd_target(None).0, "application/vnd.cups-raw");
        let data = h.base.join("data");
        let mut pp = Printer::new("drvp", "mock://x");
        assert!(load_printer_ppd(&pp, &h.etc, &h.bin, &data).is_none());
        std::fs::create_dir_all(h.etc.join("ppd")).unwrap();
        std::fs::write(h.etc.join("ppd").join("drvp.ppd"), b"").unwrap();
        pp.options
            .push(("PPD-Name".into(), "drv:///foo.ppd".into()));
        assert!(load_printer_ppd(&pp, &h.etc, &h.bin, &data).is_none());
        make_script(
            &h.bin.join("daemon").join("cups-driverd"),
            "#!/bin/sh\n[ \"$1\" = cat ] || exit 1\n[ \"$2\" = fail ] && exit 2\n\
             echo \"*PPD-Adobe: \\\"4.3\\\"\"\necho \"*% $PPDDIR\"\n",
        );
        // Retry briefly: a concurrently forked test process may transiently hold the
        // freshly written script open (ETXTBSY).
        let load_retry = |pp: &Printer| {
            (0..100)
                .find_map(|_| {
                    let res = load_printer_ppd(pp, &h.etc, &h.bin, &data);
                    if res.is_none() {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    res
                })
                .unwrap()
        };
        let text = load_retry(&pp);
        assert!(text.contains("PPD-Adobe"));
        std::fs::create_dir_all(data.join("ppd")).unwrap();
        let text = load_retry(&pp);
        assert!(text.contains(&data.join("ppd").display().to_string()));
        pp.options = vec![("ppd-name".into(), "fail".into())];
        assert!(load_printer_ppd(&pp, &h.etc, &h.bin, &data).is_none());

        // job-hold-until HH:MM parsing edge cases.
        assert!(!is_hold_until_due("aa:bb", 100));
        assert!(!is_hold_until_due("25:00", 100));
        assert!(!is_hold_until_due("12:61", 100));
        assert!(is_hold_until_due("", 100));

        let mut attrs = Vec::new();
        increment_job_impressions(&mut attrs, 2);
        increment_job_impressions(&mut attrs, 3);
        assert_eq!(attrs[0].values, vec![Value::Integer(5)]);
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[test]
    fn unprivileged_exec_adjustments_upg_and_file_device() {
        let h = setup_harness("upg", 0, "abort-job");
        let cfg = h.sched.current_cfg();
        let (uid, gid) = sys::current_euid_egid();
        let conv = |prog: &str| mime_db::Conv {
            src: OCTET.into(),
            dst: "application/vnd.cups-raw".into(),
            cost: 1,
            program: prog.into(),
        };
        let mk = |uri: &str| {
            let p = Printer::new("u", uri);
            let j = Job::new(1, "u", "dave");
            let spec = build_job_spec(&j, &p, Path::new("/tmp/d"), OCTET, OCTET, &h.bin, &cfg);
            let opts = build_spawn_options(&cfg, &p, &h.etc, None);
            (spec, opts)
        };

        // FileDevice Yes + file:// backend relaxes ONLY the backend stage while
        // keeping untrusted filters under `Sandboxing::Strict` (`CRYPTO-14`),
        // and exports `CUPS_FILE_DEVICE_PATTERN` (LEG-04).
        let (spec, mut opts) = mk("file:///tmp/out");
        opts.sandbox.mode = Sandboxing::Strict;
        let exec_sentinel = h.bin.join("daemon").join("cups-exec");
        opts.sandbox.cups_exec_path = Some(exec_sentinel.clone());
        assert_eq!(
            spec.env.get("CUPS_FILE_DEVICE").map(String::as_str),
            Some("yes")
        );
        assert_eq!(
            spec.env.get("CUPS_FILE_DEVICE_PATTERN").map(String::as_str),
            Some(".*")
        );
        apply_unprivileged_exec_adjustments(&spec, &mut opts, &[], true);
        assert_eq!(opts.sandbox.mode, Sandboxing::Strict);
        assert_eq!(opts.backend_sandbox_mode, Some(Sandboxing::Off));
        assert_eq!(opts.sandbox.cups_exec_path, Some(exec_sentinel.clone()));

        // Custom FileDevice regex pattern propagates verbatim to file backend (and not to non-file backends).
        let mut pat_cfg = (*cfg).clone();
        pat_cfg.files.file_device = Some("^/var/spool/out/".into());
        let p_file = Printer::new("pf", "file:///var/spool/out/a.ps");
        let p_ipp = Printer::new("pi", "ipp://127.0.0.1/ipp/print");
        let j_pat = Job::new(2, "pf", "dave");
        let spec_file = build_job_spec(
            &j_pat,
            &p_file,
            Path::new("/tmp/d"),
            OCTET,
            OCTET,
            &h.bin,
            &pat_cfg,
        );
        assert_eq!(
            spec_file
                .env
                .get("CUPS_FILE_DEVICE_PATTERN")
                .map(String::as_str),
            Some("^/var/spool/out/")
        );
        let spec_ipp = build_job_spec(
            &j_pat,
            &p_ipp,
            Path::new("/tmp/d"),
            OCTET,
            OCTET,
            &h.bin,
            &pat_cfg,
        );
        assert!(!spec_ipp.env.contains_key("CUPS_FILE_DEVICE_PATTERN"));

        // UPG 0775 backend + filter owned by us -> per-file UPG allowance ONLY
        // while keeping `reject_group_or_world_writable = true` and `cups_exec_path` intact (`CRYPTO-14`).
        let upg = h.bin.join("backend").join("upg");
        make_script(&upg, "#!/bin/sh\nexit 0\n");
        std::fs::set_permissions(&upg, std::fs::Permissions::from_mode(0o775)).unwrap();
        let upg_filter = h.bin.join("filter").join("upgf");
        make_script(&upg_filter, "#!/bin/sh\ncat\n");
        std::fs::set_permissions(&upg_filter, std::fs::Permissions::from_mode(0o775)).unwrap();
        let ww_filter = h.bin.join("filter").join("wwf");
        make_script(&ww_filter, "#!/bin/sh\ncat\n");
        std::fs::set_permissions(&ww_filter, std::fs::Permissions::from_mode(0o777)).unwrap();
        let upg_ok = is_upg_group_writable(&upg, uid, gid);

        let (spec, mut opts) = mk("upg://x");
        opts.security.reject_group_or_world_writable = true;
        opts.sandbox.cups_exec_path = Some(exec_sentinel.clone());
        apply_unprivileged_exec_adjustments(&spec, &mut opts, &[conv("-"), conv("upgf")], false);
        assert!(opts.security.reject_group_or_world_writable);
        assert_eq!(opts.sandbox.cups_exec_path, Some(exec_sentinel.clone()));
        if uid != 0 && upg_ok {
            assert_eq!(opts.allow_upg_group_writable_for, Some((uid, gid)));
        }

        // A world-writable filter in the chain blocks the UPG allowance.
        let (spec, mut opts) = mk("missing://x");
        opts.security.reject_group_or_world_writable = true;
        apply_unprivileged_exec_adjustments(&spec, &mut opts, &[conv("upgf"), conv("wwf")], false);
        assert!(opts.security.reject_group_or_world_writable);
        assert!(opts.allow_upg_group_writable_for.is_none());

        assert!(!is_upg_group_writable(&h.bin.join("nope"), uid, gid));
        assert!(!is_upg_group_writable(&ww_filter, uid, gid));
        assert!(is_world_writable(&ww_filter));
        assert!(!is_world_writable(&h.bin.join("nope")));
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn early_exiting_backend_terminates_stuck_filter_and_drains_final_status() {
        let h = setup_harness("stuck_flt", 200, "abort-job");

        // Filter ignores SIGPIPE and sleeps 60s so a blocking `f.wait()` would hang forever!
        let stuck_filter = h.bin.join("filter").join("passthru");
        make_script(
            &stuck_filter,
            "#!/bin/sh\ntrap '' PIPE\necho 'INFO: filter running' >&2\nsleep 60\n",
        );

        // Backend emits final PAGE/INFO lines and exits immediately with CUPS_BACKEND_CANCEL (5).
        let fast_be = h.bin.join("backend").join("fastfail");
        make_script(
            &fast_be,
            "#!/bin/sh\necho 'PAGE: 1 2' >&2\necho 'INFO: backend exited early' >&2\nexit 5\n",
        );

        {
            let mut reg = h.registry.write().unwrap();
            let mut p = Printer::new("qstuck", "fastfail://dev");
            p.state = pstate::IDLE;
            p.accepting = true;
            reg.add(p);
        }
        let jid = add_job(&h, "qstuck", &[("text/plain", b"hello\n")]);

        let started = Instant::now();
        h.sched.dispatch_pending();
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if h.jobs
                .read()
                .unwrap()
                .get(jid)
                .is_some_and(|j| j.state == JobState::Canceled)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            h.jobs.read().unwrap().get(jid).unwrap().state,
            JobState::Canceled
        );
        // Must complete rapidly without hanging on the 60s sleeping filter!
        assert!(started.elapsed() < Duration::from_secs(5));
        // FilterCostGuard must be released and printer returned to Idle!
        assert_eq!(h.metrics.filter_cost_current(), 0);
        assert_eq!(
            h.registry.read().unwrap().find("qstuck").unwrap().state,
            pstate::IDLE
        );
        // Trailing stderr PAGE/INFO lines written just before backend exit were not dropped!
        let sheets = h
            .jobs
            .read()
            .unwrap()
            .get(jid)
            .unwrap()
            .attrs
            .iter()
            .find(|a| a.name.as_str() == "job-impressions-completed")
            .and_then(|a| a.values.first())
            .and_then(|v| match v {
                Value::Integer(n) => Some(*n),
                _ => None,
            });
        assert_eq!(sheets, Some(2));

        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[cfg(unix)]
    #[test]
    fn sched02_flush_state_clamps_world_accessible_config_file_perm() {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(clamp_private_file_perm(0o640), 0o640);
        assert_eq!(clamp_private_file_perm(0o600), 0o600);
        assert_eq!(clamp_private_file_perm(0o666), 0o660);
        assert_eq!(clamp_private_file_perm(0o777), 0o660);
        assert_eq!(clamp_private_file_perm(0o4777), 0o660);
        assert_eq!(clamp_private_file_perm(0o007), 0o600);

        let h = setup_harness("sched02_perm", 0, "stop-printer");
        {
            let mut next = (*h.sched.current_cfg()).clone();
            next.files.config_file_perm = 0o666;
            *h.sched.cfg.write().unwrap() = Arc::new(next);
            let mut reg = h.registry.write().unwrap();
            reg.add(Printer::new("p1", "ipp://192.0.2.1/ipp/print"));
        }
        h.sched.flush_state();

        for name in ["printers.conf", "classes.conf", "subscriptions.conf"] {
            let mode = std::fs::symlink_metadata(h.etc.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(
                mode & 0o007,
                0,
                "{name} must never be world-accessible (got {mode:04o})"
            );
            assert_eq!(mode, 0o660, "{name} expected clamped mode 0660");
        }
        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn bug19_bug20_bug21_bug75_bug76_bug110_bug111_scheduler_regression_suite() {
        let h = setup_harness("regress", 0, "stop-printer");
        let now = job::now();
        {
            let mut reg = h.registry.write().unwrap();
            let mut p1 = Printer::new("p1", "mock://x");
            p1.state = pstate::PROCESSING;
            p1.info = Some("Lobby:1|Main\r\nInjected".into());
            reg.add(p1);
            let mut p2 = Printer::new("p2&xml<1>", "mock://y");
            p2.quota_period = 3600;
            reg.add(p2);
        }

        // BUG-19: Concurrently canceled or purged job NEVER overwrites state or stops printer!
        let j_canceled = insert_job(&h, "p1", JobState::Canceled, |j| {
            j.reasons = vec!["job-canceled-by-user".into()];
        });
        h.sched.finalize_job_outcome(
            j_canceled,
            "p1",
            "alice",
            "t",
            &h.spool,
            JobExecResult::SpawnError("boom".into()),
            false,
            false,
            false,
            0.1,
        );
        assert_eq!(state_of(&h, j_canceled), JobState::Canceled);
        assert_eq!(
            h.registry.read().unwrap().find("p1").unwrap().state,
            pstate::IDLE
        );

        // Purged job (`None`) with `stop-printer` policy leaves printer non-stopped.
        h.registry.write().unwrap().find_mut("p1").unwrap().state = pstate::PROCESSING;
        h.sched.finalize_job_outcome(
            999_999,
            "p1",
            "alice",
            "t",
            &h.spool,
            JobExecResult::SpawnError("boom".into()),
            false,
            false,
            false,
            0.1,
        );
        assert_eq!(
            h.registry.read().unwrap().find("p1").unwrap().state,
            pstate::IDLE
        );

        // BUG-20: Oversized (>2 MiB) queue PPD rejected; world-writable cups-driverd rejected.
        let ppd_dir = h.etc.join("ppd");
        std::fs::create_dir_all(&ppd_dir).unwrap();
        let big_ppd = ppd_dir.join("bigq.ppd");
        std::fs::write(
            &big_ppd,
            vec![b'A'; usize::try_from(MAX_PPD_BYTES).unwrap() + 64],
        )
        .unwrap();
        assert!(read_queue_ppd_file(&big_ppd).is_none());

        let ww_driverd = h.bin.join("daemon").join("cups-driverd");
        make_script(&ww_driverd, "#!/bin/sh\necho '*PPD-Adobe: \"4.3\"'\n");
        std::fs::set_permissions(&ww_driverd, std::fs::Permissions::from_mode(0o777)).unwrap();
        let mut ww_p = Printer::new("wwp", "mock://x");
        ww_p.options
            .push(("ppd-name".into(), "drv:///a.ppd".into()));
        assert!(load_printer_ppd(&ww_p, &h.etc, &h.bin, &h.base.join("data")).is_none());

        // BUG-21: Open Create-Job (empty files) and job-data-insufficient stay PendingHeld.
        let open_empty = insert_job(&h, "p1", JobState::PendingHeld, |j| {
            j.hold_until = Some("no-hold".into());
        });
        let open_multi = insert_job(&h, "p1", JobState::PendingHeld, |j| {
            j.hold_until = Some("no-hold".into());
            j.reasons = vec!["job-data-insufficient".into()];
            j.files.push(JobFile {
                num: 1,
                filetype: OCTET.into(),
                size: 4,
                name: "d1".into(),
                format: OCTET.into(),
            });
        });
        let mut last = Instant::now();
        h.sched.run_housekeeping(&mut last);
        assert_eq!(state_of(&h, open_empty), JobState::PendingHeld);
        assert!(h
            .jobs
            .read()
            .unwrap()
            .get(open_empty)
            .unwrap()
            .hold_until
            .is_none());
        assert_eq!(state_of(&h, open_multi), JobState::PendingHeld);
        assert!(h
            .jobs
            .read()
            .unwrap()
            .get(open_multi)
            .unwrap()
            .hold_until
            .is_none());

        // BUG-75: Filter stage cannot clear scheduler-owned reasons or set auth-info-required.
        let mut reasons = vec!["paused".into(), "hold-new-jobs".into(), "toner-low".into()];
        apply_state_changes_for_stage(
            &mut reasons,
            &[
                StateChange::Clear,
                StateChange::Remove("paused".into()),
                StateChange::Add("paused".into()),
            ],
            false,
        );
        assert!(reasons.contains(&"paused".to_string()));
        assert!(reasons.contains(&"hold-new-jobs".to_string()));
        assert!(!reasons.contains(&"toner-low".to_string()));

        let mut pf = Printer::new("pf", "mock://x");
        pf.auth_info_required = vec!["username".into(), "password".into()];
        apply_printer_attrs_for_stage(
            &mut pf,
            &[("auth-info-required".into(), "none".into())],
            false,
        );
        assert_eq!(pf.auth_info_required, vec!["username", "password"]);
        apply_printer_attrs_for_stage(
            &mut pf,
            &[("auth-info-required".into(), "none".into())],
            true,
        );
        assert_eq!(pf.auth_info_required, vec!["none"]);

        // BUG-76: `HH:MM` relative to `created_at` rolls to tomorrow; bad seconds rejected.
        let created_15_00 = 1_700_000_000 - (1_700_000_000 % 86_400) + 15 * 3600;
        assert!(!is_hold_until_due_from(
            "09:00",
            created_15_00,
            created_15_00 + 60
        ));
        assert!(is_hold_until_due_from(
            "09:00",
            created_15_00,
            created_15_00 + 18 * 3600
        ));
        assert!(!is_hold_until_due_from(
            "12:00:99",
            created_15_00,
            created_15_00 + 90_000
        ));
        assert!(!is_hold_until_due_from(
            "12:00:abc",
            created_15_00,
            created_15_00 + 90_000
        ));
        assert!(!is_hold_until_due_from(
            "12:00:00:00",
            created_15_00,
            created_15_00 + 90_000
        ));

        // BUG-110: AutoPurgeJobs Yes purges completed jobs outside active quota windows
        // even when PreserveJobHistory is large!
        set_cfg(&h, |c| {
            c.cupsd.preserve_job_history = 86_400;
            c.cupsd.preserve_job_files = 86_400;
            c.cupsd.job_auto_purge = true;
        });
        let j_no_quota = insert_job(&h, "p1", JobState::Completed, |j| {
            j.completed_at = Some(now - 5);
        });
        let j_in_quota = insert_job(&h, "p2&xml<1>", JobState::Completed, |j| {
            j.completed_at = Some(now - 5);
        });
        h.sched.run_housekeeping(&mut last);
        assert!(h.jobs.read().unwrap().get(j_no_quota).is_none());
        assert!(h.jobs.read().unwrap().get(j_in_quota).is_some());

        // BUG-111: Plist emits valid XML prolog + escaped name; BSD strips `:`/`|`/`\r`/`\n`.
        let pc_plist = h.base.join("pc_xml.plist");
        let pc_bsd = h.base.join("pc_sanitized.bsd");
        {
            let reg = h.registry.read().unwrap();
            write_printcap_checked(&pc_plist, PrintcapFormat::Plist, &reg).unwrap();
            write_printcap_checked(&pc_bsd, PrintcapFormat::Bsd, &reg).unwrap();
        }
        let plist_txt = std::fs::read_to_string(&pc_plist).unwrap();
        assert!(plist_txt.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert!(
            plist_txt.contains("<string>p2&amp;xml&lt;1&gt;</string>"),
            "{plist_txt}"
        );
        let bsd_txt = std::fs::read_to_string(&pc_bsd).unwrap();
        assert!(!bsd_txt.contains("Lobby:1|Main"), "{bsd_txt}");
        assert!(!bsd_txt.contains("\r\nInjected"), "{bsd_txt}");

        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_driverd_ppd_resolution_and_ppd_overflow_protection() {
        let h = setup_harness("deferred_ppd", 200, "abort-job");
        let marker = h.base.join("driverd_out.txt");
        make_script(
            &h.bin.join("filter").join("passthru"),
            "#!/bin/sh\nif [ -n \"$6\" ]; then cat \"$6\"; else cat; fi\n",
        );
        make_script(
            &h.bin.join("backend").join("mock"),
            &format!("#!/bin/sh\ncat > \"{}\"\nexit 0\n", marker.display()),
        );
        make_script(
            &h.bin.join("daemon").join("cups-driverd"),
            "#!/bin/sh\necho '*PPD-Adobe: \"4.3\"'\necho '*cupsFilter2: \"text/plain text/plain 0 passthru\"'\n",
        );

        let mut p = Printer::new("pdrv", "mock://drv");
        p.options.push(("ppd-name".into(), "sample.ppd".into()));
        h.registry.write().unwrap().add(p.clone());

        let jid = add_job(&h, "pdrv", &[("text/plain", b"hello via driverd\n")]);

        let (shut_tx, shut_rx) = watch::channel(false);
        let sched_task = tokio::spawn(Arc::clone(&h.sched).run(shut_rx, None));
        h.sched.notify();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if h.jobs.read().unwrap().get(jid).map(|j| j.state) == Some(JobState::Completed) {
                break;
            }
            assert!(Instant::now() < deadline, "deferred PPD job did not finish");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let _ = shut_tx.send(true);
        let _ = sched_task.await;
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap(),
            "hello via driverd\n"
        );

        // Direct `load_printer_ppd_with_cfg` edge cases:
        // 1. Empty and NUL-containing `ppd-name` -> None.
        let mut bad_p = Printer::new("pbad", "mock://x");
        bad_p.options.push(("ppd-name".into(), String::new()));
        assert!(
            load_printer_ppd_with_cfg(&bad_p, None, &h.etc, &h.bin, &h.base.join("data")).is_none()
        );
        bad_p.options = vec![("ppd-name".into(), "bad\0name.ppd".into())];
        assert!(
            load_printer_ppd_with_cfg(&bad_p, None, &h.etc, &h.bin, &h.base.join("data")).is_none()
        );

        // 2. Oversized `cups-driverd` output (> MAX_PPD_BYTES) triggers overflow kill & returns None.
        make_script(
            &h.bin.join("daemon").join("cups-driverd"),
            "#!/bin/sh\ndd if=/dev/zero bs=65536 count=34 2>/dev/null\n",
        );
        assert!(
            load_printer_ppd_with_cfg(&p, None, &h.etc, &h.bin, &h.base.join("data")).is_none()
        );

        // 3. On-disk `{server_root}/ppd/{name}.ppd` short-circuits `cups-driverd`.
        std::fs::create_dir_all(h.etc.join("ppd")).unwrap();
        std::fs::write(h.etc.join("ppd").join("pdrv.ppd"), "*PPD-Adobe: \"4.3\"\n").unwrap();
        assert!(
            load_printer_ppd_with_cfg(&p, None, &h.etc, &h.bin, &h.base.join("data"))
                .unwrap()
                .contains("PPD-Adobe")
        );

        // 4. `sanitize_bounded_str` truncation and untrusted filter `StateChange::Set`.
        let long = "x".repeat(MAX_REASON_LEN + 32);
        assert_eq!(
            sanitize_bounded_str(&long, MAX_REASON_LEN).len(),
            MAX_REASON_LEN
        );
        let mut reasons = vec!["paused".to_string(), "toner-empty".to_string()];
        apply_state_changes_for_stage(&mut reasons, &[StateChange::Set("media-low".into())], false);
        assert!(reasons.contains(&"paused".to_string()));
        assert!(reasons.contains(&"media-low".to_string()));
        assert!(!reasons.contains(&"toner-empty".to_string()));

        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn finalize_job_outcome_and_failure_handlers_preserve_concurrent_final_states() {
        let h = setup_harness("final_states", 200, "abort-job");
        let pfin = Printer::new("pfin", "mock://fin");
        h.registry.write().unwrap().add(pfin.clone());
        let now_ts = 1_700_000_000i64;

        // 1. `was_canceled = true` on a non-final Processing job transitions it cleanly to Canceled.
        let j_cancel = add_job(&h, "pfin", &[("text/plain", b"cancel me")]);
        {
            let mut jg = h.jobs.write().unwrap();
            let j = jg.get_mut(j_cancel).unwrap();
            j.state = JobState::Processing;
            j.reasons = vec!["job-printing".into()];
            j.backend_pid = Some(12345);
        }
        h.sched.finalize_job_outcome(
            j_cancel,
            "pfin",
            "alice",
            "doc",
            &h.spool,
            JobExecResult::Canceled,
            true,
            false,
            false,
            0.25,
        );
        {
            let jg = h.jobs.read().unwrap();
            let j = jg.get(j_cancel).unwrap();
            assert_eq!(j.state, JobState::Canceled);
            assert_eq!(j.backend_pid, None);
            assert_eq!(j.reasons, vec!["job-canceled-by-user".to_string()]);
        }

        // 2. Already-final job (`Completed`) & missing job ID `9999` across every finalizer / failure handler.
        let j_done = add_job(&h, "pfin", &[("text/plain", b"done")]);
        {
            let mut jg = h.jobs.write().unwrap();
            let j = jg.get_mut(j_done).unwrap();
            j.state = JobState::Completed;
            j.backend_pid = Some(54321);
        }
        let ok_exit = PipelineExit {
            backend: BackendExit::Ok,
            filters: Vec::new(),
        };
        for target_id in [j_done, 9999] {
            h.sched.finalize_job_outcome(
                target_id,
                "pfin",
                "alice",
                "doc",
                &h.spool,
                JobExecResult::Canceled,
                true,
                false,
                false,
                0.1,
            );
            h.sched.finalize_job_outcome(
                target_id,
                "pfin",
                "alice",
                "doc",
                &h.spool,
                JobExecResult::Shutdown,
                false,
                true,
                false,
                0.1,
            );
            h.sched.finalize_job_outcome(
                target_id,
                "pfin",
                "alice",
                "doc",
                &h.spool,
                JobExecResult::Exited(ok_exit.clone()),
                false,
                false,
                false,
                0.1,
            );
            for be in [
                BackendExit::Cancel,
                BackendExit::Hold,
                BackendExit::Retry,
                BackendExit::Stop,
            ] {
                h.sched.handle_backend_failure(
                    target_id,
                    "pfin",
                    "doc",
                    &h.spool,
                    be,
                    "abort-job",
                    2,
                    1,
                    0.1,
                    now_ts,
                );
            }
            h.sched.abort_job(
                target_id,
                "pfin",
                "doc",
                &h.spool,
                "job-aborted-by-system",
                "already final",
                0.1,
                now_ts,
            );
        }
        // Final state of `j_done` must remain `Completed` and printer must NOT be stopped.
        assert_eq!(
            h.jobs.read().unwrap().get(j_done).unwrap().state,
            JobState::Completed
        );
        assert_eq!(
            h.jobs.read().unwrap().get(j_done).unwrap().backend_pid,
            None
        );
        assert_ne!(
            h.registry.read().unwrap().find("pfin").unwrap().state,
            pstate::STOPPED
        );

        // 3. `run_documents_blocking` honors pre-set `shutdown_flag` before spawning any document.
        let doc_file = h.spool.join("d00011-001");
        std::fs::write(&doc_file, b"x").unwrap();
        let cfg_snap = Arc::clone(&h.sched.cfg.read().unwrap());
        let job_snap = h.jobs.read().unwrap().get(j_done).unwrap().clone();
        let base_spec = build_job_spec(
            &job_snap,
            &pfin,
            &doc_file,
            "text/plain",
            "application/vnd.cups-raw",
            &h.bin,
            &cfg_snap,
        );
        let cost_guard = FilterCostGuard::try_acquire(Arc::clone(&h.metrics), 0).unwrap();
        let params = JobRunParams {
            job_id: j_done,
            printer_name: "pfin".into(),
            username: "alice".into(),
            title: "doc".into(),
            request_root: h.spool.clone(),
            base_spec,
            base_opts: SpawnOptions::default(),
            docs: vec![JobDocument {
                number: 1,
                data_file: doc_file,
                src_type: "text/plain".into(),
                name: Some("doc-1".into()),
                chain: Vec::new(),
            }],
            job_attrs: Vec::new(),
            page_log_fmt: "%p %u %j".into(),
            file_device_allowed: false,
            kill_delay: Duration::from_millis(50),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(true)),
            shutdown_kill_ms: Arc::new(AtomicU64::new(0)),
            timeout_flag: Arc::new(AtomicBool::new(false)),
            deferred_ppd: None,
            _cost_guard: cost_guard,
        };
        assert!(matches!(
            h.sched.run_documents_blocking(&params),
            JobExecResult::Shutdown
        ));

        let _ = std::fs::remove_dir_all(&h.base);
    }

    #[test]
    fn monitor_pipeline_handles_cancel_shutdown_timeout_during_filter_grace_and_drains_status() {
        let h = setup_harness("mon_grace", 200, "abort-job");
        let pmon = Printer::new("pmon", "fastbe://mon");
        h.registry.write().unwrap().add(pmon.clone());
        make_script(
            &h.bin.join("filter").join("slowflt"),
            "#!/bin/sh\nsleep 5\n",
        );
        make_script(&h.bin.join("backend").join("fastbe"), "#!/bin/sh\nexit 0\n");
        let jid = add_job(&h, "pmon", &[("text/plain", b"payload\n")]);
        let data_file = job::Job::data_path(&h.spool, jid, 1);
        let cfg_snap = Arc::clone(&h.sched.cfg.read().unwrap());
        let job_snap = h.jobs.read().unwrap().get(jid).unwrap().clone();

        let chain = vec![mime_db::Conv {
            src: "text/plain".into(),
            dst: "application/vnd.cups-raw".into(),
            cost: 10,
            program: "slowflt".into(),
        }];

        // Exercise cancel, shutdown (with shutdown_kill_ms=0), and timeout during the
        // post-backend-exit filter grace loop!
        for mode in 0..3 {
            let (tx, rx) = std::sync::mpsc::sync_channel::<StatusMessage>(16);
            let mut opts = SpawnOptions {
                status_sync_tx: Some(tx),
                sandbox: SandboxConfig {
                    mode: Sandboxing::Off,
                    ..SandboxConfig::default()
                },
                ..SpawnOptions::default()
            };
            let spec = build_job_spec(
                &job_snap,
                &pmon,
                &data_file,
                "text/plain",
                "application/vnd.cups-raw",
                &h.bin,
                &cfg_snap,
            );
            apply_unprivileged_exec_adjustments(&spec, &mut opts, &chain, false);
            let mut pipe = spec.spawn_with_options(&chain, &opts).unwrap();
            opts.status_sync_tx = None;

            let cancel = Arc::new(AtomicBool::new(false));
            let shutdown = Arc::new(AtomicBool::new(false));
            let timeout = Arc::new(AtomicBool::new(false));
            let shut_ms = Arc::new(AtomicU64::new(0));

            let target_flag = match mode {
                0 => Arc::clone(&cancel),
                1 => Arc::clone(&shutdown),
                _ => Arc::clone(&timeout),
            };
            let trigger = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(80));
                target_flag.store(true, Ordering::Release);
            });

            let outcome = h.sched.monitor_pipeline(
                &mut pipe,
                &rx,
                jid,
                "pmon",
                "alice",
                &[],
                "%p %u %j",
                &cancel,
                &shutdown,
                &shut_ms,
                &timeout,
                Duration::from_secs(2),
            );
            let _ = trigger.join();
            match mode {
                0 => assert!(matches!(outcome, MonitorOutcome::Canceled)),
                1 => assert!(matches!(outcome, MonitorOutcome::Shutdown)),
                _ => assert!(matches!(outcome, MonitorOutcome::TimedOut)),
            }
        }

        // Exercise `drain_status_until_closed` delivering a status message before channel close.
        let (tx, rx) = std::sync::mpsc::sync_channel::<StatusMessage>(8);
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            let _ = tx.send(StatusMessage {
                stage: "backend:fastbe".into(),
                is_backend: true,
                event: pipeline::StatusEvent::Log {
                    severity: LogSeverity::Info,
                    message: "final status drained".into(),
                },
                raw: "INFO: final status drained".into(),
            });
        });
        h.sched.drain_status_until_closed(
            &rx,
            jid,
            "pmon",
            "alice",
            &[],
            "%p %u %j",
            Duration::from_millis(300),
        );
        let _ = sender.join();

        let _ = std::fs::remove_dir_all(&h.base);
    }
}
