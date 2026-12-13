//! Structured logging (`cups_log::Logger` + `tracing`) and D-Bus event
//! notification bridge (`cups_dbus::Notifier`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

use cups_config::{
    AccessLogLevel as CfgAccessLevel, Config, LogLevel as CfgLogLevel, LogTimeFormat,
};
use cups_dbus::{
    JobEventKind, JobSignalPayload, Notifier, PrinterEventKind, PrinterSignalPayload,
    ServerEventKind,
};
use cups_log::{
    AccessCategory, AccessLogLevel, AuditEvent, AuditOutcome, Level, LogFormat, LogLevelFilter,
    Logger, Sink, TimeFormat,
};
use ipp_codec::ops::op;
use ops::{AuditRecord, EventSignal};
use pipeline::LogSeverity;

static TRACING_INIT: OnceLock<()> = OnceLock::new();

struct JsonMessageVisitor<'a>(&'a mut String);

impl tracing::field::Visit for JsonMessageVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            if !self.0.is_empty() {
                self.0.push(' ');
            }
            let _ = write!(self.0, "{}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        } else {
            if !self.0.is_empty() {
                self.0.push(' ');
            }
            self.0.push_str(field.name());
            self.0.push('=');
            self.0.push_str(value);
        }
    }
}

/// Zero-dependency NDJSON formatter for `tracing_subscriber` when
/// `--log-format json` (`LogFormat::Json`) is configured (`BUG-82`).
struct JsonEventFormatter;

impl<S, N> tracing_subscriber::fmt::FormatEvent<S, N> for JsonEventFormatter
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> tracing_subscriber::fmt::FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &tracing_subscriber::fmt::FmtContext<'_, S, N>,
        mut writer: tracing_subscriber::fmt::format::Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut msg = String::new();
        let mut visitor = JsonMessageVisitor(&mut msg);
        event.record(&mut visitor);
        let safe_msg = LogManager::sanitize_and_redact_text(&msg);
        let meta = event.metadata();
        let mut line = String::with_capacity(safe_msg.len() + 96);
        line.push_str("{\"level\":");
        crate::cli::push_json_str(&mut line, meta.level().as_str());
        line.push_str(",\"target\":");
        crate::cli::push_json_str(&mut line, meta.target());
        line.push_str(",\"message\":");
        crate::cli::push_json_str(&mut line, &safe_msg);
        line.push('}');
        writeln!(writer, "{line}")
    }
}

/// Initialize the process-wide `tracing` subscriber once (respecting `RUST_LOG`
/// or the configured `LogLevel`, and formatting JSON under `LogFormat::Json` per `BUG-82`).
pub fn init_tracing(cfg_level: CfgLogLevel, format: LogFormat) {
    TRACING_INIT.get_or_init(|| {
        let lvl = match cfg_level {
            CfgLogLevel::None => "off",
            CfgLogLevel::Emerg | CfgLogLevel::Alert | CfgLogLevel::Crit | CfgLogLevel::Error => {
                "error"
            }
            CfgLogLevel::Warn => "warn",
            CfgLogLevel::Notice | CfgLogLevel::Info => "info",
            CfgLogLevel::Debug => "debug",
            CfgLogLevel::Debug2 => "trace",
        };
        let default_filter = format!("cupsd={lvl},ops={lvl},httpd={lvl},pipeline={lvl},warn");
        let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter));
        let builder = tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::io::stderr);
        let _ = match format {
            LogFormat::Text => builder.try_init(),
            LogFormat::Json => builder.event_format(JsonEventFormatter).try_init(),
        };
    });
}

/// Convert `cups_config::LogLevel` -> `cups_log::LogLevelFilter`.
#[must_use]
pub const fn map_log_level(level: CfgLogLevel) -> LogLevelFilter {
    match level {
        CfgLogLevel::None => LogLevelFilter::None,
        CfgLogLevel::Emerg => LogLevelFilter::Emergency,
        CfgLogLevel::Alert => LogLevelFilter::Alert,
        CfgLogLevel::Crit => LogLevelFilter::Crit,
        CfgLogLevel::Error => LogLevelFilter::Error,
        CfgLogLevel::Warn => LogLevelFilter::Warn,
        CfgLogLevel::Notice => LogLevelFilter::Notice,
        CfgLogLevel::Info => LogLevelFilter::Info,
        CfgLogLevel::Debug => LogLevelFilter::Debug,
        CfgLogLevel::Debug2 => LogLevelFilter::Debug2,
    }
}

/// Convert `cups_config::AccessLogLevel` -> `cups_log::AccessLogLevel`.
#[must_use]
pub const fn map_access_level(level: CfgAccessLevel) -> AccessLogLevel {
    match level {
        CfgAccessLevel::None => AccessLogLevel::None,
        CfgAccessLevel::Config => AccessLogLevel::Config,
        CfgAccessLevel::Actions => AccessLogLevel::Actions,
        CfgAccessLevel::All => AccessLogLevel::All,
    }
}

/// Convert `pipeline::LogSeverity` -> `cups_log::Level`.
#[must_use]
pub const fn map_pipeline_severity(sev: LogSeverity) -> Level {
    match sev {
        LogSeverity::Emerg => Level::Emergency,
        LogSeverity::Alert => Level::Alert,
        LogSeverity::Crit => Level::Crit,
        LogSeverity::Error => Level::Error,
        LogSeverity::Warning => Level::Warn,
        LogSeverity::Notice => Level::Notice,
        LogSeverity::Info => Level::Info,
        LogSeverity::Debug => Level::Debug,
        LogSeverity::Debug2 => Level::Debug2,
    }
}

/// Build a file or stderr [`Sink`] honoring `LogFilePerm` and `MaxLogSize`.
fn build_sink(path: Option<&str>, perm: u32, max_size: u64, default_stderr: bool) -> Option<Sink> {
    match path {
        // `syslog` maps to stderr (captured by journald) — never a literal `./syslog` file.
        Some(p) if p.eq_ignore_ascii_case("stderr") || p.eq_ignore_ascii_case("syslog") => {
            Some(Sink::stderr())
        }
        Some(p) if p.eq_ignore_ascii_case("none") || p.is_empty() => None,
        Some(p) => {
            if let Some(parent) = Path::new(p).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            Some(Sink::file_with_options(p, perm, max_size))
        }
        None if default_stderr => Some(Sink::stderr()),
        None => None,
    }
}

/// Derive a sibling `audit_log` path alongside `error_log` when file-backed.
fn derive_audit_path(error_log: Option<&str>) -> Option<PathBuf> {
    let raw = error_log?;
    if raw.is_empty()
        || raw.eq_ignore_ascii_case("stderr")
        || raw.eq_ignore_ascii_case("syslog")
        || raw.eq_ignore_ascii_case("none")
    {
        return None;
    }
    let p = Path::new(raw);
    let parent = p.parent()?;
    Some(parent.join("audit_log"))
}

/// Construct a fully configured [`cups_log::Logger`] from [`Config`].
#[must_use]
pub fn build_logger(cfg: &Config, format: LogFormat) -> Logger {
    let perm = crate::scheduler::clamp_private_file_perm(cfg.files.log_file_perm);
    let max_size = cfg.cupsd.max_log_size;
    let time_format = match cfg.cupsd.log_time_format {
        LogTimeFormat::Standard => TimeFormat::Standard,
        LogTimeFormat::Usecs => TimeFormat::Usecs,
    };

    let error = build_sink(cfg.files.error_log.as_deref(), perm, max_size, true)
        .unwrap_or_else(Sink::stderr);
    let access = build_sink(cfg.files.access_log.as_deref(), perm, max_size, true)
        .unwrap_or_else(Sink::stderr);
    let page = build_sink(cfg.files.page_log.as_deref(), perm, max_size, false);
    let audit = derive_audit_path(cfg.files.error_log.as_deref())
        .map(|p| Sink::file_with_options(p, perm, max_size));

    // `ErrorLog none` / `AccessLog none` disable that log entirely.
    let is_none = |v: Option<&str>| v.is_some_and(|p| p.eq_ignore_ascii_case("none"));
    let error_level = if is_none(cfg.files.error_log.as_deref()) {
        LogLevelFilter::None
    } else {
        map_log_level(cfg.cupsd.log_level)
    };
    let access_level = if is_none(cfg.files.access_log.as_deref()) {
        AccessLogLevel::None
    } else {
        map_access_level(cfg.cupsd.access_log_level)
    };

    Logger {
        error,
        access,
        page,
        audit,
        error_level,
        access_level,
        time_format,
        format,
    }
}

/// Hot-reloadable wrapper around [`cups_log::Logger`] shared across all tasks.
pub struct LogManager {
    inner: RwLock<Arc<Logger>>,
    format: LogFormat,
    echo_stderr: bool,
}

impl LogManager {
    /// Create a new [`LogManager`] from `cfg`.
    #[must_use]
    pub fn new(cfg: &Config, format: LogFormat, echo_stderr: bool) -> Self {
        Self {
            inner: RwLock::new(Arc::new(build_logger(cfg, format))),
            format,
            echo_stderr,
        }
    }

    /// Snapshot the current [`Arc<Logger>`].
    #[must_use]
    pub fn current(&self) -> Arc<Logger> {
        Arc::clone(
            &self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Sanitize control/ANSI/newline sequences and redact URI credentials for
    /// stderr/tracing output (`BUG-82`, `CRYPTO-22`).
    #[must_use]
    pub fn sanitize_and_redact_text(text: &str) -> String {
        cups_log::sanitize(&cups_log::redact_uris_in_text(text))
    }

    /// Reopen all log sinks and rebuild logger settings on `SIGHUP`.
    ///
    /// Atomically retains the existing working [`Logger`] if `reopen_all()` fails
    /// so a single broken log path never blackholes all logging (`BUG-83`).
    pub fn reload(&self, cfg: &Config) -> std::io::Result<()> {
        let new_logger = Arc::new(build_logger(cfg, self.format));
        new_logger.reopen_all()?;
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = new_logger;
        Ok(())
    }

    /// Emit an error log entry + sanitized/redacted `tracing` event (`BUG-82`, `CRYPTO-22`).
    ///
    /// Skips duplicate `echo_stderr` emission when `logger.error` already targets
    /// stderr (`ErrorLog stderr` / `syslog`) and wrote successfully.
    pub fn err(&self, level: Level, msg: impl AsRef<str>) {
        let text = msg.as_ref();
        let logger = self.current();
        let wrote = logger.log_error(level, text);
        let error_targets_stderr = logger.error.path() == Path::new("/dev/stderr");
        if self.echo_stderr && logger.error_level.allows(level) && !(wrote && error_targets_stderr)
        {
            let safe_text = Self::sanitize_and_redact_text(text);
            if wrote {
                match level {
                    Level::Emergency | Level::Alert | Level::Crit | Level::Error => {
                        tracing::error!("{safe_text}");
                    }
                    Level::Warn => tracing::warn!("{safe_text}"),
                    Level::Notice | Level::Info => tracing::info!("{safe_text}"),
                    Level::Debug | Level::Debug2 => tracing::debug!("{safe_text}"),
                }
            } else if self.format == LogFormat::Json {
                let mut line = String::with_capacity(safe_text.len() + 64);
                line.push_str("{\"level\":");
                let lvl = match level {
                    Level::Emergency => "EMERG",
                    Level::Alert => "ALERT",
                    Level::Crit => "CRIT",
                    Level::Error => "ERROR",
                    Level::Warn => "WARN",
                    Level::Notice => "NOTICE",
                    Level::Info => "INFO",
                    Level::Debug => "DEBUG",
                    Level::Debug2 => "DEBUG2",
                };
                crate::cli::push_json_str(&mut line, lvl);
                line.push_str(",\"message\":");
                crate::cli::push_json_str(&mut line, &safe_text);
                line.push('}');
                eprintln!("{line}");
            } else {
                eprintln!("cupsd: {safe_text}");
            }
        }
    }

    /// Emit an `access_log` entry carrying the real authenticated username.
    #[allow(clippy::too_many_arguments)]
    pub fn access(
        &self,
        category: AccessCategory,
        host: &str,
        user: Option<&str>,
        method: &str,
        uri: &str,
        version: (u8, u8),
        code: u16,
        bytes: u64,
        op_name: &str,
        status_name: &str,
    ) {
        self.current().log_access(
            category,
            host,
            user,
            method,
            uri,
            version,
            code,
            bytes,
            op_name,
            status_name,
            None,
        );
    }

    /// Emit a `page_log` entry on `PAGE:` status events.
    pub fn page(
        &self,
        page_format: &str,
        printer: &str,
        user: Option<&str>,
        job_id: i32,
        page_tail: &str,
        job_attrs: &[ipp_codec::Attribute],
    ) {
        self.current()
            .log_page(page_format, printer, user, job_id, page_tail, job_attrs);
    }

    /// Emit an enterprise audit record directly.
    pub fn audit(&self, event: &AuditEvent<'_>) {
        self.current().log_audit(event);
    }

    /// Bridge an [`ops::AuditRecord`] into [`cups_log::Logger::log_audit`].
    pub fn audit_from_ops(&self, rec: &AuditRecord, auth_method: &str) {
        let outcome = match rec.outcome.as_str() {
            "allowed" | "success" => AuditOutcome::Success,
            "denied" | "auth-required" | "upgrade-required" => AuditOutcome::Denied,
            "error" => AuditOutcome::Error,
            _ => AuditOutcome::Failure,
        };
        let ev = AuditEvent {
            timestamp: None,
            actor: rec.actor.as_deref().unwrap_or("anonymous"),
            peer_ip: &rec.client,
            auth_method,
            operation: &rec.operation,
            target: rec.target.as_deref().unwrap_or("-"),
            outcome,
            detail: &rec.detail,
        };
        self.audit(&ev);
    }
}

/// Classify an IPP operation code into [`AccessCategory`] for `AccessLogLevel`.
#[must_use]
pub const fn classify_ipp_op(code: u16) -> AccessCategory {
    match code {
        op::CUPS_ADD_MODIFY_PRINTER
        | op::CUPS_DELETE_PRINTER
        | op::CUPS_ADD_MODIFY_CLASS
        | op::CUPS_DELETE_CLASS
        | op::CUPS_SET_DEFAULT
        | op::CUPS_CREATE_LOCAL_PRINTER
        | op::SET_PRINTER_ATTRIBUTES
        | op::PAUSE_PRINTER
        | op::PAUSE_PRINTER_AFTER_CURRENT_JOB
        | op::RESUME_PRINTER
        | op::ENABLE_PRINTER
        | op::DISABLE_PRINTER
        | op::HOLD_NEW_JOBS
        | op::RELEASE_HELD_NEW_JOBS
        | op::DEACTIVATE_PRINTER
        | op::ACTIVATE_PRINTER
        | op::RESTART_PRINTER
        | op::SHUTDOWN_PRINTER
        | op::STARTUP_PRINTER
        | op::CUPS_ACCEPT_JOBS
        | op::CUPS_REJECT_JOBS => AccessCategory::Config,
        op::PRINT_JOB
        | op::PRINT_URI
        | op::CREATE_JOB
        | op::SEND_DOCUMENT
        | op::SEND_URI
        | op::CANCEL_JOB
        | op::CANCEL_CURRENT_JOB
        | op::CANCEL_JOBS
        | op::CANCEL_MY_JOBS
        | op::CANCEL_DOCUMENT
        | op::PURGE_JOBS
        | op::HOLD_JOB
        | op::RELEASE_JOB
        | op::RESTART_JOB
        | op::REPROCESS_JOB
        | op::RESUBMIT_JOB
        | op::PROMOTE_JOB
        | op::SCHEDULE_JOB_AFTER
        | op::SUSPEND_CURRENT_JOB
        | op::RESUME_JOB
        | op::CLOSE_JOB
        | op::SET_JOB_ATTRIBUTES
        | op::SET_DOCUMENT_ATTRIBUTES
        | op::CUPS_MOVE_JOB
        | op::CUPS_AUTHENTICATE_JOB
        | op::CREATE_PRINTER_SUBSCRIPTIONS
        | op::CREATE_JOB_SUBSCRIPTIONS
        | op::RENEW_SUBSCRIPTION
        | op::CANCEL_SUBSCRIPTION
        | op::IDENTIFY_PRINTER => AccessCategory::Action,
        _ => AccessCategory::Query,
    }
}

/// Return `true` only when the destination's `<Policy>` explicitly makes
/// `job-name` public to anonymous callers (`CRYPTO-18`).
#[must_use]
pub fn is_dbus_job_name_public(
    cfg: &Config,
    registry: &RwLock<printer::Registry>,
    printer_name: Option<&str>,
) -> bool {
    let default_policy = cfg
        .cupsd
        .default_policy
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let policy_name = printer_name
        .and_then(|name| {
            let reg = registry
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            reg.find(name)
                .and_then(|p| p.op_policy.clone())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| default_policy.to_string());
    ops::is_job_name_public(&cfg.cupsd.policies, &policy_name)
}

fn build_dbus_printer_payload(sig: &EventSignal) -> PrinterSignalPayload {
    PrinterSignalPayload {
        text: sig.text.clone(),
        printer_uri: sig.printer_uri.clone().unwrap_or_default(),
        printer_name: sig.printer.clone().unwrap_or_default(),
        printer_state: u32::try_from(sig.printer_state.unwrap_or(3)).unwrap_or(3),
        printer_state_reasons: sig
            .printer_state_reasons
            .clone()
            .unwrap_or_else(|| "none".into()),
        printer_is_accepting_jobs: sig.printer_accepting.unwrap_or(true),
    }
}

/// Build the D-Bus [`JobSignalPayload`], redacting `job_name` to `""` unless
/// `job_name_public` is explicitly `true` (`CRYPTO-18`).
#[must_use]
pub fn build_dbus_job_payload(sig: &EventSignal, job_name_public: bool) -> JobSignalPayload {
    JobSignalPayload {
        printer: build_dbus_printer_payload(sig),
        job_id: u32::try_from(sig.job_id.unwrap_or(0)).unwrap_or(0),
        job_state: u32::try_from(sig.job_state.unwrap_or(3)).unwrap_or(3),
        job_state_reasons: "none".into(),
        job_name: if job_name_public {
            sig.job_name.clone().unwrap_or_default()
        } else {
            String::new()
        },
        job_impressions_completed: 0,
    }
}

/// Forward an [`ops::EventSignal`] to `cups_dbus::Notifier`, failing closed by
/// redacting `job_name` to `""` when called without policy verification (`CRYPTO-18`).
pub fn emit_dbus_event(notifier: &Notifier, sig: &EventSignal) {
    emit_dbus_event_with_visibility(notifier, sig, false);
}

/// Forward an [`ops::EventSignal`] to `cups_dbus::Notifier`, emitting `job_name`
/// only when the destination `<Policy>` explicitly makes `job-name` public to
/// anonymous callers (`CRYPTO-18`).
pub fn emit_dbus_event_for_config(
    notifier: &Notifier,
    sig: &EventSignal,
    cfg: &Config,
    registry: &RwLock<printer::Registry>,
) {
    let public = is_dbus_job_name_public(cfg, registry, sig.printer.as_deref());
    emit_dbus_event_with_visibility(notifier, sig, public);
}

/// Forward an [`ops::EventSignal`] to `cups_dbus::Notifier` with an explicit
/// `job_name_public` visibility flag (`CRYPTO-18`).
pub fn emit_dbus_event_with_visibility(
    notifier: &Notifier,
    sig: &EventSignal,
    job_name_public: bool,
) {
    use events::Event;

    let printer_payload = || build_dbus_printer_payload(sig);
    let job_payload = || build_dbus_job_payload(sig, job_name_public);

    let _ = match sig.event {
        Event::ServerStarted => notifier.emit_server(ServerEventKind::Started, sig.text.clone()),
        Event::ServerStopped => notifier.emit_server(ServerEventKind::Stopped, sig.text.clone()),
        Event::ServerRestarted => {
            notifier.emit_server(ServerEventKind::Restarted, sig.text.clone())
        }
        Event::ServerAudit => notifier.emit_server(ServerEventKind::Audit, sig.text.clone()),
        Event::PrinterAdded => notifier.emit_printer(PrinterEventKind::Added, printer_payload()),
        Event::PrinterDeleted => {
            notifier.emit_printer(PrinterEventKind::Deleted, printer_payload())
        }
        Event::PrinterModified
        | Event::PrinterConfigChanged
        | Event::PrinterChanged
        | Event::PrinterFinishingsChanged
        | Event::PrinterMediaChanged => {
            notifier.emit_printer(PrinterEventKind::Modified, printer_payload())
        }
        Event::PrinterRestarted => {
            notifier.emit_printer(PrinterEventKind::Restarted, printer_payload())
        }
        Event::PrinterShutdown => {
            notifier.emit_printer(PrinterEventKind::Shutdown, printer_payload())
        }
        Event::PrinterStopped => {
            notifier.emit_printer(PrinterEventKind::Stopped, printer_payload())
        }
        Event::PrinterState | Event::PrinterStateChanged => {
            notifier.emit_printer(PrinterEventKind::StateChanged, printer_payload())
        }
        Event::JobCreated => notifier.emit_job(JobEventKind::Created, job_payload()),
        Event::JobCompleted => notifier.emit_job(JobEventKind::Completed, job_payload()),
        Event::JobStopped | Event::JobStateChanged => {
            notifier.emit_job(JobEventKind::State, job_payload())
        }
        Event::JobConfigChanged => notifier.emit_job(JobEventKind::ConfigChanged, job_payload()),
        Event::JobProgress => notifier.emit_job(JobEventKind::Progress, job_payload()),
        Event::All => Ok(false),
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "yindle-cupsd-log-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn log_manager_writes_error_access_page_audit_and_reloads() {
        let dir = tmp_dir("files");
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.cupsd.log_level = CfgLogLevel::Debug2;
        cfg.cupsd.access_log_level = CfgAccessLevel::All;
        cfg.cupsd.log_time_format = LogTimeFormat::Usecs;
        cfg.files.error_log = Some(dir.join("error_log").to_string_lossy().into_owned());
        cfg.files.access_log = Some(dir.join("access_log").to_string_lossy().into_owned());
        cfg.files.page_log = Some(dir.join("page_log").to_string_lossy().into_owned());

        init_tracing(cfg.cupsd.log_level, LogFormat::Text);
        let mgr = LogManager::new(&cfg, LogFormat::Text, true);
        mgr.err(Level::Error, "err line");
        mgr.err(Level::Warn, "warn line");
        mgr.err(Level::Info, "info line");
        mgr.err(Level::Debug, "debug line");
        mgr.access(
            AccessCategory::Action,
            "127.0.0.1",
            Some("alice"),
            "POST",
            "/printers/p1",
            (1, 1),
            200,
            128,
            "Print-Job",
            "successful-ok",
        );
        mgr.page("%p %u %j %P %C", "p1", Some("alice"), 42, "1 2", &[]);
        mgr.audit_from_ops(
            &AuditRecord {
                actor: Some("alice".into()),
                client: "127.0.0.1".into(),
                operation: "Print-Job".into(),
                target: Some("p1".into()),
                outcome: "allowed".into(),
                detail: "submitted".into(),
            },
            "basic",
        );
        mgr.audit_from_ops(
            &AuditRecord {
                actor: None,
                client: "10.0.0.5".into(),
                operation: "CUPS-Delete-Printer".into(),
                target: Some("p1".into()),
                outcome: "denied".into(),
                detail: "forbidden".into(),
            },
            "none",
        );
        mgr.audit_from_ops(
            &AuditRecord {
                actor: None,
                client: "10.0.0.5".into(),
                operation: "X".into(),
                target: None,
                outcome: "error".into(),
                detail: "boom".into(),
            },
            "none",
        );
        mgr.audit_from_ops(
            &AuditRecord {
                actor: None,
                client: "10.0.0.5".into(),
                operation: "Y".into(),
                target: None,
                outcome: "other".into(),
                detail: "fail".into(),
            },
            "none",
        );

        assert!(std::fs::read_to_string(dir.join("error_log"))
            .unwrap()
            .contains("info line"));
        assert!(std::fs::read_to_string(dir.join("access_log"))
            .unwrap()
            .contains("alice"));
        assert!(std::fs::read_to_string(dir.join("page_log"))
            .unwrap()
            .contains("p1 alice 42 1 2"));
        assert!(std::fs::read_to_string(dir.join("audit_log"))
            .unwrap()
            .contains("actor=alice"));

        mgr.reload(&cfg).unwrap();

        // Test JSON + stderr + none sinks
        cfg.files.error_log = Some("stderr".into());
        cfg.files.access_log = Some("none".into());
        cfg.files.page_log = None;
        let mgr_json = LogManager::new(&cfg, LogFormat::Json, false);
        mgr_json.err(Level::Info, "json stderr");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mappings_and_dbus_event_bridge() {
        assert_eq!(map_log_level(CfgLogLevel::None), LogLevelFilter::None);
        assert_eq!(map_log_level(CfgLogLevel::Emerg), LogLevelFilter::Emergency);
        assert_eq!(map_log_level(CfgLogLevel::Alert), LogLevelFilter::Alert);
        assert_eq!(map_log_level(CfgLogLevel::Crit), LogLevelFilter::Crit);
        assert_eq!(map_log_level(CfgLogLevel::Error), LogLevelFilter::Error);
        assert_eq!(map_log_level(CfgLogLevel::Warn), LogLevelFilter::Warn);
        assert_eq!(map_log_level(CfgLogLevel::Notice), LogLevelFilter::Notice);
        assert_eq!(map_log_level(CfgLogLevel::Info), LogLevelFilter::Info);
        assert_eq!(map_log_level(CfgLogLevel::Debug), LogLevelFilter::Debug);
        assert_eq!(map_log_level(CfgLogLevel::Debug2), LogLevelFilter::Debug2);

        assert_eq!(map_access_level(CfgAccessLevel::None), AccessLogLevel::None);
        assert_eq!(
            map_access_level(CfgAccessLevel::Config),
            AccessLogLevel::Config
        );
        assert_eq!(
            map_access_level(CfgAccessLevel::Actions),
            AccessLogLevel::Actions
        );
        assert_eq!(map_access_level(CfgAccessLevel::All), AccessLogLevel::All);

        assert_eq!(map_pipeline_severity(LogSeverity::Emerg), Level::Emergency);
        assert_eq!(map_pipeline_severity(LogSeverity::Alert), Level::Alert);
        assert_eq!(map_pipeline_severity(LogSeverity::Crit), Level::Crit);
        assert_eq!(map_pipeline_severity(LogSeverity::Error), Level::Error);
        assert_eq!(map_pipeline_severity(LogSeverity::Warning), Level::Warn);
        assert_eq!(map_pipeline_severity(LogSeverity::Notice), Level::Notice);
        assert_eq!(map_pipeline_severity(LogSeverity::Info), Level::Info);
        assert_eq!(map_pipeline_severity(LogSeverity::Debug), Level::Debug);
        assert_eq!(map_pipeline_severity(LogSeverity::Debug2), Level::Debug2);

        assert_eq!(
            classify_ipp_op(op::CUPS_ADD_MODIFY_PRINTER),
            AccessCategory::Config
        );
        assert_eq!(classify_ipp_op(op::PRINT_JOB), AccessCategory::Action);
        assert_eq!(
            classify_ipp_op(op::GET_PRINTER_ATTRIBUTES),
            AccessCategory::Query
        );

        let notifier = Notifier::noop();
        for ev in events::Event::ALL {
            emit_dbus_event(
                &notifier,
                &EventSignal {
                    event: *ev,
                    printer: Some("p1".into()),
                    printer_uri: Some("ipp://localhost:631/printers/p1".into()),
                    printer_state: Some(3),
                    printer_state_reasons: Some("none".into()),
                    printer_accepting: Some(true),
                    job_id: Some(1),
                    job_state: Some(9),
                    job_name: Some("doc".into()),
                    text: "event".into(),
                },
            );
        }
    }

    #[test]
    fn syslog_maps_to_stderr_and_none_disables_logs() {
        let dir = tmp_dir("syslog");
        let prev = std::env::current_dir().unwrap();
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.error_log = Some("syslog".into());
        cfg.files.access_log = Some("SysLog".into());
        cfg.files.page_log = Some("syslog".into());
        let logger = build_logger(&cfg, LogFormat::Text);
        assert!(logger.page.is_some());
        assert!(logger.audit.is_none());
        assert_ne!(logger.error_level, LogLevelFilter::None);
        // No literal `syslog` file is ever created relative to the CWD.
        assert!(!prev.join("syslog").exists());
        assert!(!dir.join("syslog").exists());

        cfg.files.error_log = Some("none".into());
        cfg.files.access_log = Some("None".into());
        cfg.files.page_log = Some("none".into());
        let off = build_logger(&cfg, LogFormat::Text);
        assert_eq!(off.error_level, LogLevelFilter::None);
        assert_eq!(off.access_level, AccessLogLevel::None);
        assert!(off.page.is_none());
        assert!(off.audit.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn default_log_file_perm_creates_0640_logs() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tmp_dir("perm0640");
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        assert_eq!(cfg.files.log_file_perm, 0o640);
        cfg.cupsd.log_level = CfgLogLevel::Info;
        cfg.cupsd.access_log_level = CfgAccessLevel::All;
        cfg.files.error_log = Some(dir.join("error_log").to_string_lossy().into_owned());
        cfg.files.access_log = Some(dir.join("access_log").to_string_lossy().into_owned());
        cfg.files.page_log = Some(dir.join("page_log").to_string_lossy().into_owned());

        let mgr = LogManager::new(&cfg, LogFormat::Text, false);
        mgr.err(Level::Info, "perm check");
        mgr.access(
            AccessCategory::Query,
            "127.0.0.1",
            None,
            "GET",
            "/",
            (1, 1),
            200,
            0,
            "-",
            "-",
        );
        mgr.page("%p", "p1", None, 1, "1 1", &[]);
        mgr.audit(&AuditEvent {
            timestamp: None,
            actor: "alice",
            peer_ip: "127.0.0.1",
            auth_method: "basic",
            operation: "Print-Job",
            target: "p1",
            outcome: AuditOutcome::Success,
            detail: "ok",
        });

        for name in ["error_log", "access_log", "page_log", "audit_log"] {
            let mode = std::fs::symlink_metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o640, "{name} should be created with 0640 mode");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn sched02_log_file_perm_clamps_world_accessible_bits() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tmp_dir("perm0666_clamped");
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.log_file_perm = 0o666;
        cfg.cupsd.log_level = CfgLogLevel::Info;
        cfg.cupsd.access_log_level = CfgAccessLevel::All;
        cfg.files.error_log = Some(dir.join("error_log").to_string_lossy().into_owned());
        cfg.files.access_log = Some(dir.join("access_log").to_string_lossy().into_owned());
        cfg.files.page_log = Some(dir.join("page_log").to_string_lossy().into_owned());

        let mgr = LogManager::new(&cfg, LogFormat::Text, false);
        mgr.err(Level::Info, "clamped perm check");
        mgr.access(
            AccessCategory::Query,
            "127.0.0.1",
            None,
            "GET",
            "/",
            (1, 1),
            200,
            0,
            "-",
            "-",
        );
        mgr.page("%p", "p1", None, 1, "1 1", &[]);
        mgr.audit(&AuditEvent {
            timestamp: None,
            actor: "alice",
            peer_ip: "127.0.0.1",
            auth_method: "basic",
            operation: "Print-Job",
            target: "p1",
            outcome: AuditOutcome::Success,
            detail: "ok",
        });

        for name in ["error_log", "access_log", "page_log", "audit_log"] {
            let mode = std::fs::symlink_metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(
                mode & 0o007,
                0,
                "{name} must never be world-accessible (got {mode:04o})"
            );
            assert_eq!(
                mode & !0o660,
                0,
                "{name} must have no world/exec/special bits (got {mode:04o})"
            );
            assert_eq!(mode & 0o600, 0o600, "{name} expected owner rw");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bug82_bug83_crypto18_crypto22_sanitization_reload_rollback_and_dbus_redaction() {
        // BUG-82 + CRYPTO-22: sanitize_and_redact_text strips ANSI escapes/newlines and URI creds.
        let raw = "Connecting to ipp://alice:s3cr3t@printer.local:631/ipp/print\x1b[31m\nFORGED";
        let clean = LogManager::sanitize_and_redact_text(raw);
        assert!(!clean.contains("s3cr3t"), "{clean}");
        assert!(!clean.contains('\x1b'), "{clean}");
        assert!(!clean.contains('\n'), "{clean}");

        // BUG-83: LogManager::reload rejects an unopenable target WITHOUT clobbering working sink.
        let dir = tmp_dir("bug83_rollback");
        let good_err = dir.join("error_log");
        let bad_err_dir = dir.join("is_a_dir");
        std::fs::create_dir_all(&bad_err_dir).unwrap();

        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.cupsd.log_level = CfgLogLevel::Info;
        cfg.files.error_log = Some(good_err.to_string_lossy().into_owned());
        cfg.files.access_log = Some("none".into());
        cfg.files.page_log = Some("none".into());

        let mgr = LogManager::new(&cfg, LogFormat::Text, false);
        mgr.err(Level::Info, "before reload");

        let mut bad_cfg = cfg.clone();
        bad_cfg.files.error_log = Some(bad_err_dir.to_string_lossy().into_owned());
        assert!(mgr.reload(&bad_cfg).is_err());

        // Previous working log sink MUST remain active after failed reload!
        mgr.err(Level::Info, "after failed reload");
        let logged = std::fs::read_to_string(&good_err).unwrap();
        assert!(logged.contains("before reload"), "{logged}");
        assert!(logged.contains("after failed reload"), "{logged}");

        // CRYPTO-18: D-Bus job_name redaction honors JobPrivateValues / JobPrivateAccess!
        let mut pol_cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        pol_cfg.cupsd.policies.push(cups_config::default_policy());
        let reg = std::sync::RwLock::new(printer::Registry::default());
        reg.write()
            .unwrap()
            .add(printer::Printer::new("p1", "ipp://127.0.0.1/ipp/print"));

        // Default policy has JobPrivateValues default (which includes `job-name`) -> NOT public!
        assert!(!is_dbus_job_name_public(&pol_cfg, &reg, Some("p1")));
        let sig = EventSignal {
            event: events::Event::JobCreated,
            printer: Some("p1".into()),
            printer_uri: Some("ipp://localhost/printers/p1".into()),
            printer_state: Some(3),
            printer_state_reasons: Some("none".into()),
            printer_accepting: Some(true),
            job_id: Some(7),
            job_state: Some(3),
            job_name: Some("Confidential-Payroll.pdf".into()),
            text: "Job 7 created.".into(),
        };
        let redacted = build_dbus_job_payload(&sig, false);
        assert_eq!(redacted.job_name, "");

        // Public policy (`JobPrivateValues none` + `JobPrivateAccess all`) permits job_name.
        let mut public_pol = cups_config::default_policy();
        public_pol.name = "public".into();
        public_pol.job_values = vec!["none".into()];
        public_pol.job_access = vec!["all".into()];
        pol_cfg.cupsd.policies.push(public_pol);
        reg.write().unwrap().find_mut("p1").unwrap().op_policy = Some("public".into());
        assert!(is_dbus_job_name_public(&pol_cfg, &reg, Some("p1")));
        let visible = build_dbus_job_payload(&sig, true);
        assert_eq!(visible.job_name, "Confidential-Payroll.pdf");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_event_formatter_visitor_and_unwritable_sink_fallback() {
        use std::io::Write;
        use std::sync::Mutex;

        #[derive(Clone)]
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufWriter {
            type Writer = Self;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let captured = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt::Subscriber::builder()
            .event_format(JsonEventFormatter)
            .with_writer(BufWriter(Arc::clone(&captured)))
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                user = "alice",
                code = 200u16,
                "printed ipp://bob:s3cr3t@host/p1\x1b[31m"
            );
            tracing::warn!(message = "str-msg", extra = "val", num = 7u32);
            tracing::error!(k1 = 1u32, k2 = "two");
        });

        let out = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out}");
        assert!(lines[0].contains("user=alice"), "{}", lines[0]);
        assert!(lines[0].contains("code=200"), "{}", lines[0]);
        assert!(!lines[0].contains("s3cr3t"), "{}", lines[0]);
        assert!(!lines[0].contains('\x1b'), "{}", lines[0]);
        assert!(lines[1].contains("str-msg"), "{}", lines[1]);
        assert!(lines[1].contains("extra=val"), "{}", lines[1]);
        assert!(lines[1].contains("num=7"), "{}", lines[1]);
        assert!(lines[2].contains("k1=1"), "{}", lines[2]);
        assert!(lines[2].contains("k2=two"), "{}", lines[2]);

        // `None` error_log / access_log fall back to stderr sink (`build_sink` default_stderr=true).
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.error_log = None;
        cfg.files.access_log = None;
        cfg.files.page_log = None;
        let logger = build_logger(&cfg, LogFormat::Text);
        assert_eq!(logger.error.path(), Path::new("/dev/stderr"));
        assert_eq!(logger.access.path(), Path::new("/dev/stderr"));

        // Unwritable error_log (existing directory) triggers stderr fallback in both Json and Text modes.
        let dir = tmp_dir("fallback_err");
        let dir_as_file = dir.join("not_a_file");
        std::fs::create_dir_all(&dir_as_file).unwrap();
        cfg.cupsd.log_level = CfgLogLevel::Debug2;
        cfg.files.error_log = Some(dir_as_file.to_string_lossy().into_owned());
        cfg.files.access_log = Some("none".into());

        let mgr_json = LogManager::new(&cfg, LogFormat::Json, true);
        for lvl in [
            Level::Emergency,
            Level::Alert,
            Level::Crit,
            Level::Error,
            Level::Warn,
            Level::Notice,
            Level::Info,
            Level::Debug,
            Level::Debug2,
        ] {
            mgr_json.err(lvl, "json fallback check");
        }
        let mgr_text = LogManager::new(&cfg, LogFormat::Text, true);
        mgr_text.err(Level::Error, "text fallback check");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
