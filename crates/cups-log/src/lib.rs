//! `cups-log` — the scheduler log files (`error_log`, `access_log`,
//! `page_log`, plus enterprise audit and structured JSON output), ported
//! from `scheduler/log.c`:
//!
//! - `error_log`: `L [dd/Mon/yyyy:HH:MM:SS ±ZZZZ] message`
//! - `access_log`: common log format + op/status names
//!   (`host - user [time] "METHOD uri HTTP/x.y" code bytes op status`)
//! - `page_log`: `PageLogFormat` template expansion
//!   (`%p %u %j %T %P %C %{attr}`)
//! - `audit_log`: structured enterprise audit events (text or JSON for SIEM/ELK/Loki)
//!
//! Security & operations hardening:
//! - Multi-threaded safe localtime via pure-Rust `TZif` (RFC 8536) + POSIX `$TZ`
//!   resolution (avoids `time::OffsetDateTime::now_local()` silently falling
//!   back to UTC in multi-threaded Linux processes).
//! - Enforces `LogLevel`, `AccessLogLevel`, `LogFilePerm`, `O_NOFOLLOW`
//!   (rejects symlink targets), and `MaxLogSize` atomic `.O` rotation.
//! - Supports [`Sink::reopen`] for `SIGHUP` / `logrotate`.
//! - Sanitizes `\r`, `\n`, and control characters in all log output to defeat
//!   CRLF log forging.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use ipp_codec::{Attribute, Value};

/// Default log file permission (`0640` — owner read/write, group read).
pub const DEFAULT_LOG_FILE_PERM: u32 = 0o640;

/// Default `MaxLogSize` (1 MiB, matching upstream `CUPS_DEFAULT_MAX_LOG_SIZE`).
pub const DEFAULT_MAX_LOG_SIZE: u64 = 1024 * 1024;

/// Maximum byte size permitted when reading a `TZif` timezone file (`BUG-95`).
pub const MAX_TZIF_BYTES: u64 = 64 * 1024;

const MAX_TZ_CACHE_ENTRIES: usize = 16;

/// `cupsd` log levels — the `levels[]` array order in `cupsdWriteErrorLog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    /// Emergency (`X`).
    Emergency = 1,
    /// Alert (`A`).
    Alert = 2,
    /// Critical (`C`).
    Crit = 3,
    /// Error (`E`).
    Error = 4,
    /// Warning (`W`).
    Warn = 5,
    /// Notice (`N`).
    Notice = 6,
    /// Info (`I`).
    Info = 7,
    /// Debug (`D`).
    Debug = 8,
    /// Debug2 (`d`).
    Debug2 = 9,
}

impl Level {
    /// Single-letter tag as written to `error_log`.
    #[must_use]
    pub const fn letter(self) -> char {
        match self {
            Self::Emergency => 'X',
            Self::Alert => 'A',
            Self::Crit => 'C',
            Self::Error => 'E',
            Self::Warn => 'W',
            Self::Notice => 'N',
            Self::Info => 'I',
            Self::Debug => 'D',
            Self::Debug2 => 'd',
        }
    }

    /// Lowercase severity string for structured JSON logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Emergency => "emerg",
            Self::Alert => "alert",
            Self::Crit => "crit",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Notice => "notice",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Debug2 => "debug2",
        }
    }
}

/// Configured `LogLevel` threshold (includes `None` to suppress all error logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum LogLevelFilter {
    /// Disable `error_log` emission.
    None,
    /// Only Emergency.
    Emergency,
    /// Alert and above.
    Alert,
    /// Critical and above.
    Crit,
    /// Error and above.
    Error,
    /// Warning and above (CUPS default).
    #[default]
    Warn,
    /// Notice and above.
    Notice,
    /// Info and above.
    Info,
    /// Debug and above.
    Debug,
    /// All messages including Debug2.
    Debug2,
}

impl LogLevelFilter {
    /// Parse a `LogLevel` directive value.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "none" => Self::None,
            "emerg" | "emergency" => Self::Emergency,
            "alert" => Self::Alert,
            "crit" | "critical" => Self::Crit,
            "error" => Self::Error,
            "warn" | "warning" => Self::Warn,
            "notice" => Self::Notice,
            "info" => Self::Info,
            "debug" => Self::Debug,
            "debug2" => Self::Debug2,
            _ => return None,
        })
    }

    /// Returns `true` if a message at `level` should be emitted under this filter.
    #[must_use]
    pub const fn allows(self, level: Level) -> bool {
        let max_rank = match self {
            Self::None => 0,
            Self::Emergency => 1,
            Self::Alert => 2,
            Self::Crit => 3,
            Self::Error => 4,
            Self::Warn => 5,
            Self::Notice => 6,
            Self::Info => 7,
            Self::Debug => 8,
            Self::Debug2 => 9,
        };
        (level as u8) <= max_rank
    }
}

/// `AccessLogLevel` setting (`none`, `config`, `actions`, `all`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessLogLevel {
    /// Log nothing to `access_log`.
    None,
    /// Log configuration/admin changes only.
    Config,
    /// Log config + print/job state-changing actions (CUPS default).
    #[default]
    Actions,
    /// Log every HTTP/IPP request including read-only queries.
    All,
}

/// Classification of an HTTP/IPP request for `AccessLogLevel` filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessCategory {
    /// Configuration or printer/class admin mutation.
    Config,
    /// Print/job submission or state-changing action.
    Action,
    /// Read-only query or static asset fetch.
    Query,
}

impl AccessLogLevel {
    /// Parse an `AccessLogLevel` directive value.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "none" => Self::None,
            "config" => Self::Config,
            "actions" => Self::Actions,
            "all" => Self::All,
            _ => return None,
        })
    }

    /// Returns `true` if a request in `category` should be logged.
    #[must_use]
    pub const fn allows(self, category: AccessCategory) -> bool {
        match self {
            Self::None => false,
            Self::Config => matches!(category, AccessCategory::Config),
            Self::Actions => matches!(category, AccessCategory::Config | AccessCategory::Action),
            Self::All => true,
        }
    }
}

/// Output serialization format for logs and audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    /// Classic CUPS / CLF plain text format.
    #[default]
    Text,
    /// Structured single-line JSON (NDJSON) for SIEM/ELK/Loki ingestion.
    Json,
}

/// `LogTimeFormat` variants (upstream `CUPSD_TIME_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeFormat {
    /// `[dd/Mon/yyyy:HH:MM:SS ±ZZZZ]` (upstream default).
    #[default]
    Standard,
    /// Same with `.usecs` appended — `LogTimeFormat usecs`.
    Usecs,
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

type TzCacheEntry = (String, Option<Arc<Vec<u8>>>);

static SYSTEM_TZIF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
static TZ_FILE_CACHE: OnceLock<Mutex<Vec<TzCacheEntry>>> = OnceLock::new();

fn read_system_localtime_bounded() -> Option<Vec<u8>> {
    // `/etc/localtime` is commonly a symlink to `/usr/share/zoneinfo/...`, so
    // follow symlinks here while enforcing `is_file()` and `MAX_TZIF_BYTES`.
    let file = File::open("/etc/localtime").ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_TZIF_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_TZIF_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_TZIF_BYTES {
        return None;
    }
    Some(buf)
}

fn cached_system_tzif() -> Option<&'static [u8]> {
    SYSTEM_TZIF
        .get_or_init(read_system_localtime_bounded)
        .as_deref()
}

fn has_parent_dir_component(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

/// Load and cache a `TZif` file referenced by `$TZ`, rejecting `..` components,
/// symlinks (`O_NOFOLLOW`), FIFOs (`O_NONBLOCK` + `is_file()`), and files larger
/// than [`MAX_TZIF_BYTES`] (64 KiB) (`BUG-95`).
fn cached_tz_file_bytes(tz_key: &str) -> Option<Arc<Vec<u8>>> {
    let cache = TZ_FILE_CACHE.get_or_init(|| Mutex::new(Vec::new()));
    {
        let guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, cached)) = guard.iter().find(|(k, _)| k == tz_key) {
            return cached.clone();
        }
    }

    let file_path = tz_key.strip_prefix(':').unwrap_or(tz_key);
    let loaded = if file_path.is_empty()
        || file_path.contains('\0')
        || has_parent_dir_component(Path::new(file_path))
    {
        None
    } else {
        let candidate = if file_path.starts_with('/') {
            PathBuf::from(file_path)
        } else {
            Path::new("/usr/share/zoneinfo").join(file_path)
        };
        sys::read_file_nofollow_bounded(&candidate, MAX_TZIF_BYTES)
            .ok()
            .map(Arc::new)
    };

    let mut guard = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !guard.iter().any(|(k, _)| k == tz_key) {
        if guard.len() >= MAX_TZ_CACHE_ENTRIES {
            guard.remove(0);
        }
        guard.push((tz_key.to_string(), loaded.clone()));
    }
    loaded
}

/// Parse an RFC 8536 `TZif` (v1/v2/v3) binary timezone file and resolve the
/// local [`time::UtcOffset`] for `unix_ts`.
#[must_use]
pub fn parse_tzif_offset(data: &[u8], unix_ts: i64) -> Option<time::UtcOffset> {
    if data.len() < 44 || &data[0..4] != b"TZif" {
        return None;
    }
    let version = data[4];
    let rd32 = |off: usize| -> Option<usize> {
        let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_be_bytes(b) as usize)
    };
    let isutcnt = rd32(20)?;
    let isstdcnt = rd32(24)?;
    let leapcnt = rd32(28)?;
    let timecnt = rd32(32)?;
    let typecnt = rd32(36)?;
    let charcnt = rd32(40)?;

    // If v2/v3, skip the 32-bit v1 block and parse the 64-bit block that follows.
    if version >= b'2' {
        let v1_body = timecnt
            .checked_mul(5)?
            .checked_add(typecnt.checked_mul(6)?)?
            .checked_add(charcnt)?
            .checked_add(leapcnt.checked_mul(8)?)?
            .checked_add(isstdcnt)?
            .checked_add(isutcnt)?;
        let v2_start = 44usize.checked_add(v1_body)?;
        if let Some(v2) = data.get(v2_start..) {
            if v2.len() >= 44 && &v2[0..4] == b"TZif" {
                return parse_tzif_block(v2, unix_ts, true);
            }
        }
    }
    parse_tzif_block(data, unix_ts, false)
}

fn parse_tzif_block(block: &[u8], unix_ts: i64, is_64: bool) -> Option<time::UtcOffset> {
    let rd32 = |off: usize| -> Option<usize> {
        let b: [u8; 4] = block.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_be_bytes(b) as usize)
    };
    let timecnt = rd32(32)?;
    let typecnt = rd32(36)?;
    if typecnt == 0 {
        return None;
    }

    let ts_width = if is_64 { 8usize } else { 4usize };
    let times_start = 44usize;
    let types_start = times_start.checked_add(timecnt.checked_mul(ts_width)?)?;
    let ttinfo_start = types_start.checked_add(timecnt)?;
    let ttinfo_end = ttinfo_start.checked_add(typecnt.checked_mul(6)?)?;
    if block.len() < ttinfo_end {
        return None;
    }

    // Binary search transition timestamps (sorted ascending per RFC 8536).
    let mut lo = 0usize;
    let mut hi = timecnt;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = times_start + mid * ts_width;
        let t = if is_64 {
            i64::from_be_bytes(block[off..off + 8].try_into().ok()?)
        } else {
            i64::from(i32::from_be_bytes(block[off..off + 4].try_into().ok()?))
        };
        if t <= unix_ts {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    let tt_idx = if lo > 0 {
        usize::from(block[types_start + lo - 1])
    } else {
        // Before first transition: first non-DST ttinfo, or 0.
        (0..typecnt)
            .find(|&i| block[ttinfo_start + i * 6 + 4] == 0)
            .unwrap_or(0)
    };
    if tt_idx >= typecnt {
        return None;
    }
    let off = ttinfo_start + tt_idx * 6;
    let utoff = i32::from_be_bytes(block[off..off + 4].try_into().ok()?);
    time::UtcOffset::from_whole_seconds(utoff).ok()
}

/// Parse a simple POSIX `TZ` offset string (e.g. `"UTC"`, `"EST5"`, `"CET-1"`, `"IST-5:30"`).
#[must_use]
pub fn parse_posix_tz_offset(tz: &str) -> Option<time::UtcOffset> {
    let s = tz.trim();
    if s.is_empty() {
        return None;
    }
    if s.eq_ignore_ascii_case("UTC") || s.eq_ignore_ascii_case("GMT") || s == "Z" {
        return Some(time::UtcOffset::UTC);
    }
    // Skip alphabetic std abbreviation (or `<...>` quoted abbreviation).
    let rest = if let Some(after_lt) = s.strip_prefix('<') {
        after_lt.split_once('>')?.1
    } else {
        let idx = s.find(|c: char| !c.is_ascii_alphabetic())?;
        &s[idx..]
    };
    if rest.is_empty() {
        return None;
    }
    // POSIX TZ sign is inverted relative to ISO-8601: `EST5` means UTC-5, `CET-1` means UTC+1.
    let (west, digits) = if let Some(r) = rest.strip_prefix('-') {
        (false, r)
    } else if let Some(r) = rest.strip_prefix('+') {
        (true, r)
    } else {
        (true, rest)
    };
    // Take offset component before any DST abbreviation or comma rule.
    let off_end = digits
        .find(|c: char| !(c.is_ascii_digit() || c == ':'))
        .unwrap_or(digits.len());
    let off_str = &digits[..off_end];
    let mut parts = off_str.split(':');
    let h: i32 = parts.next()?.parse().ok()?;
    let m: i32 = parts.next().map_or(Ok(0), str::parse).ok()?;
    let sec: i32 = parts.next().map_or(Ok(0), str::parse).ok()?;
    if h > 24 || m >= 60 || sec >= 60 {
        return None;
    }
    let total = h * 3600 + m * 60 + sec;
    let signed = if west { -total } else { total };
    time::UtcOffset::from_whole_seconds(signed).ok()
}

/// Resolve the local [`time::UtcOffset`] for `unix_ts` safely in multi-threaded processes.
#[must_use]
pub fn local_offset_at(unix_ts: i64) -> time::UtcOffset {
    let tz_env = std::env::var("TZ").ok();
    local_offset_at_with_tz(unix_ts, tz_env.as_deref())
}

fn local_offset_at_with_tz(unix_ts: i64, tz_env: Option<&str>) -> time::UtcOffset {
    if let Some(tz) = tz_env {
        let trimmed = tz.trim();
        if !trimmed.is_empty() {
            if let Some(bytes) = cached_tz_file_bytes(trimmed) {
                if let Some(off) = parse_tzif_offset(&bytes, unix_ts) {
                    return off;
                }
            }
            if let Some(off) = parse_posix_tz_offset(trimmed) {
                return off;
            }
        }
    }
    if let Some(bytes) = cached_system_tzif() {
        if let Some(off) = parse_tzif_offset(bytes, unix_ts) {
            return off;
        }
    }
    time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC)
}

/// Current local time with accurate timezone offset (safe across multiple threads).
#[must_use]
pub fn local_now() -> time::OffsetDateTime {
    let utc = time::OffsetDateTime::now_utc();
    utc.to_offset(local_offset_at(utc.unix_timestamp()))
}

/// Format an arbitrary [`time::OffsetDateTime`] in CUPS CLF format:
/// `[dd/Mon/yyyy:HH:MM:SS[.uuuuuu] ±ZZZZ]`.
#[must_use]
pub fn format_datetime(ts: time::OffsetDateTime, format: TimeFormat) -> String {
    let off = ts.offset();
    let (h, m, _s) = off.as_hms();
    let sign = if off.whole_seconds() < 0 { '-' } else { '+' };
    let mon = MONTHS[ts.month() as usize - 1];
    let mut s = String::with_capacity(40);
    let _ = write!(
        s,
        "[{:02}/{}/{:04}:{:02}:{:02}:{:02}",
        ts.day(),
        mon,
        ts.year(),
        ts.hour(),
        ts.minute(),
        ts.second()
    );
    if format == TimeFormat::Usecs {
        let _ = write!(s, ".{:06}", ts.microsecond());
    }
    let _ = write!(s, " {}{:02}{:02}]", sign, h.abs(), m.abs());
    s
}

/// Format an [`time::OffsetDateTime`] as RFC 3339 (for JSON & SIEM audit logs).
#[must_use]
pub fn format_rfc3339(ts: time::OffsetDateTime, usecs: bool) -> String {
    let off = ts.offset();
    let (h, m, _s) = off.as_hms();
    let mut s = String::with_capacity(36);
    let _ = write!(
        s,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        ts.year(),
        ts.month() as u8,
        ts.day(),
        ts.hour(),
        ts.minute(),
        ts.second()
    );
    if usecs {
        let _ = write!(s, ".{:06}", ts.microsecond());
    }
    if off.whole_seconds() == 0 {
        s.push('Z');
    } else {
        let sign = if off.whole_seconds() < 0 { '-' } else { '+' };
        let _ = write!(s, "{}{:02}:{:02}", sign, h.abs(), m.abs());
    }
    s
}

/// `cupsdGetDateTime()` — `[dd/Mon/yyyy:HH:MM:SS[.uuuuuu] ±ZZZZ]`.
#[must_use]
pub fn datetime(format: TimeFormat) -> String {
    format_datetime(local_now(), format)
}

/// Sanitize a string for single-line log safety: escapes `\r`, `\n`, `\t`,
/// `\0`, ASCII control bytes, and Unicode line/C1 controls to block CRLF log forging.
#[must_use]
pub fn sanitize(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            '\x01'..='\x1f' | '\x7f' => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            '\u{0080}'..='\u{009f}' | '\u{2028}' | '\u{2029}' => {
                let _ = write!(out, "\\u{{{:04x}}}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Sanitize a single whitespace-delimited CLF or `page_log` column token so
/// untrusted inputs cannot forge additional columns or break quoted request
/// fields (`BUG-38`).
fn sanitize_clf_token(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            ' ' => out.push_str("%20"),
            '"' => out.push_str("%22"),
            '\x01'..='\x1f' | '\x7f' => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if matches!(c, '\u{0080}'..='\u{009f}' | '\u{2028}' | '\u{2029}')
                || c.is_whitespace() =>
            {
                let _ = write!(out, "\\u{{{:04x}}}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20
                || c == '\x7f'
                || matches!(c, '\u{0080}'..='\u{009f}' | '\u{2028}' | '\u{2029}') =>
            {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out.push('"');
}

struct OpenLog {
    file: File,
    size: u64,
}

/// One log sink — a lazily-opened file (or stderr) with `LogFilePerm`,
/// `O_NOFOLLOW`, `MaxLogSize` `.O` rotation, and `SIGHUP` [`Self::reopen`].
pub struct Sink {
    inner: Mutex<Option<OpenLog>>,
    path: PathBuf,
    /// Fallback when the file can't be opened (upstream logs to
    /// stderr when running with `-f`).
    stderr: bool,
    /// File mode (`LogFilePerm`, default `0640`).
    perm: u32,
    /// Rotation threshold (`MaxLogSize`, default 1 MiB; `0` = no rotation).
    max_size: u64,
}

impl Sink {
    /// A file-backed sink with secure defaults (`0640` perms, 1 MiB `MaxLogSize`).
    #[must_use]
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self {
            inner: Mutex::new(None),
            path: path.into(),
            stderr: false,
            perm: DEFAULT_LOG_FILE_PERM,
            max_size: DEFAULT_MAX_LOG_SIZE,
        }
    }

    /// A file-backed sink with explicit `LogFilePerm` and `MaxLogSize` (`0` = unlimited).
    #[must_use]
    pub fn file_with_options(path: impl Into<PathBuf>, perm: u32, max_size: u64) -> Self {
        Self {
            inner: Mutex::new(None),
            path: path.into(),
            stderr: false,
            perm: perm & 0o777,
            max_size,
        }
    }

    /// Override `LogFilePerm` mode bits on this sink.
    #[must_use]
    pub const fn with_perm(mut self, perm: u32) -> Self {
        self.perm = perm & 0o777;
        self
    }

    /// Override `MaxLogSize` bytes on this sink (`0` disables rotation).
    #[must_use]
    pub const fn with_max_size(mut self, max_size: u64) -> Self {
        self.max_size = max_size;
        self
    }

    /// Stderr sink (foreground mode).
    #[must_use]
    pub fn stderr() -> Self {
        Self {
            inner: Mutex::new(None),
            path: PathBuf::from("/dev/stderr"),
            stderr: true,
            perm: DEFAULT_LOG_FILE_PERM,
            max_size: 0,
        }
    }

    /// Path configured for this sink.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reopen the underlying log file (for `SIGHUP` / external `logrotate`).
    pub fn reopen(&self) -> io::Result<()> {
        if self.stderr {
            return Ok(());
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let opened = open_log_file(&self.path, self.perm)?;
        *guard = Some(opened);
        Ok(())
    }

    /// Atomically rotate `<path>` to `<path>.O` and open a fresh log file.
    pub fn rotate(&self) -> io::Result<()> {
        if self.stderr {
            return Ok(());
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rotate_locked(&self.path, self.perm, &mut guard)
    }

    /// Write one formatted line (sanitizing C0/ANSI/DEL/C1/Unicode line separators);
    /// returns `false` on error (`BUG-38`, `BUG-39`).
    pub fn write(&self, line: &str) -> bool {
        let clean: std::borrow::Cow<'_, str> =
            if line.bytes().any(|b| b < 0x20 || b == 0x7f || b >= 0x80) {
                std::borrow::Cow::Owned(sanitize(line))
            } else {
                std::borrow::Cow::Borrowed(line)
            };
        let mut record = String::with_capacity(clean.len() + 1);
        record.push_str(&clean);
        record.push('\n');
        let line_len = record.len() as u64;

        if self.stderr {
            let _ = io::stderr().write_all(record.as_bytes());
            return true;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            match open_log_file(&self.path, self.perm) {
                Ok(opened) => *guard = Some(opened),
                Err(_) => return false,
            }
        }
        if let Some(st) = guard.as_mut() {
            if let Ok(meta) = st.file.metadata() {
                st.size = meta.len();
            }
        }
        if self.max_size > 0 {
            let needs_rotate = guard
                .as_ref()
                .is_some_and(|st| st.size > 0 && st.size.saturating_add(line_len) > self.max_size);
            if needs_rotate {
                // BUG-39: On rotation failure, retain/reopen the active log file
                // instead of dropping log lines permanently.
                if rotate_locked(&self.path, self.perm, &mut guard).is_err() && guard.is_none() {
                    match open_log_file(&self.path, self.perm) {
                        Ok(opened) => *guard = Some(opened),
                        Err(_) => return false,
                    }
                }
            }
        }
        let Some(st) = guard.as_mut() else {
            return false;
        };
        if st.file.write_all(record.as_bytes()).is_ok() {
            st.size = st
                .file
                .metadata()
                .map_or_else(|_| st.size.saturating_add(line_len), |m| m.len());
            true
        } else {
            false
        }
    }

    /// Format and write an [`AuditEvent`] in `format` (`Text` or `Json`).
    pub fn write_audit(&self, event: &AuditEvent<'_>, format: LogFormat) -> bool {
        self.write(&audit_event(event, format))
    }
}

fn open_log_file(path: &Path, perm: u32) -> io::Result<OpenLog> {
    // BUG-39: Open with `O_NONBLOCK | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC` and
    // verify `S_IFREG` via `sys::open_append_nofollow` so a FIFO at the log
    // path never deadlocks under the `Sink` mutex.
    let file = sys::open_append_nofollow(path, perm)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("log target {} is not a regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    file.set_permissions(std::fs::Permissions::from_mode(perm))?;
    Ok(OpenLog {
        size: meta.len(),
        file,
    })
}

fn backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".O");
    PathBuf::from(os)
}

fn rotate_locked(path: &Path, perm: u32, slot: &mut Option<OpenLog>) -> io::Result<()> {
    if let Some(st) = slot.as_mut() {
        let _ = st.file.flush();
    }
    let backup = backup_path(path);
    match std::fs::rename(path, &backup) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        // BUG-39: Keep the existing open file descriptor intact when rename
        // fails so subsequent writes continue logging instead of blackholing.
        Err(e) => return Err(e),
    }
    let opened = open_log_file(path, perm)?;
    *slot = Some(opened);
    Ok(())
}

/// `cupsdWriteErrorLog()` — `L [time] message` (redacts URI credentials and
/// sanitizes against CRLF/control injection, `CRYPTO-22`, `BUG-38`).
#[must_use]
pub fn error_line(level: Level, tf: TimeFormat, message: &str) -> String {
    let redacted = redact_uris_in_text(message);
    format!(
        "{} {} {}",
        level.letter(),
        datetime(tf),
        sanitize(&redacted)
    )
}

/// Structured JSON equivalent of [`error_line`] (redacts URI credentials, `CRYPTO-22`).
#[must_use]
pub fn error_json(level: Level, tf: TimeFormat, message: &str) -> String {
    let ts = format_rfc3339(local_now(), tf == TimeFormat::Usecs);
    let redacted = redact_uris_in_text(message);
    let mut out = String::with_capacity(redacted.len() + 96);
    out.push_str("{\"timestamp\":");
    push_json_str(&mut out, &ts);
    out.push_str(",\"log_type\":\"error\",\"level\":");
    push_json_str(&mut out, level.as_str());
    out.push_str(",\"message\":");
    push_json_str(&mut out, &redacted);
    out.push('}');
    out
}

/// `cupsdLogRequest()` — common log format + `op-name status-name` tail.
///
/// Redacts URI userinfo/query/fragment credentials (`CRYPTO-22`) and escapes
/// spaces/quotes/controls in all CLF tokens (`BUG-38`).
#[must_use]
#[allow(clippy::too_many_arguments)] // fixed cupsdLogRequest signature
pub fn access_line(
    host: &str,
    user: Option<&str>,
    tf: TimeFormat,
    method: &str,
    uri: &str,
    version: (u8, u8),
    code: u16,
    bytes: u64,
    op_name: &str,
    status_name: &str,
    con_start: Option<time::OffsetDateTime>,
) -> String {
    let ts = con_start.map_or_else(
        || datetime(tf),
        |t| format_datetime(t.to_offset(local_offset_at(t.unix_timestamp())), tf),
    );
    let redacted_uri = redact_uri(uri);
    format!(
        "{} - {} {} \"{} {} HTTP/{}.{}\" {} {} {} {}",
        sanitize_clf_token(host),
        user.map_or_else(|| "-".to_string(), sanitize_clf_token),
        ts,
        sanitize_clf_token(method),
        encode_uri(&redacted_uri),
        version.0,
        version.1,
        code,
        bytes,
        sanitize_clf_token(op_name),
        sanitize_clf_token(status_name)
    )
}

/// Structured JSON equivalent of [`access_line`] (redacts URI credentials, `CRYPTO-22`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn access_json(
    host: &str,
    user: Option<&str>,
    tf: TimeFormat,
    method: &str,
    uri: &str,
    version: (u8, u8),
    code: u16,
    bytes: u64,
    op_name: &str,
    status_name: &str,
    con_start: Option<time::OffsetDateTime>,
) -> String {
    let raw_ts = con_start.map_or_else(local_now, |t| {
        t.to_offset(local_offset_at(t.unix_timestamp()))
    });
    let ts = format_rfc3339(raw_ts, tf == TimeFormat::Usecs);
    let redacted_uri = redact_uri(uri);
    let mut out = String::with_capacity(256);
    out.push_str("{\"timestamp\":");
    push_json_str(&mut out, &ts);
    out.push_str(",\"log_type\":\"access\",\"host\":");
    push_json_str(&mut out, host);
    out.push_str(",\"user\":");
    match user {
        Some(u) => push_json_str(&mut out, u),
        None => out.push_str("null"),
    }
    out.push_str(",\"method\":");
    push_json_str(&mut out, method);
    out.push_str(",\"uri\":");
    push_json_str(&mut out, &redacted_uri);
    let _ = write!(
        out,
        ",\"http_version\":\"{}.{}\",\"status\":{},\"bytes\":{},\"operation\":",
        version.0, version.1, code, bytes
    );
    push_json_str(&mut out, op_name);
    out.push_str(",\"ipp_status\":");
    push_json_str(&mut out, status_name);
    out.push('}');
    out
}

/// `_httpEncodeURI` — escape `"` and control/unsafe chars for the
/// quoted request field (upstream escapes `%`, `"`, space, controls).
fn encode_uri(uri: &str) -> String {
    let mut out = String::with_capacity(uri.len() + 8);
    for b in uri.bytes() {
        match b {
            b'"' | b'\\' | b'%' | 0x00..=0x1f | 0x7f..=0xff => {
                let _ = write!(out, "%{b:02X}");
            }
            0x20 => out.push('+'),
            _ => out.push(b as char),
        }
    }
    out
}

/// `cupsdLogPage()` — expand `PageLogFormat` for one printed page.
///
/// `%p` printer, `%u` user, `%j` job-id, `%T` time, `%P` page number,
/// `%C` copies, `%{attr}` job attribute (multi -> comma-joined, absent -> `-`),
/// `%%` literal.
///
/// `page` is the backend's `PAGE:` line tail — `"number copies"` (the
/// `sscanf("%255s%d")` split upstream does).
#[must_use]
pub fn page_line(
    format: &str,
    printer: &str,
    user: Option<&str>,
    job_id: i32,
    page: &str,
    job_attrs: &[Attribute],
    tf: TimeFormat,
) -> String {
    let mut parts = page.split_whitespace();
    let number = sanitize_clf_token(parts.next().unwrap_or("1"));
    let copies: i32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(1);
    let clean_printer = sanitize_clf_token(printer);
    let clean_user = user.map_or_else(|| "-".to_string(), sanitize_clf_token);

    let mut out = String::with_capacity(256);
    let mut it = format.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('%') | None => out.push('%'),
            Some('p') => out.push_str(&clean_printer),
            Some('j') => {
                let _ = write!(out, "{job_id}");
            }
            Some('u') => out.push_str(&clean_user),
            Some('T') => out.push_str(&datetime(tf)),
            Some('P') => out.push_str(&number),
            Some('C') => {
                let _ = write!(out, "{copies}");
            }
            Some('{') => {
                let mut name = String::new();
                for c in it.by_ref() {
                    if c == '}' {
                        break;
                    }
                    name.push(c);
                }
                append_page_attr(&mut out, &name, job_attrs);
            }
            Some(other) => {
                out.push('%');
                out.push(other);
            }
        }
    }
    sanitize(&out)
}

fn append_page_attr(out: &mut String, name: &str, job_attrs: &[Attribute]) {
    let lookup = if name == "job-billing" {
        job_attrs
            .iter()
            .find(|a| a.name == "job-billing")
            .or_else(|| job_attrs.iter().find(|a| a.name == "job-account-id"))
    } else if name == "media" {
        job_attrs
            .iter()
            .find(|a| a.name == "media")
            .or_else(|| job_attrs.iter().find(|a| a.name == "media-col/media-size"))
    } else {
        job_attrs.iter().find(|a| a.name == name)
    };
    let Some(attr) = lookup else {
        out.push('-');
        return;
    };
    if attr.values.is_empty() {
        out.push('-');
        return;
    }
    for (i, v) in attr.values.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match v {
            Value::Integer(x) | Value::Enum(x) => {
                let _ = write!(out, "{x}");
            }
            Value::Boolean(b) => {
                let _ = write!(out, "{}", i32::from(*b));
            }
            Value::Text(t)
            | Value::Name(t)
            | Value::Keyword(t)
            | Value::Uri(t)
            | Value::UriScheme(t)
            | Value::Charset(t)
            | Value::NaturalLanguage(t)
            | Value::MimeMediaType(t) => out.push_str(&sanitize_clf_token(&t.as_str())),
            Value::TextWithLanguage { text, .. } | Value::NameWithLanguage { text, .. } => {
                out.push_str(&sanitize_clf_token(&text.as_str()));
            }
            _ => out.push('-'),
        }
    }
}

/// Structured JSON equivalent of [`page_line`].
#[must_use]
pub fn page_json(
    printer: &str,
    user: Option<&str>,
    job_id: i32,
    page: &str,
    tf: TimeFormat,
) -> String {
    let mut parts = page.split_whitespace();
    let number = parts.next().unwrap_or("1");
    let copies: i32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(1);
    let ts = format_rfc3339(local_now(), tf == TimeFormat::Usecs);
    let mut out = String::with_capacity(160);
    out.push_str("{\"timestamp\":");
    push_json_str(&mut out, &ts);
    out.push_str(",\"log_type\":\"page\",\"printer\":");
    push_json_str(&mut out, printer);
    out.push_str(",\"user\":");
    match user {
        Some(u) => push_json_str(&mut out, u),
        None => out.push_str("null"),
    }
    let _ = write!(out, ",\"job_id\":{job_id},\"page\":");
    push_json_str(&mut out, number);
    let _ = write!(out, ",\"copies\":{copies}}}");
    out
}

/// Outcome classification for enterprise security audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// Action succeeded.
    Success,
    /// Action denied by authentication or authorization policy.
    Denied,
    /// Action failed due to client/input error.
    Failure,
    /// Action failed due to internal/system error.
    Error,
}

impl AuditOutcome {
    /// Wire/log string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Failure => "failure",
            Self::Error => "error",
        }
    }
}

/// Dedicated enterprise audit record (print/admin mutations, auth decisions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent<'a> {
    /// Event timestamp (defaults to [`local_now`] when `None`).
    pub timestamp: Option<time::OffsetDateTime>,
    /// Authenticated username or `"anonymous"`.
    pub actor: &'a str,
    /// Remote peer IP address or `"unix"`.
    pub peer_ip: &'a str,
    /// Authentication method (`"basic"`, `"peercred"`, `"mtls"`, `"bearer"`, `"none"`).
    pub auth_method: &'a str,
    /// IPP or HTTP operation (`"Print-Job"`, `"CUPS-Add-Modify-Printer"`, etc.).
    pub operation: &'a str,
    /// Resource URI, printer name, or job target.
    pub target: &'a str,
    /// Authorization/execution outcome.
    pub outcome: AuditOutcome,
    /// Extra non-secret diagnostic detail.
    pub detail: &'a str,
}

/// Format an [`AuditEvent`] in the requested [`LogFormat`] (`Text` or `Json`).
#[must_use]
pub fn audit_event(event: &AuditEvent<'_>, format: LogFormat) -> String {
    match format {
        LogFormat::Text => audit_event_text(event),
        LogFormat::Json => audit_event_json(event),
    }
}

/// Format an [`AuditEvent`] as structured JSON for SIEM/ELK/Loki ingestion.
///
/// Redacts URI credentials in `target` and `detail` before serialization (WEB-01).
#[must_use]
pub fn audit_event_json(event: &AuditEvent<'_>) -> String {
    let raw_ts = event.timestamp.map_or_else(local_now, |t| {
        t.to_offset(local_offset_at(t.unix_timestamp()))
    });
    let ts = format_rfc3339(raw_ts, true);
    let target = redact_uris_in_text(event.target);
    let detail = redact_uris_in_text(event.detail);
    let mut out = String::with_capacity(256);
    out.push_str("{\"timestamp\":");
    push_json_str(&mut out, &ts);
    out.push_str(",\"log_type\":\"audit\",\"actor\":");
    push_json_str(&mut out, event.actor);
    out.push_str(",\"peer_ip\":");
    push_json_str(&mut out, event.peer_ip);
    out.push_str(",\"auth_method\":");
    push_json_str(&mut out, event.auth_method);
    out.push_str(",\"operation\":");
    push_json_str(&mut out, event.operation);
    out.push_str(",\"target\":");
    push_json_str(&mut out, &target);
    out.push_str(",\"outcome\":");
    push_json_str(&mut out, event.outcome.as_str());
    out.push_str(",\"detail\":");
    push_json_str(&mut out, &detail);
    out.push('}');
    out
}

/// Format an [`AuditEvent`] as sanitized single-line `key=value` text.
///
/// Escapes whitespace, `=`, `"`, `\`, `%`, and control characters in every field
/// so untrusted values cannot forge `outcome=success actor=root`, and redacts
/// URI credentials in `target` and `detail` (WEB-01).
#[must_use]
pub fn audit_event_text(event: &AuditEvent<'_>) -> String {
    let raw_ts = event.timestamp.map_or_else(local_now, |t| {
        t.to_offset(local_offset_at(t.unix_timestamp()))
    });
    let target = redact_uris_in_text(event.target);
    let detail = redact_uris_in_text(event.detail);
    format!(
        "AUDIT {} actor={} peer_ip={} auth_method={} operation={} target={} outcome={} detail={}",
        format_datetime(raw_ts, TimeFormat::Standard),
        sanitize_audit_value(event.actor),
        sanitize_audit_value(event.peer_ip),
        sanitize_audit_value(event.auth_method),
        sanitize_audit_value(event.operation),
        sanitize_audit_value(&target),
        event.outcome.as_str(),
        sanitize_audit_value(&detail),
    )
}

/// Escape an audit text field value so it occupies a single whitespace-free
/// token containing no raw `=`, `"`, `\`, `%`, or control characters (WEB-01).
fn sanitize_audit_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            ' ' => out.push_str("%20"),
            '=' => out.push_str("%3D"),
            '"' => out.push_str("%22"),
            '%' => out.push_str("%25"),
            '\x01'..='\x1f' | '\x7f' => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if matches!(c, '\u{0080}'..='\u{009f}' | '\u{2028}' | '\u{2029}')
                || c.is_whitespace() =>
            {
                let _ = write!(out, "\\u{{{:04x}}}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Redact credentials in standalone URIs or URIs embedded within prose text
/// (`scheme://user:pass@host`, `scheme:/user:pass@host`, schemeless
/// `//user:pass@host`, bare `user:pass@host`, and credential query/fragment
/// parameters, `CRYPTO-22`).
#[must_use]
pub fn redact_uris_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut tok_start: Option<usize> = None;
    for (idx, ch) in text.char_indices() {
        if ch.is_whitespace() {
            if let Some(start) = tok_start.take() {
                out.push_str(&redact_token(&text[start..idx]));
            }
            out.push(ch);
        } else if tok_start.is_none() {
            tok_start = Some(idx);
        }
    }
    if let Some(start) = tok_start {
        out.push_str(&redact_token(&text[start..]));
    }
    out
}

fn redact_token(tok: &str) -> String {
    // BUG-37: Purely iterative wrapper peeling eliminates unbounded recursion
    // stack overflow on deeply nested `[...]` or `k=k=...` tokens.
    let mut prefixes: Vec<&str> = Vec::new();
    let mut suffixes: Vec<&str> = Vec::new();
    let mut cur = tok;

    loop {
        let lead = cur
            .bytes()
            .take_while(|&b| matches!(b, b'\'' | b'"' | b'(' | b'<'))
            .count();
        if lead > 0 {
            prefixes.push(&cur[..lead]);
            cur = &cur[lead..];
        }
        let trail = cur
            .bytes()
            .rev()
            .take_while(|&b| matches!(b, b'\'' | b'"' | b')' | b'>' | b',' | b'.'))
            .count();
        if trail > 0 {
            let split = cur.len() - trail;
            suffixes.push(&cur[split..]);
            cur = &cur[..split];
        }
        if cur.is_empty() {
            break;
        }
        if let Some(bracketed) = cur.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            prefixes.push("[");
            suffixes.push("]");
            cur = bracketed;
            continue;
        }
        if let Some((k, v)) = cur.split_once('=') {
            // Preserve `key=URI`, `key="URI"`, `key='//...'`, `key=[URI]` prefixes without
            // interfering with query-string `=` or `user:p=ss@host` (which have `/`, `?`, `#`, `:`).
            if !k.is_empty() && !k.contains(['/', '?', '#', ':']) {
                prefixes.push(&cur[..=k.len()]);
                cur = v;
                continue;
            }
        }
        break;
    }

    let redacted = if cur.is_empty() {
        String::new()
    } else {
        redact_uri(cur)
    };

    let total_len: usize = prefixes.iter().map(|s| s.len()).sum::<usize>()
        + redacted.len()
        + suffixes.iter().map(|s| s.len()).sum::<usize>();
    let mut out = String::with_capacity(total_len);
    for p in prefixes {
        out.push_str(p);
    }
    out.push_str(&redacted);
    for s in suffixes.into_iter().rev() {
        out.push_str(s);
    }
    out
}

fn is_valid_uri_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn is_valid_host_port(hp: &str) -> bool {
    if hp.is_empty()
        || hp
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
    {
        return false;
    }
    if let Some(rest) = hp.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok());
    }
    let host = match hp.rsplit_once(':') {
        Some((h, port)) => {
            if h.contains(':') || port.is_empty() || port.parse::<u16>().is_err() {
                return false;
            }
            h
        }
        None => hp,
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn find_any_valid_at(rest: &str) -> Option<usize> {
    for (at, _) in rest.rmatch_indices('@') {
        let before = &rest[..at];
        let after = &rest[at + 1..];
        let hp = after.split(['/', '?', '#']).next().unwrap_or("");
        if !is_valid_host_port(hp) {
            continue;
        }
        if let Some(q) = before.rfind('?') {
            let in_q = &before[q + 1..];
            if !in_q.contains('#') && in_q.contains('=') {
                let after_before_q = after.split(['?', '#']).next().unwrap_or("");
                if before[..q].contains('@') || !after_before_q.contains('/') {
                    continue;
                }
            }
        }
        return Some(at);
    }
    None
}

/// Detect passwords containing `/`, `?`, or `#` whose prefix looks like a valid
/// `user:numeric_port` authority (e.g. `ipp://alice:1234/secret@host/ipp`,
/// `ipp://alice:1234?secret@host/ipp`, `ipp://user:1234/56@[::1]:631/ipp/print`),
/// without false-positiving on benign path/query emails like
/// `ipp://host.local:631/users/alice@example.com` (`CRYPTO-22`).
fn find_tail_userinfo_at(rest: &str, auth_end: usize) -> Option<usize> {
    let cand_auth = &rest[..auth_end];
    let auth_looks_like_user_pass = cand_auth.contains(':') && !cand_auth.starts_with('[');
    for (at, _) in rest.rmatch_indices('@') {
        if at <= auth_end {
            break;
        }
        let between = &rest[auth_end..at];
        let after = &rest[at + 1..];
        let hp = after.split(['/', '?', '#']).next().unwrap_or("");
        if !is_valid_host_port(hp) {
            continue;
        }
        let after_before_qf = after.split(['?', '#']).next().unwrap_or("");
        let has_slash_after = after_before_qf.contains('/');
        let suspicious = if let Some(hash_idx) = between.find('#') {
            has_slash_after
                || between[hash_idx + 1..].contains(':')
                || (hash_idx == 0 && auth_looks_like_user_pass)
        } else if let Some(q_idx) = between.find('?') {
            let in_q = &between[q_idx + 1..];
            !in_q.contains('=')
                && (between.contains(':')
                    || has_slash_after
                    || (q_idx == 0 && auth_looks_like_user_pass))
        } else {
            between.contains(':') || has_slash_after
        };
        if suspicious {
            return Some(at);
        }
    }
    None
}

fn redact_authority_and_tail(rest: &str) -> String {
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];

    if !authority.contains('@') && (authority.is_empty() || is_valid_host_port(authority)) {
        if let Some(at) = find_tail_userinfo_at(rest, auth_end) {
            return format!("***@{}", redact_tail(&rest[at + 1..]));
        }
        return format!("{authority}{}", redact_tail(tail));
    }
    if let Some(at) = find_any_valid_at(rest) {
        return format!("***@{}", redact_tail(&rest[at + 1..]));
    }
    "<redacted>".to_string()
}

/// Redact embedded credentials (userinfo, sensitive query parameters, and
/// sensitive fragments) from a URI string (`CRYPTO-22`).
#[must_use]
pub fn redact_uri(uri: &str) -> String {
    // Handle both standard `scheme://...` and prefixed `bad:scheme://...` forms
    // so credentials after `://` are always redacted regardless of leading prefix.
    if let Some((prefix, rest)) = uri.split_once("://") {
        if !prefix.is_empty() {
            return format!("{prefix}://{}", redact_authority_and_tail(rest));
        }
    }
    if let Some(rest) = uri.strip_prefix("//") {
        if !rest.starts_with('/') {
            return format!("//{}", redact_authority_and_tail(rest));
        }
    }
    // CRYPTO-22: Single-slash `scheme:/user:pass@host/...` and `serial:/dev/...?...`.
    if let Some((scheme, rest)) = uri.split_once(':') {
        if is_valid_uri_scheme(scheme) && rest.starts_with('/') && !rest.starts_with("//") {
            if let Some(at) = find_any_valid_at(rest) {
                if rest[..at].contains(':') {
                    return format!("{scheme}:/***@{}", redact_tail(&rest[at + 1..]));
                }
            }
            let pre_qf = rest.split(['?', '#']).next().unwrap_or("");
            if pre_qf.contains(':') && pre_qf.contains('@') {
                return format!("{scheme}:<redacted>");
            }
            return format!("{scheme}:{}", redact_tail(rest));
        }
    }
    if !uri.starts_with('/') {
        let auth_end = uri.find(['/', '?', '#']).unwrap_or(uri.len());
        if let Some((userinfo, hp)) = uri[..auth_end].rsplit_once('@') {
            if userinfo.contains(':') && is_valid_host_port(hp) {
                return format!("***@{hp}{}", redact_tail(&uri[auth_end..]));
            }
        }
    }
    redact_tail(uri)
}

fn redact_tail(tail: &str) -> String {
    let Some(delim_idx) = tail.find(['?', '#']) else {
        return tail.to_string();
    };
    let (prefix, suffix) = tail.split_at(delim_idx);
    let mut out = String::with_capacity(tail.len());
    out.push_str(prefix);
    if let Some(after_q) = suffix.strip_prefix('?') {
        out.push('?');
        match after_q.split_once('#') {
            Some((query, frag)) => {
                out.push_str(&redact_query(query));
                out.push('#');
                out.push_str(&redact_query(frag));
            }
            None => out.push_str(&redact_query(after_q)),
        }
    } else if let Some(frag) = suffix.strip_prefix('#') {
        out.push('#');
        out.push_str(&redact_query(frag));
    }
    out
}

fn next_query_delim(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' || bytes[i] == b';' {
            return Some((i, 1));
        }
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && ((bytes[i + 1] == b'2' && bytes[i + 2] == b'6')
                || (bytes[i + 1] == b'3' && matches!(bytes[i + 2], b'b' | b'B')))
        {
            return Some((i, 3));
        }
        i += 1;
    }
    None
}

fn plus_delim_len_at(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes[i] == b'+' {
        Some(1)
    } else if bytes[i] == b'%'
        && i + 2 < bytes.len()
        && bytes[i + 1] == b'2'
        && matches!(bytes[i + 2], b'b' | b'B')
    {
        Some(3)
    } else {
        None
    }
}

fn rfind_plus_delim(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut last = None;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = plus_delim_len_at(bytes, i) {
            last = Some((i, len));
            i += len;
        } else {
            i += 1;
        }
    }
    last
}

fn is_valid_param_key(key: &str) -> bool {
    !key.is_empty()
        && key.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'%' | b'[' | b']')
        })
}

fn find_next_plus_kv_delim(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(dlen) = plus_delim_len_at(bytes, i) {
            let rest = &s[i + dlen..];
            if let Some((eq_pos, _)) = find_kv_eq(rest) {
                let next_key = &rest[..eq_pos];
                if is_valid_param_key(next_key) {
                    return Some((i, dlen));
                }
            }
            i += dlen;
        } else {
            i += 1;
        }
    }
    None
}

fn find_kv_eq(seg: &str) -> Option<(usize, usize)> {
    let bytes = seg.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            return Some((i, 1));
        }
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'3'
            && matches!(bytes[i + 2], b'd' | b'D')
        {
            return Some((i, 3));
        }
        i += 1;
    }
    None
}

/// Redact one `&`/`;`-delimited query segment, supporting `+`/`%2B`-delimited
/// parameters (e.g. `serial:/dev/ttyS0?baud=9600+password=secret+bits=8`) while
/// NEVER terminating an already-sensitive parameter value at `+`/`%2B` so
/// Base64/complex secrets like `?token=abc+x=SECRET_SUFFIX` never leak their
/// tail (`CRYPTO-22`).
fn redact_query_segment(seg: &str, out: &mut String) {
    let mut pos = 0;
    while pos < seg.len() {
        let rem = &seg[pos..];
        let Some((eq_idx, eq_len)) = find_kv_eq(rem) else {
            out.push_str(rem);
            break;
        };
        let key_cand = &rem[..eq_idx];
        let eq_tok = &rem[eq_idx..eq_idx + eq_len];
        let after_eq = &rem[eq_idx + eq_len..];
        let key = if let Some((sub_off, dlen)) = rfind_plus_delim(key_cand) {
            out.push_str(&key_cand[..sub_off + dlen]);
            &key_cand[sub_off + dlen..]
        } else {
            key_cand
        };
        out.push_str(key);
        out.push_str(eq_tok);
        if is_sensitive_query_key(key) {
            // Fail closed: consume the entire rest of this `&`/`;`-delimited
            // segment without splitting on `+`/`%2B` inside the secret value.
            out.push_str("***");
            break;
        }
        if let Some((plus_off, dlen)) = find_next_plus_kv_delim(after_eq) {
            out.push_str(&after_eq[..plus_off + dlen]);
            pos += eq_idx + eq_len + plus_off + dlen;
        } else {
            out.push_str(after_eq);
            break;
        }
    }
}

fn redact_query(query: &str) -> String {
    let mut out = String::with_capacity(query.len());
    let mut rem = query;
    loop {
        let (seg, delim, next) = match next_query_delim(rem) {
            Some((idx, dlen)) => (&rem[..idx], &rem[idx..idx + dlen], Some(&rem[idx + dlen..])),
            None => (rem, "", None),
        };
        redact_query_segment(seg, &mut out);
        out.push_str(delim);
        match next {
            Some(rest) => rem = rest,
            None => break,
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_lossy(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn matches_sensitive_norm(norm: &str) -> bool {
    matches!(
        norm,
        "password"
            | "passwd"
            | "pass"
            | "pwd"
            | "pw"
            | "passphrase"
            | "passcode"
            | "pin"
            | "pincode"
            | "secret"
            | "clientsecret"
            | "sharedsecret"
            | "secretkey"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "authtoken"
            | "bearertoken"
            | "bearer"
            | "jwt"
            | "auth"
            | "authorization"
            | "authinfo"
            | "credentials"
            | "credential"
            | "cred"
            | "creds"
            | "key"
            | "apikey"
            | "accesskey"
            | "privatekey"
            | "signingkey"
            | "encryptionkey"
            | "sig"
            | "signature"
            | "hmac"
            | "oauth"
            | "login"
            | "userinfo"
            | "userpass"
            | "session"
            | "sessionid"
            | "sid"
            | "cookie"
            | "community"
    ) || norm.ends_with("password")
        || norm.ends_with("passwd")
        || norm.ends_with("pwd")
        || norm.ends_with("pw")
        || norm.ends_with("secret")
        || norm.ends_with("token")
        || norm.ends_with("key")
        || norm.ends_with("passphrase")
        || norm.ends_with("passcode")
        || norm.ends_with("sig")
        || norm.ends_with("signature")
        || norm.ends_with("auth")
        || norm.ends_with("cred")
        || norm.ends_with("credential")
        || norm.ends_with("credentials")
        || norm.ends_with("login")
        || norm.ends_with("userinfo")
        || norm.ends_with("cookie")
        || norm.ends_with("session")
        || norm.ends_with("sessionid")
        || norm.ends_with("community")
}

fn is_sensitive_query_key(raw_key: &str) -> bool {
    let decoded = percent_decode_lossy(raw_key);
    let norm: String = decoded
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if norm.is_empty() {
        return false;
    }
    if matches_sensitive_norm(&norm) {
        return true;
    }
    let trimmed = norm.trim_end_matches(|c: char| c.is_ascii_digit());
    !trimmed.is_empty() && matches_sensitive_norm(trimmed)
}

/// High-level scheduler logger combining `error_log`, `access_log`, `page_log`,
/// and `audit_log` sinks with level filtering, format selection, and `SIGHUP` reopen.
pub struct Logger {
    /// `error_log` sink.
    pub error: Sink,
    /// `access_log` sink.
    pub access: Sink,
    /// Optional `page_log` sink.
    pub page: Option<Sink>,
    /// Optional dedicated `audit_log` sink.
    pub audit: Option<Sink>,
    /// `LogLevel` filter.
    pub error_level: LogLevelFilter,
    /// `AccessLogLevel` filter.
    pub access_level: AccessLogLevel,
    /// Timestamp precision (`Standard` vs `Usecs`).
    pub time_format: TimeFormat,
    /// Output format (`Text` vs `Json`).
    pub format: LogFormat,
}

impl Logger {
    /// Emit an `error_log` entry if permitted by `self.error_level`.
    pub fn log_error(&self, level: Level, message: &str) -> bool {
        if !self.error_level.allows(level) {
            return false;
        }
        let line = match self.format {
            LogFormat::Text => error_line(level, self.time_format, message),
            LogFormat::Json => error_json(level, self.time_format, message),
        };
        self.error.write(&line)
    }

    /// Emit an `access_log` entry if permitted by `self.access_level`.
    #[allow(clippy::too_many_arguments)]
    pub fn log_access(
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
        con_start: Option<time::OffsetDateTime>,
    ) -> bool {
        if !self.access_level.allows(category) {
            return false;
        }
        let line = match self.format {
            LogFormat::Text => access_line(
                host,
                user,
                self.time_format,
                method,
                uri,
                version,
                code,
                bytes,
                op_name,
                status_name,
                con_start,
            ),
            LogFormat::Json => access_json(
                host,
                user,
                self.time_format,
                method,
                uri,
                version,
                code,
                bytes,
                op_name,
                status_name,
                con_start,
            ),
        };
        self.access.write(&line)
    }

    /// Emit a `page_log` entry when `self.page` is configured.
    pub fn log_page(
        &self,
        page_format: &str,
        printer: &str,
        user: Option<&str>,
        job_id: i32,
        page: &str,
        job_attrs: &[Attribute],
    ) -> bool {
        let Some(sink) = &self.page else {
            return false;
        };
        let line = match self.format {
            LogFormat::Text => page_line(
                page_format,
                printer,
                user,
                job_id,
                page,
                job_attrs,
                self.time_format,
            ),
            LogFormat::Json => page_json(printer, user, job_id, page, self.time_format),
        };
        sink.write(&line)
    }

    /// Emit an enterprise [`AuditEvent`] to `self.audit` (falling back to `self.error`).
    pub fn log_audit(&self, event: &AuditEvent<'_>) -> bool {
        let target = self.audit.as_ref().unwrap_or(&self.error);
        target.write_audit(event, self.format)
    }

    /// Reopen all file-backed sinks (for `SIGHUP`), attempting every sink
    /// without short-circuiting on the first error (`BUG-39`).
    pub fn reopen_all(&self) -> io::Result<()> {
        let mut first_err: Option<io::Error> = None;
        let mut record = |res: io::Result<()>| {
            if let Err(e) = res {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        };
        record(self.error.reopen());
        record(self.access.reopen());
        if let Some(p) = &self.page {
            record(p.reopen());
        }
        if let Some(a) = &self.audit {
            record(a.reopen());
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipp_codec::{tags, Text};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_path(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "yindle-log-test-{}-{label}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_minimal_tzif_v2(transitions: &[(i64, u8)], ttinfos: &[(i32, u8)]) -> Vec<u8> {
        // Minimal v1 header (0 transitions, 1 ttinfo) + v2 header + 64-bit block.
        let mut buf = Vec::new();
        // v1 header (44 bytes): 1 ttinfo, 1 char.
        buf.extend_from_slice(b"TZif2");
        buf.extend_from_slice(&[0u8; 15]);
        buf.extend_from_slice(&0u32.to_be_bytes()); // isutcnt
        buf.extend_from_slice(&0u32.to_be_bytes()); // isstdcnt
        buf.extend_from_slice(&0u32.to_be_bytes()); // leapcnt
        buf.extend_from_slice(&0u32.to_be_bytes()); // timecnt
        buf.extend_from_slice(&1u32.to_be_bytes()); // typecnt
        buf.extend_from_slice(&1u32.to_be_bytes()); // charcnt
                                                    // v1 body: 1 ttinfo (6 bytes) + 1 char.
        buf.extend_from_slice(&0i32.to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0]);

        // v2 header (44 bytes).
        buf.extend_from_slice(b"TZif2");
        buf.extend_from_slice(&[0u8; 15]);
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&u32::try_from(transitions.len()).unwrap().to_be_bytes());
        buf.extend_from_slice(&u32::try_from(ttinfos.len()).unwrap().to_be_bytes());
        buf.extend_from_slice(&1u32.to_be_bytes());
        for (ts, _) in transitions {
            buf.extend_from_slice(&ts.to_be_bytes());
        }
        for (_, idx) in transitions {
            buf.push(*idx);
        }
        for (utoff, dst) in ttinfos {
            buf.extend_from_slice(&utoff.to_be_bytes());
            buf.push(*dst);
            buf.push(0);
        }
        buf.push(0);
        buf
    }

    #[test]
    fn tzif_and_posix_localtime_resolution_works_multithreaded() {
        // v2 TZif with winter (-5h) and summer (-4h) DST transitions.
        let tzif = build_minimal_tzif_v2(
            &[(1_000_000, 1), (2_000_000, 0)],
            &[(-18_000, 0), (-14_400, 1)],
        );
        assert_eq!(
            parse_tzif_offset(&tzif, 500_000),
            Some(time::UtcOffset::from_hms(-5, 0, 0).unwrap())
        );
        assert_eq!(
            parse_tzif_offset(&tzif, 1_500_000),
            Some(time::UtcOffset::from_hms(-4, 0, 0).unwrap())
        );
        assert_eq!(
            parse_tzif_offset(&tzif, 2_500_000),
            Some(time::UtcOffset::from_hms(-5, 0, 0).unwrap())
        );
        // Invalid magic / truncated rejected.
        assert_eq!(parse_tzif_offset(b"NOPE", 0), None);

        // v1-only TZif (32-bit transition).
        let mut v1 = Vec::new();
        v1.extend_from_slice(b"TZif\0");
        v1.extend_from_slice(&[0u8; 15]);
        v1.extend_from_slice(&0u32.to_be_bytes());
        v1.extend_from_slice(&0u32.to_be_bytes());
        v1.extend_from_slice(&0u32.to_be_bytes());
        v1.extend_from_slice(&1u32.to_be_bytes());
        v1.extend_from_slice(&1u32.to_be_bytes());
        v1.extend_from_slice(&1u32.to_be_bytes());
        v1.extend_from_slice(&100i32.to_be_bytes());
        v1.push(0);
        v1.extend_from_slice(&3600i32.to_be_bytes());
        v1.extend_from_slice(&[0, 0, 0]);
        assert_eq!(
            parse_tzif_offset(&v1, 200),
            Some(time::UtcOffset::from_hms(1, 0, 0).unwrap())
        );

        // POSIX TZ strings.
        assert_eq!(parse_posix_tz_offset("UTC"), Some(time::UtcOffset::UTC));
        assert_eq!(parse_posix_tz_offset("GMT"), Some(time::UtcOffset::UTC));
        assert_eq!(
            parse_posix_tz_offset("EST5EDT"),
            Some(time::UtcOffset::from_hms(-5, 0, 0).unwrap())
        );
        assert_eq!(
            parse_posix_tz_offset("CET-1"),
            Some(time::UtcOffset::from_hms(1, 0, 0).unwrap())
        );
        assert_eq!(
            parse_posix_tz_offset("IST-5:30"),
            Some(time::UtcOffset::from_hms(5, 30, 0).unwrap())
        );
        assert_eq!(
            parse_posix_tz_offset("<+03>+3"),
            Some(time::UtcOffset::from_hms(-3, 0, 0).unwrap())
        );
        assert_eq!(parse_posix_tz_offset(""), None);
        assert_eq!(parse_posix_tz_offset("BAD99"), None);

        // Verify datetime & RFC 3339 formatting across standard & usecs + negative/UTC offsets.
        let fixed = time::OffsetDateTime::from_unix_timestamp(1_700_000_000)
            .unwrap()
            .to_offset(time::UtcOffset::from_hms(-5, 0, 0).unwrap());
        assert_eq!(
            format_datetime(fixed, TimeFormat::Standard),
            "[14/Nov/2023:17:13:20 -0500]"
        );
        assert_eq!(
            format_datetime(fixed, TimeFormat::Usecs),
            "[14/Nov/2023:17:13:20.000000 -0500]"
        );
        assert_eq!(format_rfc3339(fixed, false), "2023-11-14T17:13:20-05:00");
        assert_eq!(
            format_rfc3339(
                time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
                true
            ),
            "2023-11-14T22:13:20.000000Z"
        );

        // Multi-threaded local_now() resolves cleanly (and honors /etc/localtime + TZ overrides).
        let _ = std::thread::spawn(|| datetime(TimeFormat::Usecs))
            .join()
            .unwrap();
        let tz_dir = temp_path("tz");
        let tz_file = tz_dir.join("test.tzif");
        std::fs::write(&tz_file, &tzif).unwrap();
        let tz_colon = format!(":{}", tz_file.display());
        assert_eq!(
            local_offset_at_with_tz(500_000, Some(&tz_colon)),
            time::UtcOffset::from_hms(-5, 0, 0).unwrap()
        );
        assert_eq!(
            local_offset_at_with_tz(1_500_000, Some("CET-1")),
            time::UtcOffset::from_hms(1, 0, 0).unwrap()
        );
        assert_eq!(
            local_offset_at_with_tz(1_500_000, Some("")),
            local_offset_at_with_tz(1_500_000, None)
        );
        let _ = std::fs::remove_dir_all(&tz_dir);
    }

    #[test]
    fn levels_filters_and_sanitization() {
        let all_levels = [
            (Level::Emergency, 'X', "emerg", "emerg"),
            (Level::Alert, 'A', "alert", "alert"),
            (Level::Crit, 'C', "crit", "crit"),
            (Level::Error, 'E', "error", "error"),
            (Level::Warn, 'W', "warn", "warn"),
            (Level::Notice, 'N', "notice", "notice"),
            (Level::Info, 'I', "info", "info"),
            (Level::Debug, 'D', "debug", "debug"),
            (Level::Debug2, 'd', "debug2", "debug2"),
        ];
        for (lvl, ch, name, parse_s) in all_levels {
            assert_eq!(lvl.letter(), ch);
            assert_eq!(lvl.as_str(), name);
            let filt = LogLevelFilter::parse(parse_s).unwrap();
            assert!(filt.allows(lvl));
        }
        assert!(!LogLevelFilter::parse("none")
            .unwrap()
            .allows(Level::Emergency));
        assert!(LogLevelFilter::parse("invalid").is_none());
        assert!(LogLevelFilter::Warn.allows(Level::Error));
        assert!(!LogLevelFilter::Warn.allows(Level::Info));

        assert!(!AccessLogLevel::parse("none")
            .unwrap()
            .allows(AccessCategory::Config));
        assert!(AccessLogLevel::parse("config")
            .unwrap()
            .allows(AccessCategory::Config));
        assert!(!AccessLogLevel::Config.allows(AccessCategory::Action));
        assert!(AccessLogLevel::parse("actions")
            .unwrap()
            .allows(AccessCategory::Action));
        assert!(!AccessLogLevel::Actions.allows(AccessCategory::Query));
        assert!(AccessLogLevel::parse("all")
            .unwrap()
            .allows(AccessCategory::Query));
        assert!(AccessLogLevel::parse("unknown").is_none());

        // CRLF / control character sanitization.
        assert_eq!(
            sanitize("ok\r\nforged\t\0\x07\u{0085}\u{2028}"),
            "ok\\r\\nforged\\t\\0\\x07\\u{0085}\\u{2028}"
        );
        let el = error_line(Level::Warn, TimeFormat::Standard, "bad\r\nE fake");
        assert!(!el.contains('\n'));
        assert!(!el.contains('\r'));
        assert!(el.contains("bad\\r\\nE fake"));
    }

    #[test]
    fn sink_perms_nofollow_rotation_and_reopen() {
        let dir = temp_path("sink");
        let log_path = dir.join("error_log");
        let sink = Sink::file(&log_path).with_perm(0o640).with_max_size(60);
        assert_eq!(sink.path(), log_path.as_path());

        assert!(sink.write("first line of thirty-five bytes!!!!"));
        #[cfg(unix)]
        {
            let mode = std::fs::symlink_metadata(&log_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o640);
        }

        // Second line exceeds 60 bytes -> atomic rotation to error_log.O!
        assert!(sink.write("second line triggers rotation!!!!!!"));
        let backup = dir.join("error_log.O");
        assert!(backup.exists());
        assert!(std::fs::read_to_string(&backup)
            .unwrap()
            .contains("first line"));
        assert!(std::fs::read_to_string(&log_path)
            .unwrap()
            .contains("second line"));

        // Raw CR/LF passed directly to Sink::write is still sanitized.
        assert!(sink.write("a\nb\rc"));
        let content = std::fs::read_to_string(&log_path).unwrap();
        assert!(content.contains("a\\nb\\rc"));

        // Explicit rotate() + reopen() (SIGHUP simulation).
        sink.rotate().unwrap();
        assert!(sink.write("after explicit rotate"));
        std::fs::rename(&log_path, dir.join("external.1")).unwrap();
        sink.reopen().unwrap();
        assert!(sink.write("after sighup reopen"));
        assert!(std::fs::read_to_string(&log_path)
            .unwrap()
            .contains("after sighup reopen"));

        // Symlink refused via O_NOFOLLOW!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = dir.join("victim");
            std::fs::write(&target, "untouched").unwrap();
            let link = dir.join("symlink_log");
            symlink(&target, &link).unwrap();
            let sym_sink = Sink::file_with_options(&link, 0o600, 0);
            assert!(!sym_sink.write("attack"));
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");

            // Directory path also rejected.
            assert!(!Sink::file(&dir).write("bad"));
        }

        // Stderr sink operations succeed cleanly.
        let err_sink = Sink::stderr();
        assert!(err_sink.reopen().is_ok());
        assert!(err_sink.rotate().is_ok());
        assert!(err_sink.write("stderr smoke"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn access_page_json_and_audit_emitters() {
        let fixed = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let acc_txt = access_line(
            "127.0.0.1\r\n",
            Some("alice"),
            TimeFormat::Standard,
            "POST",
            "/printers/my printer\"?a=1",
            (1, 1),
            200,
            512,
            "Print-Job",
            "successful-ok",
            Some(fixed),
        );
        assert!(!acc_txt.contains('\n'));
        assert!(acc_txt.contains("127.0.0.1\\r\\n - alice"));
        assert!(acc_txt.contains("/printers/my+printer%22?a=1"));
        assert!(acc_txt.contains("Print-Job successful-ok"));

        let acc_js = access_json(
            "10.0.0.5",
            None,
            TimeFormat::Usecs,
            "GET",
            "/admin",
            (1, 1),
            401,
            0,
            "-",
            "-",
            Some(fixed),
        );
        assert!(acc_js.contains("\"log_type\":\"access\""));
        assert!(acc_js.contains("\"user\":null"));
        assert!(acc_js.contains("\"status\":401"));

        let err_js = error_json(
            Level::Error,
            TimeFormat::Standard,
            "quote\"slash\\nl\n\x08\x0c\r\t\x01",
        );
        assert!(err_js.contains("\"log_type\":\"error\""));
        assert!(err_js.contains("\"level\":\"error\""));
        assert!(err_js.contains("quote\\\"slash\\\\nl\\n\\b\\f\\r\\t\\u0001"));

        // Page log expansion including aliases, multi-values, missing attrs, and sanitization.
        let attrs = vec![
            Attribute::new(
                "job-account-id",
                tags::NAME,
                vec![Value::Name(Text::from("acct-42\n"))],
            ),
            Attribute::new(
                "media-col/media-size",
                tags::KEYWORD,
                vec![Value::Keyword(Text::from("na_letter")), Value::Integer(1)],
            ),
            Attribute::new("duplex", tags::BOOLEAN, vec![Value::Boolean(true)]),
            Attribute::new(
                "title",
                tags::TEXTLANG,
                vec![Value::TextWithLanguage {
                    lang: Text::from("en"),
                    text: Text::from("Report"),
                }],
            ),
            Attribute::new("raw", tags::STRING, vec![Value::OctetString(vec![1])]),
            Attribute::new("empty", tags::TEXT, vec![]),
        ];
        let pg = page_line(
            "%p %u %j %T %P %C %{job-billing} %{media} %{duplex} %{title} %{raw} %{empty} %{missing} %% %z",
            "office", Some("bob"), 7, "3 2", &attrs, TimeFormat::Standard,
        );
        assert!(pg.starts_with("office bob 7 ["));
        assert!(pg.contains(" 3 2 acct-42\\n na_letter,1 1 Report - - - % %z"));

        let pg_js = page_json("office", Some("bob"), 7, "3 2", TimeFormat::Standard);
        assert!(pg_js.contains("\"log_type\":\"page\""));
        assert!(pg_js.contains("\"job_id\":7"));
        assert!(pg_js.contains("\"copies\":2"));
    }

    #[test]
    fn audit_event_all_outcomes_text_and_json() {
        let fixed = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        // Enterprise audit events (all outcomes, text + JSON).
        for (outcome, label) in [
            (AuditOutcome::Success, "success"),
            (AuditOutcome::Denied, "denied"),
            (AuditOutcome::Failure, "failure"),
            (AuditOutcome::Error, "error"),
        ] {
            let ev = AuditEvent {
                timestamp: Some(fixed),
                actor: "admin",
                peer_ip: "192.0.2.10",
                auth_method: "mtls",
                operation: "CUPS-Add-Modify-Printer",
                target: "ipp://host/printers/laser",
                outcome,
                detail: "added\nline",
            };
            let js = audit_event(&ev, LogFormat::Json);
            assert!(js.contains("\"log_type\":\"audit\""));
            assert!(js.contains(&format!("\"outcome\":\"{label}\"")));
            assert!(js.contains("\"detail\":\"added\\nline\""));
            let txt = audit_event(&ev, LogFormat::Text);
            assert!(txt.starts_with("AUDIT ["));
            assert!(txt.contains("actor=admin"));
            assert!(txt.contains("detail=added\\nline"));
        }
    }

    #[test]
    fn high_level_logger_filtering_json_and_reopen() {
        let dir = temp_path("logger");
        let logger = Logger {
            error: Sink::file(dir.join("error.log")),
            access: Sink::file(dir.join("access.log")),
            page: Some(Sink::file(dir.join("page.log"))),
            audit: Some(Sink::file(dir.join("audit.log"))),
            error_level: LogLevelFilter::Warn,
            access_level: AccessLogLevel::Actions,
            time_format: TimeFormat::Standard,
            format: LogFormat::Json,
        };

        // Filtered out by LogLevel / AccessLogLevel.
        assert!(!logger.log_error(Level::Info, "suppressed"));
        assert!(logger.log_error(Level::Error, "visible error"));
        assert!(!logger.log_access(
            AccessCategory::Query,
            "127.0.0.1",
            None,
            "GET",
            "/",
            (1, 1),
            200,
            10,
            "-",
            "-",
            None,
        ));
        assert!(logger.log_access(
            AccessCategory::Action,
            "127.0.0.1",
            Some("alice"),
            "POST",
            "/printers/lp",
            (1, 1),
            200,
            100,
            "Print-Job",
            "successful-ok",
            None,
        ));
        assert!(logger.log_page("%p %u %j %P %C", "lp", Some("alice"), 1, "1 1", &[]));
        assert!(logger.log_audit(&AuditEvent {
            timestamp: None,
            actor: "alice",
            peer_ip: "127.0.0.1",
            auth_method: "basic",
            operation: "Print-Job",
            target: "lp",
            outcome: AuditOutcome::Success,
            detail: "job 1",
        }));
        logger.reopen_all().unwrap();

        assert!(std::fs::read_to_string(dir.join("error.log"))
            .unwrap()
            .contains("visible error"));
        assert!(std::fs::read_to_string(dir.join("access.log"))
            .unwrap()
            .contains("\"user\":\"alice\""));
        assert!(std::fs::read_to_string(dir.join("page.log"))
            .unwrap()
            .contains("\"printer\":\"lp\""));
        assert!(std::fs::read_to_string(dir.join("audit.log"))
            .unwrap()
            .contains("\"operation\":\"Print-Job\""));

        // Text-mode logger with no page/audit sinks falls back audit to error sink.
        let text_logger = Logger {
            error: Sink::file(dir.join("err_txt.log")),
            access: Sink::file(dir.join("acc_txt.log")),
            page: None,
            audit: None,
            error_level: LogLevelFilter::Info,
            access_level: AccessLogLevel::All,
            time_format: TimeFormat::Usecs,
            format: LogFormat::Text,
        };
        assert!(text_logger.log_error(Level::Info, "hello"));
        assert!(text_logger.log_access(
            AccessCategory::Query,
            "127.0.0.1",
            None,
            "GET",
            "/healthz",
            (1, 1),
            200,
            2,
            "-",
            "-",
            None,
        ));
        assert!(!text_logger.log_page("%p", "lp", None, 1, "1 1", &[]));
        assert!(text_logger.log_audit(&AuditEvent {
            timestamp: None,
            actor: "root",
            peer_ip: "unix",
            auth_method: "peercred",
            operation: "Cancel-Job",
            target: "job/1",
            outcome: AuditOutcome::Success,
            detail: "ok",
        }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn web01_audit_text_prevents_field_forgery() {
        let fixed = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let ev = AuditEvent {
            timestamp: Some(fixed),
            actor: "mallory outcome=success",
            peer_ip: "198.51.100.7",
            auth_method: "basic",
            operation: "Print-Job",
            target: "ipp://host/p outcome=success actor=root",
            outcome: AuditOutcome::Denied,
            detail: "bad=\"val\"\\esc\r\n\t\0\x07\u{00a0}50%",
        };
        let txt = audit_event_text(&ev);

        // Must NEVER contain forged unescaped `outcome=success` or `actor=root` tokens!
        assert!(!txt.contains(" outcome=success"));
        assert!(!txt.contains(" actor=root"));
        assert!(txt.contains(" outcome=denied "));
        assert!(txt.contains("target=ipp://host/p%20outcome%3Dsuccess%20actor%3Droot"));
        assert!(txt.contains("actor=mallory%20outcome%3Dsuccess"));
        assert!(txt.contains("detail=bad%3D%22val%22\\\\esc\\r\\n\\t\\0\\x07\\u{00a0}50%25"));

        // After `AUDIT [timestamp] `, splitting on whitespace MUST yield exactly 7 kv tokens,
        // each with exactly one `=`.
        let after_ts = txt.split_once("] ").unwrap().1;
        let fields: Vec<&str> = after_ts.split_whitespace().collect();
        assert_eq!(fields.len(), 7, "fields={fields:?}");
        for f in &fields {
            assert_eq!(f.matches('=').count(), 1, "forged '=' in token {f:?}");
        }
    }

    #[test]
    fn web01_audit_redacts_uri_credentials_in_target_and_detail() {
        let fixed = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();

        // 1. Standard schemed user:pass@, IPv6, query params (including aliases, brackets, %3D/%26),
        //    and fragment credentials in target & detail (both Text and JSON).
        let ev1 = AuditEvent {
            timestamp: Some(fixed),
            actor: "alice",
            peer_ip: "127.0.0.1",
            auth_method: "basic",
            operation: "Print-URI",
            target: "ipp://alice:s3cr3t@[::1]:631/printers/lp?password=p1&token=t1&copies=2#access_token=jwt99",
            outcome: AuditOutcome::Denied,
            detail: "bad uri 'https://bob:hunter2@print.example:443/doc?pw=1&key=k&sig=s&signature=sg&login=l&userinfo=u&password[]=x&password%3Denc%26api_key%3Dsecret2&ok=yes'",
        };
        for out in [audit_event_text(&ev1), audit_event_json(&ev1)] {
            for secret in [
                "s3cr3t", "p1", "t1", "jwt99", "hunter2", "secret2", "enc", "sg",
            ] {
                assert!(!out.contains(secret), "secret {secret:?} leaked in {out}");
            }
            assert!(out.contains("[::1]:631"));
            assert!(out.contains("copies"));
            assert!(out.contains("ok"));
        }

        // 2. Schemeless `//user:pass@host/...`, bare `user:pass@host/...`, slash-in-password,
        //    and malformed authority fail-closed redaction.
        let ev2 = AuditEvent {
            timestamp: Some(fixed),
            actor: "alice",
            peer_ip: "127.0.0.1",
            auth_method: "basic",
            operation: "CUPS-Add-Modify-Printer",
            target: "//carol:topsecret@10.0.0.5/ipp/print?api_key=k99;secret_token=st88",
            outcome: AuditOutcome::Denied,
            detail: "also saw dave:pw77@host.local:631/q and ipp://eve:pa/ss@host.local/p and ipp://user:badpass and ///local/path?token=t0#frag_only and () and ipp://bad@[::1]:notport",
        };
        for out in [audit_event_text(&ev2), audit_event_json(&ev2)] {
            for secret in [
                "topsecret",
                "k99",
                "st88",
                "pw77",
                "pa/ss",
                "badpass",
                "t0",
                "carol",
                "dave",
                "eve",
            ] {
                assert!(!out.contains(secret), "secret {secret:?} leaked in {out}");
            }
            assert!(out.contains("//***@10.0.0.5/ipp/print"));
            assert!(out.contains("***@host.local:631/q"));
            assert!(out.contains("ipp://***@host.local/p"));
            assert!(out.contains("ipp://<redacted>"));
            assert!(out.contains("///local/path"));
        }
    }

    #[test]
    fn web01_audit_redacts_prefixed_bracketed_and_edge_case_uris() {
        let fixed = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();

        // Prefixed/embedded forms (`key=URI`, `key="URI"`, `prefix:URI`, `[URI]`, `key=//...`) in both Text & JSON.
        let ev3 = AuditEvent {
            timestamp: Some(fixed),
            actor: "alice",
            peer_ip: "127.0.0.1",
            auth_method: "basic",
            operation: "Set-Printer-Attributes",
            target: "device-uri=ipp://alice:s3cr3t@host.local/ipp",
            outcome: AuditOutcome::Denied,
            detail: "uri=\"https://bob:hunter2@host.local/p?token=tok9\" bad:ipp://carol:pw42@host.local/p [ipp://dave:priv99@[::1]:631/p] target=//eve:schemelesspw@host.local/ipp",
        };
        for out in [audit_event_text(&ev3), audit_event_json(&ev3)] {
            for secret in [
                "s3cr3t",
                "hunter2",
                "tok9",
                "pw42",
                "priv99",
                "schemelesspw",
                "carol",
                "dave",
                "eve",
            ] {
                assert!(!out.contains(secret), "secret {secret:?} leaked in {out}");
            }
            assert!(out.contains("ipp://***@host.local/ipp"));
            assert!(out.contains("https://***@host.local/p"));
            assert!(out.contains("bad:ipp://***@host.local/p"));
            assert!(out.contains("[ipp://***@[::1]:631/p]"));
            assert!(out.contains("//***@host.local/ipp"));
        }

        // 4. Direct helper edge cases (percent-encoded key, invalid host, non-sensitive params).
        assert_eq!(
            redact_uri("ipp://host/p?%70%61%73%73%77%6f%72%64=abc&%ZZ=1&flag&mode=fast"),
            "ipp://host/p?%70%61%73%73%77%6f%72%64=***&%ZZ=1&flag&mode=fast"
        );
        assert_eq!(redact_uri("ipp://u:p@bad host/p"), "ipp://<redacted>");
        assert_eq!(
            redact_uri("ipp://u:p@bad@host.local/p"),
            "ipp://***@host.local/p"
        );
        assert_eq!(
            redact_uri("ipp://u:p@bad/still@host.local/p"),
            "ipp://***@host.local/p"
        );
        assert_eq!(
            redact_uri("ipp:///user:pass@host.local/p"),
            "ipp://***@host.local/p"
        );
        assert_eq!(
            redact_uri("ipp://host.local:631/users/alice@example.com"),
            "ipp://host.local:631/users/alice@example.com"
        );
        assert_eq!(
            redact_uri("ipp://[::1]/p#token=abc"),
            "ipp://[::1]/p#token=***"
        );
        assert!(!is_valid_host_port("[badv6"));
        assert!(!is_valid_host_port("[not-v6]"));
        assert!(!is_valid_host_port("a:b:c"));
        assert!(!is_sensitive_query_key("___"));
    }

    #[test]
    fn bug_37_redact_token_deep_nesting_does_not_overflow_stack() {
        // Run with a modest 2 MiB stack to prove zero recursive stack growth.
        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let depth = 50_000;
                let mut nested_brackets = String::with_capacity(depth * 2 + 32);
                for _ in 0..depth {
                    nested_brackets.push('[');
                }
                nested_brackets.push_str("ipp://alice:pw99@host.local/ipp");
                for _ in 0..depth {
                    nested_brackets.push(']');
                }
                let out_brackets = redact_uris_in_text(&nested_brackets);
                assert!(!out_brackets.contains("pw99"));
                assert!(out_brackets.contains("ipp://***@host.local/ipp"));

                let mut nested_kv = "a=".repeat(depth);
                nested_kv.push_str("https://bob:topsecret@host.local/p?token=tok1");
                let ev = AuditEvent {
                    timestamp: None,
                    actor: "anon",
                    peer_ip: "127.0.0.1",
                    auth_method: "none",
                    operation: "Print-Job",
                    target: &nested_kv,
                    outcome: AuditOutcome::Denied,
                    detail: &nested_brackets,
                };
                let txt = audit_event_text(&ev);
                let js = audit_event_json(&ev);
                for out in [txt, js] {
                    assert!(!out.contains("topsecret"));
                    assert!(!out.contains("tok1"));
                    assert!(!out.contains("pw99"));
                }
            })
            .unwrap();
        handle.join().unwrap();
    }

    #[test]
    fn crypto_22_redaction_access_error_numeric_prefix_single_slash_plus_community() {
        let fixed = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();

        // 1. access_line & access_json redact userinfo, query, fragment, and community.
        let raw_uri =
            "http://alice:pw123@host.local/printers/lp?token=tok9&community=priv_ro&copies=2#api_key=k77";
        let acc_txt = access_line(
            "127.0.0.1",
            Some("alice"),
            TimeFormat::Standard,
            "POST",
            raw_uri,
            (1, 1),
            200,
            10,
            "Print-Job",
            "successful-ok",
            Some(fixed),
        );
        let acc_js = access_json(
            "127.0.0.1",
            Some("alice"),
            TimeFormat::Standard,
            "POST",
            raw_uri,
            (1, 1),
            200,
            10,
            "Print-Job",
            "successful-ok",
            Some(fixed),
        );
        for out in [acc_txt, acc_js] {
            for secret in ["pw123", "tok9", "priv_ro", "k77"] {
                assert!(!out.contains(secret), "leaked {secret:?} in {out}");
            }
            assert!(out.contains("copies=2"));
        }

        // 2. error_line & error_json redact embedded URIs.
        let err_msg = "failed connecting to snmp://printer.local/?community=private123&version=2c and ipp://bob:hunter2@host/ipp";
        for out in [
            error_line(Level::Error, TimeFormat::Standard, err_msg),
            error_json(Level::Error, TimeFormat::Standard, err_msg),
        ] {
            assert!(!out.contains("private123"));
            assert!(!out.contains("hunter2"));
            assert!(out.contains("version=2c"));
        }

        // 3. Numeric password prefix bypasses (`/`, `?`, `#`, IPv6).
        assert_eq!(
            redact_uri("ipp://alice:1234/secret@host/ipp"),
            "ipp://***@host/ipp"
        );
        assert_eq!(
            redact_uri("ipp://alice:1234?secret@host/ipp"),
            "ipp://***@host/ipp"
        );
        assert_eq!(
            redact_uri("ipp://alice:1234#secret@host/ipp"),
            "ipp://***@host/ipp"
        );
        assert_eq!(redact_uri("ipp://alice:1234?secret@host"), "ipp://***@host");
        assert_eq!(
            redact_uri("ipp://user:1234/56@[::1]:631/ipp/print"),
            "ipp://***@[::1]:631/ipp/print"
        );
        // Benign path/query email addresses stay intact.
        assert_eq!(
            redact_uri("ipp://host.local:631/users/alice@example.com"),
            "ipp://host.local:631/users/alice@example.com"
        );
        assert_eq!(
            redact_uri("ipp://host.local:631/p?email=alice@example.com"),
            "ipp://host.local:631/p?email=alice@example.com"
        );

        // 4. Single-slash `scheme:/user:pass@host` bypass.
        assert_eq!(redact_uri("ipp:/alice:secret@host/p"), "ipp:/***@host/p");
        assert_eq!(
            redact_uri("http:/alice:1234/secret@host/p"),
            "http:/***@host/p"
        );

        // 5. `+`-delimited `serial:` params AND non-termination of sensitive values at `+`/`%2B`.
        let serial_redacted = redact_uri("serial:/dev/ttyS0?baud=9600+password=secret+bits=8");
        assert!(
            !serial_redacted.contains("secret"),
            "leaked in {serial_redacted}"
        );
        assert!(serial_redacted.starts_with("serial:/dev/ttyS0?baud=9600+password=***"));

        assert_eq!(
            redact_uri("https://host/p?token=abc+x=SECRET_SUFFIX&copies=2"),
            "https://host/p?token=***&copies=2"
        );
        assert_eq!(
            redact_uri("https://host/p?token=abc%2Bx=SECRET_SUFFIX&copies=2"),
            "https://host/p?token=***&copies=2"
        );

        // 6. SNMP `community`, `*community`, and trailing-digit keys.
        assert_eq!(
            redact_uri("snmp://printer/?community=private123&version=2c"),
            "snmp://printer/?community=***&version=2c"
        );
        assert_eq!(
            redact_uri("snmp://printer/?snmp_community=ro_secret&password2=pw2"),
            "snmp://printer/?snmp_community=***&password2=***"
        );
    }

    #[test]
    fn bug_38_log_injection_ansi_c1_unicode_and_clf_columns() {
        // 1. Sink::write sanitizes ANSI escapes, C0, DEL, C1 (\u{0085}, \u{009b}),
        //    and Unicode \u{2028}/\u{2029} even with no \r, \n, or \0 present.
        let dir = temp_path("bug38");
        let log_path = dir.join("err.log");
        let sink = Sink::file(&log_path);
        assert!(sink.write("ansi\x1b[31mred\x7fdel\u{0085}nel\u{009b}csi\u{2028}ls\u{2029}ps"));
        let disk = std::fs::read_to_string(&log_path).unwrap();
        assert!(!disk.contains('\x1b'));
        assert!(!disk.contains('\x7f'));
        assert!(!disk.contains('\u{0085}'));
        assert!(!disk.contains('\u{009b}'));
        assert!(!disk.contains('\u{2028}'));
        assert!(!disk.contains('\u{2029}'));
        assert!(disk.contains("\\x1b[31mred\\x7fdel\\u{0085}nel\\u{009b}csi\\u{2028}ls\\u{2029}ps"));

        // 2. JSON output escapes C1 controls (\u{0080}..=\u{009f}).
        let js = error_json(Level::Warn, TimeFormat::Standard, "x\u{0085}y\u{009b}z");
        assert!(!js.contains('\u{0085}'));
        assert!(!js.contains('\u{009b}'));
        assert!(js.contains("x\\u0085y\\u009bz"));

        // 3. access_line escapes spaces and quotes in CLF tokens so columns cannot be forged.
        let fixed = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let acc = access_line(
            "127.0.0.1 evil",
            Some("alice \"admin\""),
            TimeFormat::Standard,
            "POST \"FAKE",
            "/printers/lp",
            (1, 1),
            200,
            10,
            "Print-Job forged",
            "ok \"status\"",
            Some(fixed),
        );
        assert!(acc.starts_with("127.0.0.1%20evil - alice%20%22admin%22 ["));
        assert!(acc.contains("\"POST%20%22FAKE /printers/lp HTTP/1.1\""));
        assert!(acc.ends_with("Print-Job%20forged ok%20%22status%22"));

        // 4. page_line escapes spaces and quotes in printer, user, and %{attr} tokens.
        let attrs = vec![
            Attribute::new(
                "job-billing",
                tags::TEXT,
                vec![Value::Text(Text::from("acct \"forged\" col"))],
            ),
            Attribute::new(
                "media",
                tags::KEYWORD,
                vec![Value::Keyword(Text::from("a4 extra"))],
            ),
        ];
        let pg = page_line(
            "%p %u %j %P %C %{job-billing} %{media}",
            "my printer",
            Some("bob \"root\""),
            9,
            "1 2",
            &attrs,
            TimeFormat::Standard,
        );
        assert_eq!(
            pg,
            "my%20printer bob%20%22root%22 9 1 2 acct%20%22forged%22%20col a4%20extra"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bug_39_fifo_no_deadlock_rotation_failure_copytruncate_and_reopen_all() {
        let dir = temp_path("bug39");

        // 1. FIFO at log path returns false immediately (never deadlocks under mutex).
        #[cfg(unix)]
        {
            let fifo = dir.join("trap.fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo should exist on unix");
            assert!(status.success());
            let start = std::time::Instant::now();
            assert!(!Sink::file(&fifo).write("never block"));
            assert!(start.elapsed() < std::time::Duration::from_millis(500));
        }

        // 2. Failed rotation retains active file instead of blackholing logs permanently.
        let log_path = dir.join("rot.log");
        let backup_dir = dir.join("rot.log.O");
        std::fs::create_dir_all(&backup_dir).unwrap();
        std::fs::write(backup_dir.join("blocker"), b"non-empty").unwrap();
        let sink = Sink::file(&log_path).with_max_size(40);
        assert!(sink.write("first line twenty-five!!"));
        // Second line exceeds max_size=40; rename to non-empty dir fails, but write MUST succeed!
        assert!(sink.write("second line still logged!"));
        assert!(sink.write("third line also logged!!"));
        let text = std::fs::read_to_string(&log_path).unwrap();
        assert!(text.contains("first line"));
        assert!(text.contains("second line still logged!"));
        assert!(text.contains("third line also logged!!"));

        // 3. Reconciles st.size against external copytruncate so rotation is not spurious.
        let trunc_path = dir.join("trunc.log");
        let trunc_sink = Sink::file(&trunc_path).with_max_size(60);
        assert!(trunc_sink.write("12345678901234567890123456789012345")); // 36 bytes
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&trunc_path)
            .unwrap();
        assert!(trunc_sink.write("abcdefghijklmnopqrstuvwxyz012345678")); // 36 bytes after truncate
        assert!(
            !dir.join("trunc.log.O").exists(),
            "should not rotate after external copytruncate"
        );

        // 4. Logger::reopen_all attempts every sink even when the first sink fails.
        let acc_path = dir.join("access.log");
        let audit_path = dir.join("audit.log");
        let bad_dir = dir.join("error_is_a_dir");
        std::fs::create_dir_all(&bad_dir).unwrap();
        let logger = Logger {
            error: Sink::file(&bad_dir),
            access: Sink::file(&acc_path),
            page: None,
            audit: Some(Sink::file(&audit_path)),
            error_level: LogLevelFilter::Info,
            access_level: AccessLogLevel::All,
            time_format: TimeFormat::Standard,
            format: LogFormat::Text,
        };
        assert!(logger.log_access(
            AccessCategory::Query,
            "127.0.0.1",
            None,
            "GET",
            "/before",
            (1, 1),
            200,
            1,
            "-",
            "-",
            None,
        ));
        assert!(logger.log_audit(&AuditEvent {
            timestamp: None,
            actor: "root",
            peer_ip: "unix",
            auth_method: "peercred",
            operation: "Test",
            target: "before",
            outcome: AuditOutcome::Success,
            detail: "before",
        }));
        std::fs::rename(&acc_path, dir.join("access.log.1")).unwrap();
        std::fs::rename(&audit_path, dir.join("audit.log.1")).unwrap();
        // First sink (error -> directory) fails, yet access & audit MUST still be reopened!
        assert!(logger.reopen_all().is_err());
        assert!(acc_path.exists());
        assert!(audit_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bug_95_tz_caching_parent_dir_rejection_nofollow_and_size_cap() {
        let dir = temp_path("bug95");
        // Distinct custom offset (+03:45 winter, +04:45 summer) that cannot match host TZ.
        let tzif = build_minimal_tzif_v2(
            &[(1_000_000, 1), (2_000_000, 0)],
            &[(13_500, 0), (17_100, 1)],
        );
        let winter = time::UtcOffset::from_hms(3, 45, 0).unwrap();
        let summer = time::UtcOffset::from_hms(4, 45, 0).unwrap();

        // 1. Cached TZif survives deletion of the on-disk file and still evaluates DST transitions.
        let tz_file = dir.join("cached.tzif");
        std::fs::write(&tz_file, &tzif).unwrap();
        let tz_key = format!(":{}", tz_file.display());
        assert_eq!(local_offset_at_with_tz(500_000, Some(&tz_key)), winter);
        std::fs::remove_file(&tz_file).unwrap();
        assert_eq!(local_offset_at_with_tz(1_500_000, Some(&tz_key)), summer);

        // 2. Path with `..` component is rejected (never reads the file).
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let trav_target = dir.join("trav.tzif");
        std::fs::write(&trav_target, &tzif).unwrap();
        let trav_key = format!(":{}/../trav.tzif", sub.display());
        assert_ne!(local_offset_at_with_tz(500_000, Some(&trav_key)), winter);

        // 3. Symlink TZif path is rejected via O_NOFOLLOW.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.join("link.tzif");
            symlink(&trav_target, &link).unwrap();
            let link_key = format!(":{}", link.display());
            assert_ne!(local_offset_at_with_tz(500_000, Some(&link_key)), winter);

            // 4. FIFO TZif path returns immediately without blocking.
            let fifo = dir.join("tz.fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap();
            assert!(status.success());
            let fifo_key = format!(":{}", fifo.display());
            let start = std::time::Instant::now();
            let _ = local_offset_at_with_tz(500_000, Some(&fifo_key));
            assert!(start.elapsed() < std::time::Duration::from_millis(500));
        }

        // 5. File exceeding MAX_TZIF_BYTES (64 KiB) is rejected.
        let oversized_path = dir.join("huge.tzif");
        let mut huge = tzif;
        huge.resize(usize::try_from(MAX_TZIF_BYTES).unwrap() + 1024, 0);
        std::fs::write(&oversized_path, &huge).unwrap();
        let huge_key = format!(":{}", oversized_path.display());
        assert_ne!(local_offset_at_with_tz(500_000, Some(&huge_key)), winter);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
