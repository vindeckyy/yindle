//! Hardened async static file server and built-in read-only HTML status Web UI.
//!
//! Security hardening:
//! - Canonical containment inside `DocumentRoot` (rejects symlinks escaping root,
//!   `..` segments, NUL/backslash/control characters).
//! - Rejects non-regular files (directories, FIFOs, sockets, devices) and files
//!   exceeding [`MAX_STATIC_FILE_BYTES`].
//! - Reads asynchronously (`tokio::fs`) so static assets never stall worker threads.
//! - Attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
//!   `Referrer-Policy: no-referrer`, and `Content-Security-Policy` to every response.
//! - Built-in HTML fallback for `/`, `/printers`, `/classes`, and `/jobs` uses
//!   strict XSS-safe HTML entity escaping and redacts `device-uri` credentials.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;

use authz::{AuthScheme, Subject};
use cups_config::Config;
use httpd::{Response, StatusCode};
use ipp_codec::ops::op;
use job::Jobs;
use printer::{pstate, redact_device_uri, Printer, Registry};

use crate::cli::VERSION;
use crate::metrics::Metrics;

/// Caller identity and connection context for built-in Web UI authorization (`CRYPTO-19`).
#[derive(Debug, Clone, Copy)]
pub struct WebRequestContext<'a> {
    /// Whether the connection originated from a local interface/Unix socket (`!p.shared` hidden otherwise).
    pub is_local: bool,
    /// Full authorization subject (authenticated user, groups, system groups, peer IP/host, TLS).
    pub subject: &'a Subject<'a>,
    /// Verified authentication scheme (`Basic`, `Bearer`, `PeerCred`, or `None`).
    pub auth_scheme: AuthScheme,
}

/// Maximum static asset size served from `DocumentRoot` (16 MiB).
pub const MAX_STATIC_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Default `JobPrivateValues` list when a policy specifies `default`.
const DEFAULT_JOB_PRIVATE_VALUES: &[&str] = &[
    "job-name",
    "job-originating-host-name",
    "job-originating-user-name",
    "phone",
];

/// Core identifying job attributes retained even under `JobPrivateValues all`.
const CORE_PUBLIC_JOB_ATTRS: &[&str] = &[
    "job-id",
    "job-uri",
    "job-printer-uri",
    "job-state",
    "job-state-reasons",
    "job-printer-up-time",
];

/// Serve a static asset asynchronously from `doc_root` with canonical containment,
/// `O_NOFOLLOW` TOCTOU-free fd validation, regular-file enforcement, bounded read,
/// and HTTP security headers.
pub async fn static_get_async(uri: &str, doc_root: &Path) -> Response {
    let path_part = uri.split(['?', '#']).next().unwrap_or("/");
    if !path_part.starts_with('/')
        || path_part.contains("..")
        || path_part.contains('\\')
        || path_part.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Response::status(StatusCode::FORBIDDEN).with_security_headers();
    }

    let Ok(canon_root) = tokio::fs::canonicalize(doc_root).await else {
        return Response::status(StatusCode::NOT_FOUND).with_security_headers();
    };

    let rel = path_part.trim_start_matches('/');
    let rel_target = if rel.is_empty() { "index.html" } else { rel };
    let mut expected_rel = PathBuf::new();
    for comp in Path::new(rel_target).components() {
        match comp {
            Component::Normal(seg) => expected_rel.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Response::status(StatusCode::FORBIDDEN).with_security_headers();
            }
        }
    }
    if expected_rel.as_os_str().is_empty() {
        return Response::status(StatusCode::FORBIDDEN).with_security_headers();
    }
    let candidate = canon_root.join(&expected_rel);

    let canon_file = match tokio::fs::canonicalize(&candidate).await {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Response::status(StatusCode::NOT_FOUND).with_security_headers();
        }
        Err(_) => return Response::status(StatusCode::FORBIDDEN).with_security_headers(),
    };

    // Enforce containment AND byte-for-byte relative path match so case-insensitive
    // filesystems (e.g. macOS APFS) cannot map `/Admin/file` to `<DocumentRoot>/admin/file`
    // bypassing `<Location /admin>` (`CRYPTO-43`).
    let Ok(actual_rel) = canon_file.strip_prefix(&canon_root) else {
        return Response::status(StatusCode::FORBIDDEN).with_security_headers();
    };
    if actual_rel.as_os_str().as_encoded_bytes() != expected_rel.as_os_str().as_encoded_bytes() {
        return Response::status(StatusCode::FORBIDDEN).with_security_headers();
    }

    let path_for_read = canon_file.clone();
    let read_res = tokio::task::spawn_blocking(move || read_static_file_nofol(&path_for_read))
        .await
        .unwrap_or(Err(StatusCode::INTERNAL));

    match read_res {
        Ok(bytes) => Response::with_body(StatusCode::OK, mime_guess(&canon_file), bytes)
            .with_security_headers(),
        Err(code) => Response::status(code).with_security_headers(),
    }
}

fn read_static_file_nofol(canon_file: &Path) -> Result<Vec<u8>, StatusCode> {
    // Open with O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC via `open_no_symlinks`
    // so FIFOs inside DocumentRoot never block Tokio blocking workers and no path
    // component symlink can be followed (`BUG-79`).
    let file = match sys::open_no_symlinks(
        canon_file,
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    ) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(StatusCode::NOT_FOUND),
        Err(_) => return Err(StatusCode::FORBIDDEN),
    };
    let Ok(meta) = file.metadata() else {
        return Err(StatusCode::FORBIDDEN);
    };
    if !meta.is_file() {
        return Err(StatusCode::FORBIDDEN);
    }
    if sys::clear_nonblock(&file).is_err() {
        return Err(StatusCode::FORBIDDEN);
    }
    if meta.len() > MAX_STATIC_FILE_BYTES {
        return Err(StatusCode::TOO_LARGE);
    }
    let mut buf = Vec::new();
    let mut limited = file.take(MAX_STATIC_FILE_BYTES + 1);
    if limited.read_to_end(&mut buf).is_err() {
        return Err(StatusCode::FORBIDDEN);
    }
    if buf.len() as u64 > MAX_STATIC_FILE_BYTES {
        return Err(StatusCode::TOO_LARGE);
    }
    Ok(buf)
}

/// MIME type guess for static assets served from `DocumentRoot`.
#[must_use]
pub fn mime_guess(p: &Path) -> &'static str {
    match p
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("ico") => "image/vnd.microsoft.icon",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Escape HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn is_web_system_admin(cfg: &Config, auth_user: Option<&str>, auth_groups: &[String]) -> bool {
    auth_user.is_some()
        && auth_groups
            .iter()
            .any(|g| cfg.files.system_group_names.iter().any(|sg| sg == g))
}

fn printer_visible_to_web_caller(
    cfg: &Config,
    p: &Printer,
    web_ctx: &WebRequestContext<'_>,
) -> bool {
    if !web_ctx.is_local && !p.shared {
        return false;
    }
    if p.users.is_empty() || is_web_system_admin(cfg, web_ctx.subject.user, web_ctx.subject.groups)
    {
        return true;
    }
    let Some(auth_user) = web_ctx.subject.user else {
        if p.deny_users {
            return false;
        }
        return p
            .users
            .iter()
            .any(|u| u.eq_ignore_ascii_case("@ALL") || u.eq_ignore_ascii_case("all"));
    };
    let listed = p.users.iter().any(|entry| {
        if entry.eq_ignore_ascii_case("@ALL") || entry.eq_ignore_ascii_case("all") {
            return true;
        }
        if let Some(group) = entry.strip_prefix('@') {
            return !group.is_empty() && web_ctx.subject.groups.iter().any(|g| g == group);
        }
        entry.eq_ignore_ascii_case(auth_user)
    });
    if p.deny_users {
        !listed
    } else {
        listed
    }
}

fn can_view_job_in_web_ui(
    cfg: &Config,
    reg: &Registry,
    j: &job::Job,
    default_policy: &str,
    web_ctx: &WebRequestContext<'_>,
) -> bool {
    let policy_name = if let Some(p) = reg.find(&j.dest) {
        if !printer_visible_to_web_caller(cfg, p, web_ctx) {
            return false;
        }
        p.op_policy
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(default_policy)
    } else {
        default_policy
    };
    authz::check_op_for_auth(
        &cfg.cupsd.policies,
        Some(policy_name),
        u32::from(op::GET_JOBS),
        web_ctx.subject,
        Some(&j.username),
        web_ctx.auth_scheme,
        cfg.cupsd.default_auth_type,
    )
    .is_allowed()
}

/// Render the built-in read-only HTML status Web UI fallback when `WebInterface Yes`
/// and neither a CGI binary nor a static file exists in `DocumentRoot`.
///
/// Handles `/`, `/index.html`, `/printers`, `/printers/<name>`, `/classes`,
/// `/classes/<name>`, and `/jobs`. Enforces `Shared No`, `AllowUser`/`DenyUser`,
/// per-destination `<Policy>` `Get-Jobs` authorization, and
/// `JobPrivateAccess`/`JobPrivateValues` redaction matching IPP (`CRYPTO-19`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn render_builtin_ui(
    uri: &str,
    cfg: &Config,
    registry: &RwLock<Registry>,
    jobs: &RwLock<Jobs>,
    metrics: &Metrics,
    server_name: &str,
    web_ctx: WebRequestContext<'_>,
) -> Option<Response> {
    let (path_raw, query) = uri.split_once('?').map_or((uri, ""), |(p, q)| (p, q));
    let path = path_raw.split('#').next().unwrap_or(path_raw);
    let trimmed = path.trim_end_matches('/');
    let norm = if trimmed.is_empty() { "/" } else { trimmed };

    let html = match norm {
        "/" | "/index.html" => render_home(cfg, registry, jobs, metrics, server_name, &web_ctx),
        "/printers" => render_printers_list(cfg, registry, server_name, false, &web_ctx),
        "/classes" => render_printers_list(cfg, registry, server_name, true, &web_ctx),
        "/jobs" => render_jobs_list(cfg, registry, jobs, server_name, query, &web_ctx),
        other if other.starts_with("/printers/") => {
            let name = &other["/printers/".len()..];
            render_printer_detail(cfg, registry, jobs, server_name, name, false, &web_ctx)?
        }
        other if other.starts_with("/classes/") => {
            let name = &other["/classes/".len()..];
            render_printer_detail(cfg, registry, jobs, server_name, name, true, &web_ctx)?
        }
        _ => return None,
    };

    Some(
        Response::with_body(
            StatusCode::OK,
            "text/html; charset=utf-8",
            html.into_bytes(),
        )
        .with_security_headers(),
    )
}

fn page_shell(title: &str, server_name: &str, body: &str) -> String {
    let esc_title = escape_html(title);
    let esc_server = escape_html(server_name);
    let esc_ver = escape_html(VERSION);
    format!(
        "<!DOCTYPE html>\n\
         <html lang=\"en\">\n\
         <head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         <title>{esc_title} - Yindle ({esc_server})</title>\n\
         </head>\n\
         <body>\n\
         <header>\n\
         <h1>Yindle Print Scheduler {esc_ver} ({esc_server})</h1>\n\
         <nav>\n\
         <a href=\"/\">Home</a> | \
         <a href=\"/printers\">Printers</a> | \
         <a href=\"/classes\">Classes</a> | \
         <a href=\"/jobs\">Jobs</a> | \
         <a href=\"/healthz\">Health</a> | \
         <a href=\"/metrics\">Metrics</a>\n\
         </nav>\n\
         </header>\n\
         <main>\n\
         {body}\n\
         </main>\n\
         </body>\n\
         </html>\n"
    )
}

fn state_label(state: i32) -> &'static str {
    match state {
        pstate::IDLE => "Idle",
        pstate::PROCESSING => "Processing",
        pstate::STOPPED => "Paused / Stopped",
        _ => "Unknown",
    }
}

fn render_home(
    cfg: &Config,
    registry: &RwLock<Registry>,
    jobs: &RwLock<Jobs>,
    metrics: &Metrics,
    server_name: &str,
    web_ctx: &WebRequestContext<'_>,
) -> String {
    let default_policy = cfg
        .cupsd
        .default_policy
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let (printer_count, class_count, default_name, active_jobs, total_jobs) = {
        let reg = registry
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut printers = 0usize;
        let mut classes = 0usize;
        for p in reg.printers.values() {
            if !printer_visible_to_web_caller(cfg, p, web_ctx) {
                continue;
            }
            if p.is_class() {
                classes += 1;
            } else {
                printers += 1;
            }
        }
        let default_name = reg.default.as_deref().and_then(|name| {
            reg.find(name)
                .filter(|p| printer_visible_to_web_caller(cfg, p, web_ctx))
                .map(|_| name.to_string())
        });
        let jg = jobs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut active = 0usize;
        let mut total = 0usize;
        for j in jg.by_id.values() {
            if !can_view_job_in_web_ui(cfg, &reg, j, default_policy, web_ctx) {
                continue;
            }
            total += 1;
            if !j.state.is_final() {
                active += 1;
            }
        }
        (printers, classes, default_name, active, total)
    };
    let def = default_name
        .as_deref()
        .map_or_else(|| "None".to_string(), escape_html);
    let body = format!(
        "<h2>Server Status</h2>\n\
         <ul>\n\
         <li>Printers: {printer_count}</li>\n\
         <li>Classes: {class_count}</li>\n\
         <li>Default Destination: {def}</li>\n\
         <li>Active Jobs: {active_jobs} (Total retained: {total_jobs})</li>\n\
         <li>Active Clients: {}</li>\n\
         <li>Uptime: {}s</li>\n\
         </ul>",
        metrics.active_clients(),
        metrics.uptime_seconds()
    );
    page_shell("Home", server_name, &body)
}

fn render_printers_list(
    cfg: &Config,
    registry: &RwLock<Registry>,
    server_name: &str,
    classes_only: bool,
    web_ctx: &WebRequestContext<'_>,
) -> String {
    let heading = if classes_only { "Classes" } else { "Printers" };
    let prefix = if classes_only {
        "/classes/"
    } else {
        "/printers/"
    };
    let mut body = format!(
        "<h2>{heading}</h2>\n\
         <table>\n\
         <thead><tr><th>Name</th><th>Description</th><th>Location</th><th>Make &amp; Model</th><th>State</th></tr></thead>\n\
         <tbody>\n"
    );
    let reg = registry
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut count = 0usize;
    for p in reg.printers.values() {
        if p.is_class() != classes_only || !printer_visible_to_web_caller(cfg, p, web_ctx) {
            continue;
        }
        count += 1;
        let esc_name = escape_html(&p.name);
        let esc_info = escape_html(p.info.as_deref().unwrap_or(""));
        let esc_loc = escape_html(p.location.as_deref().unwrap_or(""));
        let esc_mm = escape_html(p.make_model.as_deref().unwrap_or(""));
        let accepting = if p.accepting {
            "Accepting Jobs"
        } else {
            "Rejecting Jobs"
        };
        let state = state_label(p.state);
        let _ = writeln!(
            body,
            "<tr><td><a href=\"{prefix}{esc_name}\">{esc_name}</a></td><td>{esc_info}</td><td>{esc_loc}</td><td>{esc_mm}</td><td>{state}, {accepting}</td></tr>"
        );
    }
    if count == 0 {
        let _ = writeln!(
            body,
            "<tr><td colspan=\"5\">No {} configured.</td></tr>",
            heading.to_ascii_lowercase()
        );
    }
    body.push_str("</tbody></table>");
    page_shell(heading, server_name, &body)
}

fn render_printer_detail(
    cfg: &Config,
    registry: &RwLock<Registry>,
    jobs: &RwLock<Jobs>,
    server_name: &str,
    name: &str,
    expect_class: bool,
    web_ctx: &WebRequestContext<'_>,
) -> Option<String> {
    let p = {
        let reg = registry
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reg.printers.get(name)?.clone()
    };
    if p.is_class() != expect_class || !printer_visible_to_web_caller(cfg, &p, web_ctx) {
        return None;
    }
    let esc_name = escape_html(&p.name);
    let esc_info = escape_html(p.info.as_deref().unwrap_or("-"));
    let esc_loc = escape_html(p.location.as_deref().unwrap_or("-"));
    let esc_mm = escape_html(p.make_model.as_deref().unwrap_or("-"));
    let esc_uri = escape_html(&redact_device_uri(&p.device_uri));
    let esc_msg = escape_html(&p.state_message);
    let esc_reasons = if p.reasons.is_empty() {
        "none".to_string()
    } else {
        escape_html(&p.reasons.join(", "))
    };
    let queued = jobs
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .for_printer(&p.name)
        .filter(|j| !j.state.is_final())
        .count();

    let mut body = format!(
        "<h2>{esc_name}</h2>\n\
         <dl>\n\
         <dt>Description</dt><dd>{esc_info}</dd>\n\
         <dt>Location</dt><dd>{esc_loc}</dd>\n\
         <dt>Make and Model</dt><dd>{esc_mm}</dd>\n\
         <dt>State</dt><dd>{} ({})</dd>\n\
         <dt>State Message</dt><dd>{esc_msg}</dd>\n\
         <dt>State Reasons</dt><dd>{esc_reasons}</dd>\n\
         <dt>Queued Jobs</dt><dd>{queued}</dd>\n",
        state_label(p.state),
        if p.accepting {
            "Accepting Jobs"
        } else {
            "Rejecting Jobs"
        }
    );
    if p.is_class() {
        let members = if p.members.is_empty() {
            "none".to_string()
        } else {
            escape_html(&p.members.join(", "))
        };
        let _ = writeln!(body, "<dt>Members</dt><dd>{members}</dd>");
    } else {
        let _ = writeln!(body, "<dt>Device URI</dt><dd>{esc_uri}</dd>");
    }
    body.push_str("</dl>");
    Some(page_shell(&p.name, server_name, &body))
}

/// Evaluate whether `attr_name` (`"job-name"` / `"job-originating-user-name"`)
/// must be redacted on `/jobs` according to the queue's `<Policy>`
/// `JobPrivateAccess` and `JobPrivateValues` directives (failing closed when
/// unauthenticated or when a policy is missing).
#[must_use]
pub fn should_redact_web_job_attr(
    cfg: &Config,
    policy_name: &str,
    job_owner: &str,
    attr_name: &str,
    auth_user: Option<&str>,
    auth_groups: &[String],
) -> bool {
    // CRYPTO-19: never hardcode `auth_user == Some("root")` — honor SystemGroup only!
    let is_system_admin = is_web_system_admin(cfg, auth_user, auth_groups);
    let is_owner = auth_user.is_some_and(|u| u.eq_ignore_ascii_case(job_owner));

    let pol = cfg
        .cupsd
        .policies
        .iter()
        .find(|p| p.name == policy_name)
        .or_else(|| cfg.cupsd.policies.iter().find(|p| p.name == "default"));

    let Some(pol) = pol else {
        // Fail closed when policy is absent (only owner or @SYSTEM sees private values).
        if is_owner || is_system_admin {
            return false;
        }
        return DEFAULT_JOB_PRIVATE_VALUES
            .iter()
            .any(|v| v.eq_ignore_ascii_case(attr_name));
    };

    let access_tokens: Vec<&str> = if pol.job_access.is_empty() {
        vec!["@OWNER", "@SYSTEM"]
    } else {
        pol.job_access.iter().map(String::as_str).collect()
    };

    for tok in access_tokens {
        if tok.eq_ignore_ascii_case("all") {
            return false;
        }
        if tok.eq_ignore_ascii_case("none") {
            continue;
        }
        if tok.eq_ignore_ascii_case("default") {
            if is_owner || is_system_admin {
                return false;
            }
            continue;
        }
        if tok.eq_ignore_ascii_case("@OWNER") {
            if is_owner {
                return false;
            }
            continue;
        }
        if tok.eq_ignore_ascii_case("@SYSTEM") {
            if is_system_admin {
                return false;
            }
            continue;
        }
        if tok.eq_ignore_ascii_case("valid-user") {
            if auth_user.is_some() {
                return false;
            }
            continue;
        }
        if let Some(group) = tok.strip_prefix('@') {
            if auth_user.is_some() && !group.is_empty() && auth_groups.iter().any(|g| g == group) {
                return false;
            }
            continue;
        }
        if auth_user.is_some_and(|u| u.eq_ignore_ascii_case(tok)) {
            return false;
        }
    }

    // Caller lacks private access: inspect `JobPrivateValues` (defaulting to `default`
    // if empty so web UI never fails open).
    let value_tokens: Vec<&str> = if pol.job_values.is_empty() {
        vec!["default"]
    } else {
        pol.job_values.iter().map(String::as_str).collect()
    };
    for v in value_tokens {
        if v.eq_ignore_ascii_case("none") {
            return false;
        }
        if v.eq_ignore_ascii_case("all") {
            return !CORE_PUBLIC_JOB_ATTRS
                .iter()
                .any(|c| c.eq_ignore_ascii_case(attr_name));
        }
        if v.eq_ignore_ascii_case("default") {
            if DEFAULT_JOB_PRIVATE_VALUES
                .iter()
                .any(|d| d.eq_ignore_ascii_case(attr_name))
            {
                return true;
            }
            continue;
        }
        if v.eq_ignore_ascii_case(attr_name) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn render_jobs_list(
    cfg: &Config,
    registry: &RwLock<Registry>,
    jobs: &RwLock<Jobs>,
    server_name: &str,
    query: &str,
    web_ctx: &WebRequestContext<'_>,
) -> String {
    let auth_user = web_ctx.subject.user;
    let auth_groups = web_ctx.subject.groups;
    let show_all = query.contains("which_jobs=all");
    let show_completed = query.contains("which_jobs=completed");
    let mut body = String::from(
        "<h2>Jobs</h2>\n\
         <p><a href=\"/jobs\">Active</a> | <a href=\"/jobs?which_jobs=completed\">Completed</a> | <a href=\"/jobs?which_jobs=all\">All</a></p>\n\
         <table>\n\
         <thead><tr><th>ID</th><th>Printer</th><th>Name</th><th>User</th><th>State</th><th>Reasons</th></tr></thead>\n\
         <tbody>\n",
    );
    let default_policy = cfg
        .cupsd
        .default_policy
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let reg = registry
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let jg = jobs
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut count = 0usize;
    for j in jg.by_id.values().rev() {
        let include = if show_all {
            true
        } else if show_completed {
            j.state.is_final()
        } else {
            !j.state.is_final()
        };
        if !include || !can_view_job_in_web_ui(cfg, &reg, j, default_policy, web_ctx) {
            continue;
        }
        count += 1;
        let policy_name = reg
            .find(&j.dest)
            .and_then(|p| p.op_policy.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_policy);
        let redact_title = should_redact_web_job_attr(
            cfg,
            policy_name,
            &j.username,
            "job-name",
            auth_user,
            auth_groups,
        );
        let redact_user = should_redact_web_job_attr(
            cfg,
            policy_name,
            &j.username,
            "job-originating-user-name",
            auth_user,
            auth_groups,
        );
        let esc_dest = escape_html(&j.dest);
        let esc_title = if redact_title {
            "Withheld".to_string()
        } else {
            escape_html(if j.title.is_empty() {
                "Untitled"
            } else {
                &j.title
            })
        };
        let esc_user = if redact_user {
            "Withheld".to_string()
        } else {
            escape_html(&j.username)
        };
        let esc_reasons = escape_html(&j.reasons.join(", "));
        let _ = writeln!(
            body,
            "<tr><td>{}</td><td>{esc_dest}</td><td>{esc_title}</td><td>{esc_user}</td><td>{}</td><td>{esc_reasons}</td></tr>",
            j.id,
            j.state.name()
        );
    }
    if count == 0 {
        body.push_str("<tr><td colspan=\"6\">No matching jobs.</td></tr>\n");
    }
    body.push_str("</tbody></table>");
    page_shell("Jobs", server_name, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use job::{Job, JobState};
    use printer::Printer;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "yindle-cupsd-web-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[tokio::test]
    async fn static_get_enforces_containment_symlink_escape_and_headers() {
        let base = tmp_dir("static");
        let root = base.join("doc-root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("index.html"), b"<h1>hello</h1>").unwrap();
        std::fs::write(root.join("style.css"), b"body{}").unwrap();

        let outside = base.join("secret.txt");
        std::fs::write(&outside, b"TOP_SECRET").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape.txt")).unwrap();

        // Valid index and asset
        let r_idx = static_get_async("/", &root).await;
        assert_eq!(r_idx.status, StatusCode::OK);
        assert_eq!(r_idx.body, b"<h1>hello</h1>");
        assert_eq!(r_idx.headers.get("x-content-type-options"), Some("nosniff"));
        assert_eq!(r_idx.headers.get("x-frame-options"), Some("DENY"));
        assert!(r_idx.headers.get("content-security-policy").is_some());

        let r_css = static_get_async("/style.css?v=1", &root).await;
        assert_eq!(r_css.status, StatusCode::OK);
        assert_eq!(
            r_css.headers.get("content-type"),
            Some("text/css; charset=utf-8")
        );

        // Traversal and symlink escape blocked
        assert_eq!(
            static_get_async("/../secret.txt", &root).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            static_get_async("/escape.txt", &root).await.status,
            StatusCode::FORBIDDEN
        );
        // Directory rejected
        assert_eq!(
            static_get_async("/sub", &root).await.status,
            StatusCode::FORBIDDEN
        );
        // Missing file -> 404
        assert_eq!(
            static_get_async("/missing.html", &root).await.status,
            StatusCode::NOT_FOUND
        );
        // Missing doc_root -> 404
        assert_eq!(
            static_get_async("/", &base.join("no-root")).await.status,
            StatusCode::NOT_FOUND
        );

        // MIME guesses
        assert_eq!(
            mime_guess(Path::new("a.js")),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(mime_guess(Path::new("a.json")), "application/json");
        assert_eq!(mime_guess(Path::new("a.svg")), "image/svg+xml");
        assert_eq!(mime_guess(Path::new("a.png")), "image/png");
        assert_eq!(mime_guess(Path::new("a.gif")), "image/gif");
        assert_eq!(mime_guess(Path::new("a.ico")), "image/vnd.microsoft.icon");
        assert_eq!(mime_guess(Path::new("a.jpg")), "image/jpeg");
        assert_eq!(mime_guess(Path::new("a.txt")), "text/plain; charset=utf-8");
        assert_eq!(mime_guess(Path::new("a.bin")), "application/octet-stream");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn builtin_ui_renders_all_routes_and_escapes_xss_and_credentials() {
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.cupsd.policies.push(cups_config::default_policy());
        cfg.files.system_group_names = vec!["lpadmin".into()];

        let mut reg = Registry::default();
        let mut p = Printer::new("office", "ipp://alice:supersecret@10.0.0.5/ipp/print");
        p.info = Some("<script>alert(1)</script>".into());
        p.location = Some("Floor 2 & Lab".into());
        p.make_model = Some("Generic \"Laser\"".into());
        p.reasons = vec!["toner-low-warning".into()];
        reg.add(p);
        reg.default = Some("office".into());

        let mut c = Printer::new_class("pool");
        c.add_member("office");
        c.state = pstate::STOPPED;
        c.accepting = false;
        reg.add(c);
        let reg = RwLock::new(reg);

        let mut jobs = Jobs::default();
        let mut j1 = Job::new(1, "office", "<b>alice</b>");
        j1.title = "Doc <1>".into();
        let mut j2 = Job::new(2, "office", "bob");
        j2.state = JobState::Completed;
        jobs.by_id.insert(1, j1);
        jobs.by_id.insert(2, j2);
        let jobs = RwLock::new(jobs);

        let m = Metrics::default();
        let sys_groups = vec!["lpadmin".to_string()];
        let user_groups = vec!["users".to_string()];
        let mk_ctx = |user: Option<&'static str>, groups: &'static [String], is_local: bool| {
            // Note: helper built below inline with borrowed lifetimes.
            (user, groups, is_local)
        };
        let _ = mk_ctx;
        let local_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let anon_subj = Subject {
            user: None,
            groups: &[],
            system_groups: &cfg.files.system_group_names,
            addr: local_ip,
            host: "localhost",
            encrypted: false,
        };
        let anon_ctx = WebRequestContext {
            is_local: true,
            subject: &anon_subj,
            auth_scheme: AuthScheme::None,
        };
        let charlie_subj = Subject {
            user: Some("charlie"),
            groups: &user_groups,
            system_groups: &cfg.files.system_group_names,
            addr: local_ip,
            host: "localhost",
            encrypted: false,
        };
        let charlie_ctx = WebRequestContext {
            is_local: true,
            subject: &charlie_subj,
            auth_scheme: AuthScheme::Basic,
        };
        let owner_subj = Subject {
            user: Some("<b>alice</b>"),
            groups: &[],
            system_groups: &cfg.files.system_group_names,
            addr: local_ip,
            host: "localhost",
            encrypted: false,
        };
        let owner_ctx = WebRequestContext {
            is_local: true,
            subject: &owner_subj,
            auth_scheme: AuthScheme::Basic,
        };
        let admin_subj = Subject {
            user: Some("admin"),
            groups: &sys_groups,
            system_groups: &cfg.files.system_group_names,
            addr: local_ip,
            host: "localhost",
            encrypted: false,
        };
        let admin_ctx = WebRequestContext {
            is_local: true,
            subject: &admin_subj,
            auth_scheme: AuthScheme::Basic,
        };

        // Home
        let home = render_builtin_ui("/", &cfg, &reg, &jobs, &m, "print<host>", anon_ctx).unwrap();
        assert_eq!(home.status, StatusCode::OK);
        let home_s = String::from_utf8(home.body).unwrap();
        assert!(home_s.contains("Printers: 1"));
        assert!(home_s.contains("Classes: 1"));
        assert!(home_s.contains("print&lt;host&gt;"));

        // Printers list & detail (XSS escaped + credentials redacted!)
        let plist = render_builtin_ui("/printers", &cfg, &reg, &jobs, &m, "srv", anon_ctx).unwrap();
        let plist_s = String::from_utf8(plist.body).unwrap();
        assert!(plist_s.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!plist_s.contains("<script>"));

        let pdet =
            render_builtin_ui("/printers/office", &cfg, &reg, &jobs, &m, "srv", anon_ctx).unwrap();
        let pdet_s = String::from_utf8(pdet.body).unwrap();
        assert!(pdet_s.contains("***@10.0.0.5"));
        assert!(!pdet_s.contains("supersecret"));
        // Requesting class under /printers/ returns None
        assert!(
            render_builtin_ui("/printers/pool", &cfg, &reg, &jobs, &m, "srv", anon_ctx).is_none()
        );

        // Classes list & detail
        let clist = render_builtin_ui("/classes", &cfg, &reg, &jobs, &m, "srv", anon_ctx).unwrap();
        assert!(String::from_utf8(clist.body).unwrap().contains("pool"));
        let cdet =
            render_builtin_ui("/classes/pool", &cfg, &reg, &jobs, &m, "srv", anon_ctx).unwrap();
        assert!(String::from_utf8(cdet.body).unwrap().contains("office"));

        // Privacy enforcement on `/jobs`:
        // 1. Anonymous caller MUST see "Withheld" for title and username!
        let j_anon = render_builtin_ui(
            "/jobs?which_jobs=all",
            &cfg,
            &reg,
            &jobs,
            &m,
            "srv",
            anon_ctx,
        )
        .unwrap();
        let j_anon_s = String::from_utf8(j_anon.body).unwrap();
        assert!(j_anon_s.contains("<td>1</td>"));
        assert!(j_anon_s.contains("<td>2</td>"));
        assert!(j_anon_s.contains("<td>Withheld</td><td>Withheld</td>"));
        assert!(!j_anon_s.contains("Doc &lt;1&gt;"));
        assert!(!j_anon_s.contains("&lt;b&gt;alice&lt;/b&gt;"));
        assert!(!j_anon_s.contains("<td>bob</td>"));

        // 2. Non-owner authenticated user (`charlie`) MUST also see "Withheld"!
        let j_other =
            render_builtin_ui("/jobs", &cfg, &reg, &jobs, &m, "srv", charlie_ctx).unwrap();
        let j_other_s = String::from_utf8(j_other.body).unwrap();
        assert!(j_other_s.contains("<td>Withheld</td><td>Withheld</td>"));
        assert!(!j_other_s.contains("Doc &lt;1&gt;"));

        // 3. `@OWNER` sees their own job's title & username (still XSS-escaped), NOT others!
        let j_owner = render_builtin_ui(
            "/jobs?which_jobs=all",
            &cfg,
            &reg,
            &jobs,
            &m,
            "srv",
            owner_ctx,
        )
        .unwrap();
        let j_owner_s = String::from_utf8(j_owner.body).unwrap();
        assert!(j_owner_s.contains("Doc &lt;1&gt;"));
        assert!(j_owner_s.contains("&lt;b&gt;alice&lt;/b&gt;"));
        assert!(!j_owner_s.contains("<td>bob</td>"));

        // 4. `@SYSTEM` admin sees all jobs' real titles & usernames (including active/completed filters)!
        let j_act = render_builtin_ui("/jobs", &cfg, &reg, &jobs, &m, "srv", admin_ctx).unwrap();
        let j_act_s = String::from_utf8(j_act.body).unwrap();
        assert!(j_act_s.contains("Doc &lt;1&gt;"));
        assert!(!j_act_s.contains("<td>2</td>"));

        let j_comp = render_builtin_ui(
            "/jobs?which_jobs=completed",
            &cfg,
            &reg,
            &jobs,
            &m,
            "srv",
            admin_ctx,
        )
        .unwrap();
        let j_comp_s = String::from_utf8(j_comp.body).unwrap();
        assert!(j_comp_s.contains("<td>2</td>"));
        assert!(j_comp_s.contains("Untitled"));
        assert!(j_comp_s.contains("<td>bob</td>"));

        // Unknown route -> None
        assert!(
            render_builtin_ui("/does-not-exist", &cfg, &reg, &jobs, &m, "srv", anon_ctx).is_none()
        );

        // Empty tables render cleanly
        let empty_reg = RwLock::new(Registry::default());
        let empty_jobs = RwLock::new(Jobs::default());
        assert!(String::from_utf8(
            render_builtin_ui(
                "/printers",
                &cfg,
                &empty_reg,
                &empty_jobs,
                &m,
                "srv",
                anon_ctx
            )
            .unwrap()
            .body
        )
        .unwrap()
        .contains("No printers configured"));
        assert!(String::from_utf8(
            render_builtin_ui("/jobs", &cfg, &empty_reg, &empty_jobs, &m, "srv", anon_ctx)
                .unwrap()
                .body
        )
        .unwrap()
        .contains("No matching jobs"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn job_privacy_policy_tokens_and_fail_closed_edge_cases() {
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.system_group_names = vec!["lpadmin".into()];

        // Missing policy fails closed for anonymous/non-owner AND for `"root"` lacking SystemGroup (`CRYPTO-19`),
        // allowing owner and real `@SYSTEM` members.
        assert!(should_redact_web_job_attr(
            &cfg,
            "missing",
            "alice",
            "job-name",
            None,
            &[]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "missing",
            "alice",
            "job-name",
            Some("alice"),
            &[]
        ));
        assert!(should_redact_web_job_attr(
            &cfg,
            "missing",
            "alice",
            "job-name",
            Some("root"),
            &[]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "missing",
            "alice",
            "job-name",
            Some("root"),
            &["lpadmin".into()]
        ));

        // Custom policies covering `all`, `none`, `default`, `@group`, named user, and JobPrivateValues variants.
        let mk_pol = |name: &str, access: &[&str], values: &[&str]| cups_config::Policy {
            name: name.into(),
            ops: Vec::new(),
            job_access: access.iter().map(|s| (*s).to_string()).collect(),
            job_values: values.iter().map(|s| (*s).to_string()).collect(),
            sub_access: Vec::new(),
            sub_values: Vec::new(),
        };
        let open = mk_pol("open", &["all"], &[]);
        let custom = mk_pol(
            "custom",
            &["none", "default", "@staff", "auditor"],
            &["job-name"],
        );
        let strict = mk_pol("strict", &["none"], &["all"]);
        let relaxed = mk_pol("relaxed", &["none"], &["none"]);
        cfg.cupsd.policies = vec![open, custom, strict, relaxed];

        assert!(!should_redact_web_job_attr(
            &cfg,
            "open",
            "alice",
            "job-name",
            None,
            &[]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "custom",
            "alice",
            "job-name",
            Some("bob"),
            &["staff".into()]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "custom",
            "alice",
            "job-name",
            Some("auditor"),
            &[]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "custom",
            "alice",
            "job-name",
            Some("alice"),
            &[]
        ));
        // Custom hides only `job-name` for anonymous, not `job-originating-user-name`.
        assert!(should_redact_web_job_attr(
            &cfg,
            "custom",
            "alice",
            "job-name",
            None,
            &[]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "custom",
            "alice",
            "job-originating-user-name",
            None,
            &[]
        ));
        // `JobPrivateValues all` hides non-core attrs, keeps core attrs.
        assert!(should_redact_web_job_attr(
            &cfg,
            "strict",
            "alice",
            "job-name",
            None,
            &[]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "strict",
            "alice",
            "job-id",
            None,
            &[]
        ));
        // `JobPrivateValues none` hides nothing.
        assert!(!should_redact_web_job_attr(
            &cfg,
            "relaxed",
            "alice",
            "job-name",
            None,
            &[]
        ));
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn crypto19_crypto30_crypto43_bug79_web_acl_shared_case_and_fifo() {
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.files.system_group_names = vec!["lpadmin".into()];
        let mut pol = cups_config::default_policy();
        pol.job_access = vec!["@owner".into(), "@system".into(), "Carol".into()];
        cfg.cupsd.policies.push(pol);

        let reg = RwLock::new(Registry::default());
        {
            let mut r = reg.write().unwrap();
            let mut pub_p = Printer::new("pub_q", "ipp://10.0.0.1/ipp");
            pub_p.shared = true;
            pub_p.users = vec!["alice".into()];
            pub_p.deny_users = false;
            r.add(pub_p);

            let mut priv_p = Printer::new("priv_q", "ipp://10.0.0.2/ipp");
            priv_p.shared = false;
            r.add(priv_p);

            let mut denied_p = Printer::new("denied_q", "ipp://10.0.0.3/ipp");
            denied_p.shared = true;
            denied_p.users = vec!["bob".into()];
            denied_p.deny_users = true;
            r.add(denied_p);
        }
        let jobs = RwLock::new(Jobs::default());
        {
            let mut jg = jobs.write().unwrap();
            let mut j1 = Job::new(1, "priv_q", "alice");
            j1.title = "SecretPrivJob".into();
            jg.by_id.insert(1, j1);
            let mut j2 = Job::new(2, "pub_q", "alice");
            j2.title = "PublicQueueJob".into();
            jg.by_id.insert(2, j2);
        }
        let m = Metrics::new(0);

        // CRYPTO-19: Remote user `bob` cannot see `Shared No` (`priv_q`), cannot see
        // `AllowUser alice` (`pub_q`), and cannot see `DenyUser bob` (`denied_q`).
        let bob_groups: Vec<String> = vec![];
        let bob_subj = Subject {
            user: Some("bob"),
            groups: &bob_groups,
            system_groups: &cfg.files.system_group_names,
            addr: "203.0.113.5".parse().unwrap(),
            host: "",
            encrypted: true,
        };
        let remote_bob = WebRequestContext {
            is_local: false,
            subject: &bob_subj,
            auth_scheme: AuthScheme::Basic,
        };
        let list_bob =
            render_builtin_ui("/printers", &cfg, &reg, &jobs, &m, "srv", remote_bob).unwrap();
        let list_bob_s = String::from_utf8(list_bob.body).unwrap();
        assert!(!list_bob_s.contains("priv_q"), "{list_bob_s}");
        assert!(!list_bob_s.contains("pub_q"), "{list_bob_s}");
        assert!(!list_bob_s.contains("denied_q"), "{list_bob_s}");
        assert!(
            render_builtin_ui("/printers/priv_q", &cfg, &reg, &jobs, &m, "srv", remote_bob)
                .is_none()
        );
        // Jobs for invisible queues are also filtered out of `/jobs`!
        let jobs_bob = render_builtin_ui(
            "/jobs?which_jobs=all",
            &cfg,
            &reg,
            &jobs,
            &m,
            "srv",
            remote_bob,
        )
        .unwrap();
        let jobs_bob_s = String::from_utf8(jobs_bob.body).unwrap();
        assert!(!jobs_bob_s.contains("priv_q"), "{jobs_bob_s}");
        assert!(!jobs_bob_s.contains("pub_q"), "{jobs_bob_s}");

        // CRYPTO-19 + CRYPTO-30: `root` without `@SYSTEM` group membership MUST NOT bypass
        // redaction, while lowercase `@owner`, `@system`, and case-insensitive `carol` match!
        assert!(should_redact_web_job_attr(
            &cfg,
            "default",
            "alice",
            "job-name",
            Some("root"),
            &[]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "default",
            "alice",
            "job-name",
            Some("ALICE"),
            &[]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "default",
            "alice",
            "job-name",
            Some("carol"),
            &[]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "default",
            "alice",
            "job-name",
            Some("ops"),
            &["lpadmin".into()]
        ));

        // CRYPTO-43: Case-mismatch static request MUST fail closed (never serve `hello.txt` for `/HELLO.txt`).
        let root = tmp_dir("web_c43_b79");
        std::fs::write(root.join("hello.txt"), b"ok").unwrap();
        assert_eq!(
            static_get_async("/hello.txt", &root).await.status,
            StatusCode::OK
        );
        let mismatch = static_get_async("/HELLO.txt", &root).await;
        assert_ne!(mismatch.status, StatusCode::OK);

        // BUG-79: FIFO inside DocumentRoot fails fast without blocking (`O_NONBLOCK`).
        let fifo = root.join("trap.fifo");
        let mk = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(mk.success());
        let fifo_resp = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            static_get_async("/trap.fifo", &root),
        )
        .await
        .expect("FIFO static_get_async must not block!");
        assert_ne!(fifo_resp.status, StatusCode::OK);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn web_static_edge_cases_visibility_and_private_values_branches() {
        let root = tmp_dir("web_edges");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub").join("ok.txt"), b"hi").unwrap();

        // CurDir segment, empty resolved path (`/.`), ParentDir, and oversized sparse file (> MAX_STATIC_FILE_BYTES).
        assert_eq!(
            static_get_async("/sub/./ok.txt", &root).await.status,
            StatusCode::OK
        );
        assert_eq!(
            static_get_async("/.", &root).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            static_get_async("/sub/../../etc/passwd", &root)
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        let huge = root.join("huge.bin");
        let f = std::fs::File::create(&huge).unwrap();
        f.set_len(MAX_STATIC_FILE_BYTES + 1).unwrap();
        drop(f);
        assert_eq!(
            static_get_async("/huge.bin", &root).await.status,
            StatusCode::TOO_LARGE
        );
        let canon_root = std::fs::canonicalize(&root).unwrap();
        assert_eq!(
            read_static_file_nofol(&canon_root.join("absent.bin")),
            Err(StatusCode::NOT_FOUND)
        );
        let sym_bad = canon_root.join("sym_bad.txt");
        std::os::unix::fs::symlink(canon_root.join("sub").join("ok.txt"), &sym_bad).unwrap();
        assert_eq!(read_static_file_nofol(&sym_bad), Err(StatusCode::FORBIDDEN));
        assert_eq!(escape_html("it's <ok>"), "it&#x27;s &lt;ok&gt;");

        // `printer_visible_to_web_caller` anonymous & group ACL paths + deleted printer in `can_view_job_in_web_ui`.
        let mut cfg = Config {
            cupsd: cups_config::CupsdConfig::defaults(),
            files: cups_config::CupsFilesConfig::defaults(),
        };
        cfg.cupsd.policies.push(cups_config::default_policy());
        let anon_subj = Subject {
            user: None,
            groups: &[],
            system_groups: &cfg.files.system_group_names,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        let anon_ctx = WebRequestContext {
            is_local: true,
            subject: &anon_subj,
            auth_scheme: AuthScheme::None,
        };
        let mut p_deny = Printer::new("pdeny", "file:///dev/null");
        p_deny.deny_users = true;
        p_deny.users = vec!["mallory".into()];
        assert!(!printer_visible_to_web_caller(&cfg, &p_deny, &anon_ctx));

        let mut p_all = Printer::new("pall", "file:///dev/null");
        p_all.users = vec!["@ALL".into()];
        assert!(printer_visible_to_web_caller(&cfg, &p_all, &anon_ctx));

        let eng_groups = vec!["eng".to_string()];
        let alice_subj = Subject {
            user: Some("alice"),
            groups: &eng_groups,
            system_groups: &cfg.files.system_group_names,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        let alice_ctx = WebRequestContext {
            is_local: true,
            subject: &alice_subj,
            auth_scheme: AuthScheme::Basic,
        };
        assert!(printer_visible_to_web_caller(&cfg, &p_all, &alice_ctx));
        let mut p_grp = Printer::new("pgrp", "file:///dev/null");
        p_grp.users = vec!["@eng".into()];
        assert!(printer_visible_to_web_caller(&cfg, &p_grp, &alice_ctx));

        // Job whose destination printer is absent falls back to `default_policy`.
        let reg = Registry::default();
        let orphan_job = job::Job::new(1, "deleted-printer", "alice");
        let _ = can_view_job_in_web_ui(&cfg, &reg, &orphan_job, "default", &alice_ctx);

        // `should_redact_web_job_attr`: empty `job_access` / `job_values`, `valid-user`, and `default` values.
        let mut pol = cups_config::default_policy();
        pol.name = "web-edge".into();
        pol.job_access.clear();
        pol.job_values.clear();
        cfg.cupsd.policies.push(pol);
        assert!(should_redact_web_job_attr(
            &cfg,
            "web-edge",
            "alice",
            "job-name",
            None,
            &[]
        ));
        assert!(!should_redact_web_job_attr(
            &cfg,
            "web-edge",
            "alice",
            "job-priority",
            None,
            &[]
        ));

        let mut pol2 = cups_config::default_policy();
        pol2.name = "web-valid-user".into();
        pol2.job_access = vec!["valid-user".into()];
        pol2.job_values = vec!["default".into()];
        cfg.cupsd.policies.push(pol2);
        assert!(!should_redact_web_job_attr(
            &cfg,
            "web-valid-user",
            "alice",
            "job-name",
            Some("bob"),
            &[]
        ));
        assert!(should_redact_web_job_attr(
            &cfg,
            "web-valid-user",
            "alice",
            "job-name",
            None,
            &[]
        ));

        let _ = std::fs::remove_dir_all(&root);
    }
}
