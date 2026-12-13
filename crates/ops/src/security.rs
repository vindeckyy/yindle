//! Authorization, privacy redaction (`JobPrivate*` / `SubscriptionPrivate*`),
//! user ACL (`AllowUser` / `DenyUser`), and job quota/limit enforcement.

use authz::{AccessDecision, AuthScheme, Subject};
use cups_config::{AuthLevel, AuthType, Location, Policy, Satisfy};
use ipp_codec::{ops::op, ops::status, tags, IppMessage};
use printer::{Printer, ValidationError};

use crate::common::send_status;
use crate::ctx::{Ctx, DispatchOutcome};

/// Return `true` if `op_id` is an administrative IPP operation that must
/// target `/admin` or `/admin/` (`CRYPTO-03`).
///
/// Exported so `bins/cupsd/src/server.rs` can enforce `<Location /admin>`
/// host ACLs, `Encryption Required`, and `AuthType` before dispatching into
/// `ops::dispatch_async`.
#[must_use]
pub const fn is_admin_operation(op_id: u16) -> bool {
    matches!(
        op_id,
        op::CUPS_ADD_MODIFY_PRINTER
            | op::CUPS_DELETE_PRINTER
            | op::CUPS_ADD_MODIFY_CLASS
            | op::CUPS_DELETE_CLASS
            | op::CUPS_SET_DEFAULT
            | op::CUPS_CREATE_LOCAL_PRINTER
            | op::CUPS_GET_DEVICES
            | op::SET_PRINTER_ATTRIBUTES
            | op::PAUSE_PRINTER
            | op::RESUME_PRINTER
            | op::ENABLE_PRINTER
            | op::DISABLE_PRINTER
            | op::PAUSE_PRINTER_AFTER_CURRENT_JOB
            | op::HOLD_NEW_JOBS
            | op::RELEASE_HELD_NEW_JOBS
            | op::DEACTIVATE_PRINTER
            | op::ACTIVATE_PRINTER
            | op::RESTART_PRINTER
            | op::SHUTDOWN_PRINTER
            | op::STARTUP_PRINTER
            | op::CUPS_ACCEPT_JOBS
            | op::CUPS_REJECT_JOBS
            | op::CANCEL_JOBS
            | op::PURGE_JOBS
    )
}

/// Return `true` if `raw_path` canonicalizes strictly to `/admin` or `/admin/`
/// (`CRYPTO-03`).
///
/// Rejects control characters, backslashes, percent-encoded dot/slash tricks,
/// any `..` traversal segment, and non-`/admin` endpoints such as `/` or
/// `/printers/<name>`.
#[must_use]
pub fn is_admin_request_path(raw_path: &str) -> bool {
    let path_only = raw_path.split(['?', '#']).next().unwrap_or("");
    if !path_only.starts_with('/')
        || path_only.contains('\\')
        || path_only.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in path_only.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return false;
        }
        // Reject percent-encoding in the admin path segment so `/%61dmin` or
        // `/admin/%2e%2e/` can never smuggle past `<Location /admin>` checks.
        if seg.contains('%') {
            return false;
        }
        segs.push(seg);
    }
    segs.len() == 1 && segs[0] == "admin"
}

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

/// Default `SubscriptionPrivateValues` list when a policy specifies `default`.
const DEFAULT_SUB_PRIVATE_VALUES: &[&str] = &[
    "notify-events",
    "notify-pull-method",
    "notify-recipient-uri",
    "notify-subscriber-user-name",
    "notify-user-data",
];

/// Core identifying subscription attributes retained even under
/// `SubscriptionPrivateValues all`.
const CORE_PUBLIC_SUB_ATTRS: &[&str] = &[
    "notify-subscription-id",
    "notify-lease-duration",
    "notify-printer-uri",
    "notify-job-id",
];

/// Canonical fallback policy op for operations omitted from synthesized default
/// policies, ensuring they never silently fall through to anonymous `<Limit All>`.
fn fallback_policy_op(op_code: u16) -> Option<u32> {
    match op_code {
        op::CANCEL_DOCUMENT => Some(u32::from(op::CANCEL_JOB)),
        op::SET_DOCUMENT_ATTRIBUTES => Some(u32::from(op::SET_JOB_ATTRIBUTES)),
        op::RESUBMIT_JOB => Some(u32::from(op::RESTART_JOB)),
        op::CUPS_CREATE_LOCAL_PRINTER => Some(u32::from(op::CUPS_ADD_MODIFY_PRINTER)),
        _ => None,
    }
}

/// Build an `authz::Subject` strictly from verified session state:
/// - `user` is ONLY `ctx.username` (NEVER untrusted IPP `requesting-user-name`!)
/// - `host` is ONLY `ctx.peer_host` (NEVER attacker-controlled HTTP `Host:`!)
#[must_use]
pub fn authz_subject<'a>(ctx: &'a Ctx<'_>) -> Subject<'a> {
    Subject {
        user: ctx.username.as_deref(),
        groups: &ctx.user_groups,
        system_groups: &ctx.system_groups,
        addr: ctx.client_addr,
        host: ctx.peer_host_for_authz(),
        encrypted: ctx.is_encrypted,
    }
}

/// Resolve the effective `(policy_op_code, Location)` for `op_code` in
/// `policy_name`, honoring `fallback_policy_op` before `<Limit All>`.
fn resolved_policy_op<'a>(
    policies: &'a [Policy],
    policy_name: &str,
    op_code: u16,
) -> Option<(u32, &'a Location)> {
    let pol = policies.iter().find(|p| p.name == policy_name)?;
    let op_u32 = u32::from(op_code);
    let effective_op = if let Some(fallback) = fallback_policy_op(op_code) {
        if pol.ops.iter().any(|p| p.op == op_u32) {
            op_u32
        } else {
            fallback
        }
    } else {
        op_u32
    };
    let loc = authz::policy_op(pol, effective_op)?;
    Some((effective_op, loc))
}

/// Evaluate an IPP operation against the resolved `<Policy>` using fail-closed
/// `authz::check_op_for_auth` / `authz::check_op` plus `<Limit>` `AuthType`
/// scheme enforcement (M-2).
#[must_use]
pub fn evaluate_op_decision(
    ctx: &Ctx<'_>,
    policy_name: &str,
    op_code: u16,
    owner: Option<&str>,
) -> AccessDecision {
    let subj = authz_subject(ctx);
    let Some((effective_op, loc)) = resolved_policy_op(ctx.policy_defs, policy_name, op_code)
    else {
        return AccessDecision::Forbidden;
    };

    let requires_auth = loc.auth_level != AuthLevel::Anon || !loc.names.is_empty();
    let effective_auth = authz::resolve_auth_type(loc.auth_type, ctx.default_auth_type);

    // Delegate ACL + scheme enforcement to `authz::check_op_for_auth` whenever
    // `ctx.auth_method` is supplied or the caller is unauthenticated. When a
    // legacy caller/test sets `ctx.username` without `ctx.auth_method`, fall
    // back to `authz::check_op` while still enforcing `DefaultAuthType`.
    let decision = match (ctx.username.is_some(), ctx.auth_method.as_deref()) {
        (true, None) => {
            let base = authz::check_op(
                ctx.policy_defs,
                Some(policy_name),
                effective_op,
                &subj,
                owner,
            );
            match base {
                AccessDecision::UpgradeRequired | AccessDecision::Forbidden => base,
                AccessDecision::AuthRequired(_) => AccessDecision::AuthRequired(effective_auth),
                AccessDecision::Allowed => {
                    let host_ok = authz::host_allowed(loc, subj.addr, subj.host);
                    if (loc.satisfy == Satisfy::All || !host_ok)
                        && (loc.auth_type == AuthType::Negotiate
                            || (requires_auth
                                && matches!(effective_auth, AuthType::Negotiate | AuthType::None)))
                    {
                        AccessDecision::Forbidden
                    } else {
                        AccessDecision::Allowed
                    }
                }
            }
        }
        (_, method_opt) => {
            let scheme = method_opt.map_or(AuthScheme::None, AuthScheme::parse);
            authz::check_op_for_auth(
                ctx.policy_defs,
                Some(policy_name),
                effective_op,
                &subj,
                owner,
                scheme,
                ctx.default_auth_type,
            )
        }
    };

    // Policy IPP responses have no HTTP 501 mapping inside `ops`; fail closed as
    // `Forbidden` whenever `Negotiate` would otherwise challenge.
    match decision {
        AccessDecision::AuthRequired(at)
            if authz::resolve_auth_type(at, ctx.default_auth_type) == AuthType::Negotiate =>
        {
            AccessDecision::Forbidden
        }
        other => other,
    }
}

/// Authorize `op_code` against `policy_name` (and optional resource `owner`).
///
/// On denial, writes the appropriate IPP error status (`ERROR_NOT_AUTHENTICATED`,
/// `ERROR_CUPS_UPGRADE_REQUIRED`, or `ERROR_FORBIDDEN`), updates `outcome`
/// (`need_auth`, `auth_type`, `upgrade_required`), emits an audit record, and
/// returns `false`.
pub fn authorize_op(
    ctx: &Ctx<'_>,
    outcome: &mut DispatchOutcome,
    policy_name: &str,
    op_code: u16,
    owner: Option<&str>,
    target: Option<&str>,
) -> bool {
    let op_name = op::name(op_code);
    match evaluate_op_decision(ctx, policy_name, op_code, owner) {
        AccessDecision::Allowed => true,
        AccessDecision::AuthRequired(at) => {
            outcome.need_auth = true;
            outcome.auth_type = Some(at);
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_AUTHENTICATED,
                "Authentication required.",
            );
            ctx.audit(
                op_name,
                target,
                "auth-required",
                format!("policy={policy_name} auth_type={at:?}"),
            );
            false
        }
        AccessDecision::UpgradeRequired => {
            outcome.upgrade_required = true;
            send_status(
                &mut outcome.response,
                status::ERROR_CUPS_UPGRADE_REQUIRED,
                "Encryption required.",
            );
            ctx.audit(
                op_name,
                target,
                "upgrade-required",
                format!("policy={policy_name} TLS required"),
            );
            false
        }
        AccessDecision::Forbidden => {
            send_status(
                &mut outcome.response,
                status::ERROR_FORBIDDEN,
                "You do not have permission to access this resource.",
            );
            ctx.audit(
                op_name,
                target,
                "denied",
                format!("policy={policy_name} forbidden"),
            );
            false
        }
    }
}

/// Find the `<Policy>` definition by name (falling back to `"default"`).
fn find_policy<'a>(ctx: &'a Ctx<'_>, policy_name: &str) -> Option<&'a Policy> {
    ctx.policy_defs
        .iter()
        .find(|p| p.name == policy_name)
        .or_else(|| ctx.policy_defs.iter().find(|p| p.name == "default"))
}

/// Evaluate a `JobPrivateAccess` or `SubscriptionPrivateAccess` token list
/// (`CRYPTO-30`: case-insensitive `@OWNER`, `@SYSTEM`, and username matching).
fn has_private_access(ctx: &Ctx<'_>, access_list: &[String], owner: &str) -> bool {
    let tokens: Vec<&str> = if access_list.is_empty() {
        vec!["@OWNER", "@SYSTEM"]
    } else {
        access_list.iter().map(String::as_str).collect()
    };
    let is_owner = ctx
        .username
        .as_deref()
        .is_some_and(|u| u.eq_ignore_ascii_case(owner));

    for tok in tokens {
        if tok.eq_ignore_ascii_case("all") {
            return true;
        }
        if tok.eq_ignore_ascii_case("none") {
            continue;
        }
        if tok.eq_ignore_ascii_case("default") {
            if is_owner || ctx.is_system_admin() {
                return true;
            }
            continue;
        }
        if tok.eq_ignore_ascii_case("@OWNER") {
            if is_owner {
                return true;
            }
            continue;
        }
        if tok.eq_ignore_ascii_case("@SYSTEM") {
            if ctx.is_system_admin() {
                return true;
            }
            continue;
        }
        if tok.eq_ignore_ascii_case("valid-user") {
            if ctx.username.is_some() {
                return true;
            }
            continue;
        }
        if let Some(group) = tok.strip_prefix('@') {
            if ctx.username.is_some()
                && !group.is_empty()
                && ctx.user_groups.iter().any(|g| g == group)
            {
                return true;
            }
            continue;
        }
        if ctx
            .username
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case(tok))
        {
            return true;
        }
    }
    false
}

/// Return `true` ONLY when `policy_name` explicitly exposes `job-name` to
/// anonymous / system-wide observers such as the system D-Bus (`CRYPTO-18`,
/// `CRYPTO-20`).
///
/// Fails closed (`false`) if `policy_name` (and fallback `"default"`) is
/// missing, or if `JobPrivateValues` is omitted/empty (which defaults to
/// `"default"` covering `"job-name"`).
#[must_use]
pub fn is_job_name_public(policies: &[Policy], policy_name: &str) -> bool {
    let Some(pol) = policies
        .iter()
        .find(|p| p.name == policy_name)
        .or_else(|| policies.iter().find(|p| p.name == "default"))
    else {
        return false;
    };
    if pol.job_access.iter().any(|t| t.eq_ignore_ascii_case("all")) {
        return true;
    }
    !matches_private_value_list(
        &pol.job_values,
        "job-name",
        DEFAULT_JOB_PRIVATE_VALUES,
        CORE_PUBLIC_JOB_ATTRS,
    )
}

/// True if `attr_name` should be redacted from a job response for this caller.
#[must_use]
pub fn should_redact_job_attr(
    ctx: &Ctx<'_>,
    policy_name: &str,
    job_owner: &str,
    attr_name: &str,
) -> bool {
    let Some(pol) = find_policy(ctx, policy_name) else {
        // Fail closed on private attributes if policy missing.
        if ctx
            .username
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case(job_owner))
            || ctx.is_system_admin()
        {
            return false;
        }
        return DEFAULT_JOB_PRIVATE_VALUES
            .iter()
            .any(|v| v.eq_ignore_ascii_case(attr_name));
    };
    if has_private_access(ctx, &pol.job_access, job_owner) {
        return false;
    }
    matches_private_value_list(
        &pol.job_values,
        attr_name,
        DEFAULT_JOB_PRIVATE_VALUES,
        CORE_PUBLIC_JOB_ATTRS,
    )
}

/// True if `attr_name` should be redacted from a subscription response for this caller.
#[must_use]
pub fn should_redact_sub_attr(
    ctx: &Ctx<'_>,
    policy_name: &str,
    sub_owner: &str,
    attr_name: &str,
) -> bool {
    let Some(pol) = find_policy(ctx, policy_name) else {
        if ctx
            .username
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case(sub_owner))
            || ctx.is_system_admin()
        {
            return false;
        }
        return DEFAULT_SUB_PRIVATE_VALUES
            .iter()
            .any(|v| v.eq_ignore_ascii_case(attr_name));
    };
    if has_private_access(ctx, &pol.sub_access, sub_owner) {
        return false;
    }
    matches_private_value_list(
        &pol.sub_values,
        attr_name,
        DEFAULT_SUB_PRIVATE_VALUES,
        CORE_PUBLIC_SUB_ATTRS,
    )
}

fn matches_private_value_list(
    values: &[String],
    attr_name: &str,
    defaults: &[&str],
    core_public: &[&str],
) -> bool {
    // CRYPTO-20: Custom `<Policy>` blocks omitting `JobPrivateValues` or
    // `SubscriptionPrivateValues` must fail closed like `"default"`, never open.
    if values.is_empty() {
        return defaults.iter().any(|d| d.eq_ignore_ascii_case(attr_name));
    }
    for v in values {
        if v.eq_ignore_ascii_case("none") {
            return false;
        }
        if v.eq_ignore_ascii_case("all") {
            return !core_public
                .iter()
                .any(|c| c.eq_ignore_ascii_case(attr_name));
        }
        if v.eq_ignore_ascii_case("default") {
            if defaults.iter().any(|d| d.eq_ignore_ascii_case(attr_name)) {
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

/// Check per-printer `AllowUser` / `DenyUser` ACL strictly against verified
/// session identity (`ctx.username`), NEVER untrusted IPP `requesting-user-name`.
///
/// - `@SYSTEM` administrators bypass per-queue user restrictions (matching CUPS).
/// - When `ctx.username` is `None`:
///   - `AllowUser` permits anonymous access ONLY if `@ALL` or `all` is listed.
///   - `DenyUser` fails closed (`false`) because an unauthenticated caller
///     cannot prove they are not in the deny list.
#[must_use]
pub fn check_printer_user_allowed(ctx: &Ctx<'_>, printer: &Printer) -> bool {
    if printer.users.is_empty() || ctx.is_system_admin() {
        return true;
    }
    let Some(auth_user) = ctx.username.as_deref() else {
        if printer.deny_users {
            return false;
        }
        return printer
            .users
            .iter()
            .any(|u| u.eq_ignore_ascii_case("@ALL") || u.eq_ignore_ascii_case("all"));
    };
    let matches_entry = |entry: &str| -> bool {
        if entry.eq_ignore_ascii_case("@ALL") || entry.eq_ignore_ascii_case("all") {
            return true;
        }
        if let Some(group) = entry.strip_prefix('@') {
            return !group.is_empty() && ctx.user_groups.iter().any(|g| g == group);
        }
        entry.eq_ignore_ascii_case(auth_user)
    };
    let listed = printer.users.iter().any(|u| matches_entry(u));
    if printer.deny_users {
        !listed
    } else {
        listed
    }
}

/// Enforce per-printer `AllowUser` / `DenyUser` ACL for job operations.
///
/// Signals HTTP `401` (`need_auth = true`, `ERROR_NOT_AUTHENTICATED`) when an
/// unauthenticated caller is rejected by a queue ACL, and `ERROR_NOT_AUTHORIZED`
/// when an authenticated caller is denied.
pub fn enforce_printer_user_allowed(
    ctx: &Ctx<'_>,
    outcome: &mut DispatchOutcome,
    printer: &Printer,
    op_code: u16,
) -> bool {
    // BUG-63: `@SYSTEM` administrators (and unrestricted queues) bypass
    // per-printer `AllowUser`/`DenyUser` BEFORE checking `DefaultAuthType None`.
    if printer.users.is_empty() || ctx.is_system_admin() {
        return true;
    }

    let effective_default = authz::resolve_auth_type(AuthType::Default, ctx.default_auth_type);
    let allow_all = !printer.deny_users
        && printer
            .users
            .iter()
            .any(|u| u.eq_ignore_ascii_case("@ALL") || u.eq_ignore_ascii_case("all"));

    if !allow_all && ctx.username.is_some() {
        if matches!(effective_default, AuthType::Negotiate | AuthType::None) {
            send_status(
                &mut outcome.response,
                status::ERROR_FORBIDDEN,
                "Authentication scheme is disabled or unsupported.",
            );
            ctx.audit(
                op::name(op_code),
                Some(&printer.name),
                "denied",
                format!("printer user ACL blocked under {effective_default:?}"),
            );
            return false;
        }
        if let Some(method) = ctx.auth_method.as_deref() {
            if !authz::scheme_matches_auth_type(effective_default, AuthScheme::parse(method)) {
                outcome.need_auth = true;
                outcome.auth_type = Some(AuthType::Default);
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_AUTHENTICATED,
                    format!("Authentication required to access \"{}\".", printer.name),
                );
                ctx.audit(
                    op::name(op_code),
                    Some(&printer.name),
                    "auth-required",
                    format!("auth_method={method} mismatches {effective_default:?}"),
                );
                return false;
            }
        }
    }

    if check_printer_user_allowed(ctx, printer) {
        return true;
    }
    if let Some(auth_user) = ctx.username.as_deref() {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_AUTHORIZED,
            format!(
                "User \"{auth_user}\" is not allowed to access \"{}\".",
                printer.name
            ),
        );
        ctx.audit(
            op::name(op_code),
            Some(&printer.name),
            "denied",
            format!("user {auth_user} denied by printer ACL"),
        );
    } else if matches!(effective_default, AuthType::Negotiate | AuthType::None) {
        send_status(
            &mut outcome.response,
            status::ERROR_FORBIDDEN,
            "Authentication scheme is disabled or unsupported.",
        );
        ctx.audit(
            op::name(op_code),
            Some(&printer.name),
            "denied",
            format!("printer user ACL failed closed under {effective_default:?}"),
        );
    } else {
        outcome.need_auth = true;
        outcome.auth_type = Some(AuthType::Default);
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_AUTHENTICATED,
            format!("Authentication required to access \"{}\".", printer.name),
        );
        ctx.audit(
            op::name(op_code),
            Some(&printer.name),
            "auth-required",
            "printer user ACL requires authentication",
        );
    }
    false
}

/// Determine job/subscription originating user metadata (NOT for authorization!).
/// Uses verified `ctx.username` whenever authenticated, falling back to IPP
/// `requesting-user-name` only when policy permitted an unauthenticated request.
#[must_use]
pub fn originating_user(req: &IppMessage, ctx: &Ctx<'_>) -> String {
    ctx.username
        .clone()
        .or_else(|| {
            req.find(tags::OPERATION, "requesting-user-name")
                .and_then(|a| a.text().map(std::borrow::Cow::into_owned))
        })
        .or_else(|| ctx.requesting_user.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "anonymous".into())
}

/// Extract and normalize the filesystem path from a `file:` URI (`CRYPTO-37`).
fn extract_file_device_path(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    let path_only = rest.split(['?', '#']).next().unwrap_or(rest);
    let raw_path = if path_only.len() >= 11 && path_only[..11].eq_ignore_ascii_case("//localhost") {
        &path_only[11..]
    } else if let Some(after) = path_only.strip_prefix("//") {
        after
    } else {
        path_only
    };
    if !raw_path.starts_with('/') {
        return None;
    }

    // Percent-decode while rejecting NUL, control chars, or encoded path separators.
    let bytes = raw_path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                let Ok(b) = u8::try_from((h << 4) | l) else {
                    return None;
                };
                if b < 0x20 || b == 0x7f || matches!(b, b'/' | b'\\') {
                    return None;
                }
                decoded.push(b);
                i += 3;
                continue;
            }
            return None;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let text = String::from_utf8(decoded).ok()?;
    // Collapse redundant slashes and reject traversal components after decoding.
    let mut parts = Vec::new();
    for seg in text.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    Some(format!("/{}", parts.join("/")))
}

// ---------- Fail-closed linear-time ERE matcher for `FileDevice` (`CRYPTO-37`) ----------

const FILE_REGEX_MAX_STATES: usize = 512;
const FILE_REGEX_MAX_DEPTH: usize = 16;

#[derive(Clone)]
enum FdInst {
    Char(char),
    Any,
    Class {
        ranges: Vec<(char, char)>,
        neg: bool,
    },
    Start,
    End,
    Jmp(usize),
    Split(usize, usize),
    Match,
}

enum FdAst {
    Empty,
    Char(char),
    Any,
    Class {
        ranges: Vec<(char, char)>,
        neg: bool,
    },
    Start,
    End,
    Seq(Vec<FdAst>),
    Alt(Vec<FdAst>),
    Star(Box<FdAst>),
    Plus(Box<FdAst>),
    Quest(Box<FdAst>),
}

struct FdRegexParser<'a> {
    chars: &'a [char],
    pos: usize,
    nodes: usize,
}

impl FdRegexParser<'_> {
    fn bump_node(&mut self) -> Option<()> {
        self.nodes = self.nodes.checked_add(1)?;
        (self.nodes <= FILE_REGEX_MAX_STATES).then_some(())
    }

    fn parse_alt(&mut self, depth: usize) -> Option<FdAst> {
        if depth > FILE_REGEX_MAX_DEPTH {
            return None;
        }
        let mut branches = vec![self.parse_seq(depth)?];
        while self.chars.get(self.pos) == Some(&'|') {
            self.pos += 1;
            branches.push(self.parse_seq(depth)?);
        }
        if branches.len() == 1 {
            branches.pop()
        } else {
            self.bump_node()?;
            Some(FdAst::Alt(branches))
        }
    }

    fn parse_seq(&mut self, depth: usize) -> Option<FdAst> {
        let mut items = Vec::new();
        while let Some(&c) = self.chars.get(self.pos) {
            if c == ')' || c == '|' {
                break;
            }
            let atom = self.parse_atom(depth)?;
            let quantified = match self.chars.get(self.pos) {
                Some('*') => {
                    self.pos += 1;
                    self.bump_node()?;
                    FdAst::Star(Box::new(atom))
                }
                Some('+') => {
                    self.pos += 1;
                    self.bump_node()?;
                    FdAst::Plus(Box::new(atom))
                }
                Some('?') => {
                    self.pos += 1;
                    self.bump_node()?;
                    FdAst::Quest(Box::new(atom))
                }
                _ => atom,
            };
            // Reject stacked quantifiers or unsupported `{m,n}` intervals fail-closed.
            if matches!(self.chars.get(self.pos), Some('*' | '+' | '?' | '{' | '}')) {
                return None;
            }
            items.push(quantified);
        }
        match items.len() {
            0 => Some(FdAst::Empty),
            1 => items.pop(),
            _ => {
                self.bump_node()?;
                Some(FdAst::Seq(items))
            }
        }
    }

    fn parse_atom(&mut self, depth: usize) -> Option<FdAst> {
        let c = *self.chars.get(self.pos)?;
        match c {
            '^' => {
                self.pos += 1;
                self.bump_node()?;
                Some(FdAst::Start)
            }
            '$' => {
                self.pos += 1;
                self.bump_node()?;
                Some(FdAst::End)
            }
            '.' => {
                self.pos += 1;
                self.bump_node()?;
                Some(FdAst::Any)
            }
            '(' => {
                self.pos += 1;
                let inner = self.parse_alt(depth + 1)?;
                if self.chars.get(self.pos) != Some(&')') {
                    return None;
                }
                self.pos += 1;
                Some(inner)
            }
            '[' => {
                self.pos += 1;
                self.parse_class()
            }
            '\\' => {
                self.pos += 1;
                let esc = *self.chars.get(self.pos)?;
                self.pos += 1;
                self.bump_node()?;
                Some(FdAst::Char(esc))
            }
            '*' | '+' | '?' | '{' | '}' | ')' | '|' => None,
            lit => {
                self.pos += 1;
                self.bump_node()?;
                Some(FdAst::Char(lit))
            }
        }
    }

    fn parse_class(&mut self) -> Option<FdAst> {
        let neg = self.chars.get(self.pos) == Some(&'^');
        if neg {
            self.pos += 1;
        }
        let mut ranges = Vec::new();
        while let Some(&c) = self.chars.get(self.pos) {
            if c == ']' && !ranges.is_empty() {
                self.pos += 1;
                self.bump_node()?;
                return Some(FdAst::Class { ranges, neg });
            }
            let lo = if c == '\\' {
                self.pos += 1;
                let esc = *self.chars.get(self.pos)?;
                self.pos += 1;
                esc
            } else {
                self.pos += 1;
                c
            };
            if self.chars.get(self.pos) == Some(&'-')
                && self.chars.get(self.pos + 1).is_some_and(|&n| n != ']')
            {
                self.pos += 1;
                let hi = if self.chars.get(self.pos) == Some(&'\\') {
                    self.pos += 1;
                    let esc = *self.chars.get(self.pos)?;
                    self.pos += 1;
                    esc
                } else {
                    let ch = *self.chars.get(self.pos)?;
                    self.pos += 1;
                    ch
                };
                if lo > hi {
                    return None;
                }
                ranges.push((lo, hi));
            } else {
                ranges.push((lo, lo));
            }
        }
        None
    }
}

fn compile_fd_ast(ast: &FdAst, prog: &mut Vec<FdInst>) -> Option<()> {
    if prog.len() >= FILE_REGEX_MAX_STATES {
        return None;
    }
    match ast {
        FdAst::Empty => {}
        FdAst::Char(c) => prog.push(FdInst::Char(*c)),
        FdAst::Any => prog.push(FdInst::Any),
        FdAst::Class { ranges, neg } => prog.push(FdInst::Class {
            ranges: ranges.clone(),
            neg: *neg,
        }),
        FdAst::Start => prog.push(FdInst::Start),
        FdAst::End => prog.push(FdInst::End),
        FdAst::Seq(items) => {
            for item in items {
                compile_fd_ast(item, prog)?;
            }
        }
        FdAst::Alt(branches) => {
            let mut jmps = Vec::with_capacity(branches.len());
            for (idx, br) in branches.iter().enumerate() {
                if idx + 1 < branches.len() {
                    let split_pos = prog.len();
                    prog.push(FdInst::Split(split_pos + 1, 0));
                    compile_fd_ast(br, prog)?;
                    let jmp_pos = prog.len();
                    prog.push(FdInst::Jmp(0));
                    jmps.push(jmp_pos);
                    let next_br = prog.len();
                    prog[split_pos] = FdInst::Split(split_pos + 1, next_br);
                } else {
                    compile_fd_ast(br, prog)?;
                }
            }
            let end_pos = prog.len();
            for j in jmps {
                prog[j] = FdInst::Jmp(end_pos);
            }
        }
        FdAst::Star(inner) => {
            let split_pos = prog.len();
            prog.push(FdInst::Split(split_pos + 1, 0));
            compile_fd_ast(inner, prog)?;
            prog.push(FdInst::Jmp(split_pos));
            let after = prog.len();
            prog[split_pos] = FdInst::Split(split_pos + 1, after);
        }
        FdAst::Plus(inner) => {
            let start = prog.len();
            compile_fd_ast(inner, prog)?;
            let split_pos = prog.len();
            prog.push(FdInst::Split(start, split_pos + 1));
        }
        FdAst::Quest(inner) => {
            let split_pos = prog.len();
            prog.push(FdInst::Split(split_pos + 1, 0));
            compile_fd_ast(inner, prog)?;
            let after = prog.len();
            prog[split_pos] = FdInst::Split(split_pos + 1, after);
        }
    }
    (prog.len() <= FILE_REGEX_MAX_STATES).then_some(())
}

/// Fail-closed linear-time Thompson NFA regex matcher for `FileDevice` rules
/// (`CRYPTO-37`). Returns `false` on any malformed or over-complex pattern.
fn file_device_regex_matches(pattern: &str, text: &str) -> bool {
    let chars: Vec<char> = pattern.chars().collect();
    let mut parser = FdRegexParser {
        chars: &chars,
        pos: 0,
        nodes: 0,
    };
    let Some(ast) = parser.parse_alt(0) else {
        return false;
    };
    if parser.pos != chars.len() {
        return false;
    }
    let mut prog = vec![FdInst::Split(3, 1), FdInst::Any, FdInst::Jmp(0)];
    if compile_fd_ast(&ast, &mut prog).is_none() {
        return false;
    }
    prog.push(FdInst::Match);

    let input: Vec<char> = text.chars().collect();
    let n = prog.len();
    let mut cur = vec![false; n];
    let mut next = vec![false; n];
    let mut stack = Vec::with_capacity(n);

    let add_eps = |start: usize, pos: usize, states: &mut [bool], stack: &mut Vec<usize>| {
        if !states[start] {
            states[start] = true;
            stack.push(start);
        }
        while let Some(pc) = stack.pop() {
            match prog[pc] {
                FdInst::Jmp(t) => {
                    if !states[t] {
                        states[t] = true;
                        stack.push(t);
                    }
                }
                FdInst::Split(a, b) => {
                    if !states[a] {
                        states[a] = true;
                        stack.push(a);
                    }
                    if !states[b] {
                        states[b] = true;
                        stack.push(b);
                    }
                }
                FdInst::Start if pos == 0 && !states[pc + 1] => {
                    states[pc + 1] = true;
                    stack.push(pc + 1);
                }
                FdInst::End if pos == input.len() && !states[pc + 1] => {
                    states[pc + 1] = true;
                    stack.push(pc + 1);
                }
                _ => {}
            }
        }
    };

    add_eps(0, 0, &mut cur, &mut stack);
    for (idx, &ch) in input.iter().enumerate() {
        if cur[n - 1] {
            return true;
        }
        next.fill(false);
        for (pc, &active) in cur.iter().enumerate() {
            if !active {
                continue;
            }
            let matched = match &prog[pc] {
                FdInst::Char(c) => *c == ch,
                FdInst::Any => true,
                FdInst::Class { ranges, neg } => {
                    let hit = ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi);
                    if *neg {
                        !hit
                    } else {
                        hit
                    }
                }
                _ => false,
            };
            if matched {
                add_eps(pc + 1, idx + 1, &mut next, &mut stack);
            }
        }
        std::mem::swap(&mut cur, &mut next);
    }
    cur[n - 1]
}

/// Evaluate whether `ctx.file_device` allows a validated `file:` URI (`CRYPTO-37`).
fn file_device_pattern_allows(raw_policy: &str, uri: &str) -> bool {
    let trimmed = raw_policy.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "no" | "false" | "off" | "0"
        )
    {
        return false;
    }
    let Some(path) = extract_file_device_path(uri) else {
        return false;
    };
    if trimmed == ".*" {
        return true;
    }
    let effective_pat = if matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "yes" | "true" | "on" | "1"
    ) {
        "^/dev/tty[A-Za-z0-9._]+$"
    } else if trimmed.starts_with('^') || trimmed.starts_with('/') {
        trimmed
    } else {
        return false;
    };
    file_device_regex_matches(effective_pat, &path)
}

/// Validate a `device-uri` against `printer::validate_device_uri` and the
/// configured `FileDevice` regex pattern (`CRYPTO-37`).
pub fn validate_device_uri_for_ctx(uri: &str, ctx: &Ctx<'_>) -> Result<(), (u16, String)> {
    let file_policy = ctx.file_device.as_deref().filter(|s| {
        let t = s.trim();
        !t.is_empty()
            && !matches!(
                t.to_ascii_lowercase().as_str(),
                "no" | "false" | "off" | "0"
            )
    });
    let allow_file = file_policy.is_some();
    printer::validate_device_uri(uri, allow_file).map_err(|e| match e {
        ValidationError::FileDeviceDisallowed => (
            status::ERROR_NOT_POSSIBLE,
            "File device URIs have been disabled by FileDevice policy.".into(),
        ),
        other => (
            status::ERROR_BAD_REQUEST,
            format!("Bad device-uri: {other}"),
        ),
    })?;
    if uri
        .split_once(':')
        .is_some_and(|(s, _)| s.eq_ignore_ascii_case("file"))
    {
        let Some(pat) = file_policy else {
            return Err((
                status::ERROR_NOT_POSSIBLE,
                "File device URIs have been disabled by FileDevice policy.".into(),
            ));
        };
        if !file_device_pattern_allows(pat, uri) {
            return Err((
                status::ERROR_NOT_POSSIBLE,
                "File device URI does not match configured FileDevice policy.".into(),
            ));
        }
    }
    Ok(())
}

/// Lock-held implementation of job limits and quotas (`BUG-63` — called inside
/// the same `ctx.jobs_write()` critical section as job insertion to prevent
/// TOCTOU quota/limit races).
pub(crate) fn check_job_limits_and_quotas_locked(
    ctx: &Ctx<'_>,
    jobs: &job::Jobs,
    printer: &Printer,
    user: &str,
    incoming_bytes: u64,
    copies: i32,
) -> Result<(), (u16, String)> {
    if copies < 1 || (ctx.max_copies > 0 && copies > ctx.max_copies) {
        return Err((
            status::ERROR_ATTRIBUTES_OR_VALUES,
            format!("Bad copies value {copies} (max {}).", ctx.max_copies),
        ));
    }

    let mut total_active = 0i32;
    let mut printer_active = 0i32;
    let mut user_active = 0i32;

    let now_s = printer::now();
    let window_start = if printer.quota_period > 0 {
        now_s.saturating_sub(i64::from(printer.quota_period))
    } else {
        i64::MIN
    };
    let mut user_k_used: u64 = 0;
    let mut user_pages_used: u64 = 0;

    for j in jobs.by_id.values() {
        if !j.state.is_final() {
            total_active = total_active.saturating_add(1);
            if j.dest == printer.name {
                printer_active = printer_active.saturating_add(1);
            }
            if j.username.eq_ignore_ascii_case(user) {
                user_active = user_active.saturating_add(1);
            }
        }
        if j.dest == printer.name
            && j.username.eq_ignore_ascii_case(user)
            && j.created_at >= window_start
        {
            let bytes: u64 = j.files.iter().map(|f| f.size).sum();
            user_k_used = user_k_used.saturating_add(bytes.div_ceil(1024));
            let pages = u64::try_from(j.copies.max(1)).unwrap_or(1);
            user_pages_used = user_pages_used.saturating_add(pages);
        }
    }

    if ctx.max_jobs > 0 && total_active >= ctx.max_jobs {
        return Err((
            status::ERROR_TOO_MANY_JOBS,
            "Too many jobs on server.".into(),
        ));
    }
    if ctx.max_jobs_per_printer > 0 && printer_active >= ctx.max_jobs_per_printer {
        return Err((
            status::ERROR_TOO_MANY_JOBS,
            format!("Too many jobs on printer \"{}\".", printer.name),
        ));
    }
    if ctx.max_jobs_per_user > 0 && user_active >= ctx.max_jobs_per_user {
        return Err((
            status::ERROR_TOO_MANY_JOBS,
            format!("Too many jobs for user \"{user}\"."),
        ));
    }

    if printer.k_limit > 0 {
        let limit = u64::try_from(printer.k_limit).unwrap_or(u64::MAX);
        let inc_k = incoming_bytes.div_ceil(1024);
        if user_k_used.saturating_add(inc_k) > limit {
            return Err((
                status::ERROR_NOT_POSSIBLE,
                "Quota limit reached (job-k-limit exceeded).".into(),
            ));
        }
    }
    if printer.page_limit > 0 {
        let limit = u64::try_from(printer.page_limit).unwrap_or(u64::MAX);
        let inc_pages = u64::try_from(copies.max(1)).unwrap_or(1);
        if user_pages_used.saturating_add(inc_pages) > limit {
            return Err((
                status::ERROR_NOT_POSSIBLE,
                "Quota limit reached (job-page-limit exceeded).".into(),
            ));
        }
    }

    Ok(())
}

/// Enforce `MaxJobs`, `MaxJobsPerPrinter`, `MaxJobsPerUser`, `MaxCopies`, and
/// per-printer `job-quota-period` / `job-k-limit` / `job-page-limit`.
pub fn check_job_limits_and_quotas(
    ctx: &Ctx<'_>,
    printer: &Printer,
    user: &str,
    incoming_bytes: u64,
    copies: i32,
) -> Result<(), (u16, String)> {
    let jobs = ctx.jobs_read();
    check_job_limits_and_quotas_locked(ctx, &jobs, printer, user, incoming_bytes, copies)
}

/// Lock-held incremental `job-k-limit` check (`BUG-63`).
pub(crate) fn check_document_k_quota_locked(
    jobs: &job::Jobs,
    printer: &Printer,
    user: &str,
    incoming_bytes: u64,
) -> Result<(), (u16, String)> {
    if printer.k_limit <= 0 {
        return Ok(());
    }
    let now_s = printer::now();
    let window_start = if printer.quota_period > 0 {
        now_s.saturating_sub(i64::from(printer.quota_period))
    } else {
        i64::MIN
    };
    let mut user_k_used: u64 = 0;
    for j in jobs.by_id.values() {
        if j.dest == printer.name
            && j.username.eq_ignore_ascii_case(user)
            && j.created_at >= window_start
        {
            let bytes: u64 = j.files.iter().map(|f| f.size).sum();
            user_k_used = user_k_used.saturating_add(bytes.div_ceil(1024));
        }
    }
    let limit = u64::try_from(printer.k_limit).unwrap_or(u64::MAX);
    let inc_k = incoming_bytes.div_ceil(1024);
    if user_k_used.saturating_add(inc_k) > limit {
        return Err((
            status::ERROR_NOT_POSSIBLE,
            "Quota limit reached (job-k-limit exceeded).".into(),
        ));
    }
    Ok(())
}

/// Enforce incremental `job-page-limit` when `Set-Job-Attributes` increases
/// `copies` on an existing job (`BUG-31`, `BUG-63`).
pub(crate) fn check_job_page_limit_increase_locked(
    jobs: &job::Jobs,
    printer: &Printer,
    user: &str,
    extra_pages: u64,
) -> Result<(), (u16, String)> {
    if printer.page_limit <= 0 || extra_pages == 0 {
        return Ok(());
    }
    let now_s = printer::now();
    let window_start = if printer.quota_period > 0 {
        now_s.saturating_sub(i64::from(printer.quota_period))
    } else {
        i64::MIN
    };
    let mut user_pages_used: u64 = 0;
    for j in jobs.by_id.values() {
        if j.dest == printer.name
            && j.username.eq_ignore_ascii_case(user)
            && j.created_at >= window_start
        {
            let pages = u64::try_from(j.copies.max(1)).unwrap_or(1);
            user_pages_used = user_pages_used.saturating_add(pages);
        }
    }
    let limit = u64::try_from(printer.page_limit).unwrap_or(u64::MAX);
    if user_pages_used.saturating_add(extra_pages) > limit {
        return Err((
            status::ERROR_NOT_POSSIBLE,
            "Quota limit reached (job-page-limit exceeded).".into(),
        ));
    }
    Ok(())
}

/// Enforce destination `MaxJobsPerPrinter`, `job-k-limit`, and `job-page-limit`
/// atomically under `jobs_write()` when moving one or more jobs to `target`
/// (`BUG-66`, `BUG-63`).
pub(crate) fn check_move_destination_quotas_locked(
    ctx: &Ctx<'_>,
    jobs: &job::Jobs,
    target: &Printer,
    moving_ids: &[i32],
) -> Result<(), (u16, String)> {
    let mut incoming_to_target: Vec<&job::Job> = Vec::new();
    for &id in moving_ids {
        if let Some(j) = jobs.by_id.get(&id) {
            if j.dest != target.name {
                incoming_to_target.push(j);
            }
        }
    }
    if incoming_to_target.is_empty() {
        return Ok(());
    }

    let current_printer_active = jobs
        .by_id
        .values()
        .filter(|j| !j.state.is_final() && j.dest == target.name)
        .count();
    let added_active = incoming_to_target
        .iter()
        .filter(|j| !j.state.is_final())
        .count();
    if ctx.max_jobs_per_printer > 0 {
        let cap = usize::try_from(ctx.max_jobs_per_printer).unwrap_or(usize::MAX);
        if current_printer_active.saturating_add(added_active) > cap {
            return Err((
                status::ERROR_TOO_MANY_JOBS,
                format!("Too many jobs on printer \"{}\".", target.name),
            ));
        }
    }

    if target.k_limit <= 0 && target.page_limit <= 0 {
        return Ok(());
    }

    let now_s = printer::now();
    let window_start = if target.quota_period > 0 {
        now_s.saturating_sub(i64::from(target.quota_period))
    } else {
        i64::MIN
    };

    // Group incoming jobs per case-folded username so moving multiple jobs by
    // the same user is checked cumulatively against target's quotas.
    let mut per_user_added: std::collections::BTreeMap<String, (u64, u64)> =
        std::collections::BTreeMap::new();
    for j in &incoming_to_target {
        let key = j.username.to_ascii_lowercase();
        let entry = per_user_added.entry(key).or_insert((0, 0));
        let bytes: u64 = j.files.iter().map(|f| f.size).sum();
        entry.0 = entry.0.saturating_add(bytes.div_ceil(1024));
        let pages = u64::try_from(j.copies.max(1)).unwrap_or(1);
        entry.1 = entry.1.saturating_add(pages);
    }

    for (user_lower, (inc_k, inc_pages)) in per_user_added {
        let mut used_k: u64 = 0;
        let mut used_pages: u64 = 0;
        for j in jobs.by_id.values() {
            if j.dest == target.name
                && j.username.to_ascii_lowercase() == user_lower
                && j.created_at >= window_start
            {
                let bytes: u64 = j.files.iter().map(|f| f.size).sum();
                used_k = used_k.saturating_add(bytes.div_ceil(1024));
                let pages = u64::try_from(j.copies.max(1)).unwrap_or(1);
                used_pages = used_pages.saturating_add(pages);
            }
        }
        if target.k_limit > 0 {
            let limit = u64::try_from(target.k_limit).unwrap_or(u64::MAX);
            if used_k.saturating_add(inc_k) > limit {
                return Err((
                    status::ERROR_NOT_POSSIBLE,
                    "Quota limit reached (job-k-limit exceeded).".into(),
                ));
            }
        }
        if target.page_limit > 0 {
            let limit = u64::try_from(target.page_limit).unwrap_or(u64::MAX);
            if used_pages.saturating_add(inc_pages) > limit {
                return Err((
                    status::ERROR_NOT_POSSIBLE,
                    "Quota limit reached (job-page-limit exceeded).".into(),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cups_config::{Config, CupsFilesConfig, CupsdConfig};
    use events::Subscriptions;
    use job::Jobs;
    use mime_db::MimeDb;
    use printer::Registry;
    use std::sync::RwLock;

    #[test]
    fn missing_policy_redacts_private_attrs_fail_closed_and_bad_copies_rejected() {
        let cfg = Config {
            cupsd: CupsdConfig::defaults(),
            files: CupsFilesConfig::defaults(),
        };
        let reg = RwLock::new(Registry::default());
        let jobs = RwLock::new(Jobs::default());
        let mime = MimeDb::default();
        let subs = RwLock::new(Subscriptions::new());
        let dnssd = RwLock::new(None);
        let mut ctx = Ctx::new(&reg, &cfg, 631, &jobs, &mime, &subs, &dnssd);

        // Outsider: default private attrs redacted fail-closed when policy missing.
        ctx.username = Some("bob".into());
        assert!(should_redact_job_attr(&ctx, "missing", "alice", "job-name"));
        assert!(!should_redact_job_attr(&ctx, "missing", "alice", "job-id"));
        assert!(should_redact_sub_attr(
            &ctx,
            "missing",
            "alice",
            "notify-user-data"
        ));
        assert!(!should_redact_sub_attr(
            &ctx,
            "missing",
            "alice",
            "notify-subscription-id"
        ));

        // Owner sees own private attrs even when policy missing.
        ctx.username = Some("alice".into());
        assert!(!should_redact_job_attr(
            &ctx, "missing", "alice", "job-name"
        ));
        assert!(!should_redact_sub_attr(
            &ctx,
            "missing",
            "alice",
            "notify-user-data"
        ));

        // Direct `check_job_limits_and_quotas` copies bounds check.
        let p = Printer::new("p", "ipp://p/ipp");
        assert!(check_job_limits_and_quotas(&ctx, &p, "alice", 0, 0).is_err());
        ctx.max_copies = 5;
        assert!(check_job_limits_and_quotas(&ctx, &p, "alice", 0, 6).is_err());
    }

    #[test]
    fn is_admin_request_path_rejects_dotdot_segments() {
        assert!(is_admin_request_path("/admin"));
        assert!(is_admin_request_path("/admin/"));
        assert!(!is_admin_request_path("admin"));
        assert!(!is_admin_request_path("/admin\\foo"));
        assert!(!is_admin_request_path("/admin\n"));
        assert!(!is_admin_request_path("/%61dmin"));
        assert!(!is_admin_request_path("/printers/../admin"));
        assert!(!is_admin_request_path("/printers/../admin/"));
        assert!(!is_admin_request_path("/admin/sub/.."));
        assert!(!is_admin_request_path("/../admin"));
    }

    #[test]
    fn file_device_path_extraction_and_regex_engine_coverage() {
        // extract_file_device_path variants & rejections
        assert_eq!(extract_file_device_path("http://host/foo"), None);
        assert_eq!(
            extract_file_device_path("file://localhost/dev/ttyS0?opt=1").as_deref(),
            Some("/dev/ttyS0")
        );
        assert_eq!(
            extract_file_device_path("file:/dev/./ttyS0").as_deref(),
            Some("/dev/ttyS0")
        );
        assert_eq!(extract_file_device_path("file:relative/path"), None);
        assert_eq!(
            extract_file_device_path("file:///tmp/test%41.out").as_deref(),
            Some("/tmp/testA.out")
        );
        assert_eq!(extract_file_device_path("file:///tmp/%2fescape"), None);
        assert_eq!(extract_file_device_path("file:///tmp/%00nul"), None);
        assert_eq!(extract_file_device_path("file:///tmp/%ZZbad"), None);
        assert_eq!(extract_file_device_path("file:///tmp/../etc/passwd"), None);

        // Regex parser & NFA engine: alternation, groups, *, +, ?, ., ^, $, classes, escapes
        assert!(file_device_regex_matches(
            "^/dev/(tty|lp)[0-9]+$",
            "/dev/lp12"
        ));
        assert!(file_device_regex_matches(
            "^/dev/(tty|lp|usb)[^0-9]?\\..*$",
            "/dev/usbX.out"
        ));
        assert!(file_device_regex_matches(
            "^/tmp/[a-zA-Z0-9._-]+$",
            "/tmp/job_1-2.ps"
        ));
        assert!(file_device_regex_matches("^/tmp/[\\-a-\\z]+$", "/tmp/-ab"));
        assert!(!file_device_regex_matches("^/dev/tty[^0-9]+$", "/dev/tty0"));
        assert!(file_device_regex_matches("^/tmp/(a|b|c)*d?$", "/tmp/abca"));
        assert!(file_device_regex_matches("^/tmp/()$", "/tmp/"));

        // Malformed / over-limit patterns fail closed cleanly
        assert!(!file_device_regex_matches(
            "((((((((((((((((((a))))))))))))))))))",
            "a"
        ));
        assert!(!file_device_regex_matches("a**", "aa"));
        assert!(!file_device_regex_matches("a{1,2}", "a"));
        assert!(!file_device_regex_matches("*abc", "abc"));
        assert!(!file_device_regex_matches("(abc", "abc"));
        assert!(!file_device_regex_matches("abc)", "abc"));
        assert!(!file_device_regex_matches("[abc", "a"));
        assert!(!file_device_regex_matches("[z-a]", "m"));
        assert!(!file_device_regex_matches("a\\", "a"));
        let huge = "a".repeat(FILE_REGEX_MAX_STATES + 50);
        assert!(!file_device_regex_matches(&huge, &huge));
        // Triggers compile_fd_ast state budget overflow (under AST node cap but >512 NFA states)
        let alt_many = (0..180).map(|_| "a").collect::<Vec<_>>().join("|");
        assert!(!file_device_regex_matches(&alt_many, "a"));

        // file_device_pattern_allows policy forms
        assert!(!file_device_pattern_allows("", "file:///dev/ttyS0"));
        assert!(!file_device_pattern_allows("No", "file:///dev/ttyS0"));
        assert!(!file_device_pattern_allows("yes", "file:relative"));
        assert!(file_device_pattern_allows(".*", "file:///tmp/anything"));
        assert!(file_device_pattern_allows("yes", "file:///dev/ttyUSB0"));
        assert!(!file_device_pattern_allows("yes", "file:///etc/passwd"));
        assert!(file_device_pattern_allows(
            "/tmp/print",
            "file:///tmp/print1"
        ));
        assert!(!file_device_pattern_allows(
            "bad-no-slash",
            "file:///tmp/print1"
        ));
    }

    #[test]
    fn private_access_auth_scheme_and_quota_helpers_edge_cases() {
        let mut cupsd = CupsdConfig::defaults();
        let mut pol = cups_config::default_policy();
        pol.job_access = vec!["all".into()];
        cupsd.policies.push(pol.clone());
        let mut neg_pol = cups_config::default_policy();
        neg_pol.name = "neg".into();
        for op_loc in &mut neg_pol.ops {
            op_loc.loc.order = cups_config::OrderType::Allow;
            op_loc.loc.auth_type = AuthType::Negotiate;
            op_loc.loc.auth_level = AuthLevel::User;
            op_loc.loc.names.clear();
        }
        cupsd.policies.push(neg_pol);

        let cfg = Config {
            cupsd,
            files: CupsFilesConfig::defaults(),
        };
        let reg = RwLock::new(Registry::default());
        let jobs = RwLock::new(Jobs::default());
        let mime = MimeDb::default();
        let subs = RwLock::new(Subscriptions::new());
        let dnssd = RwLock::new(None);
        let mut ctx = Ctx::new(&reg, &cfg, 631, &jobs, &mime, &subs, &dnssd);

        // is_job_name_public with missing policy vs job_access = ["all"]
        assert!(!is_job_name_public(&[], "missing"));
        assert!(is_job_name_public(ctx.policy_defs, "default"));

        // has_private_access with "valid-user"
        assert!(!has_private_access(&ctx, &["valid-user".into()], "alice"));
        ctx.username = Some("bob".into());
        assert!(has_private_access(&ctx, &["valid-user".into()], "alice"));

        // evaluate_op_decision legacy (username Some, auth_method None) with Negotiate -> Forbidden
        assert_eq!(
            evaluate_op_decision(&ctx, "neg", op::PRINT_JOB, Some("bob")),
            AccessDecision::Forbidden
        );

        // enforce_printer_user_allowed under DefaultAuthType::None blocks non-admin with ACL
        ctx.default_auth_type = AuthType::None;
        let mut p = Printer::new("acl_p", "ipp://p/ipp");
        p.users.push("bob".into());
        let mut outcome = DispatchOutcome::new(IppMessage::new(0));
        assert!(!enforce_printer_user_allowed(
            &ctx,
            &mut outcome,
            &p,
            op::PRINT_JOB
        ));
        assert_eq!(outcome.response.code, status::ERROR_FORBIDDEN);

        // validate_device_uri_for_ctx with file: disabled vs mismatched pattern
        ctx.file_device = Some("No".into());
        assert!(validate_device_uri_for_ctx("file:///dev/ttyS0", &ctx).is_err());
        ctx.file_device = Some("^/dev/tty[0-9]+$".into());
        assert!(validate_device_uri_for_ctx("file:///dev/tty1", &ctx).is_ok());
        assert!(validate_device_uri_for_ctx("file:///tmp/bad", &ctx).is_err());

        // Quota helpers with quota_period > 0 and move destination checks
        let mut target = Printer::new("dest2", "ipp://p2/ipp");
        target.quota_period = 3600;
        target.k_limit = 2;
        target.page_limit = 5;

        let mut jtable = Jobs::default();
        let mut j1 = job::Job::new(1, "dest2", "alice");
        j1.title = "j1".into();
        j1.copies = 2;
        j1.files.push(job::JobFile {
            num: 1,
            filetype: "text/plain".into(),
            size: 1024,
            name: "f1".into(),
            format: "text/plain".into(),
        });
        let j1_id = j1.id;
        jtable.by_id.insert(j1_id, j1);

        let mut j2 = job::Job::new(2, "src1", "alice");
        j2.title = "j2".into();
        j2.copies = 1;
        j2.files.push(job::JobFile {
            num: 1,
            filetype: "text/plain".into(),
            size: 2048,
            name: "f2".into(),
            format: "text/plain".into(),
        });
        let j2_id = j2.id;
        jtable.by_id.insert(j2_id, j2);

        // check_document_k_quota_locked ok vs exceeded
        assert!(check_document_k_quota_locked(&jtable, &target, "alice", 512).is_ok());
        assert!(check_document_k_quota_locked(&jtable, &target, "alice", 4096).is_err());

        // check_job_page_limit_increase_locked ok vs exceeded
        assert!(check_job_page_limit_increase_locked(&jtable, &target, "alice", 1).is_ok());
        assert!(check_job_page_limit_increase_locked(&jtable, &target, "alice", 10).is_err());

        // check_move_destination_quotas_locked: already on target -> Ok
        assert!(check_move_destination_quotas_locked(&ctx, &jtable, &target, &[j1_id]).is_ok());
        // max_jobs_per_printer exceeded
        ctx.max_jobs_per_printer = 1;
        assert!(check_move_destination_quotas_locked(&ctx, &jtable, &target, &[j2_id]).is_err());
        ctx.max_jobs_per_printer = 0;
        // k_limit exceeded on move
        assert!(check_move_destination_quotas_locked(&ctx, &jtable, &target, &[j2_id]).is_err());
        // raise k_limit so page_limit passes
        target.k_limit = 100;
        assert!(check_move_destination_quotas_locked(&ctx, &jtable, &target, &[j2_id]).is_ok());
        // check_job_limits_and_quotas_locked k_limit exceeded
        target.k_limit = 1;
        assert!(
            check_job_limits_and_quotas_locked(&ctx, &jtable, &target, "alice", 2048, 1).is_err()
        );
    }
}
