//! Authorization — `<Location>`/`<Limit>`/`<Policy>` evaluation, a hardened
//! port of `scheduler/auth.c`'s `cupsdFindBest`/`cupsdCheckAccess`/`cupsdIsAuthorized`.
//!
//! Layers:
//!  * [`check_access`] / [`permitted`] / [`permitted_with_owner`] — evaluate one
//!    ACL block (`Encryption`, host `Allow`/`Deny` + `Order`, `Require`, `Satisfy`).
//!  * [`find_best_location`] / [`check_location`] — match an HTTP `(path, method)`
//!    against configured `<Location>` blocks and return an [`AccessDecision`].
//!  * [`policy_op`] / [`check_op`] / [`op_allowed`] / [`op_allowed_with_owner`] —
//!    fail-closed IPP `<Policy>` operation evaluation with `@OWNER` and `@SYSTEM`.

use cups_config::{limit, AuthLevel, AuthType, Encryption, Location, OrderType, Policy, Satisfy};
use std::net::IpAddr;

/// Who/what is making the request.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    /// Authenticated username (`None` = anonymous).
    pub user: Option<&'a str>,
    /// Unix group names the user belongs to.
    pub groups: &'a [String],
    /// Configured `SystemGroup` names — the `@SYSTEM` expansion.
    pub system_groups: &'a [String],
    /// Client address.
    pub addr: IpAddr,
    /// Client hostname (for name-based masks).
    pub host: &'a str,
    /// Is this connection over TLS?
    pub encrypted: bool,
}

/// Authentication scheme used to establish a [`Subject`]'s identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    /// Anonymous / unauthenticated connection.
    None,
    /// HTTP `Basic` (PAM / local shadow).
    Basic,
    /// HTTP `Bearer` (`OAuth2` / OIDC token).
    Bearer,
    /// HTTP `Negotiate` (Kerberos / SPNEGO).
    Negotiate,
    /// Unix domain socket `SO_PEERCRED`.
    PeerCred,
}

impl AuthScheme {
    /// Parse a runtime auth-method identifier (`"none"`, `"basic"`, `"bearer"`,
    /// `"negotiate"`, `"peercred"`) case-insensitively.
    #[must_use]
    pub fn parse(method: &str) -> Self {
        if method.eq_ignore_ascii_case("basic") {
            Self::Basic
        } else if method.eq_ignore_ascii_case("bearer") {
            Self::Bearer
        } else if method.eq_ignore_ascii_case("peercred") {
            Self::PeerCred
        } else if method.eq_ignore_ascii_case("negotiate") {
            Self::Negotiate
        } else {
            Self::None
        }
    }
}

/// Resolve an effective [`AuthType`] by substituting `default_auth` for
/// [`AuthType::Default`] (mapping a nested `Default` to [`AuthType::Auto`]).
#[must_use]
pub const fn resolve_auth_type(loc_auth: AuthType, default_auth: AuthType) -> AuthType {
    let eff = match loc_auth {
        AuthType::Default => default_auth,
        other => other,
    };
    match eff {
        AuthType::Default => AuthType::Auto,
        other => other,
    }
}

/// Returns `true` iff `scheme` satisfies `effective` [`AuthType`].
///
/// Unimplemented [`AuthType::Negotiate`] and unauthenticated [`AuthType::None`]
/// always return `false`.
#[must_use]
pub const fn scheme_matches_auth_type(effective: AuthType, scheme: AuthScheme) -> bool {
    match effective {
        AuthType::Basic => matches!(scheme, AuthScheme::Basic | AuthScheme::PeerCred),
        AuthType::Bearer => matches!(scheme, AuthScheme::Bearer),
        AuthType::Auto => matches!(
            scheme,
            AuthScheme::Basic | AuthScheme::PeerCred | AuthScheme::Bearer
        ),
        AuthType::Negotiate | AuthType::None | AuthType::Default => false,
    }
}

/// Detailed authorization decision for HTTP `<Location>` and IPP `<Policy>` checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessDecision {
    /// Access granted.
    Allowed,
    /// TLS encryption is required (`426 Upgrade Required` / `IPP_STATUS_ERROR_UPGRADE_REQUIRED`).
    UpgradeRequired,
    /// Authentication is required (`401 Unauthorized` + `WWW-Authenticate` challenge).
    AuthRequired(AuthType),
    /// Denied by host ACL, missing policy/limit, or insufficient user/group privilege (`403 Forbidden`).
    Forbidden,
}

impl AccessDecision {
    /// Returns `true` iff this decision is [`AccessDecision::Allowed`].
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// Map an HTTP method name (case-insensitive) to its `cups_config::limit::*` bit.
/// Returns `0` for unknown methods.
#[must_use]
pub fn http_method_bit(method: &str) -> u32 {
    if method.eq_ignore_ascii_case("GET") {
        limit::GET
    } else if method.eq_ignore_ascii_case("HEAD") {
        limit::HEAD
    } else if method.eq_ignore_ascii_case("POST") {
        limit::POST
    } else if method.eq_ignore_ascii_case("PUT") {
        limit::PUT
    } else if method.eq_ignore_ascii_case("DELETE") {
        limit::DELETE
    } else if method.eq_ignore_ascii_case("OPTIONS") {
        limit::OPTIONS
    } else if method.eq_ignore_ascii_case("TRACE") {
        limit::TRACE
    } else {
        0
    }
}

/// Canonicalize an HTTP request or `<Location>` path:
/// - Strips query (`?...`) and fragment (`#...`).
/// - Requires a leading `/`, rejects interior NUL or `\`.
/// - Collapses repeated `/` (`//admin` -> `/admin`) and removes `.` segments (`/./admin` -> `/admin`).
/// - Rejects any `..` traversal segment (`None`), ensuring callers fail closed.
fn canonicalize_path(path: &str) -> Option<String> {
    let without_query = path.split_once(['?', '#']).map_or(path, |(p, _)| p);
    if !without_query.starts_with('/')
        || without_query.contains('\0')
        || without_query.contains('\\')
    {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in without_query.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Some("/".to_string())
    } else {
        let mut out = String::with_capacity(without_query.len());
        for seg in parts {
            out.push('/');
            out.push_str(seg);
        }
        Some(out)
    }
}

/// True if canonicalized `req_path` matches `loc_path` on a path-segment boundary.
/// Returns the matched prefix length for longest-prefix selection.
fn location_path_match_len_with_case(
    loc_path: &str,
    req_path: &str,
    case_insensitive: bool,
) -> Option<usize> {
    let lp = canonicalize_path(loc_path)?;
    if lp == "/" {
        return Some(1);
    }
    if case_insensitive {
        if req_path.eq_ignore_ascii_case(&lp) {
            return Some(lp.len());
        }
        if req_path.len() > lp.len()
            && req_path.as_bytes()[..lp.len()].eq_ignore_ascii_case(lp.as_bytes())
            && req_path.as_bytes().get(lp.len()) == Some(&b'/')
        {
            return Some(lp.len());
        }
    } else {
        if req_path == lp {
            return Some(lp.len());
        }
        if req_path.starts_with(&lp) && req_path.as_bytes().get(lp.len()) == Some(&b'/') {
            return Some(lp.len());
        }
    }
    None
}

/// True if canonicalized `req_path` matches `loc_path` on a path-segment boundary.
/// Returns the matched prefix length for longest-prefix selection.
///
/// Uses ASCII case-insensitive matching on platforms with case-insensitive default
/// filesystems (macOS, Windows) so `/Admin` cannot bypass `<Location /admin>` (CRYPTO-43).
fn location_path_match_len(loc_path: &str, req_path: &str) -> Option<usize> {
    location_path_match_len_with_case(loc_path, req_path, cfg!(any(target_os = "macos", windows)))
}

/// Find the most specific `<Location>` matching `(path, method_bit)` (port of `cupsdFindBest`).
///
/// Canonicalizes `path` (collapsing `//` and `/./`) and rejects `..` traversal
/// segments (`None` -> fail closed). Selects the longest matching path prefix
/// whose `limit` bitmask includes `method_bit`; ties prefer narrower method
/// masks and otherwise keep the first matching block (upstream first-match).
#[must_use]
pub fn find_best_location<'a>(
    locations: &'a [Location],
    path: &str,
    method_bit: u32,
) -> Option<&'a Location> {
    if method_bit == 0 {
        return None;
    }
    let req_path = canonicalize_path(path)?;
    let mut best: Option<(&Location, usize, u32)> = None;

    for loc in locations {
        if (loc.limit & method_bit) == 0 {
            continue;
        }
        let Some(match_len) = location_path_match_len(&loc.path, &req_path) else {
            continue;
        };
        let specificity = loc.limit.count_ones();
        let replace = match best {
            None => true,
            Some((_, best_len, best_spec)) => {
                match_len > best_len || (match_len == best_len && specificity < best_spec)
            }
        };
        if replace {
            best = Some((loc, match_len, specificity));
        }
    }
    best.map(|(loc, _, _)| loc)
}

/// True for IPv4 loopback, IPv6 loopback, or IPv4-mapped IPv6 loopback (`::ffff:127.x.x.x`).
fn is_loopback_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Evaluate host `Allow`/`Deny` + `Order` rules for `loc` against `(addr, host)`.
#[must_use]
pub fn host_allowed(loc: &Location, addr: IpAddr, host: &str) -> bool {
    let allowed = loc
        .allow
        .iter()
        .any(|m| m.matches(&addr) || m.matches_name(host));
    let denied = loc
        .deny
        .iter()
        .any(|m| m.matches(&addr) || m.matches_name(host));
    match loc.order {
        // `Order deny,allow` — allow evaluated last, wins ties; empty allows all.
        OrderType::Allow => allowed || !denied,
        // `Order allow,deny` — deny evaluated last, wins ties.
        // Matching upstream CUPS `cupsdIsAuthorized`: when neither `Allow` nor
        // `Deny` masks are configured, loopback is permitted and remote hosts are denied.
        OrderType::Deny => {
            if loc.allow.is_empty() && loc.deny.is_empty() {
                is_loopback_addr(addr)
            } else {
                !denied && allowed
            }
        }
    }
}

/// Evaluate a single [`Location`] ACL against `s` and optional resource `owner`
/// (job/subscription owner for `@OWNER` checks), returning a structured [`AccessDecision`].
#[must_use]
pub fn check_access(loc: &Location, s: &Subject, owner: Option<&str>) -> AccessDecision {
    check_access_inner(loc, s, owner, None)
}

/// Evaluate a single [`Location`] ACL while also enforcing that `s`'s
/// authentication [`AuthScheme`] satisfies the resolved `AuthType`.
#[must_use]
pub fn check_access_for_auth(
    loc: &Location,
    s: &Subject,
    owner: Option<&str>,
    auth_scheme: AuthScheme,
    default_auth_type: AuthType,
) -> AccessDecision {
    check_access_inner(loc, s, owner, Some((auth_scheme, default_auth_type)))
}

fn check_access_inner(
    loc: &Location,
    s: &Subject,
    owner: Option<&str>,
    auth_ctx: Option<(AuthScheme, AuthType)>,
) -> AccessDecision {
    // 1. Host allow/deny + Order evaluation BEFORE encryption check when
    //    `Satisfy All` OR when no `Require` rule is configured (since `Satisfy Any`
    //    without `Require` cannot satisfy access via authentication — CRYPTO-04).
    let requires_auth = loc.auth_level != AuthLevel::Anon || !loc.names.is_empty();
    let host_ok = host_allowed(loc, s.addr, s.host);
    if !host_ok && (loc.satisfy == Satisfy::All || !requires_auth) {
        return AccessDecision::Forbidden;
    }

    // 2. Encryption requirement.
    if matches!(loc.encryption, Encryption::Required | Encryption::Always) && !s.encrypted {
        return AccessDecision::UpgradeRequired;
    }

    // 3. Authentication, scheme match, & Require user/group/valid-user/@OWNER/@SYSTEM evaluation.
    let (scheme_mismatch, challenge_auth) = if let Some((scheme, default_auth)) = auth_ctx {
        let effective = resolve_auth_type(loc.auth_type, default_auth);
        let mismatch = loc.auth_type == AuthType::Negotiate
            || (requires_auth && !scheme_matches_auth_type(effective, scheme));
        (mismatch, effective)
    } else {
        let mismatch = loc.auth_type == AuthType::Negotiate
            || (requires_auth && loc.auth_type == AuthType::None);
        (mismatch, loc.auth_type)
    };
    let auth_ok = !scheme_mismatch && satisfies_auth(loc, s, owner);

    // 4. Combine host & auth under `Satisfy` (default `Satisfy::All`).
    match loc.satisfy {
        Satisfy::All => {
            if !auth_ok {
                if requires_auth && challenge_auth == AuthType::None {
                    return AccessDecision::Forbidden;
                }
                return if s.user.is_none() || scheme_mismatch {
                    AccessDecision::AuthRequired(challenge_auth)
                } else {
                    AccessDecision::Forbidden
                };
            }
            AccessDecision::Allowed
        }
        Satisfy::Any => {
            if host_ok || (requires_auth && auth_ok) {
                return AccessDecision::Allowed;
            }
            if requires_auth && (s.user.is_none() || scheme_mismatch) {
                if challenge_auth == AuthType::None {
                    AccessDecision::Forbidden
                } else {
                    AccessDecision::AuthRequired(challenge_auth)
                }
            } else {
                AccessDecision::Forbidden
            }
        }
    }
}

/// Evaluate `<Location>` ACLs for an HTTP request `(path, method)`.
///
/// Fails closed (`AccessDecision::Forbidden`) when no matching `<Location>` exists
/// or `method` is unrecognized.
#[must_use]
pub fn check_location(
    locations: &[Location],
    path: &str,
    method: &str,
    s: &Subject,
    owner: Option<&str>,
) -> AccessDecision {
    let bit = http_method_bit(method);
    match find_best_location(locations, path, bit) {
        Some(loc) => check_access(loc, s, owner),
        None => AccessDecision::Forbidden,
    }
}

/// Evaluate `<Location>` ACLs while enforcing [`AuthScheme`] against the
/// location's resolved `AuthType`.
#[must_use]
pub fn check_location_for_auth(
    locations: &[Location],
    path: &str,
    method: &str,
    s: &Subject,
    owner: Option<&str>,
    auth_scheme: AuthScheme,
    default_auth_type: AuthType,
) -> AccessDecision {
    let bit = http_method_bit(method);
    match find_best_location(locations, path, bit) {
        Some(loc) => check_access_for_auth(loc, s, owner, auth_scheme, default_auth_type),
        None => AccessDecision::Forbidden,
    }
}

/// `cupsdCheckAccess` on one `Location` without a resource owner.
#[must_use]
pub fn permitted(loc: &Location, s: &Subject) -> bool {
    check_access(loc, s, None).is_allowed()
}

/// `cupsdCheckAccess` on one `Location` with an optional resource `owner`
/// (used for `@OWNER` matching on jobs and subscriptions).
#[must_use]
pub fn permitted_with_owner(loc: &Location, s: &Subject, owner: Option<&str>) -> bool {
    check_access(loc, s, owner).is_allowed()
}

/// Whether `Require`/`AuthLevel` user & group constraints pass.
fn satisfies_auth(loc: &Location, s: &Subject, owner: Option<&str>) -> bool {
    match loc.auth_level {
        AuthLevel::Anon => {
            if loc.names.is_empty() {
                true
            } else {
                check_user_names(&loc.names, s, owner)
            }
        }
        AuthLevel::ValidUser => {
            let Some(_) = s.user else {
                return false;
            };
            if loc.names.is_empty() {
                true
            } else {
                check_user_names(&loc.names, s, owner)
            }
        }
        AuthLevel::Group => check_group_names(&loc.names, s, owner),
        AuthLevel::User => check_user_names(&loc.names, s, owner),
    }
}

/// Match `Require group ...` entries strictly against the subject's groups
/// (plus case-insensitive `@SYSTEM` / `@OWNER` special tokens), NEVER against `s.user`.
fn check_group_names(names: &[String], s: &Subject, owner: Option<&str>) -> bool {
    let Some(user) = s.user else {
        return false;
    };
    if names.is_empty() {
        return false;
    }
    for n in names {
        if n.eq_ignore_ascii_case("@SYSTEM") {
            if s.groups.iter().any(|g| s.system_groups.contains(g)) {
                return true;
            }
        } else if n.eq_ignore_ascii_case("@OWNER") {
            if owner.is_some_and(|o| o == user) {
                return true;
            }
        } else {
            let target = n.strip_prefix('@').unwrap_or(n);
            if !target.is_empty() && s.groups.iter().any(|x| x == target) {
                return true;
            }
        }
    }
    false
}

/// Match `Require user ...` entries (case-insensitive `valid-user`, `@SYSTEM`,
/// `@OWNER`, `@group`, or exact username).
fn check_user_names(names: &[String], s: &Subject, owner: Option<&str>) -> bool {
    let Some(user) = s.user else {
        return false;
    };
    if names.is_empty() {
        return false;
    }
    for n in names {
        if n.eq_ignore_ascii_case("valid-user") {
            return true;
        }
        if n.eq_ignore_ascii_case("@SYSTEM") {
            if s.groups.iter().any(|g| s.system_groups.contains(g)) {
                return true;
            }
        } else if n.eq_ignore_ascii_case("@OWNER") {
            if owner.is_some_and(|o| o == user) {
                return true;
            }
        } else if let Some(target) = n.strip_prefix('@') {
            if !target.is_empty() && s.groups.iter().any(|x| x == target) {
                return true;
            }
        } else if n == user {
            return true;
        }
    }
    false
}

/// Find the policy op limit for `op` in `policy`, falling back to `All` (`u32::MAX`).
#[must_use]
pub fn policy_op(policy: &Policy, op: u32) -> Option<&Location> {
    policy
        .ops
        .iter()
        .find(|p| p.op == op)
        .or_else(|| policy.ops.iter().find(|p| p.op == u32::MAX))
        .map(|p| &p.loc)
}

/// Evaluate an IPP `op` against a named policy in `policies` with optional
/// resource `owner`, returning a structured [`AccessDecision`].
///
/// Fails CLOSED (`AccessDecision::Forbidden`) when:
/// - `policy_name` (or `"default"` when `None`) is missing from `policies`, OR
/// - neither an explicit `<Limit op>` nor `<Limit All>` matches `op`.
#[must_use]
pub fn check_op(
    policies: &[Policy],
    policy_name: Option<&str>,
    op: u32,
    s: &Subject,
    owner: Option<&str>,
) -> AccessDecision {
    let name = policy_name.unwrap_or("default");
    let Some(pol) = policies.iter().find(|p| p.name == name) else {
        return AccessDecision::Forbidden;
    };
    match policy_op(pol, op) {
        Some(loc) => check_access(loc, s, owner),
        None => AccessDecision::Forbidden,
    }
}

/// Evaluate an IPP `op` against a named policy while enforcing [`AuthScheme`]
/// against the resolved `<Limit>` `AuthType`.
#[must_use]
pub fn check_op_for_auth(
    policies: &[Policy],
    policy_name: Option<&str>,
    op: u32,
    s: &Subject,
    owner: Option<&str>,
    auth_scheme: AuthScheme,
    default_auth_type: AuthType,
) -> AccessDecision {
    let name = policy_name.unwrap_or("default");
    let Some(pol) = policies.iter().find(|p| p.name == name) else {
        return AccessDecision::Forbidden;
    };
    match policy_op(pol, op) {
        Some(loc) => check_access_for_auth(loc, s, owner, auth_scheme, default_auth_type),
        None => AccessDecision::Forbidden,
    }
}

/// Evaluate an IPP op against a named policy in `policies` (without resource owner).
/// `None` policy name → `"default"`. Missing policy or missing `<Limit>` → fail closed (`false`).
#[must_use]
pub fn op_allowed(policies: &[Policy], policy_name: Option<&str>, op: u32, s: &Subject) -> bool {
    check_op(policies, policy_name, op, s, None).is_allowed()
}

/// Evaluate an IPP op against a named policy in `policies` with optional resource `owner`
/// (enforcing `@OWNER` for job and subscription operations).
#[must_use]
pub fn op_allowed_with_owner(
    policies: &[Policy],
    policy_name: Option<&str>,
    op: u32,
    s: &Subject,
    owner: Option<&str>,
) -> bool {
    check_op(policies, policy_name, op, s, owner).is_allowed()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cups_config::{default_policy, parse_cupsd_conf, HostMask, PolicyOp};

    fn local_anon() -> Subject<'static> {
        Subject {
            user: None,
            groups: &[],
            system_groups: &[],
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        }
    }

    #[test]
    fn satisfy_default_is_all_blocking_anon_admin_bypass() {
        assert_eq!(Satisfy::default(), Satisfy::All);

        let policies = vec![default_policy()];
        let sys_groups = vec!["lpadmin".to_string()];
        let anon = Subject {
            user: None,
            groups: &[],
            system_groups: &sys_groups,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        // Admin op (CUPS-Add-Modify-Printer = 0x4003) MUST reject anonymous caller!
        let add_printer_op = 0x4003;
        assert!(!op_allowed(&policies, None, add_printer_op, &anon));
        assert_eq!(
            check_op(&policies, None, add_printer_op, &anon, None),
            AccessDecision::AuthRequired(AuthType::Default)
        );

        // Non-admin authenticated user must be Forbidden.
        let user_groups = vec!["users".to_string()];
        let regular = Subject {
            user: Some("alice"),
            groups: &user_groups,
            system_groups: &sys_groups,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        assert!(!op_allowed(&policies, None, add_printer_op, &regular));
        assert_eq!(
            check_op(&policies, None, add_printer_op, &regular, None),
            AccessDecision::Forbidden
        );

        // @SYSTEM member is Allowed.
        let admin_groups = vec!["lpadmin".to_string()];
        let admin = Subject {
            user: Some("root"),
            groups: &admin_groups,
            system_groups: &sys_groups,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        assert!(op_allowed(&policies, None, add_printer_op, &admin));
        // CUPS-Get-Devices (0x400B) is also protected in default_policy.
        assert!(!op_allowed(&policies, None, 0x400B, &anon));
        assert!(op_allowed(&policies, None, 0x400B, &admin));
    }

    #[test]
    fn op_allowed_fails_closed_when_policy_or_limit_missing() {
        let s = local_anon();
        // Missing policy
        assert!(!op_allowed(&[], Some("default"), 0x0002, &s));
        assert_eq!(
            check_op(&[], Some("default"), 0x0002, &s, None),
            AccessDecision::Forbidden
        );

        // Policy with only op 0x0002 and NO `<Limit All>` -> op 0x0008 must fail closed!
        let pol = Policy {
            name: "strict".into(),
            ops: vec![PolicyOp {
                op: 0x0002,
                loc: Location::new("strict"),
            }],
            job_access: vec![],
            job_values: vec![],
            sub_access: vec![],
            sub_values: vec![],
        };
        assert!(op_allowed(
            std::slice::from_ref(&pol),
            Some("strict"),
            0x0002,
            &s
        ));
        assert!(!op_allowed(
            std::slice::from_ref(&pol),
            Some("strict"),
            0x0008,
            &s
        ));
        assert_eq!(
            check_op(&[pol], Some("strict"), 0x0008, &s, None),
            AccessDecision::Forbidden
        );
    }

    #[test]
    fn require_valid_user_accepts_any_authenticated_user_with_empty_names() {
        let conf = b"<Location /jobs>\n  AuthType Basic\n  Require valid-user\n  Order deny,allow\n</Location>\n";
        let (cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
        assert!(!diags.has_errors());
        let loc = &cfg.locations[0];
        assert_eq!(loc.auth_level, AuthLevel::ValidUser);
        assert_eq!(loc.names, Vec::<String>::new());

        let anon = local_anon();
        assert!(!permitted(loc, &anon));
        assert_eq!(
            check_access(loc, &anon, None),
            AccessDecision::AuthRequired(AuthType::Basic)
        );

        let authed = Subject {
            user: Some("anyone"),
            ..anon
        };
        assert!(permitted(loc, &authed));
        assert_eq!(check_access(loc, &authed, None), AccessDecision::Allowed);
    }

    #[test]
    fn require_group_matches_groups_and_never_username() {
        let conf = b"<Location /ops>\n  AuthType Basic\n  Require group printops\n  Order deny,allow\n</Location>\n";
        let (cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
        assert!(!diags.has_errors());
        let loc = &cfg.locations[0];
        assert_eq!(loc.auth_level, AuthLevel::Group);
        assert_eq!(loc.names, vec!["printops"]);

        // User literally named "printops" who is NOT in group "printops" MUST BE REJECTED!
        let wrong_groups = vec!["users".to_string()];
        let imposter = Subject {
            user: Some("printops"),
            groups: &wrong_groups,
            system_groups: &[],
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        assert!(!permitted(loc, &imposter));
        assert_eq!(
            check_access(loc, &imposter, None),
            AccessDecision::Forbidden
        );

        // User "alice" in group "printops" MUST BE ALLOWED!
        let ok_groups = vec!["users".to_string(), "printops".to_string()];
        let member = Subject {
            user: Some("alice"),
            groups: &ok_groups,
            system_groups: &[],
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        assert!(permitted(loc, &member));

        // Anonymous rejected with AuthRequired
        assert_eq!(
            check_access(loc, &local_anon(), None),
            AccessDecision::AuthRequired(AuthType::Basic)
        );

        // Group level with empty names fails closed
        let mut empty_grp = Location::new("/empty");
        empty_grp.auth_level = AuthLevel::Group;
        assert!(!permitted(&empty_grp, &member));

        // Group level with @SYSTEM and @OWNER and @prefix
        let mut special_grp = Location::new("/special");
        special_grp.auth_level = AuthLevel::Group;
        special_grp.names = vec!["@SYSTEM".into(), "@OWNER".into(), "@netops".into()];
        let sys_g = vec!["wheel".to_string()];
        let owner_s = Subject {
            user: Some("bob"),
            groups: &[],
            system_groups: &sys_g,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        assert!(!permitted_with_owner(&special_grp, &owner_s, Some("alice")));
        assert!(permitted_with_owner(&special_grp, &owner_s, Some("bob")));
        let sys_member_groups = vec!["wheel".to_string()];
        let sys_member = Subject {
            user: Some("carol"),
            groups: &sys_member_groups,
            system_groups: &sys_g,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        assert!(permitted_with_owner(
            &special_grp,
            &sys_member,
            Some("alice")
        ));
        let net_groups = vec!["netops".to_string()];
        let net_member = Subject {
            user: Some("dave"),
            groups: &net_groups,
            system_groups: &sys_g,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        assert!(permitted_with_owner(
            &special_grp,
            &net_member,
            Some("alice")
        ));
    }

    #[test]
    fn owner_enforcement_and_special_username_spoof_protection() {
        let policies = vec![default_policy()];
        let sys_groups = vec!["lpadmin".to_string()];
        let cancel_job_op = 0x0008; // Cancel-Job: Require user @OWNER @SYSTEM

        let alice = Subject {
            user: Some("alice"),
            groups: &[],
            system_groups: &sys_groups,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        // Owner matches -> allowed
        assert!(op_allowed_with_owner(
            &policies,
            None,
            cancel_job_op,
            &alice,
            Some("alice")
        ));
        // Different owner -> denied
        assert!(!op_allowed_with_owner(
            &policies,
            None,
            cancel_job_op,
            &alice,
            Some("bob")
        ));
        // No owner provided -> fails closed for non-@SYSTEM
        assert!(!op_allowed(&policies, None, cancel_job_op, &alice));

        // Literal username "@SYSTEM" or "@OWNER" must NEVER bypass group/owner checks!
        let spoof_sys = Subject {
            user: Some("@SYSTEM"),
            ..alice
        };
        assert!(!op_allowed(&policies, None, cancel_job_op, &spoof_sys));
        let spoof_owner = Subject {
            user: Some("@OWNER"),
            ..alice
        };
        assert!(!op_allowed_with_owner(
            &policies,
            None,
            cancel_job_op,
            &spoof_owner,
            Some("alice")
        ));

        // @SYSTEM can cancel any user's job
        let admin_groups = vec!["lpadmin".to_string()];
        let admin = Subject {
            user: Some("admin"),
            groups: &admin_groups,
            system_groups: &sys_groups,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: false,
        };
        assert!(op_allowed_with_owner(
            &policies,
            None,
            cancel_job_op,
            &admin,
            Some("alice")
        ));
    }

    #[test]
    fn location_matching_encryption_order_and_satisfy_any() {
        let conf = br"
<Location />
  Order allow,deny
</Location>

<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Encryption Required
  Order allow,deny
</Location>

<Location /admin/conf>
  AuthType Basic
  Require user alice @netops
  Order deny,allow
  Deny from all
  Allow from 10.0.0.0/8
  Satisfy Any
</Location>

<Location /printers>
  <Limit POST>
    AuthType Basic
    Require valid-user
    Order deny,allow
  </Limit>
  Order deny,allow
</Location>
";
        let (cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
        assert!(!diags.has_errors());

        let sys_groups = vec!["lpadmin".to_string()];
        let admin_groups = vec!["lpadmin".to_string()];

        // 1. `<Location /> Order allow,deny` allows loopback (v4, v6, v4-mapped) and blocks remote.
        let lo_v4 = local_anon();
        assert_eq!(
            check_location(&cfg.locations, "/", "GET", &lo_v4, None),
            AccessDecision::Allowed
        );
        let lo_v6_mapped = Subject {
            addr: "::ffff:127.0.0.1".parse().unwrap(),
            ..lo_v4
        };
        assert_eq!(
            check_location(
                &cfg.locations,
                "/index.html?foo=1",
                "GET",
                &lo_v6_mapped,
                None
            ),
            AccessDecision::Allowed
        );
        let remote = Subject {
            addr: "198.51.100.9".parse().unwrap(),
            host: "evil.example",
            ..lo_v4
        };
        assert_eq!(
            check_location(&cfg.locations, "/", "GET", &remote, None),
            AccessDecision::Forbidden
        );

        // 2. `/admin` requires TLS -> UpgradeRequired when plaintext, AuthRequired when TLS+anon,
        //    Allowed when TLS+@SYSTEM+loopback, Forbidden when remote.
        assert_eq!(
            check_location(&cfg.locations, "/admin", "GET", &lo_v4, None),
            AccessDecision::UpgradeRequired
        );
        let lo_tls_anon = Subject {
            encrypted: true,
            system_groups: &sys_groups,
            ..lo_v4
        };
        assert_eq!(
            check_location(&cfg.locations, "/admin/", "POST", &lo_tls_anon, None),
            AccessDecision::AuthRequired(AuthType::Default)
        );
        let lo_tls_admin = Subject {
            user: Some("root"),
            groups: &admin_groups,
            ..lo_tls_anon
        };
        assert_eq!(
            check_location(&cfg.locations, "/admin/jobs", "GET", &lo_tls_admin, None),
            AccessDecision::Allowed
        );
        // Path boundary: `/admin2` matches `/`, NOT `/admin`!
        assert_eq!(
            check_location(&cfg.locations, "/admin2", "GET", &lo_v4, None),
            AccessDecision::Allowed
        );
    }

    #[test]
    fn location_path_normalization_blocks_acl_bypass() {
        let conf = br"
<Location />
  Order allow,deny
</Location>

<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Encryption Required
  Order allow,deny
</Location>
";
        let (cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
        assert!(!diags.has_errors());
        let lo_v4 = local_anon();
        let sys_groups = vec!["lpadmin".to_string()];
        let lo_tls_anon = Subject {
            encrypted: true,
            system_groups: &sys_groups,
            ..lo_v4
        };

        // `//admin`, `/./admin`, `/admin/./jobs` MUST match `/admin` (never fall through to `/`)!
        assert_eq!(
            check_location(&cfg.locations, "//admin", "GET", &lo_v4, None),
            AccessDecision::UpgradeRequired
        );
        assert_eq!(
            check_location(&cfg.locations, "/./admin", "GET", &lo_v4, None),
            AccessDecision::UpgradeRequired
        );
        assert_eq!(
            check_location(&cfg.locations, "/admin/./jobs", "GET", &lo_tls_anon, None),
            AccessDecision::AuthRequired(AuthType::Default)
        );
        // Dot-dot traversal and backslash paths MUST fail closed (`Forbidden`)!
        assert_eq!(
            check_location(&cfg.locations, "/printers/../admin", "GET", &lo_v4, None),
            AccessDecision::Forbidden
        );
        assert_eq!(
            check_location(&cfg.locations, "/..", "GET", &lo_v4, None),
            AccessDecision::Forbidden
        );
        assert_eq!(
            check_location(&cfg.locations, "/admin\\conf", "GET", &lo_v4, None),
            AccessDecision::Forbidden
        );
    }

    #[test]
    fn location_satisfy_any_limits_and_methods() {
        let conf = br"
<Location /admin/conf>
  AuthType Basic
  Require user alice @netops
  Order deny,allow
  Deny from all
  Allow from 10.0.0.0/8
  Satisfy Any
</Location>

<Location /printers>
  <Limit POST>
    AuthType Basic
    Require valid-user
    Order deny,allow
  </Limit>
  Order deny,allow
</Location>
";
        let (cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
        assert!(!diags.has_errors());
        let lo_v4 = local_anon();

        // 3. `/admin/conf` has `Satisfy Any` + `Deny from all` + `Allow from 10.0.0.0/8`:
        //    - 10.1.2.3 anonymous -> Allowed via host_ok
        //    - 2001:db8::1 anonymous -> AuthRequired (IPv6 denied by `Deny from all`!)
        //    - 2001:db8::1 authenticated as alice -> Allowed via auth_ok
        //    - 2001:db8::1 authenticated as bob -> Forbidden
        let lan_anon = Subject {
            addr: "10.1.2.3".parse().unwrap(),
            ..lo_v4
        };
        assert_eq!(
            check_location(&cfg.locations, "/admin/conf", "GET", &lan_anon, None),
            AccessDecision::Allowed
        );
        let v6_anon = Subject {
            addr: "2001:db8::1".parse().unwrap(),
            ..lo_v4
        };
        assert_eq!(
            check_location(&cfg.locations, "/admin/conf", "GET", &v6_anon, None),
            AccessDecision::AuthRequired(AuthType::Basic)
        );
        let v6_alice = Subject {
            user: Some("alice"),
            ..v6_anon
        };
        assert_eq!(
            check_location(&cfg.locations, "/admin/conf", "GET", &v6_alice, None),
            AccessDecision::Allowed
        );
        let netops = vec!["netops".to_string()];
        let v6_netops = Subject {
            user: Some("charlie"),
            groups: &netops,
            ..v6_anon
        };
        assert_eq!(
            check_location(&cfg.locations, "/admin/conf", "GET", &v6_netops, None),
            AccessDecision::Allowed
        );
        let v6_bob = Subject {
            user: Some("bob"),
            ..v6_anon
        };
        assert_eq!(
            check_location(&cfg.locations, "/admin/conf", "GET", &v6_bob, None),
            AccessDecision::Forbidden
        );

        // 4. `<Location /printers>` with `<Limit POST>`: GET allowed anon, POST requires auth.
        assert_eq!(
            check_location(&cfg.locations, "/printers/hp", "GET", &lo_v4, None),
            AccessDecision::Allowed
        );
        assert_eq!(
            check_location(&cfg.locations, "/printers/hp", "POST", &lo_v4, None),
            AccessDecision::AuthRequired(AuthType::Basic)
        );
        assert_eq!(
            check_location(
                &cfg.locations,
                "/printers/hp",
                "POST",
                &Subject {
                    user: Some("alice"),
                    ..lo_v4
                },
                None
            ),
            AccessDecision::Allowed
        );

        // 5. Unknown HTTP method & relative path fail closed.
        assert_eq!(
            check_location(&cfg.locations, "/", "BREW", &lo_v4, None),
            AccessDecision::Forbidden
        );
        assert_eq!(
            check_location(&cfg.locations, "relative", "GET", &lo_v4, None),
            AccessDecision::Forbidden
        );
        assert_eq!(http_method_bit("HEAD"), limit::HEAD);
        assert_eq!(http_method_bit("PUT"), limit::PUT);
        assert_eq!(http_method_bit("DELETE"), limit::DELETE);
        assert_eq!(http_method_bit("OPTIONS"), limit::OPTIONS);
        assert_eq!(http_method_bit("TRACE"), limit::TRACE);
    }

    #[test]
    fn explicit_allow_deny_rules_and_user_edge_cases() {
        // Explicit `Order allow,deny` with `Allow from 10.0.0.0/8` does NOT implicitly allow loopback.
        let mut loc = Location::new("/lan");
        loc.order = OrderType::Deny;
        loc.allow.push(HostMask::parse_one("10.0.0.0/8").unwrap());
        assert!(!permitted(&loc, &local_anon()));
        assert!(permitted(
            &loc,
            &Subject {
                addr: "10.9.8.7".parse().unwrap(),
                ..local_anon()
            }
        ));

        // AuthLevel::User with empty names fails closed; valid-user token inside names works.
        let mut u_empty = Location::new("/u");
        u_empty.auth_level = AuthLevel::User;
        let authed = Subject {
            user: Some("alice"),
            ..local_anon()
        };
        assert!(!permitted(&u_empty, &authed));
        u_empty.names.push("valid-user".into());
        assert!(permitted(&u_empty, &authed));

        // AuthLevel::ValidUser with non-empty names checks names.
        let mut vu_named = Location::new("/vu");
        vu_named.auth_level = AuthLevel::ValidUser;
        vu_named.names.push("alice".into());
        assert!(permitted(&vu_named, &authed));
        assert!(!permitted(
            &vu_named,
            &Subject {
                user: Some("bob"),
                ..local_anon()
            }
        ));

        // AuthLevel::Anon with explicit names still enforces names (including under Satisfy::Any).
        let mut anon_named = Location::new("/an");
        anon_named.auth_level = AuthLevel::Anon;
        anon_named.names.push("alice".into());
        assert!(!permitted(&anon_named, &local_anon()));
        assert!(permitted(&anon_named, &authed));
        anon_named.satisfy = Satisfy::Any;
        anon_named.deny.push(HostMask::All);
        assert_eq!(
            check_access(&anon_named, &local_anon(), None),
            AccessDecision::AuthRequired(AuthType::Default)
        );

        // Mixed `Require group` + `Require user` in BOTH directive orders!
        for conf in [
            b"<Location /m>\nAuthType Basic\nRequire group printops\nRequire user alice\nOrder deny,allow\n</Location>\n".as_slice(),
            b"<Location /m>\nAuthType Basic\nRequire user alice\nRequire group printops\nOrder deny,allow\n</Location>\n".as_slice(),
        ] {
            let (cfg, diags) = parse_cupsd_conf(conf, "cupsd.conf");
            assert!(!diags.has_errors());
            let mloc = &cfg.locations[0];
            assert_eq!(mloc.auth_level, AuthLevel::User);
            // User `alice` allowed without group membership
            assert!(permitted(mloc, &authed));
            // Member of group `printops` allowed
            let ops_groups = vec!["printops".to_string()];
            assert!(permitted(
                mloc,
                &Subject {
                    user: Some("carol"),
                    groups: &ops_groups,
                    ..local_anon()
                }
            ));
            // User literally named `printops` NOT in group `printops` MUST BE DENIED
            assert!(!permitted(
                mloc,
                &Subject {
                    user: Some("printops"),
                    groups: &[],
                    ..local_anon()
                }
            ));
            // User `bob` in group `alice` MUST BE DENIED (alice is a user, not a group)
            let alice_group = vec!["alice".to_string()];
            assert!(!permitted(
                mloc,
                &Subject {
                    user: Some("bob"),
                    groups: &alice_group,
                    ..local_anon()
                }
            ));
        }
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn auth_scheme_enforced_against_effective_auth_type() {
        assert_eq!(AuthScheme::parse("basic"), AuthScheme::Basic);
        assert_eq!(AuthScheme::parse("Bearer"), AuthScheme::Bearer);
        assert_eq!(AuthScheme::parse("peercred"), AuthScheme::PeerCred);
        assert_eq!(AuthScheme::parse("Negotiate"), AuthScheme::Negotiate);
        assert_eq!(AuthScheme::parse("unknown"), AuthScheme::None);

        assert_eq!(
            resolve_auth_type(AuthType::Default, AuthType::Bearer),
            AuthType::Bearer
        );
        assert_eq!(
            resolve_auth_type(AuthType::Default, AuthType::Default),
            AuthType::Auto
        );
        assert_eq!(
            resolve_auth_type(AuthType::Basic, AuthType::Bearer),
            AuthType::Basic
        );

        let sys_groups = vec!["lpadmin".to_string()];
        let admin_groups = vec!["lpadmin".to_string()];
        let alice = Subject {
            user: Some("alice"),
            groups: &admin_groups,
            system_groups: &sys_groups,
            addr: "127.0.0.1".parse().unwrap(),
            host: "localhost",
            encrypted: true,
        };

        let mut bearer_loc = Location::new("/admin");
        bearer_loc.auth_type = AuthType::Bearer;
        bearer_loc.auth_level = AuthLevel::User;
        bearer_loc.names = vec!["@SYSTEM".into()];
        assert_eq!(
            check_access_for_auth(
                &bearer_loc,
                &alice,
                None,
                AuthScheme::Basic,
                AuthType::Basic
            ),
            AccessDecision::AuthRequired(AuthType::Bearer)
        );
        assert_eq!(
            check_access_for_auth(
                &bearer_loc,
                &alice,
                None,
                AuthScheme::PeerCred,
                AuthType::Basic
            ),
            AccessDecision::AuthRequired(AuthType::Bearer)
        );
        assert_eq!(
            check_access_for_auth(
                &bearer_loc,
                &alice,
                None,
                AuthScheme::Bearer,
                AuthType::Basic
            ),
            AccessDecision::Allowed
        );

        let mut basic_loc = Location::new("/basic");
        basic_loc.auth_type = AuthType::Basic;
        basic_loc.auth_level = AuthLevel::ValidUser;
        assert_eq!(
            check_access_for_auth(
                &basic_loc,
                &alice,
                None,
                AuthScheme::Bearer,
                AuthType::Basic
            ),
            AccessDecision::AuthRequired(AuthType::Basic)
        );
        assert_eq!(
            check_access_for_auth(
                &basic_loc,
                &alice,
                None,
                AuthScheme::PeerCred,
                AuthType::Basic
            ),
            AccessDecision::Allowed
        );

        // Negotiate fails closed even with Basic/Bearer/PeerCred.
        let mut neg_loc = Location::new("/neg");
        neg_loc.auth_type = AuthType::Negotiate;
        neg_loc.auth_level = AuthLevel::ValidUser;
        assert_eq!(
            check_access_for_auth(&neg_loc, &alice, None, AuthScheme::Basic, AuthType::Basic),
            AccessDecision::AuthRequired(AuthType::Negotiate)
        );

        // DefaultAuthType Negotiate MUST NOT block anonymous `<Location />` (`AuthLevel::Anon`).
        let mut anon_loc = Location::new("/");
        anon_loc.order = OrderType::Allow;
        assert_eq!(
            check_access_for_auth(
                &anon_loc,
                &local_anon(),
                None,
                AuthScheme::None,
                AuthType::Negotiate
            ),
            AccessDecision::Allowed
        );

        // AuthType None with non-anon Require fails closed as Forbidden.
        let mut none_req = Location::new("/broken");
        none_req.auth_type = AuthType::None;
        none_req.auth_level = AuthLevel::ValidUser;
        assert_eq!(
            check_access_for_auth(&none_req, &alice, None, AuthScheme::Basic, AuthType::Basic),
            AccessDecision::Forbidden
        );

        // AuthType Auto accepts Basic, PeerCred, and Bearer, rejects Negotiate/None.
        let mut auto_loc = Location::new("/auto");
        auto_loc.auth_type = AuthType::Default;
        auto_loc.auth_level = AuthLevel::ValidUser;
        for ok in [AuthScheme::Basic, AuthScheme::PeerCred, AuthScheme::Bearer] {
            assert_eq!(
                check_access_for_auth(&auto_loc, &alice, None, ok, AuthType::Auto),
                AccessDecision::Allowed
            );
        }
        assert_eq!(
            check_access_for_auth(&auto_loc, &alice, None, AuthScheme::None, AuthType::Auto),
            AccessDecision::AuthRequired(AuthType::Auto)
        );

        // Policy op enforcement via check_op_for_auth + check_location_for_auth.
        let pol = Policy {
            name: "default".into(),
            ops: vec![PolicyOp {
                op: 0x4003,
                loc: bearer_loc.clone(),
            }],
            job_access: vec![],
            job_values: vec![],
            sub_access: vec![],
            sub_values: vec![],
        };
        let pols = [pol];
        let d1 = check_op_for_auth(
            &pols,
            None,
            0x4003,
            &alice,
            None,
            AuthScheme::Basic,
            AuthType::Basic,
        );
        assert_eq!(d1, AccessDecision::AuthRequired(AuthType::Bearer));
        let d2 = check_op_for_auth(
            &pols,
            None,
            0x4003,
            &alice,
            None,
            AuthScheme::Bearer,
            AuthType::Basic,
        );
        assert_eq!(d2, AccessDecision::Allowed);
        let d3 = check_op_for_auth(
            &pols,
            Some("missing"),
            0x4003,
            &alice,
            None,
            AuthScheme::Bearer,
            AuthType::Basic,
        );
        assert_eq!(d3, AccessDecision::Forbidden);
        let d4 = check_op_for_auth(
            &pols,
            None,
            0x0002,
            &alice,
            None,
            AuthScheme::Bearer,
            AuthType::Basic,
        );
        assert_eq!(d4, AccessDecision::Forbidden);

        // check_location_for_auth (match and no-match) + Satisfy::Any with AuthType::None.
        let locs = [bearer_loc];
        let dl1 = check_location_for_auth(
            &locs,
            "/admin",
            "GET",
            &alice,
            None,
            AuthScheme::Basic,
            AuthType::Basic,
        );
        assert_eq!(dl1, AccessDecision::AuthRequired(AuthType::Bearer));
        let dl2 = check_location_for_auth(
            &locs,
            "/admin",
            "GET",
            &alice,
            None,
            AuthScheme::Bearer,
            AuthType::Basic,
        );
        assert_eq!(dl2, AccessDecision::Allowed);
        let dl3 = check_location_for_auth(
            &locs,
            "/unmatched",
            "GET",
            &alice,
            None,
            AuthScheme::Bearer,
            AuthType::Basic,
        );
        assert_eq!(dl3, AccessDecision::Forbidden);

        let mut any_none = Location::new("/any-none");
        any_none.satisfy = Satisfy::Any;
        any_none.order = OrderType::Deny;
        any_none.deny.push(HostMask::All);
        any_none.auth_type = AuthType::None;
        any_none.auth_level = AuthLevel::ValidUser;
        let da = check_access_for_auth(
            &any_none,
            &local_anon(),
            None,
            AuthScheme::None,
            AuthType::Basic,
        );
        assert_eq!(da, AccessDecision::Forbidden);
    }

    #[test]
    fn ipp_authz_04_host_acl_evaluated_before_encryption_under_satisfy_all() {
        let mut loc = Location::new("/secure");
        loc.order = OrderType::Deny; // Order allow,deny
        loc.allow.push(HostMask::parse_one("10.0.0.0/8").unwrap());
        loc.encryption = Encryption::Required;
        loc.satisfy = Satisfy::All;
        loc.auth_level = AuthLevel::ValidUser;

        // Denied remote host over plaintext -> 403 Forbidden (NOT 426 UpgradeRequired oracle!).
        let denied_plain = Subject {
            user: None,
            groups: &[],
            system_groups: &[],
            addr: "198.51.100.42".parse().unwrap(),
            host: "",
            encrypted: false,
        };
        assert_eq!(
            check_access(&loc, &denied_plain, None),
            AccessDecision::Forbidden
        );

        // Allowed host over plaintext -> 426 UpgradeRequired.
        let allowed_plain = Subject {
            addr: "10.1.2.3".parse().unwrap(),
            ..denied_plain
        };
        assert_eq!(
            check_access(&loc, &allowed_plain, None),
            AccessDecision::UpgradeRequired
        );

        // Under Satisfy::Any, a non-matching host can still satisfy via authenticated TLS -> UpgradeRequired.
        loc.satisfy = Satisfy::Any;
        assert_eq!(
            check_access(&loc, &denied_plain, None),
            AccessDecision::UpgradeRequired
        );
    }

    #[test]
    fn cfg03_duplicate_location_uses_first_match_wins() {
        let mut first = Location::new("/admin");
        first.auth_type = AuthType::Basic;
        first.auth_level = AuthLevel::User;
        first.names = vec!["@SYSTEM".into()];
        first.order = OrderType::Deny;

        let mut second_open = Location::new("/admin");
        second_open.order = OrderType::Allow;

        let locs = [first, second_open];
        // A later permissive duplicate MUST NOT override the first hardened block.
        assert_eq!(
            check_location(&locs, "/admin", "GET", &local_anon(), None),
            AccessDecision::AuthRequired(AuthType::Basic)
        );
    }

    #[test]
    fn cfg02_cfg06_and_az01_end_to_end_with_shipped_default_config() {
        // CFG-02: `Deny from localhost` resolves to IP masks at parse time and fires even when host == "".
        let conf = b"<Location /no-lo>\n  Order deny,allow\n  Deny from localhost\n</Location>\n";
        let (cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
        assert!(!diags.has_errors());
        let lo_no_host = Subject {
            host: "",
            ..local_anon()
        };
        assert_eq!(
            check_location(&cfg.locations, "/no-lo", "GET", &lo_no_host, None),
            AccessDecision::Forbidden
        );

        // CFG-06: Deprecated `AuthGroupName staff` rejects a user literally named `staff` without group membership.
        let grp_conf =
            b"<Location /grp>\n  AuthType Basic\n  AuthGroupName staff\n  Order deny,allow\n</Location>\n";
        let (gcfg, gdiags) = parse_cupsd_conf(&grp_conf[..], "cupsd.conf");
        assert!(!gdiags.has_errors());
        let fake_staff_user = Subject {
            user: Some("staff"),
            groups: &["users".to_string()],
            ..local_anon()
        };
        assert_eq!(
            check_location(&gcfg.locations, "/grp", "GET", &fake_staff_user, None),
            AccessDecision::Forbidden
        );
        let real_staff_member = Subject {
            user: Some("alice"),
            groups: &["staff".to_string()],
            ..local_anon()
        };
        assert_eq!(
            check_location(&gcfg.locations, "/grp", "GET", &real_staff_member, None),
            AccessDecision::Allowed
        );

        // AZ-01 & PO-03: Verify shipped `data/cupsd.conf.default` blocks anonymous Set-Printer-Attributes
        // and blocks remote CUPS-Get-PPD.
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let raw = std::fs::read(repo_root.join("data/cupsd.conf.default")).unwrap();
        let (shipped, sdiags) = parse_cupsd_conf(raw.as_slice(), "cupsd.conf.default");
        assert!(!sdiags.has_errors());
        let sys_groups = vec!["lpadmin".to_string()];
        let anon_local = Subject {
            system_groups: &sys_groups,
            ..local_anon()
        };
        let admin_groups = vec!["lpadmin".to_string()];
        let admin_local = Subject {
            user: Some("root"),
            groups: &admin_groups,
            system_groups: &sys_groups,
            ..local_anon()
        };
        // Set-Printer-Attributes (0x0013) requires @SYSTEM.
        assert_eq!(
            check_op(
                &shipped.policies,
                Some("default"),
                0x0013,
                &anon_local,
                None
            ),
            AccessDecision::AuthRequired(AuthType::Default)
        );
        assert_eq!(
            check_op(
                &shipped.policies,
                Some("default"),
                0x0013,
                &admin_local,
                None
            ),
            AccessDecision::Allowed
        );
        // CUPS-Get-PPD (0x400f) allows @LOCAL and denies remote hosts.
        assert_eq!(
            check_op(
                &shipped.policies,
                Some("default"),
                0x400f,
                &anon_local,
                None
            ),
            AccessDecision::Allowed
        );
        let remote = Subject {
            addr: "198.51.100.9".parse().unwrap(),
            host: "",
            ..anon_local
        };
        assert_eq!(
            check_op(&shipped.policies, Some("default"), 0x400f, &remote, None),
            AccessDecision::Forbidden
        );
    }

    #[test]
    fn crypto04_satisfy_any_without_require_never_bypasses_host_acls() {
        // 1. `<Location /hostonly>` with `Satisfy Any`, `Order allow,deny`, `Allow from 127.0.0.1`,
        //    and NO `Require` directive: loopback allowed, remote MUST be Forbidden (not Allowed!).
        let conf = br"
<Location /hostonly>
  Order allow,deny
  Allow from 127.0.0.1
  Satisfy Any
</Location>

<Location /denyall>
  Order deny,allow
  Deny from all
  Satisfy Any
</Location>

<Location /hostonly-tls>
  Order allow,deny
  Allow from 127.0.0.1
  Encryption Required
  Satisfy Any
</Location>
";
        let (cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
        assert!(!diags.has_errors());

        let local = local_anon();
        let remote = Subject {
            addr: "203.0.113.5".parse().unwrap(),
            host: "attacker.example",
            ..local
        };
        let remote_authed = Subject {
            user: Some("alice"),
            encrypted: true,
            ..remote
        };

        assert_eq!(
            check_location(&cfg.locations, "/hostonly", "GET", &local, None),
            AccessDecision::Allowed
        );
        assert_eq!(
            check_location(&cfg.locations, "/hostonly", "GET", &remote, None),
            AccessDecision::Forbidden
        );
        // Even an authenticated remote user cannot bypass a host-only `Satisfy Any` block lacking `Require`.
        assert_eq!(
            check_location(&cfg.locations, "/hostonly", "GET", &remote_authed, None),
            AccessDecision::Forbidden
        );
        assert_eq!(
            check_location_for_auth(
                &cfg.locations,
                "/hostonly",
                "GET",
                &remote_authed,
                None,
                AuthScheme::Basic,
                AuthType::Basic
            ),
            AccessDecision::Forbidden
        );

        // `Deny from all` + `Satisfy Any` with no `Require` denies everyone.
        assert_eq!(
            check_location(&cfg.locations, "/denyall", "GET", &local, None),
            AccessDecision::Forbidden
        );
        assert_eq!(
            check_location(&cfg.locations, "/denyall", "GET", &remote, None),
            AccessDecision::Forbidden
        );

        // Denied host over plaintext on host-only `Satisfy Any` + `Encryption Required` gets Forbidden (no 426 oracle).
        assert_eq!(
            check_location(&cfg.locations, "/hostonly-tls", "GET", &remote, None),
            AccessDecision::Forbidden
        );
        assert_eq!(
            check_location(&cfg.locations, "/hostonly-tls", "GET", &local, None),
            AccessDecision::UpgradeRequired
        );
    }

    #[test]
    fn crypto30_case_insensitive_system_owner_and_valid_user_tokens() {
        let sys_groups = vec!["lpadmin".to_string()];
        let admin_groups = vec!["lpadmin".to_string()];
        // Attacker in a literal Unix group named "system" or "owner" (NOT in system_groups!).
        let fake_sys_groups = vec!["system".to_string(), "owner".to_string()];

        let admin = Subject {
            user: Some("opsadmin"),
            groups: &admin_groups,
            system_groups: &sys_groups,
            ..local_anon()
        };
        let fake_group_user = Subject {
            user: Some("mallory"),
            groups: &fake_sys_groups,
            system_groups: &sys_groups,
            ..local_anon()
        };
        let owner_user = Subject {
            user: Some("alice"),
            groups: &[],
            system_groups: &sys_groups,
            ..local_anon()
        };

        // 1. `Require user @system` / `@System` / `@owner` / `Valid-User`
        for token in ["@system", "@System", "@sYsTeM"] {
            let mut loc = Location::new("/sys-user");
            loc.auth_level = AuthLevel::User;
            loc.names = vec![token.into()];
            assert!(
                permitted(&loc, &admin),
                "expected @SYSTEM admin to match {token}"
            );
            assert!(
                !permitted(&loc, &fake_group_user),
                "Unix group 'system' must NEVER match {token}"
            );
        }

        for token in ["@owner", "@Owner", "@oWnEr"] {
            let mut loc = Location::new("/owner-user");
            loc.auth_level = AuthLevel::User;
            loc.names = vec![token.into()];
            assert!(permitted_with_owner(&loc, &owner_user, Some("alice")));
            assert!(!permitted_with_owner(&loc, &owner_user, Some("bob")));
            assert!(!permitted_with_owner(&loc, &fake_group_user, Some("alice")));
        }

        for token in ["Valid-User", "VALID-USER", "valid-user"] {
            let mut loc = Location::new("/vu");
            loc.auth_level = AuthLevel::User;
            loc.names = vec![token.into()];
            assert!(permitted(&loc, &owner_user));
            assert!(!permitted(&loc, &local_anon()));
        }

        // 2. `Require group @system` / `@owner`
        for token in ["@system", "@System"] {
            let mut loc = Location::new("/sys-grp");
            loc.auth_level = AuthLevel::Group;
            loc.names = vec![token.into()];
            assert!(permitted(&loc, &admin));
            assert!(!permitted(&loc, &fake_group_user));
        }
        for token in ["@owner", "@Owner"] {
            let mut loc = Location::new("/owner-grp");
            loc.auth_level = AuthLevel::Group;
            loc.names = vec![token.into()];
            assert!(permitted_with_owner(&loc, &owner_user, Some("alice")));
            assert!(!permitted_with_owner(&loc, &fake_group_user, Some("alice")));
        }
    }

    #[test]
    fn crypto43_location_prefix_case_sensitivity() {
        // Explicit case-insensitive mode (macOS / Windows) matches `/Admin` and `/ADMIN/conf` to `/admin`.
        assert_eq!(
            location_path_match_len_with_case("/admin", "/Admin", true),
            Some(6)
        );
        assert_eq!(
            location_path_match_len_with_case("/admin", "/ADMIN/conf", true),
            Some(6)
        );
        // Path segment boundary is still strictly enforced (`/Admin2` does NOT match `/admin`).
        assert_eq!(
            location_path_match_len_with_case("/admin", "/Admin2", true),
            None
        );
        // Explicit case-sensitive mode (Linux / BSD) rejects `/Admin` against `/admin`.
        assert_eq!(
            location_path_match_len_with_case("/admin", "/Admin", false),
            None
        );
        assert_eq!(
            location_path_match_len_with_case("/admin", "/admin/conf", false),
            Some(6)
        );

        // Verify active platform behavior via `check_location`.
        let conf = br"
<Location />
  Order deny,allow
</Location>
<Location /admin>
  AuthType Basic
  Require valid-user
  Order deny,allow
</Location>
";
        let (cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
        assert!(!diags.has_errors());
        let dec = check_location(
            &cfg.locations,
            "/Admin/secret.html",
            "GET",
            &local_anon(),
            None,
        );
        if cfg!(any(target_os = "macos", windows)) {
            assert_eq!(dec, AccessDecision::AuthRequired(AuthType::Basic));
        } else {
            assert_eq!(dec, AccessDecision::Allowed);
        }
    }
}
